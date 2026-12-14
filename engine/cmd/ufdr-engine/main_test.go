package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestAnalyzeChecksumValidMismatchAndAbsent(t *testing.T) {
	dir := t.TempDir()
	xmlContent := []byte(`<?xml version="1.0" encoding="windows-1252"?>
<project id="p1" name="Teste Ação">
  <caseInformation><field name="Examiner Name">N/A</field></caseInformation>
  <MalwareScanner ScanPerformed="No"/>
  <taggedFiles>
    <file fs="Data" fsid="1" path="/data/a.txt" size="10">
      <accessInfo>
        <timestamp name="CreationTime">2025-06-10 10:00:00</timestamp>
        <timestamp name="ModifyTime">2025-06-05 10:00:00</timestamp>
      </accessInfo>
    </file>
  </taggedFiles>
  <decodedData>
    <model type="Note" id="n1">
      <field name="Title"><value>Anotacao</value></field>
      <field name="Modification"><value>2025-06-01 01:00:00</value></field>
    </model>
  </decodedData>
</project>`)
	// Inject a Windows-1252 byte (0xE7 = 'ç', 0xE3 = 'ã')
	xmlContent = bytes.ReplaceAll(xmlContent, []byte("Anotacao"), []byte{'A', 'n', 'o', 't', 'a', 0xE7, 0xE3, 'o'})

	xmlPath := filepath.Join(dir, "report.xml")
	if err := os.WriteFile(xmlPath, xmlContent, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(xmlContent)
	validHash := hex.EncodeToString(sum[:])

	validSHA := filepath.Join(dir, "valid.sha256")
	wrongSHA := filepath.Join(dir, "wrong.sha256")
	_ = os.WriteFile(validSHA, []byte(validHash+"  report.xml\n"), 0o644)
	_ = os.WriteFile(wrongSHA, []byte(strings.Repeat("0", 64)+"  report.xml\n"), 0o644)

	// 1. Valid checksum + UTC-4 timezone (naive 2025-06-01 01:00:00 in UTC-4 = 05:00Z >= cutoff 2025-06-01T00:00 UTC-4 = 04:00Z)
	outValid := filepath.Join(dir, "valid.ufdr.db")
	var stderr bytes.Buffer
	code := RunAnalyze(context.Background(), AnalyzeConfig{
		Inputs:       []string{xmlPath},
		Cutoff:       "2025-06-01T00:00",
		TZ:           "UTC-4",
		ChecksumPath: validSHA,
		ClientName:   "ACME",
		CaseLabel:    "Case1",
		OutPath:      outValid,
	}, &stderr)
	if code != ExitOK {
		t.Fatalf("expected ExitOK, got %d; stderr=%s", code, stderr.String())
	}

	db, err := sql.Open("sqlite", outValid)
	if err != nil {
		t.Fatal(err)
	}
	var status, noteTitle, noteTS string
	_ = db.QueryRow(`SELECT value FROM case_meta WHERE key = 'checksum_status'`).Scan(&status)
	_ = db.QueryRow(`SELECT title, timestamp_utc FROM artifacts WHERE model_type = 'Note'`).Scan(&noteTitle, &noteTS)
	_ = db.Close()
	if status != "valid" {
		t.Fatalf("expected checksum_status=valid, got %q", status)
	}
	if noteTitle != "Anotação" {
		t.Fatalf("Windows-1252 decoding failed: got %q", noteTitle)
	}
	if noteTS != "2025-06-01T05:00:00Z" {
		t.Fatalf("naive TZ UTC-4 failed: got %q, want 2025-06-01T05:00:00Z", noteTS)
	}

	// 2. Mismatch checksum -> triggers METADATA_ALERT with severity=high (rank 1)
	outMismatch := filepath.Join(dir, "mismatch.ufdr.db")
	stderr.Reset()
	code = RunAnalyze(context.Background(), AnalyzeConfig{
		Inputs:       []string{xmlPath},
		Cutoff:       "2025-06-01T00:00",
		TZ:           "UTC+0",
		ChecksumPath: wrongSHA,
		OutPath:      outMismatch,
	}, &stderr)
	if code != ExitOK {
		t.Fatalf("expected ExitOK even on checksum mismatch (recorded as alert), got %d", code)
	}
	db2, _ := sql.Open("sqlite", outMismatch)
	var sev string
	var rank int
	var evidence string
	if err := db2.QueryRow(`SELECT severity, severity_rank, sample_evidence_json FROM inconsistencies WHERE category = 'METADATA_ALERT'`).Scan(&sev, &rank, &evidence); err != nil {
		t.Fatalf("expected METADATA_ALERT row: %v", err)
	}
	_ = db2.Close()
	if sev != "high" || rank != 1 || !strings.Contains(evidence, "CHECKSUM_MISMATCH") {
		t.Fatalf("unexpected METADATA_ALERT: sev=%s rank=%d evidence=%s", sev, rank, evidence)
	}

	// 3. Absent checksum -> status=not_provided
	outAbsent := filepath.Join(dir, "absent.ufdr.db")
	stderr.Reset()
	code = RunAnalyze(context.Background(), AnalyzeConfig{
		Inputs:  []string{xmlPath},
		Cutoff:  "2025-06-01T00:00",
		TZ:      "UTC-3",
		OutPath: outAbsent,
	}, &stderr)
	if code != ExitOK {
		t.Fatalf("expected ExitOK, got %d", code)
	}
	db3, _ := sql.Open("sqlite", outAbsent)
	_ = db3.QueryRow(`SELECT value FROM case_meta WHERE key = 'checksum_status'`).Scan(&status)
	_ = db3.Close()
	if status != "not_provided" {
		t.Fatalf("expected not_provided, got %q", status)
	}
}

func TestCancelRemovesTempFile(t *testing.T) {
	dir := t.TempDir()
	// Create a medium XML file so cancellation happens cleanly during parse
	var b strings.Builder
	b.WriteString("<project><taggedFiles>")
	for i := 0; i < 2000; i++ {
		b.WriteString(`<file path="/a.txt"><accessInfo><timestamp name="ModifyTime">2025-06-05T00:00:00Z</timestamp></accessInfo></file>`)
	}
	b.WriteString("</taggedFiles></project>")
	xmlPath := filepath.Join(dir, "report.xml")
	_ = os.WriteFile(xmlPath, []byte(b.String()), 0o644)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	outPath := filepath.Join(dir, "cancelled.ufdr.db")
	var stderr bytes.Buffer
	code := RunAnalyze(ctx, AnalyzeConfig{
		Inputs:  []string{xmlPath},
		Cutoff:  "2025-06-01T00:00",
		TZ:      "UTC-3",
		OutPath: outPath,
	}, &stderr)
	if code != ExitCancelled {
		t.Fatalf("expected ExitCancelled (4), got %d; stderr=%s", code, stderr.String())
	}
	if _, err := os.Stat(outPath); !os.IsNotExist(err) {
		t.Fatal("final .ufdr.db should not exist after cancellation")
	}
	if _, err := os.Stat(outPath + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temporary .tmp file was left behind after cancellation")
	}
}

func TestCLIExitCodesAndVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runCLI(context.Background(), []string{"version"}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("version exit=%d", code)
	}
	var ver map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &ver); err != nil {
		t.Fatalf("version invalid JSON: %v", err)
	}
	if ver["engine"] != "ufdr-engine" || ver["version"] != "2.0.0" {
		t.Fatalf("unexpected version payload: %+v", ver)
	}

	// Bad args -> ExitBadArgs (2)
	stderr.Reset()
	if code := runCLI(context.Background(), []string{"analyze", "--cutoff", "bad-date", "--input", "x.xml", "--out", "y.db"}, &stdout, &stderr); code != ExitBadArgs {
		t.Fatalf("expected ExitBadArgs (2), got %d", code)
	}

	// Missing file -> ExitBadInput (3)
	stderr.Reset()
	if code := runCLI(context.Background(), []string{"analyze", "--cutoff", "2025-06-01T00:00", "--input", filepath.Join(t.TempDir(), "missing.ufdr"), "--out", filepath.Join(t.TempDir(), "out.db")}, &stdout, &stderr); code != ExitBadInput {
		t.Fatalf("expected ExitBadInput (3), got %d", code)
	}

	// Corrupt ZIP -> ExitBadInput (3)
	dir := t.TempDir()
	corruptZip := filepath.Join(dir, "bad.ufdr")
	_ = os.WriteFile(corruptZip, []byte("not a valid zip file"), 0o644)
	stderr.Reset()
	if code := runCLI(context.Background(), []string{"analyze", "--cutoff", "2025-06-01T00:00", "--input", corruptZip, "--out", filepath.Join(dir, "bad.db")}, &stdout, &stderr); code != ExitBadInput {
		t.Fatalf("expected ExitBadInput (3) on corrupt zip, got %d; stderr=%s", code, stderr.String())
	}
}

func TestAllTimestampsModeRetainsPreCutoffWithFlagZero(t *testing.T) {
	dir := t.TempDir()
	xmlPath := filepath.Join(dir, "report.xml")
	xmlData := `<?xml version="1.0" encoding="utf-8"?>
<project id="allts">
  <taggedFiles>
    <file fs="Data" fsid="1" path="/data/msgstore.db" size="100">
      <accessInfo>
        <timestamp name="CreationTime" formattedTimestamp="2025-01-01T10:00:00Z"/>
        <timestamp name="ModifyTime" formattedTimestamp="2025-01-02T10:00:00Z"/>
      </accessInfo>
    </file>
    <file fs="Data" fsid="2" path="/data/after.txt" size="200">
      <accessInfo>
        <timestamp name="CreationTime" formattedTimestamp="2025-05-01T10:00:00Z"/>
        <timestamp name="ModifyTime" formattedTimestamp="2025-06-05T10:00:00Z"/>
      </accessInfo>
    </file>
  </taggedFiles>
  <decodedData>
    <model type="Note" id="n-old">
      <field name="Title"><value>Nota Antiga</value></field>
      <field name="Modification"><value formattedTimestamp="2025-01-05T10:00:00Z"/></field>
    </model>
    <model type="Note" id="n-new">
      <field name="Title"><value>Nota Nova</value></field>
      <field name="Modification"><value formattedTimestamp="2025-06-05T10:00:00Z"/></field>
    </model>
  </decodedData>
</project>`
	_ = os.WriteFile(xmlPath, []byte(xmlData), 0o644)

	outPath := filepath.Join(dir, "allts.ufdr.db")
	var stderr bytes.Buffer
	code := RunAnalyze(context.Background(), AnalyzeConfig{
		Inputs:        []string{xmlPath},
		Cutoff:        "2025-06-01T00:00:00Z",
		TZ:            "UTC",
		AllTimestamps: true,
		OutPath:       outPath,
	}, &stderr)
	if code != ExitOK {
		t.Fatalf("expected ExitOK, got %d; stderr=%s", code, stderr.String())
	}

	db, err := sql.Open("sqlite", outPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var totalFiles, afterFiles, preMobileCount int
	_ = db.QueryRow(`SELECT COUNT(*) FROM files`).Scan(&totalFiles)
	_ = db.QueryRow(`SELECT COUNT(*) FROM files WHERE is_after_cutoff = 1`).Scan(&afterFiles)
	_ = db.QueryRow(`SELECT COUNT(*) FROM files WHERE is_after_cutoff = 0 AND important_db_desc != ''`).Scan(&preMobileCount)
	if totalFiles != 2 || afterFiles != 1 || preMobileCount != 0 {
		t.Fatalf("all-timestamps files check failed: total=%d after=%d preMobile=%d", totalFiles, afterFiles, preMobileCount)
	}

	var oldFlag, newFlag int
	_ = db.QueryRow(`SELECT is_after_cutoff FROM artifacts WHERE xml_id = 'n-old'`).Scan(&oldFlag)
	_ = db.QueryRow(`SELECT is_after_cutoff FROM artifacts WHERE xml_id = 'n-new'`).Scan(&newFlag)
	if oldFlag != 0 || newFlag != 1 {
		t.Fatalf("all-timestamps artifacts flags wrong: old=%d new=%d", oldFlag, newFlag)
	}
}
