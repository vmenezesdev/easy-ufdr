package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildZipBytes(t *testing.T, entries map[string]struct {
	data   []byte
	method uint16
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, e := range entries {
		hdr := &zip.FileHeader{
			Name:   name,
			Method: e.method,
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("CreateHeader(%s): %v", name, err)
		}
		if _, err := w.Write(e.data); err != nil {
			t.Fatalf("Write(%s): %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zw.Close: %v", err)
	}
	return buf.Bytes()
}

func TestSplitReaderAtAcrossBoundaries(t *testing.T) {
	dir := t.TempDir()
	xmlData := []byte(`<project id="1" name="SplitTest">` + strings.Repeat("<a>hello world 0123456789</a>", 500) + `</project>`)
	fullZip := buildZipBytes(t, map[string]struct {
		data   []byte
		method uint16
	}{
		"report.xml": {data: xmlData, method: zip.Deflate},
	})

	// Split the valid zip into 3 arbitrary parts: .z01, .z02, .ufdr
	p1 := len(fullZip) / 3
	p2 := (2 * len(fullZip)) / 3
	f1 := filepath.Join(dir, "case.z01")
	f2 := filepath.Join(dir, "case.z02")
	f3 := filepath.Join(dir, "case.ufdr")

	if err := os.WriteFile(f1, fullZip[:p1], 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, fullZip[p1:p2], 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f3, fullZip[p2:], 0o644); err != nil {
		t.Fatal(err)
	}

	// Pass out of order to verify PKWARE sorting
	res, err := Inspect([]string{f3, f2, f1})
	if err != nil {
		t.Fatalf("Inspect failed: %v", err)
	}
	if len(res.Candidates) != 1 {
		t.Fatalf("expected 1 candidate, got %d (warnings=%v)", len(res.Candidates), res.Warnings)
	}
	c := res.Candidates[0]
	if !c.IsPrimaryReport || c.Filename != "report.xml" {
		t.Fatalf("unexpected candidate: %+v", c)
	}
	if len(c.ContainerPaths) != 3 || filepath.Base(c.ContainerPaths[0]) != "case.z01" || filepath.Base(c.ContainerPaths[2]) != "case.ufdr" {
		t.Fatalf("wrong PKWARE order: %v", c.ContainerPaths)
	}

	// Also verify auto-discovery of sibling .z01/.z02 when only .ufdr is passed
	resSingle, err := Inspect([]string{f3})
	if err != nil {
		t.Fatalf("Inspect single .ufdr failed: %v", err)
	}
	if len(resSingle.Candidates) != 1 || len(resSingle.Candidates[0].ContainerPaths) != 3 {
		t.Fatalf("expected auto-discovered 3 split parts from single .ufdr, got %+v", resSingle.Candidates)
	}

	// Open and read full XML crossing volume boundaries
	opened, err := OpenXMLTarget([]string{f3, f1, f2}, nil)
	if err != nil {
		t.Fatalf("OpenXMLTarget failed: %v", err)
	}
	defer opened.Close()

	got, err := io.ReadAll(opened.Reader)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if !bytes.Equal(got, xmlData) {
		t.Fatalf("XML content mismatch after split read: got %d bytes, want %d", len(got), len(xmlData))
	}

	// Verify streaming hash across split parts equals SHA-256 of fullZip
	gotHash, err := HashFilesStreaming(context.Background(), opened.ContainerPaths, nil)
	if err != nil {
		t.Fatalf("HashFilesStreaming failed: %v", err)
	}
	wantSum := sha256.Sum256(fullZip)
	if gotHash != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("hash mismatch: got %s, want %x", gotHash, wantSum)
	}
}

func TestNestedZipDepth3MixedStoreAndDeflate(t *testing.T) {
	dir := t.TempDir()
	xmlData := []byte(`<project id="nested"><caseInformation/></project>`)

	// Level 3 (innermost): Deflate report.xml
	zip3 := buildZipBytes(t, map[string]struct {
		data   []byte
		method uint16
	}{
		"sub/report.xml": {data: xmlData, method: zip.Deflate},
	})
	// Level 2: Deflate zip3
	zip2 := buildZipBytes(t, map[string]struct {
		data   []byte
		method uint16
	}{
		"level3.zip": {data: zip3, method: zip.Deflate},
	})
	// Level 1 (outer): Store zip2 (zero-copy SectionReader)
	zip1 := buildZipBytes(t, map[string]struct {
		data   []byte
		method uint16
	}{
		"level2.ufdr": {data: zip2, method: zip.Store},
	})

	outerPath := filepath.Join(dir, "outer.ufdr")
	if err := os.WriteFile(outerPath, zip1, 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := Inspect([]string{outerPath})
	if err != nil {
		t.Fatalf("Inspect failed: %v", err)
	}
	if len(res.Candidates) != 1 {
		t.Fatalf("expected 1 candidate, got %d (warnings=%v)", len(res.Candidates), res.Warnings)
	}
	c := res.Candidates[0]
	wantEntry := []string{"level2.ufdr", "level3.zip", "sub/report.xml"}
	if strings.Join(c.EntryPath, "|") != strings.Join(wantEntry, "|") {
		t.Fatalf("unexpected entry_path: %v", c.EntryPath)
	}

	// Auto-select unique report.xml without --entry
	opened, err := OpenXMLTarget([]string{outerPath}, nil)
	if err != nil {
		t.Fatalf("OpenXMLTarget failed: %v", err)
	}
	defer opened.Close()

	got, err := io.ReadAll(opened.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, xmlData) {
		t.Fatalf("nested XML mismatch: got %q", string(got))
	}
}

func TestInspectWarningsAndClassifications(t *testing.T) {
	dir := t.TempDir()
	rarPath := filepath.Join(dir, "legacy.rar")
	szPath := filepath.Join(dir, "archive.7z")
	shaPath := filepath.Join(dir, "evidence.sha256")
	txtHashPath := filepath.Join(dir, "hash.txt")
	dbPath := filepath.Join(dir, "saved.ufdr.db")

	_ = os.WriteFile(rarPath, []byte("Rar!"), 0o644)
	_ = os.WriteFile(szPath, []byte("7z"), 0o644)
	_ = os.WriteFile(shaPath, []byte(strings.Repeat("a", 64)+"  evidence.ufdr\n"), 0o644)
	_ = os.WriteFile(txtHashPath, []byte("SHA-256: "+strings.Repeat("b", 64)+"\n"), 0o644)
	_ = os.WriteFile(dbPath, []byte("SQLite format 3"), 0o644)

	res, err := Inspect([]string{rarPath, szPath, shaPath, txtHashPath, dbPath})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ChecksumFiles) != 2 {
		t.Fatalf("expected 2 checksum files, got %v", res.ChecksumFiles)
	}
	if len(res.ExistingDBs) != 1 {
		t.Fatalf("expected 1 existing db, got %v", res.ExistingDBs)
	}
	if len(res.Warnings) < 2 {
		t.Fatalf("expected warnings for .rar and .7z, got %v", res.Warnings)
	}
}
