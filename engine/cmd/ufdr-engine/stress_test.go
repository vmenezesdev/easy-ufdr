//go:build stress

package main

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"ufdr-analyzer/engine/internal/export"
	"ufdr-analyzer/engine/internal/forensics"
	"ufdr-analyzer/engine/internal/parser"
	"ufdr-analyzer/engine/internal/store"
)

// TestStress2GBWorstCase validates the Section 6.1.5 worst-case acceptance criteria:
// - Synthetic 2 GB report.xml on disk with 500,000 <file> and 500,000 <model> (50% retained = 500,000 DB rows)
// - Peak HeapInuse < 100 MB
// - Parsing throughput >= 80 MB/s
// - FTS5 MATCH query < 50 ms
// - Streaming ZIP export over 500,000-row .ufdr.db with peak RAM < 100 MB
func TestStress2GBWorstCase(t *testing.T) {
	dir := t.TempDir()
	xmlPath := filepath.Join(dir, "report.xml")
	dbPath := filepath.Join(dir, "stress.ufdr.db")
	zipPath := filepath.Join(dir, "stress_export.zip")

	const (
		numFiles  = 500_000
		numModels = 500_000
		targetMin = int64(2) * 1024 * 1024 * 1024 // 2 GB
	)

	// Padding so ~1,000,000 XML elements reach >= 2 GiB on disk (~2,200 bytes/element average).
	// Real UFDR XMLs have verbose metadata/attributes/nested nodes around files & models.
	filePad := strings.Repeat("X", 1860)
	modelPad := strings.Repeat("Y", 1860)

	t.Log("Generating synthetic 2 GB report.xml (500k files + 500k models)...")
	genStart := time.Now()
	f, err := os.Create(xmlPath)
	if err != nil {
		t.Fatal(err)
	}
	bw := bufio.NewWriterSize(f, 4*1024*1024)
	_, _ = bw.WriteString(`<?xml version="1.0" encoding="utf-8"?><project id="stress" name="Stress2GB"><caseInformation><field name="Examiner Name">Perito Stress</field></caseInformation><taggedFiles extractionId="0">`)

	fileAfterPre := `<file fs="Data" fsid="1" path="/var/mobile/doc_`
	fileAfterPost := `.dat" size="4096"><accessInfo><timestamp name="CreationTime" formattedTimestamp="2025-05-01T10:00:00Z"/><timestamp name="ModifyTime" formattedTimestamp="2025-06-15T10:00:00Z"/></accessInfo><metadata section="File"><item name="Notes">` + filePad + `</item></metadata><tags><tag>Documents</tag></tags></file>` + "\n"
	fileBeforePre := `<file fs="Data" fsid="2" path="/var/mobile/old_`
	fileBeforePost := `.dat" size="4096"><accessInfo><timestamp name="CreationTime" formattedTimestamp="2025-01-01T10:00:00Z"/><timestamp name="ModifyTime" formattedTimestamp="2025-02-01T10:00:00Z"/></accessInfo><metadata section="File"><item name="Notes">` + filePad + `</item></metadata><tags><tag>Old</tag></tags></file>` + "\n"

	var numBuf [24]byte
	for i := 0; i < numFiles; i++ {
		numStr := string(fmt.Appendf(numBuf[:0], "%d", i))
		if i%2 == 0 {
			_, _ = bw.WriteString(fileAfterPre)
			_, _ = bw.WriteString(numStr)
			_, _ = bw.WriteString(fileAfterPost)
		} else {
			_, _ = bw.WriteString(fileBeforePre)
			_, _ = bw.WriteString(numStr)
			_, _ = bw.WriteString(fileBeforePost)
		}
	}
	_, _ = bw.WriteString(`</taggedFiles><decodedData extractionId="0">`)

	modelAfterPre := `<model type="LogEntry" id="m`
	modelAfterMid := `"><field name="TimeStamp"><value formattedTimestamp="2025-06-15T12:00:00Z"/></field><field name="Application"><value>AuditApp</value></field><field name="Body"><value>Evento forense numero `
	modelAfterPost := `</value></field><field name="ExtraUnused"><value>` + modelPad + `</value></field></model>` + "\n"
	modelNeedle := `<model type="LogEntry" id="needle"><field name="TimeStamp"><value formattedTimestamp="2025-06-15T12:00:00Z"/></field><field name="Application"><value>NeedleApp</value></field><field name="Body"><value>AlvoUnicoRelampago998877</value></field><field name="ExtraUnused"><value>` + modelPad + `</value></field></model>` + "\n"
	modelBeforePre := `<model type="LogEntry" id="o`
	modelBeforeMid := `"><field name="TimeStamp"><value formattedTimestamp="2025-01-15T12:00:00Z"/></field><field name="Application"><value>OldApp</value></field><field name="Body"><value>Antigo `
	modelBeforePost := `</value></field><field name="ExtraUnused"><value>` + modelPad + `</value></field></model>` + "\n"

	for i := 0; i < numModels; i++ {
		if i == 250_000 {
			_, _ = bw.WriteString(modelNeedle)
			continue
		}
		numStr := string(fmt.Appendf(numBuf[:0], "%d", i))
		if i%2 == 0 {
			_, _ = bw.WriteString(modelAfterPre)
			_, _ = bw.WriteString(numStr)
			_, _ = bw.WriteString(modelAfterMid)
			_, _ = bw.WriteString(numStr)
			_, _ = bw.WriteString(modelAfterPost)
		} else {
			_, _ = bw.WriteString(modelBeforePre)
			_, _ = bw.WriteString(numStr)
			_, _ = bw.WriteString(modelBeforeMid)
			_, _ = bw.WriteString(numStr)
			_, _ = bw.WriteString(modelBeforePost)
		}
	}
	_, _ = bw.WriteString(`</decodedData></project>`)
	if err := bw.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	fi, err := os.Stat(xmlPath)
	if err != nil {
		t.Fatal(err)
	}
	xmlSize := fi.Size()
	t.Logf("Generated %.2f GB report.xml in %v", float64(xmlSize)/(1024*1024*1024), time.Since(genStart))
	if xmlSize < targetMin {
		t.Fatalf("expected >= 2 GB XML, got %d bytes", xmlSize)
	}

	// Monitor peak HeapInuse in background
	var peakHeap atomic.Uint64
	stopMon := make(chan struct{})
	monDone := make(chan struct{})
	go func() {
		defer close(monDone)
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		var ms runtime.MemStats
		for {
			select {
			case <-stopMon:
				return
			case <-ticker.C:
				runtime.ReadMemStats(&ms)
				for {
					cur := peakHeap.Load()
					if ms.HeapInuse <= cur || peakHeap.CompareAndSwap(cur, ms.HeapInuse) {
						break
					}
				}
			}
		}
	}()

	// Measure pure streaming parse + bulk insert phase separately so we get exact parse throughput!
	loc, _, _ := forensics.ParseTimezone("UTC")
	cutoffEpoch, cutoffUTC, _ := forensics.ParseCutoff("2025-06-01T00:00:00Z", loc)

	xmlFile, err := os.Open(xmlPath)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := store.NewWriter(dbPath)
	if err != nil {
		t.Fatal(err)
	}

	runtime.GC()
	parseStart := time.Now()
	parseRes, err := parser.ParseStream(context.Background(), xmlFile, writer, parser.Options{
		CutoffEpoch: cutoffEpoch,
		DefaultLoc:  loc,
		TotalBytes:  xmlSize,
	})
	parseDur := time.Since(parseStart)
	_ = xmlFile.Close()
	if err != nil {
		writer.Abort()
		t.Fatalf("ParseStream failed: %v", err)
	}

	throughputMBs := (float64(xmlSize) / (1024 * 1024)) / parseDur.Seconds()
	t.Logf("ParseStream finished in %v (%.1f MB/s) | files: %d/%d | models: %d/%d",
		parseDur, throughputMBs, parseRes.FilesKept, parseRes.TotalFilesSeen, parseRes.ModelsKept, parseRes.TotalModelsSeen)

	idxStart := time.Now()
	if err := writer.WriteExtractions(parseRes.Extractions); err != nil {
		writer.Abort()
		t.Fatal(err)
	}
	if err := writer.BuildIndexesAndFTS(context.Background()); err != nil {
		writer.Abort()
		t.Fatal(err)
	}
	meta := map[string]string{
		"schema_version":  "2",
		"engine_version":  "ufdr-engine 2.0.0",
		"cutoff_utc":      cutoffUTC,
		"timezone_offset": "UTC",
		"xml_filename":    "report.xml",
		"xml_sha256":      parseRes.XMLSHA256,
		"result_hash":     "stress",
	}
	_ = writer.WriteCaseMeta(meta)
	_ = writer.ComputeAndStoreInconsistencies(context.Background(), meta)
	if err := writer.Finalize(); err != nil {
		t.Fatal(err)
	}
	t.Logf("Index + FTS5 + Finalize finished in %v", time.Since(idxStart))

	close(stopMon)
	<-monDone
	peakParseMB := float64(peakHeap.Load()) / (1024 * 1024)
	t.Logf("Peak HeapInuse during parse+index: %.2f MB", peakParseMB)

	if parseRes.FilesKept != 250_000 || parseRes.ModelsKept != 250_000 {
		t.Fatalf("expected 250k files + 250k models retained, got files=%d models=%d", parseRes.FilesKept, parseRes.ModelsKept)
	}
	if peakParseMB >= 100.0 {
		t.Errorf("FAIL: peak HeapInuse during parse+index = %.2f MB (must be < 100 MB)", peakParseMB)
	}
	if throughputMBs < 80.0 {
		t.Errorf("FAIL: parse throughput = %.1f MB/s (must be >= 80 MB/s)", throughputMBs)
	}

	// Criterion 3: FTS5 MATCH query < 50 ms
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	ftsStart := time.Now()
	var hitID int64
	var hitTitle string
	if err := db.QueryRow(`SELECT a.id, a.title FROM artifacts a JOIN artifacts_fts f ON a.id = f.rowid WHERE artifacts_fts MATCH 'AlvoUnicoRelampago998877' LIMIT 1`).Scan(&hitID, &hitTitle); err != nil {
		t.Fatalf("FTS5 query failed: %v", err)
	}
	ftsDur := time.Since(ftsStart)
	_ = db.Close()
	t.Logf("FTS5 MATCH query hit id=%d title=%q in %v", hitID, hitTitle, ftsDur)
	if ftsDur >= 50*time.Millisecond {
		t.Errorf("FAIL: FTS5 query took %v (must be < 50 ms)", ftsDur)
	}

	// Criterion 4: Streaming ZIP export over 500k rows with peak RAM < 100 MB
	runtime.GC()
	var peakExportHeap atomic.Uint64
	stopExpMon := make(chan struct{})
	expMonDone := make(chan struct{})
	go func() {
		defer close(expMonDone)
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		var ms runtime.MemStats
		for {
			select {
			case <-stopExpMon:
				return
			case <-ticker.C:
				runtime.ReadMemStats(&ms)
				for {
					cur := peakExportHeap.Load()
					if ms.HeapInuse <= cur || peakExportHeap.CompareAndSwap(cur, ms.HeapInuse) {
						break
					}
				}
			}
		}
	}()

	expStart := time.Now()
	if err := export.Run(context.Background(), export.Options{
		DBPath:      dbPath,
		Format:      "zip",
		OutPath:     zipPath,
		HTMLMaxRows: 500,
	}); err != nil {
		t.Fatalf("ZIP export failed: %v", err)
	}
	close(stopExpMon)
	<-expMonDone
	peakExportMB := float64(peakExportHeap.Load()) / (1024 * 1024)
	zfi, _ := os.Stat(zipPath)
	t.Logf("Streaming ZIP export finished in %v (%.1f MB zip), peak HeapInuse = %.2f MB",
		time.Since(expStart), float64(zfi.Size())/(1024*1024), peakExportMB)
	if peakExportMB >= 100.0 {
		t.Errorf("FAIL: peak HeapInuse during ZIP export = %.2f MB (must be < 100 MB)", peakExportMB)
	}

	// Quick sanity that io.Discard works if needed
	_ = io.Discard
}
