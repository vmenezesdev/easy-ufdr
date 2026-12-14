package export

import (
	"archive/zip"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ufdr-analyzer/engine/internal/store"
)

func createSampleDB(t *testing.T) string {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "sample.ufdr.db")
	w, err := store.NewWriter(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	ep := int64(1748865600)
	for i := 0; i < 12; i++ {
		if err := w.InsertFile(&store.FileRow{
			FileName:               "msgstore.db",
			LogicalPath:            "/data/msgstore.db",
			Tag:                    "Databases",
			SizeBytes:              4096,
			ModifiedEpoch:          &ep,
			ModifiedUTC:            "2025-06-02T12:00:00Z",
			IsAfterCutoff:          true,
			IsTimestampManipulated: i == 0,
			ImportantDBDesc:        "Android: Banco de mensagens do WhatsApp",
		}); err != nil {
			t.Fatal(err)
		}
		if err := w.InsertArtifact(&store.ArtifactRow{
			XMLID:             "art-" + string(rune('a'+i)),
			ModelType:         "Call",
			Source:            "WhatsApp",
			TimestampEpoch:    &ep,
			TimestampUTC:      "2025-06-02T12:00:00Z",
			HasValidTimestamp: true,
			IsAfterCutoff:     true,
			Title:             "Incoming · Answered",
			Subtitle:          "Alice",
			SearchText:        "Alice WhatsApp",
			PayloadJSON:       `{"direction":"Incoming","duration":"00:01:00"}`,
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.InsertImage(&store.ImageRow{
		ImageKey:  "img-0",
		Path:      "dump.tar",
		SizeRaw:   "1024",
		ImageType: "TAR",
		SHA256:    "abc123",
	})
	_ = w.WriteExtractions([]store.ExtractionRow{{
		ID:           "0",
		Name:         "FFS",
		Type:         "FileSystem",
		DeviceName:   "Pixel 8",
		Integrity:    "Pass",
		MetadataJSON: `{"OS":"Android 14"}`,
	}})
	meta := map[string]string{
		"schema_version":         "2",
		"engine_version":         "ufdr-engine 2.0.0",
		"analysis_timestamp_utc": "2025-06-10T12:00:00Z",
		"cutoff_utc":             "2025-06-01T03:00:00Z",
		"timezone_offset":        "UTC-3",
		"client_name":            "Cliente Teste",
		"case_label":             "Caso Export",
		"xml_filename":           "report.xml",
		"xml_sha256":             strings.Repeat("a", 64),
		"container_sha256":       strings.Repeat("b", 64),
		"checksum_status":        "valid",
		"checksum_expected":      strings.Repeat("b", 64),
		"result_hash":            strings.Repeat("c", 64),
		"examiner_name":          "Perito X",
		"total_files_seen":       "12",
		"all_timestamps_mode":    "false",
	}
	_ = w.WriteCaseMeta(meta)
	if err := w.BuildIndexesAndFTS(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := w.ComputeAndStoreInconsistencies(context.Background(), meta); err != nil {
		t.Fatal(err)
	}
	if err := w.Finalize(); err != nil {
		t.Fatal(err)
	}
	return dbPath
}

func TestExportHTMLJSONAndZIP(t *testing.T) {
	dbPath := createSampleDB(t)
	outDir := t.TempDir()

	// 1. Export HTML with small maxRows=5 to test truncation alert
	htmlPath := filepath.Join(outDir, "relatorio.html")
	if err := Run(context.Background(), Options{
		DBPath:      dbPath,
		Format:      "html",
		OutPath:     htmlPath,
		HTMLMaxRows: 5,
	}); err != nil {
		t.Fatalf("HTML export failed: %v", err)
	}
	htmlBytes, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	htmlStr := string(htmlBytes)
	if !strings.Contains(htmlStr, "<!DOCTYPE html>") || !strings.Contains(htmlStr, "Caso Export") {
		t.Fatal("HTML missing header or case label")
	}
	if !strings.Contains(htmlStr, "Amostra truncada") {
		t.Fatal("HTML missing explicit truncation warning when total > htmlMaxRows")
	}

	// 2. Export JSON and parse back completely without loss
	jsonPath := filepath.Join(outDir, "dados.json")
	if err := Run(context.Background(), Options{
		DBPath:  dbPath,
		Format:  "json",
		OutPath: jsonPath,
	}); err != nil {
		t.Fatalf("JSON export failed: %v", err)
	}
	jsonBytes, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Meta            map[string]string           `json:"meta"`
		Extractions     []map[string]any            `json:"extractions"`
		Inconsistencies []map[string]any            `json:"inconsistencies"`
		Images          []map[string]any            `json:"images"`
		Files           []map[string]any            `json:"files"`
		Artifacts       map[string][]map[string]any `json:"artifacts"`
	}
	if err := json.Unmarshal(jsonBytes, &parsed); err != nil {
		t.Fatalf("exported JSON is not valid JSON: %v", err)
	}
	if parsed.Meta["case_label"] != "Caso Export" {
		t.Fatalf("meta mismatch: %+v", parsed.Meta)
	}
	if len(parsed.Files) != 12 {
		t.Fatalf("expected 12 files in JSON, got %d", len(parsed.Files))
	}
	if len(parsed.Artifacts["Call"]) != 12 {
		t.Fatalf("expected 12 Call artifacts in JSON, got %d", len(parsed.Artifacts["Call"]))
	}

	// 3. Export ZIP containing relatorio.html + dados.json + hashes.txt
	zipPath := filepath.Join(outDir, "pacote.zip")
	if err := Run(context.Background(), Options{
		DBPath:      dbPath,
		Format:      "zip",
		OutPath:     zipPath,
		HTMLMaxRows: 5,
	}); err != nil {
		t.Fatalf("ZIP export failed: %v", err)
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatalf("OpenReader zip failed: %v", err)
	}
	defer zr.Close()

	found := map[string]bool{}
	for _, f := range zr.File {
		found[f.Name] = true
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		if f.Name == "dados.json" {
			var check map[string]any
			if err := json.Unmarshal(data, &check); err != nil {
				t.Fatalf("dados.json inside zip invalid: %v", err)
			}
		}
		if f.Name == "hashes.txt" {
			if !strings.Contains(string(data), strings.Repeat("c", 64)) {
				t.Fatalf("hashes.txt missing result_hash: %s", string(data))
			}
		}
	}
	for _, req := range []string{"relatorio.html", "dados.json", "hashes.txt"} {
		if !found[req] {
			t.Fatalf("ZIP missing required entry %q", req)
		}
	}
}
