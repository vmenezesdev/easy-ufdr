package export

import (
	"archive/zip"
	"bufio"
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

//go:embed report.html.tmpl
var reportHTMLTmpl string

// Options controls an export operation.
type Options struct {
	DBPath      string
	Format      string // "html" | "json" | "zip"
	OutPath     string
	HTMLMaxRows int
}

// Run exports the given .ufdr.db file atomically to OutPath.
func Run(ctx context.Context, opts Options) error {
	if opts.HTMLMaxRows <= 0 {
		opts.HTMLMaxRows = 500
	}
	format := strings.ToLower(strings.TrimSpace(opts.Format))
	if format != "html" && format != "json" && format != "zip" {
		return fmt.Errorf("formato de exportação inválido: %q (use html, json ou zip)", opts.Format)
	}

	if _, err := os.Stat(opts.DBPath); err != nil {
		return fmt.Errorf("banco .ufdr.db não encontrado: %w", err)
	}

	// Open SQLite in read-only mode
	db, err := openReadOnly(opts.DBPath)
	if err != nil {
		return err
	}
	defer db.Close()

	if err := os.MkdirAll(filepath.Dir(opts.OutPath), 0o755); err != nil {
		return fmt.Errorf("erro ao criar diretório de saída: %w", err)
	}

	tmpPath := opts.OutPath + ".tmp"
	_ = os.Remove(tmpPath)
	f, err := os.Create(tmpPath)
	if err != nil {
		return fmt.Errorf("erro ao criar arquivo de exportação: %w", err)
	}

	var exportErr error
	switch format {
	case "json":
		bw := bufio.NewWriterSize(f, 256*1024)
		exportErr = ExportJSONToWriter(ctx, db, bw)
		if exportErr == nil {
			exportErr = bw.Flush()
		}
	case "html":
		bw := bufio.NewWriterSize(f, 256*1024)
		exportErr = ExportHTMLToWriter(ctx, db, bw, opts.HTMLMaxRows)
		if exportErr == nil {
			exportErr = bw.Flush()
		}
	case "zip":
		exportErr = ExportZIPToWriter(ctx, db, f, opts.HTMLMaxRows)
	}

	closeErr := f.Close()
	if exportErr != nil {
		_ = os.Remove(tmpPath)
		return exportErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}

	_ = os.Remove(opts.OutPath)
	if err := os.Rename(tmpPath, opts.OutPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("erro ao finalizar arquivo de exportação: %w", err)
	}
	return nil
}

func openReadOnly(dbPath string) (*sql.DB, error) {
	// Use URI-safe forward slashes with mode=ro
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		absPath = dbPath
	}
	uri := "file:" + filepath.ToSlash(absPath) + "?mode=ro&_pragma=query_only(1)"
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, fmt.Errorf("erro ao abrir SQLite somente leitura: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("erro ao acessar banco SQLite %s: %w", dbPath, err)
	}
	return db, nil
}

// =========================================================================
// Shared Metadata & Summary Helpers
// =========================================================================

type extractionExport struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Type         string          `json:"type"`
	DeviceName   string          `json:"device_name"`
	FullName     string          `json:"full_name"`
	IndexNum     string          `json:"index_num"`
	Section      string          `json:"section"`
	Integrity    string          `json:"integrity"`
	MetadataJSON json.RawMessage `json:"metadata"`
}

type inconsistencyExport struct {
	ID             string          `json:"id"`
	Category       string          `json:"category"`
	Severity       string          `json:"severity"`
	SeverityRank   int             `json:"severity_rank"`
	Summary        string          `json:"summary"`
	Description    string          `json:"description"`
	TotalCount     int64           `json:"total_count"`
	SampleEvidence json.RawMessage `json:"sample_evidence"`
}

type imageExport struct {
	ID           int64  `json:"id"`
	ExtractionID string `json:"extraction_id"`
	ImageKey     string `json:"image_key"`
	Path         string `json:"path"`
	SizeBytes    *int64 `json:"size_bytes,omitempty"`
	SizeRaw      string `json:"size_raw"`
	SizeDisplay  string `json:"-"`
	ImageType    string `json:"image_type"`
	SHA256       string `json:"sha256"`
}

type fileExport struct {
	ID                     int64  `json:"id"`
	ExtractionID           string `json:"extraction_id"`
	FS                     string `json:"fs"`
	FSID                   string `json:"fsid"`
	Tag                    string `json:"tag"`
	FileName               string `json:"file_name"`
	PhysicalPath           string `json:"physical_path"`
	LogicalPath            string `json:"logical_path"`
	SizeBytes              int64  `json:"size_bytes"`
	MD5                    string `json:"md5"`
	CreatedEpoch           *int64 `json:"created_epoch,omitempty"`
	CreatedUTC             string `json:"created_utc"`
	ModifiedEpoch          *int64 `json:"modified_epoch,omitempty"`
	ModifiedUTC            string `json:"modified_utc"`
	IsAfterCutoff          bool   `json:"is_after_cutoff"`
	IsTimestampManipulated bool   `json:"is_timestamp_manipulated"`
	ImportantDBDesc        string `json:"important_db_desc,omitempty"`
}

type artifactExport struct {
	ID                int64           `json:"id"`
	XMLID             string          `json:"xml_id"`
	ModelType         string          `json:"model_type"`
	ExtractionID      string          `json:"extraction_id"`
	Source            string          `json:"source"`
	DeletedState      string          `json:"deleted_state"`
	TimestampEpoch    *int64          `json:"timestamp_epoch,omitempty"`
	TimestampUTC      string          `json:"timestamp_utc"`
	HasValidTimestamp bool            `json:"has_valid_timestamp"`
	IsAfterCutoff     bool            `json:"is_after_cutoff"`
	Title             string          `json:"title"`
	Subtitle          string          `json:"subtitle"`
	Payload           json.RawMessage `json:"payload"`
}

func loadCaseMeta(ctx context.Context, db *sql.DB) (map[string]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT key, value FROM case_meta`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, rows.Err()
}

func loadExtractions(ctx context.Context, db *sql.DB) ([]extractionExport, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, name, type, device_name, full_name, index_num, section, integrity, metadata_json FROM extractions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]extractionExport, 0)
	for rows.Next() {
		var e extractionExport
		var mj string
		if err := rows.Scan(&e.ID, &e.Name, &e.Type, &e.DeviceName, &e.FullName, &e.IndexNum, &e.Section, &e.Integrity, &mj); err != nil {
			return nil, err
		}
		if strings.TrimSpace(mj) == "" {
			mj = "{}"
		}
		e.MetadataJSON = json.RawMessage(mj)
		out = append(out, e)
	}
	return out, rows.Err()
}

func loadInconsistencies(ctx context.Context, db *sql.DB) ([]inconsistencyExport, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, category, severity, severity_rank, summary, description, total_count, sample_evidence_json FROM inconsistencies ORDER BY severity_rank ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]inconsistencyExport, 0)
	for rows.Next() {
		var inc inconsistencyExport
		var sj string
		if err := rows.Scan(&inc.ID, &inc.Category, &inc.Severity, &inc.SeverityRank, &inc.Summary, &inc.Description, &inc.TotalCount, &sj); err != nil {
			return nil, err
		}
		if strings.TrimSpace(sj) == "" {
			sj = "[]"
		}
		inc.SampleEvidence = json.RawMessage(sj)
		out = append(out, inc)
	}
	return out, rows.Err()
}

func loadImages(ctx context.Context, db *sql.DB) ([]imageExport, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, extraction_id, image_key, path, size_bytes, size_raw, image_type, sha256 FROM images ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]imageExport, 0)
	for rows.Next() {
		var img imageExport
		var sz sql.NullInt64
		if err := rows.Scan(&img.ID, &img.ExtractionID, &img.ImageKey, &img.Path, &sz, &img.SizeRaw, &img.ImageType, &img.SHA256); err != nil {
			return nil, err
		}
		if sz.Valid {
			v := sz.Int64
			img.SizeBytes = &v
			img.SizeDisplay = formatBytes(v)
		} else {
			img.SizeDisplay = img.SizeRaw
		}
		out = append(out, img)
	}
	return out, rows.Err()
}

// =========================================================================
// Streaming JSON Export (O(1) RAM via SQL Cursors)
// =========================================================================

// ExportJSONToWriter streams the entire .ufdr.db contents as valid JSON with O(1) RAM.
func ExportJSONToWriter(ctx context.Context, db *sql.DB, w io.Writer) error {
	meta, err := loadCaseMeta(ctx, db)
	if err != nil {
		return err
	}
	extractions, err := loadExtractions(ctx, db)
	if err != nil {
		return err
	}
	inconsistencies, err := loadInconsistencies(ctx, db)
	if err != nil {
		return err
	}
	images, err := loadImages(ctx, db)
	if err != nil {
		return err
	}

	modelCounts, totalArtifacts, err := loadModelCounts(ctx, db)
	if err != nil {
		return err
	}
	fileTagCounts, err := loadFileTagCounts(ctx, db)
	if err != nil {
		return err
	}
	var filesAfterCutoff, manipFiles, importantDBs int64
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM files WHERE is_after_cutoff = 1`).Scan(&filesAfterCutoff)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM files WHERE is_timestamp_manipulated = 1`).Scan(&manipFiles)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM files WHERE important_db_desc != ''`).Scan(&importantDBs)

	writeStr := func(s string) error {
		_, err := io.WriteString(w, s)
		return err
	}
	writeJSON := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	}

	if err := writeStr(`{"meta":`); err != nil {
		return err
	}
	if err := writeJSON(meta); err != nil {
		return err
	}

	if err := writeStr(`,"summary":`); err != nil {
		return err
	}
	summary := map[string]any{
		"total_artifacts":     totalArtifacts,
		"model_counts":        modelCounts,
		"file_tag_counts":     fileTagCounts,
		"files_after_cutoff":  filesAfterCutoff,
		"manipulated_files":   manipFiles,
		"important_databases": importantDBs,
	}
	if err := writeJSON(summary); err != nil {
		return err
	}

	if err := writeStr(`,"extractions":`); err != nil {
		return err
	}
	if err := writeJSON(extractions); err != nil {
		return err
	}

	if err := writeStr(`,"inconsistencies":`); err != nil {
		return err
	}
	if err := writeJSON(inconsistencies); err != nil {
		return err
	}

	if err := writeStr(`,"images":`); err != nil {
		return err
	}
	if err := writeJSON(images); err != nil {
		return err
	}

	// Stream important_databases
	if err := writeStr(`,"important_databases":[`); err != nil {
		return err
	}
	if err := streamFilesJSON(ctx, db, w, `SELECT id, extraction_id, fs, fsid, tag, file_name, physical_path, logical_path, size_bytes, md5, created_epoch, created_utc, modified_epoch, modified_utc, is_after_cutoff, is_timestamp_manipulated, important_db_desc FROM files WHERE important_db_desc != '' ORDER BY modified_epoch DESC`); err != nil {
		return err
	}
	if err := writeStr(`]`); err != nil {
		return err
	}

	// Stream all retained files
	if err := writeStr(`,"files":[`); err != nil {
		return err
	}
	if err := streamFilesJSON(ctx, db, w, `SELECT id, extraction_id, fs, fsid, tag, file_name, physical_path, logical_path, size_bytes, md5, created_epoch, created_utc, modified_epoch, modified_utc, is_after_cutoff, is_timestamp_manipulated, important_db_desc FROM files ORDER BY id ASC`); err != nil {
		return err
	}
	if err := writeStr(`]`); err != nil {
		return err
	}

	// Stream all artifacts grouped by model_type (uses idx_artifacts_type_ts)
	if err := writeStr(`,"artifacts":{`); err != nil {
		return err
	}
	if err := streamArtifactsByModelJSON(ctx, db, w); err != nil {
		return err
	}
	if err := writeStr(`}}`); err != nil {
		return err
	}
	return nil
}

func streamFilesJSON(ctx context.Context, db *sql.DB, w io.Writer, query string) error {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()

	first := true
	var check int64
	for rows.Next() {
		check++
		if check&0x3FF == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		var fe fileExport
		var crEp, modEp sql.NullInt64
		var isAfter, isManip int
		if err := rows.Scan(
			&fe.ID, &fe.ExtractionID, &fe.FS, &fe.FSID, &fe.Tag,
			&fe.FileName, &fe.PhysicalPath, &fe.LogicalPath, &fe.SizeBytes, &fe.MD5,
			&crEp, &fe.CreatedUTC, &modEp, &fe.ModifiedUTC,
			&isAfter, &isManip, &fe.ImportantDBDesc,
		); err != nil {
			return err
		}
		if crEp.Valid {
			v := crEp.Int64
			fe.CreatedEpoch = &v
		}
		if modEp.Valid {
			v := modEp.Int64
			fe.ModifiedEpoch = &v
		}
		fe.IsAfterCutoff = isAfter != 0
		fe.IsTimestampManipulated = isManip != 0

		if !first {
			if _, err := w.Write([]byte{','}); err != nil {
				return err
			}
		}
		first = false
		b, err := json.Marshal(fe)
		if err != nil {
			return err
		}
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	return rows.Err()
}

func streamArtifactsByModelJSON(ctx context.Context, db *sql.DB, w io.Writer) error {
	rows, err := db.QueryContext(ctx, `SELECT id, xml_id, model_type, extraction_id, source, deleted_state, timestamp_epoch, timestamp_utc, has_valid_timestamp, is_after_cutoff, title, subtitle, payload_json FROM artifacts ORDER BY model_type ASC, timestamp_epoch DESC`)
	if err != nil {
		return err
	}
	defer rows.Close()

	var currentType string
	firstGroup := true
	firstInGroup := true
	var check int64

	for rows.Next() {
		check++
		if check&0x3FF == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		var ae artifactExport
		var tsEp sql.NullInt64
		var hasValid, isAfter int
		var payloadStr string
		if err := rows.Scan(
			&ae.ID, &ae.XMLID, &ae.ModelType, &ae.ExtractionID, &ae.Source, &ae.DeletedState,
			&tsEp, &ae.TimestampUTC, &hasValid, &isAfter, &ae.Title, &ae.Subtitle, &payloadStr,
		); err != nil {
			return err
		}
		if tsEp.Valid {
			v := tsEp.Int64
			ae.TimestampEpoch = &v
		}
		ae.HasValidTimestamp = hasValid != 0
		ae.IsAfterCutoff = isAfter != 0
		if strings.TrimSpace(payloadStr) == "" {
			payloadStr = "{}"
		}
		ae.Payload = json.RawMessage(payloadStr)

		if ae.ModelType != currentType {
			if !firstGroup {
				if _, err := io.WriteString(w, `],`); err != nil {
					return err
				}
			}
			keyBytes, _ := json.Marshal(ae.ModelType)
			if _, err := w.Write(keyBytes); err != nil {
				return err
			}
			if _, err := io.WriteString(w, `:[`); err != nil {
				return err
			}
			currentType = ae.ModelType
			firstGroup = false
			firstInGroup = true
		}

		if !firstInGroup {
			if _, err := w.Write([]byte{','}); err != nil {
				return err
			}
		}
		firstInGroup = false
		b, err := json.Marshal(ae)
		if err != nil {
			return err
		}
		if _, err := w.Write(b); err != nil {
			return err
		}
	}

	if !firstGroup {
		if _, err := w.Write([]byte{']'}); err != nil {
			return err
		}
	}
	return rows.Err()
}

func loadModelCounts(ctx context.Context, db *sql.DB) (map[string]int64, int64, error) {
	rows, err := db.QueryContext(ctx, `SELECT model_type, COUNT(*) FROM artifacts GROUP BY model_type ORDER BY model_type`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	m := make(map[string]int64)
	var total int64
	for rows.Next() {
		var mt string
		var c int64
		if err := rows.Scan(&mt, &c); err != nil {
			return nil, 0, err
		}
		m[mt] = c
		total += c
	}
	return m, total, rows.Err()
}

func loadFileTagCounts(ctx context.Context, db *sql.DB) (map[string]int64, error) {
	rows, err := db.QueryContext(ctx, `SELECT tag, COUNT(*) FROM files WHERE is_after_cutoff = 1 GROUP BY tag ORDER BY COUNT(*) DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := make(map[string]int64)
	for rows.Next() {
		var tag string
		var c int64
		if err := rows.Scan(&tag, &c); err != nil {
			return nil, err
		}
		m[tag] = c
	}
	return m, rows.Err()
}

// =========================================================================
// Self-Contained HTML Export (Capped Samples + Explicit Truncation Notices)
// =========================================================================

type modelCountRow struct {
	ModelType string
	Count     int64
}

type htmlArtifactRow struct {
	TimestampUTC string
	Source       string
	Title        string
	Subtitle     string
	DeletedState string
}

type htmlArtifactSection struct {
	ModelType  string
	TotalCount int64
	Rows       []htmlArtifactRow
}

type htmlReportData struct {
	EngineVersion        string
	SchemaVersion        string
	CaseLabel            string
	ClientName           string
	XMLFilename          string
	CutoffUTC            string
	TimezoneOffset       string
	AnalysisTimestampUTC string
	AllTimestampsMode    string
	ExaminerName         string
	CaseNumber           string
	CaseName             string
	CaseLocation         string
	EvidenceNumber       string
	ProjectName          string
	ReportVersion        string
	MalwareScanPerformed string
	XMLSHA256            string
	ContainerSHA256      string
	ChecksumStatus       string
	ChecksumExpected     string
	ContainerModTimeUTC  string
	ChecksumModTimeUTC   string
	ResultHash           string
	TotalFilesSeen       string

	InconsistenciesCount  int
	ManipulatedFilesCount int64
	FilesAfterCutoffCount int64
	TotalFilesRetained    int64
	ImportantDBsCount     int64
	TotalArtifactsCount   int64
	HTMLMaxRows           int

	Extractions      []extractionExport
	Inconsistencies  []inconsistencyExport
	ImportantDBs     []fileExport
	Files            []fileExport
	ModelSummary     []modelCountRow
	ArtifactSections []htmlArtifactSection
	Images           []imageExport
}

var htmlTmpl = template.Must(template.New("report.html.tmpl").Funcs(template.FuncMap{
	"orDash": func(s string) string {
		if strings.TrimSpace(s) == "" {
			return "—"
		}
		return s
	},
	"formatBytes": formatBytes,
	"int64": func(n int) int64 {
		return int64(n)
	},
}).Parse(reportHTMLTmpl))

// ExportHTMLToWriter renders the self-contained HTML report with capped row samples.
func ExportHTMLToWriter(ctx context.Context, db *sql.DB, w io.Writer, maxRows int) error {
	if maxRows <= 0 {
		maxRows = 500
	}
	meta, err := loadCaseMeta(ctx, db)
	if err != nil {
		return err
	}
	extractions, err := loadExtractions(ctx, db)
	if err != nil {
		return err
	}
	inconsistencies, err := loadInconsistencies(ctx, db)
	if err != nil {
		return err
	}
	images, err := loadImages(ctx, db)
	if err != nil {
		return err
	}

	var manipCount, afterCount, totalRetainedFiles, importantDBsCount int64
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM files WHERE is_timestamp_manipulated = 1`).Scan(&manipCount)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM files WHERE is_after_cutoff = 1`).Scan(&afterCount)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM files`).Scan(&totalRetainedFiles)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM files WHERE important_db_desc != ''`).Scan(&importantDBsCount)

	importantDBs, err := loadFilesCapped(ctx, db, `SELECT id, extraction_id, fs, fsid, tag, file_name, physical_path, logical_path, size_bytes, md5, created_epoch, created_utc, modified_epoch, modified_utc, is_after_cutoff, is_timestamp_manipulated, important_db_desc FROM files WHERE important_db_desc != '' ORDER BY modified_epoch DESC LIMIT ?`, maxRows)
	if err != nil {
		return err
	}
	filesSample, err := loadFilesCapped(ctx, db, `SELECT id, extraction_id, fs, fsid, tag, file_name, physical_path, logical_path, size_bytes, md5, created_epoch, created_utc, modified_epoch, modified_utc, is_after_cutoff, is_timestamp_manipulated, important_db_desc FROM files ORDER BY is_timestamp_manipulated DESC, modified_epoch DESC LIMIT ?`, maxRows)
	if err != nil {
		return err
	}

	// Load model counts sorted descending by count
	mRows, err := db.QueryContext(ctx, `SELECT model_type, COUNT(*) FROM artifacts GROUP BY model_type ORDER BY COUNT(*) DESC, model_type ASC`)
	if err != nil {
		return err
	}
	var modelSummary []modelCountRow
	var totalArtifacts int64
	for mRows.Next() {
		var mc modelCountRow
		if err := mRows.Scan(&mc.ModelType, &mc.Count); err != nil {
			_ = mRows.Close()
			return err
		}
		modelSummary = append(modelSummary, mc)
		totalArtifacts += mc.Count
	}
	_ = mRows.Close()

	// Load capped artifact samples per model_type
	sections := make([]htmlArtifactSection, 0, len(modelSummary))
	for _, mc := range modelSummary {
		if err := ctx.Err(); err != nil {
			return err
		}
		aRows, err := db.QueryContext(ctx, `SELECT timestamp_utc, source, title, subtitle, deleted_state FROM artifacts WHERE model_type = ? ORDER BY timestamp_epoch DESC LIMIT ?`, mc.ModelType, maxRows)
		if err != nil {
			return err
		}
		sec := htmlArtifactSection{
			ModelType:  mc.ModelType,
			TotalCount: mc.Count,
			Rows:       make([]htmlArtifactRow, 0, minInt(int(mc.Count), maxRows)),
		}
		for aRows.Next() {
			var ar htmlArtifactRow
			if err := aRows.Scan(&ar.TimestampUTC, &ar.Source, &ar.Title, &ar.Subtitle, &ar.DeletedState); err != nil {
				_ = aRows.Close()
				return err
			}
			sec.Rows = append(sec.Rows, ar)
		}
		_ = aRows.Close()
		sections = append(sections, sec)
	}

	data := htmlReportData{
		EngineVersion:         meta["engine_version"],
		SchemaVersion:         meta["schema_version"],
		CaseLabel:             meta["case_label"],
		ClientName:            meta["client_name"],
		XMLFilename:           meta["xml_filename"],
		CutoffUTC:             meta["cutoff_utc"],
		TimezoneOffset:        meta["timezone_offset"],
		AnalysisTimestampUTC:  meta["analysis_timestamp_utc"],
		AllTimestampsMode:     meta["all_timestamps_mode"],
		ExaminerName:          meta["examiner_name"],
		CaseNumber:            meta["case_number"],
		CaseName:              meta["case_name"],
		CaseLocation:          meta["case_location"],
		EvidenceNumber:        meta["evidence_number"],
		ProjectName:           meta["project_name"],
		ReportVersion:         meta["report_version"],
		MalwareScanPerformed:  meta["malware_scan_performed"],
		XMLSHA256:             meta["xml_sha256"],
		ContainerSHA256:       meta["container_sha256"],
		ChecksumStatus:        meta["checksum_status"],
		ChecksumExpected:      meta["checksum_expected"],
		ContainerModTimeUTC:   meta["container_mod_time_utc"],
		ChecksumModTimeUTC:    meta["checksum_mod_time_utc"],
		ResultHash:            meta["result_hash"],
		TotalFilesSeen:        meta["total_files_seen"],
		InconsistenciesCount:  len(inconsistencies),
		ManipulatedFilesCount: manipCount,
		FilesAfterCutoffCount: afterCount,
		TotalFilesRetained:    totalRetainedFiles,
		ImportantDBsCount:     importantDBsCount,
		TotalArtifactsCount:   totalArtifacts,
		HTMLMaxRows:           maxRows,
		Extractions:           extractions,
		Inconsistencies:       inconsistencies,
		ImportantDBs:          importantDBs,
		Files:                 filesSample,
		ModelSummary:          modelSummary,
		ArtifactSections:      sections,
		Images:                images,
	}

	return htmlTmpl.Execute(w, data)
}

func loadFilesCapped(ctx context.Context, db *sql.DB, query string, limit int) ([]fileExport, error) {
	rows, err := db.QueryContext(ctx, query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]fileExport, 0)
	for rows.Next() {
		var fe fileExport
		var crEp, modEp sql.NullInt64
		var isAfter, isManip int
		if err := rows.Scan(
			&fe.ID, &fe.ExtractionID, &fe.FS, &fe.FSID, &fe.Tag,
			&fe.FileName, &fe.PhysicalPath, &fe.LogicalPath, &fe.SizeBytes, &fe.MD5,
			&crEp, &fe.CreatedUTC, &modEp, &fe.ModifiedUTC,
			&isAfter, &isManip, &fe.ImportantDBDesc,
		); err != nil {
			return nil, err
		}
		if crEp.Valid {
			v := crEp.Int64
			fe.CreatedEpoch = &v
		}
		if modEp.Valid {
			v := modEp.Int64
			fe.ModifiedEpoch = &v
		}
		fe.IsAfterCutoff = isAfter != 0
		fe.IsTimestampManipulated = isManip != 0
		out = append(out, fe)
	}
	return out, rows.Err()
}

// =========================================================================
// Streaming ZIP Export (relatorio.html + dados.json + hashes.txt, O(1) RAM)
// =========================================================================

// ExportZIPToWriter creates a ZIP archive streaming relatorio.html, dados.json, and hashes.txt directly.
func ExportZIPToWriter(ctx context.Context, db *sql.DB, w io.Writer, maxRows int) error {
	zw := zip.NewWriter(w)

	// 1. relatorio.html
	htmlEntry, err := zw.Create("relatorio.html")
	if err != nil {
		_ = zw.Close()
		return err
	}
	htmlBW := bufio.NewWriterSize(htmlEntry, 128*1024)
	if err := ExportHTMLToWriter(ctx, db, htmlBW, maxRows); err != nil {
		_ = zw.Close()
		return err
	}
	if err := htmlBW.Flush(); err != nil {
		_ = zw.Close()
		return err
	}

	// 2. dados.json (streamed directly into zip.Writer with O(1) RAM!)
	jsonEntry, err := zw.Create("dados.json")
	if err != nil {
		_ = zw.Close()
		return err
	}
	jsonBW := bufio.NewWriterSize(jsonEntry, 256*1024)
	if err := ExportJSONToWriter(ctx, db, jsonBW); err != nil {
		_ = zw.Close()
		return err
	}
	if err := jsonBW.Flush(); err != nil {
		_ = zw.Close()
		return err
	}

	// 3. hashes.txt
	meta, err := loadCaseMeta(ctx, db)
	if err != nil {
		_ = zw.Close()
		return err
	}
	hashesEntry, err := zw.Create("hashes.txt")
	if err != nil {
		_ = zw.Close()
		return err
	}
	if _, err := io.WriteString(hashesEntry, formatHashesTxt(meta)); err != nil {
		_ = zw.Close()
		return err
	}

	return zw.Close()
}

func formatHashesTxt(meta map[string]string) string {
	var b strings.Builder
	b.WriteString("====================================================================\n")
	b.WriteString("RELATÓRIO DE INTEGRIDADE CRIPTOGRÁFICA (SHA-256) — EASYUFDR\n")
	b.WriteString("====================================================================\n\n")
	lines := [][2]string{
		{"Motor / Versão", meta["engine_version"]},
		{"Schema SQLite", meta["schema_version"]},
		{"Data/Hora Análise (UTC)", meta["analysis_timestamp_utc"]},
		{"Cliente / Parte", meta["client_name"]},
		{"Caso / Processo", meta["case_label"]},
		{"Arquivo XML", meta["xml_filename"]},
		{"Tamanho XML (bytes)", meta["xml_size_bytes"]},
		{"Data da Apreensão / Corte (UTC)", meta["cutoff_utc"]},
		{"Fuso Horário Informado", meta["timezone_offset"]},
		{"SHA-256 do report.xml", meta["xml_sha256"]},
		{"SHA-256 do pacote UFDR", meta["container_sha256"]},
		{"Modificação do pacote (UTC)", meta["container_mod_time_utc"]},
		{"Validação de checksum", meta["checksum_status"]},
		{"Checksum esperado", meta["checksum_expected"]},
		{"Modificação do checksum (UTC)", meta["checksum_mod_time_utc"]},
		{"Hash do resultado (SHA-256)", meta["result_hash"]},
	}
	for _, pair := range lines {
		val := strings.TrimSpace(pair[1])
		if val == "" {
			val = "N/A"
		}
		fmt.Fprintf(&b, "%-32s: %s\n", pair[0], val)
	}
	return b.String()
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
