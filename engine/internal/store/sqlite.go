package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"

	"ufdr-analyzer/engine/internal/forensics"
)

const (
	SchemaVersion = 2
	BatchSize     = 10000
)

// ExtractionRow maps to the extractions table.
type ExtractionRow struct {
	ID           string
	Name         string
	Type         string
	DeviceName   string
	FullName     string
	IndexNum     string
	Section      string
	Integrity    string
	MetadataJSON string
}

// ImageRow maps to the images table.
type ImageRow struct {
	ExtractionID string
	ImageKey     string
	Path         string
	SizeBytes    *int64
	SizeRaw      string
	ImageType    string
	SHA256       string
}

// FileRow maps to the files table.
type FileRow struct {
	ExtractionID           string
	FS                     string
	FSID                   string
	Tag                    string
	FileName               string
	PhysicalPath           string
	LogicalPath            string
	SizeBytes              int64
	MD5                    string
	CreatedEpoch           *int64
	CreatedUTC             string
	ModifiedEpoch          *int64
	ModifiedUTC            string
	IsAfterCutoff          bool
	IsTimestampManipulated bool
	ImportantDBDesc        string
}

// ArtifactRow maps to the artifacts table.
type ArtifactRow struct {
	XMLID             string
	ModelType         string
	ExtractionID      string
	Source            string
	DeletedState      string
	TimestampEpoch    *int64
	TimestampUTC      string
	HasValidTimestamp bool
	IsAfterCutoff     bool
	Title             string
	Subtitle          string
	SearchText        string
	PayloadJSON       string
}

// InconsistencyRow maps to the inconsistencies table.
type InconsistencyRow struct {
	ID                 string
	Category           string
	Severity           string
	SeverityRank       int
	Summary            string
	Description        string
	TotalCount         int64
	SampleEvidenceJSON string
}

// Writer streams forensic records into a temporary SQLite database with O(1) RAM.
type Writer struct {
	db           *sql.DB
	tmpPath      string
	finalPath    string
	tx           *sql.Tx
	fileStmt     *sql.Stmt
	artifactStmt *sql.Stmt
	batchCount   int
	closed       bool
}

const ddlTables = `
CREATE TABLE case_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE extractions (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL DEFAULT '',
    type          TEXT NOT NULL DEFAULT '',
    device_name   TEXT NOT NULL DEFAULT '',
    full_name     TEXT NOT NULL DEFAULT '',
    index_num     TEXT NOT NULL DEFAULT '',
    section       TEXT NOT NULL DEFAULT '',
    integrity     TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE images (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    extraction_id TEXT NOT NULL DEFAULT '',
    image_key     TEXT NOT NULL DEFAULT '',
    path          TEXT NOT NULL DEFAULT '',
    size_bytes    INTEGER,
    size_raw      TEXT NOT NULL DEFAULT '',
    image_type    TEXT NOT NULL DEFAULT '',
    sha256        TEXT NOT NULL DEFAULT ''
);

CREATE TABLE files (
    id                       INTEGER PRIMARY KEY AUTOINCREMENT,
    extraction_id            TEXT NOT NULL DEFAULT '',
    fs                       TEXT NOT NULL DEFAULT '',
    fsid                     TEXT NOT NULL DEFAULT '',
    tag                      TEXT NOT NULL DEFAULT 'Sem Tag',
    file_name                TEXT NOT NULL DEFAULT '',
    physical_path            TEXT NOT NULL DEFAULT '',
    logical_path             TEXT NOT NULL DEFAULT '',
    size_bytes               INTEGER NOT NULL DEFAULT 0,
    md5                      TEXT NOT NULL DEFAULT '',
    created_epoch            INTEGER,
    created_utc              TEXT NOT NULL DEFAULT '',
    modified_epoch           INTEGER,
    modified_utc             TEXT NOT NULL DEFAULT '',
    is_after_cutoff          INTEGER NOT NULL DEFAULT 0,
    is_timestamp_manipulated INTEGER NOT NULL DEFAULT 0,
    important_db_desc        TEXT NOT NULL DEFAULT ''
);

CREATE TABLE artifacts (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    xml_id              TEXT NOT NULL DEFAULT '',
    model_type          TEXT NOT NULL,
    extraction_id       TEXT NOT NULL DEFAULT '',
    source              TEXT NOT NULL DEFAULT '',
    deleted_state       TEXT NOT NULL DEFAULT '',
    timestamp_epoch     INTEGER,
    timestamp_utc       TEXT NOT NULL DEFAULT '',
    has_valid_timestamp INTEGER NOT NULL DEFAULT 0,
    is_after_cutoff     INTEGER NOT NULL DEFAULT 1,
    title               TEXT NOT NULL DEFAULT '',
    subtitle            TEXT NOT NULL DEFAULT '',
    search_text         TEXT NOT NULL DEFAULT '',
    payload_json        TEXT NOT NULL
);

CREATE TABLE inconsistencies (
    id                   TEXT PRIMARY KEY,
    category             TEXT NOT NULL,
    severity             TEXT NOT NULL,
    severity_rank        INTEGER NOT NULL,
    summary              TEXT NOT NULL,
    description          TEXT NOT NULL,
    total_count          INTEGER NOT NULL DEFAULT 0,
    sample_evidence_json TEXT NOT NULL DEFAULT '[]'
);
`

const ddlIndexesAndFTS = `
CREATE INDEX idx_files_after_tag    ON files(is_after_cutoff, tag, modified_epoch DESC);
CREATE INDEX idx_files_manipulated  ON files(is_timestamp_manipulated) WHERE is_timestamp_manipulated = 1;
CREATE INDEX idx_files_important_db ON files(important_db_desc) WHERE important_db_desc != '';
CREATE INDEX idx_files_name         ON files(file_name COLLATE NOCASE);

CREATE INDEX idx_artifacts_type_ts  ON artifacts(model_type, timestamp_epoch DESC);

CREATE VIRTUAL TABLE artifacts_fts USING fts5(
    model_type,
    source,
    title,
    subtitle,
    search_text,
    content='artifacts',
    content_rowid='id',
    tokenize='unicode61 remove_diacritics 2'
);

INSERT INTO artifacts_fts(rowid, model_type, source, title, subtitle, search_text)
SELECT id, model_type, source, title, subtitle, search_text FROM artifacts;
`

const insertFileSQL = `INSERT INTO files (
    extraction_id, fs, fsid, tag, file_name, physical_path, logical_path,
    size_bytes, md5, created_epoch, created_utc, modified_epoch, modified_utc,
    is_after_cutoff, is_timestamp_manipulated, important_db_desc
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

const insertArtifactSQL = `INSERT INTO artifacts (
    xml_id, model_type, extraction_id, source, deleted_state,
    timestamp_epoch, timestamp_utc, has_valid_timestamp, is_after_cutoff,
    title, subtitle, search_text, payload_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

// NewWriter creates a temporary SQLite database at <outPath>.tmp configured for fast O(1) RAM bulk loading.
func NewWriter(outPath string) (*Writer, error) {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return nil, fmt.Errorf("erro ao criar diretório de saída: %w", err)
	}
	tmpPath := outPath + ".tmp"
	_ = os.Remove(tmpPath)
	_ = os.Remove(tmpPath + "-journal")
	_ = os.Remove(tmpPath + "-wal")
	_ = os.Remove(tmpPath + "-shm")

	db, err := sql.Open("sqlite", tmpPath)
	if err != nil {
		return nil, fmt.Errorf("erro ao abrir SQLite temporário: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA page_size = 8192",
		"PRAGMA journal_mode = OFF",
		"PRAGMA synchronous = OFF",
		"PRAGMA temp_store = MEMORY",
		"PRAGMA cache_size = -32000",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			_ = os.Remove(tmpPath)
			return nil, fmt.Errorf("erro ao aplicar %s: %w", p, err)
		}
	}

	if _, err := db.Exec(ddlTables); err != nil {
		_ = db.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("erro ao criar schema SQLite: %w", err)
	}

	w := &Writer{
		db:        db,
		tmpPath:   tmpPath,
		finalPath: outPath,
	}
	if err := w.beginBatch(); err != nil {
		_ = db.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	return w, nil
}

func (w *Writer) beginBatch() error {
	tx, err := w.db.Begin()
	if err != nil {
		return err
	}
	fStmt, err := tx.Prepare(insertFileSQL)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	aStmt, err := tx.Prepare(insertArtifactSQL)
	if err != nil {
		_ = fStmt.Close()
		_ = tx.Rollback()
		return err
	}
	w.tx = tx
	w.fileStmt = fStmt
	w.artifactStmt = aStmt
	w.batchCount = 0
	return nil
}

// FlushBatch commits the active batch transaction and optionally starts a new one.
func (w *Writer) flushBatch(reopen bool) error {
	if w.tx == nil {
		if reopen {
			return w.beginBatch()
		}
		return nil
	}
	if w.fileStmt != nil {
		_ = w.fileStmt.Close()
		w.fileStmt = nil
	}
	if w.artifactStmt != nil {
		_ = w.artifactStmt.Close()
		w.artifactStmt = nil
	}
	err := w.tx.Commit()
	w.tx = nil
	w.batchCount = 0
	if err != nil {
		return err
	}
	if reopen {
		return w.beginBatch()
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullableInt64(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

// InsertFile adds a file row to the current batch.
func (w *Writer) InsertFile(r *FileRow) error {
	if w.tx == nil {
		if err := w.beginBatch(); err != nil {
			return err
		}
	}
	tag := r.Tag
	if strings.TrimSpace(tag) == "" {
		tag = "Sem Tag"
	}
	_, err := w.fileStmt.Exec(
		r.ExtractionID,
		r.FS,
		r.FSID,
		tag,
		r.FileName,
		r.PhysicalPath,
		r.LogicalPath,
		r.SizeBytes,
		r.MD5,
		nullableInt64(r.CreatedEpoch),
		r.CreatedUTC,
		nullableInt64(r.ModifiedEpoch),
		r.ModifiedUTC,
		boolToInt(r.IsAfterCutoff),
		boolToInt(r.IsTimestampManipulated),
		r.ImportantDBDesc,
	)
	if err != nil {
		return err
	}
	w.batchCount++
	if w.batchCount >= BatchSize {
		return w.flushBatch(true)
	}
	return nil
}

// InsertArtifact adds an artifact row to the current batch.
func (w *Writer) InsertArtifact(r *ArtifactRow) error {
	if w.tx == nil {
		if err := w.beginBatch(); err != nil {
			return err
		}
	}
	_, err := w.artifactStmt.Exec(
		r.XMLID,
		r.ModelType,
		r.ExtractionID,
		r.Source,
		r.DeletedState,
		nullableInt64(r.TimestampEpoch),
		r.TimestampUTC,
		boolToInt(r.HasValidTimestamp),
		boolToInt(r.IsAfterCutoff),
		r.Title,
		r.Subtitle,
		r.SearchText,
		r.PayloadJSON,
	)
	if err != nil {
		return err
	}
	w.batchCount++
	if w.batchCount >= BatchSize {
		return w.flushBatch(true)
	}
	return nil
}

// InsertImage inserts an image record (flushing inside the active tx or directly).
func (w *Writer) InsertImage(r *ImageRow) error {
	const q = `INSERT INTO images (extraction_id, image_key, path, size_bytes, size_raw, image_type, sha256) VALUES (?, ?, ?, ?, ?, ?, ?)`
	if w.tx != nil {
		_, err := w.tx.Exec(q, r.ExtractionID, r.ImageKey, r.Path, nullableInt64(r.SizeBytes), r.SizeRaw, r.ImageType, r.SHA256)
		return err
	}
	_, err := w.db.Exec(q, r.ExtractionID, r.ImageKey, r.Path, nullableInt64(r.SizeBytes), r.SizeRaw, r.ImageType, r.SHA256)
	return err
}

// WriteExtractions inserts all extraction records.
func (w *Writer) WriteExtractions(rows []ExtractionRow) error {
	if err := w.flushBatch(false); err != nil {
		return err
	}
	tx, err := w.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT OR REPLACE INTO extractions (id, name, type, device_name, full_name, index_num, section, integrity, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	for _, r := range rows {
		metaJSON := r.MetadataJSON
		if strings.TrimSpace(metaJSON) == "" {
			metaJSON = "{}"
		}
		if _, err := stmt.Exec(r.ID, r.Name, r.Type, r.DeviceName, r.FullName, r.IndexNum, r.Section, r.Integrity, metaJSON); err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			return err
		}
	}
	_ = stmt.Close()
	return tx.Commit()
}

// WriteCaseMeta writes all key-value pairs into case_meta.
func (w *Writer) WriteCaseMeta(meta map[string]string) error {
	if err := w.flushBatch(false); err != nil {
		return err
	}
	tx, err := w.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT OR REPLACE INTO case_meta (key, value) VALUES (?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	for k, v := range meta {
		if _, err := stmt.Exec(k, v); err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			return err
		}
	}
	_ = stmt.Close()
	return tx.Commit()
}

// BuildIndexesAndFTS builds all deferred secondary indexes and populates artifacts_fts in one bulk INSERT.
func (w *Writer) BuildIndexesAndFTS(ctx context.Context) error {
	if err := w.flushBatch(false); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := w.db.ExecContext(ctx, ddlIndexesAndFTS); err != nil {
		return fmt.Errorf("erro ao construir índices e FTS5: %w", err)
	}
	return nil
}

// StatsSummary holds aggregate counts needed for result_hash and inconsistencies.
type StatsSummary struct {
	ModelCounts      map[string]int64
	FilesAfterCutoff int64
	ManipulatedFiles int64
}

// QueryStats computes aggregate counts via SQL.
func (w *Writer) QueryStats(ctx context.Context) (*StatsSummary, error) {
	if err := w.flushBatch(false); err != nil {
		return nil, err
	}
	s := &StatsSummary{
		ModelCounts: make(map[string]int64),
	}

	rows, err := w.db.QueryContext(ctx, `SELECT model_type, COUNT(*) FROM artifacts GROUP BY model_type`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var mt string
		var cnt int64
		if err := rows.Scan(&mt, &cnt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		s.ModelCounts[mt] = cnt
	}
	_ = rows.Close()

	if err := w.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM files WHERE is_after_cutoff = 1`).Scan(&s.FilesAfterCutoff); err != nil {
		return nil, err
	}
	if err := w.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM files WHERE is_timestamp_manipulated = 1`).Scan(&s.ManipulatedFiles); err != nil {
		return nil, err
	}
	return s, nil
}

type fileEvidence struct {
	FileName     string `json:"file_name"`
	LogicalPath  string `json:"logical_path"`
	PhysicalPath string `json:"physical_path"`
	Tag          string `json:"tag"`
	SizeBytes    int64  `json:"size_bytes"`
	CreatedUTC   string `json:"created_utc"`
	ModifiedUTC  string `json:"modified_utc"`
}

type metadataAlertEvidence struct {
	Code    string `json:"code"`
	Detail  string `json:"detail"`
	Source  string `json:"source,omitempty"`
	Current string `json:"current,omitempty"`
}

// ComputeAndStoreInconsistencies evaluates the 3 forensic inconsistency rules via SQL and writes them to inconsistencies.
func (w *Writer) ComputeAndStoreInconsistencies(ctx context.Context, meta map[string]string) error {
	if err := w.flushBatch(false); err != nil {
		return err
	}

	var list []InconsistencyRow

	// 1. MODIFY_TIME_MANIPULATION (critical, rank 0)
	var manipCount int64
	if err := w.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM files WHERE is_timestamp_manipulated = 1`).Scan(&manipCount); err != nil {
		return err
	}
	if manipCount > 0 {
		sample, err := w.queryFileEvidence(ctx, `SELECT file_name, logical_path, physical_path, tag, size_bytes, created_utc, modified_utc FROM files WHERE is_timestamp_manipulated = 1 ORDER BY modified_epoch DESC LIMIT 50`)
		if err != nil {
			return err
		}
		sampleJSON, _ := json.Marshal(sample)
		list = append(list, InconsistencyRow{
			ID:                 "inc-modify-time-manipulation",
			Category:           forensics.CategoryModifyTimeManipulation,
			Severity:           forensics.SeverityCritical,
			SeverityRank:       forensics.RankCritical,
			Summary:            fmt.Sprintf("%d arquivo(s) com indício de manipulação temporal (Modificação < Criação)", manipCount),
			Description:        "Foram detectados arquivos cuja data de modificação (ModifyTime) é anterior à data de criação (CreationTime), indicando possível adulteração de timestamps, cópia anômala ou manipulação do relógio do sistema.",
			TotalCount:         manipCount,
			SampleEvidenceJSON: string(sampleJSON),
		})
	}

	// 2. FILES_AFTER_DATE (high, rank 1)
	var afterCount int64
	if err := w.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM files WHERE is_after_cutoff = 1`).Scan(&afterCount); err != nil {
		return err
	}
	if afterCount > 0 {
		sample, err := w.queryFileEvidence(ctx, `SELECT file_name, logical_path, physical_path, tag, size_bytes, created_utc, modified_utc FROM files WHERE is_after_cutoff = 1 ORDER BY modified_epoch DESC LIMIT 50`)
		if err != nil {
			return err
		}
		sampleJSON, _ := json.Marshal(sample)
		list = append(list, InconsistencyRow{
			ID:                 "inc-files-after-date",
			Category:           forensics.CategoryFilesAfterDate,
			Severity:           forensics.SeverityHigh,
			SeverityRank:       forensics.RankHigh,
			Summary:            fmt.Sprintf("%d arquivo(s) modificado(s) na data de corte ou após (%s)", afterCount, meta["cutoff_utc"]),
			Description:        "Foram encontrados arquivos no sistema de arquivos do dispositivo com ModifyTime igual ou posterior à data/hora de apreensão informada.",
			TotalCount:         afterCount,
			SampleEvidenceJSON: string(sampleJSON),
		})
	}

	// 3. METADATA_ALERT (high rank 1 if extraction integrity failure or checksum mismatch, else medium rank 2)
	var alerts []metadataAlertEvidence
	highSeverity := false

	examiner := strings.TrimSpace(meta["examiner_name"])
	if examiner == "" || strings.EqualFold(examiner, "N/A") {
		alerts = append(alerts, metadataAlertEvidence{
			Code:    "MISSING_EXAMINER",
			Detail:  "Nome do examinador ausente ou marcado como N/A nos metadados do caso.",
			Current: examiner,
		})
	}

	malwareScan := strings.TrimSpace(meta["malware_scan_performed"])
	if malwareScan != "" && !forensics.IsMalwareScanOK(malwareScan) {
		alerts = append(alerts, metadataAlertEvidence{
			Code:    "MALWARE_SCAN_NOT_PERFORMED",
			Detail:  fmt.Sprintf("Verificação de malware não realizada ou inválida (ScanPerformed=%q).", malwareScan),
			Current: malwareScan,
		})
	}

	// Check extraction integrity values
	extRows, err := w.db.QueryContext(ctx, `SELECT id, name, integrity FROM extractions WHERE integrity != ''`)
	if err != nil {
		return err
	}
	for extRows.Next() {
		var eid, ename, integ string
		if err := extRows.Scan(&eid, &ename, &integ); err != nil {
			_ = extRows.Close()
			return err
		}
		if !forensics.IsIntegrityOK(integ) {
			highSeverity = true
			src := ename
			if src == "" {
				src = eid
			}
			alerts = append(alerts, metadataAlertEvidence{
				Code:    "EXTRACTION_INTEGRITY_FAILURE",
				Detail:  fmt.Sprintf("Falha ou status não-conforme de integridade na extração %q (UFDIntegrity=%q).", src, integ),
				Source:  src,
				Current: integ,
			})
		}
	}
	_ = extRows.Close()

	if meta["checksum_status"] == "mismatch" {
		highSeverity = true
		alerts = append(alerts, metadataAlertEvidence{
			Code:    "CHECKSUM_MISMATCH",
			Detail:  fmt.Sprintf("Divergência de hash SHA-256 do container! Esperado: %s | Calculado: %s.", meta["checksum_expected"], meta["container_sha256"]),
			Current: meta["container_sha256"],
		})
	}

	if len(alerts) > 0 {
		sev := forensics.SeverityMedium
		rank := forensics.RankMedium
		if highSeverity {
			sev = forensics.SeverityHigh
			rank = forensics.RankHigh
		}
		sampleJSON, _ := json.Marshal(alerts)
		list = append(list, InconsistencyRow{
			ID:                 "inc-metadata-alert",
			Category:           forensics.CategoryMetadataAlert,
			Severity:           sev,
			SeverityRank:       rank,
			Summary:            fmt.Sprintf("%d alerta(s) de integridade e metadados periciais", len(alerts)),
			Description:        "Foram identificadas inconsistências nos metadados do relatório, integridade das extrações ou validação de checksum SHA-256.",
			TotalCount:         int64(len(alerts)),
			SampleEvidenceJSON: string(sampleJSON),
		})
	}

	if len(list) == 0 {
		return nil
	}

	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT OR REPLACE INTO inconsistencies (id, category, severity, severity_rank, summary, description, total_count, sample_evidence_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	for _, inc := range list {
		if _, err := stmt.Exec(inc.ID, inc.Category, inc.Severity, inc.SeverityRank, inc.Summary, inc.Description, inc.TotalCount, inc.SampleEvidenceJSON); err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			return err
		}
	}
	_ = stmt.Close()
	return tx.Commit()
}

func (w *Writer) queryFileEvidence(ctx context.Context, query string) ([]fileEvidence, error) {
	rows, err := w.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]fileEvidence, 0, 50)
	for rows.Next() {
		var e fileEvidence
		if err := rows.Scan(&e.FileName, &e.LogicalPath, &e.PhysicalPath, &e.Tag, &e.SizeBytes, &e.CreatedUTC, &e.ModifiedUTC); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Finalize switches journal_mode back to DELETE, optimizes, closes, and atomically renames <out>.tmp to <out>.
func (w *Writer) Finalize() error {
	if w.closed {
		return nil
	}
	if err := w.flushBatch(false); err != nil {
		w.Abort()
		return err
	}
	_, _ = w.db.Exec("PRAGMA journal_mode = DELETE")
	_, _ = w.db.Exec("PRAGMA optimize")
	err := w.db.Close()
	w.closed = true
	if err != nil {
		_ = os.Remove(w.tmpPath)
		return err
	}

	// On Windows, os.Rename may fail if destination exists; remove destination first if present.
	_ = os.Remove(w.finalPath)
	if err := os.Rename(w.tmpPath, w.finalPath); err != nil {
		_ = os.Remove(w.tmpPath)
		return fmt.Errorf("erro no rename atômico para %s: %w", w.finalPath, err)
	}
	return nil
}

// Abort rolls back any open transaction, closes the database, and deletes the temporary file.
func (w *Writer) Abort() {
	if w.closed {
		return
	}
	if w.fileStmt != nil {
		_ = w.fileStmt.Close()
		w.fileStmt = nil
	}
	if w.artifactStmt != nil {
		_ = w.artifactStmt.Close()
		w.artifactStmt = nil
	}
	if w.tx != nil {
		_ = w.tx.Rollback()
		w.tx = nil
	}
	if w.db != nil {
		_ = w.db.Close()
	}
	w.closed = true
	_ = os.Remove(w.tmpPath)
	_ = os.Remove(w.tmpPath + "-journal")
	_ = os.Remove(w.tmpPath + "-wal")
	_ = os.Remove(w.tmpPath + "-shm")
}
