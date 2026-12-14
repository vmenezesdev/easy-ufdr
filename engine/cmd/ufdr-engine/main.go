package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"ufdr-analyzer/engine/internal/archive"
	"ufdr-analyzer/engine/internal/export"
	"ufdr-analyzer/engine/internal/forensics"
	"ufdr-analyzer/engine/internal/parser"
	"ufdr-analyzer/engine/internal/store"
)

const (
	EngineName    = "ufdr-engine"
	EngineVersion = "2.0.0"

	ExitOK        = 0
	ExitInternal  = 1
	ExitBadArgs   = 2
	ExitBadInput  = 3
	ExitCancelled = 4
)

type multiStringFlag []string

func (m *multiStringFlag) String() string {
	return fmt.Sprintf("%v", []string(*m))
}

func (m *multiStringFlag) Set(val string) error {
	*m = append(*m, val)
	return nil
}

type progressPayload struct {
	Stage      string `json:"stage"`
	Pct        int    `json:"pct"`
	BytesRead  int64  `json:"bytes_read"`
	BytesTotal int64  `json:"bytes_total"`
	FilesSeen  int64  `json:"files_seen"`
	FilesKept  int64  `json:"files_kept"`
	ModelsSeen int64  `json:"models_seen"`
	ModelsKept int64  `json:"models_kept"`
	ElapsedMs  int64  `json:"elapsed_ms"`
	Message    string `json:"message,omitempty"`
	DBPath     string `json:"db_path,omitempty"`
}

type errorPayload struct {
	Stage   string `json:"stage"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type progressEmitter struct {
	mu        sync.Mutex
	w         io.Writer
	start     time.Time
	lastEmit  time.Time
	lastStage string
}

func newProgressEmitter(w io.Writer) *progressEmitter {
	return &progressEmitter{
		w:     w,
		start: time.Now(),
	}
}

func (p *progressEmitter) Emit(ev progressPayload, force bool) {
	if p == nil || p.w == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if !force && ev.Stage == p.lastStage && now.Sub(p.lastEmit) < 100*time.Millisecond {
		return
	}
	ev.ElapsedMs = now.Sub(p.start).Milliseconds()
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	b = append(b, '\n')
	_, _ = p.w.Write(b)
	p.lastEmit = now
	p.lastStage = ev.Stage
}

func (p *progressEmitter) EmitError(code, msg string) {
	if p == nil || p.w == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b, err := json.Marshal(errorPayload{
		Stage:   "error",
		Code:    code,
		Message: msg,
	})
	if err != nil {
		return
	}
	b = append(b, '\n')
	_, _ = p.w.Write(b)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	os.Exit(runCLI(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		emitSimpleError(stderr, "INVALID_ARGS", "Subcomando obrigatório: inspect, analyze, export ou version")
		return ExitBadArgs
	}

	switch args[0] {
	case "version":
		return cmdVersion(stdout)
	case "inspect":
		return cmdInspect(args[1:], stdout, stderr)
	case "analyze":
		return cmdAnalyze(ctx, args[1:], stderr)
	case "export":
		return cmdExport(ctx, args[1:], stderr)
	default:
		emitSimpleError(stderr, "INVALID_ARGS", fmt.Sprintf("Subcomando desconhecido: %q", args[0]))
		return ExitBadArgs
	}
}

func emitSimpleError(stderr io.Writer, code, msg string) {
	em := newProgressEmitter(stderr)
	em.EmitError(code, msg)
}

func cmdVersion(stdout io.Writer) int {
	out := map[string]any{
		"engine":         EngineName,
		"version":        EngineVersion,
		"schema_version": store.SchemaVersion,
		"go":             runtime.Version(),
	}
	b, _ := json.Marshal(out)
	b = append(b, '\n')
	_, _ = stdout.Write(b)
	return ExitOK
}

func cmdInspect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var inputs multiStringFlag
	fs.Var(&inputs, "input", "Caminho de entrada (.ufdr, .zip, .z01..zNN, .xml, .sha256, .ufdr.db)")
	if err := fs.Parse(args); err != nil {
		emitSimpleError(stderr, "INVALID_ARGS", err.Error())
		return ExitBadArgs
	}
	// Accept extra positional args as inputs too
	for _, pos := range fs.Args() {
		inputs = append(inputs, pos)
	}
	if len(inputs) == 0 {
		emitSimpleError(stderr, "INVALID_ARGS", "Pelo menos um --input deve ser informado")
		return ExitBadArgs
	}

	res, err := archive.Inspect(inputs)
	if err != nil {
		emitSimpleError(stderr, "INSPECT_ERROR", err.Error())
		return ExitBadInput
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(res); err != nil {
		emitSimpleError(stderr, "INTERNAL_ERROR", err.Error())
		return ExitInternal
	}
	return ExitOK
}

// AnalyzeConfig holds parameters for the analyze command.
type AnalyzeConfig struct {
	Inputs        []string
	Entries       []string
	Cutoff        string
	TZ            string
	AllTimestamps bool
	ChecksumPath  string
	ClientName    string
	CaseLabel     string
	OutPath       string
}

func cmdAnalyze(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var inputs multiStringFlag
	var entries multiStringFlag
	var cfg AnalyzeConfig

	fs.Var(&inputs, "input", "Caminho(s) de entrada")
	fs.Var(&entries, "entry", "Segmento(s) de entrada dentro do ZIP/UFDR")
	fs.StringVar(&cfg.Cutoff, "cutoff", "", "Data/hora de corte")
	fs.StringVar(&cfg.TZ, "tz", "UTC-3", "Fuso horário padrão para datas sem offset")
	fs.BoolVar(&cfg.AllTimestamps, "all-timestamps", false, "Indexar todos os registros sem descartar anteriores ao corte")
	fs.StringVar(&cfg.ChecksumPath, "checksum", "", "Caminho para arquivo de checksum SHA-256")
	fs.StringVar(&cfg.ClientName, "client", "", "Nome do cliente")
	fs.StringVar(&cfg.CaseLabel, "case", "", "Nome do caso")
	fs.StringVar(&cfg.OutPath, "out", "", "Caminho de saída do banco .ufdr.db")

	if err := fs.Parse(args); err != nil {
		emitSimpleError(stderr, "INVALID_ARGS", err.Error())
		return ExitBadArgs
	}
	cfg.Inputs = inputs
	cfg.Entries = entries

	return RunAnalyze(ctx, cfg, stderr)
}

// RunAnalyze runs the complete streaming analysis pipeline and returns an exit code.
func RunAnalyze(ctx context.Context, cfg AnalyzeConfig, stderr io.Writer) int {
	em := newProgressEmitter(stderr)

	if len(cfg.Inputs) == 0 {
		em.EmitError("INVALID_ARGS", "Pelo menos um --input é obrigatório")
		return ExitBadArgs
	}
	if cfg.Cutoff == "" {
		em.EmitError("INVALID_ARGS", "--cutoff é obrigatório")
		return ExitBadArgs
	}
	if cfg.OutPath == "" {
		em.EmitError("INVALID_ARGS", "--out é obrigatório")
		return ExitBadArgs
	}

	loc, canonicalTZ, err := forensics.ParseTimezone(cfg.TZ)
	if err != nil {
		em.EmitError("INVALID_TZ", err.Error())
		return ExitBadArgs
	}
	cutoffEpoch, cutoffUTC, err := forensics.ParseCutoff(cfg.Cutoff, loc)
	if err != nil {
		em.EmitError("INVALID_CUTOFF", err.Error())
		return ExitBadArgs
	}

	em.Emit(progressPayload{
		Stage:   "open",
		Pct:     0,
		Message: "Abrindo container UFDR...",
	}, true)

	opened, err := archive.OpenXMLTarget(cfg.Inputs, cfg.Entries)
	if err != nil {
		code := classifyArchiveError(err)
		em.EmitError(code, err.Error())
		return ExitBadInput
	}
	defer opened.Close()

	// Container SHA-256 (for ZIP/UFDR containers; direct XML reuses in-flight xml_sha256 for single-pass speed)
	var containerSHA256 string
	parsePctStart := 0
	if opened.SourceType == "zip" {
		parsePctStart = 15
		em.Emit(progressPayload{
			Stage:      "hash_container",
			Pct:        1,
			BytesTotal: opened.SizeBytes,
			Message:    "Verificando SHA-256 do pacote...",
		}, true)
		containerSHA256, err = archive.HashFilesStreaming(ctx, opened.ContainerPaths, func(read, total int64) {
			pct := 1
			if total > 0 {
				pct = 1 + int((read*14)/total)
				if pct > 15 {
					pct = 15
				}
			}
			em.Emit(progressPayload{
				Stage:      "hash_container",
				Pct:        pct,
				BytesRead:  read,
				BytesTotal: total,
				Message:    "Verificando SHA-256 do pacote...",
			}, false)
		})
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				em.EmitError("CANCELLED", "Análise cancelada pelo usuário")
				return ExitCancelled
			}
			em.EmitError("IO_ERROR", err.Error())
			return ExitInternal
		}
	}

	// Open temporary SQLite database
	writer, err := store.NewWriter(cfg.OutPath)
	if err != nil {
		em.EmitError("SQLITE_ERROR", err.Error())
		return ExitInternal
	}
	aborted := true
	defer func() {
		if aborted {
			writer.Abort()
		}
	}()

	// Stream XML parse
	em.Emit(progressPayload{
		Stage:      "parse",
		Pct:        parsePctStart,
		BytesRead:  0,
		BytesTotal: opened.SizeBytes,
		Message:    fmt.Sprintf("Processando %s...", opened.Filename),
	}, true)

	parseSpan := 90 - parsePctStart
	parseRes, err := parser.ParseStream(ctx, opened.Reader, writer, parser.Options{
		CutoffEpoch:   cutoffEpoch,
		DefaultLoc:    loc,
		AllTimestamps: cfg.AllTimestamps,
		TotalBytes:    opened.SizeBytes,
		OnProgress: func(st parser.ProgressStats) {
			pct := parsePctStart
			if st.BytesTotal > 0 {
				pct = parsePctStart + int((st.BytesRead*int64(parseSpan))/st.BytesTotal)
				if pct > 90 {
					pct = 90
				}
			}
			em.Emit(progressPayload{
				Stage:      "parse",
				Pct:        pct,
				BytesRead:  st.BytesRead,
				BytesTotal: st.BytesTotal,
				FilesSeen:  st.FilesSeen,
				FilesKept:  st.FilesKept,
				ModelsSeen: st.ModelsSeen,
				ModelsKept: st.ModelsKept,
				Message:    fmt.Sprintf("Processando %s...", opened.Filename),
			}, false)
		},
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			em.EmitError("CANCELLED", "Análise cancelada pelo usuário")
			return ExitCancelled
		}
		em.EmitError("PARSE_ERROR", err.Error())
		return ExitInternal
	}

	if opened.SourceType == "xml" {
		containerSHA256 = parseRes.XMLSHA256
	}

	// Verify optional external checksum
	checksumRes, err := archive.VerifyChecksumStatus(cfg.ChecksumPath, containerSHA256)
	if err != nil {
		em.EmitError("CHECKSUM_ERROR", err.Error())
		return ExitBadInput
	}

	// Write extractions
	if err := writer.WriteExtractions(parseRes.Extractions); err != nil {
		em.EmitError("SQLITE_ERROR", err.Error())
		return ExitInternal
	}

	// Build deferred indexes & FTS5
	em.Emit(progressPayload{
		Stage:      "index",
		Pct:        92,
		BytesRead:  parseRes.BytesRead,
		BytesTotal: opened.SizeBytes,
		FilesSeen:  parseRes.TotalFilesSeen,
		FilesKept:  parseRes.FilesKept,
		ModelsSeen: parseRes.TotalModelsSeen,
		ModelsKept: parseRes.ModelsKept,
		Message:    "Construindo índices e busca FTS5...",
	}, true)

	if err := writer.BuildIndexesAndFTS(ctx); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			em.EmitError("CANCELLED", "Análise cancelada pelo usuário")
			return ExitCancelled
		}
		em.EmitError("SQLITE_ERROR", err.Error())
		return ExitInternal
	}

	// Query aggregate stats for deterministic result hash
	stats, err := writer.QueryStats(ctx)
	if err != nil {
		em.EmitError("SQLITE_ERROR", err.Error())
		return ExitInternal
	}

	resultHash := forensics.ComputeResultHash(
		parseRes.XMLSHA256,
		cutoffUTC,
		stats.ModelCounts,
		stats.FilesAfterCutoff,
		stats.ManipulatedFiles,
	)

	sourcePathsJSON, _ := json.Marshal(opened.ContainerPaths)
	entryPathJSON, _ := json.Marshal(opened.EntryPath)

	meta := map[string]string{
		"schema_version":         strconv.Itoa(store.SchemaVersion),
		"engine_version":         fmt.Sprintf("%s %s", EngineName, EngineVersion),
		"analysis_timestamp_utc": time.Now().UTC().Format(time.RFC3339),
		"cutoff_utc":             cutoffUTC,
		"cutoff_epoch":           strconv.FormatInt(cutoffEpoch, 10),
		"timezone_offset":        canonicalTZ,
		"client_name":            cfg.ClientName,
		"case_label":             cfg.CaseLabel,
		"source_paths_json":      string(sourcePathsJSON),
		"xml_filename":           opened.Filename,
		"xml_entry_path_json":    string(entryPathJSON),
		"xml_size_bytes":         strconv.FormatInt(parseRes.BytesRead, 10),
		"xml_sha256":             parseRes.XMLSHA256,
		"container_sha256":       containerSHA256,
		"container_mod_time_utc": opened.ContainerModTime,
		"checksum_expected":      checksumRes.ExpectedSHA256,
		"checksum_status":        checksumRes.Status,
		"checksum_mod_time_utc":  checksumRes.ChecksumModTime,
		"result_hash":            resultHash,
		"project_id":             parseRes.ProjectID,
		"project_name":           parseRes.ProjectName,
		"report_version":         parseRes.ReportVersion,
		"examiner_name":          parseRes.ExaminerName,
		"case_number":            parseRes.CaseNumber,
		"case_name":              parseRes.CaseName,
		"case_location":          parseRes.CaseLocation,
		"evidence_number":        parseRes.EvidenceNumber,
		"malware_scan_performed": parseRes.MalwareScanPerformed,
		"total_files_seen":       strconv.FormatInt(parseRes.TotalFilesSeen, 10),
		"total_models_seen":      strconv.FormatInt(parseRes.TotalModelsSeen, 10),
		"all_timestamps_mode":    strconv.FormatBool(cfg.AllTimestamps),
	}

	if err := writer.WriteCaseMeta(meta); err != nil {
		em.EmitError("SQLITE_ERROR", err.Error())
		return ExitInternal
	}

	if err := writer.ComputeAndStoreInconsistencies(ctx, meta); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			em.EmitError("CANCELLED", "Análise cancelada pelo usuário")
			return ExitCancelled
		}
		em.EmitError("SQLITE_ERROR", err.Error())
		return ExitInternal
	}

	if err := writer.Finalize(); err != nil {
		em.EmitError("SQLITE_ERROR", err.Error())
		return ExitInternal
	}
	aborted = false

	em.Emit(progressPayload{
		Stage:      "done",
		Pct:        100,
		BytesRead:  parseRes.BytesRead,
		BytesTotal: opened.SizeBytes,
		FilesSeen:  parseRes.TotalFilesSeen,
		FilesKept:  parseRes.FilesKept,
		ModelsSeen: parseRes.TotalModelsSeen,
		ModelsKept: parseRes.ModelsKept,
		DBPath:     cfg.OutPath,
	}, true)

	return ExitOK
}

func cmdExport(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var opts export.Options
	fs.StringVar(&opts.DBPath, "db", "", "Caminho para o banco .ufdr.db")
	fs.StringVar(&opts.Format, "format", "", "Formato de exportação: html, json ou zip")
	fs.IntVar(&opts.HTMLMaxRows, "html-max-rows", 500, "Máximo de linhas por seção no HTML")
	fs.StringVar(&opts.OutPath, "out", "", "Caminho de destino")

	if err := fs.Parse(args); err != nil {
		emitSimpleError(stderr, "INVALID_ARGS", err.Error())
		return ExitBadArgs
	}
	if opts.DBPath == "" || opts.Format == "" || opts.OutPath == "" {
		emitSimpleError(stderr, "INVALID_ARGS", "--db, --format e --out são obrigatórios")
		return ExitBadArgs
	}

	em := newProgressEmitter(stderr)
	em.Emit(progressPayload{
		Stage:   "open",
		Pct:     10,
		Message: fmt.Sprintf("Exportando relatório (%s)...", opts.Format),
	}, true)

	if err := export.Run(ctx, opts); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			em.EmitError("CANCELLED", "Exportação cancelada")
			return ExitCancelled
		}
		if os.IsNotExist(err) {
			em.EmitError("NOT_FOUND", err.Error())
			return ExitBadInput
		}
		em.EmitError("EXPORT_ERROR", err.Error())
		return ExitInternal
	}

	em.Emit(progressPayload{
		Stage:   "done",
		Pct:     100,
		Message: "Exportação concluída",
		DBPath:  opts.OutPath,
	}, true)
	return ExitOK
}

func classifyArchiveError(err error) string {
	switch {
	case errors.Is(err, archive.ErrCorruptZIP):
		return "CORRUPT_ZIP"
	case errors.Is(err, archive.ErrNoReport):
		return "REPORT_NOT_FOUND"
	case errors.Is(err, archive.ErrAmbiguous):
		return "AMBIGUOUS_REPORT"
	case errors.Is(err, archive.ErrNotFound):
		return "FILE_NOT_FOUND"
	default:
		return "INPUT_ERROR"
	}
}
