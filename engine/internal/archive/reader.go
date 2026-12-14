package archive

import (
	"archive/zip"
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"ufdr-analyzer/engine/internal/forensics"
)

const MaxNestingDepth = 5

var (
	splitPartRe   = regexp.MustCompile(`(?i)\.z(\d{2,3})$`)
	ErrNotFound   = errors.New("arquivo não encontrado")
	ErrCorruptZIP = errors.New("arquivo ZIP/UFDR inválido ou corrompido")
	ErrNoReport   = errors.New("report.xml não encontrado no container")
	ErrAmbiguous  = errors.New("múltiplos arquivos report.xml encontrados; especifique --entry")
)

// Candidate represents an XML entry discovered during inspect.
type Candidate struct {
	ID              string   `json:"id"`
	Filename        string   `json:"filename"`
	SizeBytes       int64    `json:"size_bytes"`
	SourceType      string   `json:"source_type"` // "zip" | "xml"
	ContainerPaths  []string `json:"container_paths"`
	EntryPath       []string `json:"entry_path"`
	Label           string   `json:"label"`
	IsPrimaryReport bool     `json:"is_primary_report"`
}

// InspectResult is the JSON output of `ufdr-engine inspect`.
type InspectResult struct {
	Candidates    []Candidate `json:"candidates"`
	ChecksumFiles []string    `json:"checksum_files"`
	ExistingDBs   []string    `json:"existing_dbs"`
	Warnings      []string    `json:"warnings"`
}

// SplitReaderAt presents multiple split archive files (.z01..zNN, .zip/.ufdr) as a single io.ReaderAt with O(1) RAM.
type SplitReaderAt struct {
	files   []*os.File
	offsets []int64 // cumulative end offsets for each file
	total   int64
}

// OpenSplitReaderAt opens paths in PKWARE order and returns a zero-copy SplitReaderAt.
func OpenSplitReaderAt(paths []string) (*SplitReaderAt, error) {
	if len(paths) == 0 {
		return nil, ErrNotFound
	}
	files := make([]*os.File, 0, len(paths))
	offsets := make([]int64, 0, len(paths))
	var total int64

	cleanup := func() {
		for _, f := range files {
			_ = f.Close()
		}
	}

	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("%w: %s (%v)", ErrNotFound, p, err)
		}
		fi, err := f.Stat()
		if err != nil {
			_ = f.Close()
			cleanup()
			return nil, err
		}
		if fi.IsDir() {
			_ = f.Close()
			cleanup()
			return nil, fmt.Errorf("caminho é um diretório: %s", p)
		}
		files = append(files, f)
		total += fi.Size()
		offsets = append(offsets, total)
	}

	return &SplitReaderAt{
		files:   files,
		offsets: offsets,
		total:   total,
	}, nil
}

// Size returns the combined total byte size of all parts.
func (s *SplitReaderAt) Size() int64 {
	return s.total
}

// Close closes all underlying file handles.
func (s *SplitReaderAt) Close() error {
	var firstErr error
	for _, f := range s.files {
		if err := f.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// ReadAt reads len(p) bytes starting at offset off across volume boundaries.
func (s *SplitReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("archive: negative offset")
	}
	if off >= s.total {
		return 0, io.EOF
	}

	totalRead := 0
	for len(p) > 0 && off < s.total {
		idx := sort.Search(len(s.offsets), func(i int) bool {
			return s.offsets[i] > off
		})
		if idx >= len(s.files) {
			return totalRead, io.EOF
		}

		var partStart int64
		if idx > 0 {
			partStart = s.offsets[idx-1]
		}
		partEnd := s.offsets[idx]
		localOff := off - partStart
		avail := partEnd - off

		toRead := len(p)
		if int64(toRead) > avail {
			toRead = int(avail)
		}

		n, err := s.files[idx].ReadAt(p[:toRead], localOff)
		totalRead += n
		off += int64(n)
		p = p[n:]

		if err != nil && !errors.Is(err, io.EOF) {
			return totalRead, err
		}
		if n == 0 {
			break
		}
	}

	if len(p) > 0 {
		return totalRead, io.EOF
	}
	return totalRead, nil
}

// OrderSplitPaths sorts split volumes in PKWARE order: [.z01, .z02, ..., .zNN, .zip/.ufdr].
func OrderSplitPaths(paths []string) []string {
	out := make([]string, len(paths))
	copy(out, paths)
	sort.SliceStable(out, func(i, j int) bool {
		ni, isPartI := splitPartNumber(out[i])
		nj, isPartJ := splitPartNumber(out[j])
		if isPartI && isPartJ {
			if ni != nj {
				return ni < nj
			}
			return strings.ToLower(out[i]) < strings.ToLower(out[j])
		}
		if isPartI != isPartJ {
			// Split parts (.z01..zNN) always come before the final .zip/.ufdr
			return isPartI
		}
		return strings.ToLower(out[i]) < strings.ToLower(out[j])
	})
	return out
}

func splitPartNumber(p string) (int, bool) {
	m := splitPartRe.FindStringSubmatch(p)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	return n, true
}

func containerStem(p string) string {
	dir := filepath.Dir(p)
	base := filepath.Base(p)
	if loc := splitPartRe.FindStringIndex(base); loc != nil {
		return strings.ToLower(filepath.Join(dir, base[:loc[0]]))
	}
	ext := filepath.Ext(base)
	return strings.ToLower(filepath.Join(dir, strings.TrimSuffix(base, ext)))
}

func isZipLikeExt(p string) bool {
	ext := strings.ToLower(filepath.Ext(p))
	return ext == ".ufdr" || ext == ".zip" || splitPartRe.MatchString(p)
}

func isZipEntryName(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	return ext == ".zip" || ext == ".ufdr"
}

func isXMLEntryName(name string) bool {
	return strings.EqualFold(path.Ext(name), ".xml")
}

// GroupContainerInputs groups input paths into logical containers (combining split volumes).
func GroupContainerInputs(paths []string) (containers [][]string, xmlFiles []string, checksumFiles []string, existingDBs []string, warnings []string) {
	seen := make(map[string]bool)
	unique := make([]string, 0, len(paths))
	for _, p := range paths {
		clean := filepath.Clean(p)
		key := strings.ToLower(clean)
		if !seen[key] {
			seen[key] = true
			unique = append(unique, clean)
		}
	}

	groupOrder := make([]string, 0)
	groups := make(map[string][]string)

	for _, p := range unique {
		lower := strings.ToLower(p)
		if strings.HasSuffix(lower, ".ufdr.db") {
			existingDBs = append(existingDBs, p)
			continue
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext == ".rar" || ext == ".7z" {
			warnings = append(warnings, fmt.Sprintf("Formato não suportado (%s): %s. Converta ou extraia para .ufdr, .zip ou .xml.", ext, filepath.Base(p)))
			continue
		}
		if ext == ".sha256" || ext == ".sha256sum" {
			checksumFiles = append(checksumFiles, p)
			continue
		}
		if ext == ".txt" {
			if isChecksumTextFile(p) {
				checksumFiles = append(checksumFiles, p)
			} else {
				warnings = append(warnings, fmt.Sprintf("Arquivo .txt ignorado (nenhum hash SHA-256 de 64 caracteres encontrado): %s", filepath.Base(p)))
			}
			continue
		}
		if ext == ".xml" {
			xmlFiles = append(xmlFiles, p)
			continue
		}
		if isZipLikeExt(p) {
			stem := containerStem(p)
			if _, ok := groups[stem]; !ok {
				groupOrder = append(groupOrder, stem)
			}
			groups[stem] = append(groups[stem], p)
			continue
		}
		warnings = append(warnings, fmt.Sprintf("Formato não reconhecido ignorado: %s", filepath.Base(p)))
	}

	for _, stem := range groupOrder {
		parts := OrderSplitPaths(groups[stem])
		// Check if split parts exist without final .zip/.ufdr or vice versa; try discovering siblings in same directory if split part present
		hasPart := false
		hasFinal := false
		for _, part := range parts {
			if _, ok := splitPartNumber(part); ok {
				hasPart = true
			} else {
				hasFinal = true
			}
		}
		if hasPart && !hasFinal {
			// Try auto-discovering sibling .ufdr or .zip in same directory
			dir := filepath.Dir(parts[0])
			baseNoExt := strings.TrimSuffix(filepath.Base(parts[0]), filepath.Ext(parts[0]))
			for _, tryExt := range []string{".ufdr", ".zip", ".UFDR", ".ZIP"} {
				cand := filepath.Join(dir, baseNoExt+tryExt)
				if info, err := os.Stat(cand); err == nil && !info.IsDir() {
					parts = OrderSplitPaths(append(parts, cand))
					hasFinal = true
					break
				}
			}
			if !hasFinal {
				warnings = append(warnings, fmt.Sprintf("Volume dividido incompleto para %s: arquivo final .ufdr/.zip não encontrado.", baseNoExt))
			}
		} else if hasFinal && !hasPart {
			// Also auto-discover sibling .z01..zNN parts if the user dropped only the final .ufdr/.zip
			dir := filepath.Dir(parts[0])
			baseNoExt := strings.TrimSuffix(filepath.Base(parts[0]), filepath.Ext(parts[0]))
			if entries, err := os.ReadDir(dir); err == nil {
				discovered := make([]string, 0)
				for _, de := range entries {
					if de.IsDir() {
						continue
					}
					name := de.Name()
					if loc := splitPartRe.FindStringIndex(name); loc != nil {
						if strings.EqualFold(name[:loc[0]], baseNoExt) {
							discovered = append(discovered, filepath.Join(dir, name))
						}
					}
				}
				if len(discovered) > 0 {
					parts = OrderSplitPaths(append(parts, discovered...))
				}
			}
		}
		containers = append(containers, parts)
	}
	return containers, xmlFiles, checksumFiles, existingDBs, warnings
}

func isChecksumTextFile(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 16*1024)
	n, _ := f.Read(buf)
	_, ok := forensics.ExtractSHA256(string(buf[:n]))
	return ok
}

// Inspect scans all input paths without extracting payloads (Central Directory only, nested up to depth 5).
func Inspect(inputs []string) (*InspectResult, error) {
	res := &InspectResult{
		Candidates:    []Candidate{},
		ChecksumFiles: []string{},
		ExistingDBs:   []string{},
		Warnings:      []string{},
	}

	containers, xmlFiles, checksumFiles, existingDBs, warnings := GroupContainerInputs(inputs)
	res.ChecksumFiles = append(res.ChecksumFiles, checksumFiles...)
	res.ExistingDBs = append(res.ExistingDBs, existingDBs...)
	res.Warnings = append(res.Warnings, warnings...)

	candIdx := 0

	// Direct XML files
	for _, xp := range xmlFiles {
		fi, err := os.Stat(xp)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("Não foi possível acessar %s: %v", filepath.Base(xp), err))
			continue
		}
		base := filepath.Base(xp)
		res.Candidates = append(res.Candidates, Candidate{
			ID:              fmt.Sprintf("cand-%d", candIdx),
			Filename:        base,
			SizeBytes:       fi.Size(),
			SourceType:      "xml",
			ContainerPaths:  []string{xp},
			EntryPath:       []string{},
			Label:           base,
			IsPrimaryReport: strings.EqualFold(base, "report.xml"),
		})
		candIdx++
	}

	// ZIP / UFDR / Split containers
	for _, parts := range containers {
		sr, err := OpenSplitReaderAt(parts)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("Falha ao abrir container %s: %v", filepath.Base(parts[len(parts)-1]), err))
			continue
		}
		zr, err := zip.NewReader(sr, sr.Size())
		if err != nil {
			_ = sr.Close()
			res.Warnings = append(res.Warnings, fmt.Sprintf("Central directory inválido em %s: %v", filepath.Base(parts[len(parts)-1]), err))
			continue
		}

		rootName := filepath.Base(parts[len(parts)-1])
		inspectZipRecursive(zr, sr, parts, rootName, nil, 0, &candIdx, &res.Candidates, &res.Warnings)
		_ = sr.Close()
	}

	// Sort primary report.xml candidates first while keeping stable relative order.
	sort.SliceStable(res.Candidates, func(i, j int) bool {
		if res.Candidates[i].IsPrimaryReport != res.Candidates[j].IsPrimaryReport {
			return res.Candidates[i].IsPrimaryReport
		}
		return false
	})
	for i := range res.Candidates {
		res.Candidates[i].ID = fmt.Sprintf("cand-%d", i)
	}

	return res, nil
}

func inspectZipRecursive(
	zr *zip.Reader,
	parentRA io.ReaderAt,
	containerPaths []string,
	rootName string,
	prefix []string,
	depth int,
	candIdx *int,
	candidates *[]Candidate,
	warnings *[]string,
) {
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		entryPath := make([]string, len(prefix)+1)
		copy(entryPath, prefix)
		entryPath[len(prefix)] = f.Name

		if isXMLEntryName(f.Name) {
			base := path.Base(strings.ReplaceAll(f.Name, "\\", "/"))
			labelParts := append([]string{rootName}, entryPath...)
			*candidates = append(*candidates, Candidate{
				ID:              fmt.Sprintf("cand-%d", *candIdx),
				Filename:        base,
				SizeBytes:       int64(f.UncompressedSize64),
				SourceType:      "zip",
				ContainerPaths:  containerPaths,
				EntryPath:       entryPath,
				Label:           strings.Join(labelParts, " -> "),
				IsPrimaryReport: strings.EqualFold(base, "report.xml"),
			})
			*candIdx++
			continue
		}

		if isZipEntryName(f.Name) {
			if depth >= MaxNestingDepth {
				*warnings = append(*warnings, fmt.Sprintf("Profundidade máxima de ZIP aninhado (%d) atingida em %s", MaxNestingDepth, strings.Join(entryPath, " -> ")))
				continue
			}
			nestedZR, nestedRA, cleanup, err := openNestedZip(f, parentRA)
			if err != nil {
				*warnings = append(*warnings, fmt.Sprintf("Não foi possível ler ZIP aninhado %s: %v", f.Name, err))
				continue
			}
			inspectZipRecursive(nestedZR, nestedRA, containerPaths, rootName, entryPath, depth+1, candIdx, candidates, warnings)
			cleanup()
		}
	}
}

func openNestedZip(f *zip.File, parentRA io.ReaderAt) (*zip.Reader, io.ReaderAt, func(), error) {
	if f.Method == zip.Store {
		dataOff, err := f.DataOffset()
		if err != nil {
			return nil, nil, nil, err
		}
		size := int64(f.CompressedSize64)
		sr := io.NewSectionReader(parentRA, dataOff, size)
		zr, err := zip.NewReader(sr, size)
		if err != nil {
			return nil, nil, nil, err
		}
		return zr, sr, func() {}, nil
	}

	// Deflate or other compression: stream into a temporary file so RAM stays O(1).
	rc, err := f.Open()
	if err != nil {
		return nil, nil, nil, err
	}
	tmp, err := os.CreateTemp("", "ufdr-nested-*.zip")
	if err != nil {
		_ = rc.Close()
		return nil, nil, nil, err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	buf := make([]byte, 1024*1024)
	written, err := io.CopyBuffer(tmp, rc, buf)
	closeErr := rc.Close()
	if err != nil {
		cleanup()
		return nil, nil, nil, err
	}
	if closeErr != nil {
		cleanup()
		return nil, nil, nil, closeErr
	}

	zr, err := zip.NewReader(tmp, written)
	if err != nil {
		cleanup()
		return nil, nil, nil, err
	}
	return zr, tmp, cleanup, nil
}

// OpenedXML represents a streaming XML source ready to be parsed.
type OpenedXML struct {
	Reader           io.Reader
	SizeBytes        int64
	Filename         string
	EntryPath        []string
	SourceType       string // "xml" | "zip"
	ContainerPaths   []string
	ContainerModTime string // UTC RFC3339
	cleanups         []func()
}

// Close releases all file handles and temporary nested zip files.
func (o *OpenedXML) Close() {
	for i := len(o.cleanups) - 1; i >= 0; i-- {
		o.cleanups[i]()
	}
	o.cleanups = nil
}

// OpenXMLTarget resolves and opens the target XML stream from direct XML or ZIP/UFDR/split containers.
func OpenXMLTarget(inputs []string, entryPath []string) (*OpenedXML, error) {
	if len(inputs) == 0 {
		return nil, ErrNotFound
	}

	containers, xmlFiles, _, _, _ := GroupContainerInputs(inputs)

	// Direct XML input
	if len(containers) == 0 && len(xmlFiles) == 1 {
		xp := xmlFiles[0]
		f, err := os.Open(xp)
		if err != nil {
			return nil, fmt.Errorf("%w: %s (%v)", ErrNotFound, xp, err)
		}
		fi, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		return &OpenedXML{
			Reader:           f,
			SizeBytes:        fi.Size(),
			Filename:         filepath.Base(xp),
			EntryPath:        []string{},
			SourceType:       "xml",
			ContainerPaths:   []string{xp},
			ContainerModTime: fi.ModTime().UTC().Format(time.RFC3339),
			cleanups:         []func(){func() { _ = f.Close() }},
		}, nil
	}

	if len(containers) == 0 {
		return nil, fmt.Errorf("%w: nenhuma entrada .ufdr, .zip ou .xml válida fornecida", ErrNotFound)
	}
	if len(containers) > 1 {
		return nil, fmt.Errorf("%w: múltiplos containers independentes fornecidos; selecione apenas um", ErrAmbiguous)
	}

	parts := containers[0]
	sr, err := OpenSplitReaderAt(parts)
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(sr, sr.Size())
	if err != nil {
		_ = sr.Close()
		return nil, fmt.Errorf("%w: %s (%v)", ErrCorruptZIP, filepath.Base(parts[len(parts)-1]), err)
	}

	cleanups := []func(){func() { _ = sr.Close() }}
	cleanupAll := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}

	// Determine container mod time from the final volume (.ufdr/.zip)
	var containerModTime string
	if fi, err := os.Stat(parts[len(parts)-1]); err == nil {
		containerModTime = fi.ModTime().UTC().Format(time.RFC3339)
	}

	// Auto-select unique report.xml if --entry not provided
	resolvedEntry := entryPath
	if len(resolvedEntry) == 0 {
		var found [][]string
		var warns []string
		var cands []Candidate
		idx := 0
		inspectZipRecursive(zr, sr, parts, filepath.Base(parts[len(parts)-1]), nil, 0, &idx, &cands, &warns)
		for _, c := range cands {
			if c.IsPrimaryReport {
				found = append(found, c.EntryPath)
			}
		}
		if len(found) == 0 {
			cleanupAll()
			return nil, ErrNoReport
		}
		if len(found) > 1 {
			cleanupAll()
			return nil, fmt.Errorf("%w (%d encontrados)", ErrAmbiguous, len(found))
		}
		resolvedEntry = found[0]
	}

	// Traverse nested zips along resolvedEntry
	curZR := zr
	var curRA io.ReaderAt = sr
	for i, seg := range resolvedEntry {
		isLast := i == len(resolvedEntry)-1
		var match *zip.File
		for _, f := range curZR.File {
			if f.Name == seg || strings.EqualFold(strings.ReplaceAll(f.Name, "\\", "/"), strings.ReplaceAll(seg, "\\", "/")) {
				match = f
				break
			}
		}
		if match == nil {
			cleanupAll()
			return nil, fmt.Errorf("%w: entrada %q não encontrada", ErrNoReport, seg)
		}

		if isLast {
			rc, err := match.Open()
			if err != nil {
				cleanupAll()
				return nil, fmt.Errorf("%w: erro ao abrir entrada %q: %v", ErrCorruptZIP, seg, err)
			}
			cleanups = append(cleanups, func() { _ = rc.Close() })
			base := path.Base(strings.ReplaceAll(match.Name, "\\", "/"))
			return &OpenedXML{
				Reader:           rc,
				SizeBytes:        int64(match.UncompressedSize64),
				Filename:         base,
				EntryPath:        resolvedEntry,
				SourceType:       "zip",
				ContainerPaths:   parts,
				ContainerModTime: containerModTime,
				cleanups:         cleanups,
			}, nil
		}

		if i >= MaxNestingDepth {
			cleanupAll()
			return nil, fmt.Errorf("%w: profundidade máxima de ZIP aninhado excedida", ErrCorruptZIP)
		}
		nestedZR, nestedRA, nestedCleanup, err := openNestedZip(match, curRA)
		if err != nil {
			cleanupAll()
			return nil, fmt.Errorf("%w: erro ao abrir ZIP aninhado %q: %v", ErrCorruptZIP, seg, err)
		}
		cleanups = append(cleanups, nestedCleanup)
		curZR = nestedZR
		curRA = nestedRA
	}

	cleanupAll()
	return nil, ErrNoReport
}

// ChecksumResult captures the verification of an optional external checksum file.
type ChecksumResult struct {
	ExpectedSHA256  string
	ContainerSHA256 string
	Status          string // "not_provided" | "valid" | "mismatch" | "unparseable_checksum_file"
	ChecksumModTime string // UTC RFC3339
}

// ReadChecksumFile parses an external checksum file for the first 64-char hex SHA-256 hash.
func ReadChecksumFile(checksumPath string) (expected string, modTimeUTC string, ok bool, err error) {
	fi, err := os.Stat(checksumPath)
	if err != nil {
		return "", "", false, fmt.Errorf("%w: %s (%v)", ErrNotFound, checksumPath, err)
	}
	modTimeUTC = fi.ModTime().UTC().Format(time.RFC3339)

	data, err := os.ReadFile(checksumPath)
	if err != nil {
		return "", modTimeUTC, false, err
	}
	hash, found := forensics.ExtractSHA256(string(data))
	return hash, modTimeUTC, found, nil
}

// HashFilesStreaming computes a streaming SHA-256 across one or more files using a 1 MB buffer.
func HashFilesStreaming(ctx context.Context, paths []string, onProgress func(bytesRead, bytesTotal int64)) (string, error) {
	var total int64
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return "", fmt.Errorf("%w: %s (%v)", ErrNotFound, p, err)
		}
		total += fi.Size()
	}

	h := sha256.New()
	buf := make([]byte, 1024*1024)
	var readTotal int64

	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return "", fmt.Errorf("%w: %s (%v)", ErrNotFound, p, err)
		}
		r := bufio.NewReaderSize(f, 1024*1024)
		for {
			if err := ctx.Err(); err != nil {
				_ = f.Close()
				return "", err
			}
			n, rerr := r.Read(buf)
			if n > 0 {
				_, _ = h.Write(buf[:n])
				readTotal += int64(n)
				if onProgress != nil {
					onProgress(readTotal, total)
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					break
				}
				_ = f.Close()
				return "", rerr
			}
		}
		_ = f.Close()
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyChecksumStatus compares computed vs expected SHA-256.
func VerifyChecksumStatus(checksumPath string, containerSHA256 string) (*ChecksumResult, error) {
	res := &ChecksumResult{
		ContainerSHA256: strings.ToLower(strings.TrimSpace(containerSHA256)),
		Status:          "not_provided",
	}
	if strings.TrimSpace(checksumPath) == "" {
		return res, nil
	}
	expected, modTime, ok, err := ReadChecksumFile(checksumPath)
	if err != nil {
		return nil, err
	}
	res.ChecksumModTime = modTime
	if !ok {
		res.Status = "unparseable_checksum_file"
		return res, nil
	}
	res.ExpectedSHA256 = expected
	if strings.EqualFold(expected, res.ContainerSHA256) {
		res.Status = "valid"
	} else {
		res.Status = "mismatch"
	}
	return res, nil
}
