package parser

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"ufdr-analyzer/engine/internal/forensics"
	"ufdr-analyzer/engine/internal/store"
)

// Options configures a streaming XML parse run.
type Options struct {
	CutoffEpoch   int64
	DefaultLoc    *time.Location
	AllTimestamps bool
	TotalBytes    int64
	OnProgress    func(stats ProgressStats)
}

// ProgressStats holds live counters emitted during streaming parse.
type ProgressStats struct {
	BytesRead  int64
	BytesTotal int64
	FilesSeen  int64
	FilesKept  int64
	ModelsSeen int64
	ModelsKept int64
}

// ParseResult contains case-level metadata and extraction info gathered during the pass.
type ParseResult struct {
	XMLSHA256            string
	ProjectID            string
	ProjectName          string
	ReportVersion        string
	ExaminerName         string
	CaseNumber           string
	CaseName             string
	CaseLocation         string
	EvidenceNumber       string
	MalwareScanPerformed string
	Extractions          []store.ExtractionRow
	TotalFilesSeen       int64
	FilesKept            int64
	TotalModelsSeen      int64
	ModelsKept           int64
	BytesRead            int64
}

type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n.Add(int64(n))
	}
	return n, err
}

// cp1252Table maps Windows-1252 bytes 0x80..0x9F to Unicode runes.
var cp1252Table = [32]rune{
	0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
	0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
}

type singleByteUTF8Reader struct {
	r      *bufio.Reader
	cp1252 bool
	rem    [4]byte
	remLen int
	remPos int
}

func (s *singleByteUTF8Reader) Read(p []byte) (int, error) {
	out := 0
	for out < len(p) {
		if s.remPos < s.remLen {
			n := copy(p[out:], s.rem[s.remPos:s.remLen])
			s.remPos += n
			out += n
			continue
		}
		b, err := s.r.ReadByte()
		if err != nil {
			if out > 0 {
				return out, nil
			}
			return 0, err
		}
		if b < 0x80 {
			p[out] = b
			out++
			continue
		}
		var r rune
		if s.cp1252 && b >= 0x80 && b <= 0x9F {
			r = cp1252Table[b-0x80]
		} else {
			r = rune(b)
		}
		s.remLen = utf8.EncodeRune(s.rem[:], r)
		s.remPos = 0
	}
	return out, nil
}

func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	cs := strings.ToLower(strings.TrimSpace(charset))
	switch cs {
	case "utf-8", "utf8", "us-ascii", "ascii":
		return input, nil
	case "iso-8859-1", "iso_8859-1", "latin1", "latin-1", "l1":
		return &singleByteUTF8Reader{r: bufio.NewReaderSize(input, 64*1024), cp1252: false}, nil
	case "windows-1252", "cp1252", "win-1252", "ansi_x3.4-1968":
		return &singleByteUTF8Reader{r: bufio.NewReaderSize(input, 64*1024), cp1252: true}, nil
	default:
		return input, nil
	}
}

type extractionBuilder struct {
	id         string
	name       string
	extType    string
	deviceName string
	fullName   string
	indexNum   string
	section    string
	integrity  string
	metaValues map[string][]string
}

func (e *extractionBuilder) addMeta(k, v string) {
	k = strings.TrimSpace(k)
	v = strings.TrimSpace(v)
	if k == "" {
		return
	}
	if e.metaValues == nil {
		e.metaValues = make(map[string][]string)
	}
	e.metaValues[k] = append(e.metaValues[k], v)
	lk := strings.ToLower(k)
	if (lk == "ufdintegrity" || lk == "integrity") && v != "" {
		e.integrity = v
	}
	if (lk == "deviceinfomodel" || lk == "devicename" || lk == "device name") && e.deviceName == "" && v != "" {
		e.deviceName = v
	}
}

func (e *extractionBuilder) toRow() store.ExtractionRow {
	metaMap := make(map[string]any, len(e.metaValues))
	for k, vals := range e.metaValues {
		if len(vals) == 1 {
			metaMap[k] = vals[0]
		} else if len(vals) > 1 {
			metaMap[k] = vals
		}
	}
	metaBytes, err := json.Marshal(metaMap)
	if err != nil {
		metaBytes = []byte("{}")
	}
	return store.ExtractionRow{
		ID:           e.id,
		Name:         e.name,
		Type:         e.extType,
		DeviceName:   e.deviceName,
		FullName:     e.fullName,
		IndexNum:     e.indexNum,
		Section:      e.section,
		Integrity:    e.integrity,
		MetadataJSON: string(metaBytes),
	}
}

type writeOp struct {
	file     *store.FileRow
	artifact *store.ArtifactRow
	image    *store.ImageRow
}

// ParseStream executes the single-pass streaming XML pipeline with pipelined SQLite writes and O(1) RAM:
// xmlEntryReader -> countingReader -> io.TeeReader(sha256) -> xmlScanner (1 MB SIMD) -> bounded writeCh -> SQLite.
func ParseStream(ctx context.Context, r io.Reader, writer *store.Writer, opts Options) (*ParseResult, error) {
	if opts.DefaultLoc == nil {
		opts.DefaultLoc = time.UTC
	}

	cr := &countingReader{r: r}
	hasher := sha256.New()
	tee := io.TeeReader(cr, hasher)
	sc := newXMLScanner(tee)

	// Bounded channel (cap 512) overlaps SQLite bulk inserts with XML scanning while strictly bounding RAM.
	writeCh := make(chan writeOp, 512)
	writeErrCh := make(chan error, 1)
	go func() {
		var werr error
		for op := range writeCh {
			if werr != nil {
				continue
			}
			switch {
			case op.file != nil:
				werr = writer.InsertFile(op.file)
			case op.artifact != nil:
				werr = writer.InsertArtifact(op.artifact)
			case op.image != nil:
				werr = writer.InsertImage(op.image)
			}
		}
		writeErrCh <- werr
	}()

	closeWriter := func() error {
		close(writeCh)
		return <-writeErrCh
	}

	res := &ParseResult{}
	extractions := make(map[string]*extractionBuilder)
	getOrCreateExtraction := func(id string) *extractionBuilder {
		id = strings.TrimSpace(id)
		if id == "" {
			id = "0"
		}
		if eb, ok := extractions[id]; ok {
			return eb
		}
		eb := &extractionBuilder{id: id}
		extractions[id] = eb
		return eb
	}

	emitProgress := func() {
		if opts.OnProgress != nil {
			opts.OnProgress(ProgressStats{
				BytesRead:  cr.n.Load(),
				BytesTotal: opts.TotalBytes,
				FilesSeen:  res.TotalFilesSeen,
				FilesKept:  res.FilesKept,
				ModelsSeen: res.TotalModelsSeen,
				ModelsKept: res.ModelsKept,
			})
		}
	}

	inTaggedFiles := false
	taggedFilesDepth := 0
	taggedFilesExtID := ""

	inDecodedData := false
	decodedDataDepth := 0
	currentModelTypeExtID := ""

	depth := 0
	var checkCounter int64

	var parseErr error
	for {
		checkCounter++
		if checkCounter&0xFF == 0 {
			if err := ctx.Err(); err != nil {
				parseErr = err
				break
			}
		}

		tok, err := sc.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			parseErr = fmt.Errorf("erro no streaming XML: %w", err)
			break
		}

		switch tok.Kind {
		case tokStart:
			depth++
			local := string(tok.Local)

			// Inside <taggedFiles> / <fileSystem>
			if inTaggedFiles {
				if local == "file" {
					res.TotalFilesSeen++
					row, err := decodeFileElement(sc, tok.Attrs, taggedFilesExtID, opts.CutoffEpoch, opts.DefaultLoc)
					if err != nil {
						parseErr = err
						break
					}
					depth-- // decodeFileElement consumed </file>
					if row.IsAfterCutoff || row.IsTimestampManipulated || opts.AllTimestamps {
						writeCh <- writeOp{file: row}
						res.FilesKept++
					}
					if res.TotalFilesSeen%500 == 0 {
						emitProgress()
					}
				}
				continue
			}

			// Inside <decodedData>
			if inDecodedData {
				if local == "modelType" {
					if extID := rawAttrVal(tok.Attrs, "extractionId", "sourceExtraction"); extID != "" {
						currentModelTypeExtID = extID
					}
					continue
				}
				if local == "model" {
					res.TotalModelsSeen++
					modelType := rawAttrVal(tok.Attrs, "type")
					if !IsSupportedModel(modelType) {
						if err := sc.skipElementFast(); err != nil {
							parseErr = err
							break
						}
						depth--
						if res.TotalModelsSeen%500 == 0 {
							emitProgress()
						}
						continue
					}

					raw, err := decodeModelElement(sc, tok.Attrs, currentModelTypeExtID, modelType, opts.CutoffEpoch, opts.AllTimestamps, opts.DefaultLoc)
					if err != nil {
						parseErr = err
						break
					}
					depth-- // decodeModelElement consumed </model>

					if raw != nil {
						if artRow, keep := ConvertModel(raw, opts.CutoffEpoch, opts.AllTimestamps, opts.DefaultLoc); keep {
							writeCh <- writeOp{artifact: artRow}
							res.ModelsKept++
						}
					}
					if res.TotalModelsSeen%500 == 0 {
						emitProgress()
					}
				}
				continue
			}

			// Top-level / case-level elements
			switch {
			case local == "project":
				res.ProjectID = rawAttrVal(tok.Attrs, "id")
				res.ProjectName = rawAttrVal(tok.Attrs, "name")
				res.ReportVersion = rawAttrVal(tok.Attrs, "reportVersion")

			case local == "caseInformation":
				if err := decodeCaseInformation(sc, res); err != nil {
					parseErr = err
					break
				}
				depth--

			case local == "extractionInfo":
				if err := decodeExtractionInfo(sc, tok.Attrs, getOrCreateExtraction); err != nil {
					parseErr = err
					break
				}
				depth--

			case local == "metadata":
				if err := decodeRootMetadata(sc, tok.Attrs, getOrCreateExtraction); err != nil {
					parseErr = err
					break
				}
				depth--

			case local == "image":
				imgRow, err := decodeImageElement(sc, tok.Attrs)
				if err != nil {
					parseErr = err
					break
				}
				depth--
				writeCh <- writeOp{image: imgRow}

			case strings.EqualFold(local, "MalwareScanner"):
				if sp := rawAttrVal(tok.Attrs, "ScanPerformed", "scanPerformed"); sp != "" {
					res.MalwareScanPerformed = sp
				}
				if err := decodeMalwareScanner(sc, res); err != nil {
					parseErr = err
					break
				}
				depth--

			case local == "taggedFiles" || local == "fileSystem":
				inTaggedFiles = true
				taggedFilesDepth = depth
				taggedFilesExtID = rawAttrVal(tok.Attrs, "extractionId", "sourceExtraction")

			case local == "decodedData":
				inDecodedData = true
				decodedDataDepth = depth
				currentModelTypeExtID = rawAttrVal(tok.Attrs, "extractionId", "sourceExtraction")
			}

		case tokEnd:
			if inTaggedFiles && depth == taggedFilesDepth {
				inTaggedFiles = false
				taggedFilesDepth = 0
				taggedFilesExtID = ""
			}
			if inDecodedData && depth == decodedDataDepth {
				inDecodedData = false
				decodedDataDepth = 0
				currentModelTypeExtID = ""
			}
			if inDecodedData && string(tok.Local) == "modelType" {
				currentModelTypeExtID = ""
			}
			depth--
		}

		if parseErr != nil {
			break
		}
	}

	writeErr := closeWriter()
	if parseErr != nil {
		return nil, parseErr
	}
	if writeErr != nil {
		return nil, fmt.Errorf("erro ao gravar no SQLite: %w", writeErr)
	}

	// Drain any trailing bytes so XML SHA-256 covers the entire stream.
	_, _ = io.Copy(io.Discard, tee)

	res.XMLSHA256 = hex.EncodeToString(hasher.Sum(nil))
	res.BytesRead = cr.n.Load()

	extKeys := make([]string, 0, len(extractions))
	for k := range extractions {
		extKeys = append(extKeys, k)
	}
	sort.Strings(extKeys)
	res.Extractions = make([]store.ExtractionRow, 0, len(extKeys))
	for _, k := range extKeys {
		res.Extractions = append(res.Extractions, extractions[k].toRow())
	}

	emitProgress()
	return res, nil
}

func appendTokenText(buf *bytes.Buffer, tok xmlToken) {
	if len(tok.Text) == 0 {
		return
	}
	if tok.IsCDATA {
		buf.Write(tok.Text)
		return
	}
	buf.Write(tok.Text)
}

func decodeCaseInformation(sc *xmlScanner, res *ParseResult) error {
	depth := 1
	var curField string
	var textBuf bytes.Buffer

	applyField := func(name, val string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "examiner name", "nome do examinador", "examiner", "examinername":
			res.ExaminerName = val
		case "case number", "número do caso", "numero do caso", "casenumber":
			res.CaseNumber = val
		case "case name", "nome do caso", "casename":
			res.CaseName = val
		case "location", "case location", "local", "localização", "caselocation":
			res.CaseLocation = val
		case "evidence number", "número da evidência", "numero da evidencia", "evidencenumber":
			res.EvidenceNumber = val
		}
	}

	for depth > 0 {
		tok, err := sc.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		switch tok.Kind {
		case tokStart:
			depth++
			local := string(tok.Local)
			if local == "field" || local == "item" {
				curField = rawAttrVal(tok.Attrs, "name")
				textBuf.Reset()
			} else if depth == 2 {
				curField = local
				textBuf.Reset()
			}
		case tokText:
			if curField != "" {
				appendTokenText(&textBuf, tok)
			}
		case tokEnd:
			if curField != "" && depth == 2 {
				applyField(curField, unescapeXMLString(textBuf.Bytes()))
				curField = ""
				textBuf.Reset()
			}
			depth--
		}
	}
	return nil
}

func decodeExtractionInfo(sc *xmlScanner, startAttrs []rawAttr, getExt func(string) *extractionBuilder) error {
	applyAttrs := func(attrs []rawAttr) *extractionBuilder {
		id := rawAttrVal(attrs, "id", "extractionId")
		name := rawAttrVal(attrs, "name")
		extType := rawAttrVal(attrs, "type")
		devName := rawAttrVal(attrs, "deviceName", "device_name")
		fullName := rawAttrVal(attrs, "fullName", "full_name")
		indexNum := rawAttrVal(attrs, "index", "index_num")
		if id == "" && name == "" && extType == "" && devName == "" && fullName == "" {
			return nil
		}
		eb := getExt(id)
		if name != "" {
			eb.name = name
		}
		if extType != "" {
			eb.extType = extType
		}
		if devName != "" {
			eb.deviceName = devName
		}
		if fullName != "" {
			eb.fullName = fullName
		}
		if indexNum != "" {
			eb.indexNum = indexNum
		}
		return eb
	}

	curEB := applyAttrs(startAttrs)
	depth := 1
	var curKey string
	var textBuf bytes.Buffer

	for depth > 0 {
		tok, err := sc.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		switch tok.Kind {
		case tokStart:
			depth++
			local := string(tok.Local)
			if local == "extractionInfo" || local == "extraction" {
				if eb := applyAttrs(tok.Attrs); eb != nil {
					curEB = eb
				}
			} else if local == "item" || local == "field" {
				curKey = rawAttrVal(tok.Attrs, "name")
				if extID := rawAttrVal(tok.Attrs, "sourceExtraction", "extractionId"); extID != "" {
					curEB = getExt(extID)
				}
				textBuf.Reset()
			} else {
				curKey = local
				textBuf.Reset()
			}
		case tokText:
			if curKey != "" {
				appendTokenText(&textBuf, tok)
			}
		case tokEnd:
			if curKey != "" {
				val := unescapeXMLString(textBuf.Bytes())
				if val != "" {
					if curEB == nil {
						curEB = getExt("0")
					}
					switch strings.ToLower(curKey) {
					case "name":
						if curEB.name == "" {
							curEB.name = val
						}
					case "type":
						if curEB.extType == "" {
							curEB.extType = val
						}
					case "devicename", "device_name":
						if curEB.deviceName == "" {
							curEB.deviceName = val
						}
					case "fullname", "full_name":
						if curEB.fullName == "" {
							curEB.fullName = val
						}
					case "index", "index_num":
						if curEB.indexNum == "" {
							curEB.indexNum = val
						}
					default:
						curEB.addMeta(curKey, val)
					}
				}
				curKey = ""
				textBuf.Reset()
			}
			depth--
		}
	}
	return nil
}

func decodeRootMetadata(sc *xmlScanner, startAttrs []rawAttr, getExt func(string) *extractionBuilder) error {
	section := rawAttrVal(startAttrs, "section")
	defaultExtID := rawAttrVal(startAttrs, "sourceExtraction", "extractionId")

	if defaultExtID != "" && section != "" {
		eb := getExt(defaultExtID)
		if eb.section == "" {
			eb.section = section
		}
	}

	depth := 1
	var curItemName string
	var curItemExtID string
	var textBuf bytes.Buffer

	for depth > 0 {
		tok, err := sc.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		switch tok.Kind {
		case tokStart:
			depth++
			local := string(tok.Local)
			if local == "extractionInfo" {
				if err := decodeExtractionInfo(sc, tok.Attrs, getExt); err != nil {
					return err
				}
				depth--
				continue
			}
			if local == "item" || local == "field" {
				curItemName = rawAttrVal(tok.Attrs, "name")
				curItemExtID = firstNonEmpty(rawAttrVal(tok.Attrs, "sourceExtraction", "extractionId"), defaultExtID)
				textBuf.Reset()
			}
		case tokText:
			if curItemName != "" {
				appendTokenText(&textBuf, tok)
			}
		case tokEnd:
			if curItemName != "" && (string(tok.Local) == "item" || string(tok.Local) == "field") {
				val := unescapeXMLString(textBuf.Bytes())
				eb := getExt(curItemExtID)
				if section != "" && eb.section == "" {
					eb.section = section
				}
				eb.addMeta(curItemName, val)
				curItemName = ""
				curItemExtID = ""
				textBuf.Reset()
			}
			depth--
		}
	}
	return nil
}

func decodeImageElement(sc *xmlScanner, startAttrs []rawAttr) (*store.ImageRow, error) {
	row := &store.ImageRow{
		ExtractionID: rawAttrVal(startAttrs, "extractionId", "sourceExtraction"),
		ImageKey:     rawAttrVal(startAttrs, "key", "id", "name"),
		Path:         rawAttrVal(startAttrs, "path"),
		SizeRaw:      rawAttrVal(startAttrs, "size"),
		ImageType:    rawAttrVal(startAttrs, "type"),
		SHA256:       rawAttrVal(startAttrs, "sha256", "hash"),
	}

	depth := 1
	var curKey string
	var textBuf bytes.Buffer

	for depth > 0 {
		tok, err := sc.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		switch tok.Kind {
		case tokStart:
			depth++
			local := string(tok.Local)
			if local == "item" || local == "field" {
				curKey = rawAttrVal(tok.Attrs, "name")
				textBuf.Reset()
			} else {
				curKey = local
				textBuf.Reset()
			}
		case tokText:
			if curKey != "" {
				appendTokenText(&textBuf, tok)
			}
		case tokEnd:
			if curKey != "" {
				val := unescapeXMLString(textBuf.Bytes())
				if val != "" {
					switch strings.ToLower(curKey) {
					case "key", "imagekey", "image_key", "id":
						if row.ImageKey == "" {
							row.ImageKey = val
						}
					case "path", "local path":
						if row.Path == "" {
							row.Path = val
						}
					case "size", "size_bytes":
						if row.SizeRaw == "" {
							row.SizeRaw = val
						}
					case "type", "imagetype", "image_type":
						if row.ImageType == "" {
							row.ImageType = val
						}
					case "sha256", "sha-256", "hash":
						if row.SHA256 == "" {
							row.SHA256 = val
						}
					case "extractionid", "sourceextraction":
						if row.ExtractionID == "" {
							row.ExtractionID = val
						}
					}
				}
				curKey = ""
				textBuf.Reset()
			}
			depth--
		}
	}

	if row.SizeRaw != "" {
		clean := strings.ReplaceAll(strings.TrimSpace(row.SizeRaw), ",", "")
		if sz, err := strconv.ParseInt(clean, 10, 64); err == nil {
			row.SizeBytes = &sz
		}
	}
	return row, nil
}

func decodeMalwareScanner(sc *xmlScanner, res *ParseResult) error {
	depth := 1
	var curKey string
	var textBuf bytes.Buffer
	for depth > 0 {
		tok, err := sc.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		switch tok.Kind {
		case tokStart:
			depth++
			if sp := rawAttrVal(tok.Attrs, "ScanPerformed", "scanPerformed"); sp != "" && res.MalwareScanPerformed == "" {
				res.MalwareScanPerformed = sp
			}
			curKey = string(tok.Local)
			textBuf.Reset()
		case tokText:
			if curKey != "" {
				appendTokenText(&textBuf, tok)
			}
		case tokEnd:
			if strings.EqualFold(curKey, "ScanPerformed") && res.MalwareScanPerformed == "" {
				res.MalwareScanPerformed = unescapeXMLString(textBuf.Bytes())
			}
			curKey = ""
			textBuf.Reset()
			depth--
		}
	}
	return nil
}

func isWantedFileItem(name string) bool {
	switch strings.ToLower(name) {
	case "local path", "physical path", "physicalpath",
		"logical path", "logicalpath", "path",
		"md5", "tag", "tags", "name", "filename", "file_name",
		"size", "modifytime", "creationtime":
		return true
	default:
		return false
	}
}

func decodeFileElement(sc *xmlScanner, startAttrs []rawAttr, defaultExtID string, cutoffEpoch int64, defaultLoc *time.Location) (*store.FileRow, error) {
	row := &store.FileRow{
		ExtractionID: firstNonEmpty(rawAttrVal(startAttrs, "extractionId", "sourceExtraction"), defaultExtID),
		FS:           rawAttrVal(startAttrs, "fs"),
		FSID:         rawAttrVal(startAttrs, "fsid"),
		LogicalPath:  rawAttrVal(startAttrs, "path"),
		PhysicalPath: rawAttrVal(startAttrs, "physicalPath", "localPath"),
		FileName:     rawAttrVal(startAttrs, "name", "fileName"),
		MD5:          rawAttrVal(startAttrs, "md5"),
	}
	if szStr := rawAttrVal(startAttrs, "size"); szStr != "" {
		if sz, err := strconv.ParseInt(szStr, 10, 64); err == nil {
			row.SizeBytes = sz
		}
	}

	var createRaw, createFormatted string
	var modRaw, modFormatted string
	var tags []string

	if tagAttr := rawAttrVal(startAttrs, "tag", "tags"); tagAttr != "" {
		tags = append(tags, tagAttr)
	}

	depth := 1
	captureText := false
	var curItemName string
	var curTSName string
	var curTSFormatted string
	var textBuf bytes.Buffer

	for depth > 0 {
		tok, err := sc.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		switch tok.Kind {
		case tokStart:
			depth++
			local := string(tok.Local)
			captureText = false
			textBuf.Reset()
			switch local {
			case "timestamp":
				curTSName = rawAttrVal(tok.Attrs, "name")
				curTSFormatted = rawAttrVal(tok.Attrs, "formattedTimestamp")
				if curTSName != "" {
					captureText = true
				}
			case "item", "field":
				curItemName = rawAttrVal(tok.Attrs, "name")
				curTSFormatted = rawAttrVal(tok.Attrs, "formattedTimestamp")
				// Only buffer text if this item is one we actually store! (Zero copy on large unused metadata items!)
				captureText = isWantedFileItem(curItemName)
			case "ModifyTime", "CreationTime":
				curTSName = local
				curTSFormatted = rawAttrVal(tok.Attrs, "formattedTimestamp")
				captureText = true
			case "tag", "physicalPath", "logicalPath", "md5":
				captureText = true
			}

		case tokText:
			if captureText {
				appendTokenText(&textBuf, tok)
			}

		case tokEnd:
			local := string(tok.Local)
			var txt string
			if captureText && textBuf.Len() > 0 {
				txt = unescapeXMLString(textBuf.Bytes())
			}

			switch local {
			case "timestamp", "ModifyTime", "CreationTime":
				switch strings.ToLower(curTSName) {
				case "modifytime", "modified", "modificationtime", "mtime":
					if curTSFormatted != "" {
						modFormatted = curTSFormatted
					}
					if txt != "" {
						modRaw = txt
					}
				case "creationtime", "created", "ctime":
					if curTSFormatted != "" {
						createFormatted = curTSFormatted
					}
					if txt != "" {
						createRaw = txt
					}
				}
				curTSName = ""
				curTSFormatted = ""

			case "item", "field":
				if captureText {
					switch strings.ToLower(curItemName) {
					case "local path", "physical path", "physicalpath":
						if txt != "" && row.PhysicalPath == "" {
							row.PhysicalPath = txt
						}
					case "logical path", "logicalpath", "path":
						if txt != "" && row.LogicalPath == "" {
							row.LogicalPath = txt
						}
					case "md5":
						if txt != "" && row.MD5 == "" {
							row.MD5 = txt
						}
					case "tag", "tags":
						if txt != "" {
							tags = append(tags, txt)
						}
					case "name", "filename", "file_name":
						if txt != "" && row.FileName == "" {
							row.FileName = txt
						}
					case "size":
						if row.SizeBytes == 0 && txt != "" {
							if sz, err := strconv.ParseInt(txt, 10, 64); err == nil {
								row.SizeBytes = sz
							}
						}
					case "modifytime":
						if curTSFormatted != "" {
							modFormatted = curTSFormatted
						}
						if txt != "" {
							modRaw = txt
						}
					case "creationtime":
						if curTSFormatted != "" {
							createFormatted = curTSFormatted
						}
						if txt != "" {
							createRaw = txt
						}
					}
				}
				curItemName = ""
				curTSFormatted = ""

			case "tag":
				if txt != "" {
					tags = append(tags, txt)
				}
			case "physicalPath":
				if txt != "" && row.PhysicalPath == "" {
					row.PhysicalPath = txt
				}
			case "logicalPath":
				if txt != "" && row.LogicalPath == "" {
					row.LogicalPath = txt
				}
			case "md5":
				if txt != "" && row.MD5 == "" {
					row.MD5 = txt
				}
			}

			captureText = false
			textBuf.Reset()
			depth--
		}
	}

	// Derive file_name if not explicitly set
	if row.FileName == "" {
		srcPath := firstNonEmpty(row.LogicalPath, row.PhysicalPath)
		if srcPath != "" {
			if strings.IndexByte(srcPath, '\\') >= 0 {
				srcPath = strings.ReplaceAll(srcPath, "\\", "/")
			}
			row.FileName = path.Base(srcPath)
		}
	}

	if len(tags) == 1 {
		row.Tag = tags[0]
	} else if len(tags) > 1 {
		seen := make(map[string]bool, len(tags))
		dedup := make([]string, 0, len(tags))
		for _, tg := range tags {
			tg = strings.TrimSpace(tg)
			if tg != "" && !seen[tg] {
				seen[tg] = true
				dedup = append(dedup, tg)
			}
		}
		row.Tag = strings.Join(dedup, ", ")
	}
	if row.Tag == "" {
		row.Tag = "Sem Tag"
	}

	// Parse CreationTime and ModifyTime prioritizing formattedTimestamp over text
	var createEpoch int64
	var createValid bool
	if createFormatted != "" {
		createEpoch, row.CreatedUTC, createValid = forensics.ParseTimestamp(createFormatted, defaultLoc)
	}
	if !createValid && createRaw != "" {
		createEpoch, row.CreatedUTC, createValid = forensics.ParseTimestamp(createRaw, defaultLoc)
	}
	if createValid {
		ep := createEpoch
		row.CreatedEpoch = &ep
	}

	var modEpoch int64
	var modValid bool
	if modFormatted != "" {
		modEpoch, row.ModifiedUTC, modValid = forensics.ParseTimestamp(modFormatted, defaultLoc)
	}
	if !modValid && modRaw != "" {
		modEpoch, row.ModifiedUTC, modValid = forensics.ParseTimestamp(modRaw, defaultLoc)
	}
	if modValid {
		ep := modEpoch
		row.ModifiedEpoch = &ep
	}

	// Independent forensic boolean flags (no else-if bug!)
	row.IsAfterCutoff = modValid && modEpoch >= cutoffEpoch
	row.IsTimestampManipulated = modValid && createValid && modEpoch < createEpoch

	if row.IsAfterCutoff {
		row.ImportantDBDesc = forensics.MatchImportantDatabase(row.FileName)
	}

	return row, nil
}

// decodeModelElement decodes a single <model> subtree.
// For top-level temporal models (when !allTimestamps), if the anchor timestamp field is seen and is < cutoffEpoch,
// it immediately skips the rest of the <model> subtree with zero further allocations!
func decodeModelElement(
	sc *xmlScanner,
	startAttrs []rawAttr,
	inheritedExtID string,
	modelType string,
	cutoffEpoch int64,
	allTimestamps bool,
	defaultLoc *time.Location,
) (*RawModel, error) {
	m := &RawModel{
		Type:               modelType,
		ID:                 rawAttrVal(startAttrs, "id"),
		ExtractionID:       firstNonEmpty(rawAttrVal(startAttrs, "extractionId", "sourceExtraction"), inheritedExtID),
		DeletedState:       rawAttrVal(startAttrs, "deleted_state"),
		DecodingConfidence: rawAttrVal(startAttrs, "decoding_confidence"),
		IsRelated:          rawAttrVal(startAttrs, "isrelated"),
		SourceIndex:        rawAttrVal(startAttrs, "source_index"),
		Labels:             rawAttrVal(startAttrs, "labels"),
	}

	// Early-discard anchor field check for top-level temporal models
	var earlyAnchor string
	if !allTimestamps && defaultLoc != nil {
		if spec, ok := ModelRegistry[modelType]; ok && spec.HasTemporalFilter {
			earlyAnchor = spec.AnchorField
		}
	}

	for {
		tok, err := sc.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return m, nil
			}
			return nil, err
		}

		switch tok.Kind {
		case tokStart:
			local := string(tok.Local)
			switch local {
			case "field":
				fname := rawAttrVal(tok.Attrs, "name")
				rv, err := decodeSingleField(sc, tok.Attrs)
				if err != nil {
					return nil, err
				}
				if fname != "" {
					if earlyAnchor != "" && strings.EqualFold(fname, earlyAnchor) {
						var ep int64
						var valid bool
						if rv.FormattedTimestamp != "" {
							ep, _, valid = forensics.ParseTimestamp(rv.FormattedTimestamp, defaultLoc)
						}
						if !valid && rv.Text != "" {
							ep, _, valid = forensics.ParseTimestamp(rv.Text, defaultLoc)
						}
						if valid && ep < cutoffEpoch {
							// Early discard! Skip remaining children of this <model> with zero allocation!
							if err := sc.skipElementFast(); err != nil {
								return nil, err
							}
							return nil, nil
						}
					}
					if m.Fields == nil {
						m.Fields = make(map[string]RawValue, 8)
					}
					m.Fields[fname] = rv
				}

			case "multiField":
				fname := rawAttrVal(tok.Attrs, "name")
				vals, err := decodeMultiField(sc)
				if err != nil {
					return nil, err
				}
				if fname != "" && len(vals) > 0 {
					if m.MultiFields == nil {
						m.MultiFields = make(map[string][]RawValue, 4)
					}
					m.MultiFields[fname] = append(m.MultiFields[fname], vals...)
				}

			case "modelField":
				fname := rawAttrVal(tok.Attrs, "name")
				child, err := decodeModelField(sc, m.ExtractionID)
				if err != nil {
					return nil, err
				}
				if fname != "" && child != nil {
					if m.ModelFields == nil {
						m.ModelFields = make(map[string]*RawModel, 4)
					}
					m.ModelFields[fname] = child
				}

			case "multiModelField":
				fname := rawAttrVal(tok.Attrs, "name")
				children, err := decodeMultiModelField(sc, m.ExtractionID)
				if err != nil {
					return nil, err
				}
				if fname != "" && len(children) > 0 {
					if m.MultiModelFields == nil {
						m.MultiModelFields = make(map[string][]*RawModel, 4)
					}
					m.MultiModelFields[fname] = append(m.MultiModelFields[fname], children...)
				}

			case "nodeField":
				fname := rawAttrVal(tok.Attrs, "name")
				idName, err := decodeNodeField(sc)
				if err != nil {
					return nil, err
				}
				if fname != "" && idName != "" {
					if m.NodeFields == nil {
						m.NodeFields = make(map[string]string, 2)
					}
					m.NodeFields[fname] = idName
				}

			case "jumptargets":
				targets, err := decodeJumpTargets(sc)
				if err != nil {
					return nil, err
				}
				if len(targets) > 0 {
					m.JumpTargets = append(m.JumpTargets, targets...)
				}

			default:
				if err := sc.skipElementFast(); err != nil {
					return nil, err
				}
			}

		case tokEnd:
			return m, nil
		}
	}
}

func decodeSingleField(sc *xmlScanner, startAttrs []rawAttr) (RawValue, error) {
	rv := RawValue{
		Type:               rawAttrVal(startAttrs, "type"),
		FormattedTimestamp: rawAttrVal(startAttrs, "formattedTimestamp"),
	}
	var directText bytes.Buffer
	var valueText bytes.Buffer
	inValue := false
	hasValueTag := false
	depth := 1

	for depth > 0 {
		tok, err := sc.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return rv, err
		}
		switch tok.Kind {
		case tokStart:
			depth++
			if string(tok.Local) == "value" {
				inValue = true
				hasValueTag = true
				if ft := rawAttrVal(tok.Attrs, "formattedTimestamp"); ft != "" {
					rv.FormattedTimestamp = ft
				}
				if vt := rawAttrVal(tok.Attrs, "type"); vt != "" {
					rv.Type = vt
				}
			}
		case tokText:
			if inValue {
				appendTokenText(&valueText, tok)
			} else {
				appendTokenText(&directText, tok)
			}
		case tokEnd:
			if string(tok.Local) == "value" {
				inValue = false
			}
			depth--
		}
	}
	if hasValueTag {
		rv.Text = unescapeXMLString(valueText.Bytes())
	} else {
		rv.Text = unescapeXMLString(directText.Bytes())
	}
	return rv, nil
}

func decodeMultiField(sc *xmlScanner) ([]RawValue, error) {
	var vals []RawValue
	depth := 1
	inValue := false
	var cur RawValue
	var buf bytes.Buffer

	for depth > 0 {
		tok, err := sc.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return vals, err
		}
		switch tok.Kind {
		case tokStart:
			depth++
			if string(tok.Local) == "value" {
				inValue = true
				cur = RawValue{
					Type:               rawAttrVal(tok.Attrs, "type"),
					FormattedTimestamp: rawAttrVal(tok.Attrs, "formattedTimestamp"),
				}
				buf.Reset()
			}
		case tokText:
			if inValue {
				appendTokenText(&buf, tok)
			}
		case tokEnd:
			if string(tok.Local) == "value" && inValue {
				cur.Text = unescapeXMLString(buf.Bytes())
				vals = append(vals, cur)
				inValue = false
				buf.Reset()
			}
			depth--
		}
	}
	return vals, nil
}

func decodeModelField(sc *xmlScanner, inheritedExtID string) (*RawModel, error) {
	var child *RawModel
	depth := 1
	for depth > 0 {
		tok, err := sc.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return child, err
		}
		switch tok.Kind {
		case tokStart:
			depth++
			if string(tok.Local) == "model" && child == nil {
				mType := rawAttrVal(tok.Attrs, "type")
				m, err := decodeModelElement(sc, tok.Attrs, inheritedExtID, mType, 0, true, nil)
				if err != nil {
					return nil, err
				}
				child = m
				depth--
			}
		case tokEnd:
			depth--
		}
	}
	return child, nil
}

func decodeMultiModelField(sc *xmlScanner, inheritedExtID string) ([]*RawModel, error) {
	var children []*RawModel
	depth := 1
	for depth > 0 {
		tok, err := sc.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return children, err
		}
		switch tok.Kind {
		case tokStart:
			depth++
			if string(tok.Local) == "model" {
				mType := rawAttrVal(tok.Attrs, "type")
				m, err := decodeModelElement(sc, tok.Attrs, inheritedExtID, mType, 0, true, nil)
				if err != nil {
					return nil, err
				}
				if m != nil {
					children = append(children, m)
				}
				depth--
			}
		case tokEnd:
			depth--
		}
	}
	return children, nil
}

func decodeNodeField(sc *xmlScanner) (string, error) {
	var idName string
	var textBuf bytes.Buffer
	inID := false
	depth := 1
	for depth > 0 {
		tok, err := sc.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return idName, err
		}
		switch tok.Kind {
		case tokStart:
			depth++
			if string(tok.Local) == "id" {
				if n := rawAttrVal(tok.Attrs, "name"); n != "" {
					idName = n
				}
				inID = true
				textBuf.Reset()
			}
		case tokText:
			if inID {
				appendTokenText(&textBuf, tok)
			}
		case tokEnd:
			if string(tok.Local) == "id" && inID {
				if idName == "" {
					idName = unescapeXMLString(textBuf.Bytes())
				}
				inID = false
			}
			depth--
		}
	}
	return idName, nil
}

func decodeJumpTargets(sc *xmlScanner) ([]string, error) {
	var targets []string
	var buf bytes.Buffer
	inTarget := false
	depth := 1
	for depth > 0 {
		tok, err := sc.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return targets, err
		}
		switch tok.Kind {
		case tokStart:
			depth++
			if strings.EqualFold(string(tok.Local), "targetid") {
				inTarget = true
				buf.Reset()
			}
		case tokText:
			if inTarget {
				appendTokenText(&buf, tok)
			}
		case tokEnd:
			if strings.EqualFold(string(tok.Local), "targetid") && inTarget {
				if s := unescapeXMLString(buf.Bytes()); s != "" {
					targets = append(targets, s)
				}
				inTarget = false
			}
			depth--
		}
	}
	return targets, nil
}
