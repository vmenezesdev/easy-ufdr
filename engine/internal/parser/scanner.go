package parser

import (
	"bytes"
	"html"
	"io"
	"strings"
)

type tokenKind uint8

const (
	tokNone tokenKind = iota
	tokStart
	tokEnd
	tokText
)

type rawAttr struct {
	Local []byte
	Val   []byte
}

type xmlToken struct {
	Kind    tokenKind
	Local   []byte
	Attrs   []rawAttr
	Text    []byte
	IsCDATA bool
}

// xmlScanner is a high-throughput, SIMD-accelerated streaming XML tokenizer with O(1) RAM.
// Returned slices in xmlToken are valid until the next call to Next().
type xmlScanner struct {
	r          io.Reader
	buf        []byte
	pos        int
	end        int
	eof        bool
	pendingEnd []byte
	attrs      []rawAttr
	encChecked bool
}

func newXMLScanner(r io.Reader) *xmlScanner {
	return &xmlScanner{
		r:     r,
		buf:   make([]byte, 1024*1024), // 1 MB fixed ring-like buffer
		attrs: make([]rawAttr, 0, 16),
	}
}

func (s *xmlScanner) refill() error {
	if s.eof {
		return io.EOF
	}
	rem := s.end - s.pos
	if rem > 0 && s.pos > 0 {
		copy(s.buf, s.buf[s.pos:s.end])
	}
	s.pos = 0
	s.end = rem

	// Grow buffer if completely full (only happens if a single tag/comment exceeds current buffer size)
	if s.end == len(s.buf) {
		newBuf := make([]byte, len(s.buf)*2)
		copy(newBuf, s.buf[:s.end])
		s.buf = newBuf
	}

	n, err := s.r.Read(s.buf[s.end:])
	s.end += n
	if err != nil {
		if err == io.EOF {
			s.eof = true
			if n == 0 && s.end == s.pos {
				return io.EOF
			}
			return nil
		}
		return err
	}
	return nil
}

// ensureBytes ensures at least need bytes are buffered (unless EOF is reached).
func (s *xmlScanner) ensureBytes(need int) error {
	for s.end-s.pos < need && !s.eof {
		if err := s.refill(); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
	return nil
}

// Next advances to the next Start, End, or Text token.
func (s *xmlScanner) Next() (xmlToken, error) {
	if s.pendingEnd != nil {
		name := s.pendingEnd
		s.pendingEnd = nil
		return xmlToken{Kind: tokEnd, Local: name}, nil
	}

	for {
		if s.pos >= s.end {
			if err := s.refill(); err != nil {
				return xmlToken{}, err
			}
			if s.pos >= s.end {
				return xmlToken{}, io.EOF
			}
		}

		// Skip UTF-8 BOM at start of stream
		if !s.encChecked && s.pos == 0 {
			_ = s.ensureBytes(3)
			if s.end-s.pos >= 3 && s.buf[0] == 0xEF && s.buf[1] == 0xBB && s.buf[2] == 0xBF {
				s.pos += 3
			}
		}

		if s.buf[s.pos] != '<' {
			// Scan text chunk up to next '<' using SIMD bytes.IndexByte!
			idx := bytes.IndexByte(s.buf[s.pos:s.end], '<')
			if idx >= 0 {
				txt := s.buf[s.pos : s.pos+idx]
				s.pos += idx
				return xmlToken{Kind: tokText, Text: txt}, nil
			}
			// No '<' in current buffer: emit available chunk directly (streaming O(1) RAM)
			txt := s.buf[s.pos:s.end]
			s.pos = s.end
			return xmlToken{Kind: tokText, Text: txt}, nil
		}

		// At '<'
		if err := s.ensureBytes(9); err != nil {
			return xmlToken{}, err
		}
		avail := s.end - s.pos
		if avail < 2 {
			return xmlToken{}, io.EOF
		}

		next := s.buf[s.pos+1]
		switch next {
		case '?':
			// Processing instruction or <?xml ...?>
			if err := s.handlePI(); err != nil {
				return xmlToken{}, err
			}
			continue

		case '!':
			// Comment <!-- ... -->, CDATA <![CDATA[ ... ]]>, or DOCTYPE <!DOCTYPE ...>
			if avail >= 4 && s.buf[s.pos+2] == '-' && s.buf[s.pos+3] == '-' {
				s.pos += 4
				if err := s.skipUntil(commentEnd); err != nil {
					return xmlToken{}, err
				}
				continue
			}
			if avail >= 9 && bytes.Equal(s.buf[s.pos:s.pos+9], cdataStart) {
				s.pos += 9
				data, err := s.readUntil(cdataEnd)
				if err != nil {
					return xmlToken{}, err
				}
				return xmlToken{Kind: tokText, Text: data, IsCDATA: true}, nil
			}
			// DOCTYPE or other declaration
			s.pos += 2
			if err := s.skipDeclaration(); err != nil {
				return xmlToken{}, err
			}
			continue

		case '/':
			// End element </ns:name>
			s.pos += 2
			raw, err := s.readUntilByte('>')
			if err != nil {
				return xmlToken{}, err
			}
			name := trimXMLSpace(raw)
			return xmlToken{Kind: tokEnd, Local: localNameBytes(name)}, nil

		default:
			s.encChecked = true
			return s.parseStartTag()
		}
	}
}

var (
	commentEnd = []byte("-->")
	cdataStart = []byte("<![CDATA[")
	cdataEnd   = []byte("]]>")
	piEnd      = []byte("?>")
)

func (s *xmlScanner) handlePI() error {
	s.pos += 2 // skip "<?"
	pi, err := s.readUntil(piEnd)
	if err != nil {
		return err
	}
	if !s.encChecked {
		s.encChecked = true
		if len(pi) >= 3 && strings.EqualFold(string(pi[:3]), "xml") {
			if enc := extractPIEncoding(pi); enc != "" {
				cs := strings.ToLower(enc)
				if cs != "utf-8" && cs != "utf8" && cs != "us-ascii" && cs != "ascii" {
					// Switch underlying reader to charset decoder!
					rem := make([]byte, s.end-s.pos)
					copy(rem, s.buf[s.pos:s.end])
					combined := io.MultiReader(bytes.NewReader(rem), s.r)
					decodedR, err := charsetReader(enc, combined)
					if err == nil && decodedR != nil {
						s.r = decodedR
						s.pos = 0
						s.end = 0
						s.eof = false
					}
				}
			}
		}
	}
	return nil
}

func extractPIEncoding(pi []byte) string {
	lower := strings.ToLower(string(pi))
	idx := strings.Index(lower, "encoding")
	if idx < 0 {
		return ""
	}
	rest := string(pi[idx+8:])
	eq := strings.IndexByte(rest, '=')
	if eq < 0 {
		return ""
	}
	rest = strings.TrimSpace(rest[eq+1:])
	if len(rest) < 2 {
		return ""
	}
	quote := rest[0]
	if quote != '"' && quote != '\'' {
		return ""
	}
	end := strings.IndexByte(rest[1:], quote)
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(rest[1 : 1+end])
}

func (s *xmlScanner) skipUntil(delim []byte) error {
	for {
		idx := bytes.Index(s.buf[s.pos:s.end], delim)
		if idx >= 0 {
			s.pos += idx + len(delim)
			return nil
		}
		// Keep last len(delim)-1 bytes in case delimiter straddles buffer boundary
		keep := len(delim) - 1
		if s.end-s.pos > keep {
			s.pos = s.end - keep
		}
		if err := s.refill(); err != nil {
			if err == io.EOF {
				s.pos = s.end
				return nil
			}
			return err
		}
	}
}

func (s *xmlScanner) skipDeclaration() error {
	depth := 1
	for depth > 0 {
		if s.pos >= s.end {
			if err := s.refill(); err != nil {
				return nil
			}
		}
		b := s.buf[s.pos]
		s.pos++
		if b == '<' {
			depth++
		} else if b == '>' {
			depth--
		}
	}
	return nil
}

func (s *xmlScanner) readUntil(delim []byte) ([]byte, error) {
	for {
		idx := bytes.Index(s.buf[s.pos:s.end], delim)
		if idx >= 0 {
			out := s.buf[s.pos : s.pos+idx]
			s.pos += idx + len(delim)
			return out, nil
		}
		if err := s.refill(); err != nil {
			if err == io.EOF {
				out := s.buf[s.pos:s.end]
				s.pos = s.end
				return out, nil
			}
			return nil, err
		}
	}
}

func (s *xmlScanner) readUntilByte(delim byte) ([]byte, error) {
	for {
		idx := bytes.IndexByte(s.buf[s.pos:s.end], delim)
		if idx >= 0 {
			out := s.buf[s.pos : s.pos+idx]
			s.pos += idx + 1
			return out, nil
		}
		if err := s.refill(); err != nil {
			if err == io.EOF {
				out := s.buf[s.pos:s.end]
				s.pos = s.end
				return out, nil
			}
			return nil, err
		}
	}
}

// readTagContent reads bytes after '<' up to the closing '>' that is NOT inside quotes.
func (s *xmlScanner) readTagContent() ([]byte, error) {
	scanFrom := 0
	var quote byte
	for {
		window := s.buf[s.pos:s.end]
		for i := scanFrom; i < len(window); i++ {
			c := window[i]
			if quote != 0 {
				if c == quote {
					quote = 0
				}
				continue
			}
			if c == '"' || c == '\'' {
				quote = c
			} else if c == '>' {
				out := window[:i]
				s.pos += i + 1
				return out, nil
			}
		}
		scanFrom = len(window)
		if err := s.refill(); err != nil {
			if err == io.EOF {
				out := s.buf[s.pos:s.end]
				s.pos = s.end
				return out, nil
			}
			return nil, err
		}
	}
}

func (s *xmlScanner) parseStartTag() (xmlToken, error) {
	s.pos++ // skip '<'
	raw, err := s.readTagContent()
	if err != nil {
		return xmlToken{}, err
	}

	n := len(raw)
	for n > 0 && isXMLSpace(raw[n-1]) {
		n--
	}
	selfClosing := false
	if n > 0 && raw[n-1] == '/' {
		selfClosing = true
		n--
	}
	raw = raw[:n]

	// Read tag name
	i := 0
	for i < len(raw) && isXMLSpace(raw[i]) {
		i++
	}
	nameStart := i
	for i < len(raw) && !isXMLSpace(raw[i]) {
		i++
	}
	local := localNameBytes(raw[nameStart:i])

	// Parse attributes into reusable slice (0 heap allocs!)
	s.attrs = s.attrs[:0]
	for i < len(raw) {
		for i < len(raw) && isXMLSpace(raw[i]) {
			i++
		}
		if i >= len(raw) {
			break
		}
		kStart := i
		for i < len(raw) && raw[i] != '=' && !isXMLSpace(raw[i]) {
			i++
		}
		kEnd := i
		for i < len(raw) && isXMLSpace(raw[i]) {
			i++
		}
		if i >= len(raw) || raw[i] != '=' {
			continue
		}
		i++ // skip '='
		for i < len(raw) && isXMLSpace(raw[i]) {
			i++
		}
		if i >= len(raw) {
			break
		}
		var vStart, vEnd int
		if raw[i] == '"' || raw[i] == '\'' {
			q := raw[i]
			i++
			vStart = i
			for i < len(raw) && raw[i] != q {
				i++
			}
			vEnd = i
			if i < len(raw) {
				i++ // skip closing quote
			}
		} else {
			vStart = i
			for i < len(raw) && !isXMLSpace(raw[i]) {
				i++
			}
			vEnd = i
		}
		if kEnd > kStart {
			s.attrs = append(s.attrs, rawAttr{
				Local: localNameBytes(raw[kStart:kEnd]),
				Val:   raw[vStart:vEnd],
			})
		}
	}

	if selfClosing {
		s.pendingEnd = local
	}

	return xmlToken{
		Kind:  tokStart,
		Local: local,
		Attrs: s.attrs,
	}, nil
}

func isXMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func trimXMLSpace(b []byte) []byte {
	start := 0
	for start < len(b) && isXMLSpace(b[start]) {
		start++
	}
	end := len(b)
	for end > start && isXMLSpace(b[end-1]) {
		end--
	}
	return b[start:end]
}

func localNameBytes(b []byte) []byte {
	if idx := bytes.LastIndexByte(b, ':'); idx >= 0 {
		return b[idx+1:]
	}
	return b
}

func unescapeXMLString(b []byte) string {
	b = trimXMLSpace(b)
	if len(b) == 0 {
		return ""
	}
	if bytes.IndexByte(b, '&') < 0 {
		return string(b)
	}
	return strings.TrimSpace(html.UnescapeString(string(b)))
}

func rawAttrVal(attrs []rawAttr, names ...string) string {
	for _, want := range names {
		for _, a := range attrs {
			if string(a.Local) == want {
				return unescapeXMLString(a.Val)
			}
		}
	}
	for _, want := range names {
		for _, a := range attrs {
			if strings.EqualFold(string(a.Local), want) {
				return unescapeXMLString(a.Val)
			}
		}
	}
	return ""
}

// skipElementFast skips all tokens until the matching closing tag without allocating anything.
func (s *xmlScanner) skipElementFast() error {
	depth := 1
	for depth > 0 {
		tok, err := s.Next()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		switch tok.Kind {
		case tokStart:
			depth++
		case tokEnd:
			depth--
		}
	}
	return nil
}
