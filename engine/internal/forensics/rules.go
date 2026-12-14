package forensics

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"

	RankCritical = 0
	RankHigh     = 1
	RankMedium   = 2
	RankLow      = 3

	CategoryModifyTimeManipulation = "MODIFY_TIME_MANIPULATION"
	CategoryFilesAfterDate         = "FILES_AFTER_DATE"
	CategoryMetadataAlert          = "METADATA_ALERT"
)

var (
	tzRegex            = regexp.MustCompile(`(?i)^(?:(UTC|GMT)\s*)?([+-])(\d{1,2})(?::?(\d{2}))?$`)
	trailingTZParenRe  = regexp.MustCompile(`(?i)\s*\((UTC|GMT)?\s*([+-]\d{1,2}(?::?\d{2})?|Z)\)\s*$`)
	trailingTZTextRe   = regexp.MustCompile(`(?i)\s+(UTC|GMT)([+-]\d{1,2}(?::?\d{2})?)?\s*$`)
	integrityOKRe      = regexp.MustCompile(`(?i)^(pass|ok|good|success)$`)
	malwareScanOKRe    = regexp.MustCompile(`(?i)^(yes|true|sim)$`)
	sha256HexRe        = regexp.MustCompile(`\b([a-fA-F0-9]{64})\b`)
)

// MobileDatabases maps lowercase filename to forensic description (17 Android + 13 iOS = 30).
var MobileDatabases = map[string]string{
	// Android (17)
	"contacts2.db":        "Android: Contatos do sistema (Contacts Provider)",
	"mmssms.db":           "Android: Mensagens SMS e MMS",
	"calllog.db":          "Android: Registro de chamadas telefônicas",
	"browser.db":          "Android: Histórico e dados do navegador padrão",
	"webview.db":          "Android: Dados de formulários e cache do WebView",
	"msgstore.db":         "Android: Banco de mensagens do WhatsApp",
	"facebook.db":         "Android: Dados locais do aplicativo Facebook",
	"messenger":           "Android: Dados locais do Facebook Messenger",
	"telegram.db":         "Android: Banco de mensagens e cache do Telegram",
	"accounts.db":         "Android: Contas configuradas no dispositivo",
	"usage-history.db":    "Android: Histórico de uso de aplicativos",
	"appops.db":           "Android: Permissões e operações de aplicativos (AppOps)",
	"events.db":           "Android: Eventos de sistema e calendário",
	"wpa_supplicant.conf": "Android: Credenciais e histórico de redes Wi-Fi",
	"wificonfigstore.xml": "Android: Configuração e histórico de redes Wi-Fi",
	"location.db":         "Android: Registros de geolocalização",
	"networklocation.db":  "Android: Histórico de localização baseada em rede",

	// iOS (13)
	"sms.db":                        "iOS: Mensagens SMS, MMS e iMessage",
	"addressbook.sqlitedb":          "iOS: Agenda de contatos",
	"callhistory.storedata":         "iOS: Histórico de chamadas (incluindo FaceTime/VoIP)",
	"history.db":                    "iOS: Histórico de navegação do Safari",
	"knowledgec.db":                 "iOS: Padrões de uso, tela, apps e contexto (KnowledgeC)",
	"aggregate.db":                  "iOS: Estatísticas agregadas de uso do sistema",
	"cache":                         "iOS: Cache de aplicativos/sistema iOS",
	"wifi.plist":                    "iOS: Redes Wi-Fi conhecidas e timestamps de conexão",
	"notes.sqlite":                  "iOS: Notas do aplicativo Apple Notes",
	"accounts3.sqlite":              "iOS: Contas Apple, e-mail e redes configuradas",
	"chatstorage.sqlite":            "iOS: Banco de mensagens do WhatsApp",
	"com.apple.mobilemail":          "iOS: Dados e preferências do Apple Mail",
	"com.apple.springboard.plist":   "iOS: Layout de ícones e apps instalados (SpringBoard)",
}

// MatchImportantDatabase returns the forensic description if fileName matches one of the 30 mobile DBs.
func MatchImportantDatabase(fileName string) string {
	clean := strings.TrimSpace(fileName)
	if clean == "" {
		return ""
	}
	clean = strings.ReplaceAll(clean, "\\", "/")
	base := strings.ToLower(path.Base(clean))
	return MobileDatabases[base]
}

// ParseTimezone parses strings like Z, UTC, GMT, UTC-3, UTC+02:00, -03:00, -0300, +5:30.
func ParseTimezone(tz string) (*time.Location, string, error) {
	s := strings.TrimSpace(tz)
	if s == "" {
		return nil, "", fmt.Errorf("fuso horário vazio")
	}
	upper := strings.ToUpper(s)
	if upper == "Z" || upper == "UTC" || upper == "GMT" || upper == "UTC+0" || upper == "UTC-0" || upper == "UTC+00:00" || upper == "UTC-00:00" || upper == "+00:00" || upper == "-00:00" || upper == "+0000" || upper == "-0000" {
		return time.UTC, "UTC", nil
	}

	m := tzRegex.FindStringSubmatch(s)
	if m == nil {
		return nil, "", fmt.Errorf("fuso horário inválido: %q", tz)
	}
	sign := 1
	if m[2] == "-" {
		sign = -1
	}
	hours, err := strconv.Atoi(m[3])
	if err != nil || hours > 14 {
		return nil, "", fmt.Errorf("horas fora do intervalo em fuso horário: %q", tz)
	}
	mins := 0
	if m[4] != "" {
		mins, err = strconv.Atoi(m[4])
		if err != nil || mins >= 60 {
			return nil, "", fmt.Errorf("minutos fora do intervalo em fuso horário: %q", tz)
		}
	}
	if hours == 14 && mins > 0 {
		return nil, "", fmt.Errorf("offset fora do intervalo em fuso horário: %q", tz)
	}

	offsetSeconds := sign * (hours*3600 + mins*60)
	if offsetSeconds == 0 {
		return time.UTC, "UTC", nil
	}

	signStr := "+"
	if sign < 0 {
		signStr = "-"
	}
	var canonical string
	if mins == 0 {
		canonical = fmt.Sprintf("UTC%s%d", signStr, hours)
	} else {
		canonical = fmt.Sprintf("UTC%s%02d:%02d", signStr, hours, mins)
	}
	return time.FixedZone(canonical, offsetSeconds), canonical, nil
}

// ParseCutoff parses a cutoff date/time string using defaultLoc if the input has no timezone.
func ParseCutoff(raw string, defaultLoc *time.Location) (int64, string, error) {
	epoch, iso, ok := ParseTimestamp(raw, defaultLoc)
	if !ok {
		return 0, "", fmt.Errorf("data/hora de corte inválida: %q", raw)
	}
	return epoch, iso, nil
}

var (
	zonedLayouts = []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999-0700",
		"2006-01-02T15:04:05-0700",
		"2006-01-02T15:04-07:00",
		"2006-01-02T15:04-0700",
		"2006-01-02T15:04Z07:00",
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05Z07:00",
		"2006-01-02 15:04:05.999999999-0700",
		"2006-01-02 15:04:05-0700",
		"2006-01-02 15:04:05 -07:00",
		"2006-01-02 15:04:05 -0700",
		"2006-01-02 15:04Z07:00",
		"2006-01-02 15:04 -07:00",
		"02/01/2006 15:04:05.999999999Z07:00",
		"02/01/2006 15:04:05Z07:00",
		"02/01/2006 15:04:05 -07:00",
		"02/01/2006 15:04:05 -0700",
		"02/01/2006 15:04Z07:00",
		"02/01/2006 15:04 -07:00",
		time.RFC1123Z,
		time.RFC1123,
	}

	naiveLayouts = []string{
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02T15:04",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02 15:04",
		"02/01/2006 15:04:05.999999999",
		"02/01/2006 15:04:05",
		"02/01/2006 15:04",
		"2006-01-02",
		"02/01/2006",
	}
)

// ParseTimestamp normalizes a forensic timestamp string to UTC epoch and RFC3339 UTC string.
// Naive timestamps (without explicit offset) are interpreted in defaultLoc.
func ParseTimestamp(raw string, defaultLoc *time.Location) (int64, string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, "", false
	}
	if defaultLoc == nil {
		defaultLoc = time.UTC
	}

	// Ultra-fast zero-regex path for RFC3339 / ISO-8601 timestamps (99%+ of Cellebrite formattedTimestamp)
	if ep, iso, ok := parseFastISO8601(s, defaultLoc); ok {
		return ep, iso, true
	}

	// Replace non-breaking spaces with regular spaces.
	if strings.IndexByte(s, 0xc2) >= 0 {
		s = strings.ReplaceAll(s, "\u00a0", " ")
		s = strings.TrimSpace(s)
	}

	// Check for Cellebrite parenthetical timezone like "01/06/2025 14:30:00(UTC-3)" or "2025-06-01 14:30:00 (UTC+0)"
	effectiveLoc := defaultLoc
	if strings.IndexByte(s, '(') >= 0 {
		if m := trailingTZParenRe.FindStringSubmatchIndex(s); m != nil {
			tzRaw := s[m[0]:m[1]]
			tzRaw = strings.TrimSpace(tzRaw)
			tzRaw = strings.TrimPrefix(tzRaw, "(")
			tzRaw = strings.TrimSuffix(tzRaw, ")")
			if loc, _, err := ParseTimezone(tzRaw); err == nil {
				effectiveLoc = loc
				s = strings.TrimSpace(s[:m[0]])
			}
		}
	} else if strings.Contains(s, "UTC") || strings.Contains(s, "GMT") || strings.Contains(s, "utc") || strings.Contains(s, "gmt") {
		if m := trailingTZTextRe.FindStringSubmatchIndex(s); m != nil {
			tzRaw := strings.TrimSpace(s[m[0]:m[1]])
			if loc, _, err := ParseTimezone(tzRaw); err == nil {
				effectiveLoc = loc
				s = strings.TrimSpace(s[:m[0]])
			}
		}
	}

	// Try layouts with explicit timezone first.
	for _, layout := range zonedLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			utc := t.UTC()
			return utc.Unix(), utc.Format(time.RFC3339), true
		}
	}

	// Handle short offsets like "2025-06-01T12:00:00-3" or "2025-06-01T12:00:00+5:30"
	if t, ok := parseShortOffsetISO(s); ok {
		utc := t.UTC()
		return utc.Unix(), utc.Format(time.RFC3339), true
	}

	// Try naive layouts using effectiveLoc.
	for _, layout := range naiveLayouts {
		if t, err := time.ParseInLocation(layout, s, effectiveLoc); err == nil {
			utc := t.UTC()
			return utc.Unix(), utc.Format(time.RFC3339), true
		}
	}

	return 0, "", false
}

func parse2Digits(s string, i int) (int, bool) {
	a, b := s[i]-'0', s[i+1]-'0'
	if a > 9 || b > 9 {
		return 0, false
	}
	return int(a)*10 + int(b), true
}

func parse4Digits(s string, i int) (int, bool) {
	h, ok1 := parse2Digits(s, i)
	l, ok2 := parse2Digits(s, i+2)
	if !ok1 || !ok2 {
		return 0, false
	}
	return h*100 + l, true
}

// parseFastISO8601 parses YYYY-MM-DD[T ]HH:MM:SS[.frac][Z|+HH:MM|-HH:MM|+HHMM|-HHMM] with zero regexes.
func parseFastISO8601(s string, defaultLoc *time.Location) (int64, string, bool) {
	n := len(s)
	if n < 19 || s[4] != '-' || s[7] != '-' || (s[10] != 'T' && s[10] != ' ') || s[13] != ':' || s[16] != ':' {
		return 0, "", false
	}
	year, ok := parse4Digits(s, 0)
	if !ok {
		return 0, "", false
	}
	month, ok := parse2Digits(s, 5)
	if !ok || month < 1 || month > 12 {
		return 0, "", false
	}
	day, ok := parse2Digits(s, 8)
	if !ok || day < 1 || day > 31 {
		return 0, "", false
	}
	hour, ok := parse2Digits(s, 11)
	if !ok || hour > 23 {
		return 0, "", false
	}
	min, ok := parse2Digits(s, 14)
	if !ok || min > 59 {
		return 0, "", false
	}
	sec, ok := parse2Digits(s, 17)
	if !ok || sec > 59 {
		return 0, "", false
	}

	pos := 19
	// Optional fractional seconds
	if pos < n && s[pos] == '.' {
		pos++
		fracStart := pos
		for pos < n && s[pos] >= '0' && s[pos] <= '9' {
			pos++
		}
		if pos == fracStart {
			return 0, "", false
		}
	}

	var t time.Time
	if pos == n {
		// Naive timestamp -> use defaultLoc
		t = time.Date(year, time.Month(month), day, hour, min, sec, 0, defaultLoc)
	} else if pos == n-1 && (s[pos] == 'Z' || s[pos] == 'z') {
		t = time.Date(year, time.Month(month), day, hour, min, sec, 0, time.UTC)
	} else if s[pos] == '+' || s[pos] == '-' {
		sign := 1
		if s[pos] == '-' {
			sign = -1
		}
		rem := s[pos+1:]
		var oh, om int
		if len(rem) == 5 && rem[2] == ':' {
			var ok1, ok2 bool
			oh, ok1 = parse2Digits(rem, 0)
			om, ok2 = parse2Digits(rem, 3)
			if !ok1 || !ok2 || oh > 14 || om >= 60 {
				return 0, "", false
			}
		} else if len(rem) == 4 {
			var ok1, ok2 bool
			oh, ok1 = parse2Digits(rem, 0)
			om, ok2 = parse2Digits(rem, 2)
			if !ok1 || !ok2 || oh > 14 || om >= 60 {
				return 0, "", false
			}
		} else {
			return 0, "", false
		}
		off := sign * (oh*3600 + om*60)
		// Compute UTC epoch directly without allocating a FixedZone!
		utc := time.Date(year, time.Month(month), day, hour, min, sec, 0, time.UTC).Add(-time.Duration(off) * time.Second)
		return utc.Unix(), utc.Format(time.RFC3339), true
	} else {
		return 0, "", false
	}

	utc := t.UTC()
	return utc.Unix(), utc.Format(time.RFC3339), true
}

var shortOffsetRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)([+-]\d{1,2}(?::\d{2})?)$`)

func parseShortOffsetISO(s string) (time.Time, bool) {
	m := shortOffsetRe.FindStringSubmatch(s)
	if m == nil {
		return time.Time{}, false
	}
	loc, _, err := ParseTimezone(m[2])
	if err != nil {
		return time.Time{}, false
	}
	base := m[1]
	for _, layout := range naiveLayouts[:6] {
		if t, err := time.ParseInLocation(layout, base, loc); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// ExtractSHA256 extracts the first 64-character hexadecimal SHA-256 hash from text.
func ExtractSHA256(text string) (string, bool) {
	m := sha256HexRe.FindStringSubmatch(text)
	if m == nil {
		return "", false
	}
	return strings.ToLower(m[1]), true
}

// IsIntegrityOK checks if an extraction integrity value matches pass/ok/good/success.
func IsIntegrityOK(val string) bool {
	return integrityOKRe.MatchString(strings.TrimSpace(val))
}

// IsMalwareScanOK checks if a MalwareScanner ScanPerformed value matches yes/true/sim.
func IsMalwareScanOK(val string) bool {
	return malwareScanOKRe.MatchString(strings.TrimSpace(val))
}

// ComputeResultHash computes the deterministic forensic digest of the analysis result.
// result_hash = hex(SHA256(xml_sha256 + "|" + cutoff_utc + "|" + canonical_json(model_counts) + "|" + files_after_cutoff_count + "|" + manipulated_files_count))
func ComputeResultHash(xmlSHA256, cutoffUTC string, modelCounts map[string]int64, filesAfterCutoff, manipulatedFiles int64) string {
	if modelCounts == nil {
		modelCounts = map[string]int64{}
	}
	canonicalJSON, _ := json.Marshal(modelCounts) // Go's json.Marshal sorts map keys canonically.
	payload := fmt.Sprintf("%s|%s|%s|%d|%d",
		strings.ToLower(strings.TrimSpace(xmlSHA256)),
		cutoffUTC,
		string(canonicalJSON),
		filesAfterCutoff,
		manipulatedFiles,
	)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}
