package parser

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"ufdr-analyzer/engine/internal/forensics"
	"ufdr-analyzer/engine/internal/store"
)

// RawValue holds the text and optional formattedTimestamp attribute of an XML field value.
type RawValue struct {
	Text               string
	FormattedTimestamp string
	Type               string
}

// RawModel represents a single decoded Cellebrite <model> subtree (materialized one at a time).
type RawModel struct {
	Type               string
	ID                 string
	ExtractionID       string
	DeletedState       string
	DecodingConfidence string
	IsRelated          string
	SourceIndex        string
	Labels             string
	Fields             map[string]RawValue
	MultiFields        map[string][]RawValue
	ModelFields        map[string]*RawModel
	MultiModelFields   map[string][]*RawModel
	NodeFields         map[string]string
	JumpTargets        []string
}

func (m *RawModel) fieldVal(name string) (RawValue, bool) {
	if m == nil || m.Fields == nil {
		return RawValue{}, false
	}
	if v, ok := m.Fields[name]; ok {
		return v, true
	}
	for k, v := range m.Fields {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return RawValue{}, false
}

// Field returns the trimmed text value (falling back to FormattedTimestamp if Text is empty).
func (m *RawModel) Field(name string) string {
	v, ok := m.fieldVal(name)
	if !ok {
		return ""
	}
	s := strings.TrimSpace(v.Text)
	if s != "" {
		return s
	}
	return strings.TrimSpace(v.FormattedTimestamp)
}

// TimestampField parses a timestamp field prioritizing formattedTimestamp over text.
func (m *RawModel) TimestampField(name string, defaultLoc *time.Location) (int64, string, bool) {
	v, ok := m.fieldVal(name)
	if !ok {
		return 0, "", false
	}
	if ft := strings.TrimSpace(v.FormattedTimestamp); ft != "" {
		if ep, iso, valid := forensics.ParseTimestamp(ft, defaultLoc); valid {
			return ep, iso, true
		}
	}
	if txt := strings.TrimSpace(v.Text); txt != "" {
		return forensics.ParseTimestamp(txt, defaultLoc)
	}
	return 0, "", false
}

// MultiField returns trimmed non-empty strings for a multiField.
func (m *RawModel) MultiField(name string) []string {
	if m == nil {
		return nil
	}
	var vals []RawValue
	if m.MultiFields != nil {
		if v, ok := m.MultiFields[name]; ok {
			vals = v
		} else {
			for k, v := range m.MultiFields {
				if strings.EqualFold(k, name) {
					vals = v
					break
				}
			}
		}
	}
	if len(vals) == 0 {
		// Fallback to single field if present
		if s := m.Field(name); s != "" {
			return []string{s}
		}
		return nil
	}
	out := make([]string, 0, len(vals))
	for _, rv := range vals {
		s := strings.TrimSpace(rv.Text)
		if s == "" {
			s = strings.TrimSpace(rv.FormattedTimestamp)
		}
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ModelField returns a nested single modelField.
func (m *RawModel) ModelField(name string) *RawModel {
	if m == nil || m.ModelFields == nil {
		return nil
	}
	if v, ok := m.ModelFields[name]; ok {
		return v
	}
	for k, v := range m.ModelFields {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

// MultiModelField returns nested multiModelField entries.
func (m *RawModel) MultiModelField(name string) []*RawModel {
	if m == nil {
		return nil
	}
	if m.MultiModelFields != nil {
		if v, ok := m.MultiModelFields[name]; ok {
			return v
		}
		for k, v := range m.MultiModelFields {
			if strings.EqualFold(k, name) {
				return v
			}
		}
	}
	// Fallback: if single ModelField with same name exists
	if single := m.ModelField(name); single != nil {
		return []*RawModel{single}
	}
	return nil
}

// NodeField returns the extracted id@name for a nodeField.
func (m *RawModel) NodeField(name string) string {
	if m == nil || m.NodeFields == nil {
		return ""
	}
	if v, ok := m.NodeFields[name]; ok {
		return v
	}
	for k, v := range m.NodeFields {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

// ModelSpec defines declarative parsing behavior for one of the 28 supported Cellebrite models.
type ModelSpec struct {
	HasTemporalFilter bool
	AnchorField       string
	Build             func(m *RawModel, loc *time.Location) (source, title, subtitle string, searchParts []string, payload map[string]any)
}

// ModelRegistry maps each of the 28 supported Cellebrite model type names to its ModelSpec.
var ModelRegistry = map[string]ModelSpec{
	// === Group A: 18 Temporal Models ===
	"AppsUsageLog":       {HasTemporalFilter: true, AnchorField: "StartTime", Build: buildAppsUsageLog},
	"Call":               {HasTemporalFilter: true, AnchorField: "TimeStamp", Build: buildCall},
	"Chat":               {HasTemporalFilter: true, AnchorField: "LastActivity", Build: buildChat},
	"Cookie":             {HasTemporalFilter: true, AnchorField: "LastAccessTime", Build: buildCookie},
	"DeviceConnectivity": {HasTemporalFilter: true, AnchorField: "StartTime", Build: buildDeviceConnectivity},
	"DeviceEvent":        {HasTemporalFilter: true, AnchorField: "StartTime", Build: buildDeviceEvent},
	"Notification":       {HasTemporalFilter: true, AnchorField: "TimeStamp", Build: buildNotification},
	"Email":              {HasTemporalFilter: true, AnchorField: "TimeStamp", Build: buildEmail},
	"InstantMessage":     {HasTemporalFilter: true, AnchorField: "TimeStamp", Build: buildInstantMessage},
	"Location":           {HasTemporalFilter: true, AnchorField: "TimeStamp", Build: buildLocation},
	"Note":               {HasTemporalFilter: true, AnchorField: "Modification", Build: buildNote},
	"SearchedItem":       {HasTemporalFilter: true, AnchorField: "TimeStamp", Build: buildSearchedItem},
	"WebBookmark":        {HasTemporalFilter: true, AnchorField: "TimeStamp", Build: buildWebBookmark},
	"VisitedPage":        {HasTemporalFilter: true, AnchorField: "LastVisited", Build: buildVisitedPage},
	"PoweringEvent":      {HasTemporalFilter: true, AnchorField: "TimeStamp", Build: buildPoweringEvent},
	"ActivitySensorData": {HasTemporalFilter: true, AnchorField: "To", Build: buildActivitySensorData},
	"ApplicationUsage":   {HasTemporalFilter: true, AnchorField: "EndTime", Build: buildApplicationUsage},
	"LogEntry":           {HasTemporalFilter: true, AnchorField: "TimeStamp", Build: buildLogEntry},

	// === Group B: 10 Reference Models (always kept) ===
	"Contact":             {HasTemporalFilter: false, Build: buildContact},
	"User":                {HasTemporalFilter: false, AnchorField: "TimeLastLoggedIn", Build: buildUser},
	"RecognizedDevice":    {HasTemporalFilter: false, Build: buildRecognizedDevice},
	"Password":            {HasTemporalFilter: false, Build: buildPassword},
	"SocialMediaActivity": {HasTemporalFilter: false, AnchorField: "TimeStamp", Build: buildSocialMediaActivity},
	"UserAccount":         {HasTemporalFilter: false, Build: buildUserAccount},
	"DictionaryWord":      {HasTemporalFilter: false, Build: buildDictionaryWord},
	"WirelessNetwork":     {HasTemporalFilter: false, AnchorField: "LastConnection", Build: buildWirelessNetwork},
	"Journey":             {HasTemporalFilter: false, Build: buildJourney},
	"CalendarEntry":       {HasTemporalFilter: false, AnchorField: "StartDate", Build: buildCalendarEntry},
}

// IsSupportedModel checks if modelType is in the 28 supported Cellebrite models.
func IsSupportedModel(modelType string) bool {
	_, ok := ModelRegistry[modelType]
	return ok
}

// ConvertModel evaluates the temporal cutoff and normalizes a RawModel into an ArtifactRow.
// Returns (nil, false) when the model should be discarded by the temporal filter.
func ConvertModel(m *RawModel, cutoffEpoch int64, allTimestamps bool, defaultLoc *time.Location) (*store.ArtifactRow, bool) {
	spec, ok := ModelRegistry[m.Type]
	if !ok {
		return nil, false
	}

	var tsEpoch *int64
	var tsUTC string
	hasValidTS := false
	isAfterCutoff := true

	if spec.AnchorField != "" {
		if ep, iso, valid := m.TimestampField(spec.AnchorField, defaultLoc); valid {
			hasValidTS = true
			epCopy := ep
			tsEpoch = &epCopy
			tsUTC = iso
			if spec.HasTemporalFilter {
				if ep < cutoffEpoch {
					if !allTimestamps {
						return nil, false
					}
					isAfterCutoff = false
				} else {
					isAfterCutoff = true
				}
			}
		} else if spec.HasTemporalFilter {
			// Group A without valid timestamp: keep with has_valid_timestamp = 0
			hasValidTS = false
			isAfterCutoff = true
		}
	}

	source, title, subtitle, searchParts, payload := spec.Build(m, defaultLoc)
	if payload == nil {
		payload = make(map[string]any)
	}
	// Attach common forensic metadata attributes cleanly without duplicating typed columns unnecessarily
	if m.DecodingConfidence != "" {
		payload["decoding_confidence"] = m.DecodingConfidence
	}
	if m.IsRelated != "" {
		payload["isrelated"] = m.IsRelated
	}
	if m.SourceIndex != "" {
		payload["source_index"] = m.SourceIndex
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		payloadBytes = []byte("{}")
	}

	searchText := buildSearchText(searchParts)

	return &store.ArtifactRow{
		XMLID:             m.ID,
		ModelType:         m.Type,
		ExtractionID:      m.ExtractionID,
		Source:            source,
		DeletedState:      m.DeletedState,
		TimestampEpoch:    tsEpoch,
		TimestampUTC:      tsUTC,
		HasValidTimestamp: hasValidTS,
		IsAfterCutoff:     isAfterCutoff,
		Title:             truncateText(title, 500),
		Subtitle:          truncateText(subtitle, 500),
		SearchText:        searchText,
		PayloadJSON:       string(payloadBytes),
	}, true
}

func buildSearchText(parts []string) string {
	var b strings.Builder
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(p)
	}
	return b.String()
}

func truncateText(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxRunes {
		return s
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func joinNonEmpty(sep string, vals ...string) string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, sep)
}

func formatTimestampOrRaw(m *RawModel, field string, loc *time.Location) string {
	if _, iso, ok := m.TimestampField(field, loc); ok {
		return iso
	}
	return m.Field(field)
}

func parseFlexibleFloat(s string) (float64, bool) {
	clean := strings.TrimSpace(s)
	if clean == "" {
		return 0, false
	}
	clean = strings.ReplaceAll(clean, "\u00a0", "")
	clean = strings.ReplaceAll(clean, " ", "")
	clean = strings.ReplaceAll(clean, ",", ".")
	f, err := strconv.ParseFloat(clean, 64)
	if err != nil {
		return 0, false
	}
	return f, true
}

func normalizeCallSource(raw string) string {
	s := strings.TrimSpace(raw)
	switch s {
	case "net.whatsapp.WhatsAppSMB":
		return "WhatsApp Business"
	case "net.whatsapp.WhatsApp":
		return "WhatsApp"
	default:
		return s
	}
}

func stripPhotoPrefix(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.Index(s, ": "); idx >= 0 {
		return strings.TrimSpace(s[idx+2:])
	}
	return s
}

func extractKVList(models []*RawModel) []map[string]string {
	if len(models) == 0 {
		return nil
	}
	out := make([]map[string]string, 0, len(models))
	for _, km := range models {
		item := map[string]string{}
		if km.ID != "" {
			item["id"] = km.ID
		}
		if k := firstNonEmpty(km.Field("Key"), km.Field("Name")); k != "" {
			item["key"] = k
		}
		if v := km.Field("Value"); v != "" {
			item["value"] = v
		}
		// Include any additional fields dynamically
		for fk, fv := range km.Fields {
			lk := strings.ToLower(fk)
			if lk == "key" || lk == "name" || lk == "value" {
				continue
			}
			val := firstNonEmpty(fv.Text, fv.FormattedTimestamp)
			if val != "" {
				item[fk] = val
			}
		}
		if len(item) > 0 {
			out = append(out, item)
		}
	}
	return out
}

func extractParty(pm *RawModel) map[string]any {
	if pm == nil {
		return nil
	}
	out := map[string]any{}
	if pm.ID != "" {
		out["id"] = pm.ID
	}
	for _, pair := range [][2]string{
		{"Identifier", "identifier"},
		{"Name", "name"},
		{"Role", "role"},
		{"IsPhoneOwner", "is_phone_owner"},
		{"Source", "source"},
	} {
		if v := pm.Field(pair[0]); v != "" {
			out[pair[1]] = v
		}
	}
	return out
}

func partyDisplay(pm *RawModel) string {
	if pm == nil {
		return ""
	}
	name := pm.Field("Name")
	id := pm.Field("Identifier")
	if name != "" && id != "" && name != id {
		return fmt.Sprintf("%s (%s)", name, id)
	}
	return firstNonEmpty(name, id)
}

func extractDynamicFields(m *RawModel) map[string]any {
	out := map[string]any{}
	if m == nil {
		return out
	}
	if m.Type != "" {
		out["type"] = m.Type
	}
	if m.ID != "" {
		out["id"] = m.ID
	}
	keys := make([]string, 0, len(m.Fields))
	for k := range m.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rv := m.Fields[k]
		val := firstNonEmpty(rv.FormattedTimestamp, rv.Text)
		if val != "" {
			out[k] = val
		}
	}
	return out
}

// =========================================================================
// Group A: 18 Temporal Models
// =========================================================================

func buildAppsUsageLog(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	identifier := m.Field("Identifier")
	action := m.Field("Action")
	source := m.Field("Source")
	userMapping := m.Field("UserMapping")
	serviceID := m.Field("ServiceIdentifier")
	family := m.Field("ArtifactFamily")
	startTime := formatTimestampOrRaw(m, "StartTime", loc)
	addInfo := extractKVList(m.MultiModelField("AdditionalInfo"))

	p := map[string]any{
		"identifier":         identifier,
		"action":             action,
		"user_mapping":       userMapping,
		"source":             source,
		"service_identifier": serviceID,
		"artifact_family":    family,
		"start_time":         startTime,
	}
	if len(addInfo) > 0 {
		p["additional_info"] = addInfo
	}
	search := []string{identifier, action, userMapping, source, serviceID, family}
	for _, kv := range addInfo {
		search = append(search, kv["key"], kv["value"])
	}
	return source, identifier, action, search, p
}

func buildCall(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	direction := m.Field("Direction")
	status := m.Field("Status")
	duration := m.Field("Duration")
	country := m.Field("CountryCode")
	netCode := m.Field("NetworkCode")
	netName := m.Field("NetworkName")
	account := m.Field("Account")
	ts := formatTimestampOrRaw(m, "TimeStamp", loc)

	rawSource := firstNonEmpty(m.Field("Source"), m.Field("SourceApplication"), m.Field("ServiceIdentifier"))
	source := normalizeCallSource(rawSource)

	rawParties := m.MultiModelField("Parties")
	parties := make([]map[string]any, 0, len(rawParties))
	partyNames := make([]string, 0, len(rawParties))
	search := []string{direction, status, source, account, netName, country}
	for _, pm := range rawParties {
		parties = append(parties, extractParty(pm))
		if d := partyDisplay(pm); d != "" {
			partyNames = append(partyNames, d)
			search = append(search, d)
		}
	}
	partiesSummary := strings.Join(partyNames, ", ")

	p := map[string]any{
		"direction":       direction,
		"status":          status,
		"duration":        duration,
		"country_code":    country,
		"network_code":    netCode,
		"network_name":    netName,
		"account":         account,
		"source":          source,
		"timestamp":       ts,
		"parties":         parties,
		"parties_summary": partiesSummary,
	}
	title := joinNonEmpty(" · ", direction, status)
	return source, title, partiesSummary, search, p
}

func buildChat(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	name := m.Field("Name")
	chatID := firstNonEmpty(m.Field("Identifier"), m.Field("Id"), m.ID)
	account := m.Field("Account")
	source := normalizeCallSource(firstNonEmpty(m.Field("Source"), m.Field("SourceApplication")))
	startTime := formatTimestampOrRaw(m, "StartTime", loc)
	lastActivity := formatTimestampOrRaw(m, "LastActivity", loc)

	var photos []string
	for _, ph := range m.MultiField("Photos") {
		photos = append(photos, stripPhotoPrefix(ph))
	}
	for _, pm := range m.MultiModelField("Photos") {
		if v := firstNonEmpty(pm.Field("Name"), pm.Field("Path"), pm.Field("Url"), pm.Field("Value")); v != "" {
			photos = append(photos, stripPhotoPrefix(v))
		}
	}

	rawParts := m.MultiModelField("Participants")
	participants := make([]map[string]any, 0, len(rawParts))
	search := []string{name, chatID, account, source}
	for _, pm := range rawParts {
		participants = append(participants, extractParty(pm))
		if d := partyDisplay(pm); d != "" {
			search = append(search, d)
		}
	}

	rawMsgs := m.MultiModelField("Messages")
	messages := make([]map[string]any, 0, len(rawMsgs))
	for _, mm := range rawMsgs {
		msgMap := map[string]any{}
		if mm.ID != "" {
			msgMap["id"] = mm.ID
		}
		if fromM := mm.ModelField("From"); fromM != nil {
			msgMap["from"] = extractParty(fromM)
			search = append(search, partyDisplay(fromM))
		} else if fromStr := mm.Field("From"); fromStr != "" {
			msgMap["from"] = fromStr
			search = append(search, fromStr)
		}

		toModels := mm.MultiModelField("To")
		if len(toModels) > 0 {
			toList := make([]map[string]any, 0, len(toModels))
			for _, tm := range toModels {
				toList = append(toList, extractParty(tm))
				search = append(search, partyDisplay(tm))
			}
			msgMap["to"] = toList
		} else if toStrs := mm.MultiField("To"); len(toStrs) > 0 {
			msgMap["to"] = toStrs
			search = append(search, toStrs...)
		}

		body := mm.Field("Body")
		if body != "" {
			msgMap["body"] = body
			search = append(search, body)
		}
		if ts := formatTimestampOrRaw(mm, "TimeStamp", loc); ts != "" {
			msgMap["timestamp"] = ts
		}
		if status := mm.Field("Status"); status != "" {
			msgMap["status"] = status
		}

		attModels := mm.MultiModelField("Attachments")
		if len(attModels) > 0 {
			atts := make([]map[string]any, 0, len(attModels))
			for _, am := range attModels {
				atts = append(atts, extractDynamicFields(am))
				if fn := firstNonEmpty(am.Field("Filename"), am.Field("Title"), am.Field("URL")); fn != "" {
					search = append(search, fn)
				}
			}
			msgMap["attachments"] = atts
		}

		extraModels := mm.MultiModelField("MessageExtraData")
		if len(extraModels) > 0 {
			extras := extractKVList(extraModels)
			if len(extras) > 0 {
				msgMap["message_extra_data"] = extras
			}
		}

		messages = append(messages, msgMap)
	}

	p := map[string]any{
		"name":          name,
		"chat_id":       chatID,
		"start_time":    startTime,
		"last_activity": lastActivity,
		"account":       account,
		"source":        source,
		"photos":        photos,
		"participants":  participants,
		"messages":      messages,
	}

	title := firstNonEmpty(name, chatID)
	subtitle := fmt.Sprintf("%d participantes · %d mensagens", len(participants), len(messages))
	return source, title, subtitle, search, p
}

func buildCookie(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	domain := m.Field("Domain")
	name := m.Field("Name")
	value := m.Field("Value")
	cpath := m.Field("Path")
	creation := formatTimestampOrRaw(m, "CreationTime", loc)
	lastAccess := formatTimestampOrRaw(m, "LastAccessTime", loc)
	expiry := formatTimestampOrRaw(m, "Expiry", loc)
	relApp := m.Field("RelatedApplication")
	source := firstNonEmpty(m.Field("Source"), relApp)
	labels := firstNonEmpty(m.Labels, m.Field("Labels"))

	p := map[string]any{
		"labels":              labels,
		"domain":              domain,
		"name":                name,
		"value":               value,
		"path":                cpath,
		"creation_time":       creation,
		"last_access_time":    lastAccess,
		"expiry":              expiry,
		"related_application": relApp,
		"source":              source,
	}
	search := []string{domain, name, value, cpath, relApp, labels}
	return source, domain, name, search, p
}

func buildDeviceConnectivity(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	devName := m.Field("DeviceName")
	method := m.Field("ConnectivityMethod")
	nature := m.Field("ConnectivityNature")
	startTime := formatTimestampOrRaw(m, "StartTime", loc)
	source := m.Field("Source")

	p := map[string]any{
		"device_name":         devName,
		"connectivity_method": method,
		"connectivity_nature": nature,
		"start_time":          startTime,
		"source":              source,
	}
	search := []string{devName, method, nature, source}
	return source, devName, method, search, p
}

func buildDeviceEvent(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	eventType := m.Field("EventType")
	value := m.Field("Value")
	startTime := formatTimestampOrRaw(m, "StartTime", loc)
	source := m.Field("Source")
	addInfo := extractKVList(m.MultiModelField("Additional_Info"))
	if len(addInfo) == 0 {
		addInfo = extractKVList(m.MultiModelField("AdditionalInfo"))
	}

	p := map[string]any{
		"event_type":      eventType,
		"value":           value,
		"start_time":      startTime,
		"source":          source,
		"additional_info": addInfo,
	}
	search := []string{eventType, value, source}
	for _, kv := range addInfo {
		search = append(search, kv["key"], kv["value"])
	}
	return source, eventType, value, search, p
}

func buildNotification(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	source := m.Field("Source")
	body := m.Field("Body")
	ts := formatTimestampOrRaw(m, "TimeStamp", loc)
	notes := m.MultiField("Notes")

	p := map[string]any{
		"source":    source,
		"body":      body,
		"timestamp": ts,
		"notes":     notes,
	}
	search := append([]string{source, body}, notes...)
	return source, source, body, search, p
}

func buildEmail(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	subject := m.Field("Subject")
	folder := m.Field("Folder")
	status := m.Field("Status")
	body := m.Field("Body")
	header := m.Field("EmailHeader")
	account := m.Field("Account")
	source := firstNonEmpty(m.Field("Source"), account)
	labels := m.MultiField("Labels")
	ts := formatTimestampOrRaw(m, "TimeStamp", loc)

	var fromVal any
	var fromDisp string
	if fm := m.ModelField("From"); fm != nil {
		fromVal = extractParty(fm)
		fromDisp = partyDisplay(fm)
	} else {
		fromDisp = m.Field("From")
		fromVal = fromDisp
	}

	extractAddrList := func(fieldName string) (any, []string) {
		if mods := m.MultiModelField(fieldName); len(mods) > 0 {
			arr := make([]map[string]any, 0, len(mods))
			disps := make([]string, 0, len(mods))
			for _, pm := range mods {
				arr = append(arr, extractParty(pm))
				if d := partyDisplay(pm); d != "" {
					disps = append(disps, d)
				}
			}
			return arr, disps
		}
		strs := m.MultiField(fieldName)
		return strs, strs
	}

	toVal, toDisps := extractAddrList("To")
	ccVal, ccDisps := extractAddrList("Cc")
	bccVal, bccDisps := extractAddrList("Bcc")

	p := map[string]any{
		"subject":      subject,
		"folder":       folder,
		"status":       status,
		"from":         fromVal,
		"to":           toVal,
		"cc":           ccVal,
		"bcc":          bccVal,
		"body":         body,
		"email_header": header,
		"account":      account,
		"labels":       labels,
		"timestamp":    ts,
	}

	subtitle := joinNonEmpty(" → ", fromDisp, strings.Join(toDisps, ", "))
	search := []string{subject, fromDisp, body, account, folder}
	search = append(search, toDisps...)
	search = append(search, ccDisps...)
	search = append(search, bccDisps...)
	search = append(search, labels...)
	return source, subject, subtitle, search, p
}

func buildInstantMessage(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	sourceApp := normalizeCallSource(firstNonEmpty(m.Field("SourceApplication"), m.Field("Source")))
	identifier := m.Field("Identifier")
	status := m.Field("Status")
	msgType := m.Field("Type")
	folder := m.Field("Folder")
	body := m.Field("Body")
	ts := formatTimestampOrRaw(m, "TimeStamp", loc)

	var fromVal any
	var fromDisp string
	if fm := m.ModelField("From"); fm != nil {
		fromVal = extractParty(fm)
		fromDisp = partyDisplay(fm)
	} else {
		fromDisp = m.Field("From")
		fromVal = fromDisp
	}

	var toVal any
	var toDisps []string
	if mods := m.MultiModelField("To"); len(mods) > 0 {
		arr := make([]map[string]any, 0, len(mods))
		for _, pm := range mods {
			arr = append(arr, extractParty(pm))
			if d := partyDisplay(pm); d != "" {
				toDisps = append(toDisps, d)
			}
		}
		toVal = arr
	} else {
		toDisps = m.MultiField("To")
		toVal = toDisps
	}

	p := map[string]any{
		"source_application": sourceApp,
		"identifier":         identifier,
		"status":             status,
		"type":               msgType,
		"folder":             folder,
		"from":               fromVal,
		"to":                 toVal,
		"body":               body,
		"timestamp":          ts,
	}
	title := joinNonEmpty(" → ", fromDisp, strings.Join(toDisps, ", "))
	search := append([]string{sourceApp, identifier, fromDisp, body, folder}, toDisps...)
	return sourceApp, title, body, search, p
}

func extractPosition(pm *RawModel) (map[string]any, string) {
	if pm == nil {
		return nil, ""
	}
	pos := map[string]any{}
	var latStr, lonStr string
	if f, ok := parseFlexibleFloat(pm.Field("Latitude")); ok {
		pos["latitude"] = f
		latStr = strconv.FormatFloat(f, 'f', -1, 64)
	}
	if f, ok := parseFlexibleFloat(pm.Field("Longitude")); ok {
		pos["longitude"] = f
		lonStr = strconv.FormatFloat(f, 'f', -1, 64)
	}
	if f, ok := parseFlexibleFloat(pm.Field("Elevation")); ok {
		pos["elevation"] = f
	}
	if f, ok := parseFlexibleFloat(pm.Field("Accuracy")); ok {
		pos["accuracy"] = f
	}
	if len(pos) == 0 {
		return nil, ""
	}
	return pos, joinNonEmpty(", ", latStr, lonStr)
}

func buildLocation(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	name := m.Field("Name")
	desc := m.Field("Description")
	locType := m.Field("Type")
	category := m.Field("Category")
	account := m.Field("Account")
	precision := m.Field("Precision")
	confidence := m.Field("Confidence")
	source := m.Field("Source")
	ts := formatTimestampOrRaw(m, "TimeStamp", loc)

	pos, coordStr := extractPosition(m.ModelField("Position"))
	if pos == nil {
		// Fallback to direct fields on Location
		pos, coordStr = extractPosition(m)
	}

	var street1 string
	if addrM := m.ModelField("Address"); addrM != nil {
		street1 = firstNonEmpty(addrM.Field("Street1"), addrM.Field("City"), addrM.Field("Country"))
	}
	if street1 == "" {
		street1 = m.Field("Street1")
	}

	p := map[string]any{
		"name":        name,
		"description": desc,
		"type":        locType,
		"category":    category,
		"account":     account,
		"precision":   precision,
		"confidence":  confidence,
		"source":      source,
		"timestamp":   ts,
	}
	if pos != nil {
		p["position"] = pos
	}
	if street1 != "" {
		p["address"] = map[string]string{"street1": street1}
	}
	if len(m.JumpTargets) > 0 {
		p["jumptargets"] = m.JumpTargets
	}

	title := firstNonEmpty(name, street1, desc)
	search := []string{name, desc, locType, category, account, street1, coordStr, source}
	return source, title, coordStr, search, p
}

func buildNote(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	title := m.Field("Title")
	summary := m.Field("Summary")
	body := m.Field("Body")
	creation := formatTimestampOrRaw(m, "Creation", loc)
	modification := formatTimestampOrRaw(m, "Modification", loc)
	posAddr := m.Field("PositionAddress")
	account := m.Field("Account")
	source := firstNonEmpty(m.Field("Source"), account)

	p := map[string]any{
		"title":            title,
		"summary":          summary,
		"body":             body,
		"creation":         creation,
		"modification":     modification,
		"position_address": posAddr,
		"account":          account,
	}
	subtitle := firstNonEmpty(summary, body)
	search := []string{title, summary, body, posAddr, account}
	return source, title, subtitle, search, p
}

func buildSearchedItem(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	val := firstNonEmpty(m.Field("Value"), m.Field("SearchTerm"))
	source := m.Field("Source")
	ts := formatTimestampOrRaw(m, "TimeStamp", loc)

	p := map[string]any{
		"search_term": val,
		"source":      source,
		"timestamp":   ts,
	}
	return source, val, source, []string{val, source}, p
}

func buildWebBookmark(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	title := m.Field("Title")
	url := m.Field("Url")
	lastVisited := formatTimestampOrRaw(m, "LastVisited", loc)
	visitCount := m.Field("VisitCount")
	bpath := m.Field("Path")
	ts := formatTimestampOrRaw(m, "TimeStamp", loc)
	source := m.Field("Source")

	p := map[string]any{
		"title":        title,
		"url":          url,
		"last_visited": lastVisited,
		"visit_count":  visitCount,
		"path":         bpath,
		"timestamp":    ts,
		"source":       source,
	}
	return source, title, url, []string{title, url, bpath, source}, p
}

func buildVisitedPage(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	title := m.Field("Title")
	url := m.Field("Url")
	lastVisited := formatTimestampOrRaw(m, "LastVisited", loc)
	visitCount := m.Field("VisitCount")
	cacheFile := m.Field("UrlCacheFile")
	account := m.Field("Account")
	family := m.Field("ArtifactFamily")
	source := firstNonEmpty(m.Field("Source"), family)

	p := map[string]any{
		"title":           title,
		"url":             url,
		"last_visited":    lastVisited,
		"visit_count":     visitCount,
		"url_cache_file":  cacheFile,
		"account":         account,
		"artifact_family": family,
		"source":          source,
	}
	return source, title, url, []string{title, url, account, family, source}, p
}

func buildPoweringEvent(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	event := m.Field("Event")
	elem := m.Field("Element")
	desc := m.Field("Description")
	ts := formatTimestampOrRaw(m, "TimeStamp", loc)
	source := m.Field("Source")

	p := map[string]any{
		"event":       event,
		"element":     elem,
		"description": desc,
		"timestamp":   ts,
		"source":      source,
	}
	subtitle := joinNonEmpty(" · ", elem, desc)
	return source, event, subtitle, []string{event, elem, desc, source}, p
}

func buildActivitySensorData(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	devName := m.Field("DeviceName")
	fromTS := formatTimestampOrRaw(m, "From", loc)
	toTS := formatTimestampOrRaw(m, "To", loc)
	totalSamples := m.Field("TotalSampleCount")
	source := m.Field("Source")

	rawMeas := m.MultiModelField("Measurements")
	measurements := make([]map[string]any, 0, len(rawMeas))
	search := []string{devName, source, fromTS, toTS, totalSamples}
	for _, mm := range rawMeas {
		measObj := extractDynamicFields(mm)
		if rawSamples := mm.MultiModelField("Samples"); len(rawSamples) > 0 {
			samples := make([]map[string]any, 0, len(rawSamples))
			for _, sm := range rawSamples {
				samples = append(samples, extractDynamicFields(sm))
			}
			measObj["samples"] = samples
		}
		measurements = append(measurements, measObj)
		if mt := mm.Field("Type"); mt != "" {
			search = append(search, mt)
		}
	}

	p := map[string]any{
		"device_name":        devName,
		"from":               fromTS,
		"to":                 toTS,
		"total_sample_count": totalSamples,
		"source":             source,
		"measurements":       measurements,
	}
	subtitle := joinNonEmpty(" → ", fromTS, toTS)
	if totalSamples != "" {
		subtitle = fmt.Sprintf("%s (%s)", subtitle, totalSamples)
	}
	return source, devName, subtitle, search, p
}

func buildApplicationUsage(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	name := m.Field("Name")
	identifier := m.Field("Identifier")
	activeTime := m.Field("ActiveTime")
	startTime := formatTimestampOrRaw(m, "StartTime", loc)
	endTime := formatTimestampOrRaw(m, "EndTime", loc)
	source := m.Field("Source")

	p := map[string]any{
		"name":        name,
		"identifier":  identifier,
		"active_time": activeTime,
		"start_time":  startTime,
		"end_time":    endTime,
		"source":      source,
	}
	title := firstNonEmpty(name, identifier)
	return source, title, activeTime, []string{name, identifier, activeTime, source}, p
}

func buildLogEntry(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	app := m.Field("Application")
	body := m.Field("Body")
	identifier := m.Field("Identifier")
	ts := formatTimestampOrRaw(m, "TimeStamp", loc)
	source := firstNonEmpty(m.Field("Source"), app)

	p := map[string]any{
		"application": app,
		"body":        body,
		"identifier":  identifier,
		"timestamp":   ts,
		"source":      source,
	}
	return source, app, body, []string{app, body, identifier, source}, p
}

// =========================================================================
// Group B: 10 Reference Models (always kept)
// =========================================================================

func buildContact(m *RawModel, _ *time.Location) (string, string, string, []string, map[string]any) {
	name := m.Field("Name")
	account := m.Field("Account")
	ctype := m.Field("Type")
	source := firstNonEmpty(m.Field("Source"), account)

	var photos []string
	for _, ph := range m.MultiField("Photos") {
		photos = append(photos, stripPhotoPrefix(ph))
	}
	for _, pm := range m.MultiModelField("Photos") {
		if v := firstNonEmpty(pm.Field("Name"), pm.Field("Path"), pm.Field("PhotoNode"), pm.Field("Value")); v != "" {
			photos = append(photos, stripPhotoPrefix(v))
		}
	}

	rawEntries := m.MultiModelField("Entries")
	entries := make([]map[string]any, 0, len(rawEntries))
	search := []string{name, account, ctype, source}
	var firstEntryVal string
	for _, em := range rawEntries {
		eObj := map[string]any{}
		if em.Type != "" {
			eObj["type"] = em.Type
		}
		if cat := em.Field("Category"); cat != "" {
			eObj["category"] = cat
		}
		val := em.Field("Value")
		if val != "" {
			eObj["value"] = val
			if firstEntryVal == "" {
				firstEntryVal = val
			}
			search = append(search, val)
		}
		if dom := em.Field("Domain"); dom != "" {
			eObj["domain"] = dom
		}
		entries = append(entries, eObj)
	}

	var interactionStatuses []map[string]any
	for _, im := range m.MultiModelField("InteractionStatuses") {
		interactionStatuses = append(interactionStatuses, extractDynamicFields(im))
	}
	userTags := m.MultiField("UserTags")
	if len(userTags) == 0 {
		for _, tm := range m.MultiModelField("UserTags") {
			if v := firstNonEmpty(tm.Field("Value"), tm.Field("Name")); v != "" {
				userTags = append(userTags, v)
			}
		}
	}
	search = append(search, userTags...)

	p := map[string]any{
		"name":                 name,
		"account":              account,
		"type":                 ctype,
		"source":               source,
		"photos":               photos,
		"entries":              entries,
		"interaction_statuses": interactionStatuses,
		"user_tags":            userTags,
	}
	return source, name, firstEntryVal, search, p
}

func buildUser(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	name := m.Field("Name")
	identifier := m.Field("Identifier")
	userType := m.Field("UserType")
	serial := m.Field("SerialNumber")
	lastLogin := formatTimestampOrRaw(m, "TimeLastLoggedIn", loc)
	photoID := m.NodeField("Photo")
	source := m.Field("Source")

	p := map[string]any{
		"name":                name,
		"identifier":          identifier,
		"user_type":           userType,
		"serial_number":       serial,
		"time_last_logged_in": lastLogin,
		"photo_id":            photoID,
		"source":              source,
	}
	title := firstNonEmpty(name, identifier)
	return source, title, userType, []string{name, identifier, userType, serial, photoID}, p
}

func buildRecognizedDevice(m *RawModel, _ *time.Location) (string, string, string, []string, map[string]any) {
	name := m.Field("Name")
	serial := m.Field("SerialNumber")
	account := m.Field("Account")
	source := m.Field("Source")
	devIDs := extractKVList(m.MultiModelField("DeviceIdentifiers"))
	addInfo := extractKVList(m.MultiModelField("AdditionalInfo"))

	p := map[string]any{
		"name":               name,
		"serial_number":      serial,
		"account":            account,
		"source":             source,
		"device_identifiers": devIDs,
		"additional_info":    addInfo,
	}
	search := []string{name, serial, account, source}
	for _, kv := range devIDs {
		search = append(search, kv["key"], kv["value"])
	}
	for _, kv := range addInfo {
		search = append(search, kv["key"], kv["value"])
	}
	return source, name, serial, search, p
}

func decodeBase64Password(raw string) (string, bool) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return "", false
	}
	// Strip internal whitespace that sometimes wraps base64 strings in XML
	clean = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, clean)
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		b, err := enc.DecodeString(clean)
		if err == nil {
			if utf8.Valid(b) {
				return string(b), true
			}
			return "", false
		}
	}
	return "", false
}

func buildPassword(m *RawModel, _ *time.Location) (string, string, string, []string, map[string]any) {
	label := m.Field("Label")
	source := m.Field("Source")
	rawB64 := m.Field("Data")
	decoded, ok := decodeBase64Password(rawB64)

	p := map[string]any{
		"label":            label,
		"source":           source,
		"raw_base64":       rawB64,
		"decoded_password": decoded,
		"decode_ok":        ok,
	}
	search := []string{label, source}
	if ok && decoded != "" {
		search = append(search, decoded)
	}
	return source, label, source, search, p
}

func buildSocialMediaActivity(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	actType := m.Field("SocialActivityType")
	body := m.Field("Body")
	account := m.Field("Account")
	privacy := m.Field("PrivacySetting")
	reactions := m.Field("ReactionsCount")
	origPostID := m.Field("OriginalPostId")
	source := firstNonEmpty(m.Field("Source"), account)
	ts := formatTimestampOrRaw(m, "TimeStamp", loc)

	var authorVal any
	var authorDisp string
	if am := m.ModelField("Author"); am != nil {
		authorVal = extractParty(am)
		authorDisp = partyDisplay(am)
	} else {
		authorDisp = m.Field("Author")
		authorVal = authorDisp
	}

	p := map[string]any{
		"social_activity_type": actType,
		"body":                 body,
		"account":              account,
		"privacy_setting":      privacy,
		"reactions_count":      reactions,
		"original_post_id":     origPostID,
		"author":               authorVal,
		"source":               source,
		"timestamp":            ts,
	}
	return source, actType, body, []string{actType, body, account, authorDisp, origPostID, source}, p
}

func buildUserAccount(m *RawModel, _ *time.Location) (string, string, string, []string, map[string]any) {
	username := m.Field("Username")
	name := m.Field("Name")
	source := m.Field("Source")

	// Photos[][]
	var photos [][]string
	if pmList := m.MultiModelField("Photos"); len(pmList) > 0 {
		for _, pm := range pmList {
			var group []string
			for _, v := range pm.MultiField("Photos") {
				group = append(group, stripPhotoPrefix(v))
			}
			for _, fk := range []string{"Name", "Path", "Url", "Value"} {
				if v := pm.Field(fk); v != "" {
					group = append(group, stripPhotoPrefix(v))
				}
			}
			if len(group) > 0 {
				photos = append(photos, group)
			}
		}
	} else if flatPhotos := m.MultiField("Photos"); len(flatPhotos) > 0 {
		cleaned := make([]string, 0, len(flatPhotos))
		for _, ph := range flatPhotos {
			cleaned = append(cleaned, stripPhotoPrefix(ph))
		}
		photos = append(photos, cleaned)
	}

	rawEntries := m.MultiModelField("Entries")
	entries := make([]map[string]any, 0, len(rawEntries))
	search := []string{username, name, source}
	for _, em := range rawEntries {
		dyn := extractDynamicFields(em)
		entries = append(entries, dyn)
		for k, v := range dyn {
			if k == "type" || k == "id" {
				continue
			}
			if s, ok := v.(string); ok {
				search = append(search, s)
			}
		}
	}

	p := map[string]any{
		"username": username,
		"name":     name,
		"source":   source,
		"photos":   photos,
		"entries":  entries,
	}
	title := firstNonEmpty(username, name)
	return source, title, source, search, p
}

func buildDictionaryWord(m *RawModel, _ *time.Location) (string, string, string, []string, map[string]any) {
	word := m.Field("Word")
	freq := m.Field("Frequency")
	source := m.Field("Source")

	p := map[string]any{
		"word":      word,
		"frequency": freq,
		"source":    source,
	}
	return source, word, freq, []string{word, source}, p
}

func buildWirelessNetwork(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	ssid := m.Field("SSId")
	bssid := m.Field("BSSId")
	secMode := m.Field("SecurityMode")
	lastConn := formatTimestampOrRaw(m, "LastConnection", loc)
	ts := formatTimestampOrRaw(m, "TimeStamp", loc)
	endTime := formatTimestampOrRaw(m, "EndTime", loc)
	nwType := m.Field("NWConnectionType")
	family := m.Field("ArtifactFamily")
	password := m.Field("Password")
	source := firstNonEmpty(m.Field("Source"), family)

	p := map[string]any{
		"ssid":               ssid,
		"bssid":              bssid,
		"security_mode":      secMode,
		"last_connection":    lastConn,
		"timestamp":          ts,
		"end_time":           endTime,
		"nw_connection_type": nwType,
		"artifact_family":    family,
		"password":           password,
		"source":             source,
	}
	subtitle := joinNonEmpty(" · ", bssid, secMode)
	return source, ssid, subtitle, []string{ssid, bssid, secMode, nwType, family}, p
}

func buildJourney(m *RawModel, _ *time.Location) (string, string, string, []string, map[string]any) {
	name := m.Field("Name")
	source := m.Field("Source")
	rawWPs := m.MultiModelField("WayPoints")
	waypoints := make([]map[string]any, 0, len(rawWPs))
	search := []string{name, source}
	for _, wm := range rawWPs {
		wp := map[string]any{
			"id":                           wm.ID,
			"source":                       wm.Field("Source"),
			"type":                         wm.Field("Type"),
			"account_location_affiliation": wm.Field("AccountLocationAffiliation"),
			"device_location_affiliation":  wm.Field("DeviceLocationAffiliation"),
		}
		if pos, coord := extractPosition(wm.ModelField("Position")); pos != nil {
			wp["position"] = pos
			search = append(search, coord)
		} else if pos, coord := extractPosition(wm); pos != nil {
			wp["position"] = pos
			search = append(search, coord)
		}
		waypoints = append(waypoints, wp)
		search = append(search, wm.Field("Source"), wm.Field("Type"))
	}

	p := map[string]any{
		"name":      name,
		"source":    source,
		"waypoints": waypoints,
	}
	subtitle := fmt.Sprintf("%d waypoints", len(waypoints))
	return source, name, subtitle, search, p
}

func buildCalendarEntry(m *RawModel, loc *time.Location) (string, string, string, []string, map[string]any) {
	subject := m.Field("Subject")
	category := m.Field("Category")
	details := m.Field("Details")
	startDate := formatTimestampOrRaw(m, "StartDate", loc)
	endDate := formatTimestampOrRaw(m, "EndDate", loc)
	location := m.Field("Location")
	account := m.Field("Account")
	availability := m.Field("Availability")
	source := firstNonEmpty(m.Field("Source"), account)

	p := map[string]any{
		"subject":      subject,
		"category":     category,
		"details":      details,
		"start_date":   startDate,
		"end_date":     endDate,
		"location":     location,
		"account":      account,
		"availability": availability,
		"source":       source,
	}

	// Capture all Repeat* fields dynamically
	for k, rv := range m.Fields {
		if strings.HasPrefix(strings.ToLower(k), "repeat") {
			if val := firstNonEmpty(rv.FormattedTimestamp, rv.Text); val != "" {
				p[k] = val
			}
		}
	}

	subtitle := joinNonEmpty(" · ", startDate, location)
	return source, subject, subtitle, []string{subject, category, details, location, account}, p
}
