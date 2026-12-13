// Package capture implements Standard 1.0 four-tier non-daemon client-agnostic
// session capture, host spooling, declarative JSON adapters, per-turn attrib@1
// multi-projection with cross-tenant isolation, and capture_health telemetry.
package capture

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/redact"
)

const (
	// TurnV1Format is the universal turn interchange format (SPEC-1.0 §7.2).
	TurnV1Format = "sula-bio/turn@1"
	// AdapterV1Format is the declarative capture descriptor format (SPEC-1.0 §7.3).
	AdapterV1Format = "sula-bio/adapter@1"
	// TraceV1Format is the Tier D MCP liveness breadcrumb format (SPEC-1.0 §7.3).
	TraceV1Format = "sula-bio/trace@1"
	// AttribRuleVersion is the active per-turn attribution rule identifier (SPEC-1.0 §7.4).
	AttribRuleVersion = "attrib@1"

	maxStreamLineBytes = 4 << 20
)

// ContentPart is one typed segment of a turn's content_parts array (SPEC-1.0 §7.2).
type ContentPart struct {
	Type  string         `json:"type"`
	Text  string         `json:"text,omitempty"`
	Extra map[string]any `json:"-"`
}

func (p *ContentPart) UnmarshalJSON(data []byte) error {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw == nil {
		return fmt.Errorf("content_part must be a JSON object")
	}
	p.Type, _ = raw["type"].(string)
	p.Text, _ = raw["text"].(string)
	if p.Type == "" {
		p.Type = "text"
	}
	extra := make(map[string]any)
	for k, v := range raw {
		if k == "type" || k == "text" {
			continue
		}
		extra[k] = v
	}
	if len(extra) > 0 {
		p.Extra = extra
	}
	return nil
}

func (p ContentPart) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, len(p.Extra)+2)
	for k, v := range p.Extra {
		m[k] = v
	}
	typ := p.Type
	if typ == "" {
		typ = "text"
	}
	m["type"] = typ
	if p.Text != "" || typ == "text" {
		m["text"] = p.Text
	}
	return json.Marshal(m)
}

// TurnV1 represents one universal interchange turn (sula-bio/turn@1, SPEC-1.0 §7.2)
// with full unknown-field preservation per Reader Tolerance Law (§4.3).
type TurnV1 struct {
	Format         string           `json:"format"`
	Client         string           `json:"client"`
	ConversationID string           `json:"conversation_id"`
	TurnIndex      int              `json:"turn_index"`
	Role           string           `json:"role"`
	TS             string           `json:"ts"`
	Completeness   string           `json:"completeness"`
	ContentParts   []ContentPart    `json:"content_parts"`
	Model          string           `json:"model,omitempty"`
	CWD            string           `json:"cwd,omitempty"`
	WorkspaceURIs  []string         `json:"workspace_uris,omitempty"`
	PathsTouched   []string         `json:"paths_touched,omitempty"`
	ToolCalls      []map[string]any `json:"tool_calls,omitempty"`
	EnvEntity      string           `json:"env_entity,omitempty"`
	Title          string           `json:"title,omitempty"`
	Topic          string           `json:"topic,omitempty"`
	Summary        string           `json:"summary,omitempty"`
	Actor          string           `json:"actor,omitempty"`
	ActorRole      string           `json:"actor_role,omitempty"`
	Harness        string           `json:"harness,omitempty"`
	Scope          string           `json:"scope,omitempty"`
	Tags           []string         `json:"tags,omitempty"`
	EvidenceRefs   []string         `json:"evidence_refs,omitempty"`
	IdempotencyKey string           `json:"idempotency_key,omitempty"`
	Normalized     []string         `json:"normalized,omitempty"`
	Extra          map[string]any   `json:"-"`
}

var turnV1KnownKeys = map[string]bool{
	"format": true, "client": true, "conversation_id": true, "turn_index": true,
	"role": true, "ts": true, "completeness": true, "content_parts": true,
	"model": true, "cwd": true, "workspace_uris": true, "paths_touched": true,
	"tool_calls": true, "env_entity": true, "title": true, "topic": true,
	"summary": true, "actor": true, "actor_role": true, "harness": true,
	"scope": true, "tags": true, "evidence_refs": true, "idempotency_key": true,
	"normalized": true,
	// Legacy/convenience input aliases handled during flexible parsing:
	"session_id": true, "timestamp": true, "content": true, "text": true, "id": true,
}

type turnV1Alias struct {
	Format         string           `json:"format"`
	Client         string           `json:"client"`
	ConversationID string           `json:"conversation_id"`
	SessionID      string           `json:"session_id"`
	TurnIndex      int              `json:"turn_index"`
	Role           string           `json:"role"`
	TS             string           `json:"ts"`
	Timestamp      string           `json:"timestamp"`
	Completeness   string           `json:"completeness"`
	ContentParts   []ContentPart    `json:"content_parts"`
	Content        string           `json:"content"`
	Text           string           `json:"text"`
	Model          string           `json:"model"`
	CWD            string           `json:"cwd"`
	WorkspaceURIs  []string         `json:"workspace_uris"`
	PathsTouched   []string         `json:"paths_touched"`
	ToolCalls      []map[string]any `json:"tool_calls"`
	EnvEntity      string           `json:"env_entity"`
	Title          string           `json:"title"`
	Topic          string           `json:"topic"`
	Summary        string           `json:"summary"`
	Actor          string           `json:"actor"`
	ActorRole      string           `json:"actor_role"`
	Harness        string           `json:"harness"`
	Scope          string           `json:"scope"`
	Tags           []string         `json:"tags"`
	EvidenceRefs   []string         `json:"evidence_refs"`
	IdempotencyKey string           `json:"idempotency_key"`
	ID             string           `json:"id"`
	Normalized     []string         `json:"normalized"`
}

func (t *TurnV1) UnmarshalJSON(data []byte) error {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw == nil {
		return &bio.Error{Code: bio.ErrInvalidRequest, Message: "turn@1 must be a JSON object"}
	}
	var a turnV1Alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	t.Format = a.Format
	if t.Format == "" {
		t.Format = TurnV1Format
	}
	t.Client = strings.TrimSpace(a.Client)
	if t.Client == "" {
		t.Client = strings.TrimSpace(a.Harness)
	}
	if t.Client == "" {
		t.Client = "generic"
	}
	t.ConversationID = strings.TrimSpace(a.ConversationID)
	if t.ConversationID == "" {
		t.ConversationID = strings.TrimSpace(a.SessionID)
	}
	t.TurnIndex = a.TurnIndex
	t.Role = normalizeTurnRole(a.Role)
	t.TS = strings.TrimSpace(a.TS)
	if t.TS == "" {
		t.TS = strings.TrimSpace(a.Timestamp)
	}
	t.Completeness = strings.TrimSpace(a.Completeness)
	if t.Completeness == "" {
		t.Completeness = "complete"
	}
	t.ContentParts = a.ContentParts
	if len(t.ContentParts) == 0 {
		txt := a.Content
		if txt == "" {
			txt = a.Text
		}
		if strings.TrimSpace(txt) != "" {
			t.ContentParts = []ContentPart{{Type: "text", Text: txt}}
		}
	}
	t.Model = strings.TrimSpace(a.Model)
	t.CWD = strings.TrimSpace(a.CWD)
	t.WorkspaceURIs = dedupeStrings(a.WorkspaceURIs)
	t.PathsTouched = dedupeStrings(a.PathsTouched)
	t.ToolCalls = a.ToolCalls
	t.EnvEntity = strings.TrimSpace(a.EnvEntity)
	t.Title = strings.TrimSpace(a.Title)
	t.Topic = strings.TrimSpace(a.Topic)
	t.Summary = strings.TrimSpace(a.Summary)
	t.Actor = strings.TrimSpace(a.Actor)
	t.ActorRole = strings.TrimSpace(a.ActorRole)
	t.Harness = strings.TrimSpace(a.Harness)
	t.Scope = strings.TrimSpace(a.Scope)
	t.Tags = dedupeStrings(a.Tags)
	t.EvidenceRefs = dedupeStrings(a.EvidenceRefs)
	t.IdempotencyKey = strings.TrimSpace(a.IdempotencyKey)
	if t.IdempotencyKey == "" {
		t.IdempotencyKey = strings.TrimSpace(a.ID)
	}
	t.Normalized = dedupeStrings(a.Normalized)

	extra := make(map[string]any)
	for k, v := range raw {
		if !turnV1KnownKeys[k] {
			extra[k] = v
		}
	}
	if len(extra) > 0 {
		t.Extra = extra
	}
	return nil
}

func (t TurnV1) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, len(t.Extra)+16)
	for k, v := range t.Extra {
		m[k] = v
	}
	format := t.Format
	if format == "" {
		format = TurnV1Format
	}
	m["format"] = format
	m["client"] = t.Client
	m["conversation_id"] = t.ConversationID
	m["turn_index"] = t.TurnIndex
	m["role"] = t.Role
	m["ts"] = t.TS
	comp := t.Completeness
	if comp == "" {
		comp = "complete"
	}
	m["completeness"] = comp
	if t.ContentParts == nil {
		m["content_parts"] = []ContentPart{}
	} else {
		m["content_parts"] = t.ContentParts
	}
	if t.Model != "" {
		m["model"] = t.Model
	}
	if t.CWD != "" {
		m["cwd"] = t.CWD
	}
	if len(t.WorkspaceURIs) > 0 {
		m["workspace_uris"] = t.WorkspaceURIs
	}
	if len(t.PathsTouched) > 0 {
		m["paths_touched"] = t.PathsTouched
	}
	if len(t.ToolCalls) > 0 {
		m["tool_calls"] = t.ToolCalls
	}
	if t.EnvEntity != "" {
		m["env_entity"] = t.EnvEntity
	}
	if t.Title != "" {
		m["title"] = t.Title
	}
	if t.Topic != "" {
		m["topic"] = t.Topic
	}
	if t.Summary != "" {
		m["summary"] = t.Summary
	}
	if t.Actor != "" {
		m["actor"] = t.Actor
	}
	if t.ActorRole != "" {
		m["actor_role"] = t.ActorRole
	}
	if t.Harness != "" {
		m["harness"] = t.Harness
	}
	if t.Scope != "" {
		m["scope"] = t.Scope
	}
	if len(t.Tags) > 0 {
		m["tags"] = t.Tags
	}
	if len(t.EvidenceRefs) > 0 {
		m["evidence_refs"] = t.EvidenceRefs
	}
	if t.IdempotencyKey != "" {
		m["idempotency_key"] = t.IdempotencyKey
	}
	if len(t.Normalized) > 0 {
		m["normalized"] = t.Normalized
	}
	return json.Marshal(m)
}

// PlainText joins all text-bearing content_parts into a single string.
func (t TurnV1) PlainText() string {
	var b strings.Builder
	for _, p := range t.ContentParts {
		txt := strings.TrimSpace(p.Text)
		if txt == "" {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(txt)
	}
	return b.String()
}

// SanitizeTurn applies Standard 1.0 invisible Unicode normalization (§2.5) and
// secret redaction before persisting any turn into host spool or sessions/.
func SanitizeTurn(t TurnV1, pol redact.Policy, now time.Time) (TurnV1, int) {
	redactions := 0
	var normTags []string
	normTags = append(normTags, t.Normalized...)

	cleanStr := func(s string) string {
		if s == "" {
			return ""
		}
		r := pol.Redact(s)
		redactions += r.Count
		cleaned, tags := bio.NormalizeInvisibleUnicode(r.Text)
		normTags = append(normTags, tags...)
		return cleaned
	}
	cleanPath := func(s string) string {
		if s == "" {
			return ""
		}
		red := redactPathValue(s, pol)
		if red != s {
			redactions++
		}
		cleaned, tags := bio.NormalizeInvisibleUnicode(red)
		normTags = append(normTags, tags...)
		return cleaned
	}

	if t.Format == "" {
		t.Format = TurnV1Format
	}
	t.Client = cleanStr(strings.TrimSpace(t.Client))
	if t.Client == "" {
		t.Client = "generic"
	}
	t.ConversationID = cleanStr(strings.TrimSpace(t.ConversationID))
	t.Role = normalizeTurnRole(t.Role)
	if t.Completeness != "complete" && t.Completeness != "partial" {
		t.Completeness = "complete"
	}
	if t.TS == "" {
		t.TS = now.UTC().Format(time.RFC3339)
	} else if parsed, err := time.Parse(time.RFC3339Nano, t.TS); err == nil {
		t.TS = parsed.UTC().Format(time.RFC3339)
	} else {
		t.TS = now.UTC().Format(time.RFC3339)
	}

	parts := make([]ContentPart, 0, len(t.ContentParts))
	for _, p := range t.ContentParts {
		cp := ContentPart{
			Type: cleanStr(p.Type),
			Text: cleanStr(p.Text),
		}
		if cp.Type == "" {
			cp.Type = "text"
		}
		if len(p.Extra) > 0 {
			cp.Extra = sanitizeAnyMap(p.Extra, cleanStr)
		}
		parts = append(parts, cp)
	}
	t.ContentParts = parts
	t.Model = cleanStr(t.Model)
	t.CWD = cleanPath(t.CWD)
	t.Title = cleanStr(t.Title)
	t.Topic = cleanStr(t.Topic)
	t.Summary = cleanStr(t.Summary)
	t.Actor = cleanStr(t.Actor)
	t.ActorRole = cleanStr(t.ActorRole)
	t.Harness = cleanStr(t.Harness)
	t.Scope = cleanStr(t.Scope)
	t.EnvEntity = cleanStr(t.EnvEntity)
	t.WorkspaceURIs = cleanSlice(t.WorkspaceURIs, cleanPath)
	t.PathsTouched = cleanSlice(t.PathsTouched, cleanPath)
	t.Tags = cleanSlice(t.Tags, cleanStr)
	t.EvidenceRefs = cleanSlice(t.EvidenceRefs, cleanStr)

	if len(t.ToolCalls) > 0 {
		cleanedTC := make([]map[string]any, 0, len(t.ToolCalls))
		for _, tc := range t.ToolCalls {
			cleanedTC = append(cleanedTC, sanitizeAnyMap(tc, cleanStr))
		}
		t.ToolCalls = cleanedTC
	}
	if len(t.Extra) > 0 {
		t.Extra = sanitizeAnyMap(t.Extra, cleanStr)
	}
	t.Normalized = dedupeStrings(normTags)
	return t, redactions
}

func sanitizeAnyMap(m map[string]any, clean func(string) string) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = sanitizeAnyValue(v, clean)
	}
	return out
}

func sanitizeAnyValue(v any, clean func(string) string) any {
	switch x := v.(type) {
	case string:
		return clean(x)
	case map[string]any:
		return sanitizeAnyMap(x, clean)
	case []any:
		res := make([]any, len(x))
		for i, item := range x {
			res[i] = sanitizeAnyValue(item, clean)
		}
		return res
	default:
		return v
	}
}

func cleanSlice(in []string, clean func(string) string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, item := range in {
		if s := strings.TrimSpace(clean(item)); s != "" {
			out = append(out, s)
		}
	}
	return dedupeStrings(out)
}

// ParseTurnOrOTLPStream auto-detects OTLP-JSON vs sula-bio/turn@1 JSON/JSONL from raw bytes.
func ParseTurnOrOTLPStream(raw []byte, now time.Time) ([]TurnV1, string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, "empty", nil
	}
	if IsOTLPJSON(trimmed) {
		turns, err := ParseOTLPJSON(trimmed, now)
		return turns, "otlp-json", err
	}
	// Try single JSON object or array first.
	if trimmed[0] == '[' {
		var list []TurnV1
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, "turn@1", &bio.Error{Code: bio.ErrInvalidRequest, Message: "invalid turn@1 JSON array: " + err.Error()}
		}
		assignDefaultTurnIndices(list)
		return list, "turn@1", nil
	}
	// Try JSONL stream (handles both single JSON object and multi-line JSONL).
	turns, err := ParseTurnV1JSONL(bytes.NewReader(trimmed))
	if err == nil && len(turns) > 0 {
		return turns, "turn@1", nil
	}
	// Fallback: pretty-printed single JSON object spanning multiple lines.
	if trimmed[0] == '{' {
		var single TurnV1
		if uErr := json.Unmarshal(trimmed, &single); uErr == nil {
			if single.TurnIndex <= 0 {
				single.TurnIndex = 1
			}
			return []TurnV1{single}, "turn@1", nil
		}
	}
	if err != nil {
		return nil, "turn@1", err
	}
	return nil, "turn@1", nil
}

// ParseTurnV1JSONL parses newline-delimited sula-bio/turn@1 records.
func ParseTurnV1JSONL(r io.Reader) ([]TurnV1, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), maxStreamLineBytes)
	var out []TurnV1
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var t TurnV1
		if err := json.Unmarshal(line, &t); err != nil {
			return nil, &bio.Error{Code: bio.ErrInvalidRequest, Message: fmt.Sprintf("invalid turn@1 JSONL on line %d: %v", lineNo, err)}
		}
		if t.Format != "" && t.Format != TurnV1Format {
			return nil, &bio.Error{Code: bio.ErrInvalidRequest, Message: fmt.Sprintf("unsupported turn format %q on line %d", t.Format, lineNo)}
		}
		out = append(out, t)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	assignDefaultTurnIndices(out)
	return out, nil
}

func assignDefaultTurnIndices(turns []TurnV1) {
	counters := make(map[string]int)
	for i := range turns {
		key := turns[i].Client + "\x00" + turns[i].ConversationID
		counters[key]++
		if turns[i].TurnIndex <= 0 {
			turns[i].TurnIndex = counters[key]
		} else if turns[i].TurnIndex > counters[key] {
			counters[key] = turns[i].TurnIndex
		}
	}
}

func normalizeTurnRole(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "user", "human", "user_message":
		return "user"
	case "assistant", "model", "gemini", "agent", "agent_message", "bot":
		return "assistant"
	case "tool", "function", "tool_result":
		return "tool"
	case "system", "developer", "info":
		return "system"
	case "note", "checkpoint":
		return "note"
	default:
		return "user"
	}
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// csprngHex generates n random bytes from OS CSPRNG as 2n lowercase hex chars.
// Fails closed with E_CRYPTO_RNG if CSPRNG fails (SPEC-1.0 §2.1).
func csprngHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", &bio.Error{Code: bio.ErrCryptoRNG, Message: "CSPRNG failure: " + err.Error()}
	}
	return hex.EncodeToString(buf), nil
}
