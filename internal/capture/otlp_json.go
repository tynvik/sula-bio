package capture

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
)

// IsOTLPJSON reports whether raw looks like an OpenTelemetry OTLP-JSON payload
// containing resourceLogs or resourceSpans (SPEC-1.0 §7.2).
func IsOTLPJSON(raw []byte) bool {
	var probe struct {
		ResourceLogs  json.RawMessage `json:"resourceLogs"`
		ResourceSpans json.RawMessage `json:"resourceSpans"`
	}
	if json.Unmarshal(raw, &probe) != nil {
		return false
	}
	return len(probe.ResourceLogs) > 0 || len(probe.ResourceSpans) > 0
}

type otlpPayload struct {
	ResourceLogs  []otlpResourceLogs  `json:"resourceLogs"`
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}

type otlpResourceLogs struct {
	Resource  otlpResource    `json:"resource"`
	ScopeLogs []otlpScopeLogs `json:"scopeLogs"`
}

type otlpScopeLogs struct {
	LogRecords []otlpLogRecord `json:"logRecords"`
}

type otlpLogRecord struct {
	TimeUnixNano         any            `json:"timeUnixNano"`
	ObservedTimeUnixNano any            `json:"observedTimeUnixNano"`
	EventName            string         `json:"eventName"`
	Body                 *otlpAnyValue  `json:"body"`
	Attributes           []otlpKeyValue `json:"attributes"`
	TraceID              string         `json:"traceId"`
}

type otlpResourceSpans struct {
	Resource   otlpResource     `json:"resource"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}

type otlpScopeSpans struct {
	Spans []otlpSpan `json:"spans"`
}

type otlpSpan struct {
	TraceID           string          `json:"traceId"`
	SpanID            string          `json:"spanId"`
	Name              string          `json:"name"`
	StartTimeUnixNano any             `json:"startTimeUnixNano"`
	EndTimeUnixNano   any             `json:"endTimeUnixNano"`
	Attributes        []otlpKeyValue  `json:"attributes"`
	Events            []otlpSpanEvent `json:"events"`
}

type otlpSpanEvent struct {
	TimeUnixNano any            `json:"timeUnixNano"`
	Name         string         `json:"name"`
	Attributes   []otlpKeyValue `json:"attributes"`
}

type otlpResource struct {
	Attributes []otlpKeyValue `json:"attributes"`
}

type otlpKeyValue struct {
	Key   string       `json:"key"`
	Value otlpAnyValue `json:"value"`
}

type otlpAnyValue struct {
	StringValue *string        `json:"stringValue,omitempty"`
	IntValue    any            `json:"intValue,omitempty"`
	BoolValue   *bool          `json:"boolValue,omitempty"`
	ArrayValue  *otlpArrayVal  `json:"arrayValue,omitempty"`
	KvlistValue *otlpKvlistVal `json:"kvlistValue,omitempty"`
}

type otlpArrayVal struct {
	Values []otlpAnyValue `json:"values"`
}

type otlpKvlistVal struct {
	Values []otlpKeyValue `json:"values"`
}

// ParseOTLPJSON maps OpenTelemetry GenAI semantic-convention OTLP-JSON files
// (resourceLogs / resourceSpans with gen_ai.* attributes and events) into
// sula-bio/turn@1 records. Per SPEC-1.0 §7.2, ALL OTLP-sourced turns are
// strictly stamped completeness: "partial".
func ParseOTLPJSON(raw []byte, now time.Time) ([]TurnV1, error) {
	var p otlpPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, &bio.Error{Code: bio.ErrInvalidRequest, Message: "invalid OTLP-JSON payload: " + err.Error()}
	}
	var turns []TurnV1

	// 1. Parse resourceLogs (OTel GenAI events emitted as log records).
	for _, rl := range p.ResourceLogs {
		resAttrs := otlpAttrsToMap(rl.Resource.Attributes)
		for _, sl := range rl.ScopeLogs {
			for _, lr := range sl.LogRecords {
				attrs := mergeMaps(resAttrs, otlpAttrsToMap(lr.Attributes))
				eventName := strings.TrimSpace(lr.EventName)
				if eventName == "" {
					eventName = mapStr(attrs, "event.name")
				}
				role := roleFromOTLPEvent(eventName, attrs)
				text := extractOTLPText(lr.Body, attrs)
				if strings.TrimSpace(text) == "" {
					continue
				}
				ts := otlpNanoToRFC3339(lr.TimeUnixNano, lr.ObservedTimeUnixNano, now)
				turns = append(turns, buildOTLPTurn(attrs, lr.TraceID, role, text, ts))
			}
		}
	}

	// 2. Parse resourceSpans (OTel GenAI span events and span attributes).
	for _, rs := range p.ResourceSpans {
		resAttrs := otlpAttrsToMap(rs.Resource.Attributes)
		for _, ss := range rs.ScopeSpans {
			for _, sp := range ss.Spans {
				spanAttrs := mergeMaps(resAttrs, otlpAttrsToMap(sp.Attributes))
				tsSpan := otlpNanoToRFC3339(sp.EndTimeUnixNano, sp.StartTimeUnixNano, now)

				emittedFromEvents := 0
				for _, ev := range sp.Events {
					evAttrs := mergeMaps(spanAttrs, otlpAttrsToMap(ev.Attributes))
					if !isGenAIOtlpEvent(ev.Name, evAttrs) {
						continue
					}
					role := roleFromOTLPEvent(ev.Name, evAttrs)
					text := extractOTLPText(nil, evAttrs)
					if strings.TrimSpace(text) == "" {
						continue
					}
					ts := otlpNanoToRFC3339(ev.TimeUnixNano, sp.StartTimeUnixNano, now)
					turns = append(turns, buildOTLPTurn(evAttrs, sp.TraceID, role, text, ts))
					emittedFromEvents++
				}
				if emittedFromEvents > 0 {
					continue
				}
				// Fallback to span-level gen_ai.prompt / gen_ai.completion attributes.
				if prompt := firstNonEmptyMap(spanAttrs, "gen_ai.prompt", "gen_ai.input.messages", "gen_ai.user.message"); prompt != "" {
					turns = append(turns, buildOTLPTurn(spanAttrs, sp.TraceID, "user", prompt, otlpNanoToRFC3339(sp.StartTimeUnixNano, sp.EndTimeUnixNano, now)))
				}
				if completion := firstNonEmptyMap(spanAttrs, "gen_ai.completion", "gen_ai.output.messages", "gen_ai.assistant.message"); completion != "" {
					turns = append(turns, buildOTLPTurn(spanAttrs, sp.TraceID, "assistant", completion, tsSpan))
				}
			}
		}
	}

	assignDefaultTurnIndices(turns)
	// Enforce invariant: ALL OTLP-sourced turns MUST be stamped completeness: "partial".
	for i := range turns {
		turns[i].Completeness = "partial"
	}
	return turns, nil
}

func buildOTLPTurn(attrs map[string]any, traceID, role, text, ts string) TurnV1 {
	client := firstNonEmptyMap(attrs, "service.name", "gen_ai.system", "gen_ai.provider.name")
	if client == "" {
		client = "otlp"
	}
	convID := firstNonEmptyMap(attrs, "gen_ai.conversation.id", "gen_ai.session.id", "session.id", "sula_bio.conversation_id")
	if convID == "" {
		convID = strings.TrimSpace(traceID)
	}
	if convID == "" {
		convID = "otlp-session"
	}
	model := firstNonEmptyMap(attrs, "gen_ai.response.model", "gen_ai.request.model")
	cwd := firstNonEmptyMap(attrs, "sula_bio.cwd", "process.working_directory", "cwd")
	envEntity := firstNonEmptyMap(attrs, "sula_bio.entity", "sula_bio.entity_id")
	wsURIs := mapStringSlice(attrs, "sula_bio.workspace_uris", "workspace_uris")
	pathsTouched := mapStringSlice(attrs, "sula_bio.paths_touched", "paths_touched")

	return TurnV1{
		Format:         TurnV1Format,
		Client:         client,
		ConversationID: convID,
		Role:           normalizeTurnRole(role),
		TS:             ts,
		Completeness:   "partial",
		ContentParts:   []ContentPart{{Type: "text", Text: text}},
		Model:          model,
		CWD:            cwd,
		WorkspaceURIs:  wsURIs,
		PathsTouched:   pathsTouched,
		EnvEntity:      envEntity,
		Harness:        "otlp",
	}
}

func isGenAIOtlpEvent(name string, attrs map[string]any) bool {
	if strings.HasPrefix(name, "gen_ai.") {
		return true
	}
	for k := range attrs {
		if strings.HasPrefix(k, "gen_ai.") {
			return true
		}
	}
	return false
}

func roleFromOTLPEvent(eventName string, attrs map[string]any) string {
	switch strings.ToLower(strings.TrimSpace(eventName)) {
	case "gen_ai.user.message":
		return "user"
	case "gen_ai.assistant.message", "gen_ai.choice":
		return "assistant"
	case "gen_ai.system.message":
		return "system"
	case "gen_ai.tool.message":
		return "tool"
	}
	if r := firstNonEmptyMap(attrs, "gen_ai.role", "role"); r != "" {
		return normalizeTurnRole(r)
	}
	if _, ok := attrs["gen_ai.completion"]; ok {
		return "assistant"
	}
	return "user"
}

func extractOTLPText(body *otlpAnyValue, attrs map[string]any) string {
	if body != nil {
		if v := otlpAnyToGo(*body); v != nil {
			if s := stringifyOTLPContent(v); s != "" {
				return s
			}
		}
	}
	return firstNonEmptyMap(attrs,
		"gen_ai.content",
		"gen_ai.message.content",
		"gen_ai.prompt",
		"gen_ai.completion",
		"content",
		"message",
	)
}

func stringifyOTLPContent(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		if s := firstNonEmptyMap(x, "content", "text", "message"); s != "" {
			return s
		}
		if msg, ok := x["message"].(map[string]any); ok {
			if s := firstNonEmptyMap(msg, "content", "text"); s != "" {
				return s
			}
		}
	}
	return ""
}

func otlpAttrsToMap(kvs []otlpKeyValue) map[string]any {
	out := make(map[string]any, len(kvs))
	for _, kv := range kvs {
		if kv.Key == "" {
			continue
		}
		out[kv.Key] = otlpAnyToGo(kv.Value)
	}
	return out
}

func otlpAnyToGo(v otlpAnyValue) any {
	if v.StringValue != nil {
		return *v.StringValue
	}
	if v.BoolValue != nil {
		return *v.BoolValue
	}
	if v.IntValue != nil {
		switch iv := v.IntValue.(type) {
		case string:
			return iv
		case float64:
			return strconv.FormatInt(int64(iv), 10)
		}
	}
	if v.ArrayValue != nil {
		arr := make([]any, 0, len(v.ArrayValue.Values))
		for _, item := range v.ArrayValue.Values {
			arr = append(arr, otlpAnyToGo(item))
		}
		return arr
	}
	if v.KvlistValue != nil {
		return otlpAttrsToMap(v.KvlistValue.Values)
	}
	return nil
}

func otlpNanoToRFC3339(primary, fallback any, now time.Time) string {
	for _, cand := range []any{primary, fallback} {
		var ns int64
		var ok bool
		switch x := cand.(type) {
		case string:
			if v, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64); err == nil && v > 0 {
				ns, ok = v, true
			}
		case float64:
			if x > 0 {
				ns, ok = int64(x), true
			}
		}
		if ok {
			return time.Unix(0, ns).UTC().Format(time.RFC3339)
		}
	}
	return now.UTC().Format(time.RFC3339)
}

func mergeMaps(base, overlay map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(overlay))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range overlay {
		out[k] = v
	}
	return out
}

func mapStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func firstNonEmptyMap(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := mapStr(m, k); s != "" {
			return s
		}
	}
	return ""
}

func mapStringSlice(m map[string]any, keys ...string) []string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case string:
			if s := strings.TrimSpace(x); s != "" {
				if strings.Contains(s, ",") {
					parts := strings.Split(s, ",")
					return dedupeStrings(parts)
				}
				return []string{s}
			}
		case []any:
			var out []string
			for _, item := range x {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, strings.TrimSpace(s))
				}
			}
			if len(out) > 0 {
				return dedupeStrings(out)
			}
		}
	}
	return nil
}
