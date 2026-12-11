package capture

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
)

// FuzzTurnV1AndOTLP fuzzes the Standard 1.0 turn@1 JSONL parser, OTLP-JSON
// parser, TurnV1 JSON unmarshaling, and turn sanitization with zero panics.
func FuzzTurnV1AndOTLP(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"format":"sula-bio/turn@1","client":"codex","conversation_id":"c1","turn_index":0,"role":"user","content":[{"type":"text","text":"hello"}],"ts":"2026-12-09T00:00:00Z"}` + "\n"),
		[]byte(`{"format":"sula-bio/turn@1","client":"claude","conversation_id":"c2","role":"assistant","content":"plain string","workspace_uris":["file:///Users/alice/repo"]}` + "\n"),
		[]byte(`{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"agent"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000000000000000","body":{"stringValue":"hello otlp"},"attributes":[{"key":"gen_ai.event.name","value":{"stringValue":"gen_ai.user.message"}}]}]}]}]}`),
		[]byte(`{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"abcd","startTimeUnixNano":"1700000000000000000","events":[{"name":"gen_ai.content.prompt","attributes":[{"key":"gen_ai.prompt","value":{"stringValue":"hi"}}]}]}]}]}]}`),
		[]byte(`{}`),
		[]byte(`[]`),
		[]byte("not-json\n{}\n"),
		[]byte("\x00\xff\xfe"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	pol := redact.Policy{}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}

		// 1. Stream auto-detector (turn@1 JSONL + OTLP-JSON).
		turns, _, _ := ParseTurnOrOTLPStream(data, now)
		for _, turn := range turns {
			san, _ := SanitizeTurn(turn, pol, now)
			_ = san.PlainText()
			if raw, err := json.Marshal(san); err == nil {
				var round TurnV1
				_ = json.Unmarshal(raw, &round)
			}
		}

		// 2. Direct turn@1 JSONL reader.
		_, _ = ParseTurnV1JSONL(bytes.NewReader(data))

		// 3. Direct OTLP-JSON detector & parser.
		_ = IsOTLPJSON(data)
		_, _ = ParseOTLPJSON(data, now)

		// 4. Direct TurnV1 single-object unmarshal.
		var single TurnV1
		_ = json.Unmarshal(data, &single)
	})
}

// FuzzDeclarativeAdapterDescriptor fuzzes sula-bio/adapter@1 JSON descriptor
// validation and JSON Pointer / selector extraction over arbitrary JSON/JSONL inputs.
func FuzzDeclarativeAdapterDescriptor(f *testing.F) {
	// Seed with all embedded Standard 1.0 declarative descriptors in adapters/*.json.
	var builtinDescs []AdapterDescriptor
	entries, _ := filepath.Glob(filepath.Join("..", "..", "adapters", "*.json"))
	samplePayload := []byte(`{"type":"user","cwd":"/workspace/proj","sessionId":"s1","timestamp":"2026-12-09T00:00:00Z","message":{"role":"user","content":[{"type":"text","text":"check build"}]}}` + "\n")
	for _, p := range entries {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		f.Add(raw, samplePayload)
		if d, err := ParseAdapterDescriptor(raw); err == nil {
			builtinDescs = append(builtinDescs, d)
		}
	}

	// Negative / edge-case descriptor and payload pairs.
	f.Add([]byte(`{"format":"sula-bio/adapter@1","name":"x","client":"x","file_format":"jsonl","paths":["~/.x/*.jsonl"],"fields":{"role":["/role"],"content":["/text"]}}`), []byte(`{"role":"user","text":"hi"}`))
	f.Add([]byte(`{"format":"sula-bio/adapter@1","name":"j","client":"j","file_format":"json","records_pointer":"/messages","paths":["~/.j/*.json"],"fields":{"role":["/author"],"content":["/parts/*/text"]}}`), []byte(`{"messages":[{"author":"user","parts":[{"text":"hi"}]}]}`))
	f.Add([]byte(`{"format":"wrong"}`), []byte(`{}`))
	f.Add([]byte(`{`), []byte(`[`))

	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)

	f.Fuzz(func(t *testing.T, descRaw, payload []byte) {
		if len(descRaw) > 32<<10 || len(payload) > 32<<10 {
			return
		}

		// 1. Fuzz descriptor parser + extraction using the fuzzed descriptor if valid.
		if d, err := ParseAdapterDescriptor(descRaw); err == nil {
			ctx := ExtractContext{}
			if d.FileFormat == "json" {
				_, _ = extractJSONDocument(d, payload, "/fuzz/sample.json", &ctx, now)
			} else {
				for idx, line := range bytes.Split(payload, []byte("\n")) {
					if idx >= 32 {
						break
					}
					_, _ = extractJSONLObject(d, line, "/fuzz/sample.jsonl", &ctx, idx, now)
				}
			}
		}

		// 2. Fuzz built-in real descriptors against arbitrary JSON/JSONL payloads.
		for _, d := range builtinDescs {
			ctx := ExtractContext{}
			if d.FileFormat == "json" {
				_, _ = extractJSONDocument(d, payload, "/fuzz/sample.json", &ctx, now)
			} else {
				for idx, line := range bytes.Split(payload, []byte("\n")) {
					if idx >= 16 {
						break
					}
					_, _ = extractJSONLObject(d, line, "/fuzz/sample.jsonl", &ctx, idx, now)
				}
			}
		}

		// 3. Fuzz JSON Pointer evaluator directly.
		var doc any
		if json.Unmarshal(payload, &doc) == nil {
			_ = evalPointer(doc, string(descRaw))
		}
	})
}
