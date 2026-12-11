package bio

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

func entryTestHome(tb testing.TB) (*store.Home, ConfigV3) {
	tb.Helper()
	root := filepath.Join(tb.TempDir(), ".sula-bio")
	svc := Service{BlocklistPath: filepath.Join(tb.TempDir(), "absent")}
	cfg, err := svc.InitializeV3(context.Background(), root, Config{EntityKind: "custom", DisplayName: "sample"}, true)
	if err != nil {
		tb.Fatal(err)
	}
	h, err := store.OpenHome(root, true, "")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { h.Close() })
	return h, cfg
}

func TestEntryV4IdempotencyAndZeroOracleReplay(t *testing.T) {
	home, cfg := entryTestHome(t)
	dir := t.TempDir()
	block := filepath.Join(dir, "private", "blocklist")
	fixed := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	service := Service{BlocklistPath: block, Clock: func() time.Time { return fixed }}
	req := RecordInput{IdempotencyKey: "stable-operation", Title: "volt reading", Body: "12V, pin=491052", EventTime: EventTime{Time: "2026-12-09T10:00:00Z", Basis: "exact"}}
	ctx := context.Background()
	first, err := service.Record(ctx, home, cfg.EntityID, req)
	if err != nil {
		t.Fatal(err)
	}
	// Advance clock (changes recorded_at, which is outside E_op) -> must replay cleanly!
	fixed = fixed.Add(5 * time.Minute)
	second, err := service.Record(ctx, home, cfg.EntityID, req)
	if err != nil || first.ID != second.ID || !second.Replayed || first.Seal != second.Seal {
		t.Fatalf("replay: %+v %v", second, err)
	}
	changed := req
	changed.Body = "24V, pin=491052"
	if _, err := service.Record(ctx, home, cfg.EntityID, changed); err == nil || ErrorPayload(err).Code != ErrIdempotencyConflict {
		t.Fatalf("conflict: %v", err)
	}
	// Purge -> state 4 zero-oracle short-circuit: BOTH identical and different payloads return constant E_ERASED!
	if _, err := service.Purge(ctx, home, cfg.EntityID, PurgeInput{
		EntryIDs:    []string{first.ID},
		ReasonClass: "user_request",
		By:          "actor:test",
	}); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if _, err := service.Record(ctx, home, cfg.EntityID, req); ErrorPayload(err).Code != ErrErased {
		t.Fatalf("expected E_ERASED on erased replay (same body), got %v", err)
	}
	if _, err := service.Record(ctx, home, cfg.EntityID, changed); ErrorPayload(err).Code != ErrErased {
		t.Fatalf("expected E_ERASED on erased replay (different body), got %v", err)
	}
	if err := redact.AddBlockedToken(block, "privateword"); err != nil {
		t.Fatal(err)
	}
	req.IdempotencyKey = "blocked-operation"
	req.Body = "privateword is hidden"
	first, err = service.Record(ctx, home, cfg.EntityID, req)
	if err != nil || first.RedactionCount != 1 {
		t.Fatalf("blocked entry: %+v %v", first, err)
	}
}

func FuzzParseEntryV4(f *testing.F) {
	identity := "e2w3ribeuoesyrvfty7h62lbh3pxsoc3pk"
	in, _, err := prepareEntryV4Input(RecordInput{Title: "typed", Body: "payload\n", Actor: "tester", SourceType: "unspecified"},
		recordRoute{namespace: "client", channel: "cli", tier: "l1"}, identity, time.Unix(0, 0).UTC(), redact.Policy{})
	if err != nil {
		f.Fatal(err)
	}
	_, data, err := BuildEntryV4(in)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add([]byte("---\nformat: \"sula-bio/entry@4\"\n---\n\n"))
	f.Fuzz(func(t *testing.T, input []byte) {
		entry, err := ParseEntryV4(input, VerifyEntryV4Options{})
		if err != nil {
			return
		}
		if entry.ID == "" || entry.Seal == "" {
			t.Fatal("accepted entry with empty id or seal")
		}
	})
}

func TestRecordTraceReplayAcrossFileMtimeDrift(t *testing.T) {
	home, cfg := entryTestHome(t)
	service := Service{BlocklistPath: filepath.Join(t.TempDir(), "absent")}
	ctx := context.Background()

	hash := "4f7273bfb4a87a1ded45ee30b839bb4adc4397a26569a9966533cc9b41fe1dc1"
	req := RecordInput{
		Kind:           "fact",
		Topic:          "architecture",
		Title:          "Manifest go.mod",
		Body:           "go.mod SHA-256 " + hash,
		Tags:           []string{"manifest"},
		Actor:          "sula-bio",
		EvidenceRefs:   []string{"file-sha256:" + hash},
		IdempotencyKey: "tree:manifest:go.mod:" + hash,
		EventTime: EventTime{
			Time:      "2026-12-03T22:37:00Z",
			Precision: "minute",
			Basis:     "file-mtime",
		},
	}
	first, err := service.RecordTrace(ctx, home, cfg.EntityID, "tree@1", req)
	if err != nil || first.Replayed {
		t.Fatalf("first trace write failed: %+v %v", first, err)
	}

	// Exact replay with different recorded_at (outside E_op) succeeds; changing event_time or body conflicts per SPEC-1.0 §5.2.
	second, err := service.RecordTrace(ctx, home, cfg.EntityID, "tree@1", req)
	if err != nil || !second.Replayed {
		t.Fatalf("expected idempotent replay, got %+v %v", second, err)
	}
	shifted := req
	shifted.EventTime.Time = "2026-12-04T07:23:00Z"
	if _, err := service.RecordTrace(ctx, home, cfg.EntityID, "tree@1", shifted); ErrorPayload(err).Code != ErrIdempotencyConflict {
		t.Fatalf("expected E_IDEMPOTENCY_CONFLICT when E_op event_time changes, got %v", err)
	}

	// Modifying body must also raise E_IDEMPOTENCY_CONFLICT.
	mutated := req
	mutated.Body = "go.mod SHA-256 different"
	if _, err := service.RecordTrace(ctx, home, cfg.EntityID, "tree@1", mutated); err == nil || ErrorPayload(err).Code != "E_IDEMPOTENCY_CONFLICT" {
		t.Fatalf("expected E_IDEMPOTENCY_CONFLICT on content change, got %v", err)
	}
}

func BenchmarkKeyedReplayScales(b *testing.B) {
	for _, size := range []int{2_000, 20_000, 100_000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			home, cfg := entryTestHome(b)
			service := Service{BlocklistPath: filepath.Join(b.TempDir(), "absent")}
			ctx := context.Background()
			now := time.Unix(0, 0)
			req := RecordInput{Title: "fixture", Body: "specimen body", Actor: "tester", SourceType: "unspecified"}
			route := recordRoute{namespace: "client", channel: "cli", tier: "l1"}
			for i := 0; i < size; i++ {
				req.IdempotencyKey = fmt.Sprintf("fixture-%08d", i)
				in, _, err := prepareEntryV4Input(req, route, cfg.EntityID, now, redact.Policy{})
				if err != nil {
					b.Fatal(err)
				}
				entry, raw, err := BuildEntryV4(in)
				if err != nil {
					b.Fatal(err)
				}
				rel := EntryRelPathV4(entry.HK, entry.ContentHex)
				full := filepath.Join(home.Path(), filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
					b.Fatal(err)
				}
				if err := os.WriteFile(full, raw, 0600); err != nil {
					b.Fatal(err)
				}
			}
			req.IdempotencyKey = "fixture-00000001"
			b.ResetTimer()
			var replayTimes, writeTimes []time.Duration
			for i := 0; i < b.N; i++ {
				start := time.Now()
				receipt, err := service.Record(ctx, home, cfg.EntityID, req)
				if err != nil || !receipt.Replayed {
					b.Fatalf("replay: %+v %v", receipt, err)
				}
				replayTimes = append(replayTimes, time.Since(start))
				next := req
				next.IdempotencyKey = fmt.Sprintf("publish-%08d", i)
				start = time.Now()
				if receipt, err := service.Record(ctx, home, cfg.EntityID, next); err != nil || receipt.Replayed {
					b.Fatalf("write: %+v %v", receipt, err)
				}
				writeTimes = append(writeTimes, time.Since(start))
			}
			b.StopTimer()
			percentile := func(samples []time.Duration, p int) float64 {
				slices.Sort(samples)
				return float64(samples[(len(samples)-1)*p/100].Microseconds())
			}
			for _, p := range []int{50, 95, 99} {
				b.ReportMetric(percentile(replayTimes, p), fmt.Sprintf("replay-p%d-µs", p))
				b.ReportMetric(percentile(writeTimes, p), fmt.Sprintf("write-p%d-µs", p))
			}
		})
	}
}

func TestSelfExplanatoryProvenanceAndTimeErrors(t *testing.T) {
	h, cfg, svc := freshLedger(t, "ux-errors")
	ctx := context.Background()

	// 1. told:human over MCP -> self-explanatory E_PROVENANCE (SPEC-1.0 §8.5 channel ceiling).
	_, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Title: "human note", Body: "body", SourceType: "told:human",
		IdempotencyKey: "ux-err-0001", Channel: "mcp",
	})
	ep := ErrorPayload(err)
	if ep.Code != "E_PROVENANCE" || !strings.Contains(ep.Message, `told:human`) || !strings.Contains(ep.Message, `told:agent`) {
		t.Fatalf("unexpected told:human MCP error: %+v", ep)
	}

	// 2. inferred missing confidence or evidence_refs -> clear E_PROVENANCE.
	_, err = svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Title: "inferred note", Body: "body", SourceType: "inferred", Confidence: "likely",
		IdempotencyKey: "ux-err-0002", Channel: "mcp",
	})
	ep = ErrorPayload(err)
	if ep.Code != "E_PROVENANCE" || !strings.Contains(ep.Message, `source_type "inferred" requires "confidence"`) || !strings.Contains(ep.Message, `"evidence_refs"`) {
		t.Fatalf("unexpected inferred error: %+v", ep)
	}

	// 3. Reserved source_type over MCP -> prints received (source_type, channel).
	_, err = svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Title: "obs spoof", Body: "body", SourceType: "observed",
		IdempotencyKey: "ux-err-0003", Channel: "mcp",
	})
	ep = ErrorPayload(err)
	if ep.Code != "E_PROVENANCE" || !strings.Contains(ep.Message, `"observed"`) || !strings.Contains(ep.Message, `"mcp"`) {
		t.Fatalf("unexpected reserved source_type error: %+v", ep)
	}

	// 4. Bare YYYY-MM-DD in Recall since, SessionSearch since, and Record event_time -> helpful E_INVALID_TIME.
	_, err = svc.RecallV3(h, cfg, RecallOptions{Since: "2026-12-09"})
	ep = ErrorPayload(err)
	if ep.Code != "E_INVALID_TIME" || !strings.Contains(ep.Message, `"2026-12-09T00:00:00Z"`) || !strings.Contains(ep.Message, `"2026-12-09T23:59:59Z"`) {
		t.Fatalf("unexpected recall bare date error: %+v", ep)
	}

	_, err = svc.SessionSearch(h, cfg, SessionSearchOptions{Query: "test", Until: "2026-12-09"})
	ep = ErrorPayload(err)
	if ep.Code != "E_INVALID_TIME" || !strings.Contains(ep.Message, `"2026-12-09T00:00:00Z"`) {
		t.Fatalf("unexpected session search bare date error: %+v", ep)
	}

	_, err = svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Title: "bare date event", Body: "body", SourceType: "told:agent",
		EventTime: EventTime{Time: "2026-12-09"}, IdempotencyKey: "ux-err-0004", Channel: "mcp",
	})
	ep = ErrorPayload(err)
	if ep.Code != "E_INVALID_TIME" || !strings.Contains(ep.Message, `"2026-12-09T00:00:00Z"`) {
		t.Fatalf("unexpected record bare date error: %+v", ep)
	}

	// 5. Malformed non-date timestamp -> helpful example.
	_, err = svc.RecallV3(h, cfg, RecallOptions{Since: "yesterday"})
	ep = ErrorPayload(err)
	if ep.Code != "E_INVALID_TIME" || !strings.Contains(ep.Message, `got "yesterday"`) || !strings.Contains(ep.Message, `2026-12-09T00:00:00Z`) {
		t.Fatalf("unexpected malformed time error: %+v", ep)
	}
}
