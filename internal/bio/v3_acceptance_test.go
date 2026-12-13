package bio

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

func freshLedger(t testing.TB, name string) (*store.Home, ConfigV3, *Service) {
	t.Helper()
	base := t.TempDir()
	svc := &Service{BlocklistPath: filepath.Join(base, "absent-blocklist")}
	cfg, err := svc.InitializeV3(context.Background(), filepath.Join(base, name), ConfigV3{DisplayName: name, EntityKind: "project", AttachedTo: Attachment{Type: "proxy"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(filepath.Join(base, name), true, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, cfg, svc
}

// TestRecordWorker is the child half of TestSameKey50Processes.
func TestRecordWorker(t *testing.T) {
	if len(os.Args) < 5 || os.Args[len(os.Args)-4] != "sula-record-worker" {
		return
	}
	args := os.Args[len(os.Args)-3:]
	h, err := store.OpenHome(args[0], true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	cfg, err := LoadConfigV3(h.Root())
	if err != nil {
		t.Fatal(err)
	}
	svc := Service{BlocklistPath: filepath.Join(filepath.Dir(args[0]), "absent-blocklist")}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{Kind: "fact", Topic: "operations", Title: "Bench supply", Body: args[2],
		SourceType: "told:agent", IdempotencyKey: "same-key-0001", Channel: "mcp"})
	out := map[string]any{"id": r.ID, "replayed": r.Replayed}
	if err != nil {
		out["code"] = ErrorPayload(err).Code
	}
	raw, _ := json.Marshal(out)
	if err := os.WriteFile(args[1], raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestSameKey50Processes(t *testing.T) {
	h, cfg, svc := freshLedger(t, "t07")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	results := t.TempDir()
	runWorkers := func(n int, body func(int) string) []map[string]any {
		procs := make([]*os.Process, n)
		for i := range n {
			p, err := os.StartProcess(exe, []string{exe, "-test.run=^TestRecordWorker$", "--", "sula-record-worker", h.Path(),
				filepath.Join(results, fmt.Sprintf("r-%d-%d.json", n, i)), body(i)}, &os.ProcAttr{Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}})
			if err != nil {
				t.Fatal(err)
			}
			procs[i] = p
		}
		out := make([]map[string]any, n)
		for i, p := range procs {
			st, err := p.Wait()
			if err != nil || !st.Success() {
				t.Fatalf("worker %d: %v %v", i, st, err)
			}
			raw, err := os.ReadFile(filepath.Join(results, fmt.Sprintf("r-%d-%d.json", n, i)))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &out[i]); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	same := runWorkers(50, func(int) string { return "12V supply on bench" })
	ids := map[string]bool{}
	replayed := 0
	for _, r := range same {
		if r["code"] != nil {
			t.Fatalf("unexpected error %v", r)
		}
		ids[r["id"].(string)] = true
		if r["replayed"].(bool) {
			replayed++
		}
	}
	if len(ids) != 1 || replayed != 49 {
		t.Fatalf("ids %v replayed %d", ids, replayed)
	}
	entries, err := EnumerateEntries(h.Root(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if e.KeyNS == "client" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("published %d copies", n)
	}
	firstID := slices.Collect(func(yield func(string) bool) {
		for id := range ids {
			yield(id)
		}
	})[0]
	beforeEntry, err := ReadEntry(h.Root(), cfg, firstID)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(h.Path(), filepath.FromSlash(beforeEntry.RelPath)))
	if err != nil {
		t.Fatal(err)
	}
	conflict := runWorkers(10, func(int) string { return "24V supply on bench" })
	for _, r := range conflict {
		if r["code"] != "E_IDEMPOTENCY_CONFLICT" {
			t.Fatalf("conflict expected: %v", r)
		}
	}
	if err := os.RemoveAll(filepath.Join(h.Path(), "local")); err != nil {
		t.Fatal(err)
	}
	again := runWorkers(1, func(int) string { return "12V supply on bench" })
	if !again[0]["replayed"].(bool) || !ids[again[0]["id"].(string)] {
		t.Fatalf("replay after cache removal: %v", again)
	}
	var id string
	for k := range ids {
		id = k
	}
	afterEntry, err := ReadEntry(h.Root(), cfg, id)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(h.Path(), filepath.FromSlash(afterEntry.RelPath)))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) || len(after) == 0 {
		t.Fatal("entry bytes changed after replay")
	}
	_, err = svc.Record(context.Background(), h, cfg.EntityID, RecordInput{Title: "x", Body: "y", SourceType: "told:agent",
		IdempotencyKey: "ghp_" + strings.Repeat("a", 36), Channel: "mcp"})
	if err == nil {
		t.Fatal("secret-bearing idempotency key accepted")
	}
	t.Logf("50 processes: 1 publication + 49 replays of %s; 10 conflicting payloads rejected; replay after rm -rf local/ byte-identical", id)
}

var scaleOnce sync.Once
var scaleHome string
var scaleErr error

// buildScale writes 100,000 canonical keyed entries once per test process;
// fixture files skip fsync because only lookup cost is being measured.
func buildScale(cfg ConfigV3, root string, count int) error {
	now := time.Unix(1700000000, 0)
	route := recordRoute{namespace: "client", channel: "cli", tier: "l1"}
	for i := 0; i < 256; i++ {
		if err := os.Mkdir(filepath.Join(root, "entries", fmt.Sprintf("%02x", i)), 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	workers := 16
	if runtime.GOOS == "windows" {
		workers = min(max(runtime.NumCPU(), 2), 4)
	}
	errs := make(chan error, workers)
	for w := 0; w < workers; w++ {
		go func(w int) {
			for i := w; i < count; i += workers {
				req := RecordInput{Title: "fixture", Body: "specimen body", Actor: "tester", SourceType: "unspecified", IdempotencyKey: fmt.Sprintf("fixture-%08d", i)}
				in, _, err := prepareEntryV4Input(req, route, cfg.EntityID, now, redact.Policy{})
				if err != nil {
					errs <- err
					return
				}
				entry, raw, err := BuildEntryV4(in)
				if err != nil {
					errs <- err
					return
				}
				rel := EntryRelPathV4(entry.HK, entry.ContentHex)
				if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(rel)), raw, 0600); err != nil {
					errs <- err
					return
				}
			}
			errs <- nil
		}(w)
	}
	var first error
	for w := 0; w < workers; w++ {
		if err := <-errs; err != nil && first == nil {
			first = err
		}
	}
	return first
}

var smallOnce, midOnce sync.Once
var smallHome, midHome string
var smallErr, midErr error

func countOpenFDs() int {
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		return -1
	}
	return len(entries)
}

func TestKeyedLookupScales(t *testing.T) {
	type stat struct{ p50, p95, p99 time.Duration }
	measure := func(h *store.Home, cfg ConfigV3, svc *Service, prefix string, existing string) (stat, stat, int) {
		_ = os.RemoveAll(filepath.Join(h.Path(), "local"))
		fdBefore := countOpenFDs()
		var replays, writes []time.Duration
		for i := 0; i < 25; i++ {
			start := time.Now()
			r, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{Title: "fixture", Body: "specimen body", Actor: "tester", SourceType: "unspecified", IdempotencyKey: existing})
			if err != nil || !r.Replayed {
				t.Fatalf("replay: %+v %v", r, err)
			}
			replays = append(replays, time.Since(start))
			start = time.Now()
			r, err = svc.Record(context.Background(), h, cfg.EntityID, RecordInput{Title: "fixture", Body: "new body", Actor: "tester", SourceType: "unspecified",
				IdempotencyKey: fmt.Sprintf("%s-%d-%08d", prefix, time.Now().UnixNano(), i)})
			if err != nil || r.Replayed {
				t.Fatalf("write: %+v %v", r, err)
			}
			writes = append(writes, time.Since(start))
		}
		fdDelta := 0
		if fdAfter := countOpenFDs(); fdBefore >= 0 && fdAfter >= 0 {
			fdDelta = fdAfter - fdBefore
		}
		pct := func(s []time.Duration) stat {
			slices.Sort(s)
			return stat{s[len(s)/2], s[len(s)*95/100], s[len(s)-1]}
		}
		return pct(replays), pct(writes), fdDelta
	}
	// Small (2k), medium (20k), and large (100k) ledgers are built once per test process.
	svc := &Service{BlocklistPath: filepath.Join(t.TempDir(), "absent")}
	smallOnce.Do(func() {
		dir, err := os.MkdirTemp("", "sula-bio-scale-small-")
		if err != nil {
			smallErr = err
			return
		}
		cfg, err := svc.InitializeV3(context.Background(), filepath.Join(dir, "small"), ConfigV3{DisplayName: "small", EntityKind: "custom", AttachedTo: Attachment{Type: "proxy"}}, true)
		if err != nil {
			smallErr = err
			return
		}
		smallHome, smallErr = filepath.Join(dir, "small"), buildScale(cfg, filepath.Join(dir, "small"), 2000)
	})
	if smallErr != nil {
		t.Fatal(smallErr)
	}
	small, err := store.OpenHome(smallHome, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()
	smallCfg, err := LoadConfigV3(small.Root())
	if err != nil {
		t.Fatal(err)
	}
	smallReplay, smallWrite, smallFD := measure(small, smallCfg, svc, "small", "fixture-00000001")
	midOnce.Do(func() {
		dir, err := os.MkdirTemp("", "sula-bio-scale-mid-")
		if err != nil {
			midErr = err
			return
		}
		svc := &Service{BlocklistPath: filepath.Join(dir, "absent")}
		cfg, err := svc.InitializeV3(context.Background(), filepath.Join(dir, "mid"), ConfigV3{DisplayName: "mid", EntityKind: "custom", AttachedTo: Attachment{Type: "proxy"}}, true)
		if err != nil {
			midErr = err
			return
		}
		midHome, midErr = filepath.Join(dir, "mid"), buildScale(cfg, filepath.Join(dir, "mid"), 20_000)
	})
	if midErr != nil {
		t.Fatal(midErr)
	}
	mid, err := store.OpenHome(midHome, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer mid.Close()
	midCfg, err := LoadConfigV3(mid.Root())
	if err != nil {
		t.Fatal(err)
	}
	midReplay, midWrite, midFD := measure(mid, midCfg, &Service{BlocklistPath: filepath.Join(t.TempDir(), "absent")}, "mid", "fixture-00000001")
	scaleOnce.Do(func() {
		dir, err := os.MkdirTemp("", "sula-bio-scale-")
		if err != nil {
			scaleErr = err
			return
		}
		svc := &Service{BlocklistPath: filepath.Join(dir, "absent")}
		cfg, err := svc.InitializeV3(context.Background(), filepath.Join(dir, "big"), ConfigV3{DisplayName: "scale", EntityKind: "custom", AttachedTo: Attachment{Type: "proxy"}}, true)
		if err != nil {
			scaleErr = err
			return
		}
		scaleHome, scaleErr = filepath.Join(dir, "big"), buildScale(cfg, filepath.Join(dir, "big"), 100_000)
	})
	if scaleErr != nil {
		t.Fatal(scaleErr)
	}
	big, err := store.OpenHome(scaleHome, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer big.Close()
	bigCfg, err := LoadConfigV3(big.Root())
	if err != nil {
		t.Fatal(err)
	}
	bigReplay, bigWrite, bigFD := measure(big, bigCfg, &Service{BlocklistPath: filepath.Join(t.TempDir(), "absent")}, "big", "fixture-00000001")
	t.Logf("2k   replay p50=%v p95=%v p99=%v | write p50=%v p95=%v p99=%v | fd_delta=%d", smallReplay.p50, smallReplay.p95, smallReplay.p99, smallWrite.p50, smallWrite.p95, smallWrite.p99, smallFD)
	t.Logf("20k  replay p50=%v p95=%v p99=%v | write p50=%v p95=%v p99=%v | fd_delta=%d", midReplay.p50, midReplay.p95, midReplay.p99, midWrite.p50, midWrite.p95, midWrite.p99, midFD)
	t.Logf("100k replay p50=%v p95=%v p99=%v | write p50=%v p95=%v p99=%v | fd_delta=%d", bigReplay.p50, bigReplay.p95, bigReplay.p99, bigWrite.p50, bigWrite.p95, bigWrite.p99, bigFD)
	if bigFD > 4 || midFD > 4 || smallFD > 4 {
		t.Fatalf("fd leak detected: deltas %d / %d / %d", smallFD, midFD, bigFD)
	}
	if bigReplay.p50 > 5*smallReplay.p50+20*time.Millisecond || bigWrite.p50 > 5*smallWrite.p50+50*time.Millisecond {
		t.Fatalf("keyed lookup is not constant: 2k %v/%v vs 100k %v/%v", smallReplay.p50, smallWrite.p50, bigReplay.p50, bigWrite.p50)
	}
}

func TestMain(m *testing.M) {
	code := m.Run()
	for _, h := range []string{scaleHome, midHome, smallHome} {
		if h != "" {
			_ = os.RemoveAll(filepath.Dir(h))
		}
	}
	os.Exit(code)
}

func TestDualTimeRecallAndCursor(t *testing.T) {
	h, cfg, svc := freshLedger(t, "t10")
	ctx := context.Background()
	add := func(key, title string, et EventTime) string {
		r, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{Kind: "event", Topic: "operations", Title: title, Body: title, SourceType: "told:human", IdempotencyKey: key, EventTime: et})
		if err != nil {
			t.Fatalf("%s: %v", title, err)
		}
		return r.ID
	}
	add("evt-00000001", "offset morning", EventTime{Time: "2025-06-14T03:12:44+02:00", Precision: "second", Basis: "told"})
	add("evt-00000002", "utc night", EventTime{Time: "2025-06-14T00:12:45Z", Precision: "second", Basis: "told"})
	add("evt-00000003", "coarse day", EventTime{Time: "2025-06-13T00:00:00Z", Precision: "day", Basis: "told"})
	add("evt-00000004", "unknown when", EventTime{})
	add("evt-00000005", "range", EventTime{Time: "2024-01-01T00:00:00Z", End: "2024-02-01T00:00:00Z", Precision: "range", Basis: "told"})
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{Title: "bad day", Body: "x", SourceType: "told:human", IdempotencyKey: "evt-00000099",
		EventTime: EventTime{Time: "2025-06-13T05:00:00Z", Precision: "day", Basis: "told"}}); ErrorPayload(err).Code != "E_INVALID_TIME" {
		t.Fatalf("coarse time disguised as exact accepted: %v", err)
	}
	full, err := svc.RecallV3(h, cfg, RecallOptions{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, e := range full.Entries {
		titles = append(titles, e.Title)
	}
	want := []string{"offset morning", "utc night", "coarse day", "range", "unknown when"}
	if !slices.Equal(titles, want) {
		t.Fatalf("event order %v", titles)
	}
	var paged []string
	cursor := ""
	for {
		page, err := svc.RecallV3(h, cfg, RecallOptions{Limit: 2, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range page.Entries {
			paged = append(paged, e.Title)
		}
		if page.Cursor == "" {
			break
		}
		cursor = page.Cursor
	}
	if !slices.Equal(paged, want) {
		t.Fatalf("paged %v", paged)
	}
	first, err := svc.RecallV3(h, cfg, RecallOptions{Limit: 2})
	if err != nil || first.Cursor == "" {
		t.Fatal(err)
	}
	if _, err := svc.RecallV3(h, cfg, RecallOptions{Limit: 2, Cursor: first.Cursor, Topic: "security"}); ErrorPayload(err).Code != "E_CURSOR_MISMATCH" {
		t.Fatalf("mismatch: %v", err)
	}
	add("evt-00000006", "late insert", EventTime{Time: "2023-01-01T00:00:00Z", Precision: "second", Basis: "told"})
	if _, err := svc.RecallV3(h, cfg, RecallOptions{Limit: 2, Cursor: first.Cursor}); ErrorPayload(err).Code != "E_CURSOR_STALE" {
		t.Fatalf("stale after insert: %v", err)
	}
	second, _ := svc.RecallV3(h, cfg, RecallOptions{Limit: 2})
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{Action: "add", ExpectHead: EmptyLawsHead, OpID: "law-op-t10-1", Text: "keep time zones", Why: "t10"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RecallV3(h, cfg, RecallOptions{Limit: 2, Cursor: second.Cursor}); ErrorPayload(err).Code != "E_CURSOR_STALE" {
		t.Fatalf("stale after law: %v", err)
	}
	recorded, err := svc.RecallV3(h, cfg, RecallOptions{Limit: 100, Axis: "recorded"})
	if err != nil || recorded.Entries[0].Title != "late insert" {
		t.Fatalf("recorded axis: %v", err)
	}
	regressedTime := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	svc.Clock = func() time.Time { return regressedTime }
	regID := add("evt-00000007", "clock regressed", EventTime{})
	regEntry, err := ReadEntry(h.Root(), cfg, regID)
	if err != nil || regEntry.RecordedAt != "2020-01-01T00:00:00Z" {
		t.Fatalf("regressed entry timestamp altered: %+v %v", regEntry, err)
	}
	if _, err := os.Stat(filepath.Join(h.CachePath(), "clock_regress")); err != nil {
		t.Fatalf("clock_regress marker missing: %v", err)
	}
	t.Logf("event order %v; cursor pages without duplicates; stale on insert and law change; clock_regress marked", titles)
}

func TestProvenanceMatrix(t *testing.T) {
	h, cfg, svc := freshLedger(t, "prov")
	ctx := context.Background()
	for _, src := range []string{"observed", "signal", "imported"} {
		if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{Title: "x", Body: "y", SourceType: src, IdempotencyKey: "prov-key-" + src, Channel: "mcp"}); ErrorPayload(err).Code != "E_PROVENANCE" {
			t.Fatalf("%s accepted: %v", src, err)
		}
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{Title: "x", Body: "y", SourceType: "told:human", RelayedBy: "agent-a", IdempotencyKey: "prov-key-human", Channel: "mcp"}); ErrorPayload(err).Code != "E_PROVENANCE" {
		t.Fatal("told:human over MCP should be rejected with E_PROVENANCE")
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{Title: "x", Body: "y", SourceType: "inferred", Confidence: "likely", IdempotencyKey: "prov-key-infer", Channel: "mcp"}); err == nil {
		t.Fatal("inference without evidence accepted")
	}
	base, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{Title: "base", Body: "y", SourceType: "told:agent", IdempotencyKey: "prov-key-base", Channel: "mcp"})
	if err != nil {
		t.Fatal(err)
	}
	inf, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{Title: "derived", Body: "z", SourceType: "inferred", Confidence: "speculative", EvidenceRefs: []string{"entry:" + base.ID}, IdempotencyKey: "prov-key-infer2", Channel: "mcp"})
	if err != nil {
		t.Fatal(err)
	}
	e, err := ReadEntry(h.Root(), cfg, inf.ID)
	if err != nil || !strings.HasPrefix(e.Body, "[inferred · speculative]\n") {
		t.Fatalf("inferred prefix: %q %v", e.Body, err)
	}
	fix1, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{Kind: "correction", Title: "fix", Body: "fixed", SourceType: "told:agent", Supersedes: base.ID, IdempotencyKey: "prov-fix-1", Channel: "mcp"})
	if err != nil {
		t.Fatal(err)
	}
	// Standard 1.0 §5.4: concurrent sibling supersedes targeting the same parent p is allowed on write
	// and automatically detected as contested during FoldEntriesV4.
	fix2, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{Kind: "correction", Title: "fork", Body: "forked", SourceType: "told:agent", Supersedes: base.ID, IdempotencyKey: "prov-fix-2", Channel: "mcp"})
	if err != nil {
		t.Fatalf("supersede fork write failed: %v", err)
	}
	allEntries, err := EnumerateEntries(h.Root(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	fold := FoldEntriesV4(allEntries)
	if !fold.ContestedSet[fix1.ID] || !fold.ContestedSet[fix2.ID] {
		t.Fatalf("expected concurrent supersede fork (%s, %s) to be auto-contested, got %v", fix1.ID, fix2.ID, fold.Contested)
	}
}

func TestSignalsIdempotent(t *testing.T) {
	h, cfg, svc := freshLedger(t, "signals")
	ctx := context.Background()
	batch := []SignalInput{{Source: "bench-psu", Key: "voltage", Value: json.RawMessage(`12.1`), Unit: "V", ObservedAt: "2026-12-01T10:00:00Z", Seq: 1, IsMeasured: true},
		{Source: "bench-psu", Key: "voltage", Value: json.RawMessage(`12.0`), Unit: "V", ObservedAt: "2026-12-01T10:01:00Z", Seq: 2, IsMeasured: true}}
	first, err := svc.IngestSignals(ctx, h, cfg.EntityID, batch)
	if err != nil || len(first) != 2 || first[0].Replayed {
		t.Fatalf("%+v %v", first, err)
	}
	again, err := svc.IngestSignals(ctx, h, cfg.EntityID, batch)
	if err != nil || !again[0].Replayed || again[1].ID != first[1].ID {
		t.Fatalf("replay %+v %v", again, err)
	}
	batch[0].Value = json.RawMessage(`24`)
	if _, err := svc.IngestSignals(ctx, h, cfg.EntityID, batch[:1]); ErrorPayload(err).Code != "E_IDEMPOTENCY_CONFLICT" {
		t.Fatalf("tampered signal: %v", err)
	}
	e, _ := ReadEntry(h.Root(), cfg, first[0].ID)
	if e.SourceType != "signal" || e.Confidence != "measured" || e.EventTime.Basis != "signal-observed-at" || e.EventTime.Time != "2026-12-01T10:00:00Z" {
		t.Fatalf("signal entry %+v", e)
	}
}

func TestProposalQuotaAndAdjudication(t *testing.T) {
	h, cfg, svc := freshLedger(t, "proposals")
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	svc.Clock = func() time.Time { return now }
	target, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{Title: "base", Body: "The supply is 12V. It feeds the probe.", SourceType: "told:human", IdempotencyKey: "prop-base-01"})
	if err != nil {
		t.Fatal(err)
	}
	entriesBefore, _ := EnumerateEntries(h.Root(), cfg)
	for i := 0; i < 30; i++ {
		if _, err := svc.SubmitProposal(ctx, h, cfg.EntityID, ProposalInput{Namespace: "guard-tell", Key: fmt.Sprintf("tell-%05d", i), Kind: "tell-candidate", Title: "candidate", Body: "maybe"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.SubmitProposal(ctx, h, cfg.EntityID, ProposalInput{Namespace: "guard-tell", Key: "tell-99999", Kind: "tell-candidate", Title: "candidate", Body: "maybe"}); ErrorPayload(err).Code != "E_GUARD_QUOTA" {
		t.Fatalf("31st proposal: %v", err)
	}
	if r, err := svc.SubmitProposal(ctx, h, cfg.EntityID, ProposalInput{Namespace: "guard-tell", Key: "tell-00000", Kind: "tell-candidate", Title: "candidate", Body: "maybe"}); err != nil || !r.Replayed {
		t.Fatalf("replay must not consume quota: %+v %v", r, err)
	}
	entriesAfter, _ := EnumerateEntries(h.Root(), cfg)
	if LedgerHead(entriesBefore) != LedgerHead(entriesAfter) {
		t.Fatal("proposals changed the ledger")
	}
	os.Remove(filepath.Join(h.Path(), quotaFile))
	if _, err := svc.SubmitProposal(ctx, h, cfg.EntityID, ProposalInput{Namespace: "guard-tell", Key: "tell-99998", Kind: "tell-candidate", Title: "c", Body: "m"}); ErrorPayload(err).Code != "E_GUARD_QUOTA" {
		t.Fatalf("quota must survive ledger loss: %v", err)
	}
	now = now.Add(61 * time.Minute)
	ex, err := svc.SubmitProposal(ctx, h, cfg.EntityID, ProposalInput{Namespace: "workitem", Key: "wi-00000000000000000000000000000001", Kind: "extract", TargetEntryID: target.ID,
		Topic: "operations", ProposedKind: "fact", Title: "The supply is 12V.", Body: "The supply is 12V."})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.AdjudicateProposal(ctx, h, cfg.EntityID, AdjudicateInput{ID: ex.ID, Action: "accept", Why: "checked"})
	if err != nil || res.ResultEntryID == "" {
		t.Fatalf("%+v %v", res, err)
	}
	promoted, err := ReadEntry(h.Root(), cfg, res.ResultEntryID)
	if err != nil || promoted.PromotedFrom != ex.ID || promoted.SourceType != "inferred" {
		t.Fatalf("promotion %+v %v", promoted, err)
	}
	if _, err := svc.AdjudicateProposal(ctx, h, cfg.EntityID, AdjudicateInput{ID: ex.ID, Action: "reject", Why: "no"}); ErrorPayload(err).Code != "E_PROPOSAL_ALREADY_DECIDED" {
		t.Fatalf("double decision: %v", err)
	}
	law, err := svc.SubmitProposal(ctx, h, cfg.EntityID, ProposalInput{Namespace: "workitem", Key: "wi-00000000000000000000000000000002", Kind: "law-hint", TargetEntryID: target.ID,
		Scope: "security", Title: "It feeds the probe.", Body: "It feeds the probe."})
	if err != nil {
		t.Fatal(err)
	}
	headBefore, _ := os.ReadFile(filepath.Join(h.Path(), "laws.history.jsonl"))
	lr, err := svc.AdjudicateProposal(ctx, h, cfg.EntityID, AdjudicateInput{ID: law.ID, Action: "accept", Why: "worth a law"})
	headAfter, _ := os.ReadFile(filepath.Join(h.Path(), "laws.history.jsonl"))
	if err != nil || lr.LawDraft == nil || lr.LawDraft.ExpectHead != EmptyLawsHead || string(headBefore) != string(headAfter) {
		t.Fatalf("law-hint must only draft: %+v %v", lr, err)
	}
	list, err := ListProposals(h.Root(), cfg, "accepted", 10)
	if err != nil || len(list) != 2 {
		t.Fatalf("accepted list %d %v", len(list), err)
	}
}
