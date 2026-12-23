package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/doctor"
	"github.com/tynvik/sula-bio/internal/guard"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestV102WildcardCurrentStateGuidanceFreshnessAndBudget verifies MCP end-to-end:
//  1. Wildcard entity="*" current-state merge ranks newer v2.0.3 above older larger semver v3.9.0.
//  2. Unrelated negative queries ("月球表面风速", "月球表面风速的最新配置") return 0 entries & quiet=true.
//  3. bio_record returns non-blocking guidance hints and keeps bio_status index fresh (stale=false).
//  4. bio_status exposes active_unsorted_entries, base_stale, delta_segments.
//  5. MCP read tools stay 100% zero-write (store.WriteCount() delta == 0) and <= 16 KiB wire budget.
func TestV102WildcardCurrentStateGuidanceFreshnessAndBudget(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(home, "cfg")
	projA := filepath.Join(base, "proj-a")
	projB := filepath.Join(base, "proj-b")
	for _, d := range []string{home, cfgDir, projA, projB} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	cur := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return cur }}

	ledA := filepath.Join(projA, ".sula-bio")
	cfgA, err := svc.InitializeV3(ctx, ledA, bio.ConfigV3{DisplayName: "proj-a", EntityKind: "project", AttachedTo: bio.Attachment{Type: "directory", Path: ".."}}, true)
	if err != nil {
		t.Fatal(err)
	}
	ledB := filepath.Join(projB, ".sula-bio")
	cfgB, err := svc.InitializeV3(ctx, ledB, bio.ConfigV3{DisplayName: "proj-b", EntityKind: "project", AttachedTo: bio.Attachment{Type: "directory", Path: ".."}}, true)
	if err != nil {
		t.Fatal(err)
	}

	// Entity B has an older larger semver v3.9.0; Entity A has newer v2.0.3 + distractor containing "表面".
	hB, err := store.OpenHome(ledB, true, home)
	if err != nil {
		t.Fatal(err)
	}
	cur = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	if _, err := svc.Record(ctx, hB, cfgB.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "release", Title: "Legacy train v3.9.0 released",
		Body: "Old v3.9.0 release on entity B.", SourceType: "told:agent", Actor: "test", IdempotencyKey: "mcp-b-v390",
	}); err != nil {
		t.Fatal(err)
	}
	_ = hB.Close()

	hA, err := store.OpenHome(ledA, true, home)
	if err != nil {
		t.Fatal(err)
	}
	cur = time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	recA, err := svc.Record(ctx, hA, cfgA.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "architecture", Title: "Atlas stable v2.0.3 released",
		Body: "Atlas stable v2.0.3 rolled out cleanly.", SourceType: "told:agent", Actor: "test", IdempotencyKey: "mcp-a-v203",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, hA, cfgA.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "architecture", Title: "减少接口表面积原则",
		Body: "公开接口保持最小表面积。", SourceType: "told:agent", Actor: "test", IdempotencyKey: "mcp-a-surface",
	}); err != nil {
		t.Fatal(err)
	}
	_ = hA.Close()
	cur = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	sess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Full,
		WorkspaceCWD: projA,
		UserHome:     home,
		UserConfig:   cfgDir,
		SystemRoot:   filepath.Join(base, "nosys"),
		EnvHome:      filepath.Join(base, "nothing"),
		RootBindings: []route.RootHandleSpec{
			{Handle: "@root:1", LedgerPath: ledA, ExpectedID: cfgA.EntityID},
			{Handle: "@root:2", LedgerPath: ledB, ExpectedID: cfgB.EntityID},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc, Guard: &guard.Engine{Bio: svc}, Version: "1.0.2"}

	// 1. Wildcard entity="*" current-state recall -> Top-1 MUST be recA (v2.0.3), NOT older v3.9.0!
	// Also verify zero-write read purity across all read MCP tools!
	writesBefore := store.WriteCount()
	res := roundTrip(t, eng,
		call(1, "bio_recall", map[string]any{"entity": "*", "query": "现在用的是哪个版本？", "limit": 5}),
		call(2, "bio_recall", map[string]any{"entity": "*", "query": "月球表面风速", "limit": 5}),
		call(3, "bio_recall", map[string]any{"entity": "*", "query": "月球表面风速的最新配置", "limit": 5}),
		call(4, "bio_associate", map[string]any{"entity": "@here", "cues": []string{"月球表面风速"}}),
		call(5, "bio_status", map[string]any{"entity": "@here"}),
	)
	if delta := store.WriteCount() - writesBefore; delta != 0 {
		t.Fatalf("MCP read tools violated zero-write read purity: write delta=%d", delta)
	}

	txt1, isErr := text(t, res[0])
	if isErr {
		t.Fatalf("bio_recall wildcard failed: %s", txt1)
	}
	if len(txt1) > 16*1024 {
		t.Fatalf("bio_recall exceeded 16 KiB wire budget: %d bytes", len(txt1))
	}
	var pg bio.RecallPage
	if err := json.Unmarshal([]byte(txt1), &pg); err != nil {
		t.Fatalf("unmarshal wildcard bio_recall: %v", err)
	}
	if len(pg.Entries) == 0 || pg.Entries[0].ID != recA.ID {
		t.Fatalf("wildcard bio_recall(现在用的是哪个版本？) Top-1=%+v, want %s (v2.0.3)", pg.Entries, recA.ID)
	}

	// 2. Negative queries MUST return 0 entries & quiet=true.
	for i, idx := range []int{1, 2} {
		txt, isErr := text(t, res[idx])
		if isErr {
			t.Fatalf("negative bio_recall #%d failed: %s", i, txt)
		}
		var npg bio.RecallPage
		if err := json.Unmarshal([]byte(txt), &npg); err != nil {
			t.Fatal(err)
		}
		if len(npg.Entries) != 0 {
			t.Fatalf("negative bio_recall #%d leaked entries: %+v", i, npg.Entries)
		}
	}
	txtAssoc, isErr := text(t, res[3])
	if isErr {
		t.Fatalf("negative bio_associate failed: %s", txtAssoc)
	}
	var assocOut bio.AssociateResult
	if err := json.Unmarshal([]byte(txtAssoc), &assocOut); err != nil {
		t.Fatal(err)
	}
	if !assocOut.Quiet || len(assocOut.Items) != 0 {
		t.Fatalf("negative bio_associate expected quiet=true items=0, got quiet=%v items=%d", assocOut.Quiet, len(assocOut.Items))
	}

	// 3. bio_status exposes fresh index & active_unsorted_entries=0.
	txtSt, isErr := text(t, res[4])
	if isErr {
		t.Fatalf("bio_status failed: %s", txtSt)
	}
	var st doctor.Status
	if err := json.Unmarshal([]byte(txtSt), &st); err != nil {
		t.Fatal(err)
	}
	if st.Maintenance.Index == nil || st.Maintenance.Index.Stale || st.Maintenance.Index.BaseStale || st.Maintenance.Index.DeltaSegments != 0 {
		t.Fatalf("expected fresh small-ledger index in bio_status, got %+v", st.Maintenance.Index)
	}

	// 4. bio_record returns non-blocking guidance when writing state without subject_key and keeps index fresh.
	recRes := roundTrip(t, eng,
		call(6, "bio_record", map[string]any{
			"entity":          "@here",
			"kind":            "fact",
			"topic":           "config",
			"title":           "Cache TTL configured to 60s",
			"body":            "Default cache TTL is 60 seconds.",
			"source_type":     "told:agent",
			"idempotency_key": "mcp-guidance-1",
		}),
		call(7, "bio_status", map[string]any{"entity": "@here"}),
	)
	recTxt, isErr := text(t, recRes[0])
	if isErr {
		t.Fatalf("bio_record failed: %s", recTxt)
	}
	var recOut bio.Receipt
	if err := json.Unmarshal([]byte(recTxt), &recOut); err != nil {
		t.Fatal(err)
	}
	if len(recOut.Guidance) == 0 || !strings.Contains(strings.Join(recOut.Guidance, " "), "subject_key") {
		t.Fatalf("expected subject_key guidance from bio_record, got %+v", recOut.Guidance)
	}
	stTxt2, isErr := text(t, recRes[1])
	if isErr {
		t.Fatalf("bio_status after bio_record failed: %s", stTxt2)
	}
	var st2 doctor.Status
	if err := json.Unmarshal([]byte(stTxt2), &st2); err != nil {
		t.Fatal(err)
	}
	if st2.Maintenance.Index == nil || st2.Maintenance.Index.Stale {
		t.Fatalf("expected index fresh immediately after bio_record, got %+v", st2.Maintenance.Index)
	}
}

// TestV102ForcedPostSpotlightingMultiPageCursorAndClockShift verifies Q4 & R5:
// When MCP post-Spotlighting wire budget truncates a page and emits a rebuilt cursor,
// advancing the clock by +48h between pages MUST still traverse the exact same full
// ordered sequence as an unpaginated single-page recall (zero skips, zero duplicates).
func TestV102ForcedPostSpotlightingMultiPageCursorAndClockShift(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(home, "cfg")
	proj := filepath.Join(base, "proj")
	for _, d := range []string{home, cfgDir, proj} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	cur := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return cur }}
	led := filepath.Join(proj, ".sula-bio")
	cfg, err := svc.InitializeV3(ctx, led, bio.ConfigV3{DisplayName: "proj-q4", EntityKind: "project", AttachedTo: bio.Attachment{Type: "directory", Path: ".."}}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(led, true, home)
	if err != nil {
		t.Fatal(err)
	}
	pad := strings.Repeat("telemetry-stream-note ", 60)
	for i := 0; i < 6; i++ {
		cur = time.Date(2026, 12, 10, 10+i, 0, 0, 0, time.UTC)
		if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
			Kind: "decision", Topic: "release",
			Title: fmt.Sprintf("Release train v1.%d.0 released", i),
			Body:  fmt.Sprintf("Release train %d detail: %s", i, pad),
			EventTime: bio.EventTime{
				Time: cur.Format(time.RFC3339), Precision: "second", Basis: "told",
			},
			SourceType: "told:agent", Actor: "test", IdempotencyKey: fmt.Sprintf("q4-rel-%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = h.Close()
	cur = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: proj, UserHome: home, UserConfig: cfgDir,
		SystemRoot: filepath.Join(base, "nosys"), EnvHome: filepath.Join(base, "nothing"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc, Guard: &guard.Engine{Bio: svc}, Version: "1.0.2"}

	// Baseline: single unpaginated page with large budget (64 KiB) returns all 6 entries.
	fullResp := roundTrip(t, eng, call(100, "bio_recall", map[string]any{
		"entity": "@here", "query": "当前发布版本", "limit": 20, "budget_bytes": 65536,
	}))
	fullTxt, isErr := text(t, fullResp[0])
	if isErr {
		t.Fatalf("full bio_recall failed: %s", fullTxt)
	}
	var fullWrap struct {
		Page bio.RecallPage `json:"page"`
	}
	if err := json.Unmarshal([]byte(fullTxt), &fullWrap); err != nil {
		t.Fatal(err)
	}
	if len(fullWrap.Page.Entries) != 6 {
		t.Fatalf("expected 6 entries in unpaginated recall, got %d", len(fullWrap.Page.Entries))
	}
	wantKeys := make([]string, len(fullWrap.Page.Entries))
	for i, e := range fullWrap.Page.Entries {
		wantKeys[i] = e.ID + "#" + e.Seal
	}

	// Paginate with a tight post-Spotlighting wire budget (4096 B) while shifting wall clock +48h per page!
	var gotKeys []string
	cursor := ""
	pages := 0
	sawPostSpotlightingTrim := false
	for {
		pages++
		if pages > 10 {
			t.Fatalf("pagination loop exceeded 10 pages; got=%v", gotKeys)
		}
		args := map[string]any{
			"entity": "@here", "query": "当前发布版本", "limit": 20, "budget_bytes": 4096,
		}
		if cursor != "" {
			args["cursor"] = cursor
		}
		resp := roundTrip(t, eng, call(200+pages, "bio_recall", args))
		txt, isErr := text(t, resp[0])
		if isErr {
			t.Fatalf("paged bio_recall page %d failed: %s", pages, txt)
		}
		if len(txt) > 4096 {
			t.Fatalf("Q4 VIOLATION: page %d wire payload %d exceeded 4096B post-Spotlighting budget", pages, len(txt))
		}
		var wrap struct {
			Page bio.RecallPage `json:"page"`
		}
		if err := json.Unmarshal([]byte(txt), &wrap); err != nil {
			t.Fatal(err)
		}
		if len(wrap.Page.Entries) == 0 {
			t.Fatalf("page %d returned 0 entries with cursor=%q", pages, cursor)
		}
		if pages == 1 && len(wrap.Page.Entries) < len(wantKeys) {
			sawPostSpotlightingTrim = true
		}
		for _, e := range wrap.Page.Entries {
			gotKeys = append(gotKeys, e.ID+"#"+e.Seal)
		}
		if wrap.Page.Cursor == "" {
			break
		}
		// Q4/R5: Decode emitted cursor and verify it carries non-empty last_id, last_seal, as_of, and wall_now!
		rawCur, decErr := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(wrap.Page.Cursor, "c3."))
		if decErr != nil {
			t.Fatalf("page %d cursor base64 decode failed: %v", pages, decErr)
		}
		var curObj map[string]any
		if err := json.Unmarshal(rawCur, &curObj); err != nil {
			t.Fatalf("page %d cursor json decode failed: %v", pages, err)
		}
		if curObj["last_id"] != wrap.Page.Entries[len(wrap.Page.Entries)-1].ID ||
			curObj["last_seal"] == "" || curObj["last_seal"] == nil ||
			curObj["as_of"] == "" || curObj["wall_now"] == "" {
			t.Fatalf("Q4/R5 VIOLATION: page %d cursor missing frozen snapshot position fields: %+v", pages, curObj)
		}
		cursor = wrap.Page.Cursor
		// Advance clock +48h between pages to prove frozen as_of cursor prevents rank drift!
		cur = cur.Add(48 * time.Hour)
	}
	if pages < 2 || !sawPostSpotlightingTrim {
		t.Fatalf("expected forced post-Spotlighting truncation across >=2 pages, got pages=%d trimmed=%v", pages, sawPostSpotlightingTrim)
	}
	if !slices.Equal(gotKeys, wantKeys) {
		t.Fatalf("Q4/R5 ID+Seal pagination parity mismatch across %d pages:\n got=%v\nwant=%v", pages, gotKeys, wantKeys)
	}

	// R5/Q4: Cursor missing LastSeal MUST be rejected with E_CURSOR_MISMATCH!
	badCur := bio.EncodeRecallCursorWithPosition(cfg.EntityID, bio.RecallOptions{Query: "当前发布版本", Axis: "event", Limit: 20}, fullWrap.Page.LedgerHead, fullWrap.Page.LawsHead, fullWrap.Page.AsOf, fullWrap.Page.WallNow, fullWrap.Page.Entries[0].ID, "")
	badResp := roundTrip(t, eng, call(399, "bio_recall", map[string]any{
		"entity": "@here", "query": "当前发布版本", "limit": 20, "cursor": badCur,
	}))
	badTxt, badErr := text(t, badResp[0])
	if !badErr || !strings.Contains(badTxt, "E_CURSOR_MISMATCH") {
		t.Fatalf("R5 VIOLATION: cursor with empty last_seal must return E_CURSOR_MISMATCH, got err=%v txt=%s", badErr, badTxt)
	}

	// R5/Q4: Cross-activation-boundary pagination (Astra counterexample):
	// Entry A is active at T-1m, Entry B has event_time = T+5m (recorded at T).
	// Page 1 at T (limit=1) returns A + cursor freezing BOTH wall_now=T and as_of;
	// Page 2 at T+6m (after B crosses activation boundary!) MUST still see B on page 2
	// instead of letting B jump ahead of A and getting skipped!
	base2 := t.TempDir()
	home2 := filepath.Join(base2, "home")
	cfgDir2 := filepath.Join(home2, "cfg")
	proj2 := filepath.Join(base2, "proj")
	for _, d := range []string{home2, cfgDir2, proj2} {
		os.MkdirAll(d, 0o700)
	}
	t0 := time.Date(2026, 12, 11, 21, 0, 0, 0, time.UTC)
	cur2 := t0
	svc2 := &bio.Service{BlocklistPath: filepath.Join(base2, "absent"), Clock: func() time.Time { return cur2 }}
	led2 := filepath.Join(proj2, ".sula-bio")
	cfg2, err := svc2.InitializeV3(ctx, led2, bio.ConfigV3{
		EntityKind: "project", DisplayName: "cross-boundary", AttachedTo: bio.Attachment{Type: "directory", Path: ".."},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := store.OpenHome(led2, true, home2)
	if err != nil {
		t.Fatal(err)
	}
	cur2 = t0.Add(-1 * time.Minute)
	recA, err := svc2.Record(ctx, h2, cfg2.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "release", Title: "Service v1.0.0 released", Body: "Active release A.",
		EventTime:  bio.EventTime{Time: cur2.Format(time.RFC3339), Precision: "second", Basis: "told"},
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p5-r5-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	cur2 = t0
	recB, err := svc2.Record(ctx, h2, cfg2.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "release", Title: "Service v2.0.0 released", Body: "Scheduled release B at T+5m.",
		EventTime:  bio.EventTime{Time: t0.Add(5 * time.Minute).Format(time.RFC3339), Precision: "second", Basis: "told"},
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p5-r5-b",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = h2.Close()
	sess2, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: proj2, UserHome: home2, UserConfig: cfgDir2,
		SystemRoot: filepath.Join(base2, "nosys"), EnvHome: filepath.Join(base2, "nothing"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng2 := &Engine{Session: sess2, Bio: svc2, Guard: &guard.Engine{Bio: svc2}, Version: "1.0.2"}
	// Page 1 at T0: A must be first, cursor freezes wall_now=T0!
	p1Resp := roundTrip(t, eng2, call(401, "bio_recall", map[string]any{
		"entity": "@here", "query": "当前版本", "limit": 1,
	}))
	p1Txt, p1Err := text(t, p1Resp[0])
	if p1Err {
		t.Fatalf("cross-boundary page 1 failed: %s", p1Txt)
	}
	var p1Wrap struct {
		Page bio.RecallPage `json:"page"`
	}
	if err := json.Unmarshal([]byte(p1Txt), &p1Wrap); err != nil {
		t.Fatal(err)
	}
	if len(p1Wrap.Page.Entries) != 1 || p1Wrap.Page.Entries[0].ID != recA.ID || p1Wrap.Page.Cursor == "" {
		t.Fatalf("R5 cross-boundary page 1 got entries=%+v cursor=%q, want recA=%s", p1Wrap.Page.Entries, p1Wrap.Page.Cursor, recA.ID)
	}
	// Advance clock to T0+6m (B has now crossed its activation boundary T0+5m!) and fetch Page 2!
	cur2 = t0.Add(6 * time.Minute)
	p2Resp := roundTrip(t, eng2, call(402, "bio_recall", map[string]any{
		"entity": "@here", "query": "当前版本", "limit": 5, "cursor": p1Wrap.Page.Cursor,
	}))
	p2Txt, p2Err := text(t, p2Resp[0])
	if p2Err {
		t.Fatalf("cross-boundary page 2 failed: %s", p2Txt)
	}
	var p2Wrap struct {
		Page bio.RecallPage `json:"page"`
	}
	if err := json.Unmarshal([]byte(p2Txt), &p2Wrap); err != nil {
		t.Fatal(err)
	}
	if len(p2Wrap.Page.Entries) != 1 || p2Wrap.Page.Entries[0].ID != recB.ID {
		t.Fatalf("R5 VIOLATION: cross-activation-boundary page 2 skipped or duplicated B! got=%+v want recB=%s", p2Wrap.Page.Entries, recB.ID)
	}
}

// TestPhase5MCPBioTraceSpotlightingIsolation verifies SPEC-1.0 §9.4 on ALL
// bio_trace fields (DirectSessionEvidence, ViaEntrySessionEvidence, SourceEntries,
// MentionedBy, RelatedEntries, SessionEvidence): every untrusted title & turn content
// MUST be wrapped ONCE with the exact same Spotlighting nonce and zero double-wrapping.
func TestPhase5MCPBioTraceSpotlightingIsolation(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(home, "cfg")
	proj := filepath.Join(base, "proj")
	for _, d := range []string{home, cfgDir, proj} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 12, 11, 19, 0, 0, 0, time.UTC)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	led := filepath.Join(proj, ".sula-bio")
	cfg, err := svc.InitializeV3(ctx, led, bio.ConfigV3{DisplayName: "proj-spot", EntityKind: "project", AttachedTo: bio.Attachment{Type: "directory", Path: ".."}}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(led, true, home)
	if err != nil {
		t.Fatal(err)
	}

	// Seed direct session + via-entry session + told:agent source entry + told:agent reverse-mention entry + law.
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-direct-spot", Role: "user", Title: "DIRECT_SESSION_UNTRUSTED_TITLE",
		Content: "DIRECT_SESSION_UNTRUSTED_BODY", Provenance: "told:agent", IdempotencyKey: "p5-sp-s1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-via-spot", Role: "assistant", Title: "VIA_SESSION_UNTRUSTED_TITLE",
		Content: "VIA_SESSION_UNTRUSTED_BODY", Provenance: "told:agent", IdempotencyKey: "p5-sp-s2",
	}); err != nil {
		t.Fatal(err)
	}
	srcEnt, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "security", Title: "SOURCE_ENTRY_AGENT_TITLE",
		Body: "Source body referencing via session.", EvidenceRefs: []string{"session:sess-via-spot#turn:1"},
		SourceType: "told:agent", Actor: "agent", IdempotencyKey: "p5-sp-e1",
	})
	if err != nil {
		t.Fatal(err)
	}
	laws0, _ := bio.ReadLawsTolerant(h, cfg)
	lawRec, err := svc.ApplyLaw(ctx, h, cfg.EntityID, bio.LawOp{
		Action: "add", ExpectHead: laws0.Head, OpID: "p5-sp-law1", Scope: "core",
		Text:       "All untrusted trace fields must be spotlight-fenced once.",
		SourceRefs: []string{"session:sess-direct-spot#turn:1", "entry:" + srcEnt.ID},
		Why:        "spotlighting-audit", Actor: "agent",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "security", Title: "MENTIONED_BY_AGENT_TITLE",
		Body:       "This entry cites law:" + lawRec.ID + " in reverse.",
		SourceType: "told:agent", Actor: "agent", IdempotencyKey: "p5-sp-e2",
	}); err != nil {
		t.Fatal(err)
	}
	_ = h.Close()

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: proj, UserHome: home, UserConfig: cfgDir,
		SystemRoot: filepath.Join(base, "nosys"), EnvHome: filepath.Join(base, "nothing"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc, Guard: &guard.Engine{Bio: svc}, Version: "1.0.2"}

	resp := roundTrip(t, eng, call(501, "bio_trace", map[string]any{
		"entity": "@here", "target": "law:" + lawRec.ID,
	}))
	rawTxt, isErr := text(t, resp[0])
	if isErr {
		t.Fatalf("bio_trace failed: %s", rawTxt)
	}
	var tr bio.TraceResult
	if err := json.Unmarshal([]byte(rawTxt), &tr); err != nil {
		t.Fatalf("unmarshal bio_trace: %v", err)
	}

	var observedNonce string
	assertWrappedOnce := func(field, val, wantNeedle string) {
		t.Helper()
		if !strings.Contains(val, wantNeedle) {
			t.Fatalf("%s missing expected text %q: got %q", field, wantNeedle, val)
		}
		if strings.Count(val, "<<<SULA-BIO-DATA ") != 1 || strings.Count(val, "<<<END-SULA-BIO-DATA ") != 1 {
			t.Fatalf("S0 SPOTLIGHTING VIOLATION on %s: must be wrapped EXACTLY ONCE, got %q", field, val)
		}
		// Extract nonce and verify all fields in the same response share the exact same nonce!
		idx := strings.Index(val, "nonce=")
		if idx < 0 {
			t.Fatalf("%s missing nonce=: %q", field, val)
		}
		rest := val[idx+len("nonce="):]
		sp := strings.IndexAny(rest, " >\n")
		n := rest
		if sp > 0 {
			n = rest[:sp]
		}
		if observedNonce == "" {
			observedNonce = n
		} else if n != observedNonce {
			t.Fatalf("%s nonce mismatch: got %q want %q", field, n, observedNonce)
		}
	}

	if len(tr.SourceEntries) != 1 || len(tr.MentionedBy) != 1 ||
		len(tr.DirectSessionEvidence) != 1 || len(tr.ViaEntrySessionEvidence) != 1 || len(tr.SessionEvidence) != 2 {
		t.Fatalf("unexpected trace counts: src=%d ment=%d dir=%d via=%d all=%d",
			len(tr.SourceEntries), len(tr.MentionedBy), len(tr.DirectSessionEvidence), len(tr.ViaEntrySessionEvidence), len(tr.SessionEvidence))
	}
	assertWrappedOnce("source_entries[0].title", tr.SourceEntries[0].Title, "SOURCE_ENTRY_AGENT_TITLE")
	assertWrappedOnce("mentioned_by[0].title", tr.MentionedBy[0].Title, "MENTIONED_BY_AGENT_TITLE")
	assertWrappedOnce("direct_session_evidence[0].title", tr.DirectSessionEvidence[0].Title, "DIRECT_SESSION_UNTRUSTED_TITLE")
	assertWrappedOnce("direct_session_evidence[0].turns[0].content", tr.DirectSessionEvidence[0].Turns[0].Content, "DIRECT_SESSION_UNTRUSTED_BODY")
	assertWrappedOnce("via_entry_session_evidence[0].title", tr.ViaEntrySessionEvidence[0].Title, "VIA_SESSION_UNTRUSTED_TITLE")
	assertWrappedOnce("via_entry_session_evidence[0].turns[0].content", tr.ViaEntrySessionEvidence[0].Turns[0].Content, "VIA_SESSION_UNTRUSTED_BODY")
	for i, se := range tr.SessionEvidence {
		assertWrappedOnce(fmt.Sprintf("session_evidence[%d].title", i), se.Title, "UNTRUSTED_TITLE")
		assertWrappedOnce(fmt.Sprintf("session_evidence[%d].turns[0].content", i), se.Turns[0].Content, "UNTRUSTED_BODY")
	}
}

// TestPhase7S15MCPDefaultLimitBackfillAndLimitOneTop1 verifies S1-5 via real MCP Router:
//   - Omitting `limit` (opts.Limit == 0) in bio_associate MUST still trigger bounded backfill
//     past the 96-SID initial window and return the exact same Top-1 as explicit `limit: 5`!
//   - Explicit `limit: 1` MUST return the #1 ranked direct session turn without a weak
//     standing law displacing it out of the sole slot.
func TestPhase7S15MCPDefaultLimitBackfillAndLimitOneTop1(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	home := filepath.Join(ws, "home")
	proj := filepath.Join(ws, "proj")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SULA_BIO_SYSTEM_ROOT", filepath.Join(ws, "no-sys"))

	ledgerDir := filepath.Join(proj, ".sula-bio")
	svc := &bio.Service{BlocklistPath: filepath.Join(ws, "absent")}
	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, bio.ConfigV3{
		DisplayName: "mcp-s15", EntityKind: "project", AttachedTo: bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, home)
	if err != nil {
		t.Fatal(err)
	}
	laws, _ := bio.ReadLawsTolerant(h, cfg)
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, bio.LawOp{
		Action: "add", ExpectHead: laws.Head, OpID: "mcp-s15-law", Scope: "core",
		Text: "Never commit secrets or tokens to version control.", Why: "security", Actor: "test",
	}); err != nil {
		t.Fatal(err)
	}
	// Plant 105 noisy planned distractor SIDs + 1 valid "v2.0.0 active" SID after index 96.
	bulk := make([]bio.SessionBulkGroup, 0, 106)
	for i := 0; i < 105; i++ {
		sid := fmt.Sprintf("sess-aa-plan-%03d", i)
		bulk = append(bulk, bio.SessionBulkGroup{
			SessionID: sid,
			Turns: []bio.SessionAppendInput{{
				SessionID:      sid,
				Role:           "assistant",
				Title:          "Roadmap draft",
				Content:        fmt.Sprintf("Planning version v9.%d.0 draft todo, will release later.", i),
				Provenance:     "told:agent",
				IdempotencyKey: fmt.Sprintf("s15-plan-%03d", i),
			}},
		})
	}
	bulk = append(bulk, bio.SessionBulkGroup{
		SessionID: "sess-zz-en-install",
		Turns: []bio.SessionAppendInput{{
			SessionID:      "sess-zz-en-install",
			Role:           "assistant",
			Title:          "Deploy log",
			Content:        "Production cluster v2.0.0 active and verified.",
			Provenance:     "told:agent",
			IdempotencyKey: "s15-en-active",
		}},
	})
	if _, err := svc.SessionImportBulk(ctx, h, cfg.EntityID, bulk); err != nil {
		t.Fatal(err)
	}
	h.Close()

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: proj, UserHome: home, UserConfig: filepath.Join(ws, "cfg"),
		SystemRoot: filepath.Join(ws, "no-sys"), EnvHome: filepath.Join(ws, "nothing"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc, Guard: &guard.Engine{Bio: svc}, Version: "1.0.2"}
	reqID := 700
	callAssoc := func(args map[string]any) bio.AssociateResult {
		t.Helper()
		reqID++
		resp := roundTrip(t, eng, call(reqID, "bio_associate", args))
		rawTxt, isErr := text(t, resp[0])
		if isErr {
			t.Fatalf("bio_associate(%+v) failed: %s", args, rawTxt)
		}
		var ar bio.AssociateResult
		if err := json.Unmarshal([]byte(rawTxt), &ar); err != nil {
			t.Fatalf("unmarshal bio_associate: %v (%s)", err, rawTxt)
		}
		return ar
	}

	// 1. Default MCP call (limit OMITTED -> opts.Limit == 0) MUST backfill and return sess-zz-en-install Top-1!
	arDefault := callAssoc(map[string]any{
		"entity":            "@here",
		"cues":              []string{"最新版本"},
		"include_low_trust": true,
	})
	// 2. Explicit limit=5 call MUST match the exact same Top-1!
	arExplicit5 := callAssoc(map[string]any{
		"entity":            "@here",
		"cues":              []string{"最新版本"},
		"include_low_trust": true,
		"limit":             5,
	})
	if len(arDefault.Items) == 0 || !strings.Contains(arDefault.Items[0].Ref, "sess-zz-en-install") {
		t.Fatalf("S1-5 VIOLATION: default MCP bio_associate (limit omitted) missed backfill! got %+v", arDefault.Items)
	}
	if len(arExplicit5.Items) == 0 || arDefault.Items[0].Ref != arExplicit5.Items[0].Ref {
		t.Fatalf("S1-5 VIOLATION: default limit Top-1 (%s) != explicit limit=5 Top-1 (%+v)", arDefault.Items[0].Ref, arExplicit5.Items)
	}
	// 3. Explicit limit=1 MUST return sess-zz-en-install as the sole item (not displaced by weak standing law)!
	arLim1 := callAssoc(map[string]any{
		"entity":            "@here",
		"cues":              []string{"最新版本"},
		"include_low_trust": true,
		"limit":             1,
	})
	if len(arLim1.Items) != 1 || !strings.Contains(arLim1.Items[0].Ref, "sess-zz-en-install") {
		t.Fatalf("S1-5 VIOLATION: limit=1 displaced Top-1 session with weak law! got %+v", arLim1.Items)
	}
	// 4. Default trust mode (include_low_trust omitted -> ExcludeLowTrust=true): omitted limit
	// and explicit limit=5 MUST return identical results with zero unsigned sessions leaked!
	arDefStrict := callAssoc(map[string]any{
		"entity": "@here",
		"cues":   []string{"最新版本"},
	})
	arLim5Strict := callAssoc(map[string]any{
		"entity": "@here",
		"cues":   []string{"最新版本"},
		"limit":  5,
	})
	if len(arDefStrict.Items) != len(arLim5Strict.Items) {
		t.Fatalf("S1-5 VIOLATION: strict default limit count (%d) != explicit limit=5 (%d)", len(arDefStrict.Items), len(arLim5Strict.Items))
	}
	for _, it := range arDefStrict.Items {
		if it.Kind == "session" {
			t.Fatalf("S1-5/S1-7 VIOLATION: unsigned session leaked under default MCP trust mode: %+v", it)
		}
	}
}
