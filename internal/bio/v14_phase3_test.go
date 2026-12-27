package bio

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
)

// TestThreadMapDeterministic (P3.6):
// Key precedence (project path -> newest citing entry subject -> unfiled), ranking by summed
// Near salience, and 100% deterministic output regardless of input slice permutation.
func TestThreadMapDeterministic(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	cards := []SessionCard{
		{SID: "s-proj-1", Project: "/Users/dev/work/tynvik/sula-bio", LastTS: now.Add(-2 * time.Hour).Unix(), Turns: 12, OwnerTurns: 8},
		{SID: "s-proj-2", Project: "/Users/dev/work/tynvik/sula-bio", LastTS: now.Add(-6 * time.Hour).Unix(), Turns: 10, OwnerTurns: 6},
		{SID: "s-subj-1", LastTS: now.Add(-3 * time.Hour).Unix(), Turns: 8, OwnerTurns: 5},
		{SID: "s-unfiled", LastTS: now.Add(-24 * time.Hour).Unix(), Turns: 4, OwnerTurns: 2},
	}
	entries := []EntryV3{
		{
			ID: "k-old", Kind: "fact", Topic: "old-topic", SubjectKey: "old.subject",
			EventTime: EventTime{Time: now.Add(-48 * time.Hour).Format(time.RFC3339)},
			EvidenceRefs: []string{"session:s-subj-1#turn:1"},
		},
		{
			ID: "k-new", Kind: "decision", Topic: "new-topic", SubjectKey: "db.failover",
			EventTime: EventTime{Time: now.Add(-1 * time.Hour).Format(time.RFC3339)},
			EvidenceRefs: []string{"session:s-subj-1#turn:2"},
		},
	}

	got1 := BuildThreadMapWithContext(cards, nil, entries, AmendOverlay{}, now)
	rev := slices.Clone(cards)
	slices.Reverse(rev)
	got2 := BuildThreadMapWithContext(rev, nil, entries, AmendOverlay{}, now)

	if !reflect.DeepEqual(got1, got2) {
		t.Fatalf("BuildThreadMap not deterministic across permutations:\ngot1=%+v\ngot2=%+v", got1, got2)
	}
	if len(got1) != 3 {
		t.Fatalf("expected 3 threads (p:, s:, unfiled), got %d: %+v", len(got1), got1)
	}
	if got1[0].Key != "p:tynvik/sula-bio" || got1[0].Sessions != 2 || got1[0].Undistilled != 2 || got1[0].TopSID != "s-proj-1" {
		t.Fatalf("unexpected top thread (project precedence + salience): %+v", got1[0])
	}
	// Verify subject precedence uses NEWEST citing entry ("db.failover", not "old.subject").
	foundSubj := false
	foundUnfiled := false
	for _, th := range got1 {
		if th.Key == "s:db.failover" && th.Sessions == 1 && th.Undistilled == 0 {
			foundSubj = true
		}
		if th.Key == "unfiled" && th.Sessions == 1 && th.Undistilled == 1 {
			foundUnfiled = true
		}
	}
	if !foundSubj || !foundUnfiled {
		t.Fatalf("missing expected s:db.failover or unfiled thread: %+v", got1)
	}
	// Also verify 2-arg BuildThreadMap(cards, cat) determinism.
	b1 := BuildThreadMap(cards, nil)
	b2 := BuildThreadMap(rev, nil)
	if !reflect.DeepEqual(b1, b2) {
		t.Fatalf("BuildThreadMap(cards, nil) not deterministic")
	}
}

// TestThreadMapResidualCoversAll (P3.6):
// Shown thread lines plus mandatory THREADS residual line strictly cover 100% of all sessions
// and undistilled sessions.
func TestThreadMapResidualCoversAll(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	var cards []SessionCard
	for i := 0; i < 15; i++ {
		for j := 0; j < 2; j++ {
			cards = append(cards, SessionCard{
				SID:        fmt.Sprintf("sess-th-%02d-%d", i, j),
				Project:    fmt.Sprintf("/workspace/org/repo-%02d", i),
				LastTS:     now.Add(-time.Duration(i*3+j) * time.Hour).Unix(),
				Turns:      6,
				OwnerTurns: 4,
			})
		}
	}
	threads := BuildThreadMapWithContext(cards, nil, nil, AmendOverlay{}, now)
	if len(threads) != 15 {
		t.Fatalf("expected 15 threads, got %d", len(threads))
	}
	lines := FormatThreadPortraitLines(threads, func(s string) string { return s }, now, MaxPortraitThreadTokens)
	if len(lines) == 0 {
		t.Fatal("expected thread portrait lines")
	}
	shownLines := 0
	shownSessions := 0
	shownUndist := 0
	residual := ""
	for _, ln := range lines {
		if strings.HasPrefix(ln.Text, "THREADS +") {
			if !ln.Trusted {
				t.Fatalf("residual line must be trusted chrome, got Trusted=false: %+v", ln)
			}
			residual = ln.Text
			continue
		}
		if ln.Trusted {
			t.Fatalf("thread key/handle line MUST be untrusted (enveloped): %+v", ln)
		}
		shownLines++
		// Matches "<key> <S>s/<U>u ..."
		var sCnt, uCnt int
		re := regexp.MustCompile(`(\d+)s/(\d+)u`)
		m := re.FindStringSubmatch(ln.Text)
		if len(m) != 3 {
			t.Fatalf("unexpected thread line format: %q", ln.Text)
		}
		_, _ = fmt.Sscanf(m[1]+" "+m[2], "%d %d", &sCnt, &uCnt)
		shownSessions += sCnt
		shownUndist += uCnt
	}
	if shownLines > MaxPortraitThreadLines {
		t.Fatalf("shown %d thread lines > max %d", shownLines, MaxPortraitThreadLines)
	}
	var moreTh, remS, remU int
	if _, err := fmt.Sscanf(residual, "THREADS +%d more, sessions=%d, undistilled=%d", &moreTh, &remS, &remU); err != nil {
		t.Fatalf("failed to parse residual %q: %v", residual, err)
	}
	if shownLines+moreTh != 15 {
		t.Fatalf("thread count mismatch: shown=%d + more=%d != 15", shownLines, moreTh)
	}
	if shownSessions+remS != 30 {
		t.Fatalf("session count mismatch: shown=%d + rem=%d != 30", shownSessions, remS)
	}
	if shownUndist+remU != 30 {
		t.Fatalf("undistilled count mismatch: shown=%d + rem=%d != 30", shownUndist, remU)
	}
}

// TestPortraitCeilingWithThreads (P3.6):
// A CJK-heavy vault loaded with laws, state slots, Near sessions, and many threads stays
// strictly within the 800-token hard ceiling, never dropping § Laws or the THREADS residual line.
func TestPortraitCeilingWithThreads(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	cfg := ConfigV3{
		EntityID:    "e2portraitcjkceiling000000000001",
		DisplayName: "中文重度记忆体架构演进工程仓",
		EntityKind:  "project",
	}
	laws := LawLedger{
		Head: "L-head-cjk",
		Rules: []StandingLaw{
			{ID: "L-core-1", Scope: "core", Text: "绝对禁止在未经审批前破坏性删除核心存储分片结构", UpdatedAt: now.Format(time.RFC3339)},
			{ID: "L-core-2", Scope: "core", Text: "所有外部派生缓存必须支持零残余擦除与确定性重建", UpdatedAt: now.Format(time.RFC3339)},
		},
	}
	var entries []EntryV4
	for i := 0; i < 20; i++ {
		entries = append(entries, EntryV4{
			ID:         fmt.Sprintf("k-cjk-%02d", i),
			Kind:       "decision",
			Topic:      fmt.Sprintf("架构主题%02d", i),
			SubjectKey: fmt.Sprintf("sub.cjk.%02d", i),
			Title:      fmt.Sprintf("第%02d号高密度中文架构决策说明与边界约束全量记录", i),
			Body:       "详细阐述多副本一致性协议与低延迟内存索引回放方案。",
			SourceType: "told:human",
			Provenance: "told:human",
			EventTime:  EventTime{Time: now.Add(-time.Duration(i+1) * 24 * time.Hour).Format(time.RFC3339)},
			RecordedAt: now.Add(-time.Duration(i+1) * 24 * time.Hour).Format(time.RFC3339),
		})
	}
	var cards []SessionCard
	var nearSessions []NearSessionCandidate
	for i := 0; i < 12; i++ {
		sid := fmt.Sprintf("sess-cjk-%02d", i)
		cards = append(cards, SessionCard{
			SID:        sid,
			Project:    fmt.Sprintf("/工作区/核心产品线/中文子项目名称特别长_%02d", i),
			LastTS:     now.Add(-time.Duration(i+1) * time.Hour).Unix(),
			Turns:      20,
			OwnerTurns: 12,
		})
		nearSessions = append(nearSessions, NearSessionCandidate{
			SessionID:      sid,
			Client:         "claude",
			Scope:          "self",
			HumanTurns:     12,
			LastTurnAt:     now.Add(-time.Duration(i+1) * time.Hour),
			LastHumanQuote: fmt.Sprintf("正在重构第%02d号中文高密工作记忆近场模块并校验全链路性能指标", i),
		})
	}
	near := NearFieldSnapshot{
		Sessions:          nearSessions[:5],
		AllMergedSessions: nearSessions,
	}

	pv := AssemblePortraitV2WithNearAndCards(
		cfg, entries, laws,
		&SessionOverview{TotalSessions: len(cards), TotalTurns: len(cards) * 20},
		OreState{}, nil, near, cards,
		"git.branch=main", "host: macOS arm64",
		redact.Policy{}, now, DefaultPortraitTokenBudget,
	)
	if pv.EstimatedToks > HardPortraitTokenCeiling {
		t.Fatalf("CJK portrait exceeded hard 800-token ceiling: got %d tokens\n%s", pv.EstimatedToks, pv.RenderPlain())
	}
	plain := pv.RenderPlain()
	if !strings.Contains(plain, "L-core-1") || !strings.Contains(plain, "L-core-2") {
		t.Fatalf("core laws were dropped during ceiling trim:\n%s", plain)
	}
	if !strings.Contains(plain, "THREADS +") {
		t.Fatalf("mandatory THREADS residual line missing:\n%s", plain)
	}
}

// TestAutoModeTable (P3.6):
// Verifies every branch of DecideRecallMode and IsRecallHub with zero keyword/language heuristics.
func TestAutoModeTable(t *testing.T) {
	if IsRecallHub(20, 100) {
		t.Fatalf("df=20 must NOT be hub (threshold > max(20, 5)=20)")
	}
	if !IsRecallHub(21, 100) {
		t.Fatalf("df=21 MUST be hub when N=100")
	}
	if IsRecallHub(50, 1000) {
		t.Fatalf("df=50 must NOT be hub when N=1000 (0.05*1000=50)")
	}
	if !IsRecallHub(51, 1000) {
		t.Fatalf("df=51 MUST be hub when N=1000")
	}
	if _, err := ValidateRecallMode("bogus"); err == nil {
		t.Fatalf("expected invalid mode to return error")
	}

	diffuse25 := make([]float64, 25)
	for i := range diffuse25 {
		diffuse25[i] = 10.0 + float64(i)*0.2 // median=12.4, top=14.8 < 2*12.4=24.8
	}
	peaked25 := slices.Clone(diffuse25)
	peaked25[24] = 30.0 // top=30 >= 2*12.4=24.8 -> locate!

	cases := []struct {
		name       string
		req        string
		hubs       []bool
		scores     []float64
		wantMode   string
		wantChrome string
	}{
		{"explicit-locate-overrides-hubs", "locate", []bool{true}, diffuse25, "locate", "MODE locate"},
		{"explicit-survey-overrides-sharp", "survey", []bool{false}, []float64{25.0}, "survey", "MODE survey"},
		{"auto-all-hub-single", "auto", []bool{true}, []float64{20.0}, "survey", "MODE survey (auto: all-hub)"},
		{"auto-all-hub-multi", "", []bool{true, true}, []float64{20.0, 18.0}, "survey", "MODE survey (auto: all-hub)"},
		{"auto-mixed-hub-nonhub-locate", "auto", []bool{true, false}, []float64{20.0, 10.0}, "locate", "MODE locate (auto)"},
		{"auto-diffuse-25-groups", "auto", []bool{false}, diffuse25, "survey", "MODE survey (auto: diffuse)"},
		{"auto-peaked-25-groups-locate", "auto", []bool{false}, peaked25, "locate", "MODE locate (auto)"},
		{"auto-24-groups-locate", "auto", []bool{false}, diffuse25[:24], "locate", "MODE locate (auto)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, ch := DecideRecallMode(tc.req, tc.hubs, tc.scores)
			if m != tc.wantMode || ch != tc.wantChrome {
				t.Fatalf("DecideRecallMode(%q) = (%q, %q), want (%q, %q)", tc.req, m, ch, tc.wantMode, tc.wantChrome)
			}
		})
	}
}

// TestSurveyStratifies (P3.6):
// Each non-empty age stratum (0-7d, 8-30d, 31-90d, 91-365d, older) is represented round-robin
// newest first while budget allows, and PERIOD/OPEN lines exclude erased items.
func TestSurveyStratifies(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	agesDays := []int{2, 15, 60, 180, 420}
	var cands []SurveyCandidate
	idx := 0
	for sIdx, d := range agesDays {
		for k := 0; k < 3; k++ {
			cands = append(cands, SurveyCandidate{
				Entity: "@here",
				Group:  fmt.Sprintf("g-%d-%d", sIdx, k),
				Index:  idx,
				Rank:   float64(50 - sIdx*5 - k),
				TS:     now.Add(-time.Duration(d) * 24 * time.Hour),
				L0:     fmt.Sprintf("- g-%d-%d\n", sIdx, k),
				L1:     fmt.Sprintf("- g-%d-%d summary line\n", sIdx, k),
				CostL0: Budget{Tokens: 12},
				CostL1: Budget{Tokens: 25},
			})
			idx++
		}
	}
	picks := RunSurveyStratifiedAt(cands, Budget{Tokens: 600}, 10, now)
	seenStrata := map[int]bool{}
	for i, pk := range picks {
		if pk.Level > 1 {
			t.Fatalf("survey emitted level %d > 1", pk.Level)
		}
		seenStrata[pk.Stratum] = true
		// First 5 picks must visit strata 0, 1, 2, 3, 4 in newest-first round-robin order!
		if i < 5 && pk.Stratum != i {
			t.Fatalf("pick %d had stratum %d, want newest-first round-robin stratum %d", i, pk.Stratum, i)
		}
	}
	for s := 0; s < 5; s++ {
		if !seenStrata[s] {
			t.Fatalf("stratum %d missing from survey selection", s)
		}
	}

	// Verify PERIOD and OPEN exclude erased entries.
	periods, inv := ComputeSurveyPeriodsAndInventory(
		[]SessionCard{{SID: "s1", FirstTS: now.Add(-10 * 24 * time.Hour).Unix(), LastTS: now.Unix(), Turns: 5, OwnerTurns: 3}},
		[]EntryV3{
			{ID: "e-live", RecordedAt: now.Format(time.RFC3339)},
			{ID: "e-erased", Erased: true, RecordedAt: now.Format(time.RFC3339)},
		},
		LawLedger{Rules: []StandingLaw{{ID: "L-1", UpdatedAt: now.Format(time.RFC3339)}}},
		2,
		map[string]bool{},
	)
	if len(periods) != 1 || periods[0].Entries != 1 || periods[0].Sessions != 1 || periods[0].OwnerTurns != 3 || periods[0].Laws != 1 {
		t.Fatalf("unexpected PERIOD stats (erased must be excluded): %+v", periods)
	}
	if inv.Undistilled != 1 || inv.Proposals != 2 || inv.OldestDate != "2026-12-17" {
		t.Fatalf("unexpected OPEN inventory: %+v", inv)
	}
}

// TestSurveyNoBodies (P3.6):
// Survey mode NEVER renders L2+ bodies (CardLevel <= 1 on every item; body sentinel absent).
func TestSurveyNoBodies(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, _ := initPhase2Ledger(t, now)
	ctx := context.Background()

	bodySentinel := "BODY_ONLY_LONG_PAYLOAD_SENTINEL_774411"
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "decision", Topic: "infra",
		Title:          "CobaltMesh architecture overview",
		Body:           "CobaltMesh detailed design document containing " + bodySentinel + " for deep inspection only.",
		SourceType:     "told:human",
		IdempotencyKey: "surv-e1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-surv-1", Role: "user", Client: "claude",
		Title:   "CobaltMesh session title",
		Content: "CobaltMesh discussion with extra body text " + bodySentinel + " that must not appear in survey.",
		Provenance: "told:agent", Timestamp: now.Add(-1 * time.Hour).Format(time.RFC3339),
		IdempotencyKey: "surv-s1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}

	res, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:            []string{"CobaltMesh"},
		Mode:            RecallModeSurvey,
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil {
		t.Fatalf("survey Associate failed: %v", err)
	}
	if res.Mode != RecallModeSurvey || res.ModeChrome != "MODE survey" {
		t.Fatalf("expected survey mode, got mode=%q chrome=%q", res.Mode, res.ModeChrome)
	}
	if len(res.Items) == 0 {
		t.Fatalf("expected survey items, got 0")
	}
	for _, it := range res.Items {
		if it.CardLevel > 1 {
			t.Fatalf("survey emitted L%d item (must never render L2+): %+v", it.CardLevel, it)
		}
	}
	if strings.Contains(res.Text, bodySentinel) {
		t.Fatalf("survey mode leaked L2+ body sentinel:\n%s", res.Text)
	}
	if len(res.SurveyPeriods) == 0 || res.SurveyInventory == nil {
		t.Fatalf("expected PERIOD and OPEN inventory in survey mode: periods=%+v inv=%+v", res.SurveyPeriods, res.SurveyInventory)
	}
}

// TestAliasNoAuthorityNoRelay (P3.6):
// Alias edges carry zero authority (never affect FoldEntriesV4), never relay in splat diffusion
// to linked neighbors, and never alter degField.
func TestAliasNoAuthorityNoRelay(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, _ := initPhase2Ledger(t, now)
	ctx := context.Background()

	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-alias-src", Role: "user", Client: "claude",
		Content: "Owner session discussing OpalBridge failover mechanics.", Provenance: "told:agent",
		Timestamp: now.Add(-10 * time.Minute).Format(time.RFC3339), IdempotencyKey: "al-nr-1",
	}); err != nil {
		t.Fatal(err)
	}
	linkedEnt, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "decision", Topic: "networking",
		Title:          "Downstream Neighbor Decision Linked To OpalBridge",
		Body:           "Should never be reached via alias relay.",
		EvidenceRefs:   []string{"session:sess-alias-src#turn:1"},
		SourceType:     "told:human",
		IdempotencyKey: "al-nr-e1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}

	entriesBefore, _ := LoadEntriesCataloged(h, cfg, false)
	foldBefore := FoldEntriesV4(entriesBefore)

	edge, err := RecordAliasEdge(h, "secret-nickname-xyz", "sess-alias-src", "mcp-proc-1", now)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Fold output MUST be 100% identical (zero authority).
	entriesAfter, _ := LoadEntriesCataloged(h, cfg, false)
	foldAfter := FoldEntriesV4(entriesAfter)
	if !reflect.DeepEqual(foldBefore.Canonical, foldAfter.Canonical) {
		t.Fatalf("alias edge altered global FoldEntriesV4!")
	}

	// 2. Associate on alias cue finds sess-alias-src with via=alias:<id>, but NEVER relays to linkedEnt!
	res, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:            []string{"secret-nickname-xyz"},
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	foundAlias := false
	for _, it := range res.Items {
		if it.ID == linkedEnt.ID {
			t.Fatalf("alias edge illegally relayed to linked entry %s!", linkedEnt.ID)
		}
		if strings.Contains(it.Ref, "sess-alias-src") && slices.Contains(it.Via, "alias:"+edge.ID) {
			foundAlias = true
		}
	}
	if !foundAlias {
		t.Fatalf("expected alias match with via=alias:%s, got items=%+v", edge.ID, res.Items)
	}

	// 3. bio_trace alias:<id> returns the auditable alias record.
	tr, err := svc.Trace(h, cfg, TraceOptions{Target: "alias:" + edge.ID})
	if err != nil {
		t.Fatalf("Trace(alias:%s) failed: %v", edge.ID, err)
	}
	if tr.Direction != "alias" || tr.AliasEdge == nil || tr.AliasEdge.SID != "sess-alias-src" {
		t.Fatalf("unexpected Trace(alias) result: %+v", tr)
	}
}

// TestAliasPurged (P3.6):
// Purge clears PrivateRoot/local/alias-v1/ completely, and purged alias edges no longer match or trace.
func TestAliasPurged(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, _ := initPhase2Ledger(t, now)
	ctx := context.Background()

	appRes, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-alias-purge", Role: "user", Client: "claude",
		Content: "Sensitive secret note on ObsidianKey.", Provenance: "told:agent",
		Timestamp: now.Add(-5 * time.Minute).Format(time.RFC3339), IdempotencyKey: "al-p-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}
	edge, err := RecordAliasEdge(h, "obsidian-alias", "sess-alias-purge", "mcp-proc-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(AliasV1Path(h)); err != nil {
		t.Fatalf("expected alias-v1/edges.jsonl to exist: %v", err)
	}

	if _, err := svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
		TurnIDs:        []string{appRes.TurnID},
		ReasonClass:    "secret_leak",
		By:             "actor:owner",
		SkipSpoolScrub: true,
	}); err != nil {
		t.Fatalf("Purge failed: %v", err)
	}

	if _, err := os.Stat(AliasV1Path(h)); !os.IsNotExist(err) {
		t.Fatalf("alias-v1/edges.jsonl survived Purge! err=%v", err)
	}
	if matched := MatchAliasEdges(h, "obsidian-alias", now); len(matched) != 0 {
		t.Fatalf("purged alias still matched: %+v", matched)
	}
	if _, err := svc.Trace(h, cfg, TraceOptions{Target: "alias:" + edge.ID}); err == nil {
		t.Fatalf("expected Trace(alias:%s) to fail after Purge", edge.ID)
	}
}

// TestDeleteLocalAndReharvestRestoresRecall (Release Gate #5):
// Deleting all of PrivateRoot/local/ and rebuilding derived indexes restores identical recall results.
func TestDeleteLocalAndReharvestRestoresRecall(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, _ := initPhase2Ledger(t, now)
	ctx := context.Background()

	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "decision", Topic: "storage",
		Title:          "GraniteWAL fsync policy",
		Body:           "GraniteWAL calls fsync before atomic manifest swap.",
		SourceType:     "told:human",
		IdempotencyKey: "rg5-e1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-rg5-1", Role: "user", Client: "codex",
		Title:   "GraniteWAL recovery drill",
		Content: "Owner confirmed GraniteWAL atomic rename survives sudden power loss.",
		Provenance: "told:agent", Timestamp: now.Add(-15 * time.Minute).Format(time.RFC3339),
		IdempotencyKey: "rg5-s1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}

	before, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Facets:          [][]string{{"GraniteWAL"}, {"atomic", "fsync"}},
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil || len(before.Items) < 2 {
		t.Fatalf("baseline recall failed: err=%v items=%+v", err, before.Items)
	}

	// Wipe ALL of PrivateRoot/local/ and in-memory caches!
	localDir := filepath.Join(h.PrivatePath(), "local")
	if err := os.RemoveAll(localDir); err != nil {
		t.Fatal(err)
	}
	InvalidateRecallIndexCache(h)

	// Re-index from canonical truth (equivalent to re-harvest).
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}

	after, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Facets:          [][]string{{"GraniteWAL"}, {"atomic", "fsync"}},
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil {
		t.Fatalf("post-rebuild recall failed: %v", err)
	}

	refsOf := func(items []AssociationCandidate) []string {
		out := make([]string, len(items))
		for i, it := range items {
			out[i] = it.Ref
		}
		return out
	}
	if !reflect.DeepEqual(refsOf(before.Items), refsOf(after.Items)) {
		t.Fatalf("recall diverged after deleting local/ and rebuilding:\nbefore=%v\nafter=%v", refsOf(before.Items), refsOf(after.Items))
	}
}
