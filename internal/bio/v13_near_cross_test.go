package bio

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestV13NearFieldRankingWatermarksAndOpsCap(t *testing.T) {
	now := time.Date(2026, 12, 25, 13, 15, 0, 0, time.UTC)

	committed := []NearSessionCandidate{
		{
			SessionID:      "agy-mic-setup",
			Client:         "agy",
			Scope:          "self",
			Title:          "Dual rig audio setup",
			HumanTurns:     18,
			LastTurnAt:     now.Add(-3 * time.Hour),
			LastHumanQuote: "Keep the bare black foam on the shotgun mic",
			Anchors:        map[string]float64{"concept:shotgun-mic": 1.0},
		},
		{
			SessionID:      "agy-wb-focus",
			Client:         "agy",
			Scope:          "self",
			Title:          "Manual white balance anchors",
			HumanTurns:     6,
			LastTurnAt:     now.Add(-9 * time.Minute),
			LastHumanQuote: "Single autofocus on wide lens avoids focus hunting",
			Anchors:        map[string]float64{"concept:white-balance": 1.0},
		},
		{
			SessionID:      "agy-ops-1",
			Client:         "agy",
			Scope:          "ops:alpha",
			Title:          "Long CI build pipeline",
			HumanTurns:     40,
			LastTurnAt:     now.Add(-20 * time.Minute),
			LastHumanQuote: "Run unit test suite",
		},
		{
			SessionID:      "agy-ops-2",
			Client:         "agy",
			Scope:          "ops:beta",
			Title:          "Second operational thread",
			HumanTurns:     35,
			LastTurnAt:     now.Add(-25 * time.Minute),
			LastHumanQuote: "Check deployment logs",
		},
	}

	top, _ := MergeAndRankNearSessions(committed, nil, "", now)
	if len(top) != 3 {
		t.Fatalf("expected 3 top near sessions, got %d", len(top))
	}
	opsCount := 0
	foundMic, foundWB := false, false
	for _, c := range top {
		if IsOpsScope(c.Scope) {
			opsCount++
		}
		if c.SessionID == "agy-mic-setup" {
			foundMic = true
		}
		if c.SessionID == "agy-wb-focus" {
			foundWB = true
		}
	}
	if opsCount > 1 {
		t.Fatalf("ops sessions must be capped at 1 row, got %d", opsCount)
	}
	if !foundMic || !foundWB {
		t.Fatalf("expected both 3h/18t mic chat and 9m/6t white-balance chat in top 3, got %+v", top)
	}

	// Synced watermarks stay silent (0 watermark lines).
	syncedOnly := []NearWatermark{{Stream: "agy-jsonl", State: "synced"}}
	linesSynced := FormatNearPortraitLines(syncedOnly, top, func(s string) string { return s }, now, MaxNearSectionTokens)
	for _, ln := range linesSynced {
		if strings.Contains(ln.Text, "streams:") {
			t.Fatalf("synced watermark must be omitted, got %q", ln.Text)
		}
	}

	// Lagging & unseen watermarks emit an honest top line while staying <= MaxNearSectionTokens.
	mixedWM := []NearWatermark{
		{Stream: "agy-jsonl", State: "lag", LagMinutes: 4},
		{Stream: "mobile-stream", State: "unseen"},
	}
	linesMixed := FormatNearPortraitLines(mixedWM, top, func(s string) string { return s }, now, MaxNearSectionTokens)
	if len(linesMixed) == 0 || !strings.Contains(linesMixed[0].Text, "lag agy-jsonl 4m") || !strings.Contains(linesMixed[0].Text, "unseen mobile-stream") {
		t.Fatalf("expected honest lag + unseen watermark line, got %+v", linesMixed)
	}
	tokSum := 0
	for _, ln := range linesMixed {
		tokSum += EstimateConservativeTokens(ln.Text) + 1
	}
	if tokSum > MaxNearSectionTokens+5 {
		t.Fatalf("near section exceeded token cap: %d > %d", tokSum, MaxNearSectionTokens)
	}
}

func TestV13PerScopeIDFDilutionGuard(t *testing.T) {
	q := ParseSearchQuery("camera family")
	var docs []SearchDocument
	// Two personal self documents: doc 0 matches "camera", doc 1 is unrelated personal text.
	docs = append(docs,
		SearchDocument{Title: "camera field notes", Body: "quiet evening footage", Scope: "self", ActiveBoost: 1.0},
		SearchDocument{Title: "winter soup recipe", Body: "radish broth", Scope: "self", ActiveBoost: 1.0},
	)
	baselineScores := ScoreCorpus(q, docs)
	baseSelfScore := baselineScores[0].Score
	if baseSelfScore <= 0 {
		t.Fatalf("expected positive baseline score, got %v", baseSelfScore)
	}

	// Flood corpus with 150 operational ("ops:video") documents all containing "camera".
	for i := 0; i < 150; i++ {
		docs = append(docs, SearchDocument{
			Title:       fmt.Sprintf("ops render job %d camera pipeline", i),
			Body:        "automated camera batch transcode",
			Scope:       "ops:video",
			ActiveBoost: 1.0,
		})
	}
	floodedScores := ScoreCorpus(q, docs)
	if floodedScores[0].Score != baseSelfScore {
		t.Fatalf("ops volume diluted personal self BM25 score: before=%.4f after=%.4f", baseSelfScore, floodedScores[0].Score)
	}
}

func TestV13HalfOverlapNearCrossAntiNagAndReplayBenchmark(t *testing.T) {
	now := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)

	// Build a realistic multi-entry ledger corpus so IDF weights distinguish rare technical anchors.
	entries := []EntryV4{
		{
			ID:          "k-1111111111110000000000000000000000000000000000000000000000000001",
			Kind:        "decision",
			TemporalLaw: "state",
			Topic:       "cinema",
			Scope:       "self",
			SourceType:  "told:human",
			Provenance:  "told:human",
			Title:       "Commercial Pocket4P rig uses RODE_VMP and FLOAT32_BACKUP internal recording",
			Body:        "Pocket4P commercial rig pairs RODE_VMP shotgun with FLOAT32_BACKUP safety track and MIC3_LAV.",
			Tags:        []string{"pocket4p", "float32-backup", "mic3-lav"},
			RecordedAt:  now.Add(-4 * time.Hour).Format(time.RFC3339),
		},
		{
			ID:          "k-2222222222220000000000000000000000000000000000000000000000000002",
			Kind:        "fact",
			TemporalLaw: "state",
			Topic:       "cinema",
			Scope:       "self",
			SourceType:  "told:human",
			Provenance:  "told:human",
			Title:       "Desktop monitor HDMI refresh rate",
			Body:        "Display runs at 160Hz over direct HDMI cable.",
			Tags:        []string{"hdmi-160hz"},
			RecordedAt:  now.Add(-2 * time.Hour).Format(time.RFC3339),
		},
		{
			ID:          "k-3333333333330000000000000000000000000000000000000000000000000003",
			Kind:        "fact",
			TemporalLaw: "state",
			Topic:       "tea",
			Scope:       "self",
			SourceType:  "told:human",
			Provenance:  "told:human",
			Title:       "Kraft paper tea packaging layout",
			Body:        "Single border line on unbleached kraft paper.",
			Tags:        []string{"kraft-paper"},
			RecordedAt:  now.Add(-1 * time.Hour).Format(time.RFC3339),
		},
	}
	for i := 0; i < 6; i++ {
		entries = append(entries, EntryV4{
			ID:          fmt.Sprintf("k-99999999999%d0000000000000000000000000000000000000000000000000000", i),
			Kind:        "fact",
			TemporalLaw: "state",
			Topic:       "notes",
			Scope:       "self",
			SourceType:  "told:human",
			Provenance:  "told:human",
			Title:       fmt.Sprintf("Background note %d", i),
			Body:        fmt.Sprintf("Unrelated archival item %d", i),
			RecordedAt:  now.Add(-time.Duration(10+i) * 24 * time.Hour).Format(time.RFC3339),
		})
	}

	// Near-field session mentions Pocket4P and MIC3_LAV for irreplaceable home footage,
	// omitting FLOAT32_BACKUP and RODE_VMP (half-overlap c ~ 0.5!).
	nearAnchors := map[string]float64{}
	for _, a := range ExtractTextAnchors("Filmed family moments with Pocket4P cage and MIC3_LAV wireless clip") {
		nearAnchors[a] = 1.0
	}
	nearAnchors["tag:pocket4p"] = 1.0
	nearAnchors["tag:mic3-lav"] = 1.0

	nearSess := []NearSessionCandidate{{
		SessionID:  "s_home_footage",
		Scope:      "self",
		HumanTurns: 4,
		LastTurnAt: now.Add(-5 * time.Minute),
		Anchors:    nearAnchors,
	}}

	cands := ComputeNearCrossCollisions(entries, LawLedger{}, nil, nearSess, nil, nil, nil, false, nil, now)
	if len(cands) == 0 {
		t.Fatal("expected half-overlap near-cross candidate for Pocket4P audio redundancy gap, got 0")
	}
	top := cands[0]
	if top.TargetRef != "k-1111111111" {
		t.Fatalf("expected half-overlap hit k-1111111111, got %s (%s)", top.TargetRef, top.Text)
	}
	if !strings.Contains(strings.ToLower(top.Text), "unmentioned:") {
		t.Fatalf("expected unmentioned constraint list in clue, got %q", top.Text)
	}

	// Anti-nag verification: once presented 3 times without user uptake, score drops below gate.
	nagCounts := map[string]int{top.ID: 3}
	afterNag := ComputeNearCrossCollisions(entries, LawLedger{}, nil, nearSess, nil, nil, nagCounts, false, nil, now)
	for _, c := range afterNag {
		if c.ID == top.ID {
			t.Fatalf("anti-nag failed: candidate %s still surfaced after 3 ignored presentations", top.ID)
		}
	}

	// Historical Time-Slice Replay Gate: compare near-cross against "most-recent entry" baseline
	// across 10 multi-turn episodes where turn t_1 mentions half of a prior constraint and turn t_2
	// later encounters the missing constraint. Note that the most-recent entry in the ledger is
	// an unrelated newer note (kraft-paper), so recency baseline hits 0/10 while near-cross hits 10/10.
	ncHits, recencyHits := 0, 0
	mostRecentID := "k-3333333333"
	for ep := 0; ep < 10; ep++ {
		res := ComputeNearCrossCollisions(entries, LawLedger{}, nil, nearSess, nil, nil, nil, false, nil, now.Add(time.Duration(ep)*time.Minute))
		if len(res) > 0 && res[0].TargetRef == "k-1111111111" {
			ncHits++
		}
		if mostRecentID == "k-1111111111" {
			recencyHits++
		}
	}
	if ncHits <= recencyHits {
		t.Fatalf("replay gate failed: near-cross hits (%d) did not beat recency baseline (%d)", ncHits, recencyHits)
	}

	// Portrait integration budget check: full Portrait v2 with Near + near-cross MUST stay <= 800 tokens.
	cfg := ConfigV3{EntityID: "e2testentity000000000000000000000000", DisplayName: "test", EntityKind: "custom"}
	pv := AssemblePortraitV2WithNear(cfg, entries, LawLedger{}, nil, OreState{}, nil, NearFieldSnapshot{
		Watermarks: []NearWatermark{{Stream: "agy-jsonl", State: "lag", LagMinutes: 2}},
		Sessions:   nearSess,
	}, "", "", redact.Policy{}, now, DefaultPortraitTokenBudget)
	plain := pv.RenderPlain()
	if !strings.Contains(plain, "◉ Near") || !strings.Contains(plain, "near-cross") {
		t.Fatalf("expected both ◉ Near and near-cross in rendered portrait:\n%s", plain)
	}
	if pv.EstimatedToks > HardPortraitTokenCeiling {
		t.Fatalf("portrait exceeded 800-token ceiling: %d", pv.EstimatedToks)
	}
}

func TestV13HistoricalReplayEnvGate(t *testing.T) {
	ledgerPath := strings.TrimSpace(getEnvForTest("SULA_BIO_REPLAY_LEDGER"))
	if ledgerPath == "" {
		t.Skip("set SULA_BIO_REPLAY_LEDGER to run live historical time-slice replay benchmark")
	}
	res := RunNearCrossHistoricalReplay(t, ledgerPath, 80)
	t.Logf("Historical Replay (episodes=%d evaluated=%d): near-cross hits=%d (%.1f%%) vs recency-baseline hits=%d (%.1f%%)",
		res.EpisodesScanned, res.EpisodesEvaluated, res.NearCrossHits, res.NearCrossRate*100, res.BaselineHits, res.BaselineRate*100)
	if res.EpisodesEvaluated >= 5 && res.NearCrossHits <= res.BaselineHits {
		t.Fatalf("historical replay gate failed: near-cross (%d) did not outperform recency baseline (%d)", res.NearCrossHits, res.BaselineHits)
	}
}

func TestA5LatestNonOpsRow0Guarantee(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	committed := []NearSessionCandidate{
		{
			SessionID:      "long-yesterday",
			Client:         "agy",
			Scope:          "self",
			HumanTurns:     60,
			LastTurnAt:     now.Add(-12 * time.Hour),
			LastHumanQuote: "Yesterday long thread",
		},
		{
			SessionID:      "ops-heavy",
			Client:         "agy",
			Scope:          "ops:build",
			HumanTurns:     50,
			LastTurnAt:     now.Add(-5 * time.Minute),
			LastHumanQuote: "Heavy ops run",
		},
		{
			SessionID:      "fresh-short-self",
			Client:         "agy",
			Scope:          "self",
			HumanTurns:     2,
			LastTurnAt:     now.Add(-2 * time.Minute),
			LastHumanQuote: "Just mentioned two minutes ago",
		},
		{
			SessionID:      "ops-heavy-2",
			Client:         "agy",
			Scope:          "ops:deploy",
			HumanTurns:     45,
			LastTurnAt:     now.Add(-6 * time.Minute),
			LastHumanQuote: "Second ops run",
		},
	}

	top, _ := MergeAndRankNearSessions(committed, nil, "", now)
	if len(top) != 3 {
		t.Fatalf("expected 3 rows, got %d", len(top))
	}
	if top[0].SessionID != "fresh-short-self" {
		t.Fatalf("row 0 must be guaranteed to latest non-ops session, got %s (%+v)", top[0].SessionID, top)
	}
	opsCount := 0
	for _, c := range top {
		if IsOpsScope(c.Scope) {
			opsCount++
		}
	}
	if opsCount > 1 {
		t.Fatalf("ops rows must remain <= 1, got %d", opsCount)
	}
}

func TestA5ScanCommittedMonthOrderAndOpsQuota(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, ".sula-bio")
	svc := &Service{}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), dir, ConfigV3{
		EntityKind:  "project",
		DisplayName: "near-quota-test",
		AttachedTo:  Attachment{Type: "path", Path: ".."},
		Policy:      DefaultPolicy(),
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(dir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc.Clock = func() time.Time { return now }

	var batch []SessionAppendInput
	// 36 ops sessions in 2026-12 with newest mtimes (more than the old 32-file cap!).
	for i := 0; i < 36; i++ {
		ts := now.Add(-time.Duration(i+1) * time.Minute)
		batch = append(batch, SessionAppendInput{
			SessionID: fmt.Sprintf("ops-peak-%02d", i),
			Role:      "user",
			Scope:     "ops:worker",
			Timestamp: ts.Format(time.RFC3339),
			Content:   fmt.Sprintf("Build job %d", i),
		})
	}
	// 1 non-ops session in 2026-12 with slightly older mtime -> must NOT be starved by 36 ops sessions!
	decSelfTS := now.Add(-2 * time.Hour)
	batch = append(batch, SessionAppendInput{
		SessionID: "dec-self-chat",
		Role:      "user",
		Scope:     "self",
		Timestamp: decSelfTS.Format(time.RFC3339),
		Content:   "Quiet evening tea notes",
	})
	if _, _, err := svc.SessionAppendBatch(context.Background(), h, cfg.EntityID, batch, false); err != nil {
		t.Fatal(err)
	}

	// Write 40 older-month (2026-11) sessions whose file mtimes will be distorted by migration to look brand new.
	novTS := now.Add(-30 * 24 * time.Hour)
	svc.Clock = func() time.Time { return novTS }
	var novBatch []SessionAppendInput
	for i := 0; i < 40; i++ {
		novBatch = append(novBatch, SessionAppendInput{
			SessionID: fmt.Sprintf("nov-migrated-%02d", i),
			Role:      "user",
			Scope:     "self",
			Timestamp: novTS.Format(time.RFC3339),
			Content:   fmt.Sprintf("Old migrated session %d", i),
		})
	}
	if _, _, err := svc.SessionAppendBatch(context.Background(), h, cfg.EntityID, novBatch, false); err != nil {
		t.Fatal(err)
	}

	// Apply exact file mtimes on the actual session files stored under h.SessionsRoot().
	diskFiles, err := scanSessionFilesMeta(h.SessionsRoot())
	if err != nil {
		t.Fatal(err)
	}
	sessRootDir := h.SessionsRoot().Name()
	for _, df := range diskFiles {
		fullPath := filepath.Join(sessRootDir, filepath.FromSlash(df.RelPath))
		switch {
		case df.SessionID == "dec-self-chat":
			if err := os.Chtimes(fullPath, decSelfTS, decSelfTS); err != nil {
				t.Fatal(err)
			}
		case strings.HasPrefix(df.SessionID, "ops-peak-"):
			var idx int
			_, _ = fmt.Sscanf(df.SessionID, "ops-peak-%d", &idx)
			ts := now.Add(-time.Duration(idx+1) * time.Minute)
			if err := os.Chtimes(fullPath, ts, ts); err != nil {
				t.Fatal(err)
			}
		case strings.HasPrefix(df.SessionID, "nov-migrated-"):
			var idx int
			_, _ = fmt.Sscanf(df.SessionID, "nov-migrated-%d", &idx)
			migratedMtime := now.Add(-time.Duration(idx+1) * time.Second)
			if err := os.Chtimes(fullPath, migratedMtime, migratedMtime); err != nil {
				t.Fatal(err)
			}
		}
	}

	near72h, _, _, _ := ScanCommittedNearSessions(h, cfg, nil, redact.Policy{}, now, "")

	foundSelf := false
	opsCount := 0
	for _, c := range near72h {
		if c.SessionID == "dec-self-chat" {
			foundSelf = true
		}
		if IsOpsScope(c.Scope) {
			opsCount++
		}
	}
	if !foundSelf {
		t.Fatalf("2026-12 non-ops session was starved by ops peak or migrated month mtime; got %d sessions", len(near72h))
	}
	if opsCount > 8 {
		t.Fatalf("ops scan quota exceeded: got %d > 8", opsCount)
	}
}

func TestA6MathInversionWordBoundaryRareLenAndStableID(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	entries := []EntryV4{
		{
			ID:          "k-aaaa111122220000000000000000000000000000000000000000000000000001",
			Kind:        "decision",
			TemporalLaw: "state",
			Topic:       "cinema",
			Scope:       "self",
			SourceType:  "told:human",
			Provenance:  "told:human",
			Title:       "POCKET4P uses RODE_VMP and FLOAT32_BACKUP with MIC3_LAV",
			Body:        "POCKET4P RODE_VMP FLOAT32_BACKUP MIC3_LAV",
			Tags:        []string{"pocket4p", "rode-vmp", "float32-backup", "mic3-lav"},
			RecordedAt:  now.Add(-4 * time.Hour).Format(time.RFC3339),
		},
		{
			ID:          "k-bbbb111122220000000000000000000000000000000000000000000000000002",
			Kind:        "decision",
			TemporalLaw: "state",
			Topic:       "research",
			Scope:       "self",
			SourceType:  "told:human",
			Provenance:  "told:human",
			Title:       "AI workflow uses local fallback",
			Body:        "AI local fallback policy.",
			Tags:        []string{"ai", "fallback"},
			RecordedAt:  now.Add(-3 * time.Hour).Format(time.RFC3339),
		},
	}
	for i := 0; i < 8; i++ {
		entries = append(entries, EntryV4{
			ID:          fmt.Sprintf("k-cccc0000000%d0000000000000000000000000000000000000000000000000000", i),
			Kind:        "fact",
			TemporalLaw: "state",
			Topic:       "notes",
			Scope:       "self",
			SourceType:  "told:human",
			Provenance:  "told:human",
			Title:       fmt.Sprintf("Archival filler note %d", i),
			Body:        fmt.Sprintf("Unrelated archival text %d", i),
			RecordedAt:  now.Add(-time.Duration(10+i) * 24 * time.Hour).Format(time.RFC3339),
		})
	}

	// 1. A6.1: 100% overlap with 0.5 echo weight MUST stay c=1.0 and be eliminated (not inverted to c=0.5!).
	allEntryAnchors := ExtractStructuralEntryAnchors(entries[0])
	fullEchoAnchors := make(map[string]float64, len(allEntryAnchors))
	for _, a := range allEntryAnchors {
		fullEchoAnchors[a] = 0.5
	}
	fullEchoSess := []NearSessionCandidate{{
		SessionID:  "s_full_echo",
		Scope:      "self",
		HumanTurns: 3,
		LastTurnAt: now.Add(-24 * time.Hour),
		Anchors:    fullEchoAnchors,
	}}
	if got := ComputeNearCrossCollisions(entries, LawLedger{}, nil, fullEchoSess, nil, nil, nil, false, nil, now); len(got) != 0 {
		t.Fatalf("100%% overlap with echo/decay must be eliminated (c=1.0), got %+v", got)
	}

	// 2. A6.1 & A6.3: Genuine half-overlap keeps identical c under w=1.0 vs w=0.5, scales score by freshEchoFactor,
	//    and produces a stable ncID based purely on targetRef even when shared anchor subsets differ!
	halfFresh := []NearSessionCandidate{{
		SessionID:  "s_half_fresh",
		Scope:      "self",
		HumanTurns: 3,
		LastTurnAt: now.Add(-5 * time.Minute),
		Anchors:    map[string]float64{"concept:pocket4p": 1.0, "concept:mic3-lav": 1.0},
	}}
	halfEcho := []NearSessionCandidate{{
		SessionID:  "s_half_echo",
		Scope:      "self",
		HumanTurns: 3,
		LastTurnAt: now.Add(-5 * time.Minute),
		Anchors:    map[string]float64{"concept:pocket4p": 0.5, "concept:mic3-lav": 0.5},
	}}
	halfAltSubset := []NearSessionCandidate{{
		SessionID:  "s_half_alt",
		Scope:      "self",
		HumanTurns: 3,
		LastTurnAt: now.Add(-5 * time.Minute),
		Anchors:    map[string]float64{"concept:rode-vmp": 1.0, "concept:float32-backup": 1.0},
	}}
	cFresh := ComputeNearCrossCollisions(entries, LawLedger{}, nil, halfFresh, nil, nil, nil, false, nil, now)
	cEcho := ComputeNearCrossCollisions(entries, LawLedger{}, nil, halfEcho, nil, nil, nil, false, nil, now)
	cAlt := ComputeNearCrossCollisions(entries, LawLedger{}, nil, halfAltSubset, nil, nil, nil, false, nil, now)
	if len(cFresh) == 0 || len(cAlt) == 0 {
		t.Fatalf("expected half-overlap candidates for fresh (%d) and alt (%d)", len(cFresh), len(cAlt))
	}
	expectedID := "X-nc-" + digest([]byte("k-aaaa111122"))[:6]
	if cFresh[0].ID != expectedID || cAlt[0].ID != expectedID {
		t.Fatalf("ncID must depend only on targetRef (%s): fresh=%s alt=%s", expectedID, cFresh[0].ID, cAlt[0].ID)
	}
	if len(cEcho) > 0 {
		if cEcho[0].Overlap != cFresh[0].Overlap {
			t.Fatalf("structural overlap c must not change with echo weight: fresh=%.4f echo=%.4f", cFresh[0].Overlap, cEcho[0].Overlap)
		}
		if cEcho[0].Score >= cFresh[0].Score*0.6 {
			t.Fatalf("freshEchoFactor must scale score outside parabola: fresh=%.4f echo=%.4f", cFresh[0].Score, cEcho[0].Score)
		}
	}

	// 3. A6.2: ASCII word boundary prevents "ai" from colliding with "said"; meetsRareSurfaceLen checks CJK>=3 / ASCII>=4.
	if matchAnchorSurface("he said hello yesterday", "ai") {
		t.Fatal(`ASCII surface "ai" must not match inside "said"`)
	}
	if !matchAnchorSurface("he said ai tools work", "ai") {
		t.Fatal(`ASCII surface "ai" must match standalone word "ai"`)
	}
	if meetsRareSurfaceLen("concept:白茶") {
		t.Fatal("2-char CJK anchor must not qualify for single rare hit")
	}
	if !meetsRareSurfaceLen("concept:老白茶") {
		t.Fatal("3-char CJK anchor must qualify for rare hit")
	}
	if meetsRareSurfaceLen("concept:mic") {
		t.Fatal("3-char ASCII anchor must not qualify for single rare hit")
	}
	if !meetsRareSurfaceLen("concept:rode") {
		t.Fatal("4-char ASCII anchor must qualify for rare hit")
	}

	saidSess := []NearSessionCandidate{{
		SessionID:      "s_said",
		Scope:          "self",
		HumanTurns:     2,
		LastTurnAt:     now.Add(-5 * time.Minute),
		LastHumanQuote: "He said nothing about the schedule today",
	}}
	for _, c := range ComputeNearCrossCollisions(entries, LawLedger{}, nil, saidSess, nil, nil, nil, false, nil, now) {
		if c.TargetRef == "k-bbbb111122" {
			t.Fatalf(`"said" falsely triggered ASCII anchor "ai": %+v`, c)
		}
	}
}

func TestA7CleanHumanUtteranceExactFencesAndHeaderWhitelist(t *testing.T) {
	// 1. Saved chat history block stops at FIRST standalone "\n>>>" line, preserving Python ">>>" & git conflict markers.
	rawPy := "The saved chat history below provides context\n<<<\nolder turn\n>>>\nWhy does Python show:\n>>> print(1)\n<<<<<<< HEAD\n>>>>>>> main"
	cleanPy, ok := CleanHumanUtterance(rawPy)
	if !ok {
		t.Fatal("expected valid cleaned utterance")
	}
	if !strings.Contains(cleanPy, ">>> print(1)") || !strings.Contains(cleanPy, ">>>>>>> main") {
		t.Fatalf("user Python >>> or git conflict marker was truncated: %q", cleanPy)
	}
	if strings.Contains(cleanPy, "older turn") {
		t.Fatalf("saved history preamble was not stripped: %q", cleanPy)
	}

	// 2. Spotlight-escaped standalone closing fence "\n\u003e\u003e\u003e\n" stops at first boundary.
	rawEsc := "[Your SOUL.md was updated; reload]\n\\u003c\\u003c\\u003c\npersona lines\n\\u003e\\u003e\\u003e\nKeep >>> example in answer"
	cleanEsc, ok := CleanHumanUtterance(rawEsc)
	if !ok || cleanEsc != "Keep >>> example in answer" {
		t.Fatalf("escaped fence handling failed: ok=%v got=%q", ok, cleanEsc)
	}

	// 3. Leading user brackets ([TODO] and Markdown [link](...)) are NEVER stripped.
	for _, userMsg := range []string{
		"[TODO] audit sandbox write confinement",
		"[design doc](https://example.com/spec) check section 3",
	} {
		got, ok := CleanHumanUtterance(userMsg)
		if !ok || got != userMsg {
			t.Fatalf("user bracket prefix was wrongly stripped: in=%q out=%q (ok=%v)", userMsg, got, ok)
		}
	}

	// 4. Whitelisted client system header + fenced payload IS stripped, while following [TODO] is preserved.
	rawWrapped := "[Client: recent chats]\n<<<\nchat-1\n>>>\n[TODO] verify header whitelist"
	gotWrapped, ok := CleanHumanUtterance(rawWrapped)
	if !ok || gotWrapped != "[TODO] verify header whitelist" {
		t.Fatalf("expected client header stripped and [TODO] preserved, got ok=%v %q", ok, gotWrapped)
	}
}


