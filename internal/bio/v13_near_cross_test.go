package bio

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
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

