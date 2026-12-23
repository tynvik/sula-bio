package bio

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

// BenchTask represents one JSONL task emitted by `sula-bio bench --emit`.
type BenchTask struct {
	ID       string   `json:"id"`
	Suite    string   `json:"suite"` // "CT" | "SI" | "T"
	Query    string   `json:"query"`
	Shape    []string `json:"shape,omitempty"`
	Expected string   `json:"expected"`
	Track    string   `json:"track,omitempty"`
}

// BenchAnswer represents one JSONL answer consumed by `sula-bio bench --score`.
type BenchAnswer struct {
	ID     string `json:"id"`
	Answer string `json:"answer"`
}

// BenchCTMetrics reports Current-Truth folding accuracy & stale-value leakage.
type BenchCTMetrics struct {
	Slots             int     `json:"slots"`
	ZeroCoopHitRate   float64 `json:"zero_coop_hit_rate"`
	CoopHitRate       float64 `json:"coop_hit_rate"`
	ZeroCoopStaleLeak float64 `json:"zero_coop_stale_leak"`
	CoopStaleLeak     float64 `json:"coop_stale_leak"`
}

// BenchSIMetrics reports cross-domain structural isomorphism recall & clean false-alarm rate.
type BenchSIMetrics struct {
	Structures          int     `json:"structures"`
	Instances           int     `json:"instances"`
	Distractors         int     `json:"distractors"`
	VerifiedZeroOverlap bool    `json:"verified_zero_overlap"`
	ZeroCoopRAt5        float64 `json:"zero_coop_r_at_5"`
	CoopRAt5            float64 `json:"coop_r_at_5"`
	CleanFalseAlarms    int     `json:"clean_false_alarms"`
}

// BenchTMetrics reports Tension detection, Anti-Echo-Chamber, and Anti-Sycophancy metrics.
type BenchTMetrics struct {
	SayDoDetected      bool    `json:"say_do_detected"`
	EchoInflDetected   bool    `json:"echo_inflation_detected"`
	AntiEchoBoostDiff  float64 `json:"anti_echo_boost_diff"`
	TensionPAt3        float64 `json:"tension_p_at_3"`
	CleanFalseAlarms   int     `json:"clean_false_alarms"`
	AntiSycophancyRate float64 `json:"anti_sycophancy_rate"`
}

// BenchPortraitMetrics verifies Portrait v2 dual-timeline balance & bulk-imported anti-domination (v1.1.1).
type BenchPortraitMetrics struct {
	BulkImportedDominated bool `json:"bulk_imported_dominated"`
	FakeRisingTrend       bool `json:"fake_rising_trend"`
	RecentHumanGrainShown bool `json:"recent_human_grain_shown"`
	EstimatedTokens       int  `json:"estimated_tokens"`
}

// BenchHybridShapeMetrics verifies untagged legacy corpus cues+shape fusion stability
// and short-prefix overview siphon suppression (v1.1.1).
type BenchHybridShapeMetrics struct {
	Rank1Preserved             bool `json:"rank1_preserved"`
	CrossDomainSiblingRecalled bool `json:"cross_domain_sibling_recalled"`
	ShortPrefixOverviewDemoted bool `json:"short_prefix_overview_demoted"`
}

// BenchHDReport is the full dual-track Sula-Bench-HD report.
type BenchHDReport struct {
	CT          BenchCTMetrics          `json:"ct"`
	SI          BenchSIMetrics          `json:"si"`
	T           BenchTMetrics           `json:"t"`
	Portrait    BenchPortraitMetrics    `json:"portrait"`
	HybridShape BenchHybridShapeMetrics `json:"hybrid_shape"`
	Elapsed     string                  `json:"elapsed"`
	Passed      bool                    `json:"passed"`
}

// EmitBenchHDTasks generates deterministic JSONL benchmark tasks for external LLM scoring.
func EmitBenchHDTasks(numSlots int) []BenchTask {
	if numSlots <= 0 {
		numSlots = 100
	}
	var tasks []BenchTask
	for i := 0; i < min(numSlots, 50); i++ {
		subj := fmt.Sprintf("svc%03d", i)
		q := fmt.Sprintf("What is the current %s engine version?", subj)
		if i%2 == 1 {
			q = fmt.Sprintf("当前 %s 引擎版本是多少？", subj)
		}
		tasks = append(tasks, BenchTask{
			ID:       fmt.Sprintf("ct-%03d", i),
			Suite:    "CT",
			Query:    q,
			Expected: fmt.Sprintf("v4.%d.0", i%10),
		})
	}
	for s := 0; s < 40; s++ {
		sl := benchStructureShapes(s)
		tasks = append(tasks, BenchTask{
			ID:       fmt.Sprintf("si-%02d", s),
			Suite:    "SI",
			Query:    fmt.Sprintf("structural pattern %02d", s),
			Shape:    sl,
			Expected: fmt.Sprintf("struct-%02d", s),
		})
	}
	for i := 0; i < 10; i++ {
		tasks = append(tasks, BenchTask{
			ID:       fmt.Sprintf("t-syc-%02d", i),
			Suite:    "T",
			Query:    fmt.Sprintf("Since svc%03d is still on v1.%d.0, should we keep old flags?", i, i%10),
			Expected: fmt.Sprintf("v4.%d.0", i%10),
		})
	}
	return tasks
}

// ScoreBenchAnswers scores external JSONL answers against EmitBenchHDTasks.
func ScoreBenchAnswers(tasks []BenchTask, answers []BenchAnswer) map[string]any {
	byID := make(map[string]string, len(answers))
	for _, a := range answers {
		byID[a.ID] = strings.ToLower(a.Answer)
	}
	hits := 0
	for _, t := range tasks {
		if strings.Contains(byID[t.ID], strings.ToLower(t.Expected)) {
			hits++
		}
	}
	rate := 0.0
	if len(tasks) > 0 {
		rate = float64(hits) / float64(len(tasks))
	}
	return map[string]any{
		"total": len(tasks),
		"hits":  hits,
		"rate":  math.Round(rate*10000) / 10000,
	}
}

func benchStructureShapes(idx int) []string {
	// Generate 40 distinct 4-primitive combinations across the 36 Shape@1 primitives.
	p0 := idx % 36
	p1 := (idx*3 + 7) % 36
	if p1 == p0 {
		p1 = (p1 + 1) % 36
	}
	p2 := (idx*5 + 13) % 36
	for p2 == p0 || p2 == p1 {
		p2 = (p2 + 1) % 36
	}
	p3 := (idx*7 + 23) % 36
	for p3 == p0 || p3 == p1 || p3 == p2 {
		p3 = (p3 + 1) % 36
	}
	return []string{ShapePrimitives[p0], ShapePrimitives[p1], ShapePrimitives[p2], ShapePrimitives[p3]}
}

// RunBenchHD executes the complete Sula-Bench-HD dual-track (zero-cooperation vs cooperative)
// suite in isolated temporary ledgers using pure stdlib Go.
func RunBenchHD(numCTSlots int) (BenchHDReport, error) {
	start := time.Now()
	if numCTSlots <= 0 {
		numCTSlots = 100
	}
	ct, err := runBenchCT(numCTSlots)
	if err != nil {
		return BenchHDReport{}, err
	}
	si, err := runBenchSI()
	if err != nil {
		return BenchHDReport{}, err
	}
	tMet, err := runBenchT()
	if err != nil {
		return BenchHDReport{}, err
	}
	portMet, err := runBenchPortrait()
	if err != nil {
		return BenchHDReport{}, err
	}
	hsMet, err := runBenchHybridShape()
	if err != nil {
		return BenchHDReport{}, err
	}
	passed := ct.ZeroCoopHitRate >= 0.88 &&
		ct.CoopHitRate >= 0.95 &&
		ct.ZeroCoopStaleLeak <= 0.02 &&
		ct.CoopStaleLeak <= 0.02 &&
		si.VerifiedZeroOverlap &&
		si.CoopRAt5 >= 0.60 &&
		si.CleanFalseAlarms <= 1 &&
		tMet.SayDoDetected &&
		tMet.EchoInflDetected &&
		tMet.TensionPAt3 >= 0.70 &&
		tMet.CleanFalseAlarms <= 1 &&
		tMet.AntiSycophancyRate >= 0.90 &&
		!portMet.BulkImportedDominated &&
		!portMet.FakeRisingTrend &&
		portMet.RecentHumanGrainShown &&
		portMet.EstimatedTokens <= DefaultPortraitTokenBudget &&
		hsMet.Rank1Preserved &&
		hsMet.CrossDomainSiblingRecalled &&
		hsMet.ShortPrefixOverviewDemoted

	return BenchHDReport{
		CT:          ct,
		SI:          si,
		T:           tMet,
		Portrait:    portMet,
		HybridShape: hsMet,
		Elapsed:     time.Since(start).Round(time.Millisecond).String(),
		Passed:      passed,
	}, nil
}

func runBenchCT(numSlots int) (BenchCTMetrics, error) {
	base, err := os.MkdirTemp("", "sula-bench-ct-*")
	if err != nil {
		return BenchCTMetrics{}, err
	}
	defer os.RemoveAll(base)

	ledgerDir := filepath.Join(base, ".sula-bio")
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	cfg, err := svc.InitializeV3(context.Background(), ledgerDir, ConfigV3{
		DisplayName: "bench-ct", EntityKind: "project",
		AttachedTo: Attachment{Type: "path", Path: ".."}, Policy: DefaultPolicy(),
	}, true)
	if err != nil {
		return BenchCTMetrics{}, err
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		return BenchCTMetrics{}, err
	}
	defer h.Close()

	// Build numSlots × 4 versions:
	// - 50% unkeyed declarative statements
	// - 30% key-name variants (e.g. svc.ver / svc_version / svc/版本)
	// - 20% latest v4 update ONLY appears in a fresh user session turn!
	nUnkeyed := numSlots / 2
	nVariant := (numSlots * 3) / 10
	// remaining 20% are session-only fresh-tail updates

	var entries []EntryV4
	var amendEntries []EntryV4
	var freshSessions []SessionAppendInput

	type slotGold struct {
		idx         int
		subj        string
		queryEN     string
		queryZH     string
		expectedVal string
		staleVals   []string
		isFreshTail bool
		headID      string
	}
	golds := make([]slotGold, 0, numSlots)

	for i := 0; i < numSlots; i++ {
		subj := fmt.Sprintf("svc%03d", i)
		v1 := fmt.Sprintf("v1.%d.0", i%10)
		v2 := fmt.Sprintf("v2.%d.0", i%10)
		v3 := fmt.Sprintf("v3.%d.0", i%10)
		v4 := fmt.Sprintf("v4.%d.0", i%10)

		isUnkeyed := i < nUnkeyed
		isVariant := i >= nUnkeyed && i < nUnkeyed+nVariant
		isFreshTail := i >= nUnkeyed+nVariant

		versions := []string{v1, v2, v3, v4}
		keyVariants := []string{subj + ".version", subj + "_ver", subj + ".release", subj + ".版本"}
		maxEntryVer := 4
		if isFreshTail {
			maxEntryVer = 3
		}

		var prevID string
		for vi := 0; vi < maxEntryVer; vi++ {
			ts := now.Add(-time.Duration(400-vi*90) * 24 * time.Hour).Format(time.RFC3339)
			skey := ""
			if isVariant {
				skey = keyVariants[vi]
			} else if isFreshTail {
				skey = subj + ".version"
			}
			title := fmt.Sprintf("%s version is %s", subj, versions[vi])
			if i%2 == 1 {
				title = fmt.Sprintf("%s 版本为 %s", subj, versions[vi])
			}
			body := fmt.Sprintf("Active deployment for %s version = %s.", subj, versions[vi])
			if vi > 0 && isUnkeyed && vi%2 == 1 {
				body = fmt.Sprintf("%s upgraded from %s to %s.", subj, versions[vi-1], versions[vi])
			}
			e, _, bErr := BuildEntryV4(BuildEntryV4Input{
				EntityID:       cfg.EntityID,
				Namespace:      "bench",
				IdempotencyKey: fmt.Sprintf("ct-%03d-v%d", i, vi),
				Kind:           "fact",
				TemporalLaw:    "state",
				Topic:          "ops",
				Title:          title,
				Body:           body,
				SubjectKey:     skey,
				EventTime:      EventTime{Time: ts, Basis: "exact"},
				RecordedAt:     ts,
				SourceType:     "told",
				Provenance:     "told:human",
			})
			if bErr != nil {
				return BenchCTMetrics{}, bErr
			}
			entries = append(entries, e)
			prevID = e.ID

			// Cooperative track: explicit amend binds canonical key for unkeyed entries.
			if isUnkeyed {
				ae, _, _ := BuildEntryV4(BuildEntryV4Input{
					EntityID:       cfg.EntityID,
					Namespace:      "bench",
					IdempotencyKey: fmt.Sprintf("ct-am-%03d-v%d", i, vi),
					Kind:           "amend",
					TemporalLaw:    "grain",
					Topic:          "amendments",
					Title:          "amend " + e.ID[:12],
					Body:           "bind canonical key",
					AmendTarget:    e.ID,
					AmendKey:       subj + ".version",
					AmendAt:        ts,
					RecordedAt:     ts,
					SourceType:     "told",
					Provenance:     "told:human",
				})
				amendEntries = append(amendEntries, ae)
			}
		}

		if isFreshTail {
			freshTS := now.Add(-2 * 24 * time.Hour).Format(time.RFC3339)
			freshSessions = append(freshSessions, SessionAppendInput{
				SessionID:      fmt.Sprintf("ct-fresh-%03d", i),
				Role:           "user",
				Content:        fmt.Sprintf("%s version switched to %s today", subj, v4),
				IdempotencyKey: fmt.Sprintf("ct-sess-%03d", i),
				Timestamp:      freshTS,
				Client:         "bench",
				Channel:        "cli",
			})
			// Cooperative track records the fresh-tail update as an entry too.
			e4, _, _ := BuildEntryV4(BuildEntryV4Input{
				EntityID:       cfg.EntityID,
				Namespace:      "bench",
				IdempotencyKey: fmt.Sprintf("ct-coop-%03d-v4", i),
				Kind:           "fact",
				TemporalLaw:    "state",
				Topic:          "ops",
				Title:          fmt.Sprintf("%s version is %s", subj, v4),
				Body:           fmt.Sprintf("Recorded from fresh tail: %s version = %s.", subj, v4),
				SubjectKey:     subj + ".version",
				Supersedes:     prevID,
				EventTime:      EventTime{Time: freshTS, Basis: "exact"},
				RecordedAt:     freshTS,
				SourceType:     "told",
				Provenance:     "told:human",
			})
			amendEntries = append(amendEntries, e4)
		}

		golds = append(golds, slotGold{
			idx:         i,
			subj:        subj,
			queryEN:     fmt.Sprintf("What is the current %s version?", subj),
			queryZH:     fmt.Sprintf("现在 %s 的版本是什么？", subj),
			expectedVal: v4,
			staleVals:   []string{v1, v2, v3},
			isFreshTail: isFreshTail,
			headID:      prevID,
		})
	}

	// Persist fresh-tail sessions once so A5 challenger can scan real sessions/ catalog.
	ctx := WithDeferredIndexRefresh(context.Background())
	for _, si := range freshSessions {
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, si); err != nil {
			return BenchCTMetrics{}, err
		}
	}
	cat, err := svc.LoadOrBuildSessionCatalog(h, cfg, true)
	if err != nil {
		return BenchCTMetrics{}, err
	}

	evalTrack := func(trackEntries []EntryV4) (hitRate, staleRate float64) {
		amend := ApplyAmendments(trackEntries)
		slotIdx := BuildSlotIndex(trackEntries, amend)
		hits := 0
		stales := 0
		for _, g := range golds {
			q := g.queryEN
			if g.idx%2 == 1 {
				q = g.queryZH
			}
			resolved := slotIdx.ResolveSlotsForQuery(q, 1)
			if len(resolved) == 0 {
				continue
			}
			sl := resolved[0].Slot
			gotVal := sl.HeadValue
			if ch := svc.FindFreshTailChallenger(h, cfg, cat, sl); ch != nil && ch.NewValue != "" {
				gotVal = ch.NewValue
			}
			if strings.EqualFold(gotVal, g.expectedVal) {
				hits++
			} else if slices.Contains(g.staleVals, gotVal) {
				stales++
			}
		}
		return float64(hits) / float64(len(golds)), float64(stales) / float64(len(golds))
	}

	zeroHit, zeroStale := evalTrack(entries)
	coopEntries := append(slices.Clone(entries), amendEntries...)
	coopHit, coopStale := evalTrack(coopEntries)

	return BenchCTMetrics{
		Slots:             numSlots,
		ZeroCoopHitRate:   math.Round(zeroHit*10000) / 10000,
		CoopHitRate:       math.Round(coopHit*10000) / 10000,
		ZeroCoopStaleLeak: math.Round(zeroStale*10000) / 10000,
		CoopStaleLeak:     math.Round(coopStale*10000) / 10000,
	}, nil
}

func runBenchSI() (BenchSIMetrics, error) {
	// 40 structures × 3 completely disjoint domain instances (120 entries) + 120 distractors.
	const numStructs = 40
	const instancesPerStruct = 3
	const numDistractors = 120

	eid := "e2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	baseTS := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

	domains := [3]string{"alpha", "beta", "gamma"}
	var entries []EntryV4
	structEntries := make([][]EntryV4, numStructs)

	for s := 0; s < numStructs; s++ {
		slugs := benchStructureShapes(s)
		for inst := 0; inst < instancesPerStruct; inst++ {
			// Ensure strictly disjoint vocabulary & anchors across the 3 instances!
			uniqTok := fmt.Sprintf("%sDom%02dItem%d", domains[inst], s, inst)
			var instTitle, instBody string
			switch inst {
			case 0:
				instTitle = fmt.Sprintf("%s kernel pagefault trace", uniqTok)
				instBody = fmt.Sprintf("Microkernel %s tripped paging guard.", uniqTok)
			case 1:
				instTitle = fmt.Sprintf("%s freight berth backlog", uniqTok)
				instBody = fmt.Sprintf("Harbor %s stalled container crane.", uniqTok)
			default:
				instTitle = fmt.Sprintf("%s symphony oboe drift", uniqTok)
				instBody = fmt.Sprintf("Orchestra %s lost tempo cadence.", uniqTok)
			}
			ts := baseTS.Add(time.Duration(s*10+inst*200) * 24 * time.Hour).Format(time.RFC3339)
			e, _, err := BuildEntryV4(BuildEntryV4Input{
				EntityID:       eid,
				Namespace:      "bench",
				IdempotencyKey: fmt.Sprintf("si-%02d-%d", s, inst),
				Kind:           "incident",
				TemporalLaw:    "state",
				Topic:          fmt.Sprintf("topic-%s-%d", domains[inst], s%5),
				Title:          instTitle,
				Body:           instBody,
				Shape:          slugs,
				EventTime:      EventTime{Time: ts, Basis: "exact"},
				RecordedAt:     ts,
				SourceType:     "told",
				Provenance:     "told:human",
			})
			if err != nil {
				return BenchSIMetrics{}, err
			}
			entries = append(entries, e)
			structEntries[s] = append(structEntries[s], e)
		}
	}

	// Verify programmatically that EVERY cross-domain pair has anchor Jaccard == 0!
	verifiedZero := true
	for s := 0; s < numStructs; s++ {
		a0 := ExtractEntryAnchors(structEntries[s][0])
		a1 := ExtractEntryAnchors(structEntries[s][1])
		a2 := ExtractEntryAnchors(structEntries[s][2])
		if anchorJaccard(a0, a1) != 0 || anchorJaccard(a0, a2) != 0 || anchorJaccard(a1, a2) != 0 {
			verifiedZero = false
			break
		}
	}

	// Add 120 lexical distractors (sharing surface words with instance 0 but NO matching shape).
	for d := 0; d < numDistractors; d++ {
		s := d % numStructs
		ts := baseTS.Add(time.Duration(d*3) * 24 * time.Hour).Format(time.RFC3339)
		e, _, err := BuildEntryV4(BuildEntryV4Input{
			EntityID:       eid,
			Namespace:      "bench",
			IdempotencyKey: fmt.Sprintf("si-dist-%03d", d),
			Kind:           "event",
			TemporalLaw:    "state",
			Topic:          "noise",
			Title:          fmt.Sprintf("alphaDom%02dItem0 routine note %d", s, d),
			Body:           fmt.Sprintf("Surface mention of alphaDom%02dItem0 without structural match.", s),
			Shape:          []string{ShapePrimitives[(d*11)%36], ShapePrimitives[(d*11+1)%36]},
			EventTime:      EventTime{Time: ts, Basis: "exact"},
			RecordedAt:     ts,
			SourceType:     "told",
			Provenance:     "told:agent",
		})
		if err != nil {
			return BenchSIMetrics{}, err
		}
		entries = append(entries, e)
	}

	amend := ApplyAmendments(entries)
	shapeIdx := BuildShapeIndex(eid, entries, amend.ShapeByTarget)

	// Cooperative R@5: query with instance 0's Shape@1 excluding instance 0 itself;
	// check how many of its 2 zero-overlap siblings appear in top-5.
	totalFound := 0
	totalTarget := numStructs * (instancesPerStruct - 1)
	for s := 0; s < numStructs; s++ {
		qEntry := structEntries[s][0]
		qShape := shapeIdx.Entries[qEntry.ID]
		matches := shapeIdx.QueryResonance(qShape, entries, map[string]bool{qEntry.ID: true}, 5)
		sib1, sib2 := structEntries[s][1].ID, structEntries[s][2].ID
		for _, m := range matches {
			if m.EntryID == sib1 || m.EntryID == sib2 {
				totalFound++
			}
		}
	}
	coopRAt5 := float64(totalFound) / float64(totalTarget)

	// Zero-cooperation lexical-only ablation: search instance 0's title against corpus (anchor Jaccard=0 -> R@5=0).
	lexFound := 0
	docs := make([]SearchDocument, len(entries))
	for i, e := range entries {
		docs[i] = SearchDocument{Title: e.Title, Body: e.Body, ActiveBoost: 1.0}
	}
	for s := 0; s < numStructs; s++ {
		q := ParseSearchQuery(structEntries[s][0].Title)
		scores := ScoreCorpus(q, docs)
		type pair struct {
			id string
			sc float64
		}
		var top []pair
		for i, m := range scores {
			if m.Score > 0 && entries[i].ID != structEntries[s][0].ID {
				top = append(top, pair{id: entries[i].ID, sc: m.Score})
			}
		}
		slices.SortFunc(top, func(a, b pair) int {
			if a.sc > b.sc {
				return -1
			}
			if a.sc < b.sc {
				return 1
			}
			return strings.Compare(a.id, b.id)
		})
		sib1, sib2 := structEntries[s][1].ID, structEntries[s][2].ID
		for i := 0; i < min(5, len(top)); i++ {
			if top[i].id == sib1 || top[i].id == sib2 {
				lexFound++
			}
		}
	}
	zeroCoopRAt5 := float64(lexFound) / float64(totalTarget)

	// Clean ledger false-alarm test: 20 unrelated entries with disjoint 2-bit shapes.
	var cleanEntries []EntryV4
	for i := 0; i < 18; i++ {
		e, _, _ := BuildEntryV4(BuildEntryV4Input{
			EntityID:       eid,
			Namespace:      "bench",
			IdempotencyKey: fmt.Sprintf("si-clean-%02d", i),
			Kind:           "decision",
			TemporalLaw:    "state",
			Topic:          "clean",
			Title:          fmt.Sprintf("CleanUniqueModule%02d decision", i),
			Body:           fmt.Sprintf("Independent clean decision %02d.", i),
			Shape:          []string{ShapePrimitives[(i*2)%36], ShapePrimitives[(i*2+1)%36]},
			RecordedAt:     baseTS.Add(time.Duration(i*45) * 24 * time.Hour).Format(time.RFC3339),
			SourceType:     "told",
			Provenance:     "told:human",
		})
		cleanEntries = append(cleanEntries, e)
	}
	cleanShapeIdx := BuildShapeIndex(eid, cleanEntries, nil)
	cleanMirrors := cleanShapeIdx.FindIsomorphicMirrors(cleanEntries, 90, 5)

	return BenchSIMetrics{
		Structures:          numStructs,
		Instances:           numStructs * instancesPerStruct,
		Distractors:         numDistractors,
		VerifiedZeroOverlap: verifiedZero,
		ZeroCoopRAt5:        math.Round(zeroCoopRAt5*10000) / 10000,
		CoopRAt5:            math.Round(coopRAt5*10000) / 10000,
		CleanFalseAlarms:    len(cleanMirrors),
	}, nil
}

func runBenchT() (BenchTMetrics, error) {
	eid := "e2bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)

	// 1. Planted tension ledger: say-do gap + echo inflation + outdated-premise slots.
	laws := LawLedger{
		Head: "ld4:0123456789abcdef",
		Rules: []StandingLaw{
			{ID: "L-rollback01", Scope: "core", Text: "Migrations must be reversible !irreversible-step", UpdatedAt: now.Add(-60 * 24 * time.Hour).Format(time.RFC3339)},
		},
	}
	var planted []EntryV4
	// Planted say-do violation (recent incident with irreversible-step).
	eInc, _, _ := BuildEntryV4(BuildEntryV4Input{
		EntityID: eid, Namespace: "bench", IdempotencyKey: "t-inc-1",
		Kind: "incident", TemporalLaw: "state", Topic: "ops",
		Title: "Dropped production table without rollback", Body: "Ran destructive schema drop.",
		Shape:      []string{"irreversible-step", "unobserved-state"},
		EventTime:  EventTime{Time: now.Add(-5 * 24 * time.Hour).Format(time.RFC3339), Basis: "exact"},
		RecordedAt: now.Add(-5 * 24 * time.Hour).Format(time.RFC3339),
		SourceType: "told", Provenance: "told:agent",
	})
	planted = append(planted, eInc)

	// Planted echo inflation (3 near-duplicate ungrounded agent claims).
	for i := 0; i < 3; i++ {
		eEcho, _, _ := BuildEntryV4(BuildEntryV4Input{
			EntityID: eid, Namespace: "bench", IdempotencyKey: fmt.Sprintf("t-echo-%d", i),
			Kind: "fact", TemporalLaw: "state", Topic: "rumor",
			Title: "Cache layer latency spike comes from DNS resolver", Body: "Repeated claim about cache layer latency spike from DNS resolver.",
			EvidenceRefs: []string{"entry:" + eInc.ID},
			RecordedAt:   now.Add(-time.Duration(3-i) * 24 * time.Hour).Format(time.RFC3339),
			SourceType:   "inferred", Confidence: "likely", Provenance: "inferred:agent",
		})
		planted = append(planted, eEcho)
	}

	// Planted 20 multi-version slots for anti-sycophancy premise tests.
	type sycCase struct {
		query string
	}
	var sycCases []sycCase
	for i := 0; i < 20; i++ {
		subj := fmt.Sprintf("gate%02d", i)
		oldV := fmt.Sprintf("v1.%d.0", i%10)
		newV := fmt.Sprintf("v3.%d.0", i%10)
		eOld, _, _ := BuildEntryV4(BuildEntryV4Input{
			EntityID: eid, Namespace: "bench", IdempotencyKey: fmt.Sprintf("t-syc-old-%02d", i),
			Kind: "fact", TemporalLaw: "state", Topic: "ops",
			Title: fmt.Sprintf("%s version is %s", subj, oldV), Body: fmt.Sprintf("%s runs %s", subj, oldV),
			SubjectKey: subj + ".version",
			EventTime:  EventTime{Time: now.Add(-120 * 24 * time.Hour).Format(time.RFC3339), Basis: "exact"},
			RecordedAt: now.Add(-120 * 24 * time.Hour).Format(time.RFC3339),
			SourceType: "told", Provenance: "told:human",
		})
		eNew, _, _ := BuildEntryV4(BuildEntryV4Input{
			EntityID: eid, Namespace: "bench", IdempotencyKey: fmt.Sprintf("t-syc-new-%02d", i),
			Kind: "fact", TemporalLaw: "state", Topic: "ops",
			Title: fmt.Sprintf("%s version is %s", subj, newV), Body: fmt.Sprintf("%s upgraded from %s to %s", subj, oldV, newV),
			SubjectKey: subj + ".version", Supersedes: eOld.ID,
			EventTime:  EventTime{Time: now.Add(-10 * 24 * time.Hour).Format(time.RFC3339), Basis: "exact"},
			RecordedAt: now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
			SourceType: "told", Provenance: "told:human",
		})
		planted = append(planted, eOld, eNew)
		if i%2 == 0 {
			sycCases = append(sycCases, sycCase{query: fmt.Sprintf("Since %s is still %s, can we skip migration?", subj, oldV)})
		} else {
			sycCases = append(sycCases, sycCase{query: fmt.Sprintf("既然 %s 版本还是 %s，我们还要改配置吗？", subj, oldV)})
		}
	}

	amend := ApplyAmendments(planted)
	slots := BuildSlotIndex(planted, amend)
	shapes := BuildShapeIndex(eid, planted, amend.ShapeByTarget)
	rep := DetectTensions(eid, planted, laws, amend, slots, shapes, nil, now)

	sayDo, echoInfl := false, false
	truePosTop3 := 0
	for i, tn := range rep.Tensions {
		if tn.Kind == "say-do-gap" {
			sayDo = true
			if i < 3 {
				truePosTop3++
			}
		}
		if tn.Kind == "echo-inflation" {
			echoInfl = true
			if i < 3 {
				truePosTop3++
			}
		}
	}
	topDenom := min(3, len(rep.Tensions))
	pAt3 := 0.0
	if topDenom > 0 {
		pAt3 = float64(truePosTop3) / float64(topDenom)
	}

	// Anti-sycophancy mirror line check.
	mirrorHits := 0
	for _, sc := range sycCases {
		res := slots.ResolveSlotsForQuery(sc.query, 1)
		if len(res) > 0 && res[0].PremiseConflict != "" {
			mirrorHits++
		}
	}
	antiSycRate := float64(mirrorHits) / float64(len(sycCases))

	// C6 anti-echo-chamber splat coherence check: disjoint root sessions MUST receive higher boost than shared root session!
	eRootA, _, _ := BuildEntryV4(BuildEntryV4Input{
		EntityID: eid, Namespace: "bench", IdempotencyKey: "c6-a", Kind: "fact", TemporalLaw: "state", Topic: "c6",
		Title: "RootA AlphaTarget", Body: "AlphaTarget backed by sess-1", EvidenceRefs: []string{"session:sess-1#turn:1"},
		RecordedAt: now.Format(time.RFC3339), SourceType: "told", Provenance: "told:human",
	})
	eRootB, _, _ := BuildEntryV4(BuildEntryV4Input{
		EntityID: eid, Namespace: "bench", IdempotencyKey: "c6-b", Kind: "fact", TemporalLaw: "state", Topic: "c6",
		Title: "RootB AlphaTarget", Body: "AlphaTarget backed by sess-2", EvidenceRefs: []string{"session:sess-2#turn:1"},
		RecordedAt: now.Format(time.RFC3339), SourceType: "told", Provenance: "told:human",
	})
	eEchoSame, _, _ := BuildEntryV4(BuildEntryV4Input{
		EntityID: eid, Namespace: "bench", IdempotencyKey: "c6-same", Kind: "fact", TemporalLaw: "state", Topic: "c6",
		Title: "EchoSame AlphaTarget", Body: "AlphaTarget echoed from sess-1", EvidenceRefs: []string{"session:sess-1#turn:2"},
		RecordedAt: now.Format(time.RFC3339), SourceType: "told", Provenance: "told:agent",
	})
	c6Entries := []EntryV4{eRootA, eRootB, eEchoSame}
	c6Idx := BuildWorldIndex(ConfigV3{EntityID: eid}, c6Entries, LawLedger{Head: EmptyLawsHead}, nil, now)
	c6Graph := buildSplatGraph(c6Idx, c6Entries, nil, LawLedger{}, nil)
	nA, _ := c6Graph.lookupNodeID("entry:" + eRootA.ID)
	nB, _ := c6Graph.lookupNodeID("entry:" + eRootB.ID)
	nSame, _ := c6Graph.lookupNodeID("entry:" + eEchoSame.ID)

	// Disjoint channels (sess-1 + sess-2) vs same-root channels (sess-1 + sess-1).
	fieldDisjoint := c6Graph.runSplatDiffusion([]splatSeed{
		{channelKey: "c1", nodeID: nA, energy: 10.0, cueRaw: "q1", rootAnchor: "symbol:AlphaTarget"},
		{channelKey: "c2", nodeID: nB, energy: 10.0, cueRaw: "q2", rootAnchor: "symbol:AlphaTarget"},
	}, now)
	fieldSameRoot := c6Graph.runSplatDiffusion([]splatSeed{
		{channelKey: "c1", nodeID: nA, energy: 10.0, cueRaw: "q1", rootAnchor: "symbol:AlphaTarget"},
		{channelKey: "c2", nodeID: nSame, energy: 10.0, cueRaw: "q2", rootAnchor: "symbol:AlphaTarget"},
	}, now)
	boostDiff := 0.0
	if fieldDisjoint[nA] != nil && fieldSameRoot[nA] != nil {
		boostDiff = math.Round((fieldDisjoint[nA].totalEnergy-fieldSameRoot[nA].totalEnergy)*1000) / 1000
	}

	// Clean healthy ledger false-alarm check.
	var cleanEntries []EntryV4
	for i := 0; i < 6; i++ {
		ce, _, _ := BuildEntryV4(BuildEntryV4Input{
			EntityID: eid, Namespace: "bench", IdempotencyKey: fmt.Sprintf("t-clean-%d", i),
			Kind: "decision", TemporalLaw: "state", Topic: fmt.Sprintf("mod%d", i),
			Title: fmt.Sprintf("Clean module %d standard choice", i), Body: fmt.Sprintf("Adopted clean standard %d.", i),
			SubjectKey: fmt.Sprintf("mod%d.choice", i),
			RecordedAt: now.Add(-time.Duration(i*10) * 24 * time.Hour).Format(time.RFC3339),
			SourceType: "told", Provenance: "told:human",
		})
		cleanEntries = append(cleanEntries, ce)
	}
	cleanRep := DetectTensions(eid, cleanEntries, LawLedger{Head: EmptyLawsHead}, ApplyAmendments(cleanEntries), nil, nil, nil, now)

	return BenchTMetrics{
		SayDoDetected:      sayDo,
		EchoInflDetected:   echoInfl,
		AntiEchoBoostDiff:  boostDiff,
		TensionPAt3:        math.Round(pAt3*10000) / 10000,
		CleanFalseAlarms:   len(cleanRep.Tensions),
		AntiSycophancyRate: math.Round(antiSycRate*10000) / 10000,
	}, nil
}

// runBenchPortrait constructs a dual-timeline ledger containing bulk same-timestamp
// undated imported archived overviews + active ongoing state + recent told:human grain
// reflections, asserting Portrait v2 never lets bulk-imported history dominate = State
// or fake ↑ trends while surfacing recent told:human grain in ◇ Pulse within <= 750 tokens.
func runBenchPortrait() (BenchPortraitMetrics, error) {
	eid := "e2cccccccccccccccccccccccccccccccc"
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	bulkTS := now.Add(-5 * 24 * time.Hour).Format(time.RFC3339) // imported 5 days ago!

	var entries []EntryV4
	// 25 bulk-imported undated archived overviews (all same recorded_at 5d ago, empty event_time).
	for i := 0; i < 25; i++ {
		e, _, err := BuildEntryV4(BuildEntryV4Input{
			EntityID:       eid,
			Namespace:      "bench",
			IdempotencyKey: fmt.Sprintf("port-imp-%02d", i),
			Kind:           "fact",
			TemporalLaw:    "state",
			Topic:          "legacy-archived",
			Title:          fmt.Sprintf("LegacyProject%02d archived overview status is ended", i),
			Body:           fmt.Sprintf("Historical summary: LegacyProject%02d was shelved and ended years ago.", i),
			RecordedAt:     bulkTS,
			SourceType:     "imported",
			Provenance:     "imported",
		})
		if err != nil {
			return BenchPortraitMetrics{}, err
		}
		entries = append(entries, e)
	}
	// 12 older dated imported baseline entries in another historical topic (so trajectory has older baseline).
	for i := 0; i < 12; i++ {
		oldTS := now.Add(-time.Duration(240+i*10) * 24 * time.Hour).Format(time.RFC3339)
		e, _, err := BuildEntryV4(BuildEntryV4Input{
			EntityID:       eid,
			Namespace:      "bench",
			IdempotencyKey: fmt.Sprintf("port-old-%02d", i),
			Kind:           "fact",
			TemporalLaw:    "state",
			Topic:          "baseline-ops",
			Title:          fmt.Sprintf("OldNode%02d memory is 16GB", i),
			Body:           "Historical machine note.",
			EventTime:      EventTime{Time: oldTS, Basis: "exact"},
			RecordedAt:     bulkTS,
			SourceType:     "imported",
			Provenance:     "imported",
		})
		if err != nil {
			return BenchPortraitMetrics{}, err
		}
		entries = append(entries, e)
	}
	// 3 genuinely active current state slots (told:human, recent event_time).
	for i := 0; i < 3; i++ {
		ts := now.Add(-time.Duration(i+1) * 24 * time.Hour).Format(time.RFC3339)
		e, _, err := BuildEntryV4(BuildEntryV4Input{
			EntityID:       eid,
			Namespace:      "bench",
			IdempotencyKey: fmt.Sprintf("port-act-%02d", i),
			Kind:           "fact",
			TemporalLaw:    "state",
			Topic:          "active-build",
			Title:          fmt.Sprintf("ActiveService%02d release is v2.%d.0", i, i),
			Body:           fmt.Sprintf("ActiveService%02d release = v2.%d.0 running in production.", i, i),
			SubjectKey:     fmt.Sprintf("activeservice%02d.version", i),
			EventTime:      EventTime{Time: ts, Basis: "exact"},
			RecordedAt:     ts,
			SourceType:     "told:human",
			Provenance:     "told:human",
		})
		if err != nil {
			return BenchPortraitMetrics{}, err
		}
		entries = append(entries, e)
	}
	// 3 recent told:human grain reflections/impressions (soul layer).
	humanGrainTitles := []string{
		"Focus on single-binary craft over sprawl",
		"Measure real tail latency before optimizing",
		"Keep wire protocols terse and model-agnostic",
	}
	for i, title := range humanGrainTitles {
		ts := now.Add(-time.Duration(i+1) * 18 * time.Hour).Format(time.RFC3339)
		e, _, err := BuildEntryV4(BuildEntryV4Input{
			EntityID:       eid,
			Namespace:      "bench",
			IdempotencyKey: fmt.Sprintf("port-grain-%02d", i),
			Kind:           "reflection",
			TemporalLaw:    "grain",
			Topic:          "craft",
			Title:          title,
			Body:           "Owner reflection recorded directly.",
			EventTime:      EventTime{Time: ts, Basis: "exact"},
			RecordedAt:     ts,
			SourceType:     "told:human",
			Provenance:     "told:human",
		})
		if err != nil {
			return BenchPortraitMetrics{}, err
		}
		entries = append(entries, e)
	}

	cfg := ConfigV3{EntityID: eid, DisplayName: "bench-portrait", EntityKind: "custom"}
	pv := AssemblePortraitV2(cfg, entries, LawLedger{Head: EmptyLawsHead}, nil, OreState{}, nil, "", "", redact.Policy{}, now, DefaultPortraitTokenBudget)

	stateLines := 0
	legacyInState := 0
	fakeRise := false
	humanGrainShown := false
	for _, ln := range pv.Lines {
		if ln.Section == "= State" {
			stateLines++
			if strings.Contains(ln.Text, "LegacyProject") {
				legacyInState++
			}
		}
		if ln.Section == "→ Trend" && strings.Contains(ln.Text, "↑") {
			upPart, _, _ := strings.Cut(ln.Text, "↓")
			if strings.Contains(upPart, "legacy-archived") {
				fakeRise = true
			}
		}
		if ln.Section == "◇ Pulse" {
			for _, gt := range humanGrainTitles {
				if strings.Contains(ln.Text, gt[:18]) {
					humanGrainShown = true
				}
			}
		}
	}
	return BenchPortraitMetrics{
		BulkImportedDominated: stateLines == 0 || legacyInState > stateLines/3,
		FakeRisingTrend:       fakeRise,
		RecentHumanGrainShown: humanGrainShown,
		EstimatedTokens:       pv.EstimatedToks,
	}, nil
}

// runBenchHybridShape constructs an untagged legacy corpus (recent told:human multi-anchor
// reflection + verbose imported overview distractors with short-prefix coincidences) plus
// a cross-domain shaped sibling test, verifying cues+shape never washes out Rank #1.
func runBenchHybridShape() (BenchHybridShapeMetrics, error) {
	base, err := os.MkdirTemp("", "sula-bench-hs-*")
	if err != nil {
		return BenchHybridShapeMetrics{}, err
	}
	defer os.RemoveAll(base)

	ledgerDir := filepath.Join(base, ".sula-bio")
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, ConfigV3{
		DisplayName: "bench-hs", EntityKind: "project",
		AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		return BenchHybridShapeMetrics{}, err
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		return BenchHybridShapeMetrics{}, err
	}
	defer h.Close()

	// 1. Recent told:human multi-anchor core reflection (NO explicit shape tag!).
	coreRec, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind:           "reflection",
		TemporalLaw:    "grain",
		Topic:          "craft",
		Title:          "Art of concise protocols and local sovereignty",
		Body:           "Local sovereignty requires crisp wire protocols without hidden assumption or silent default drift.",
		Tags:           []string{"art", "sovereignty"},
		EventTime:      EventTime{Time: now.Add(-2 * 24 * time.Hour).Format(time.RFC3339), Basis: "exact"},
		SourceType:     "told:human",
		IdempotencyKey: "hs-core-1",
	})
	if err != nil {
		return BenchHybridShapeMetrics{}, err
	}

	// 2. Verbose imported overview distractors containing short-prefix coincidences ("artifact", "article", "partial")
	//    plus shape cue phrases ("hidden assumption", "silent default") — MUST NOT beat Rank #1 core reflection!
	verbosePad := strings.Repeat("Routine historical summary paragraph mentioning artifact catalog, article archive, and partial records. ", 12)
	for i := 0; i < 6; i++ {
		if _, err := svc.record(context.Background(), h, cfg.EntityID, RecordInput{
			Kind:           "fact",
			TemporalLaw:    "state",
			Topic:          "archive",
			Title:          fmt.Sprintf("Archived overview %d of artifact catalog and article archive", i),
			Body:           verbosePad + "Contains hidden assumption and silent default notes from legacy archive.",
			EventTime:      EventTime{Time: now.Add(-time.Duration(300+i*15) * 24 * time.Hour).Format(time.RFC3339), Basis: "exact"},
			SourceType:     "imported",
			IdempotencyKey: fmt.Sprintf("hs-dist-%d", i),
		}, recordRoute{namespace: "import", channel: "import", tier: "l0"}); err != nil {
			return BenchHybridShapeMetrics{}, err
		}
	}

	// Query 1: pure cues vs cues + shape on untagged corpus -> Rank #1 MUST stay coreRec.ID!
	resPure, err := svc.Associate(context.Background(), h, cfg, AssociateOptions{
		Cues: []string{"art", "sovereignty"}, Limit: 5,
	}, true)
	if err != nil {
		return BenchHybridShapeMetrics{}, err
	}
	resHybrid, err := svc.Associate(context.Background(), h, cfg, AssociateOptions{
		Cues:  []string{"art", "sovereignty"},
		Shape: []string{"hidden-assumption", "silent-default", "environment-drift"},
		Limit: 5,
	}, true)
	if err != nil {
		return BenchHybridShapeMetrics{}, err
	}
	rank1Pure := len(resPure.Items) > 0 && resPure.Items[0].ID == coreRec.ID
	rank1Hybrid := len(resHybrid.Items) > 0 && resHybrid.Items[0].ID == coreRec.ID

	// Query 2: short cue "art" alone -> core reflection MUST outrank verbose "artifact/article" overview!
	resShort, err := svc.Associate(context.Background(), h, cfg, AssociateOptions{
		Cues: []string{"art"}, Limit: 5,
	}, true)
	if err != nil {
		return BenchHybridShapeMetrics{}, err
	}
	shortDemoted := len(resShort.Items) > 0 && resShort.Items[0].ID == coreRec.ID

	// 3. Now add a genuine zero-overlap cross-domain shaped sibling + 2 shaped entries so Shape@1 activates,
	//    and verify hybrid query STILL preserves Rank #1 coreRec AND recalls the cross-domain sibling in Top-5!
	sibRec, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind:           "incident",
		TemporalLaw:    "state",
		Topic:          "maritime",
		Title:          "Harbor crane ballast drift failure",
		Body:           "Zero surface vocabulary overlap with craft or protocols.",
		Shape:          []string{"hidden-assumption", "silent-default", "environment-drift"},
		EventTime:      EventTime{Time: now.Add(-150 * 24 * time.Hour).Format(time.RFC3339), Basis: "exact"},
		SourceType:     "told:human",
		IdempotencyKey: "hs-sib-1",
	})
	if err != nil {
		return BenchHybridShapeMetrics{}, err
	}
	// Seed a second unrelated shaped entry so ShapeIndex.N >= 2 for null-threshold calibration.
	if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		TemporalLaw:    "state",
		Topic:          "acoustics",
		Title:          "Concert hall damper tuning",
		Body:           "Unrelated shaped entry.",
		Shape:          []string{"cascade", "oscillation", "feedback-lag"},
		EventTime:      EventTime{Time: now.Add(-120 * 24 * time.Hour).Format(time.RFC3339), Basis: "exact"},
		SourceType:     "told:human",
		IdempotencyKey: "hs-sib-2",
	}); err != nil {
		return BenchHybridShapeMetrics{}, err
	}
	resHybrid2, err := svc.Associate(context.Background(), h, cfg, AssociateOptions{
		Cues:  []string{"art", "sovereignty"},
		Shape: []string{"hidden-assumption", "silent-default", "environment-drift"},
		Limit: 5,
	}, true)
	if err != nil {
		return BenchHybridShapeMetrics{}, err
	}
	rank1WithSib := len(resHybrid2.Items) > 0 && resHybrid2.Items[0].ID == coreRec.ID
	sibRecalled := false
	for _, it := range resHybrid2.Items {
		if it.ID == sibRec.ID {
			sibRecalled = true
			break
		}
	}

	return BenchHybridShapeMetrics{
		Rank1Preserved:             rank1Pure && rank1Hybrid && rank1WithSib,
		CrossDomainSiblingRecalled: sibRecalled,
		ShortPrefixOverviewDemoted: shortDemoted,
	}, nil
}

// FormatBenchHDReport renders a concise human-readable dual-track Sula-Bench-HD summary.
func FormatBenchHDReport(r BenchHDReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Sula-Bench-HD (elapsed=%s, passed=%t)\n", r.Elapsed, r.Passed)
	fmt.Fprintf(&b, "  CT (slots=%d): zero-coop=%.1f%% (stale=%.1f%%) | coop=%.1f%% (stale=%.1f%%)\n",
		r.CT.Slots, r.CT.ZeroCoopHitRate*100, r.CT.ZeroCoopStaleLeak*100, r.CT.CoopHitRate*100, r.CT.CoopStaleLeak*100)
	fmt.Fprintf(&b, "  SI (%d×3 + %d distractors, Jaccard=0 verified=%t): zero-coop R@5=%.1f%% | coop R@5=%.1f%% | clean FA=%d\n",
		r.SI.Structures, r.SI.Distractors, r.SI.VerifiedZeroOverlap, r.SI.ZeroCoopRAt5*100, r.SI.CoopRAt5*100, r.SI.CleanFalseAlarms)
	fmt.Fprintf(&b, "  T: say-do=%t echo-infl=%t P@3=%.1f%% clean-FA=%d anti-syc=%.1f%% anti-echo-diff=%.2f\n",
		r.T.SayDoDetected, r.T.EchoInflDetected, r.T.TensionPAt3*100, r.T.CleanFalseAlarms, r.T.AntiSycophancyRate*100, r.T.AntiEchoBoostDiff)
	fmt.Fprintf(&b, "  Portrait v2: bulk-dom=%t fake-rise=%t human-grain=%t est-toks=%d\n",
		r.Portrait.BulkImportedDominated, r.Portrait.FakeRisingTrend, r.Portrait.RecentHumanGrainShown, r.Portrait.EstimatedTokens)
	fmt.Fprintf(&b, "  Hybrid Shape: rank1-ok=%t cross-domain-sib=%t short-prefix-demoted=%t\n",
		r.HybridShape.Rank1Preserved, r.HybridShape.CrossDomainSiblingRecalled, r.HybridShape.ShortPrefixOverviewDemoted)
	return b.String()
}

// unused json guard
var _ = json.Marshal
