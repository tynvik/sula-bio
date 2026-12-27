package bio

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// Tension represents one deterministically detected contradiction, drift, or risk signal (Module C5).
type Tension struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"` // say-do-gap | slot-split | dormant-law | echo-inflation | amend-conflict | isomorphic-recurrence | aged-question
	Severity   float64  `json:"severity"`
	Summary    string   `json:"summary"`
	Refs       []string `json:"refs,omitempty"`
	Primitives []string `json:"primitives,omitempty"`
	Dismissed  bool     `json:"dismissed,omitempty"`
}

// AgedQuestion represents a long-open question (> 180d) whose anchors are active recently (30d).
type AgedQuestion struct {
	EntryID        string `json:"entry_id"`
	Title          string `json:"title"`
	AgeDays        int    `json:"age_days"`
	RecentMentions int    `json:"recent_mentions"`
}

// TensionReport bundles all deterministic tension signals, isomorphic mirrors,
// blindspot lifts, and aged open questions for Portrait v2 & audits.
type TensionReport struct {
	Tensions      []Tension       `json:"tensions,omitempty"`
	Mirrors       []ShapeMirror   `json:"mirrors,omitempty"`
	Blindspots    []BlindspotLift `json:"blindspots,omitempty"`
	AgedQuestions []AgedQuestion  `json:"aged_questions,omitempty"`
}

// DetectTensions executes all deterministic v1.1 C5 tension detectors with strict
// noise-suppression gates so clean ledgers emit <= 1 false alarm.
func DetectTensions(
	entityID string,
	entries []EntryV4,
	laws LawLedger,
	amend AmendOverlay,
	slots *SlotIndex,
	shapes *ShapeIndex,
	cat *SessionCatalog,
	now time.Time,
) TensionReport {
	return detectTensionsWithFold(entityID, FoldEntriesV4(entries), laws, amend, slots, shapes, cat, now)
}

func detectTensionsWithFold(
	entityID string,
	fold FoldResult,
	laws LawLedger,
	amend AmendOverlay,
	slots *SlotIndex,
	shapes *ShapeIndex,
	cat *SessionCatalog,
	now time.Time,
) TensionReport {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if shapes == nil {
		shapes = BuildShapeIndex(entityID, fold.Canonical, amend.ShapeByTarget)
	}
	if slots == nil {
		slots = BuildSlotIndex(fold.Canonical, amend)
	}

	var rep TensionReport
	var all []Tension

	addTension := func(t Tension) {
		if amend.VerdictByTarget[t.ID] == "false" {
			t.Dismissed = true
			return
		}
		if av := amend.AgentVerdictByTarget[t.ID]; av != "" && amend.VerdictByTarget[t.ID] == "" {
			t.Summary = fmt.Sprintf("%s [agent:%s?]", t.Summary, av)
		}
		all = append(all, t)
	}

	// 1. Say-Do Gap (言行背离): Avoid(laws/ethos) & Has(recent 30d event/decision/incident) != 0.
	// Noise suppression: requires >= 2 violating entries OR >= 1 incident.
	type avoidRule struct {
		ref   string
		label string
		avoid uint64
	}
	var avoidRules []avoidRule
	for _, r := range laws.Rules {
		sc := ParseLawAvoidShapes(r.Text)
		if asc, ok := amend.ShapeByTarget[r.ID]; ok {
			sc.Avoid |= asc.Avoid
		}
		if sc.Avoid != 0 {
			avoidRules = append(avoidRules, avoidRule{
				ref:   "law:" + r.ID,
				label: r.ID + " " + truncateRunes(r.Text, 36),
				avoid: sc.Avoid,
			})
		}
	}
	for _, e := range fold.ActiveEntries {
		if e.Erased || (e.Kind != "ethos" && e.Kind != "boundary") {
			continue
		}
		sc := shapes.Entries[e.ID]
		if sc.Avoid != 0 {
			avoidRules = append(avoidRules, avoidRule{
				ref:   "entry:" + e.ID,
				label: e.ID[:min(len(e.ID), 10)] + " " + truncateRunes(e.Title, 36),
				avoid: sc.Avoid,
			})
		}
	}
	cutoff30d := now.Add(-30 * 24 * time.Hour)
	for _, ar := range avoidRules {
		var hitIDs []string
		var hitBits uint64
		hasIncident := false
		for _, e := range fold.ActiveEntries {
			if e.Erased || e.Kind == "amend" {
				continue
			}
			if e.Kind != "event" && e.Kind != "decision" && e.Kind != "incident" {
				continue
			}
			ts := entryEffectiveTime(e)
			if !ts.IsZero() && ts.Before(cutoff30d) {
				continue
			}
			sc := shapes.Entries[e.ID]
			overlap := ar.avoid & sc.Has
			if overlap != 0 {
				hitIDs = append(hitIDs, e.ID[:min(len(e.ID), 10)])
				hitBits |= overlap
				if e.Kind == "incident" {
					hasIncident = true
				}
			}
		}
		if len(hitIDs) >= 2 || (hasIncident && len(hitIDs) >= 1) {
			prims := (ShapeCode{Has: hitBits}).HasSlugs()
			tid := "X-sd-" + digest([]byte(ar.ref + "|" + strings.Join(prims, ",")))[:6]
			addTension(Tension{
				ID:         tid,
				Kind:       "say-do-gap",
				Severity:   9.0 + float64(len(hitIDs)),
				Summary:    fmt.Sprintf("%s avoids %s; triggered in 30d by %s", ar.label, strings.Join(prims, "/"), strings.Join(hitIDs[:min(3, len(hitIDs))], ", ")),
				Refs:       append([]string{ar.ref}, hitIDs...),
				Primitives: prims,
			})
		}
	}

	// 2. Slot Split (槽位分裂): >= 2 unfolded conflicting active heads on a slot (implicit slot Conf >= 0.8).
	for _, sl := range slots.Slots {
		if !sl.Split || len(sl.SplitHeads) < 2 {
			continue
		}
		if sl.Implicit && sl.Conf < 0.80 {
			continue
		}
		tid := "X-ss-" + digest([]byte(sl.Key))[:6]
		shortHeads := make([]string, 0, min(3, len(sl.SplitHeads)))
		for _, id := range sl.SplitHeads[:min(3, len(sl.SplitHeads))] {
			shortHeads = append(shortHeads, id[:min(len(id), 10)])
		}
		addTension(Tension{
			ID:       tid,
			Kind:     "slot-split",
			Severity: 8.5,
			Summary:  fmt.Sprintf("slot %s has %d unfolded heads (%s)", sl.Key, len(sl.SplitHeads), strings.Join(shortHeads, " vs ")),
			Refs:     sl.SplitHeads,
		})
	}

	// 3. Echo Inflation (回声膨胀): >= 3 near-duplicate active claims with grounding ratio g < 0.34.
	// Note: citation-count "dormant-law" heuristic is intentionally excluded from default
	// Portrait v2 tensions (avoids Goodhart citation-gaming on silently-obeyed laws);
	// explicit offline audits may invoke DetectDormantLaws directly.
	var grounding map[string]float64
	type claimTok struct {
		e      *EntryV4
		tokens []string
	}
	claims := make([]claimTok, 0, len(fold.ActiveEntries))
	for i := range fold.ActiveEntries {
		e := &fold.ActiveEntries[i]
		if e.Erased || e.Kind == "amend" || e.Kind == "observation" {
			continue
		}
		toks := slotCardTokens(e.Title + " " + firstSummaryLine(e.Body))
		slices.Sort(toks)
		toks = slices.Compact(toks)
		if len(toks) < 2 {
			continue
		}
		claims = append(claims, claimTok{e: e, tokens: toks})
	}
	// Build inverted token posting index over claims for O(N) near-duplicate candidate generation.
	claimPostings := make(map[string][]int)
	for i, c := range claims {
		for _, tok := range c.tokens {
			claimPostings[tok] = append(claimPostings[tok], i)
		}
	}
	maxPostDF := max(32, len(claims)/4)
	usedEcho := make(map[string]bool)
	for i := 0; i < len(claims); i++ {
		if usedEcho[claims[i].e.ID] {
			continue
		}
		candSet := make(map[int]bool)
		for _, tok := range claims[i].tokens {
			plist := claimPostings[tok]
			if len(plist) > maxPostDF {
				continue
			}
			for _, j := range plist {
				if j > i && !usedEcho[claims[j].e.ID] {
					candSet[j] = true
				}
			}
		}
		if len(candSet) < 2 {
			continue
		}
		candIdx := make([]int, 0, len(candSet))
		for j := range candSet {
			candIdx = append(candIdx, j)
		}
		slices.Sort(candIdx)
		group := []claimTok{claims[i]}
		for _, j := range candIdx {
			if stringSetJaccard(claims[i].tokens, claims[j].tokens) >= 0.55 {
				group = append(group, claims[j])
			}
		}
		if len(group) >= 3 {
			if grounding == nil {
				_, _, grounding = ComputeEntryEvidenceRoots(fold.Canonical)
			}
			sumG := 0.0
			var refs []string
			for _, m := range group {
				usedEcho[m.e.ID] = true
				sumG += grounding[m.e.ID]
				refs = append(refs, m.e.ID)
			}
			avgG := sumG / float64(len(group))
			if avgG < 0.34 {
				tid := "X-ei-" + digest([]byte(group[0].e.ID))[:6]
				addTension(Tension{
					ID:       tid,
					Kind:     "echo-inflation",
					Severity: 7.5 + float64(len(group))*0.4,
					Summary:  fmt.Sprintf("%q repeated %dx with %.0f%% root grounding (echo != proof)", truncateRunes(group[0].e.Title, 28), len(group), avgG*100),
					Refs:     refs,
				})
			}
		}
	}

	// 5. Amend Conflicts (注释争议): conflicting agent amends.
	for _, ac := range amend.Conflicts {
		tid := "X-ac-" + digest([]byte(ac.Target + "|" + ac.Field))[:6]
		addTension(Tension{
			ID:       tid,
			Kind:     "amend-conflict",
			Severity: 6.5,
			Summary:  fmt.Sprintf("amend conflict %s.%s: %s (by %s)", ac.Target[:min(len(ac.Target), 12)], ac.Field, strings.Join(ac.Values, " vs "), strings.Join(ac.Actors, "/")),
			Refs:     ac.EntryIDs,
		})
	}

	// 6. Isomorphic Mirrors (↻ 换皮复发 & 跨时空回路) + Blindspot Fingerprint.
	rep.Mirrors = shapes.FindIsomorphicMirrors(fold.Canonical, 90, 3)
	rep.Blindspots = shapes.ComputeBlindspotFingerprint(fold.Canonical, 3)

	// 7. Aged Open Questions (陈年未决: open > 180d & active in last 30d).
	cutoff180d := now.Add(-180 * 24 * time.Hour)
	for _, e := range fold.ActiveEntries {
		if e.Erased || e.Kind != "question" {
			continue
		}
		ts := entryEffectiveTime(e)
		if ts.IsZero() || !ts.Before(cutoff180d) {
			continue
		}
		ageDays := int(now.Sub(ts).Hours() / 24.0)
		mentions := 0
		if cat != nil {
			qAnchors := ExtractEntryAnchors(e)
			seenS := map[int32]bool{}
			for _, a := range qAnchors {
				if strings.HasPrefix(a, "topic:") || strings.HasPrefix(a, "tag:") {
					continue
				}
				if _, val, ok := strings.Cut(a, ":"); ok && len(val) >= 3 {
					if pos, found := slices.BinarySearch(cat.Tokens, strings.ToLower(val)); found && pos < len(cat.Postings) {
						for _, sIdx := range cat.Postings[pos] {
							if int(sIdx) < len(cat.Sessions) && !seenS[sIdx] {
								if lt, err := parseFlexibleTime(cat.Sessions[sIdx].LastTS); err == nil && !lt.Before(cutoff30d) {
									seenS[sIdx] = true
									mentions++
								}
							}
						}
					}
				}
			}
		}
		if mentions > 0 || cat == nil {
			// When sessions exist, require recent 30d activity; without sessions, only keep if tagged/recent-entry referenced.
			if cat != nil && len(cat.Sessions) > 0 && mentions == 0 {
				continue
			}
			rep.AgedQuestions = append(rep.AgedQuestions, AgedQuestion{
				EntryID:        e.ID,
				Title:          e.Title,
				AgeDays:        ageDays,
				RecentMentions: mentions,
			})
		}
	}
	slices.SortFunc(rep.AgedQuestions, func(a, b AgedQuestion) int {
		if a.RecentMentions != b.RecentMentions {
			return b.RecentMentions - a.RecentMentions
		}
		if a.AgeDays != b.AgeDays {
			return b.AgeDays - a.AgeDays
		}
		return strings.Compare(a.EntryID, b.EntryID)
	})

	slices.SortFunc(all, func(a, b Tension) int {
		if a.Severity != b.Severity {
			if a.Severity > b.Severity {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	rep.Tensions = all
	return rep
}

// DetectDormantLaws is an explicit offline governance audit helper (excluded from
// default Portrait v2 tensions) that flags standing laws whose anchors appeared in
// >= 8 sessions over the past 60 days without any explicit `law:<id>` entry citation.
func DetectDormantLaws(entries []EntryV4, laws LawLedger, cat *SessionCatalog, now time.Time) []Tension {
	if cat == nil || len(cat.Sessions) < 8 || len(laws.Rules) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	fold := FoldEntriesV4(entries)
	citedLaws := make(map[string]bool)
	for _, e := range fold.Canonical {
		if e.Erased {
			continue
		}
		for _, ref := range e.EvidenceRefs {
			if lid, ok := strings.CutPrefix(ref, "law:"); ok {
				citedLaws[lid] = true
			}
		}
	}
	cutoff60d := now.Add(-60 * 24 * time.Hour)
	var out []Tension
	for _, r := range laws.Rules {
		if citedLaws[r.ID] {
			continue
		}
		lAnchors := ExtractLawAnchors(r)
		var tokens []string
		for _, a := range lAnchors {
			if strings.HasPrefix(a, "topic:") || strings.HasPrefix(a, "tag:") {
				continue
			}
			if _, val, ok := strings.Cut(a, ":"); ok && len(val) >= 3 {
				tokens = append(tokens, strings.ToLower(val))
			}
		}
		if len(tokens) == 0 {
			continue
		}
		recentSess := map[int32]bool{}
		for _, tok := range tokens {
			pos, ok := slices.BinarySearch(cat.Tokens, tok)
			if !ok || pos >= len(cat.Postings) {
				continue
			}
			for _, sIdx := range cat.Postings[pos] {
				if int(sIdx) >= len(cat.Sessions) {
					continue
				}
				if lt, err := parseFlexibleTime(cat.Sessions[sIdx].LastTS); err == nil && !lt.Before(cutoff60d) {
					recentSess[sIdx] = true
				}
			}
		}
		if len(recentSess) >= 8 {
			tid := "X-dl-" + digest([]byte(r.ID))[:6]
			out = append(out, Tension{
				ID:       tid,
				Kind:     "dormant-law",
				Severity: 7.0 + math.Log1p(float64(len(recentSess))),
				Summary:  fmt.Sprintf("%d sessions in 60d touched %s anchors, 0 citations (stale or ignored?)", len(recentSess), r.ID),
				Refs:     []string{"law:" + r.ID},
			})
		}
	}
	return out
}
