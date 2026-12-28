package bio

import (
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// TimeSource indicates which timestamp supplied RankTime for intent ranking.
type TimeSource string

const (
	TimeSourceEvent    TimeSource = "event_time"
	TimeSourceRecorded TimeSource = "recorded_at"
	TimeSourceNone     TimeSource = "none"
)

// RankFeatures holds deterministic per-candidate features computed from QueryPlan.
type RankFeatures struct {
	Eligible         bool
	ExactTier        int // 3=header/subject/tag exact, 2=body exact/path suffix, 1=lexical/concept, 0=none
	CurrentTier      int // For IntentCurrent: 3=unique named subject head, 2=explicit structured value state, 1=ordinary active mention, 0=other
	BaseBM25         float64
	L                float64
	Coverage         float64
	D                float64 // 1.0 when target matched in trusted header/subject/tags or structured value assertion
	IntentGain       float64
	FinalScore       float64
	TimeBasis        TimeSource
	RankTime         time.Time
	IsFuturePlanned  bool
	IsClockAnomalous bool
	MatchedGroups    []string
	MatchedTerms     []string
	ExactPhraseHit   bool
	StructuredVerHit bool
}

// EntryRankTime computes the effective ranking timestamp without modifying persisted EventTime.
// Uses EventTime when non-empty, parseable, and basis/precision != "unknown"; otherwise falls back
// to RecordedAt and records the source label.
func EntryRankTime(e EntryV4, asOf time.Time) (t time.Time, src TimeSource, futurePlanned bool, clockAnom bool) {
	return EntryRankTimeWithWall(e, asOf)
}

// EntryRankTimeWithWall separates real wall-clock future/clock-anomaly detection from
// snapshot-frozen asOf recency decay (R5). EventTime > wallNow is strictly future-planned
// (zero 10-minute grace); RecordedAt retains a 10-minute clock-skew tolerance.
func EntryRankTimeWithWall(e EntryV4, wallNow time.Time) (t time.Time, src TimeSource, futurePlanned bool, clockAnom bool) {
	if e.EventTime.Time != "" && e.EventTime.Precision != "unknown" && e.EventTime.Basis != "unknown" {
		if parsed, err := time.Parse(time.RFC3339Nano, e.EventTime.Time); err == nil {
			t = parsed.UTC()
			src = TimeSourceEvent
			if !wallNow.IsZero() && t.After(wallNow) {
				futurePlanned = true
			}
			return t, src, futurePlanned, false
		}
	}
	if e.RecordedAt != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, e.RecordedAt); err == nil {
			t = parsed.UTC()
			src = TimeSourceRecorded
			if !wallNow.IsZero() && t.After(wallNow.Add(10*time.Minute)) {
				clockAnom = true
			}
			return t, src, false, clockAnom
		}
	}
	return time.Time{}, TimeSourceNone, false, false
}

// SnapshotAsOf derives a deterministic reference timestamp for a query snapshot:
// prefers the newest non-future valid timestamp across entries (strictly <= now
// for EventTime so T+5m future planned events NEVER become SnapshotAsOf, R5),
// falling back to now when empty.
func SnapshotAsOf(entries []EntryV4, now time.Time) time.Time {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	recCap := now.Add(10 * time.Minute)
	var latest time.Time
	for _, e := range entries {
		if e.RecordedAt != "" {
			if rt, err := time.Parse(time.RFC3339Nano, e.RecordedAt); err == nil && !rt.After(recCap) && rt.After(latest) {
				latest = rt.UTC()
			}
		}
		if e.EventTime.Time != "" && e.EventTime.Precision != "unknown" && e.EventTime.Basis != "unknown" {
			if et, err := time.Parse(time.RFC3339Nano, e.EventTime.Time); err == nil && !et.After(now) && et.After(latest) {
				latest = et.UTC()
			}
		}
	}
	if !latest.IsZero() {
		return latest
	}
	return now
}

// ComputeRecencyR computes R = 0.65/(1 + newerDistinctTimes) + 0.35*exp(-ln2 * ageDays / halfLifeDays).
// Future planned items, anomalous clocks, or missing timestamps get R = 0.
func ComputeRecencyR(rankTime, asOf time.Time, newerDistinct int, halfLifeDays float64, futureOrAnom bool) float64 {
	if rankTime.IsZero() || futureOrAnom || halfLifeDays <= 0 {
		return 0
	}
	if asOf.IsZero() {
		asOf = rankTime
	}
	ageDays := asOf.Sub(rankTime).Hours() / 24.0
	if ageDays < 0 {
		ageDays = 0
	}
	rankTerm := 0.65 / float64(1+max(0, newerDistinct))
	decayTerm := 0.35 * math.Exp(-math.Ln2*ageDays/halfLifeDays)
	return min(1.0, max(0.0, rankTerm+decayTerm))
}

// ClausePassesAdmission checks whether a single residual clause satisfies the strict
// admission gate before any boost is applied:
//   - CJK / unspaced fragments: exact substring OR >=50% distinct core bigrams (and for
//     fragments >= 4 runes, at least 2 distinct core bigrams).
//   - Spaced / English clauses: exact word match or all tokens matched (word-boundary for ASCII).
func ClausePassesAdmission(c SearchClause, lowerCombined string, tokCounts map[string]int) (bool, []string) {
	if strings.TrimSpace(c.Raw) == "" {
		return true, nil
	}
	if c.IsCJK {
		if strings.Contains(lowerCombined, c.Raw) {
			return true, []string{c.Raw}
		}
		core := c.CoreTokens
		if len(core) == 0 {
			core = c.Tokens
		}
		var hits []string
		for _, tok := range core {
			if tokCounts[tok] > 0 || strings.Contains(lowerCombined, tok) {
				hits = append(hits, tok)
			}
		}
		needed := (len(core) + 1) / 2
		if utf8.RuneCountInString(c.Raw) >= 4 && needed < 2 {
			needed = 2
		}
		if len(core) == 1 {
			needed = 1
		}
		if len(hits) >= needed {
			return true, hits
		}
		return false, nil
	}
	// Spaced / English clause: strict word-boundary matching so short words never hit substrings.
	if !containsNonASCII(c.Raw) {
		if hasASCIIWord(lowerCombined, c.Raw) {
			return true, []string{c.Raw}
		}
		if tokCounts[c.Raw] > 0 {
			return true, []string{c.Raw}
		}
		// Multi-token joined identifier (e.g. foo-bar): require all sub-tokens.
		if len(c.Tokens) > 1 {
			var hits []string
			for _, tok := range c.Tokens {
				if tokCounts[tok] > 0 || hasASCIIWord(lowerCombined, tok) {
					hits = append(hits, tok)
				}
			}
			if len(hits) == len(c.Tokens) {
				return true, hits
			}
		}
		return false, nil
	}
	// Non-ASCII spaced script (e.g. Cyrillic/Arabic/Greek/accented Latin).
	if strings.Contains(lowerCombined, c.Raw) {
		return true, []string{c.Raw}
	}
	var hits []string
	for _, tok := range c.Tokens {
		if tokCounts[tok] > 0 {
			hits = append(hits, tok)
		}
	}
	if len(c.Tokens) > 0 && len(hits) == len(c.Tokens) {
		return true, hits
	}
	return false, nil
}

func clausePassesAdmissionLazy(c SearchClause, lowerCombined string, getToks func() map[string]int) (bool, []string) {
	if strings.TrimSpace(c.Raw) == "" {
		return true, nil
	}
	if c.IsCJK {
		if strings.Contains(lowerCombined, c.Raw) {
			return true, []string{c.Raw}
		}
		core := c.CoreTokens
		if len(core) == 0 {
			core = c.Tokens
		}
		var hits []string
		for _, tok := range core {
			if strings.Contains(lowerCombined, tok) {
				hits = append(hits, tok)
			}
		}
		needed := (len(core) + 1) / 2
		if utf8.RuneCountInString(c.Raw) >= 4 && needed < 2 {
			needed = 2
		}
		if len(core) == 1 {
			needed = 1
		}
		if len(hits) >= needed {
			return true, hits
		}
		return false, nil
	}
	if !containsNonASCII(c.Raw) {
		if hasASCIIWord(lowerCombined, c.Raw) {
			return true, []string{c.Raw}
		}
		if strings.Contains(lowerCombined, c.Raw) && getToks()[c.Raw] > 0 {
			return true, []string{c.Raw}
		}
		if len(c.Tokens) > 1 {
			var hits []string
			for _, tok := range c.Tokens {
				if hasASCIIWord(lowerCombined, tok) || (strings.Contains(lowerCombined, tok) && getToks()[tok] > 0) {
					hits = append(hits, tok)
				}
			}
			if len(hits) == len(c.Tokens) {
				return true, hits
			}
		}
		return false, nil
	}
	if strings.Contains(lowerCombined, c.Raw) {
		return true, []string{c.Raw}
	}
	for _, tok := range c.Tokens {
		if !strings.Contains(lowerCombined, tok) {
			return false, nil
		}
	}
	var hits []string
	tokCounts := getToks()
	for _, tok := range c.Tokens {
		if tokCounts[tok] > 0 {
			hits = append(hits, tok)
		}
	}
	if len(c.Tokens) > 0 && len(hits) == len(c.Tokens) {
		return true, hits
	}
	return false, nil
}

func residualListPassesAdmissionLazy(residuals []SearchClause, strictAllCJK bool, lowerCombined string, getToks func() map[string]int) (bool, int, []string) {
	if len(residuals) == 0 {
		return true, 0, nil
	}
	cjkTotal := 0
	enTotal := 0
	cjkPassed := 0
	enPassed := 0
	var matched []string
	for _, rc := range residuals {
		ok, terms := clausePassesAdmissionLazy(rc, lowerCombined, getToks)
		if rc.IsCJK {
			cjkTotal++
			if !ok {
				return false, 0, nil
			}
			cjkPassed++
			matched = append(matched, terms...)
		} else {
			enTotal++
			if ok {
				enPassed++
				matched = append(matched, terms...)
			}
		}
	}
	passedTotal := cjkPassed + enPassed
	if strictAllCJK || len(residuals) == 1 || cjkTotal == 0 {
		if enTotal > 0 {
			needEN := (enTotal + 1) / 2
			if enPassed < needEN {
				return false, 0, nil
			}
		}
		return passedTotal > 0, passedTotal, matched
	}
	return passedTotal*2 > len(residuals), passedTotal, matched
}

func termMatchesFieldLazy(term ConceptTerm, lowerText string, getToks func() map[string]int) float64 {
	if lowerText == "" {
		return 0
	}
	if term.IsASCIIWord {
		if hasASCIIWord(lowerText, term.Term) {
			if getToks != nil {
				if tf := getToks()[term.Term]; tf > 0 {
					return float64(tf)
				}
			}
			return 1.0
		}
		return 0
	}
	if strings.Contains(lowerText, term.Term) {
		cnt := strings.Count(lowerText, term.Term)
		if cnt < 1 {
			cnt = 1
		}
		return float64(cnt)
	}
	return 0
}
//   - When strictAllCJK is true (e.g. a single CJK residual fragment like "月球表面风速",
//     or any query combining a concept group/intent with a named residual target like
//     "月球表面风速的最新配置"), every CJK residual fragment MUST pass its bigram gate.
//   - When strictAllCJK is false (multi-clause plain keyword search like "tailscale 出口 策略"),
//     at least one clause must pass its own strict admission gate (partial coverage still scores
//     proportionally lower via C = coveredUnits / totalUnits).
// ResidualListPassesAdmission enforces the residual admission gate across residual fragments:
func ResidualListPassesAdmission(residuals []SearchClause, strictAllCJK bool, lowerCombined string, tokCounts map[string]int) (bool, int, []string) {
	if len(residuals) == 0 {
		return true, 0, nil
	}
	// R3: ALL independent CJK residual clauses MUST pass their bigram gate
	// (preventing multi-clause CJK queries from passing on one unrelated fragment).
	// When strictAllCJK is true (single residual, or combined with protected/concept/intent),
	// English clauses also require >= 50% pass; in plain mixed EN+CJK queries without intent
	// (e.g. "tailscale 出口 策略"), matching all CJK clauses + >= 50% overall clauses passes.
	cjkTotal := 0
	enTotal := 0
	cjkPassed := 0
	enPassed := 0
	var matched []string
	for _, rc := range residuals {
		ok, terms := ClausePassesAdmission(rc, lowerCombined, tokCounts)
		if rc.IsCJK {
			cjkTotal++
			if !ok {
				return false, 0, nil
			}
			cjkPassed++
			matched = append(matched, terms...)
		} else {
			enTotal++
			if ok {
				enPassed++
				matched = append(matched, terms...)
			}
		}
	}
	passedTotal := cjkPassed + enPassed
	if strictAllCJK || len(residuals) == 1 || cjkTotal == 0 {
		if enTotal > 0 {
			needEN := (enTotal + 1) / 2
			if enPassed < needEN {
				return false, 0, nil
			}
		}
		return passedTotal > 0, passedTotal, matched
	}
	// R3: Require strict majority (>50%) of residual clauses in mixed CJK+EN queries
	// so a 2-clause query like "部署 MissingIdent" requires BOTH clauses (never passing
	// on the short CJK alone), while 3-clause partial coverage ("tailscale 出口 策略" 2/3) ranks cleanly.
	return passedTotal*2 > len(residuals), passedTotal, matched
}

type scoredEntryDoc struct {
	entry              EntryV4
	trustedHeaderRaw   string // Title, SubjectKey, Tags, Concepts, ID (eligible for D=1 & ExactTier=3, R1/R3)
	trustedHeaderLower string
	headerRaw          string // trustedHeader + Topic + Anchors
	headerLower        string
	bodyRaw            string
	bodyLower          string
	combinedLower      string
	trustedHeaderToks  map[string]int
	headerTokens       map[string]int
	bodyTokens         map[string]int
	allTokens          map[string]int
	docLen             float64
	structVerHit       bool
	structVerTok       string
}

func prepScoredEntry(e EntryV4) scoredEntryDoc {
	tagStr := strings.Join(append(slices.Clone(e.Tags), e.Concepts...), " ")
	anchorStr := strings.Join(e.Anchors, " ")
	trustedHeaderRaw := strings.TrimSpace(strings.Join([]string{e.Title, e.SubjectKey, tagStr, e.ID}, " "))
	headerRaw := strings.TrimSpace(strings.Join([]string{trustedHeaderRaw, e.Topic, anchorStr}, " "))
	bodyRaw := searchText(e.Body)
	trustedHeaderLower := strings.ToLower(trustedHeaderRaw)
	headerLower := strings.ToLower(headerRaw)
	bodyLower := strings.ToLower(bodyRaw)
	combinedLower := headerLower + "\n" + bodyLower

	thToks := tokenizeText(trustedHeaderLower)
	hToks := tokenizeText(headerLower)
	bToks := tokenizeText(bodyLower)
	allToks := make(map[string]int, len(hToks)+len(bToks))
	totalLen := 0
	for k, v := range hToks {
		allToks[k] += v
		totalLen += v
	}
	for k, v := range bToks {
		allToks[k] += v
		totalLen += v
	}
	svHit, svTok := DetectStructuredVersionAssertion(e.Title, e.SubjectKey, e.Tags)
	return scoredEntryDoc{
		entry:              e,
		trustedHeaderRaw:   trustedHeaderRaw,
		trustedHeaderLower: trustedHeaderLower,
		headerRaw:          headerRaw,
		headerLower:        headerLower,
		bodyRaw:            bodyRaw,
		bodyLower:          bodyLower,
		combinedLower:      combinedLower,
		trustedHeaderToks:  thToks,
		headerTokens:       hToks,
		bodyTokens:         bToks,
		allTokens:          allToks,
		docLen:             float64(max(1, totalLen)),
		structVerHit:       svHit,
		structVerTok:       svTok,
	}
}

func termMatchesField(term ConceptTerm, lowerText string, toks map[string]int) float64 {
	if lowerText == "" {
		return 0
	}
	if term.IsASCIIWord {
		if hasASCIIWord(lowerText, term.Term) {
			if tf := toks[term.Term]; tf > 0 {
				return float64(tf)
			}
			return 1.0
		}
		return 0
	}
	if strings.Contains(lowerText, term.Term) {
		cnt := strings.Count(lowerText, term.Term)
		if cnt < 1 {
			cnt = 1
		}
		return float64(cnt)
	}
	return 0
}

// ScoreEntriesWithPlan evaluates all candidate entries against QueryPlan using the
// Astra §2.2 + Round 1.5 calibrated admission gate and layered intent scoring formula:
//
//	S = round4(100 * (0.34*L + 0.28*C + 0.14*D + I))
func ScoreEntriesWithPlan(
	plan QueryPlan,
	cands []EntryV4,
	fold FoldResult,
	asOf time.Time,
) []RankFeatures {
	return ScoreEntriesWithPlanAt(plan, cands, fold, asOf, asOf)
}

// ScoreEntriesWithPlanAt strictly separates real wallNow (for future-event rejection)
// from snapshot-frozen asOf (for deterministic recency decay across pages, R5).
func ScoreEntriesWithPlanAt(
	plan QueryPlan,
	cands []EntryV4,
	fold FoldResult,
	wallNow time.Time,
	asOf time.Time,
) []RankFeatures {
	if len(cands) == 0 || plan.EmptyAfterStrip {
		return make([]RankFeatures, len(cands))
	}
	prepped := prepScoredEntries(cands)
	return scoreEntriesWithPrepped(plan, prepped, fold, wallNow, asOf)
}

func prepScoredEntries(cands []EntryV4) []scoredEntryDoc {
	prepped := make([]scoredEntryDoc, len(cands))
	var misses []int
	scoredEntryMemMu.RLock()
	for i, e := range cands {
		if e.Seal != "" {
			if cached, ok := scoredEntryMem[e.Seal]; ok {
				prepped[i] = cached
				continue
			}
		}
		misses = append(misses, i)
	}
	scoredEntryMemMu.RUnlock()
	if len(misses) == 0 {
		return prepped
	}
	for _, i := range misses {
		prepped[i] = prepScoredEntry(cands[i])
	}
	scoredEntryMemMu.Lock()
	if len(scoredEntryMem)+len(misses) > 4096 {
		clear(scoredEntryMem)
	}
	for _, i := range misses {
		if cands[i].Seal != "" {
			scoredEntryMem[cands[i].Seal] = prepped[i]
		}
	}
	scoredEntryMemMu.Unlock()
	return prepped
}

func scoreEntriesWithPrepped(
	plan QueryPlan,
	prepped []scoredEntryDoc,
	fold FoldResult,
	wallNow time.Time,
	asOf time.Time,
) []RankFeatures {
	out := make([]RankFeatures, len(prepped))
	if len(prepped) == 0 || plan.EmptyAfterStrip {
		return out
	}

	// R4: Handle explicit handover progress list ("最近进展", "上一次做到哪", "recent progress")
	// whenever no specific named entity/protected target narrows the query, even if PROGRESS
	// was kept as a concept group, so real checkpoints without literal "进展" are recalled!
	if plan.HandoverProgress && len(plan.Protected) == 0 && len(plan.Residual) == 0 {
		cands := make([]EntryV4, len(prepped))
		for i := range prepped {
			cands[i] = prepped[i].entry
		}
		return scoreHandoverProgress(cands, fold, wallNow, asOf)
	}
	if !plan.HasContentTargets() {
		return out
	}

	// Count unique active non-contested subject_key heads (H=1 requires unique active head).
	subjectActiveCount := map[string]int{}
	for _, e := range fold.ActiveEntries {
		if e.EffectiveTemporalLaw() == "state" && e.SubjectKey != "" && !fold.ContestedSet[e.ID] {
			subjectActiveCount[e.SubjectKey]++
		}
	}

	var sumLen float64
	for i := range prepped {
		sumLen += prepped[i].docLen
	}
	avgLen := max(10.0, sumLen/float64(len(prepped)))
	nDocs := float64(len(prepped))

	// Collect all distinct tokens needed for IDF.
	df := map[string]int{}
	countDF := func(term string, isASCII bool) {
		if _, exists := df[term]; exists {
			return
		}
		d := 0
		for i := range prepped {
			if isASCII {
				if prepped[i].allTokens[term] > 0 || hasASCIIWord(prepped[i].combinedLower, term) {
					d++
				}
			} else if prepped[i].allTokens[term] > 0 || strings.Contains(prepped[i].combinedLower, term) {
				d++
			}
		}
		df[term] = d
	}
	for _, g := range plan.Groups {
		for _, ct := range g.Terms {
			countDF(ct.Term, ct.IsASCIIWord)
		}
	}
	for _, rc := range plan.Residual {
		for _, tok := range rc.Tokens {
			countDF(tok, !containsNonASCII(tok))
		}
	}
	for _, lit := range plan.Protected {
		countDF(lit.Lower, !containsNonASCII(lit.Lower))
	}
	idfOf := func(term string) float64 {
		d := float64(df[term])
		return math.Log(1.0 + (nDocs-d+0.5)/(d+0.5))
	}

	const k1 = 1.2
	const b = 0.5
	totalUnits := float64(max(1, plan.TotalContentUnits()))
	phraseMeaningful := utf8.RuneCountInString(plan.Raw.RawPhrase) >= 2
	hasVersionGroup := plan.HasGroup("VERSION")
	hasReleaseGroup := plan.HasGroup("RELEASE")

	// Pass 1: Strict admission gate & base lexical/concept/exact features.
	// wallNow is strictly separated from snapshot-frozen asOf (R5).
	for i := range prepped {
		pd := &prepped[i]
		e := pd.entry
		var rf RankFeatures
		rf.RankTime, rf.TimeBasis, rf.IsFuturePlanned, rf.IsClockAnomalous = EntryRankTimeWithWall(e, wallNow)

		// 1a. Protected literals: ALL protected literals MUST match (hard condition).
		protectedOK := true
		bestExactTier := 0
		var litBM25 float64
		var matchedTerms []string
		for _, lit := range plan.Protected {
			thMatch := MatchProtectedLiteral(lit, pd.trustedHeaderRaw, pd.trustedHeaderLower)
			bMatch := 0
			if thMatch == 0 {
				// Topic / auto-extracted anchors or body count as tier-2 body/extra match (R1).
				bMatch = MatchProtectedLiteral(lit, pd.headerRaw+"\n"+pd.bodyRaw, pd.combinedLower)
			}
			if thMatch == 0 && bMatch == 0 {
				protectedOK = false
				break
			}
			matchedTerms = append(matchedTerms, lit.Raw)
			if thMatch > 0 {
				tier := 3
				if tier > bestExactTier {
					bestExactTier = tier
				}
				rf.D = 1.0
				w := 4.5
				if thMatch == 2 {
					w = 5.5
				}
				tfNorm := (w * (k1 + 1.0)) / (w + k1*(1.0-b+b*(pd.docLen/avgLen)))
				litBM25 += tfNorm * max(1.0, idfOf(lit.Lower)) * 2.0
			} else {
				tier := 2
				if tier > bestExactTier {
					bestExactTier = tier
				}
				w := 1.5
				if bMatch == 2 {
					w = 2.0
				}
				tfNorm := (w * (k1 + 1.0)) / (w + k1*(1.0-b+b*(pd.docLen/avgLen)))
				litBM25 += tfNorm * max(1.0, idfOf(lit.Lower))
			}
		}
		if !protectedOK {
			continue
		}

		// 1b. Residual fragments: MUST pass strict admission BEFORE any boost — even when
		// protected literals also matched (e.g. "v1.0.1 月球表面风速" MUST reject unrelated hits, R3!).
		strictRes := len(plan.Protected) > 0 || len(plan.Groups) > 0 || plan.Intent != IntentNone || len(plan.Residual) == 1
		resOK, resPassed, resTerms := ResidualListPassesAdmission(plan.Residual, strictRes, pd.combinedLower, pd.allTokens)
		if !resOK {
			continue
		}
		matchedTerms = append(matchedTerms, resTerms...)
		var resBM25 float64
		for _, rc := range plan.Residual {
			if strings.Contains(pd.trustedHeaderLower, rc.Raw) {
				rf.D = 1.0
				resBM25 += 4.0 * 2.5
			} else if strings.Contains(pd.headerLower, rc.Raw) {
				resBM25 += 2.0 * 2.5
			} else if strings.Contains(pd.bodyLower, rc.Raw) {
				resBM25 += 1.0 * 2.5
			}
			for _, tok := range rc.Tokens {
				wTF := float64(pd.headerTokens[tok])*4.0 + float64(pd.bodyTokens[tok])*1.0
				if wTF > 0 {
					tfNorm := (wTF * (k1 + 1.0)) / (wTF + k1*(1.0-b+b*(pd.docLen/avgLen)))
					resBM25 += tfNorm * idfOf(tok)
				}
			}
		}

		// 1c. Concept groups: per-group max(weight * BM25) + Round 1.5 structured VERSION rule.
		// Track primary (non-neighbor) hit separately from best score so a rare neighbor term
		// never masks a real primary hit (R2).
		matchedGroupsCount := 0
		matchedPrimaryGroupsCount := 0
		var groupBM25 float64
		hasPrimaryNonNeighborGroupHit := false
		versionEvidencePresent := pd.structVerHit
		var matchedGroupIDs []string

		for _, g := range plan.Groups {
			bestGroupScore := 0.0
			bestGroupTerm := ""
			bestInTrustedHeader := false
			groupHasPrimary := false

			for _, ct := range g.Terms {
				thTF := termMatchesField(ct, pd.trustedHeaderLower, pd.trustedHeaderToks)
				hTF := termMatchesField(ct, pd.headerLower, pd.headerTokens)
				bTF := termMatchesField(ct, pd.bodyLower, pd.bodyTokens)
				if hTF <= 0 && bTF <= 0 {
					continue
				}
				if !ct.IsNeighbor {
					groupHasPrimary = true
				}
				wTF := hTF*4.0 + bTF*1.0
				tfNorm := (wTF * (k1 + 1.0)) / (wTF + k1*(1.0-b+b*(pd.docLen/avgLen)))
				sc := ct.Weight * tfNorm * max(0.75, idfOf(ct.Term))
				if sc > bestGroupScore {
					bestGroupScore = sc
					bestGroupTerm = ct.Term
					bestInTrustedHeader = thTF > 0
				}
			}

			// Round 1.5 Ruling: Structured VERSION header assertion (weight 0.90, D=1),
			// independent of whether the query contains RELEASE.
			if g.ID == "VERSION" && pd.structVerHit {
				wTF := 4.0
				tfNorm := (wTF * (k1 + 1.0)) / (wTF + k1*(1.0-b+b*(pd.docLen/avgLen)))
				structScore := 0.90 * tfNorm * max(1.4, idfOf("version"))
				if structScore >= bestGroupScore {
					bestGroupScore = structScore
					bestGroupTerm = pd.structVerTok
					bestInTrustedHeader = true
				}
				groupHasPrimary = true
				rf.StructuredVerHit = true
				rf.D = 1.0
			}

			if bestGroupScore > 0 {
				// Weak neighbor hit (weight 0.35) only counts if co-occurring with
				// another real evidence signal (never standalone).
				if !groupHasPrimary && len(plan.Protected) == 0 && len(plan.Residual) == 0 && !pd.structVerHit {
					continue
				}
				groupBM25 += bestGroupScore
				matchedGroupsCount++
				matchedGroupIDs = append(matchedGroupIDs, g.ID)
				if bestGroupTerm != "" {
					matchedTerms = append(matchedTerms, bestGroupTerm)
				}
				if bestInTrustedHeader {
					rf.D = 1.0
				}
				if groupHasPrimary {
					matchedPrimaryGroupsCount++
					hasPrimaryNonNeighborGroupHit = true
					if g.ID == "VERSION" {
						versionEvidencePresent = true
					}
				}
			}
		}

		// Astra §2.2 #4: "当前发布版本" (VERSION + RELEASE) REQUIRES VERSION evidence;
		// "原子发布" (RELEASE only without VERSION evidence) is rejected!
		if hasVersionGroup && hasReleaseGroup && !versionEvidencePresent {
			continue
		}
		// R1/R3: When a query specifies ANY concept group (with residual, with protected
		// literals like "v1.0.1 当前端口", or standalone), the requested primary concept group
		// MUST have real non-neighbor primary evidence!
		if len(plan.Groups) > 0 && (matchedGroupsCount == 0 || !hasPrimaryNonNeighborGroupHit) {
			continue
		}
		// Require at least 1 real content unit matched overall.
		coveredUnits := len(plan.Protected) + resPassed + matchedGroupsCount
		if coveredUnits == 0 {
			continue
		}
		_ = matchedPrimaryGroupsCount

		// Exact raw phrase boost ONLY for the real user phrase (never for expanded synonyms!).
		baseBM25 := litBM25 + resBM25 + groupBM25
		if phraseMeaningful && !plan.PureExact {
			if strings.Contains(pd.trustedHeaderLower, plan.Raw.RawPhrase) {
				rf.ExactPhraseHit = true
				rf.D = 1.0
				baseBM25 += 8.0
			} else if strings.Contains(pd.headerLower, plan.Raw.RawPhrase) {
				rf.ExactPhraseHit = true
				baseBM25 += 6.0
			} else if strings.Contains(pd.bodyLower, plan.Raw.RawPhrase) {
				rf.ExactPhraseHit = true
				baseBM25 += 4.0
			}
		}

		rf.Eligible = true
		rf.ExactTier = bestExactTier
		if rf.ExactTier == 0 {
			rf.ExactTier = 1
		}
		rf.BaseBM25 = baseBM25
		rf.L = baseBM25 / (baseBM25 + 10.0)
		rf.Coverage = min(1.0, float64(coveredUnits)/totalUnits)
		rf.MatchedGroups = matchedGroupIDs
		rf.MatchedTerms = unique(matchedTerms)

		// Determine IntentCurrent structural tier (R1):
		// Unified polarity, trust, metadata-draft, and effective-claim gate BEFORE
		// awarding CurrentTier >= 2 or IntentCurrent active boost (blocks lexical bypass
		// like title="Version v9.0.0 released", tags=["draft"] or body-only planned versions!).
		isEffectiveActiveState := e.EffectiveTemporalLaw() == "state" &&
			!fold.SupersededSet[e.ID] && !fold.ContestedSet[e.ID] &&
			e.Kind != "observation" && !rf.IsFuturePlanned && !rf.IsClockAnomalous &&
			isTrustedEntry(e) && !entryHasNegOrPlanOrDraft(e)

		if plan.Intent == IntentCurrent && isEffectiveActiveState {
			isUniqueSubjectHead := e.SubjectKey != "" &&
				subjectActiveCount[e.SubjectKey] == 1 &&
				subjectMatchesPlan(e.SubjectKey, plan) &&
				entrySatisfiesCurrentValueType(e, plan, rf)
			if isUniqueSubjectHead {
				rf.CurrentTier = 3
			} else if rf.StructuredVerHit || (rf.D >= 1.0 && entryMakesExplicitCurrentClaim(e, plan, rf)) {
				rf.CurrentTier = 2
			} else {
				rf.CurrentTier = 1
			}
		}
		out[i] = rf
	}

	// Pass 2: Precompute sorted distinct timestamps per tier once (O(n log n), R5) preserving
	// full nanosecond precision so same-second rollbacks preserve deterministic rank order.
	distinctTimesByTier := map[int][]int64{}
	seenTierTime := map[int]map[int64]bool{}
	for i := range out {
		if !out[i].Eligible || out[i].RankTime.IsZero() || out[i].IsFuturePlanned || out[i].IsClockAnomalous {
			continue
		}
		tier := out[i].CurrentTier
		tNano := out[i].RankTime.UnixNano()
		if seenTierTime[tier] == nil {
			seenTierTime[tier] = map[int64]bool{}
		}
		if !seenTierTime[tier][tNano] {
			seenTierTime[tier][tNano] = true
			distinctTimesByTier[tier] = append(distinctTimesByTier[tier], tNano)
		}
	}
	for tier := range distinctTimesByTier {
		slices.Sort(distinctTimesByTier[tier])
	}

	for i := range out {
		if !out[i].Eligible {
			continue
		}
		rf := &out[i]
		e := prepped[i].entry

		newerCount := 0
		if !rf.RankTime.IsZero() && !rf.IsFuturePlanned && !rf.IsClockAnomalous {
			sorted := distinctTimesByTier[rf.CurrentTier]
			myNano := rf.RankTime.UnixNano()
			idx := sort.Search(len(sorted), func(j int) bool { return sorted[j] > myNano })
			newerCount = len(sorted) - idx
		}

		// Compute single-row IntentGain I (Astra §2.2 #5, R1 unified polarity/draft gate).
		var I float64
		isActiveState := e.EffectiveTemporalLaw() == "state" &&
			!fold.SupersededSet[e.ID] && !fold.ContestedSet[e.ID] &&
			e.Kind != "observation" && !rf.IsFuturePlanned && !rf.IsClockAnomalous &&
			isTrustedEntry(e) && !entryHasNegOrPlanOrDraft(e)

		switch plan.Intent {
		case IntentCurrent:
			var A, H, R float64
			if isActiveState {
				A = 1.0
			}
			if rf.CurrentTier == 3 {
				H = 1.0
			}
			R = ComputeRecencyR(rf.RankTime, asOf, newerCount, 30.0, rf.IsFuturePlanned || rf.IsClockAnomalous)
			I = 0.10*A + 0.16*H + 0.28*R

		case IntentWhy:
			var Kwhy, hasEv, relGrain float64
			if e.Kind == "decision" || e.Kind == "boundary" {
				Kwhy = 1.0
			}
			if len(e.EvidenceRefs) > 0 {
				hasEv = 1.0
			}
			if e.EffectiveTemporalLaw() == "grain" {
				relGrain = 1.0
			}
			I = 0.20*Kwhy + 0.06*hasEv + 0.04*relGrain

		case IntentIncident:
			var Kerr, hasErrFixRef, R float64
			if e.Kind == "incident" || e.Kind == "resolution" || e.Kind == "correction" {
				Kerr = 1.0
			}
			if entryHasErrorOrFixSignal(e) {
				hasErrFixRef = 1.0
			}
			R = ComputeRecencyR(rf.RankTime, asOf, newerCount, 30.0, rf.IsFuturePlanned || rf.IsClockAnomalous)
			I = 0.20*Kerr + 0.08*hasErrFixRef + 0.04*R

		case IntentRecent:
			var Kprog, R float64
			if isProgressHandoverEntry(e) {
				Kprog = 1.0
			}
			R = ComputeRecencyR(rf.RankTime, asOf, newerCount, 7.0, rf.IsFuturePlanned || rf.IsClockAnomalous)
			I = 0.12*Kprog + 0.30*R

		default:
			I = 0
		}

		// Secondary recent tie-signal when combined with Why/Incident (bounded small).
		if plan.SecondaryRecent && (plan.Intent == IntentWhy || plan.Intent == IntentIncident) {
			rSec := ComputeRecencyR(rf.RankTime, asOf, newerCount, 14.0, rf.IsFuturePlanned || rf.IsClockAnomalous)
			I += 0.03 * rSec
		}

		// Active boost parity for non-intent queries (superseded gets slight discount when explicitly included).
		activeMul := 1.0
		if fold.SupersededSet[e.ID] {
			activeMul = 0.78
		} else if fold.ContestedSet[e.ID] {
			activeMul = 0.85
		} else if e.Kind == "observation" {
			activeMul = 0.80
		}

		rf.IntentGain = I
		rawS := 100.0 * (0.34*rf.L + 0.28*rf.Coverage + 0.14*rf.D + I) * activeMul
		rf.FinalScore = math.Round(rawS*10000) / 10000
	}
	return out
}

func isTrustedEntry(e EntryV4) bool {
	if e.SourceType == "inferred" || e.SourceType == "signal" {
		return false
	}
	if strings.HasPrefix(e.Provenance, "inferred:") || strings.HasPrefix(e.Provenance, "signal:") {
		return false
	}
	return true
}

func isProgressHandoverEntry(e EntryV4) bool {
	switch e.Kind {
	case "event", "decision", "milestone", "checkpoint", "resolution", "correction":
		return true
	}
	for _, tg := range e.Tags {
		low := strings.ToLower(strings.TrimSpace(tg))
		if low == "checkpoint" || low == "progress" || low == "handover" || low == "milestone" {
			return true
		}
	}
	return false
}

func scoreHandoverProgress(cands []EntryV4, fold FoldResult, wallNow, asOf time.Time) []RankFeatures {
	out := make([]RankFeatures, len(cands))
	var times []int64
	seenTime := map[int64]bool{}
	for i, e := range cands {
		if e.Kind == "observation" || fold.SupersededSet[e.ID] || !isTrustedEntry(e) || entryHasNegOrPlanOrDraft(e) {
			continue
		}
		// R4: Handover progress ("最近进展", "上次做到哪") returns ONLY real recent event,
		// progress decision, checkpoint, milestone, resolution, or correction (NEVER unrelated static fact!).
		if !isProgressHandoverEntry(e) {
			continue
		}
		rt, src, fut, anom := EntryRankTimeWithWall(e, wallNow)
		if rt.IsZero() || fut || anom {
			continue
		}
		out[i] = RankFeatures{
			Eligible:  true,
			ExactTier: 1,
			L:         0.5,
			Coverage:  1.0,
			TimeBasis: src,
			RankTime:  rt,
		}
		tNano := rt.UnixNano()
		if !seenTime[tNano] {
			seenTime[tNano] = true
			times = append(times, tNano)
		}
	}
	slices.Sort(times)
	for i := range out {
		if !out[i].Eligible {
			continue
		}
		myNano := out[i].RankTime.UnixNano()
		idx := sort.Search(len(times), func(j int) bool { return times[j] > myNano })
		newer := len(times) - idx
		R := ComputeRecencyR(out[i].RankTime, asOf, newer, 7.0, false)
		out[i].IntentGain = 0.12 + 0.30*R
		out[i].FinalScore = math.Round(100.0*(0.34*out[i].L+0.28*out[i].Coverage+out[i].IntentGain)*10000) / 10000
	}
	return out
}

func splitSubjectSegments(subjectKey string) []string {
	low := strings.ToLower(strings.TrimSpace(subjectKey))
	if low == "" {
		return nil
	}
	return strings.FieldsFunc(low, func(r rune) bool {
		return r == '.' || r == '_' || r == ':' || r == '/' || r == '-'
	})
}

func subjectHasSegment(segs []string, want string) bool {
	for _, s := range segs {
		if s == want {
			return true
		}
	}
	return false
}

// subjectMatchesPlan verifies subject_key against the query plan using exact
// segment-boundary matching (R1: "port" matches "atlas.port", NEVER "transport"/"support").
// When the plan specifies both residual entity targets and concept groups, requires
// the subject_key to match a target concept segment (not merely the entity name).
func subjectMatchesPlan(subjectKey string, plan QueryPlan) bool {
	segs := splitSubjectSegments(subjectKey)
	if len(segs) == 0 {
		return false
	}
	low := strings.ToLower(subjectKey)
	conceptMatched := false
	for _, g := range plan.Groups {
		for _, ct := range g.Terms {
			if ct.IsNeighbor {
				continue
			}
			if ct.IsASCIIWord {
				if subjectHasSegment(segs, ct.Term) {
					conceptMatched = true
					break
				}
			} else if strings.Contains(low, ct.Term) {
				conceptMatched = true
				break
			}
		}
		if conceptMatched {
			break
		}
		if (g.ID == "VERSION" || g.ID == "RELEASE") && (subjectHasSegment(segs, "release") || subjectHasSegment(segs, "version")) {
			conceptMatched = true
			break
		}
		if g.ID == "PORT" && (subjectHasSegment(segs, "port") || subjectHasSegment(segs, "ports") || subjectHasSegment(segs, "listen")) {
			conceptMatched = true
			break
		}
		if g.ID == "CONFIG" && (subjectHasSegment(segs, "config") || subjectHasSegment(segs, "configuration") || subjectHasSegment(segs, "setting") || subjectHasSegment(segs, "settings")) {
			conceptMatched = true
			break
		}
		if g.ID == "PATH" && (subjectHasSegment(segs, "path") || subjectHasSegment(segs, "paths")) {
			conceptMatched = true
			break
		}
	}
	if len(plan.Groups) > 0 {
		return conceptMatched
	}
	for _, lit := range plan.Protected {
		if subjectHasSegment(segs, lit.Lower) || strings.Contains(low, lit.Lower) {
			return true
		}
	}
	for _, rc := range plan.Residual {
		if !containsNonASCII(rc.Raw) {
			if subjectHasSegment(segs, rc.Raw) {
				return true
			}
		} else if strings.Contains(low, rc.Raw) {
			return true
		}
	}
	return false
}

func entrySatisfiesCurrentValueType(e EntryV4, plan QueryPlan, rf RankFeatures) bool {
	if entryHasNegOrPlanOrDraft(e) {
		return false
	}
	// R1: Validate ALL applicable value-type constraints (do NOT early-return after PORT
	// when a combined query asks for BOTH PORT and VERSION!).
	if plan.HasGroup("PORT") && !hasPortValueInText(strings.ToLower(e.Title+" "+searchText(e.Body))) {
		return false
	}
	if plan.HasGroup("VERSION") && !rf.StructuredVerHit {
		// R1: Separate "merely contains a version token" (e.g. "Version v9.0.0 audit" or
		// "Version audit. v9.0.0 planned" + tag) from "asserts current effective version state":
		// CurrentTier=3 for VERSION requires an affirmative structured version lifecycle assertion!
		return false
	}
	return true
}

func entryMakesExplicitCurrentClaim(e EntryV4, plan QueryPlan, rf RankFeatures) bool {
	if !isTrustedEntry(e) || entryHasNegOrPlanOrDraft(e) {
		return false
	}
	lowTitle := strings.ToLower(e.Title)
	if subjectMatchesPlan(e.SubjectKey, plan) && entrySatisfiesCurrentValueType(e, plan, rf) {
		return true
	}
	if plan.HasGroup("PORT") && hasPortValueInText(lowTitle) {
		return true
	}
	if plan.HasGroup("PATH") && (strings.Contains(lowTitle, "/") || strings.Contains(lowTitle, `\`)) {
		return true
	}
	if plan.HasGroup("CONFIG") && (hasASCIIWord(lowTitle, "config") || hasASCIIWord(lowTitle, "setting") || strings.Contains(e.Title, "配置") || strings.Contains(e.Title, "设置")) {
		return true
	}
	if plan.HasGroup("LAW") && (e.Kind == "boundary" || hasASCIIWord(lowTitle, "rule") || hasASCIIWord(lowTitle, "law") || strings.Contains(e.Title, "规则") || strings.Contains(e.Title, "铁律")) {
		return true
	}
	return false
}

// hasPortValueInText detects realistic TCP/UDP port numbers (1..65535) while rejecting
// standalone 4-digit calendar years (1900..2099) unless explicitly prefixed by ':' or "port" (R1).
func hasPortValueInText(lower string) bool {
	n := len(lower)
	for i := 0; i < n; {
		if lower[i] < '0' || lower[i] > '9' {
			i++
			continue
		}
		start := i
		for i < n && lower[i] >= '0' && lower[i] <= '9' {
			i++
		}
		end := i
		// Reject digits embedded inside dotted versions/IPs/dates (e.g. 2026-12-11, 10.0.0.1).
		if start > 0 && (lower[start-1] == '.' || lower[start-1] == '-') {
			continue
		}
		if end < n && (lower[end] == '.' || lower[end] == '-') {
			continue
		}
		digits := lower[start:end]
		if len(digits) < 2 || len(digits) > 5 {
			continue
		}
		val, err := strconv.Atoi(digits)
		if err != nil || val < 1 || val > 65535 {
			continue
		}
		// Exclude bare 4-digit calendar years (1900..2099) unless explicitly preceded by ':' or "port".
		if val >= 1900 && val <= 2099 {
			hasExplicitPortPrefix := false
			if start > 0 && lower[start-1] == ':' {
				hasExplicitPortPrefix = true
			} else {
				prefix := strings.TrimRight(lower[:start], " =:")
				if strings.HasSuffix(prefix, "port") || strings.HasSuffix(prefix, "端口") || strings.HasSuffix(prefix, "监听") {
					hasExplicitPortPrefix = true
				}
			}
			if !hasExplicitPortPrefix {
				continue
			}
		}
		return true
	}
	return false
}

func entryHasErrorOrFixSignal(e EntryV4) bool {
	if len(e.EvidenceRefs) > 0 {
		return true
	}
	if errCodePattern.MatchString(e.Title) || errnoPattern.MatchString(e.Title) ||
		errCodePattern.MatchString(e.Body) || errnoPattern.MatchString(e.Body) {
		return true
	}
	low := strings.ToLower(e.Title)
	return hasASCIIWord(low, "fix") || hasASCIIWord(low, "fixed") || hasASCIIWord(low, "resolved") ||
		strings.Contains(e.Title, "修复") || strings.Contains(e.Title, "解决")
}

// CompareRecallHits is the unified deterministic comparator used by both single-entity
// RecallV3Cached and cross-entity MCP wildcard recall (router.go:recallAll).
func CompareRecallHits(a, b RecallHit, query, axis string) int {
	var plan QueryPlan
	if strings.TrimSpace(query) != "" {
		plan = BuildQueryPlan(query, nil)
	}
	return CompareRecallHitsWithPlan(a, b, plan, axis)
}

// CompareRecallHitsWithPlan avoids rebuilding QueryPlan inside sort callbacks (R5),
// preserves nanosecond timestamp precision for same-second rollbacks, and enforces
// deterministic ordering between known and missing timestamps.
func CompareRecallHitsWithPlan(a, b RecallHit, plan QueryPlan, axis string) int {
	hasQuery := strings.TrimSpace(plan.RawText) != ""
	if hasQuery {
		// 1. Exact literal queries: exact header/body tier first, then score.
		if plan.PureExact && a.ExactTier != b.ExactTier {
			if a.ExactTier > b.ExactTier {
				return -1
			}
			return 1
		}
		// 2. IntentCurrent: deterministic structural tiering first, then full-precision
		// rankTime desc within equal-evidence claims (NEVER semver numeric comparison!), then S desc.
		if plan.Intent == IntentCurrent {
			if a.CurrentTier != b.CurrentTier {
				if a.CurrentTier > b.CurrentTier {
					return -1
				}
				return 1
			}
			if a.CurrentTier >= 2 && b.CurrentTier >= 2 {
				ta, _, _, _ := EntryRankTime(a.EntryV3, time.Time{})
				tb, _, _, _ := EntryRankTime(b.EntryV3, time.Time{})
				if ta.IsZero() != tb.IsZero() {
					if ta.IsZero() {
						return 1 // Known timestamp deterministically precedes missing timestamp (R5).
					}
					return -1
				}
				if !ta.IsZero() && !tb.IsZero() {
					if n := tb.Compare(ta); n != 0 {
						return n
					}
				}
			}
		}
		if a.Score != b.Score {
			if a.Score > b.Score {
				return -1
			}
			return 1
		}
	}
	if n := CompareEntries(a.EntryV3, b.EntryV3, axis); n != 0 {
		return n
	}
	if a.EntityHandle != b.EntityHandle {
		return strings.Compare(a.EntityHandle, b.EntityHandle)
	}
	if a.ID != b.ID {
		return strings.Compare(a.ID, b.ID)
	}
	return strings.Compare(a.Seal, b.Seal)
}

// MatchQueryPlanText evaluates whether a short text (such as a standing law) satisfies
// QueryPlan's strict admission gate and returns its calibrated score (0 if rejected).
func MatchQueryPlanText(plan QueryPlan, text string) float64 {
	if plan.EmptyAfterStrip || !plan.HasContentTargets() || strings.TrimSpace(text) == "" {
		return 0
	}
	synth := EntryV4{
		ID:          "k-law-synth",
		Kind:        "boundary",
		TemporalLaw: "state",
		Title:       text,
	}
	fold := FoldResult{ActiveEntries: []EntryV4{synth}}
	rfs := ScoreEntriesWithPlan(plan, []EntryV4{synth}, fold, time.Time{})
	if len(rfs) == 0 || !rfs[0].Eligible {
		return 0
	}
	// For law-via-recall on multi-unit queries, require full coverage unless exact phrase hit.
	if plan.TotalContentUnits() > 1 && rfs[0].Coverage < 0.99 && !rfs[0].ExactPhraseHit {
		return 0
	}
	return rfs[0].FinalScore
}

// SessionDocPassesPlan enforces the same protected-literal, residual-bigram, and
// concept-group admission gate on session turns so unrelated negative queries never
// leak noisy session_hints or session_hits.
func SessionDocPassesPlan(plan QueryPlan, d SearchDocument) (bool, []string) {
	ok, _, terms, _, _ := scoreSessionDocWithPlan(plan, d)
	return ok, terms
}

// ScoreSessionDocsWithPlan scores session turns using QueryPlan cross-lingual concept
// groups, structured VERSION assertions, protected literals, and strict residual gates (R4).
func ScoreSessionDocsWithPlan(plan QueryPlan, docs []SearchDocument) []SearchMatch {
	out := make([]SearchMatch, len(docs))
	if plan.EmptyAfterStrip || !plan.HasContentTargets() {
		return out
	}
	for i, d := range docs {
		ok, score, terms, structuredVer, satisfiesVal := scoreSessionDocWithPlan(plan, d)
		if !ok || score <= 0 {
			continue
		}
		out[i] = SearchMatch{
			Score:              math.Round(score*10000) / 10000,
			MatchedTerms:       terms,
			StructuredVerHit:   structuredVer,
			SatisfiesValueType: satisfiesVal,
		}
	}
	return out
}

func scoreSessionDocWithPlan(plan QueryPlan, d SearchDocument) (bool, float64, []string, bool, bool) {
	if plan.EmptyAfterStrip || !plan.HasContentTargets() {
		return false, 0, nil, false, false
	}
	headerRaw := strings.TrimSpace(strings.Join([]string{d.Title, d.Topic, d.Tags, d.Summary}, "\n"))
	bodyRaw := strings.TrimSpace(d.Body)
	rawAll := strings.TrimSpace(headerRaw + "\n" + bodyRaw)
	lowAll := strings.ToLower(rawAll)
	if lowAll == "" {
		return false, 0, nil, false, false
	}
	lowHeader := strings.ToLower(headerRaw)
	var matched []string
	var score float64

	// 1. All protected literals must match (hard condition).
	for _, lit := range plan.Protected {
		hm := MatchProtectedLiteral(lit, headerRaw, lowHeader)
		bm := 0
		if hm == 0 {
			bm = MatchProtectedLiteral(lit, rawAll, lowAll)
		}
		if hm == 0 && bm == 0 {
			return false, 0, nil, false, false
		}
		matched = append(matched, lit.Raw)
		if hm > 0 {
			score += 18.0
		} else {
			score += 10.0
		}
	}

	// 2. Residual clauses: ALWAYS enforce strict residual admission (even when protected
	// literals also matched, so "v1.0.1 月球表面风速" rejects unrelated turns, R3!).
	// Lazily tokenize lowAll ONLY on the rare turn where an ASCII word/sub-token match needs TF.
	var toks map[string]int
	getToks := func() map[string]int {
		if toks == nil {
			toks = tokenizeText(lowAll)
		}
		return toks
	}
	if len(plan.Residual) > 0 {
		strictRes := len(plan.Protected) > 0 || len(plan.Groups) > 0 || plan.Intent != IntentNone || len(plan.Residual) == 1
		ok, passed, resTerms := residualListPassesAdmissionLazy(plan.Residual, strictRes, lowAll, getToks)
		if !ok {
			return false, 0, nil, false, false
		}
		matched = append(matched, resTerms...)
		score += float64(passed) * 8.0
		for _, rc := range plan.Residual {
			if strings.Contains(lowHeader, rc.Raw) {
				score += 6.0
			} else if strings.Contains(lowAll, rc.Raw) {
				score += 3.0
			}
		}
	}

	// 3. Concept groups + structured VERSION assertion (works across English/Chinese turns, R4/S1-6!).
	structuredVerHit := false
	satisfiesVal := false
	if len(plan.Groups) > 0 {
		matchedNonNeighbor := false
		hasVersionHit := false
		for _, g := range plan.Groups {
			bestW := 0.0
			bestTerm := ""
			for _, ct := range g.Terms {
				if ct.IsNeighbor {
					continue
				}
				if tf := termMatchesFieldLazy(ct, lowAll, getToks); tf > 0 {
					w := ct.Weight * 10.0
					if termMatchesFieldLazy(ct, lowHeader, getToks) > 0 {
						w *= 1.4
					}
					if w > bestW {
						bestW = w
						bestTerm = ct.Term
					}
				}
			}
			if g.ID == "VERSION" {
				// Check both header/summary and turn body for structured version assertion
				// (session turns often put "v2.0.0 installed" directly in turn content!).
				turnText := d.Title + "\n" + d.Summary + "\n" + d.Body
				if ok, ver := DetectStructuredVersionAssertion(turnText, d.Topic, strings.Fields(d.Tags)); ok {
					hasVersionHit = true
					structuredVerHit = true
					if 14.0 > bestW {
						bestW = 14.0
						bestTerm = ver
					}
				} else if plan.Intent == IntentCurrent && (clauseHasNegOrPlan(turnText) || clauseHasNegOrPlan(d.Tags)) {
					// R1/R2: Under IntentCurrent, planned/draft/negated version turns MUST NOT
					// score into current-version session results via bare lexical "version"/"active".
					return false, 0, nil, false, false
				}
			}
			if bestW > 0 {
				matchedNonNeighbor = true
				score += bestW
				if bestTerm != "" {
					matched = append(matched, bestTerm)
				}
				if g.ID == "VERSION" {
					hasVersionHit = true
				}
			}
		}
		if plan.HasGroup("VERSION") && plan.HasGroup("RELEASE") && !hasVersionHit {
			return false, 0, nil, false, false
		}
		if !matchedNonNeighbor {
			return false, 0, nil, false, false
		}
		// S1-6: Explicitly track whether this turn supplies genuine current-value evidence
		// for ALL requested value-bearing concept groups (VERSION and/or PORT).
		needVer := plan.HasGroup("VERSION")
		needPort := plan.HasGroup("PORT")
		if needVer || needPort {
			okVer := !needVer || structuredVerHit
			okPort := !needPort || hasPortValueInText(lowAll)
			if okVer && okPort {
				satisfiesVal = true
			}
		}
	}
	if len(matched) == 0 || score <= 0 {
		return false, 0, nil, false, false
	}
	return true, score, unique(matched), structuredVerHit, satisfiesVal
}
