package bio

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	MaxRecallFacets       = 6
	MaxFacetAlternatives  = 8
	MaxFacetAltRunes      = 128
	MaxCardSearchTopCards = 32
	MaxRelatedOwnerTerms  = 5
)

// ValidateAndMergeFacets enforces P2.5 facet limits (<= 6 facets, <= 8 alternatives
// each, <= 128 runes per alternative) and appends legacy cues as single-alternative facets.
// Returns an E_INVALID_INPUT error if any explicit facet limit is exceeded.
func ValidateAndMergeFacets(explicit [][]string, cues []string) ([][]string, error) {
	if len(explicit) > MaxRecallFacets {
		return nil, fail(ErrInvalidInput, fmt.Sprintf("facets count %d exceeds limit %d", len(explicit), MaxRecallFacets))
	}
	var out [][]string
	for fi, f := range explicit {
		if len(f) > MaxFacetAlternatives {
			return nil, fail(ErrInvalidInput, fmt.Sprintf("facet %d has %d alternatives, exceeds limit %d", fi+1, len(f), MaxFacetAlternatives))
		}
		var alts []string
		for _, raw := range f {
			s := strings.TrimSpace(raw)
			if s == "" {
				continue
			}
			if utf8.RuneCountInString(s) > MaxFacetAltRunes {
				return nil, fail(ErrInvalidInput, fmt.Sprintf("facet %d alternative exceeds %d runes", fi+1, MaxFacetAltRunes))
			}
			alts = append(alts, s)
		}
		if len(alts) > 0 {
			out = append(out, alts)
		}
	}
	if len(explicit) > 0 {
		for _, cue := range cues {
			s := strings.TrimSpace(cue)
			if s == "" {
				continue
			}
			if utf8.RuneCountInString(s) > MaxFacetAltRunes {
				return nil, fail(ErrInvalidInput, fmt.Sprintf("cue appended to facets exceeds %d runes", MaxFacetAltRunes))
			}
			if len(out) >= MaxRecallFacets {
				return nil, fail(ErrInvalidInput, fmt.Sprintf("combined facets + cues exceeds limit %d", MaxRecallFacets))
			}
			out = append(out, []string{s})
		}
		return out, nil
	}
	// Legacy cues-only mode: each non-empty cue becomes one single-alternative facet.
	for _, cue := range cues {
		s := strings.TrimSpace(cue)
		if s == "" {
			continue
		}
		out = append(out, []string{s})
	}
	return out, nil
}

// ScoredRecallCard represents one scored SessionCard from P2.2 card scoring.
type ScoredRecallCard struct {
	DocID           int
	Card            SessionCard
	Score           float64
	NormScore       float64   // Score / maxScore across top 32
	FacetR          []float64 // r_if per explicit facet (P2.4)
	DistinctFacets  int
	MatchedOwnerLoc []SpanLoc // up to 3 best-matching owner span locators (for L2)
}

// CardSearchResult holds P2.2 card scoring output plus P2.5 facet counts & related terms.
type CardSearchResult struct {
	Cards        []ScoredRecallCard // up to 32 positive-score cards, deterministically sorted
	FacetCounts  []int              // per-facet positive-match card counts (for FACETS chrome)
	RelatedTerms []string           // up to 5 owner-plane terms (must be rendered inside an envelope)
	IDF          map[string]float64 // bare term -> idf (for L1 top-6 anchor rendering)
}

// FormatFacetsChrome formats the P2.5 ASCII chrome line (ordinals only, never echoed query text).
func FormatFacetsChrome(counts []int) string {
	if len(counts) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("FACETS")
	for i, c := range counts {
		fmt.Fprintf(&b, " f%d=%d", i+1, c)
	}
	return b.String()
}

// ScoreRecallCards scores every card in view against facets using the exact P2.2 formula:
//
//	idf(t)   = ln(1 + (N - df + 0.5) / (df + 0.5))
//	s(d,t)   = idf(t) * tf * 2.2 / (tf + 1.2)        // no length normalization
//	S_f(d)   = max_{a in f} sum_{t in a} s(d,t) * plane(t)
//	plane    = o:1.0  a:0.35  x:0.25 (under excludeLowTrust: o:1.0 only)
//	Score(d) = sum_f (S_f(d)/max_d S_f) * (1 + 0.5*(distinct_facets_matched - 1))
func ScoreRecallCards(view *EffectiveRecallView, facets [][]string, excludeLowTrust bool) CardSearchResult {
	res := CardSearchResult{
		FacetCounts: make([]int, len(facets)),
		IDF:         map[string]float64{},
	}
	if view == nil || len(view.Cards) == 0 || len(facets) == 0 {
		return res
	}
	numDocs := len(view.Cards)
	fCount := len(facets)

	// Planes allowed under current trust policy.
	type planeSpec struct {
		prefix string
		weight float64
	}
	planes := []planeSpec{{prefix: "o:", weight: 1.0}}
	if !excludeLowTrust {
		planes = append(planes,
			planeSpec{prefix: "a:", weight: 0.35},
			planeSpec{prefix: "x:", weight: 0.25},
		)
	}

	// Tokenize every alternative and collect unique query tokens.
	altTokens := make([][][]string, fCount)
	queryTermSet := map[string]bool{}
	for fi, f := range facets {
		altTokens[fi] = make([][]string, len(f))
		for ai, alt := range f {
			toks := TokenizeRecallUnique(alt)
			altTokens[fi][ai] = toks
			for _, t := range toks {
				queryTermSet[t] = true
			}
		}
	}

	// Compute document frequency across allowed planes for each query term.
	idf := func(df int) float64 {
		return math.Log(1.0 + (float64(numDocs)-float64(df)+0.5)/(float64(df)+0.5))
	}
	// Cache per-term (df across allowed planes) and per-plane postings.
	termDF := make(map[string]int, len(queryTermSet))
	termIDF := make(map[string]float64, len(queryTermSet))
	for tok := range queryTermSet {
		var df int
		if len(planes) == 1 {
			df = view.DocFreq(planes[0].prefix + tok)
		} else {
			seenDocs := map[int]struct{}{}
			for _, ps := range planes {
				for _, p := range view.LookupPostings(ps.prefix + tok) {
					seenDocs[p.DocID] = struct{}{}
				}
			}
			df = len(seenDocs)
		}
		termDF[tok] = df
		termIDF[tok] = idf(df)
		res.IDF[tok] = termIDF[tok]
	}

	// For each facet f and each alternative a, accumulate S_{f,a}(d) and matched_idf_{f,a}(d).
	// Store sparse maps docID -> best S_f(d) and best r_if(d).
	facetScores := make([]map[int]float64, fCount)
	facetR := make([]map[int]float64, fCount)
	facetMax := make([]float64, fCount)
	activeDocs := map[int]struct{}{}

	for fi := 0; fi < fCount; fi++ {
		fScore := map[int]float64{}
		fR := map[int]float64{}
		for _, toks := range altTokens[fi] {
			if len(toks) == 0 {
				continue
			}
			totalAltIDF := 0.0
			for _, tok := range toks {
				totalAltIDF += termIDF[tok]
			}
			altDocScore := map[int]float64{}
			altDocMatchedIDF := map[int]float64{}

			for _, tok := range toks {
				tIDF := termIDF[tok]
				if tIDF <= 0 {
					continue
				}
				docBestWeighted := map[int]float64{}
				for _, ps := range planes {
					for _, p := range view.LookupPostings(ps.prefix + tok) {
						tf := float64(p.TF)
						s := tIDF * tf * 2.2 / (tf + 1.2) * ps.weight
						if s > docBestWeighted[p.DocID] {
							docBestWeighted[p.DocID] = s
						}
					}
				}
				for docID, s := range docBestWeighted {
					altDocScore[docID] += s
					altDocMatchedIDF[docID] += tIDF
				}
			}
			for docID, sc := range altDocScore {
				if sc > fScore[docID] {
					fScore[docID] = sc
				}
				if totalAltIDF > 0 {
					r := altDocMatchedIDF[docID] / totalAltIDF
					if r > fR[docID] {
						fR[docID] = r
					}
				}
				activeDocs[docID] = struct{}{}
			}
		}
		maxS := 0.0
		for _, sc := range fScore {
			if sc > maxS {
				maxS = sc
			}
		}
		facetScores[fi] = fScore
		facetR[fi] = fR
		facetMax[fi] = maxS
		res.FacetCounts[fi] = len(fScore)
	}

	if len(activeDocs) == 0 {
		return res
	}

	scored := make([]ScoredRecallCard, 0, len(activeDocs))
	for docID := range activeDocs {
		if docID < 0 || docID >= numDocs {
			continue
		}
		normSum := 0.0
		distinct := 0
		rVec := make([]float64, fCount)
		for fi := 0; fi < fCount; fi++ {
			if sc, ok := facetScores[fi][docID]; ok && sc > 0 && facetMax[fi] > 0 {
				normSum += sc / facetMax[fi]
				distinct++
				rVec[fi] = min(1.0, facetR[fi][docID])
			}
		}
		if distinct == 0 || normSum <= 0 {
			continue
		}
		finalScore := normSum * (1.0 + 0.5*float64(distinct-1))
		scored = append(scored, ScoredRecallCard{
			DocID:          docID,
			Card:           view.Cards[docID],
			Score:          finalScore,
			FacetR:         rVec,
			DistinctFacets: distinct,
		})
	}

	// Deterministic sort per 0.3: quantized score desc, newer LastTS desc, ascending SID.
	slices.SortFunc(scored, func(a, b ScoredRecallCard) int {
		qa, qb := quantizeScore(a.Score), quantizeScore(b.Score)
		if qa != qb {
			if qa > qb {
				return -1
			}
			return 1
		}
		if a.Card.LastTS != b.Card.LastTS {
			if a.Card.LastTS > b.Card.LastTS {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Card.SID, b.Card.SID)
	})
	if len(scored) > MaxCardSearchTopCards {
		scored = scored[:MaxCardSearchTopCards]
	}

	if len(scored) > 0 && scored[0].Score > 0 {
		maxSc := scored[0].Score
		for i := range scored {
			scored[i].NormScore = scored[i].Score / maxSc
		}
	}
	res.Cards = scored

	// Compute IDF for all anchors present on the top-32 cards (for L1 anchor ranking + related terms).
	candDF := map[string]int{}
	for _, sc := range scored {
		seenInCard := map[string]struct{}{}
		for _, a := range sc.Card.Anchors {
			if _, dup := seenInCard[a.Term]; dup {
				continue
			}
			seenInCard[a.Term] = struct{}{}
			candDF[a.Term]++
		}
	}
	type relTerm struct {
		term  string
		score float64
	}
	var rels []relTerm
	candCount := float64(len(scored))
	for term, cDF := range candDF {
		oDF := view.DocFreq("o:" + term)
		tIDF := idf(oDF)
		res.IDF[term] = tIDF
		// P2.5 / Lock 3 S8: related terms must actually exist in owner-plane postings (oDF > 0)
		// and appear in >= 2 of the top 32 cards, excluding query terms.
		if oDF == 0 || cDF < 2 || queryTermSet[term] || len(term) < 2 {
			continue
		}
		rels = append(rels, relTerm{
			term:  term,
			score: (float64(cDF) / candCount) * tIDF,
		})
	}
	slices.SortFunc(rels, func(a, b relTerm) int {
		qa, qb := quantizeScore(a.score), quantizeScore(b.score)
		if qa != qb {
			if qa > qb {
				return -1
			}
			return 1
		}
		return strings.Compare(a.term, b.term)
	})
	for i := 0; i < len(rels) && i < MaxRelatedOwnerTerms; i++ {
		res.RelatedTerms = append(res.RelatedTerms, rels[i].term)
	}
	return res
}

// tallyCuratedFacetCounts merges per-facet hit counts from matched curated items
// (entries and standing laws) onto baseCounts without mutating baseCounts.
// Each distinct curated item increments facet fi at most once when any alternative
// in facet fi directly matches the item's redacted searchable text/metadata via
// recall-tok@1 (excluding diffused-only multi-hop cues so sibling entries do not
// inflate unrelated facet counts).
func tallyCuratedFacetCounts(
	baseCounts []int,
	facets [][]string,
	filtered []AssociationCandidate,
	entryByNodeRef map[string]EntryV3,
	redactFn func(string) string,
) []int {
	if len(facets) == 0 {
		return nil
	}
	out := make([]int, len(facets))
	copy(out, baseCounts)
	if len(filtered) == 0 {
		return out
	}
	if redactFn == nil {
		redactFn = func(s string) string { return s }
	}

	stripAnchorPrefix := func(s string) string {
		for _, pref := range []string{"path:", "error:", "symbol:", "concept:", "term:", "subject:", "topic:", "tag:"} {
			if rest, ok := strings.CutPrefix(s, pref); ok && strings.TrimSpace(rest) != "" {
				return strings.TrimSpace(rest)
			}
		}
		return s
	}

	// Precompute recall-tok@1 token lists per facet alternative.
	facetAltToks := make([][][]string, len(facets))
	for fi, f := range facets {
		var alts [][]string
		for _, alt := range f {
			cleaned := stripAnchorPrefix(strings.TrimSpace(alt))
			if cleaned == "" {
				continue
			}
			allToks := TokenizeRecallUnique(cleaned)
			var sigToks []string
			for _, tk := range allToks {
				if !assocStopwords[tk] {
					sigToks = append(sigToks, tk)
				}
			}
			if len(sigToks) == 0 {
				sigToks = allToks
			}
			if len(sigToks) > 0 {
				alts = append(alts, sigToks)
			}
		}
		facetAltToks[fi] = alts
	}

	seenRefs := make(map[string]bool, len(filtered))
	for _, c := range filtered {
		if c.Kind != "entry" && c.Kind != "law" {
			continue
		}
		if c.Ref != "" {
			if seenRefs[c.Ref] {
				continue
			}
			seenRefs[c.Ref] = true
		}

		var sb strings.Builder
		sb.WriteString(c.Title)
		sb.WriteByte(' ')
		sb.WriteString(c.Topic)
		sb.WriteByte(' ')
		sb.WriteString(c.Scope)
		sb.WriteByte(' ')
		sb.WriteString(c.Snippet)
		if c.Kind == "entry" && entryByNodeRef != nil {
			e, ok := entryByNodeRef[c.ID]
			if !ok && strings.HasPrefix(c.Ref, "entry:") {
				e, ok = entryByNodeRef[strings.TrimPrefix(c.Ref, "entry:")]
			}
			if ok {
				if e.Body != "" {
					sb.WriteByte(' ')
					sb.WriteString(redactFn(e.Body))
				}
				if e.SubjectKey != "" {
					sb.WriteByte(' ')
					sb.WriteString(redactFn(e.SubjectKey))
				}
				for _, tag := range e.Tags {
					sb.WriteByte(' ')
					sb.WriteString(redactFn(tag))
				}
				for _, con := range e.Concepts {
					sb.WriteByte(' ')
					sb.WriteString(redactFn(con))
				}
			}
		}
		toks := TokenizeRecallUnique(sb.String())
		docTokSet := make(map[string]bool, len(toks))
		for _, tk := range toks {
			docTokSet[tk] = true
		}

		for fi, alts := range facetAltToks {
			matched := false
			for _, altToks := range alts {
				for _, tk := range altToks {
					if docTokSet[tk] {
						matched = true
						break
					}
				}
				if matched {
					break
				}
			}
			if matched {
				out[fi]++
			}
		}
	}
	return out
}
