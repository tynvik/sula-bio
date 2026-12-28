package bio

import (
	"math"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

// SearchClause represents one whitespace-separated or quoted query unit.
type SearchClause struct {
	Raw        string
	Tokens     []string
	CoreTokens []string
	IsCJK      bool
}

// SearchQuery is a parsed bilingual (English + CJK) query.
type SearchQuery struct {
	RawPhrase string
	Clauses   []SearchClause
	AllTokens []string
}

// SearchDocument holds weighted text fields for one candidate item.
type SearchDocument struct {
	Title       string
	Topic       string
	Tags        string
	Summary     string
	Body        string
	Scope       string
	ActiveBoost float64
}

// SearchMatch reports relevance score and matched terms for one document.
type SearchMatch struct {
	Score              float64
	CoveredClauses     int
	ExactPhraseHit     bool
	MatchedTerms       []string
	StructuredVerHit   bool
	SatisfiesValueType bool
}

func isIdentJoiner(r rune) bool {
	return r == '-' || r == '_' || r == '/' || r == '.' || r == ':'
}

// tokenizeText delegates to the script-aware global multilingual analyzer.
func tokenizeText(text string) map[string]int {
	return TokenizeMultilingual(text)
}

func clauseCoreTokens(raw string, toks []string, unspaced bool) []string {
	if !unspaced || len(toks) <= 2 {
		return toks
	}
	var core []string
	for _, t := range toks {
		if utf8.RuneCountInString(t) <= 2 || countBaseClusters(t) <= 2 {
			core = append(core, t)
		}
	}
	if len(core) == 0 {
		return toks
	}
	return core
}

func countBaseClusters(s string) int {
	n := 0
	for _, r := range s {
		if !unicode.IsMark(r) {
			n++
		}
	}
	return n
}

// ParseSearchQuery parses a raw multilingual query into clauses, phrase, and tokens.
func ParseSearchQuery(raw string) SearchQuery {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return SearchQuery{}
	}
	// Collapse internal whitespace for normalized exact phrase matching.
	rawParts := splitQueryClauses(trimmed)
	phrase := strings.ToLower(strings.Join(strings.Fields(strings.ReplaceAll(trimmed, `"`, " ")), " "))
	q := SearchQuery{RawPhrase: phrase}
	seenAll := map[string]bool{}
	for _, part := range rawParts {
		low := strings.ToLower(strings.TrimSpace(part))
		if low == "" {
			continue
		}
		tokMap := tokenizeText(low)
		toks := make([]string, 0, len(tokMap))
		for tok := range tokMap {
			toks = append(toks, tok)
			if !seenAll[tok] {
				seenAll[tok] = true
				q.AllTokens = append(q.AllTokens, tok)
			}
		}
		slices.Sort(toks)
		hasUnspaced := containsUnspacedOrHangul(low)
		if len(toks) == 0 {
			toks = []string{low}
			if !seenAll[low] {
				seenAll[low] = true
				q.AllTokens = append(q.AllTokens, low)
			}
		}
		core := clauseCoreTokens(low, toks, hasUnspaced)
		q.Clauses = append(q.Clauses, SearchClause{Raw: low, Tokens: toks, CoreTokens: core, IsCJK: hasUnspaced})
	}
	slices.Sort(q.AllTokens)
	return q
}

func splitQueryClauses(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		if r == '"' {
			if inQuote {
				flush()
				inQuote = false
			} else {
				flush()
				inQuote = true
			}
			continue
		}
		if !inQuote && unicode.IsSpace(r) {
			flush()
			continue
		}
		cur.WriteRune(r)
	}
	flush()
	return out
}

type scoredField struct {
	text   string
	tokens map[string]int
	length int
	weight float64
}

type preppedDoc struct {
	fields []scoredField
	total  float64
	boost  float64
}

func prepDocForQuery(d SearchDocument, wantSet map[string]struct{}, wantHasNonASCII bool) preppedDoc {
	rawFields := [5]struct {
		text   string
		weight float64
	}{
		{d.Title, 4.0},
		{d.Topic, 3.5},
		{d.Tags, 3.5},
		{d.Summary, 3.0},
		{d.Body, 1.0},
	}
	pd := preppedDoc{boost: d.ActiveBoost}
	if pd.boost <= 0 {
		pd.boost = 1.0
	}
	for _, rf := range rawFields {
		if strings.TrimSpace(rf.text) == "" {
			continue
		}
		low := strings.ToLower(rf.text)
		toks, n := tokenizeForQuery(low, wantSet, wantHasNonASCII)
		pd.fields = append(pd.fields, scoredField{text: low, tokens: toks, length: max(1, n), weight: rf.weight})
		pd.total += float64(n)
	}
	if pd.total < 1 {
		pd.total = 1
	}
	return pd
}

// ScoreCorpus scores docs deterministically against query using BM25-lite +
// exact phrase boost + multi-term clause coverage + field weights.
// When docs span both operational (ops/ops:*) and non-operational scopes, term
// document frequencies (IDF) and average document length are partitioned by
// scope class so high-volume operational logs never dilute personal corpus weights.
func ScoreCorpus(q SearchQuery, docs []SearchDocument) []SearchMatch {
	matches := make([]SearchMatch, len(docs))
	if len(q.Clauses) == 0 || len(docs) == 0 {
		return matches
	}
	wantSet := make(map[string]struct{}, len(q.AllTokens))
	wantHasNonASCII := false
	for _, tok := range q.AllTokens {
		wantSet[tok] = struct{}{}
		if !wantHasNonASCII && containsNonASCII(tok) {
			wantHasNonASCII = true
		}
	}

	prepped := make([]preppedDoc, len(docs))
	isOps := make([]bool, len(docs))
	var dfNonOps, dfOps map[string]int
	dfNonOps = make(map[string]int, len(q.AllTokens))
	dfOps = make(map[string]int, len(q.AllTokens))
	var sumLenNonOps, sumLenOps float64
	var countNonOps, countOps int

	for i, d := range docs {
		pd := prepDocForQuery(d, wantSet, wantHasNonASCII)
		prepped[i] = pd
		opsFlag := IsOpsScope(d.Scope)
		isOps[i] = opsFlag
		if opsFlag {
			countOps++
			sumLenOps += pd.total
		} else {
			countNonOps++
			sumLenNonOps += pd.total
		}
		for _, tok := range q.AllTokens {
			allowSubstr := !containsUnspacedOrHangul(tok) && countBaseClusters(tok) >= 4
			for _, f := range pd.fields {
				if f.tokens[tok] > 0 || (allowSubstr && strings.Contains(f.text, tok)) {
					if opsFlag {
						dfOps[tok]++
					} else {
						dfNonOps[tok]++
					}
					break
				}
			}
		}
	}

	buildIDFAndAvg := func(dfMap map[string]int, count int, sumL float64) (map[string]float64, float64) {
		if count <= 0 {
			return map[string]float64{}, 10.0
		}
		avgL := max(10.0, sumL/float64(count))
		nF := float64(count)
		m := make(map[string]float64, len(q.AllTokens))
		for _, tok := range q.AllTokens {
			d := float64(dfMap[tok])
			m[tok] = math.Log(1.0 + (nF-d+0.5)/(d+0.5))
		}
		return m, avgL
	}

	idfNonOps, avgLenNonOps := buildIDFAndAvg(dfNonOps, countNonOps, sumLenNonOps)
	idfOps, avgLenOps := buildIDFAndAvg(dfOps, countOps, sumLenOps)

	const k1 = 1.2
	const b = 0.65

	phraseMeaningful := utf8.RuneCountInString(q.RawPhrase) >= 2

	for i, pd := range prepped {
		if len(pd.fields) == 0 {
			continue
		}
		idf := idfNonOps
		avgLen := avgLenNonOps
		if isOps[i] {
			idf = idfOps
			avgLen = avgLenOps
		}
		var rawScore float64
		matchedSet := map[string]bool{}
		coveredClauses := 0

		for _, clause := range q.Clauses {
			clauseExact := false
			shortASCII := !clause.IsCJK && !containsNonASCII(clause.Raw) && len(clause.Raw) <= 4
			for _, f := range pd.fields {
				hit := false
				if shortASCII {
					hit = hasASCIIWord(f.text, clause.Raw)
				} else {
					hit = strings.Contains(f.text, clause.Raw)
				}
				if hit {
					clauseExact = true
					rawScore += 2.5 * f.weight
				}
			}
			tokHits := 0
			coreHits := 0
			coreSet := clause.CoreTokens
			if len(coreSet) == 0 {
				coreSet = clause.Tokens
			}
			for _, tok := range clause.Tokens {
				tokWeightedTF := 0.0
				allowSubstr := !containsUnspacedOrHangul(tok) && countBaseClusters(tok) >= 4
				for _, f := range pd.fields {
					if tf := f.tokens[tok]; tf > 0 {
						tokWeightedTF += float64(tf) * f.weight
					} else if allowSubstr && strings.Contains(f.text, tok) {
						tokWeightedTF += 0.40 * f.weight
					}
				}
				if tokWeightedTF > 0 {
					tokHits++
					if slices.Contains(coreSet, tok) {
						coreHits++
					}
					matchedSet[tok] = true
					tfNorm := (tokWeightedTF * (k1 + 1.0)) / (tokWeightedTF + k1*(1.0-b+b*(pd.total/avgLen)))
					rawScore += tfNorm * idf[tok]
				}
			}
			if clauseExact {
				matchedSet[clause.Raw] = true
				coveredClauses++
			} else if len(clause.Tokens) > 0 {
				if clause.IsCJK {
					// Require >= 50% core 2-gram overlap (all bigrams for 2-char words).
					needed := (len(coreSet) + 1) / 2
					if coreHits >= needed {
						coveredClauses++
					}
				} else if tokHits == len(clause.Tokens) {
					coveredClauses++
				}
			}
		}

		if rawScore <= 0 {
			continue
		}

		// Exact full phrase boost (stronger in title/topic/tags/summary than body).
		exactPhrase := false
		if phraseMeaningful {
			bestPhraseBoost := 0.0
			for _, f := range pd.fields {
				if strings.Contains(f.text, q.RawPhrase) {
					exactPhrase = true
					if f.weight >= 3.0 {
						bestPhraseBoost = max(bestPhraseBoost, 25.0)
					} else {
						bestPhraseBoost = max(bestPhraseBoost, 12.0)
					}
				}
			}
			rawScore += bestPhraseBoost
		}

		// Multi-clause coverage weighting: full coverage ranks well above partial hits.
		if len(q.Clauses) > 1 {
			coverage := float64(coveredClauses) / float64(len(q.Clauses))
			rawScore *= 0.35 + 1.65*coverage
			if coveredClauses == len(q.Clauses) {
				rawScore += 12.0
			}
		}

		rawScore *= pd.boost
		terms := make([]string, 0, len(matchedSet))
		for t := range matchedSet {
			terms = append(terms, t)
		}
		slices.Sort(terms)
		matches[i] = SearchMatch{
			Score:          math.Round(rawScore*10000) / 10000,
			CoveredClauses: coveredClauses,
			ExactPhraseHit: exactPhrase,
			MatchedTerms:   terms,
		}
	}
	return matches
}

func containsCJK(s string) bool {
	return containsUnspacedOrHangul(s)
}

// MatchQueryText reports whether a short text (such as a standing law) matches
// a parsed bilingual query, returning its score.
func MatchQueryText(q SearchQuery, text string) float64 {
	if len(q.Clauses) == 0 {
		return 0
	}
	res := ScoreCorpus(q, []SearchDocument{{Title: text}})
	if len(res) == 0 {
		return 0
	}
	// For law-via-recall, require all clauses covered for multi-word queries
	// unless exact phrase matched, to avoid noisy indirect law fan-out.
	if len(q.Clauses) > 1 && res[0].CoveredClauses < len(q.Clauses) && !res[0].ExactPhraseHit {
		return 0
	}
	return res[0].Score
}

// ExtractSnippet returns a compact UTF-8 safe excerpt centered around the best
// matching term or phrase in text.
func ExtractSnippet(text string, q SearchQuery, matchedTerms []string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = 220
	}
	compact := collapseWhitespace(text)
	if len(compact) <= maxBytes {
		return compact
	}
	lower := strings.ToLower(compact)
	pos := -1
	if q.RawPhrase != "" {
		pos = strings.Index(lower, q.RawPhrase)
	}
	if pos < 0 {
		// Prefer longest matched term for highest-signal snippet centering.
		ordered := slices.Clone(matchedTerms)
		slices.SortFunc(ordered, func(a, b string) int {
			if len(a) != len(b) {
				return len(b) - len(a)
			}
			return strings.Compare(a, b)
		})
		for _, term := range ordered {
			if idx := strings.Index(lower, term); idx >= 0 {
				pos = idx
				break
			}
		}
	}
	if pos < 0 {
		return LimitUTF8(compact, maxBytes-3) + "…"
	}
	// Center window around pos.
	half := maxBytes / 3
	start := max(0, pos-half)
	for start < len(compact) && !utf8.RuneStart(compact[start]) {
		start++
	}
	// Snap start to word boundary if ASCII.
	if start > 0 && compact[start] < 128 {
		if sp := strings.IndexByte(compact[start:min(len(compact), start+24)], ' '); sp > 0 && start+sp < pos {
			start += sp + 1
		}
	}
	end := min(len(compact), start+maxBytes)
	for end > start && end < len(compact) && !utf8.RuneStart(compact[end]) {
		end--
	}
	snippet := strings.TrimSpace(compact[start:end])
	if start > 0 {
		snippet = "…" + snippet
	}
	if end < len(compact) {
		snippet = snippet + "…"
	}
	return snippet
}

func collapseWhitespace(s string) string {
	var b strings.Builder
	b.Grow(min(len(s), 512))
	prevSpace := false
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsSpace(r) {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		prevSpace = false
		b.WriteRune(r)
	}
	return b.String()
}

// SessionSearchOptions configures bilingual precision search over sessions/.
type SessionSearchOptions struct {
	Query        string `json:"query"`
	SessionID    string `json:"session_id,omitempty"`
	Role         string `json:"role,omitempty"`
	ActorRole    string `json:"actor_role,omitempty"`
	Model        string `json:"model,omitempty"`
	Scope        string `json:"scope,omitempty"`
	Topic        string `json:"topic,omitempty"`
	Since        string `json:"since,omitempty"`
	Until        string `json:"until,omitempty"`
	Limit        int    `json:"limit,omitempty"`
	ContextTurns *int   `json:"context_turns,omitempty"`
}

// SessionContextTurn is a bounded turn returned inside search or trace context windows.
type SessionContextTurn struct {
	TurnSeq   int    `json:"turn_seq"`
	TurnID    string `json:"turn_id"`
	Role      string `json:"role"`
	Actor     string `json:"actor,omitempty"`
	Agent     string `json:"agent,omitempty"`
	ActorRole string `json:"actor_role,omitempty"`
	Model     string `json:"model,omitempty"`
	Harness   string `json:"harness,omitempty"`
	Machine   string `json:"machine,omitempty"`
	Voice     string `json:"voice,omitempty"`
	Scope     string `json:"scope,omitempty"`
	Timestamp string `json:"timestamp"`
	Content   string `json:"content"`
	IsTarget  bool   `json:"is_target,omitempty"`
}

// SessionSearchHit is one ranked turn match with bounded snippet and ±context turns.
type SessionSearchHit struct {
	Ref            string               `json:"ref"`
	EntityHandle   string               `json:"entity_handle,omitempty"`
	EntityRoleKind string               `json:"-"`
	SessionID      string               `json:"session_id"`
	TurnSeq        int                  `json:"turn_seq"`
	TurnID         string               `json:"turn_id"`
	Timestamp      string               `json:"timestamp"`
	Role           string               `json:"role"`
	Actor          string               `json:"actor"`
	Agent          string               `json:"agent,omitempty"`
	ActorRole      string               `json:"actor_role,omitempty"`
	Model          string               `json:"model,omitempty"`
	Harness        string               `json:"harness,omitempty"`
	Machine        string               `json:"machine,omitempty"`
	Voice          string               `json:"voice,omitempty"`
	Scope          string               `json:"scope,omitempty"`
	Title          string               `json:"title,omitempty"`
	Topic          string               `json:"topic,omitempty"`
	Score          float64              `json:"score"`
	MatchedTerms   []string             `json:"matched_terms,omitempty"`
	Snippet        string               `json:"snippet"`
	Context        []SessionContextTurn `json:"context,omitempty"`
}

// SessionSearchPage is the result of SessionSearch.
type SessionSearchPage struct {
	EntityID   string             `json:"entity_id"`
	Query      string             `json:"query"`
	TotalHits  int                `json:"total_hits"`
	Hits       []SessionSearchHit `json:"hits"`
	Errors     []WorldEntityError `json:"errors,omitempty"`
	Incomplete bool               `json:"incomplete,omitempty"`
}

// SessionHint is a compact session search hint surfaced in default recall.
type SessionHint struct {
	Ref            string  `json:"ref"`
	EntityHandle   string  `json:"entity_handle,omitempty"`
	EntityRoleKind string  `json:"-"`
	SessionID      string  `json:"session_id"`
	TurnSeq        int     `json:"turn_seq"`
	Title          string  `json:"title,omitempty"`
	Timestamp      string  `json:"timestamp"`
	Score          float64 `json:"score"`
	Snippet        string  `json:"snippet"`
}

// SessionSearch runs multilingual precision search over all sessions in the
// ledger without writing derived caches to disk.
func (s *Service) SessionSearch(h *store.Home, cfg ConfigV3, opts SessionSearchOptions) (SessionSearchPage, error) {
	return s.SessionSearchCached(h, cfg, opts, false)
}

// SessionSearchCached runs multilingual precision search accelerated by the
// incremental session_catalog@1 inverted index. When allowWriteCache is false
// (readonly/guard mode), it reuses any existing valid catalog read-only and
// performs zero disk writes.
func (s *Service) SessionSearchCached(h *store.Home, cfg ConfigV3, opts SessionSearchOptions, allowWriteCache bool) (SessionSearchPage, error) {
	if strings.TrimSpace(opts.Query) == "" {
		return SessionSearchPage{}, fail("E_INVALID_REQUEST", "query is required for session search")
	}
	if opts.SessionID != "" && !IsSessionID(opts.SessionID) {
		return SessionSearchPage{}, fail("E_INVALID_REQUEST", "invalid session_id")
	}
	if opts.Role != "" && !oneOf(opts.Role, "user", "assistant", "tool", "system", "note") {
		return SessionSearchPage{}, fail("E_INVALID_REQUEST", "role must be user|assistant|tool|system|note")
	}
	if err := validateRoleOption(opts.ActorRole); err != nil {
		return SessionSearchPage{}, err
	}
	if err := validateScopeOption(opts.Scope); err != nil {
		return SessionSearchPage{}, err
	}
	if opts.Topic != "" && !IsTopic(opts.Topic) {
		return SessionSearchPage{}, fail("E_INVALID_REQUEST", "invalid topic")
	}
	since, err := optionalTime(opts.Since)
	if err != nil {
		return SessionSearchPage{}, err
	}
	until, err := optionalTime(opts.Until)
	if err != nil {
		return SessionSearchPage{}, err
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 10
	}
	if limit > 50 {
		limit = 50
	}
	ctxTurns := 1
	if opts.ContextTurns != nil {
		ctxTurns = *opts.ContextTurns
	}
	if ctxTurns < 0 {
		ctxTurns = 0
	}
	if ctxTurns > 5 {
		ctxTurns = 5
	}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return SessionSearchPage{}, err
	}
	maxCands := max(limit*4, 48)
	return s.searchSessionsFast(h, cfg, opts, since, until, limit, ctxTurns, policy, nil, maxCands, allowWriteCache)
}

func searchSessionRecords(
	entityID string,
	records []SessionFileRecord,
	opts SessionSearchOptions,
	since, until time.Time,
	limit, ctxTurns int,
	policy redact.Policy,
	anchorTime *time.Time,
) SessionSearchPage {
	page := SessionSearchPage{EntityID: entityID, Query: opts.Query, Hits: []SessionSearchHit{}}
	plan := BuildQueryPlan(opts.Query, nil)
	if plan.EmptyAfterStrip {
		return page
	}
	q := ParseSearchQuery(opts.Query)
	if plan.HasContentTargets() && len(plan.Content.Clauses) > 0 {
		q = plan.Content
	}
	if len(q.Clauses) == 0 || len(records) == 0 {
		return page
	}
	type candidate struct {
		session ParsedSession
		turnIdx int
		title   string
		topic   string
	}
	var cands []candidate
	var docs []SearchDocument
	for _, rec := range records {
		if len(rec.Parsed.Turns) == 0 {
			continue
		}
		if opts.SessionID != "" && rec.SessionID != opts.SessionID {
			continue
		}
		effTitle := ""
		effTopic := ""
		effScope := ""
		for _, t := range rec.Parsed.Turns {
			if t.Erased {
				continue
			}
			if t.Title != "" {
				effTitle = t.Title
			}
			if t.Topic != "" {
				effTopic = t.Topic
			}
			if t.Scope != "" && effScope == "" {
				effScope = t.Scope
			}
		}
		for i, t := range rec.Parsed.Turns {
			if t.Erased {
				continue
			}
			if opts.Role != "" && t.Role != opts.Role {
				continue
			}
			if !matchesRoleFilter(t.ActorRole, opts.ActorRole) {
				continue
			}
			if !matchesModelFilter(t.Model, opts.Model) {
				continue
			}
			turnScope := t.Scope
			if turnScope == "" {
				turnScope = effScope
			}
			if !matchesScopeFilter(turnScope, opts.Scope) {
				continue
			}
			turnTopic := t.Topic
			if turnTopic == "" {
				turnTopic = effTopic
			}
			if opts.Topic != "" && turnTopic != opts.Topic {
				continue
			}
			ts, _ := time.Parse(time.RFC3339Nano, t.Timestamp)
			if !since.IsZero() && (ts.IsZero() || ts.Before(since)) {
				continue
			}
			if !until.IsZero() && (ts.IsZero() || ts.After(until)) {
				continue
			}
			turnTitle := t.Title
			if turnTitle == "" {
				turnTitle = effTitle
			}
			cands = append(cands, candidate{session: rec.Parsed, turnIdx: i, title: turnTitle, topic: turnTopic})
			docs = append(docs, SearchDocument{
				Title:       turnTitle,
				Topic:       turnTopic,
				Tags:        strings.Join(t.Tags, " "),
				Summary:     t.Summary,
				Body:        t.Content,
				Scope:       t.Scope,
				ActiveBoost: 1.0,
			})
		}
	}
	var scored []SearchMatch
	if plan.HasContentTargets() {
		// R4: Combine cross-lingual QueryPlan scoring (handling structured VERSION assertions
		// like "v2.0.0 installed" for Chinese "最新版本") with exact BM25 corpus scoring.
		planScored := ScoreSessionDocsWithPlan(plan, docs)
		bm25Scored := ScoreCorpus(q, docs)
		scored = make([]SearchMatch, len(docs))
		for i := range docs {
			pm := planScored[i]
			if pm.Score <= 0 {
				continue
			}
			sc := pm.Score
			terms := pm.MatchedTerms
			if i < len(bm25Scored) && bm25Scored[i].Score > 0 {
				sc += bm25Scored[i].Score
				terms = unique(append(terms, bm25Scored[i].MatchedTerms...))
			}
			scored[i] = SearchMatch{
				Score:              math.Round(sc*10000) / 10000,
				MatchedTerms:       terms,
				StructuredVerHit:   pm.StructuredVerHit,
				SatisfiesValueType: pm.SatisfiesValueType,
			}
		}
	} else {
		scored = ScoreCorpus(q, docs)
	}
	type prelimHit struct {
		idx                int
		score              float64
		matchedTerms       []string
		structuredVerHit   bool
		satisfiesValueType bool
		ts                 time.Time
		sessionID          string
		turnSeq            int
	}
	var prelim []prelimHit
	for i, m := range scored {
		if m.Score <= 0 {
			continue
		}
		score := m.Score
		c := cands[i]
		t := c.session.Turns[c.turnIdx]
		ts, _ := time.Parse(time.RFC3339Nano, t.Timestamp)
		if anchorTime != nil && !anchorTime.IsZero() && !ts.IsZero() {
			diff := ts.Sub(*anchorTime)
			if diff < 0 {
				diff = -diff
			}
			switch {
			case diff <= 24*time.Hour:
				score *= 1.25
			case diff <= 7*24*time.Hour:
				score *= 1.10
			case diff <= 30*24*time.Hour:
				score *= 1.05
			}
			score = math.Round(score*10000) / 10000
		}
		prelim = append(prelim, prelimHit{
			idx:                i,
			score:              score,
			matchedTerms:       m.MatchedTerms,
			structuredVerHit:   m.StructuredVerHit,
			satisfiesValueType: m.SatisfiesValueType,
			ts:                 ts,
			sessionID:          t.SessionID,
			turnSeq:            t.TurnSeq,
		})
	}
	preferStructuredValue := plan.Intent == IntentCurrent && (plan.HasGroup("VERSION") || plan.HasGroup("PORT"))
	slices.SortFunc(prelim, func(a, b prelimHit) int {
		// S1-6: Under IntentCurrent VERSION/PORT queries, genuine structured value declarations
		// (e.g. "v2.0.0 active" or an explicit port number) ALWAYS outrank bare lexical mentions
		// (e.g. "版本协商记录") regardless of timestamp or raw lexical score!
		if preferStructuredValue {
			if a.satisfiesValueType != b.satisfiesValueType {
				if a.satisfiesValueType {
					return -1
				}
				return 1
			}
			if a.structuredVerHit != b.structuredVerHit {
				if a.structuredVerHit {
					return -1
				}
				return 1
			}
		}
		if a.score != b.score {
			if a.score > b.score {
				return -1
			}
			return 1
		}
		if n := b.ts.Compare(a.ts); n != 0 {
			return n
		}
		if n := strings.Compare(a.sessionID, b.sessionID); n != 0 {
			return n
		}
		return b.turnSeq - a.turnSeq
	})
	page.TotalHits = len(prelim)
	if len(prelim) > limit {
		prelim = prelim[:limit]
	}
	allHits := make([]SessionSearchHit, 0, len(prelim))
	for _, ph := range prelim {
		c := cands[ph.idx]
		t := c.session.Turns[c.turnIdx]
		redTurn := redactTurnForRead(t, policy)
		redTitle := policy.Redact(StripSessionPreviewPreambles(c.title)).Text
		cleanContent := policy.Redact(StripSessionPreviewPreambles(t.Content)).Text
		snippet := ExtractSnippet(cleanContent, q, ph.matchedTerms, 220)
		hit := SessionSearchHit{
			Ref:          redTurn.Ref(),
			SessionID:    redTurn.SessionID,
			TurnSeq:      redTurn.TurnSeq,
			TurnID:       redTurn.TurnID,
			Timestamp:    redTurn.Timestamp,
			Role:         redTurn.Role,
			Actor:        redTurn.Actor,
			Agent:        redTurn.Agent,
			ActorRole:    redTurn.ActorRole,
			Model:        redTurn.Model,
			Harness:      redTurn.Harness,
			Machine:      redTurn.Machine,
			Voice:        redTurn.Voice,
			Scope:        redTurn.Scope,
			Title:        redTitle,
			Topic:        c.topic,
			Score:        ph.score,
			MatchedTerms: ph.matchedTerms,
			Snippet:      snippet,
		}
		if ctxTurns > 0 {
			hit.Context = buildContextWindow(c.session.Turns, c.turnIdx, c.turnIdx, ctxTurns, policy, 600)
		}
		allHits = append(allHits, hit)
	}
	page.Hits = allHits
	return page
}

// CompareSessionHits orders hits by descending score, then timestamp desc, then
// session_id asc, then turn_seq desc.
func CompareSessionHits(a, b SessionSearchHit) int {
	if a.Score != b.Score {
		if a.Score > b.Score {
			return -1
		}
		return 1
	}
	at, _ := time.Parse(time.RFC3339Nano, a.Timestamp)
	bt, _ := time.Parse(time.RFC3339Nano, b.Timestamp)
	if n := bt.Compare(at); n != 0 {
		return n
	}
	if n := strings.Compare(a.SessionID, b.SessionID); n != 0 {
		return n
	}
	return b.TurnSeq - a.TurnSeq
}

func buildContextWindow(turns []SessionTurn, startIdx, endIdx, ctxTurns int, policy redact.Policy, maxContentBytes int) []SessionContextTurn {
	if len(turns) == 0 {
		return nil
	}
	lo := max(0, startIdx-ctxTurns)
	hi := min(len(turns)-1, endIdx+ctxTurns)
	out := make([]SessionContextTurn, 0, hi-lo+1)
	for i := lo; i <= hi; i++ {
		rt := redactTurnForRead(turns[i], policy)
		content := rt.Content
		if maxContentBytes > 0 && len(content) > maxContentBytes {
			content = LimitUTF8(content, maxContentBytes-3) + "…"
		}
		out = append(out, SessionContextTurn{
			TurnSeq:   rt.TurnSeq,
			TurnID:    rt.TurnID,
			Role:      rt.Role,
			Actor:     rt.Actor,
			Agent:     rt.Agent,
			ActorRole: rt.ActorRole,
			Model:     rt.Model,
			Harness:   rt.Harness,
			Machine:   rt.Machine,
			Voice:     rt.Voice,
			Scope:     rt.Scope,
			Timestamp: rt.Timestamp,
			Content:   content,
			IsTarget:  i >= startIdx && i <= endIdx,
		})
	}
	return out
}
