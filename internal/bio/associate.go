package bio

import (
	"context"
	"fmt"
	"math"
	"os"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// MinAssociationScore is the strict signal-to-noise threshold below which
	// Associate stays silent (quiet: true) rather than emitting low-signal noise.
	MinAssociationScore = 6.0
	DefaultAssocLimit   = 5
	DefaultAssocBudget  = 1536
)

// AssociateOptions configures an anchor-triggered precision association query.
type AssociateOptions struct {
	Cues              []string    `json:"cues"`
	Facets            [][]string  `json:"facets,omitempty"` // P2.5: 2D facets (<=6 facets, <=8 alts, <=128 runes/alt)
	Mode              string      `json:"mode,omitempty"`   // P3.3: "auto" | "locate" | "survey"
	Expand            []string    `json:"expand,omitempty"`
	Shape             []string    `json:"shape,omitempty"` // v1.1 Shape@1 structural query primitives
	Layer             string      `json:"layer,omitempty"` // "" | "all" | "state" | "grain"
	Scope             string      `json:"scope,omitempty"`
	Model             string      `json:"model,omitempty"`
	Role              string      `json:"role,omitempty"`
	Limit             int         `json:"limit,omitempty"`
	BudgetBytes       int         `json:"budget_bytes,omitempty"`
	BudgetTokens      int         `json:"budget_tokens,omitempty"`
	IncludeLowTrust   bool        `json:"include_low_trust,omitempty"`
	ExcludeLowTrust   bool        `json:"-"`
	PeerScope         *PeerScope  `json:"-"`
	StageTrace        *StageTrace `json:"-"`
	maxUniqueSIDOpens         int       // package-internal test override; <= 0 defaults to 512
	testLoopEvents            *[]string // package-internal test hook; nil in production
	referenceFullEvalForTest  bool      // package-internal test oracle: disables shortlisting/pruning shortcuts
	referenceMaxWindowForTest int       // package-internal test override for candidate window size; <= 0 uses canonical 96/24
}

// AssociateResult returns high-signal associations or explicit quiet silence.
type AssociateResult struct {
	EntityID                 string                 `json:"entity_id"`
	Cues                     []string               `json:"cues"`
	IndexVersion             string                 `json:"index_version"`
	Quiet                    bool                   `json:"quiet"`
	VocabHint                []string               `json:"vocab_hint,omitempty"`
	Threshold                float64                `json:"threshold"`
	TotalMatched             int                    `json:"total_matched"`
	Items                    []AssociationCandidate `json:"items"`
	SlotCards                []string               `json:"slot_cards,omitempty"`
	PremiseMirrors           []string               `json:"premise_mirrors,omitempty"`
	MirrorLine               string                 `json:"mirror_line,omitempty"`
	NearCrossLines           []string               `json:"near_cross_lines,omitempty"`
	Hitchhike                string                 `json:"hitchhike,omitempty"`
	Text                     string                 `json:"text,omitempty"`
	Conservation             *Conservation          `json:"conservation,omitempty"`
	Warnings                 []PlaneWarning         `json:"warnings,omitempty"`
	PasteSpans               int                    `json:"paste_spans,omitempty"`
	NotSearchedSessions      int                    `json:"not_searched_sessions,omitempty"`
	NotSearchedReason        string                 `json:"not_searched_reason,omitempty"`
	FacetCounts              []int                  `json:"facet_counts,omitempty"`
	RelatedTerms             []string               `json:"related_terms,omitempty"`
	DeltaStats               *DeltaStats            `json:"delta_stats,omitempty"`
	Mode                     string                 `json:"mode,omitempty"`
	ModeChrome               string                 `json:"mode_chrome,omitempty"`
	SurveyPeriods            []SurveyPeriodLine     `json:"survey_periods,omitempty"`
	SurveyInventory          *SurveyInventory       `json:"survey_inventory,omitempty"`
	HarvestAgeSec            *int                   `json:"harvest_age_sec,omitempty"`
	NotSearchedFederation    string                 `json:"not_searched_federation,omitempty"`
	LexicalMatchedSIDs       map[string]bool        `json:"-"`
	SlotCardProvenances      []string               `json:"-"`
	PremiseMirrorProvenances []string               `json:"-"`
	MirrorLineProvenance     string                 `json:"-"`
	NearCrossProvenances     []string               `json:"-"`
}

var assocStopwords = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "that": true, "this": true,
	"from": true, "into": true, "about": true, "what": true, "when": true, "where": true,
	"which": true, "while": true, "your": true, "their": true, "there": true, "here": true,
	"have": true, "been": true, "were": true, "will": true, "would": true, "could": true,
	"should": true, "just": true, "only": true, "also": true, "some": true, "more": true,
	"very": true, "much": true, "many": true, "most": true, "such": true, "than": true,
	"then": true, "them": true, "they": true, "does": true, "done": true, "make": true,
	"like": true, "hello": true, "world": true, "test": true, "file": true, "code": true,
	"go": true, "md": true, "json": true, "jsonl": true, "txt": true, "sh": true,
	"py": true, "js": true, "ts": true, "yaml": true, "yml": true, "toml": true,
	"src": true, "cmd": true, "pkg": true, "internal": true, "lib": true, "docs": true,
	"foo": true, "bar": true, "baz": true, "tmp": true,
	"的": true, "了": true, "是": true, "在": true, "和": true, "与": true, "或": true,
	"有": true, "这": true, "那": true, "个": true, "一": true, "不": true, "也": true,
	"都": true, "就": true, "很": true, "到": true, "说": true, "要": true, "去": true,
	"你": true, "我": true, "他": true, "们": true, "吗": true, "呢": true, "啊": true,
	"吧": true, "把": true, "被": true, "给": true, "让": true, "一下": true, "什么": true,
	"怎么": true, "如何": true, "请问": true, "你好": true,
}

var genericFileNames = map[string]bool{
	"main.go": true, "init.go": true, "util.go": true, "utils.go": true, "types.go": true,
	"doc.go": true, "index.ts": true, "index.js": true, "app.go": true, "test.go": true,
	"readme.md": true, "agents.md": true, "claude.md": true, "changelog.md": true,
}

type parsedCue struct {
	raw           string
	isPath        bool
	isError       bool
	isSymbol      bool
	isTechnical   bool
	anchors       []string
	lexicalPhrase string
	wordCount     int
}

func classifyCue(raw string) parsedCue {
	trimmed := strings.TrimSpace(raw)
	pc := parsedCue{raw: trimmed, wordCount: len(strings.Fields(trimmed))}
	if trimmed == "" {
		return pc
	}
	set := map[string]bool{}
	add := func(a string) {
		if a != "" {
			set[a] = true
		}
	}

	// Explicit prefixed anchor cue (path:..., error:..., symbol:..., concept:..., term:..., subject:..., topic:..., tag:...).
	for _, pref := range []string{"path:", "error:", "symbol:", "concept:", "term:", "subject:", "topic:", "tag:"} {
		if val, ok := strings.CutPrefix(trimmed, pref); ok && strings.TrimSpace(val) != "" {
			v := strings.TrimSpace(val)
			if pref == "term:" {
				v = strings.ToLower(v)
			}
			add(pref + v)
			if pref == "path:" {
				pc.isPath = true
				pc.isTechnical = true
			} else if pref == "error:" {
				pc.isError = true
				pc.isTechnical = true
			} else if pref == "symbol:" {
				pc.isSymbol = true
				pc.isTechnical = true
			}
			pc.anchors = sortedSetKeys(set)
			return pc
		}
	}

	// Single error code or path cue (e.g. E_FS_UNSAFE, ENOSPC, internal/store/fscaps_linux.go).
	if !strings.ContainsAny(trimmed, " \t\n") {
		if errCodePattern.MatchString(trimmed) && errCodePattern.FindString(trimmed) == trimmed {
			pc.isError = true
			pc.isTechnical = true
			add("error:" + trimmed)
			pc.anchors = sortedSetKeys(set)
			return pc
		}
		if errnoPattern.MatchString(trimmed) && errnoPattern.FindString(trimmed) == trimmed {
			pc.isError = true
			pc.isTechnical = true
			add("error:" + trimmed)
			pc.anchors = sortedSetKeys(set)
			return pc
		}
		if cp, ok := cleanRelPathAnchor(trimmed); ok {
			pc.isPath = true
			pc.isTechnical = true
			add("path:" + cp)
			pc.anchors = sortedSetKeys(set)
			return pc
		}
	}

	// Extract hard anchors and multilingual concept anchors symmetrically with indexing.
	for _, a := range ExtractTextAnchors(trimmed) {
		add(a)
	}
	for _, a := range ExtractConceptAnchors(trimmed, ConceptAnchorOptions{IncludeTitleTerms: true, MaxTerms: 16}) {
		add(a)
	}
	if !strings.ContainsAny(trimmed, " \t\n/") && symTokenPattern.MatchString(trimmed) &&
		!assocStopwords[strings.ToLower(trimmed)] && !isNoisyIdentifier(trimmed) {
		if len(trimmed) >= 4 || isShortUpperAcronymAnchor("symbol:"+trimmed) {
			add("symbol:" + trimmed)
			pc.isSymbol = true
			if isCodeIdentifierToken(trimmed) {
				pc.isTechnical = true
			}
		}
		if subjectPattern.MatchString(trimmed) {
			add("subject:" + trimmed)
		}
		if IsTopic(trimmed) {
			add("topic:" + trimmed)
			add("tag:" + trimmed)
			add("concept:" + strings.ToLower(trimmed))
		}
	}
	if !strings.ContainsAny(trimmed, "\n\r") {
		add("concept:" + strings.ToLower(NormalizeNFC(trimmed)))
	}
	pc.anchors = sortedSetKeys(set)
	pc.lexicalPhrase = filterLexicalCue(trimmed)
	return pc
}

func filterLexicalCue(raw string) string {
	fields := strings.Fields(raw)
	var kept []string
	for _, f := range fields {
		clean := strings.Trim(f, `"'()[]{}<>.,;:!?。，！？：；「」『』《》【】“”`)
		if clean == "" {
			continue
		}
		if _, isPath := cleanRelPathAnchor(clean); isPath {
			continue
		}
		if errCodePattern.MatchString(clean) && errCodePattern.FindString(clean) == clean {
			continue
		}
		low := strings.ToLower(clean)
		if assocStopwords[low] || multilingualStopwords[low] {
			continue
		}
		if !containsNonASCII(low) && len(low) < 3 {
			continue
		}
		if containsNonASCII(low) && countBaseClusters(low) < 2 {
			continue
		}
		kept = append(kept, clean)
	}
	return strings.Join(kept, " ")
}

func sortedSetKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Associate performs anchor-triggered, anisotropic multi-hop splatted retrieval
// with a strict SNR quiet gate and anti-crowding budget protection.
// When allowWriteCache is false (readonly/guard mode), it performs zero disk writes.
func (s *Service) Associate(ctx context.Context, h *store.Home, cfg ConfigV3, opts AssociateOptions, allowWriteCache bool) (AssociateResult, error) {
	reqMode, mErr := ValidateRecallMode(opts.Mode)
	if mErr != nil {
		return AssociateResult{}, mErr
	}
	rawCues := slices.Concat(opts.Cues, opts.Expand)
	mergedFacets, fErr := ValidateAndMergeFacets(opts.Facets, rawCues)
	if fErr != nil {
		return AssociateResult{}, fErr
	}
	hasExplicitFacets := len(opts.Facets) > 0
	var cleanCues []string
	var cueFacetIdx []int // 1-based facet ordinal when explicit facets used; 0 for legacy cues
	for fi, f := range mergedFacets {
		for _, alt := range f {
			cleanCues = append(cleanCues, alt)
			if hasExplicitFacets {
				cueFacetIdx = append(cueFacetIdx, fi+1)
			} else {
				cueFacetIdx = append(cueFacetIdx, 0)
			}
		}
	}
	var explicitQueryShape ShapeCode
	if len(opts.Shape) > 0 {
		var sErr error
		_, explicitQueryShape, sErr = ParseShapeSlugs(opts.Shape)
		if sErr != nil {
			return AssociateResult{}, sErr
		}
	}
	if len(cleanCues) == 0 && explicitQueryShape.IsEmpty() {
		return AssociateResult{}, fail("E_INVALID_REQUEST", "at least one cue, facet, or shape is required for associate")
	}
	maxCues := 16
	if hasExplicitFacets {
		maxCues = MaxRecallFacets * MaxFacetAlternatives
	}
	if len(cleanCues) > maxCues {
		return AssociateResult{}, fail("E_BUDGET", fmt.Sprintf("associate accepts at most %d cues", maxCues))
	}
	limit := opts.Limit
	if limit <= 0 {
		if opts.BudgetTokens > 0 {
			limit = 20
		} else {
			limit = DefaultAssocLimit
		}
	}
	if limit > 20 {
		limit = 20
	}
	if opts.BudgetTokens < 0 {
		return AssociateResult{}, fail("E_BUDGET", "associate budget_tokens must be >= 0")
	}
	if opts.BudgetBytes < 0 || (opts.BudgetBytes > 0 && (opts.BudgetBytes < 256 || opts.BudgetBytes > 16384)) {
		return AssociateResult{}, fail("E_BUDGET", "associate budget_bytes must be 256..16384")
	}
	effBudget := Budget{}
	if opts.BudgetTokens > 0 {
		effBudget.Tokens = min(MaxAssocBudgetTokens, max(MinAssocBudgetTokens, opts.BudgetTokens))
	}
	if opts.BudgetBytes > 0 {
		effBudget.Bytes = opts.BudgetBytes
	}
	if effBudget.IsZero() {
		// Library default keeps the existing 1536-byte budget so Sula-Bench-HD callers are unaffected (P0.4).
		effBudget.Bytes = DefaultAssocBudget
	}
	if err := validateLayerOption(opts.Layer); err != nil {
		return AssociateResult{}, err
	}
	if err := validateScopeOption(opts.Scope); err != nil {
		return AssociateResult{}, err
	}
	if err := validateRoleOption(opts.Role); err != nil {
		return AssociateResult{}, err
	}

	policy, err := s.PolicyFor(h)
	if err != nil {
		return AssociateResult{}, err
	}
	entries, err := LoadEntriesCataloged(h, cfg, allowWriteCache)
	if err != nil {
		return AssociateResult{}, err
	}
	fold := FoldEntriesV4(entries)
	govDigest, _, _ := entryGovDigest(h, cfg)
	slotIdx, shapeIdx, amend := LoadOrBuildQuantizeCaches(h, cfg, fold.Canonical, govDigest, allowWriteCache)
	cg := BuildConceptGraphScoped(fold, amend, opts.PeerScope)
	// S2-2: Do NOT duplicate entity alias canonicals back into cleanCues — BuildQueryPlanWithConceptGraph
	// already expands active trusted aliases single-hop without doubling cue energy.
	combinedPlan := BuildQueryPlanWithConceptGraph(strings.Join(cleanCues, " "), cg)
	laws, err := ReadLawsTolerant(h, cfg)
	if err != nil && laws.Head == "" {
		return AssociateResult{}, err
	}
	idx, _, cat, err := s.loadOrBuildWorldIndexFast(h, cfg, entries, laws, allowWriteCache)
	if err != nil {
		return AssociateResult{}, err
	}

	// P2.1-P2.3: Read-only base recall-v1 + byte-offset delta overlay for session cards.
	// Queries NEVER write the base index (P2.3 step 8).
	excludeLowTrustEarly := opts.ExcludeLowTrust && !opts.IncludeLowTrust
	peerForbidsSessionsEarly := opts.PeerScope != nil && !opts.PeerScope.SessionsAllowed()
	var recallView *EffectiveRecallView
	var cardSearch CardSearchResult
	if !peerForbidsSessionsEarly && opts.Layer != "grain" && len(mergedFacets) > 0 {
		rv, rvErr := LoadEffectiveRecallViewWithPolicy(h, cfg, DefaultDeltaMaxBytes, policy)
		if rvErr != nil {
			return AssociateResult{}, rvErr
		}
		recallView = rv
		cardSearch = ScoreRecallCards(recallView, mergedFacets, excludeLowTrustEarly)
	}
	baseFacetCounts := cardSearch.FacetCounts
	if len(mergedFacets) > 0 && len(baseFacetCounts) != len(mergedFacets) {
		baseFacetCounts = make([]int, len(mergedFacets))
		copy(baseFacetCounts, cardSearch.FacetCounts)
	}

	if combinedPlan.EmptyAfterStrip && explicitQueryShape.IsEmpty() {
		hints := NearestConceptHints(cleanCues, entries, 8)
		for i := range hints {
			hints[i] = policy.Redact(hints[i]).Text
		}
		cons := &Conservation{}
		text := "no strong associations (quiet)\n"
		if len(hints) > 0 {
			text = fmt.Sprintf("no strong associations (quiet)\nvocab_hint: %s\n", strings.Join(hints, ", "))
		}
		var deltaPtr *DeltaStats
		if recallView != nil {
			d := recallView.Delta
			deltaPtr = &d
		}
		return AssociateResult{
			EntityID:     cfg.EntityID,
			Cues:         cleanCues,
			IndexVersion: idx.IndexVersion,
			Quiet:        true,
			VocabHint:    hints,
			Threshold:    MinAssociationScore,
			TotalMatched: 0,
			Items:        []AssociationCandidate{},
			Conservation: cons,
			FacetCounts:  baseFacetCounts,
			DeltaStats:   deltaPtr,
			Text:         text,
		}, nil
	}

	multiSeal := multiSealEntryIDs(fold.Canonical)
	entryByNodeRef := make(map[string]EntryV3, len(fold.Canonical))
	for _, e := range fold.Canonical {
		if e.Erased {
			continue
		}
		nref := entryNodeRef(e, multiSeal)
		entryByNodeRef[nref] = e
		if !multiSeal[e.ID] {
			entryByNodeRef[e.ID] = e
		}
	}
	superseded := fold.SupersededSet
	asOf := SnapshotAsOf(entries, s.now())
	lawByID := make(map[string]StandingLaw, len(laws.Rules))
	for _, r := range laws.Rules {
		lawByID[r.ID] = r
	}

	trace := opts.StageTrace
	if trace == nil {
		trace = StageTraceFromContext(ctx)
	}
	markTraceSession := func(ref string, st RecallStage) {
		if trace == nil {
			return
		}
		if sr, ok := ParseSessionRef(ref); ok && sr.SessionID != "" {
			trace.Mark(sr.SessionID, st)
		}
	}

	// Build compact integer-indexed heterogeneous graph (zero full-session scan).
	// T2: Always pass fold.Canonical so graph node keying matches index.go's canonical set.
	// Lock 3 B4 + S10: Check span completeness & graph cache BEFORE reading all turn spans
	// from SBTI03, and include spans=%t in graphKey so incomplete span graphs never poison cache.
	turnIdxFresh := false
	hasAllCatSpans := false
	var freshTurnReader *TurnIndexReader
	if cat != nil && len(cat.Sessions) > 0 {
		hasAllCatSpans = true
		for _, se := range cat.Sessions {
			if se.TurnCount > 0 && len(se.TurnSpanClasses) < se.TurnCount {
				hasAllCatSpans = false
				break
			}
		}
		if tr, fresh := openFreshTurnIndex(h, cfg.EntityID, cat.SessionsDigest, cat.GovDigest); fresh {
			turnIdxFresh = true
			freshTurnReader = tr
		}
	}
	if freshTurnReader != nil {
		defer func() { _ = freshTurnReader.Close() }()
	}

	graphKey := ""
	if idx.EntityID != "" && idx.LedgerHead != "" && s.policyOverride == nil {
		graphKey = fmt.Sprintf("spans=%t|%s|%s|%s|%s|%s|%s|%s",
			turnIdxFresh || hasAllCatSpans, SpanClassifierVersion, idx.EntityID,
			idx.LedgerHead, idx.LawsHead, idx.SessionsDigest, idx.GovDigest, s.BlocklistPath)
	}
	var graph *splatGraph
	if graphKey != "" {
		splatGraphMemMu.RLock()
		graph = splatGraphMem[graphKey]
		splatGraphMemMu.RUnlock()
	}
	var spanClassByRef map[string]SpanClass
	if (graph == nil || trace != nil) && cat != nil && len(cat.Sessions) > 0 {
		if freshTurnReader != nil && !hasAllCatSpans {
			spanClassByRef = freshTurnReader.ReadAllSpanClasses()
		}
		if spanClassByRef == nil {
			spanClassByRef = make(map[string]SpanClass, idx.Stats.IndexedTurns)
		}
		for _, se := range cat.Sessions {
			for i, rawCls := range se.TurnSpanClasses {
				ref := formatSessionTurnRef(se.SessionID, i+1)
				spanClassByRef[ref] = SpanClass(rawCls)
			}
		}
	}
	if graph == nil {
		graph = buildSplatGraphWithSpans(idx, fold.Canonical, superseded, laws, func(s string) string {
			return policy.Redact(s).Text
		}, spanClassByRef)
		if graphKey != "" {
			splatGraphMemMu.Lock()
			if len(splatGraphMem) >= 2 {
				clear(splatGraphMem)
			}
			splatGraphMem[graphKey] = graph
			splatGraphMemMu.Unlock()
		}
	}
	anchorByLower := graph.anchorByLower
	lexCombinedDegField := graph.lexCombinedDegField
	lexCombinedDegPaste := graph.lexCombinedDegPaste
	allPathAnchorIDs := graph.allPathAnchorIDs

	// Detect multi-term queries and whether all cues are purely technical
	// (paths, error codes, or code identifiers) for dual-frequency grain gating.
	parsedCues := make([]parsedCue, 0, len(cleanCues))
	totalWords := 0
	isPureTechnicalQuery := true
	queriedPaths := map[string]bool{}
	for _, rawCue := range cleanCues {
		pc := classifyCue(rawCue)
		parsedCues = append(parsedCues, pc)
		totalWords += max(1, pc.wordCount)
		if !pc.isTechnical {
			isPureTechnicalQuery = false
		}
		for _, a := range pc.anchors {
			if pval, ok := strings.CutPrefix(a, "path:"); ok {
				queriedPaths[strings.ToLower(pval)] = true
			}
		}
	}
	isMultiTermQuery := len(cleanCues) > 1 || totalWords > 1

	// Dual-frequency resonance gate: during pure code/error debugging (when layer
	// is unspecified), suppress grain entries except ethos explicitly anchored to
	// a queried path. Always enforce explicit layer/scope/model/role filters.
	ethosBoundToQueriedPath := func(e EntryV3) bool {
		if e.Kind != "ethos" || len(queriedPaths) == 0 {
			return false
		}
		for _, a := range ExtractEntryAnchors(e) {
			if pval, ok := strings.CutPrefix(a, "path:"); ok {
				low := strings.ToLower(pval)
				if queriedPaths[low] {
					return true
				}
				for qp := range queriedPaths {
					if strings.HasSuffix(low, "/"+qp) || strings.HasSuffix(qp, "/"+low) {
						return true
					}
				}
			}
		}
		return false
	}
	hasCtrl := len(cfg.ActiveControllers()) > 0
	pubkeys := mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(h.Root()))
	hasPubKeys := len(pubkeys) > 0
	linkedSessions := map[string]bool{}
	entryByID := make(map[string]EntryV3, len(fold.Canonical))
	for _, e := range fold.Canonical {
		if !e.Erased {
			if _, ok := entryByID[e.ID]; !ok {
				entryByID[e.ID] = e
			}
			for _, ref := range e.EvidenceRefs {
				if sr, ok := ParseSessionRef(ref); ok && sr.SessionID != "" {
					linkedSessions[sr.SessionID] = true
				}
			}
		}
	}
	excludeLowTrust := opts.ExcludeLowTrust && !opts.IncludeLowTrust
	peerForbidsSessions := opts.PeerScope != nil && !opts.PeerScope.SessionsAllowed()

	if trace != nil && recallView != nil {
		for _, c := range recallView.Cards {
			if c.Turns <= 0 {
				continue
			}
			trace.Mark(c.SID, StageIndexed)
			if peerForbidsSessions || opts.Layer == "grain" {
				continue
			}
			if !hasPubKeys && (c.OwnerTurns > 0 || !excludeLowTrust) {
				trace.Mark(c.SID, StageAdmitted)
			}
		}
		for _, sc := range cardSearch.Cards {
			trace.Mark(sc.Card.SID, StageActivated)
		}
	}

	if trace != nil && cat != nil {
		for _, se := range cat.Sessions {
			if se.TurnCount <= 0 {
				continue
			}
			trace.Mark(se.SessionID, StageIndexed)
			if peerForbidsSessions || opts.Layer == "grain" {
				continue
			}
			if !hasPubKeys {
				admittedAny := false
				if len(se.TurnSpanClasses) > 0 {
					for _, rawCls := range se.TurnSpanClasses {
						cls := SpanClass(rawCls)
						if cls == SpanOwner || (!excludeLowTrust && (cls == SpanAssistant || cls == SpanTool || cls == SpanPaste)) {
							admittedAny = true
							break
						}
					}
				} else if spanClassByRef != nil {
					for seq := 1; seq <= se.TurnCount; seq++ {
						if cls, ok := spanClassByRef[formatSessionTurnRef(se.SessionID, seq)]; ok {
							if cls == SpanOwner || (!excludeLowTrust && (cls == SpanAssistant || cls == SpanTool || cls == SpanPaste)) {
								admittedAny = true
								break
							}
						}
					}
				}
				if admittedAny {
					trace.Mark(se.SessionID, StageAdmitted)
				}
			}
		}
	}

	// P0.3 Interim scan when turn_index.bin is stale (and session_catalog lacks fresh
	// TurnSpanClasses, e.g. pre-v1.4 cache without incremental delta catalog spans):
	// open sessions newest first, up to 64 sessions or 8 MiB, and report the remainder
	// as NOT SEARCHED.
	var interimAllowedSIDs map[string]bool
	notSearchedSessions := 0
	notSearchedReason := ""
	if !peerForbidsSessions && opts.Layer != "grain" && cat != nil && !turnIdxFresh && !hasAllCatSpans && len(cat.Sessions) > 64 {
		const (
			interimMaxSessions = 64
			interimMaxBytes    = 8 << 20
		)
		ordered := slices.Clone(cat.Sessions)
		slices.SortFunc(ordered, func(a, b SessionCatalogEntry) int {
			if a.LastTS != b.LastTS {
				return strings.Compare(b.LastTS, a.LastTS)
			}
			if a.MtimeNano != b.MtimeNano {
				if a.MtimeNano > b.MtimeNano {
					return -1
				}
				return 1
			}
			return strings.Compare(b.SessionID, a.SessionID)
		})
		interimAllowedSIDs = make(map[string]bool, interimMaxSessions)
		var scannedBytes int64
		for _, se := range ordered {
			if len(interimAllowedSIDs) >= interimMaxSessions {
				break
			}
			if len(interimAllowedSIDs) > 0 && scannedBytes+se.Size > interimMaxBytes {
				break
			}
			interimAllowedSIDs[se.SessionID] = true
			scannedBytes += se.Size
		}
		if len(interimAllowedSIDs) < len(cat.Sessions) {
			notSearchedSessions = len(cat.Sessions) - len(interimAllowedSIDs)
			notSearchedReason = "index-stale"
		}
	}

	// Conservation accounting (P0.5): track every non-erased activated node after global fold
	// and before trust filtering so Activated = Shown + Folded + Superseded + Withheld is exact.
	nodeDisp := map[string]Disposition{}
	nodePlane := map[string]string{}
	nodeWithholdReason := map[string]string{}
	pasteSpansSet := map[string]bool{}
	recordNode := func(ref, plane string, disp Disposition, reason string) {
		if ref == "" {
			return
		}
		if plane == "sessions" {
			markTraceSession(ref, StageActivated)
		}
		if _, exists := nodePlane[ref]; !exists {
			nodePlane[ref] = plane
		}
		prev := nodeDisp[ref]
		// Priority: DispShown > DispSuperseded > DispWithheld > DispFolded > DispUnset
		// (except an explicit bad-digest/withheld before seeding never promotes to Shown).
		if prev == DispUnset || disp == DispShown || (disp == DispSuperseded && prev != DispShown) || (disp == DispWithheld && prev == DispFolded) {
			nodeDisp[ref] = disp
			if disp == DispWithheld {
				nodeWithholdReason[ref] = reason
			} else {
				delete(nodeWithholdReason, ref)
			}
		}
	}

	isLowTrustEntry := func(e EntryV3) bool {
		prov := e.Provenance
		return e.SourceType == "inferred" || e.SourceType == "signal" ||
			strings.HasPrefix(prov, "inferred:") || strings.HasPrefix(prov, "signal:")
	}
	entryFilteredOutStructural := func(e EntryV3) bool {
		if opts.PeerScope != nil && !opts.PeerScope.AllowsEntry(e, EffectiveSubjectKey(e, amend)) {
			return true
		}
		law := e.EffectiveTemporalLaw()
		if !matchesLayerFilter(law, opts.Layer) {
			return true
		}
		if !matchesScopeFilter(e.Scope, opts.Scope) || !matchesModelFilter(e.Model, opts.Model) || !matchesRoleFilter(e.ActorRole, opts.Role) {
			return true
		}
		if law == "grain" && opts.Layer == "" && isPureTechnicalQuery && !ethosBoundToQueriedPath(e) {
			return true
		}
		return false
	}
	entryFilteredOut := func(e EntryV3) bool {
		if entryFilteredOutStructural(e) {
			return true
		}
		if excludeLowTrust && isLowTrustEntry(e) {
			return true
		}
		return false
	}

	// Helper: check if a 3-letter uppercase acronym is grounded in any standing
	// law or active entry title (so CAS/MCP/SSH stay high-signal while ungrounded
	// incidental acronyms like JCL in raw sessions are damped below quiet threshold).
	shortAcronymGrounded := func(aid int, anchor string) bool {
		sym := strings.TrimPrefix(anchor, "symbol:")
		for _, nid := range idx.AnchorNodes[aid] {
			n := idx.Nodes[nid]
			if n.Kind == NodeKindLaw {
				return true
			}
			if n.Kind == NodeKindEntry && !n.Superseded {
				if e, ok := entryByNodeRef[n.Ref]; ok && e.Kind != "observation" {
					if strings.Contains(e.Title, sym) {
						return true
					}
				}
			}
		}
		return false
	}

	// Precompute per-cue QueryPlans and direct plan-evaluated RankFeatures for natural-language
	// and exact-version cues so Step 1 anchor lookup cannot bypass Step 2 admission gates.
	cuePlans := make([]QueryPlan, len(parsedCues))
	directEntryRF := map[string]RankFeatures{}
	var activeEntries []EntryV3
	var entryDocs []SearchDocument
	var lawDocs []SearchDocument
	lexPrepared := false

	prepareLexicalCorpora := func() {
		if lexPrepared {
			return
		}
		lexPrepared = true
		activeEntries = make([]EntryV3, 0, len(fold.Canonical))
		entryDocs = make([]SearchDocument, 0, len(fold.Canonical))
		for _, e := range fold.Canonical {
			if e.Erased || e.Kind == "observation" || superseded[e.ID] || entryFilteredOut(e) {
				continue
			}
			activeEntries = append(activeEntries, e)
			entryDocs = append(entryDocs, SearchDocument{
				Title:       e.Title,
				Topic:       e.Topic,
				Tags:        strings.Join(append(slices.Clone(e.Tags), e.Concepts...), " "),
				Body:        searchText(e.Body),
				Scope:       e.Scope,
				ActiveBoost: 1.0,
			})
		}
		if len(laws.Rules) > 0 {
			lawDocs = make([]SearchDocument, len(laws.Rules))
			for i, r := range laws.Rules {
				lawDocs[i] = SearchDocument{Title: r.Text, Topic: r.Scope, ActiveBoost: 1.0}
			}
		}
	}

	cueUsesPlanGate := make([]bool, len(parsedCues))
	cueEligibleEntries := make([]map[string]RankFeatures, len(parsedCues))
	directSessionScore := map[string]float64{}
	// S2-1: Pre-tokenize active entries ONCE per Associate call across all cues!
	var cachedPrepped []scoredEntryDoc
	wallNow := s.now()
	for ci, pc := range parsedCues {
		qp := BuildQueryPlanWithConceptGraph(pc.raw, cg)
		cuePlans[ci] = qp
		// Preserve untouched multi-hop/hub/ethos/acronym semantics for plain single-word/short
		// cues and explicit prefixed anchors (e.g. topic:general-hub, "相机 SD 卡");
		// activate unified QueryPlan gating for intent, meta-concept groups, protected
		// literals (versions, ports, quotes, dotted symbols/paths), or multi-clause / >=4-rune CJK (R3).
		isExplicitAnchor := len(qp.Protected) == 1 && qp.Protected[0].Kind == LiteralAnchor && qp.PureExact
		hasLongOrMultiCJK := false
		multiRuneCJKCount := 0
		hasCJKResid := false
		hasLongASCIIResid := false
		for _, rc := range qp.Residual {
			if rc.IsCJK {
				hasCJKResid = true
				rcRunes := utf8.RuneCountInString(rc.Raw)
				if rcRunes >= 4 {
					hasLongOrMultiCJK = true
				}
				if rcRunes >= 2 {
					multiRuneCJKCount++
				}
			} else if len(rc.Raw) >= 3 {
				hasLongASCIIResid = true
			}
		}
		if multiRuneCJKCount >= 2 || (hasCJKResid && hasLongASCIIResid) {
			hasLongOrMultiCJK = true
		}
		hasStrictProtected := false
		for _, p := range qp.Protected {
			// Keep plain single-word CamelCase symbols (e.g. "macOS") on the graph hub-attenuation
			// path so ultra-high-degree black-hole hubs stay suppressed; gate dotted code symbols,
			// versions, ports, quotes, paths, and error codes through QueryPlan (R3).
			if p.Kind == LiteralVersion || p.Kind == LiteralPort || p.Kind == LiteralQuote || p.Kind == LiteralPath || p.Kind == LiteralError || (p.Kind == LiteralSymbol && strings.Contains(p.Raw, ".")) {
				hasStrictProtected = true
				break
			}
		}
		activatePlan := !isExplicitAnchor && (qp.Intent != IntentNone || len(qp.Groups) > 0 || hasStrictProtected || hasLongOrMultiCJK)
		if activatePlan && !qp.EmptyAfterStrip && (qp.HasContentTargets() || qp.HandoverProgress) {
			cueUsesPlanGate[ci] = true
			prepareLexicalCorpora()
			if cachedPrepped == nil {
				cachedPrepped = prepScoredEntries(activeEntries)
			}
			rfs := scoreEntriesWithPrepped(qp, cachedPrepped, fold, wallNow, asOf)
			eligMap := make(map[string]RankFeatures)
			for i, rf := range rfs {
				if !rf.Eligible {
					continue
				}
				e := activeEntries[i]
				nref := entryNodeRef(e, multiSeal)
				if prevElig, ok := eligMap[nref]; !ok || rf.CurrentTier > prevElig.CurrentTier || (rf.CurrentTier == prevElig.CurrentTier && rf.FinalScore > prevElig.FinalScore) {
					eligMap[nref] = rf
				}
				if prev, ok := directEntryRF[nref]; !ok || rf.CurrentTier > prev.CurrentTier || (rf.CurrentTier == prev.CurrentTier && rf.FinalScore > prev.FinalScore) {
					directEntryRF[nref] = rf
				}
			}
			cueEligibleEntries[ci] = eligMap
		}
	}

	// Step 1: Epicenter injection E^(0) from hard + multilingual term anchors.
	var seeds []splatSeed
	cueAnchorMatched := map[string]bool{}
	cueSeedIndex := map[string]int{} // (cueRaw + \x00 + nodeID) -> index in seeds

	addOrBoostSeed := func(cueRaw string, sd splatSeed, allowUpgrade bool) {
		key := fmt.Sprintf("%d\x00%s\x00%d", sd.facetIdx, cueRaw, sd.nodeID)
		if idxPos, exists := cueSeedIndex[key]; exists {
			if allowUpgrade && sd.energy > seeds[idxPos].energy {
				seeds[idxPos].energy = sd.energy
			}
			return
		}
		cueSeedIndex[key] = len(seeds)
		seeds = append(seeds, sd)
	}
	lexChannelKey := func(facetIdx int, ref string) string {
		if facetIdx > 0 {
			return fmt.Sprintf("lex:f%d:%s", facetIdx, ref)
		}
		return "lex:" + ref
	}

	loadedTurns := map[string]sessionTurnLoc{}
	loadedTurnSpans := map[string][]Span{}
	loadedTurnClass := map[string]SpanClass{}
	loadedTurnBadDigest := map[string]bool{}
	maxAssociateOpenedSIDs := 512
	if opts.maxUniqueSIDOpens > 0 {
		maxAssociateOpenedSIDs = opts.maxUniqueSIDOpens
	} else if opts.referenceFullEvalForTest && cat != nil && len(cat.Sessions)+64 > maxAssociateOpenedSIDs {
		maxAssociateOpenedSIDs = len(cat.Sessions) + 64
	}
	type cachedSIDResult struct {
		turns []sessionTurnLoc // ordered non-erased turns (span-classified)
		byRef map[string]sessionTurnLoc
		err   error
	}
	sidCache := map[string]cachedSIDResult{}
	openedSIDs := map[string]struct{}{}
	var cachedStrictSessVerifyOpts *VerifySessionV2Options
	getStrictSessVerifyOpts := func() (VerifySessionV2Options, error) {
		if cachedStrictSessVerifyOpts != nil {
			return *cachedStrictSessVerifyOpts, nil
		}
		v, err := sessionVerifyOptsForConfigStrict(h, cfg)
		if err != nil {
			return VerifySessionV2Options{}, err
		}
		cachedStrictSessVerifyOpts = &v
		return v, nil
	}
	// S1-5/S1-7 + P0.3: Request-scoped SID parser/verifier/span-classifier cache with shared
	// 512 unique SID cap across anchor seed loading, plan-gated scoring & backfill, non-plan
	// lexical scoring, and post-diffusion materialization.
	var sessionDamage []DamagedRecord
	defer func() { noteSessionDamage(h, cat, sessionDamage) }()
	loadSessionSIDCached := func(se SessionCatalogEntry) (cachedSIDResult, bool, error) {
		if res, ok := sidCache[se.SessionID]; ok {
			return res, true, res.err
		}
		if interimAllowedSIDs != nil && !interimAllowedSIDs[se.SessionID] {
			return cachedSIDResult{}, false, nil
		}
		if len(openedSIDs) >= maxAssociateOpenedSIDs {
			return cachedSIDResult{}, false, nil
		}
		openedSIDs[se.SessionID] = struct{}{}
		vOpts, voErr := getStrictSessVerifyOpts()
		if voErr != nil {
			res := cachedSIDResult{err: voErr}
			sidCache[se.SessionID] = res
			return res, true, voErr
		}
		recs, found, rErr := loadCandidateRecordsIsolated(h, cfg, []SessionCatalogEntry{se}, vOpts)
		sessionDamage = append(sessionDamage, found...)
		if rErr != nil {
			res := cachedSIDResult{err: rErr}
			sidCache[se.SessionID] = res
			return res, true, rErr
		}
		res := cachedSIDResult{byRef: map[string]sessionTurnLoc{}}
		for _, rec := range recs {
			effTitle, effTopic := "", ""
			lastUserIdx := -1
			for ti, t := range rec.Parsed.Turns {
				if t.Erased || t.Damaged {
					continue
				}
				if strings.EqualFold(strings.TrimSpace(t.Role), "user") {
					lastUserIdx = ti
				}
				// I3: under controller-key verification with ExcludeLowTrust, unsigned turns
				// must never leak Title or Topic onto signed turns in the same SID.
				if hasPubKeys && excludeLowTrust && !sessionTurnSigTrusted(h.Root(), cfg, t) {
					continue
				}
				if t.Title != "" {
					effTitle = t.Title
				}
				if t.Topic != "" {
					effTopic = t.Topic
				}
			}
			// Fast path: when session_catalog@2 carries HeadSHA-verified span-class@1.2
			// DominantSpanClass per turn, reuse it in O(1) and defer full Span slicing to
			// the handful of winning SpanOwner candidates rendered in Step 4.
			canReuseCatSpans := cat != nil &&
				cat.Classifier == SpanClassifierVersion &&
				se.Damaged == 0 &&
				se.HeadSHA != "" &&
				rec.Parsed.HeadSHA == se.HeadSHA &&
				len(rec.Parsed.Turns) == se.TurnCount &&
				len(se.TurnSpanClasses) >= se.TurnCount
			var echo *EchoWindow
			if !canReuseCatSpans {
				echo = NewEchoWindow()
			}
			for ti, t := range rec.Parsed.Turns {
				if t.Erased {
					continue
				}
				ref := t.Ref()
				if t.Damaged {
					loadedTurnBadDigest[ref] = true
					continue
				}
				if canReuseCatSpans && t.TurnSeq >= 1 && t.TurnSeq <= len(se.TurnSpanClasses) {
					loadedTurnClass[ref] = SpanClass(se.TurnSpanClasses[t.TurnSeq-1])
				} else {
					if echo == nil {
						echo = NewEchoWindow()
					}
					spans := ClassifyTurn(&t, echo)
					if ti < lastUserIdx {
						echo.RecordTurn(&t, spans)
					}
					cls := DominantSpanClass(spans)
					loadedTurnSpans[ref] = spans
					loadedTurnClass[ref] = cls
				}

				tt, tp := t.Title, t.Topic
				if tt == "" {
					tt = effTitle
				}
				if tp == "" {
					tp = effTopic
				}
				tl := sessionTurnLoc{turn: t, title: tt, topic: tp}
				loadedTurns[ref] = tl
				res.byRef[ref] = tl
				res.turns = append(res.turns, tl)
			}
		}
		sidCache[se.SessionID] = res
		return res, true, nil
	}
	ensureLoadedTurnSpans := func(ref string, turn *SessionTurn) []Span {
		if sp, ok := loadedTurnSpans[ref]; ok {
			return sp
		}
		if sr, ok := ParseSessionRef(ref); ok && sr.SessionID != "" {
			if cached, okC := sidCache[sr.SessionID]; okC && len(cached.turns) > 0 {
				targetIdx := -1
				for i := range cached.turns {
					if cached.turns[i].turn.Ref() == ref {
						targetIdx = i
						break
					}
				}
				if targetIdx >= 0 {
					start := max(0, targetIdx-echoWindowMaxTurns)
					echo := NewEchoWindow()
					for i := start; i < targetIdx; i++ {
						prevSpans := ClassifyTurn(&cached.turns[i].turn, echo)
						echo.RecordTurn(&cached.turns[i].turn, prevSpans)
					}
					sp := ClassifyTurn(&cached.turns[targetIdx].turn, echo)
					loadedTurnSpans[ref] = sp
					return sp
				}
			}
		}
		sp := ClassifyTurn(turn, nil)
		loadedTurnSpans[ref] = sp
		return sp
	}
	loadSessionRefCached := func(ref string) (sessionTurnLoc, bool, error) {
		if tl, ok := loadedTurns[ref]; ok {
			return tl, true, nil
		}
		if loadedTurnBadDigest[ref] {
			return sessionTurnLoc{}, false, nil
		}
		if cat == nil {
			return sessionTurnLoc{}, false, nil
		}
		sr, ok := ParseSessionRef(ref)
		if !ok || sr.SessionID == "" {
			return sessionTurnLoc{}, false, nil
		}
		sIdx, ok := cat.sessionIndexByID(sr.SessionID)
		if !ok {
			return sessionTurnLoc{}, false, nil
		}
		res, withinBudget, err := loadSessionSIDCached(cat.Sessions[sIdx])
		if err != nil {
			return sessionTurnLoc{}, false, err
		}
		if !withinBudget {
			return sessionTurnLoc{}, false, nil
		}
		tl, ok := res.byRef[ref]
		return tl, ok, nil
	}

	// classifySessionAdmission applies P0.3 + Ruling 1B span-level admission on a loaded turn.
	classifySessionAdmission := func(ref string, tl sessionTurnLoc, isExactAnchor bool) (admitted bool, seedMult float64, withholdReason string, isPasteFold bool) {
		if loadedTurnBadDigest[ref] || tl.turn.Damaged {
			return false, 0, "bad-digest", false
		}
		sigTrusted := false
		if hasPubKeys && excludeLowTrust {
			if !sessionTurnSigTrusted(h.Root(), cfg, tl.turn) {
				if tl.turn.Sig != "" {
					return false, 0, "bad-digest", false
				}
				return false, 0, "low-trust", false
			}
			sigTrusted = true
		}
		cls, ok := loadedTurnClass[ref]
		if !ok {
			spans := ClassifyTurn(&tl.turn, nil)
			cls = DominantSpanClass(spans)
			loadedTurnSpans[ref] = spans
			loadedTurnClass[ref] = cls
		}
		switch cls {
		case SpanOwner:
			markTraceSession(ref, StageAdmitted)
			return true, 1.0, "", false
		case SpanAssistant:
			// Ruling 1B: when len(pubkeys)>0, validly controller-signed assistant turns
			// stay admitted; when len(pubkeys)==0, unsigned assistant turns are withheld under excludeLowTrust.
			if excludeLowTrust && !sigTrusted {
				return false, 0, "low-trust", false
			}
			markTraceSession(ref, StageAdmitted)
			return true, 0.35, "", false
		default: // SpanTool, SpanPaste
			if !isExactAnchor {
				return false, 0, "", true
			}
			// Lock 3 R2-P1-A: Paste/tool spans stay strictly excluded under excludeLowTrust
			// even if the surrounding session turn carries a controller signature.
			if excludeLowTrust {
				return false, 0, "", true
			}
			markTraceSession(ref, StageAdmitted)
			return true, 0.50, "", false
		}
	}

	addPostingSeeds := func(aid int, anchor, cueRaw string, weight float64, cueIdx int) error {
		members := idx.AnchorNodes[aid]
		if len(members) == 0 {
			return nil
		}
		cueAnchorMatched[cueRaw] = true
		effDegField := graph.degField[aid]
		effDegPaste := graph.degPaste[aid]
		chKey := "anchor:" + anchor
		lowA := strings.ToLower(anchor)
		if v, ok := strings.CutPrefix(lowA, "symbol:"); ok {
			if cd := lexCombinedDegField[v]; cd > effDegField {
				effDegField = cd
			}
			if cd := lexCombinedDegPaste[v]; cd > effDegPaste {
				effDegPaste = cd
			}
			chKey = "anchor:sym:" + v
		} else if v, ok := strings.CutPrefix(lowA, "term:"); ok {
			if cd := lexCombinedDegField[v]; cd > effDegField {
				effDegField = cd
			}
			if cd := lexCombinedDegPaste[v]; cd > effDegPaste {
				effDegPaste = cd
			}
			chKey = "anchor:term:" + v
		}
		fIdx := 0
		if cueIdx >= 0 && cueIdx < len(cueFacetIdx) {
			fIdx = cueFacetIdx[cueIdx]
		}
		isExplicit := strings.HasPrefix(anchor, "subject:") ||
			strings.HasPrefix(cueRaw, "entry:") ||
			strings.HasPrefix(cueRaw, "law:") ||
			strings.HasPrefix(cueRaw, "session:")
		scaledField := splatSeedMassWithExplicit(anchor, max(1, effDegField), isExplicit, weight)
		scaledPaste := weight * directAnchorHubScale(anchor, max(1, effDegPaste))
		if scaledField < splatMinPropagateEnergy && scaledPaste < splatMinPropagateEnergy {
			return nil
		}
		dampUngroundedShortAcronym := isMultiTermQuery &&
			isShortUpperAcronymAnchor(anchor) &&
			!shortAcronymGrounded(aid, anchor)

		useGate := cueIdx >= 0 && cueIdx < len(cueUsesPlanGate) && cueUsesPlanGate[cueIdx]
		var qp QueryPlan
		var eligMap map[string]RankFeatures
		if useGate {
			qp = cuePlans[cueIdx]
			eligMap = cueEligibleEntries[cueIdx]
		}
		restrictSessionsByPlan := useGate && (len(qp.Residual) > 0 || qp.PureExact || (qp.HasGroup("VERSION") && qp.HasGroup("RELEASE")) || qp.Intent == IntentCurrent)

		iterMembers := members
		if (opts.referenceFullEvalForTest || hasPubKeys || !hasAllCatSpans) && len(members) > 64 && cat != nil && !restrictSessionsByPlan && opts.Layer != "grain" && !peerForbidsSessions {
			// When disk opens are required in Step 1, visit newer sessions ahead of older
			// ASCII prefixes (e.g. '2025-*' < 'agy-*') so the 512-SID budget never starves recent sessions.
			iterMembers = slices.Clone(members)
			sessionMetaForNode := func(nid int32) (lastTS string, mtime int64, isDiskSess bool) {
				n := idx.Nodes[nid]
				if n.Kind != NodeKindSession {
					return "", 0, false
				}
				if !opts.referenceFullEvalForTest && !hasPubKeys && graph.nodes[nid].spanKnown {
					return "", 0, false
				}
				if sr, ok := ParseSessionRef(n.Ref); ok && sr.SessionID != "" {
					if sIdx, okIdx := cat.sessionIndexByID(sr.SessionID); okIdx {
						se := cat.Sessions[sIdx]
						return se.LastTS, se.MtimeNano, true
					}
				}
				return "", 0, true
			}
			slices.SortStableFunc(iterMembers, func(a, b int32) int {
				la, ma, da := sessionMetaForNode(a)
				lb, mb, db := sessionMetaForNode(b)
				if da != db {
					if !da {
						return -1
					}
					return 1
				}
				if !da {
					return 0
				}
				if n := strings.Compare(lb, la); n != 0 {
					return n
				}
				if ma != mb {
					if ma > mb {
						return -1
					}
					return 1
				}
				return 0
			})
		}

		for _, nid := range iterMembers {
			n := idx.Nodes[nid]
			switch n.Kind {
			case NodeKindLaw:
				if scaledField < splatMinPropagateEnergy {
					continue
				}
				rule, ok := lawByID[n.Ref]
				if !ok {
					continue
				}
				if useGate && MatchQueryPlanText(qp, rule.Text) <= 0 {
					continue
				}
				recordNode("law:"+n.Ref, "laws", DispFolded, "")
				addOrBoostSeed(cueRaw, splatSeed{
					channelKey: chKey,
					nodeID:     nid,
					energy:     scaledField,
					cueRaw:     cueRaw,
					rootAnchor: anchor,
					facetIdx:   fIdx,
					explicit:   isExplicit,
				}, true)
			case NodeKindEntry:
				if scaledField < splatMinPropagateEnergy {
					continue
				}
				e, ok := entryByNodeRef[n.Ref]
				if !ok || entryFilteredOutStructural(e) {
					continue
				}
				if excludeLowTrust && isLowTrustEntry(e) {
					recordNode("entry:"+n.Ref, "curated", DispWithheld, "low-trust")
					continue
				}
				if useGate {
					if _, pass := eligMap[n.Ref]; !pass {
						continue
					}
				}
				recordNode("entry:"+n.Ref, "curated", DispFolded, "")
				eWeight := scaledField
				if e.Kind == "observation" {
					eWeight = scaledField * 0.25
				} else if n.Superseded {
					eWeight = scaledField * 0.55
				}
				addOrBoostSeed(cueRaw, splatSeed{
					channelKey: chKey,
					nodeID:     nid,
					energy:     eWeight,
					cueRaw:     cueRaw,
					rootAnchor: anchor,
					facetIdx:   fIdx,
					explicit:   isExplicit,
				}, true)
			case NodeKindSession:
				if restrictSessionsByPlan || opts.Layer == "grain" || peerForbidsSessions {
					continue
				}
				if loadedTurnBadDigest[n.Ref] {
					recordNode(n.Ref, "sessions", DispWithheld, "bad-digest")
					continue
				}
				// Zero-I/O admission & seeding when turn span class is already verified in graph
				// and no controller public-key signature check is active; Step 4 still loads and
				// verifies canonical JSONL lines for the top winning session turns before rendering.
				nm := graph.nodes[nid]
				if !opts.referenceFullEvalForTest && !hasPubKeys && nm.spanKnown && cat != nil {
					if sr, okSR := ParseSessionRef(n.Ref); okSR && sr.SessionID != "" && sr.StartTurn > 0 {
						if interimAllowedSIDs != nil && !interimAllowedSIDs[sr.SessionID] {
							continue
						}
						if sIdx, okIdx := cat.sessionIndexByID(sr.SessionID); okIdx {
							se := cat.Sessions[sIdx]
							if se.Damaged == 0 && !slices.Contains(se.ErasedSeqs, sr.StartTurn) {
								cls := nm.spanClass
								admitted := false
								spanMult := 0.0
								withholdReason := ""
								isPasteFold := false
								switch cls {
								case SpanOwner:
									markTraceSession(n.Ref, StageAdmitted)
									admitted, spanMult = true, 1.0
								case SpanAssistant:
									if excludeLowTrust {
										withholdReason = "low-trust"
									} else {
										markTraceSession(n.Ref, StageAdmitted)
										admitted, spanMult = true, 0.35
									}
								default: // SpanTool, SpanPaste
									if excludeLowTrust {
										isPasteFold = true
									} else {
										markTraceSession(n.Ref, StageAdmitted)
										admitted, spanMult = true, 0.50
									}
								}
								if !admitted {
									if withholdReason != "" {
										recordNode(n.Ref, "sessions", DispWithheld, withholdReason)
									} else if isPasteFold {
										pasteSpansSet[n.Ref] = true
										recordNode(n.Ref, "sessions", DispFolded, "")
									}
									continue
								}
								baseScaled := scaledField
								if cls == SpanPaste || cls == SpanTool {
									baseScaled = scaledPaste
								}
								if baseScaled < splatMinPropagateEnergy {
									continue
								}
								recordNode(n.Ref, "sessions", DispFolded, "")
								sWeight := baseScaled * 0.90 * spanMult
								if dampUngroundedShortAcronym {
									sWeight = min(sWeight, 4.2)
								}
								if sWeight < splatMinPropagateEnergy {
									continue
								}
								addOrBoostSeed(cueRaw, splatSeed{
									channelKey: chKey,
									nodeID:     nid,
									energy:     sWeight,
									cueRaw:     cueRaw,
									rootAnchor: anchor,
									facetIdx:   fIdx,
									explicit:   isExplicit,
								}, true)
								continue
							}
						}
					}
				}
				tl, ok, lErr := loadSessionRefCached(n.Ref)
				if lErr != nil {
					return lErr
				}
				if loadedTurnBadDigest[n.Ref] {
					recordNode(n.Ref, "sessions", DispWithheld, "bad-digest")
					continue
				}
				if !ok || tl.turn.Erased {
					continue
				}
				admitted, spanMult, withholdReason, isPasteFold := classifySessionAdmission(n.Ref, tl, true)
				if !admitted {
					if withholdReason != "" {
						recordNode(n.Ref, "sessions", DispWithheld, withholdReason)
					} else if isPasteFold {
						pasteSpansSet[n.Ref] = true
						recordNode(n.Ref, "sessions", DispFolded, "")
					}
					continue
				}
				cls := loadedTurnClass[n.Ref]
				baseScaled := scaledField
				if cls == SpanPaste || cls == SpanTool {
					baseScaled = scaledPaste
				}
				if baseScaled < splatMinPropagateEnergy {
					continue
				}
				recordNode(n.Ref, "sessions", DispFolded, "")
				sWeight := baseScaled * 0.90 * spanMult
				if dampUngroundedShortAcronym {
					sWeight = min(sWeight, 4.2)
				}
				if sWeight < splatMinPropagateEnergy {
					continue
				}
				addOrBoostSeed(cueRaw, splatSeed{
					channelKey: chKey,
					nodeID:     nid,
					energy:     sWeight,
					cueRaw:     cueRaw,
					rootAnchor: anchor,
					facetIdx:   fIdx,
					explicit:   isExplicit,
				}, true)
			}
		}
		return nil
	}

	for ci, pc := range parsedCues {
		for _, ca := range pc.anchors {
			lowCA := strings.ToLower(ca)
			baseWeight := anchorWeight(ca)
			if exactIDs, ok := anchorByLower[lowCA]; ok {
				for _, aid := range exactIDs {
					matchedA := idx.Anchors[aid]
					w := baseWeight
					if matchedA == ca {
						w += 1.0
					}
					if err := addPostingSeeds(aid, matchedA, pc.raw, w, ci); err != nil {
						return AssociateResult{}, err
					}
				}
				continue
			}
			// Path suffix/basename fallback.
			if pval, ok := strings.CutPrefix(ca, "path:"); ok {
				lowP := strings.ToLower(pval)
				baseP := strings.ToLower(path.Base(pval))
				for _, aid := range allPathAnchorIDs {
					idxPath := idx.Anchors[aid]
					idxVal := strings.ToLower(strings.TrimPrefix(idxPath, "path:"))
					if strings.HasSuffix(idxVal, "/"+lowP) || strings.HasSuffix(lowP, "/"+idxVal) {
						if err := addPostingSeeds(aid, idxPath, pc.raw, 18.0, ci); err != nil {
							return AssociateResult{}, err
						}
					} else if !genericFileNames[baseP] && len(baseP) >= 8 && strings.ToLower(path.Base(idxVal)) == baseP {
						if err := addPostingSeeds(aid, idxPath, pc.raw, 14.0, ci); err != nil {
							return AssociateResult{}, err
						}
					}
				}
			}
		}
	}

	// Step 2: Per-cue multilingual BM25 & QueryPlan epicenter injection.
	// Entries and laws are scored in-memory; sessions are shortlisted via the
	// incremental session_catalog@1 inverted index (and, strictly under excludeLowTrust
	// without controller pubkeys, augmented with clause/concept-calibrated recall-v1
	// owner-plane "o:" postings so genuine SpanOwner turns buried behind hundreds of
	// low-trust assistant/tool logs are rescued without distorting BM25 calibration or
	// starving recent 'agy-*'/'z-*' sessions behind lexicographically earlier '2025-*' IDs).
	sessFilterOpts := SessionSearchOptions{
		Scope:     opts.Scope,
		Model:     opts.Model,
		ActorRole: opts.Role,
	}
	prioritizeSessionCandidates := func(q SearchQuery, qp *QueryPlan, baseCands []SessionCatalogEntry, capN int) (initial []SessionCatalogEntry, extraOwner []SessionCatalogEntry, ownerBounded bool) {
		if opts.referenceFullEvalForTest || !excludeLowTrust || hasPubKeys || recallView == nil || cat == nil || len(q.Clauses) == 0 {
			return baseCands, nil, false
		}

		// Decompose query targets into logical units so OR-synonyms inside a single
		// ConceptGroup (e.g. PROGRESS = {"进度","进展","progress","checkpoint"}) count as
		// ONE logical unit (taking max synonym BM25 rather than summing synonyms), while
		// multi-word/hyphenated clauses (e.g. "sula-bio" + "backup") require full sub-token
		// coverage per clause rather than inflating split sub-tokens.
		type ownerAlt struct {
			toks  []string
			isCJK bool
		}
		type ownerUnit struct {
			alts []ownerAlt
		}
		var units []ownerUnit
		allUnitsTokenized := qp == nil || !qp.HasGroup("VERSION")
		tokSet := map[string]struct{}{}
		addAlt := func(raw string, isCJK bool) (ownerAlt, bool) {
			toks := TokenizeRecallUnique(raw)
			if len(toks) == 0 {
				return ownerAlt{}, false
			}
			for _, tk := range toks {
				tokSet[tk] = struct{}{}
			}
			return ownerAlt{toks: toks, isCJK: isCJK}, true
		}

		if qp != nil {
			for _, p := range qp.Protected {
				alt, ok := addAlt(p.Raw, containsUnspacedOrHangul(p.Raw))
				if !ok {
					allUnitsTokenized = false
					continue
				}
				units = append(units, ownerUnit{alts: []ownerAlt{alt}})
			}
			for _, r := range qp.Residual {
				alt, ok := addAlt(r.Raw, r.IsCJK)
				if !ok {
					allUnitsTokenized = false
					continue
				}
				units = append(units, ownerUnit{alts: []ownerAlt{alt}})
			}
			for _, g := range qp.Groups {
				var gAlts []ownerAlt
				for _, ct := range g.Terms {
					if ct.IsNeighbor {
						continue
					}
					if alt, ok := addAlt(ct.Term, containsUnspacedOrHangul(ct.Term)); ok {
						gAlts = append(gAlts, alt)
					}
				}
				if len(gAlts) == 0 {
					allUnitsTokenized = false
					continue
				}
				units = append(units, ownerUnit{alts: gAlts})
			}
		}
		if len(units) == 0 {
			allUnitsTokenized = qp == nil || !qp.HasGroup("VERSION")
			for _, cl := range q.Clauses {
				alt, ok := addAlt(cl.Raw, cl.IsCJK)
				if !ok {
					allUnitsTokenized = false
					continue
				}
				units = append(units, ownerUnit{alts: []ownerAlt{alt}})
			}
		}

		if len(tokSet) == 0 {
			var withOwner, lowOnly []SessionCatalogEntry
			for _, ce := range baseCands {
				if dID, ok := recallView.BySID[ce.SessionID]; ok && recallView.Cards[dID].OwnerTurns == 0 {
					if len(lowOnly) < 4 {
						lowOnly = append(lowOnly, ce)
					}
					continue
				}
				withOwner = append(withOwner, ce)
			}
			if len(withOwner) > 0 {
				return withOwner, nil, false
			}
			return lowOnly, nil, false
		}

		numCards := float64(max(1, len(recallView.Cards)))
		tokIDF := make(map[string]float64, len(tokSet))
		docTokTF := map[int]map[string]int{}
		for tk := range tokSet {
			postings := recallView.LookupPostings("o:" + tk)
			df := float64(len(postings))
			idf := math.Log(1.0 + (numCards-df+0.5)/(df+0.5))
			if idf < 0.1 {
				idf = 0.1
			}
			tokIDF[tk] = idf
			for _, p := range postings {
				if p.DocID < 0 || p.DocID >= len(recallView.Cards) {
					continue
				}
				m := docTokTF[p.DocID]
				if m == nil {
					m = make(map[string]int, len(tokSet))
					docTokTF[p.DocID] = m
				}
				m[tk] += p.TF
			}
		}

		type rankedOwner struct {
			entry        SessionCatalogEntry
			unitsCovered int
			bm25Score    float64
			cardLastTS   int64
		}
		var fullOwner, partialOwner []rankedOwner
		ownerMatchedSID := make(map[string]bool, len(docTokTF))
		totalUnits := len(units)

		for docID, tfMap := range docTokTF {
			card := recallView.Cards[docID]
			sIdx, ok := cat.sessionIndexByID(card.SID)
			if !ok {
				continue
			}
			se := cat.Sessions[sIdx]
			if se.TurnCount <= 0 || !catalogEntryMatchesFilters(se, sessFilterOpts) {
				continue
			}
			covered := 0
			scoreSum := 0.0
			for _, u := range units {
				unitHit := false
				bestAltScore := 0.0
				for _, alt := range u.alts {
					hitToks := 0
					altScore := 0.0
					for _, tk := range alt.toks {
						if tf := tfMap[tk]; tf > 0 {
							hitToks++
							tfF := float64(tf)
							altScore += tokIDF[tk] * (tfF * 2.2) / (tfF + 1.2)
						}
					}
					needed := len(alt.toks)
					if alt.isCJK && needed > 1 {
						needed = (needed + 1) / 2
					}
					if hitToks >= needed {
						unitHit = true
						if altScore > bestAltScore {
							bestAltScore = altScore
						}
					} else if !unitHit && altScore*0.35 > bestAltScore {
						bestAltScore = altScore * 0.35
					}
				}
				if unitHit {
					covered++
				}
				scoreSum += bestAltScore
			}
			if covered == 0 && qp == nil {
				continue
			}
			ownerMatchedSID[se.SessionID] = true
			ro := rankedOwner{
				entry:        se,
				unitsCovered: covered,
				bm25Score:    scoreSum,
				cardLastTS:   card.LastTS,
			}
			if totalUnits <= 1 || covered == totalUnits {
				fullOwner = append(fullOwner, ro)
			} else {
				partialOwner = append(partialOwner, ro)
			}
		}

		cmpOwner := func(a, b rankedOwner) int {
			if a.unitsCovered != b.unitsCovered {
				return b.unitsCovered - a.unitsCovered
			}
			qa, qb := quantizeScore(a.bm25Score), quantizeScore(b.bm25Score)
			if qa != qb {
				if qa > qb {
					return -1
				}
				return 1
			}
			if n := strings.Compare(b.entry.LastTS, a.entry.LastTS); n != 0 {
				return n
			}
			if a.cardLastTS != b.cardLastTS {
				if a.cardLastTS > b.cardLastTS {
					return -1
				}
				return 1
			}
			if a.entry.MtimeNano != b.entry.MtimeNano {
				if a.entry.MtimeNano > b.entry.MtimeNano {
					return -1
				}
				return 1
			}
			return strings.Compare(a.entry.SessionID, b.entry.SessionID)
		}
		slices.SortFunc(fullOwner, cmpOwner)
		slices.SortFunc(partialOwner, cmpOwner)

		var baseNonOwner []SessionCatalogEntry
		for _, ce := range baseCands {
			if !ownerMatchedSID[ce.SessionID] {
				baseNonOwner = append(baseNonOwner, ce)
			}
		}

		var primaryOwner []SessionCatalogEntry
		var secondaryOwner []SessionCatalogEntry
		for _, ro := range fullOwner {
			primaryOwner = append(primaryOwner, ro.entry)
		}
		if len(primaryOwner) == 0 || qp != nil {
			for _, ro := range partialOwner {
				primaryOwner = append(primaryOwner, ro.entry)
			}
		} else {
			for _, ro := range partialOwner {
				secondaryOwner = append(secondaryOwner, ro.entry)
			}
		}

		// Preserve natural ~24-session ScoreCorpus BM25 document frequency / avgLen
		// calibration (plus PlaneWarning(exclude_low_trust) coverage) by filling any
		// spare slots below min(capN, 24) from multi-clause-matched baseNonOwner
		// rather than shrinking ScoreCorpus N to a tiny 2-3 session subset or
		// polluting N with 1-clause partial matches.
		calibTarget := min(capN, max(len(primaryOwner)+4, 24))
		if allUnitsTokenized {
			if len(primaryOwner) <= capN {
				out := slices.Clone(primaryOwner)
				for i := 0; i < len(baseNonOwner) && len(out) < calibTarget; i++ {
					out = append(out, baseNonOwner[i])
				}
				rest := slices.Clone(secondaryOwner)
				if len(rest) > maxAssociateOpenedSIDs {
					rest = rest[:maxAssociateOpenedSIDs]
				}
				return out, rest, true
			}
			initPart := slices.Clone(primaryOwner[:capN])
			rest := slices.Clone(primaryOwner[capN:min(len(primaryOwner), maxAssociateOpenedSIDs)])
			for _, se := range secondaryOwner {
				if len(rest) >= maxAssociateOpenedSIDs {
					break
				}
				rest = append(rest, se)
			}
			for i := 0; i < len(baseNonOwner) && i < 4; i++ {
				rest = append(rest, baseNonOwner[i])
			}
			return initPart, rest, true
		}

		out := make([]SessionCatalogEntry, 0, capN)
		for _, ce := range primaryOwner {
			out = append(out, ce)
			if len(out) >= capN {
				return out, nil, false
			}
		}
		for i := 0; i < len(baseNonOwner) && len(out) < calibTarget; i++ {
			out = append(out, baseNonOwner[i])
		}
		for _, ce := range secondaryOwner {
			if len(out) >= capN {
				break
			}
			out = append(out, ce)
		}
		return out, nil, false
	}

	for ci, pc := range parsedCues {
		qp := cuePlans[ci]
		if qp.EmptyAfterStrip {
			continue
		}
		if cueUsesPlanGate[ci] {
			prepareLexicalCorpora()
			// Inject bounded direct seeds from QueryPlan-admitted entries.
			for eid, rf := range cueEligibleEntries[ci] {
				if !rf.Eligible {
					continue
				}
				norm := min(18.0, 0.16*rf.FinalScore)
				if norm < 2.5 {
					continue
				}
				ref := "entry:" + eid
				nid, ok := graph.lookupNodeID(ref)
				if !ok {
					continue
				}
				addOrBoostSeed(pc.raw, splatSeed{
					channelKey: lexChannelKey(cueFacetIdx[ci], ref),
					nodeID:     nid,
					energy:     norm,
					cueRaw:     pc.raw,
					facetIdx:   cueFacetIdx[ci],
					isLexical:  true,
				}, true)
			}
			// Laws under QueryPlan admission gate.
			pureLawQuery := len(qp.Residual) == 0 && len(qp.Protected) == 0 && len(qp.Groups) == 1 && qp.Groups[0].ID == "LAW"
			for _, r := range laws.Rules {
				sc := MatchQueryPlanText(qp, r.Text)
				var norm float64
				if sc > 0 {
					norm = min(18.0, 0.16*sc)
				} else if pureLawQuery {
					norm = 14.0
					if r.Scope == "core" {
						norm = 16.0
					}
				}
				if norm < 2.5 {
					continue
				}
				ref := "law:" + r.ID
				nid, ok := graph.lookupNodeID(ref)
				if !ok {
					continue
				}
				addOrBoostSeed(pc.raw, splatSeed{
					channelKey: lexChannelKey(cueFacetIdx[ci], ref),
					nodeID:     nid,
					energy:     norm,
					cueRaw:     pc.raw,
					facetIdx:   cueFacetIdx[ci],
					isLexical:  true,
				}, true)
			}
			// Sessions under QueryPlan admission gate with cross-lingual preselect,
			// bounded backfill beyond initial 96-SID window (R4/Q1), and P0.3 span-level admission.
			if cat != nil && len(cat.Sessions) > 0 && opts.Layer != "grain" && !peerForbidsSessions && qp.HasContentTargets() {
				preQ := ExpandQueryForSessionPreselect(qp)
				if len(preQ.Clauses) == 0 {
					continue
				}
				initWindow := 96
				if opts.referenceMaxWindowForTest > 0 {
					initWindow = opts.referenceMaxWindowForTest
				}
				rawCandEntries, totalMatched, cErr := candidateSessionsWithCatalog(s, h, cfg, cat, preQ, SessionSearchOptions{
					Query:     pc.raw,
					Scope:     opts.Scope,
					Model:     opts.Model,
					ActorRole: opts.Role,
				}, time.Time{}, time.Time{}, nil, initWindow, allowWriteCache)
				if cErr != nil {
					return AssociateResult{}, cErr
				}
				candEntries, extraOwnerEntries, ownerBounded := prioritizeSessionCandidates(preQ, &qp, rawCandEntries, initWindow)
				// Score the full candidate batch in ONE ScoreCorpus pass so BM25 corpus N/IDF
				// stays calibrated identically to f3244fb/abe782c and early '2025-*' sessions
				// never truncate recent high-score 'agy-*'/'z-*' sessions mid-batch.
				scoreSessionBatch := func(batch []SessionCatalogEntry) (int, error) {
					var turnRefs []string
					var turnLocs []sessionTurnLoc
					var sessDocs []SearchDocument
					for _, ce := range batch {
						res, withinBudget, lErr := loadSessionSIDCached(ce)
						if lErr != nil {
							return 0, lErr
						}
						if !withinBudget {
							if opts.testLoopEvents != nil {
								*opts.testLoopEvents = append(*opts.testLoopEvents, "plan:deny:"+ce.SessionID)
							}
							continue
						}
						if opts.testLoopEvents != nil {
							*opts.testLoopEvents = append(*opts.testLoopEvents, "plan:score:"+ce.SessionID)
						}
						for _, tl := range res.turns {
							turnRefs = append(turnRefs, tl.turn.Ref())
							turnLocs = append(turnLocs, tl)
							sessDocs = append(sessDocs, SearchDocument{
								Title:       tl.title,
								Topic:       tl.topic,
								Tags:        strings.Join(tl.turn.Tags, " "),
								Summary:     tl.turn.Summary,
								Body:        tl.turn.Content,
								ActiveBoost: 1.0,
							})
						}
					}
					seeded := 0
					if len(sessDocs) > 0 {
						planScores := ScoreSessionDocsWithPlan(qp, sessDocs)
						hasAnyPlanHit := false
						for _, pm := range planScores {
							if pm.Score > 0 {
								hasAnyPlanHit = true
								break
							}
						}
						var bm25Scores []SearchMatch
						if hasAnyPlanHit {
							bm25Scores = ScoreCorpus(qp.Content, sessDocs)
						}
						for i, pm := range planScores {
							if pm.Score <= 0 {
								continue
							}
							sc := pm.Score
							exactPhrase := false
							coveredClauses := 1
							matchedTerms := pm.MatchedTerms
							if i < len(bm25Scores) && bm25Scores[i].Score > 0 {
								sc += bm25Scores[i].Score
								exactPhrase = bm25Scores[i].ExactPhraseHit
								coveredClauses = max(coveredClauses, bm25Scores[i].CoveredClauses)
								matchedTerms = unique(append(matchedTerms, bm25Scores[i].MatchedTerms...))
							}
							if isMultiTermQuery && coveredClauses <= 1 && isOnlyShortAcronymMatch(pc.raw, matchedTerms) {
								continue
							}
							ref := turnRefs[i]
							admitted, spanMult, withholdReason, isPasteFold := classifySessionAdmission(ref, turnLocs[i], false)
							if !admitted {
								if withholdReason != "" {
									recordNode(ref, "sessions", DispWithheld, withholdReason)
								} else if isPasteFold {
									pasteSpansSet[ref] = true
									recordNode(ref, "sessions", DispFolded, "")
								}
								continue
							}
							// S1-6: Grant structured direct elevation ONLY when the turn carries explicit
							// structured VERSION/value evidence (NEVER infer from raw score >= 14.0,
							// which bare lexical titles like "版本协商记录" can also reach!).
							isStructuredVal := pm.StructuredVerHit || pm.SatisfiesValueType
							norm := min(16.0, max(10.5, sc*0.75))
							if isStructuredVal {
								norm = min(18.0, max(12.5, sc*0.85))
							}
							if exactPhrase {
								norm = min(20.0, max(16.0, sc*0.80))
							}
							norm *= spanMult
							if isStructuredVal && norm < 6.5 {
								// Keep explicitly admitted structured version/value turns (e.g. IncludeLowTrust
								// SpanAssistant) above MinAssociationScore=6.0 while still ranking well below
								// SpanOwner (12.5..18.0) and curated entries.
								norm = 6.5
							}
							if norm < 2.5 {
								continue
							}
							nid, ok := graph.lookupNodeID(ref)
							if !ok {
								continue
							}
							recordNode(ref, "sessions", DispFolded, "")
							if isStructuredVal && pm.Score > directSessionScore[ref] {
								directSessionScore[ref] = pm.Score
							}
							addOrBoostSeed(pc.raw, splatSeed{
								channelKey: lexChannelKey(cueFacetIdx[ci], ref),
								nodeID:     nid,
								energy:     norm,
								cueRaw:     pc.raw,
								facetIdx:   cueFacetIdx[ci],
								isLexical:  true,
							}, exactPhrase)
							seeded++
						}
					}
					return seeded, nil
				}
				seeded, bErr := scoreSessionBatch(candEntries)
				if bErr != nil {
					return AssociateResult{}, bErr
				}
				// S1-5: Compare against normalized `limit` (default 5) and share the request-wide
				// 512 unique SID budget across all cues, anchor seeds, backfills, and materialization!
				if seeded < limit {
					remBudget := maxAssociateOpenedSIDs - len(openedSIDs)
					if ownerBounded {
						if remBudget > 0 && len(extraOwnerEntries) > 0 {
							deltaEntries := extraOwnerEntries
							if len(deltaEntries) > remBudget {
								deltaEntries = deltaEntries[:remBudget]
							}
							if _, bErr2 := scoreSessionBatch(deltaEntries); bErr2 != nil {
								return AssociateResult{}, bErr2
							}
						}
					} else if totalMatched > len(rawCandEntries) {
						backfillCap := min(totalMatched, maxAssociateOpenedSIDs)
						if remBudget > 0 && backfillCap > len(rawCandEntries) {
							seenSIDs := make(map[string]struct{}, len(candEntries))
							for _, ce := range candEntries {
								seenSIDs[ce.SessionID] = struct{}{}
							}
							moreEntries, _, bErr := candidateSessionsWithCatalog(s, h, cfg, cat, preQ, SessionSearchOptions{
								Query:     pc.raw,
								Scope:     opts.Scope,
								Model:     opts.Model,
								ActorRole: opts.Role,
							}, time.Time{}, time.Time{}, nil, backfillCap, allowWriteCache)
							if bErr != nil {
								return AssociateResult{}, bErr
							}
							var deltaEntries []SessionCatalogEntry
							for _, me := range moreEntries {
								if excludeLowTrust && !hasPubKeys && recallView != nil {
									if dID, ok := recallView.BySID[me.SessionID]; ok && recallView.Cards[dID].OwnerTurns == 0 {
										continue
									}
								}
								if _, dup := seenSIDs[me.SessionID]; !dup {
									seenSIDs[me.SessionID] = struct{}{}
									deltaEntries = append(deltaEntries, me)
									if len(deltaEntries) >= remBudget {
										break
									}
								}
							}
							if len(deltaEntries) > 0 {
								if _, bErr2 := scoreSessionBatch(deltaEntries); bErr2 != nil {
									return AssociateResult{}, bErr2
								}
							}
						}
					}
				}
			}
			continue
		}

		if pc.lexicalPhrase == "" {
			continue
		}
		if (pc.isPath || pc.isError || pc.isSymbol) && cueAnchorMatched[pc.raw] {
			continue
		}
		q := ParseSearchQuery(pc.lexicalPhrase)
		if len(q.Clauses) == 0 {
			continue
		}
		prepareLexicalCorpora()

		if len(entryDocs) > 0 {
			scores := ScoreCorpus(q, entryDocs)
			for i, m := range scores {
				if m.Score <= 0 || !lexicalHitPassesCoverage(q, m) {
					continue
				}
				norm := min(18.0, m.Score*0.50)
				if m.ExactPhraseHit {
					norm = min(24.0, max(21.0, m.Score*0.70))
				}
				if norm < 2.5 {
					continue
				}
				e := activeEntries[i]
				ref := "entry:" + entryNodeRef(e, multiSeal)
				nid, ok := graph.lookupNodeID(ref)
				if !ok {
					continue
				}
				addOrBoostSeed(pc.raw, splatSeed{
					channelKey: lexChannelKey(cueFacetIdx[ci], ref),
					nodeID:     nid,
					energy:     norm,
					cueRaw:     pc.raw,
					facetIdx:   cueFacetIdx[ci],
					isLexical:  true,
				}, m.ExactPhraseHit)
			}
		}

		if len(lawDocs) > 0 {
			scores := ScoreCorpus(q, lawDocs)
			for i, m := range scores {
				if m.Score <= 0 || !lexicalHitPassesCoverage(q, m) {
					continue
				}
				norm := min(18.0, m.Score*0.52)
				if m.ExactPhraseHit {
					norm = min(24.0, max(21.0, m.Score*0.72))
				}
				if norm < 2.5 {
					continue
				}
				r := laws.Rules[i]
				ref := "law:" + r.ID
				nid, ok := graph.lookupNodeID(ref)
				if !ok {
					continue
				}
				addOrBoostSeed(pc.raw, splatSeed{
					channelKey: lexChannelKey(cueFacetIdx[ci], ref),
					nodeID:     nid,
					energy:     norm,
					cueRaw:     pc.raw,
					facetIdx:   cueFacetIdx[ci],
					isLexical:  true,
				}, m.ExactPhraseHit)
			}
		}

		// Shortlist top candidate sessions via merged catalog or fast binary postings cache,
		// prioritizing owner-plane ("o:") matches under excludeLowTrust so genuine SpanOwner turns are never drowned out.
		if cat != nil && len(cat.Sessions) > 0 && opts.Layer != "grain" && !peerForbidsSessions {
			lexWindow := 24
			if opts.referenceMaxWindowForTest > 0 {
				lexWindow = opts.referenceMaxWindowForTest
			}
			rawCandEntries, _, cErr := candidateSessionsWithCatalog(s, h, cfg, cat, q, SessionSearchOptions{
				Query:     pc.lexicalPhrase,
				Scope:     opts.Scope,
				Model:     opts.Model,
				ActorRole: opts.Role,
			}, time.Time{}, time.Time{}, nil, lexWindow, allowWriteCache)
			if cErr != nil {
				return AssociateResult{}, cErr
			}
			candEntries, _, _ := prioritizeSessionCandidates(q, nil, rawCandEntries, lexWindow)
			var turnRefs []string
			var turnLocs []sessionTurnLoc
			var sessDocs []SearchDocument
			for _, ce := range candEntries {
				res, withinBudget, lErr := loadSessionSIDCached(ce)
				if lErr != nil {
					return AssociateResult{}, lErr
				}
				if !withinBudget {
					if opts.testLoopEvents != nil {
						*opts.testLoopEvents = append(*opts.testLoopEvents, "lex:deny:"+ce.SessionID)
					}
					continue
				}
				if opts.testLoopEvents != nil {
					*opts.testLoopEvents = append(*opts.testLoopEvents, "lex:score:"+ce.SessionID)
				}
				for _, tl := range res.turns {
					turnRefs = append(turnRefs, tl.turn.Ref())
					turnLocs = append(turnLocs, tl)
					sessDocs = append(sessDocs, SearchDocument{
						Title:       tl.title,
						Topic:       tl.topic,
						Tags:        strings.Join(tl.turn.Tags, " "),
						Summary:     tl.turn.Summary,
						Body:        tl.turn.Content,
						ActiveBoost: 1.0,
					})
				}
			}
			if len(sessDocs) > 0 {
				scores := ScoreCorpus(q, sessDocs)
				for i, m := range scores {
					if m.Score <= 0 || !lexicalHitPassesCoverage(q, m) {
						continue
					}
					// Guard: on multi-term queries, do not let an ungrounded 3-letter uppercase
					// acronym alone pass as a lexical session seed.
					if isMultiTermQuery && m.CoveredClauses <= 1 && isOnlyShortAcronymMatch(pc.raw, m.MatchedTerms) {
						continue
					}
					ref := turnRefs[i]
					admitted, spanMult, withholdReason, isPasteFold := classifySessionAdmission(ref, turnLocs[i], false)
					if !admitted {
						if withholdReason != "" {
							recordNode(ref, "sessions", DispWithheld, withholdReason)
						} else if isPasteFold {
							pasteSpansSet[ref] = true
							recordNode(ref, "sessions", DispFolded, "")
						}
						continue
					}
					norm := min(16.0, m.Score*0.44)
					if m.ExactPhraseHit {
						norm = min(20.0, max(16.0, m.Score*0.60))
					}
					norm *= spanMult
					if norm < 2.5 {
						continue
					}
					nid, ok := graph.lookupNodeID(ref)
					if !ok {
						continue
					}
					recordNode(ref, "sessions", DispFolded, "")
					addOrBoostSeed(pc.raw, splatSeed{
						channelKey: lexChannelKey(cueFacetIdx[ci], ref),
						nodeID:     nid,
						energy:     norm,
						cueRaw:     pc.raw,
						facetIdx:   cueFacetIdx[ci],
						isLexical:  true,
					}, m.ExactPhraseHit)
				}
			}
		}
	}

	// Step 2.5 (v1.1 Modules A & B): Slot Gravity current-state resolution + Shape@1 structural channel.
	var resolvedSlots []SlotMatch
	var slotCards []string
	var slotCardProvs []string
	var premiseMirrors []string
	var premiseMirrorProvs []string
	if len(cleanCues) > 0 && slotIdx != nil && len(slotIdx.Slots) > 0 {
		rawQuery := strings.Join(cleanCues, " ")
		resolvedSlots = slotIdx.ResolveSlotsForQuery(rawQuery, 3)
		for i := range resolvedSlots {
			sm := &resolvedSlots[i]
			if opts.PeerScope != nil {
				headEntry, hasHead := entryByID[sm.Slot.Head]
				if !hasHead || !opts.PeerScope.AllowsEntry(headEntry, EffectiveSubjectKey(headEntry, amend)) {
					continue
				}
			}
			if combinedPlan.Intent == IntentCurrent && (opts.PeerScope == nil || opts.PeerScope.SessionsAllowed()) {
				if ch := s.FindFreshTailChallenger(h, cfg, cat, sm.Slot); ch != nil {
					sm.Slot.Challenger = ch
				}
			}
			cardProv := slotProvenanceForCard(sm.Slot, entryByID, hasCtrl)
			if sm.PremiseConflict != "" {
				premiseMirrors = append(premiseMirrors, policy.Redact(sm.PremiseConflict).Text)
				premiseMirrorProvs = append(premiseMirrorProvs, cardProv)
			}
			if combinedPlan.Intent == IntentCurrent {
				slotCards = append(slotCards, policy.Redact(FormatSlotAnswerCard(sm.Slot, sm.PremiseConflict)).Text)
				slotCardProvs = append(slotCardProvs, cardProv)
				// Boost resolved slot Head so current value wins cleanly over stale mentions.
				if sm.Slot.Head != "" {
					if nid, ok := graph.lookupNodeID("entry:" + sm.Slot.Head); ok {
						addOrBoostSeed(rawQuery, splatSeed{
							channelKey: "slot:" + sm.Slot.Key,
							nodeID:     nid,
							energy:     20.0,
							cueRaw:     rawQuery,
							rootAnchor: "subject:" + sm.Slot.Key,
						}, true)
					}
				}
			}
		}
	}

	// Shape@1 structural resonance channel (explicit opts.Shape or zero-cooperation seed vote).
	queryShape := explicitQueryShape
	if queryShape.IsEmpty() && shapeIdx != nil && shapeIdx.N >= 2 && len(seeds) >= 2 {
		type scoredSeed struct {
			eid    string
			energy float64
		}
		var lexSeeds []scoredSeed
		for _, sd := range seeds {
			n := idx.Nodes[sd.nodeID]
			if n.Kind == NodeKindEntry {
				if e, ok := entryByNodeRef[n.Ref]; ok && !e.Erased {
					lexSeeds = append(lexSeeds, scoredSeed{eid: e.ID, energy: sd.energy})
				}
			}
		}
		slices.SortFunc(lexSeeds, func(a, b scoredSeed) int {
			if a.energy != b.energy {
				if a.energy > b.energy {
					return -1
				}
				return 1
			}
			return strings.Compare(a.eid, b.eid)
		})
		var topIDs []string
		seenSeed := map[string]bool{}
		for _, ls := range lexSeeds {
			if !seenSeed[ls.eid] {
				seenSeed[ls.eid] = true
				topIDs = append(topIDs, ls.eid)
				if len(topIDs) >= 5 {
					break
				}
			}
		}
		queryShape = shapeIdx.VoteShapeFromSeeds(topIDs)
	}
	var shapeMatches []ShapeMatch
	if !queryShape.IsEmpty() && shapeIdx != nil {
		// Record which nodes already received lexical/anchor seeds so hybrid cues+shape
		// acts strictly as additive structural resonance without washing out Rank #1 cues.
		cueSeededNodes := make(map[int32]bool, len(seeds))
		for _, sd := range seeds {
			cueSeededNodes[sd.nodeID] = true
		}
		hasLexCues := len(cleanCues) > 0

		shapeMatches = shapeIdx.QueryResonance(queryShape, fold.Canonical, nil, max(limit, 5))
		matchedIDs := make(map[string]bool, len(shapeMatches))
		for _, sm := range shapeMatches {
			matchedIDs[sm.EntryID] = true
			e, ok := entryByNodeRef[sm.EntryID]
			if !ok || entryFilteredOut(e) {
				continue
			}
			nref := entryNodeRef(e, multiSeal)
			nid, ok := graph.lookupNodeID("entry:" + nref)
			if !ok {
				continue
			}
			var amp float64
			if !hasLexCues {
				amp = 7.0 + 5.0*sm.NormScore
			} else if cueSeededNodes[nid] {
				amp = 4.0 + 3.0*sm.NormScore
			} else {
				// True cross-domain explicit Shape@1 sibling: strong enough to surface in Top-5
				// (> MinAssociationScore=6.0), never enough to wash out a multi-anchor Rank #1 cue hit.
				amp = 6.5 + 3.0*sm.NormScore
			}
			addOrBoostSeed("shape:"+strings.Join(sm.SharedSlugs, "+"), splatSeed{
				channelKey:   "shape:" + sm.EntryID,
				nodeID:       nid,
				energy:       amp,
				cueRaw:       strings.Join(sm.SharedSlugs, "+"),
				rootAnchor:   strings.Join(sm.SharedSlugs, "+"),
				isStructural: true,
			}, true)
		}

		// Cold-start soft Shape@1 fallback on untagged legacy ledgers:
		// when explicit cues exist, ONLY reinforce already cue-seeded entries (additive positive resonance)
		// so unlabelled/distractor entries never knock a told:human Rank #1 off the top!
		if !explicitQueryShape.IsEmpty() && len(shapeMatches) < max(limit, 5) {
			softMatches := QuerySoftResonance(queryShape, fold.Canonical, matchedIDs, max(limit, 5))
			for _, sm := range softMatches {
				e, ok := entryByNodeRef[sm.EntryID]
				if !ok || entryFilteredOut(e) {
					continue
				}
				nref := entryNodeRef(e, multiSeal)
				nid, ok := graph.lookupNodeID("entry:" + nref)
				if !ok {
					continue
				}
				if hasLexCues && len(cueSeededNodes) > 0 && !cueSeededNodes[nid] {
					continue
				}
				amp := 2.0 + 2.5*sm.NormScore
				if !hasLexCues || len(cueSeededNodes) == 0 {
					amp = 6.2 + 2.5*sm.NormScore
				}
				addOrBoostSeed("shape-soft:"+strings.Join(sm.SharedSlugs, "+"), splatSeed{
					channelKey:   "shape-soft:" + sm.EntryID,
					nodeID:       nid,
					energy:       amp,
					cueRaw:       strings.Join(sm.SharedSlugs, "+"),
					rootAnchor:   strings.Join(sm.SharedSlugs, "+"),
					isStructural: true,
				}, true)
			}
		}
	}

	buildConservation := func() (*Conservation, []PlaneWarning, error) {
		cons := &Conservation{}
		planeTotal := map[string]int{}
		planeLowTrust := map[string]int{}
		for ref, disp := range nodeDisp {
			cons.Activated++
			plane := nodePlane[ref]
			planeTotal[plane]++
			switch disp {
			case DispShown:
				cons.Shown++
			case DispSuperseded:
				cons.Superseded++
			case DispWithheld:
				reason := nodeWithholdReason[ref]
				cons.AddWithheld(reason)
				if reason == "low-trust" {
					planeLowTrust[plane]++
				}
			default:
				cons.Folded++
			}
		}
		if err := cons.Check(); err != nil {
			return nil, nil, err
		}
		var warnings []PlaneWarning
		for _, pl := range []string{"curated", "sessions"} {
			if tot := planeTotal[pl]; tot > 0 && planeLowTrust[pl] == tot {
				warnings = append(warnings, PlaneWarning{
					Plane:  pl,
					Filter: "exclude_low_trust",
					Items:  tot,
					Hint:   "set include_low_trust=true",
				})
			}
		}
		return cons, warnings, nil
	}

	var deltaStatsPtr *DeltaStats
	if recallView != nil {
		d := recallView.Delta
		deltaStatsPtr = &d
	}

	// P3.4: Match local alias edges (exact normalized cue equality, max 3 per cue, 180d expiry).
	// Alias edges never relay in splat diffusion, carry zero authority, and never affect degField.
	var matchedAliases []AliasEdge
	if !peerForbidsSessions && opts.Layer != "grain" && len(mergedFacets) > 0 {
		seenAliasID := map[string]bool{}
		for _, f := range mergedFacets {
			if len(f) == 0 {
				continue
			}
			for _, edge := range MatchAliasEdges(h, f[0], s.now()) {
				if !seenAliasID[edge.ID] {
					seenAliasID[edge.ID] = true
					matchedAliases = append(matchedAliases, edge)
				}
			}
		}
	}

	if len(seeds) == 0 && len(cardSearch.Cards) == 0 && len(matchedAliases) == 0 {
		cons, warnings, cErr := buildConservation()
		if cErr != nil {
			return AssociateResult{}, cErr
		}
		hints := NearestConceptHints(cleanCues, entries, 8)
		for i := range hints {
			hints[i] = policy.Redact(hints[i]).Text
		}
		text := "no strong associations (quiet)\n"
		if len(hints) > 0 {
			text = fmt.Sprintf("no strong associations (quiet)\nvocab_hint: %s\n", strings.Join(hints, ", "))
		}
		_, modeChrome := DecideRecallMode(reqMode, nil, nil)
		return AssociateResult{
			EntityID:            cfg.EntityID,
			Cues:                cleanCues,
			IndexVersion:        idx.IndexVersion,
			Quiet:               true,
			VocabHint:           hints,
			Threshold:           MinAssociationScore,
			TotalMatched:        0,
			Items:               []AssociationCandidate{},
			Conservation:        cons,
			Warnings:            warnings,
			PasteSpans:          len(pasteSpansSet),
			NotSearchedSessions: notSearchedSessions,
			NotSearchedReason:   notSearchedReason,
			FacetCounts:         baseFacetCounts,
			DeltaStats:          deltaStatsPtr,
			Mode:                RecallModeLocate,
			ModeChrome:          modeChrome,
			Text:                text,
		}, nil
	}

	// Step 3: Anisotropic multi-hop damped diffusion + coherent wavefront superposition.
	var field map[int32]*splatFieldEntry
	if len(seeds) > 0 {
		field = graph.runSplatDiffusion(seeds, s.now())
	}

	canBoundRerank := s.Reranker == nil && !opts.referenceFullEvalForTest
	maxPhraseBoost := 0.0
	for _, c := range cleanCues {
		if len(strings.ToLower(strings.TrimSpace(c))) >= 4 {
			maxPhraseBoost = 2.0
			break
		}
	}
	maxRerankScoreUpperBound := func(baseScore float64, fe *splatFieldEntry) float64 {
		ub := baseScore
		if n := len(fe.matchedCues); n > 1 {
			ub *= 1.0 + 0.14*float64(min(n-1, 4))
		}
		if n := len(fe.matchedAnchors); n > 1 {
			ub *= 1.0 + 0.10*float64(min(n-1, 4))
		}
		if fe.causalLinks > 0 && ub > 0 {
			ub += min(3.0, 0.75*float64(fe.causalLinks))
		}
		ub += maxPhraseBoost
		return ub
	}
	cardSearchSIDs := make(map[string]bool, len(cardSearch.Cards))
	for _, sc := range cardSearch.Cards {
		cardSearchSIDs[sc.Card.SID] = true
	}

	preMaxCuratedScore := 0.0
	preMaxSessionSplat := 0.0
	preLexicalMatchedSIDs := map[string]bool{}
	handledSessionNodes := map[int32]bool{}

	// Pre-filter and load only top winning session turns from disk (avoiding full-corpus I/O).
	var sessionFieldEntries []*splatFieldEntry
	for _, fe := range field {
		if fe.kind == "session" && fe.totalEnergy > 0 {
			sessionFieldEntries = append(sessionFieldEntries, fe)
		}
	}
	sessionFieldMeta := func(fe *splatFieldEntry) (lastTS string, mtime int64, turnSeq int) {
		if tl, ok := loadedTurns[fe.id]; ok && tl.turn.Timestamp != "" {
			lastTS = tl.turn.Timestamp
			turnSeq = tl.turn.TurnSeq
		}
		if cat != nil {
			if sr, ok := ParseSessionRef(fe.id); ok && sr.SessionID != "" {
				if turnSeq == 0 {
					turnSeq = sr.StartTurn
				}
				if sIdx, okIdx := cat.sessionIndexByID(sr.SessionID); okIdx {
					se := cat.Sessions[sIdx]
					if lastTS == "" {
						lastTS = se.LastTS
					}
					mtime = se.MtimeNano
				}
			}
		}
		return lastTS, mtime, turnSeq
	}
	slices.SortFunc(sessionFieldEntries, func(a, b *splatFieldEntry) int {
		if a.totalEnergy != b.totalEnergy {
			if a.totalEnergy > b.totalEnergy {
				return -1
			}
			return 1
		}
		la, ma, ta := sessionFieldMeta(a)
		lb, mb, tb := sessionFieldMeta(b)
		if n := strings.Compare(lb, la); n != 0 {
			return n
		}
		if ma != mb {
			if ma > mb {
				return -1
			}
			return 1
		}
		if ta != tb {
			return tb - ta
		}
		return strings.Compare(a.ref, b.ref)
	})
	maxSessionMaterialize := max(limit*6, 40)
	if opts.Scope != "" || opts.Model != "" || opts.Role != "" {
		maxSessionMaterialize = max(limit*20, 128)
	}
	if len(sessionFieldEntries) > maxSessionMaterialize {
		sessionFieldEntries = sessionFieldEntries[:maxSessionMaterialize]
	}
	keptSessionIDs := make(map[int32]bool, len(sessionFieldEntries))
	var missingRefs []string
	noSessionMetaFilter := opts.Scope == "" && opts.Model == "" && opts.Role == ""
	for _, fe := range sessionFieldEntries {
		if opts.Layer == "grain" || peerForbidsSessions {
			handledSessionNodes[fe.nodeID] = true
			continue
		}
		// Zero-I/O early prune for diffused session turns that mathematically cannot reach
		// MinAssociationScore even after maximum possible GraphLexicalReranker boosts.
		if canBoundRerank && !hasPubKeys && noSessionMetaFilter && cat != nil && int(fe.nodeID) < len(graph.nodes) {
			nm := graph.nodes[fe.nodeID]
			if nm.spanKnown {
				if sr, okSR := ParseSessionRef(fe.id); okSR && sr.SessionID != "" && sr.StartTurn > 0 && !cardSearchSIDs[sr.SessionID] {
					mult := 0.95
					if fe.diffusedEnergy >= 8.0 {
						mult = 1.05
					}
					candScore := math.Round(fe.totalEnergy*mult*1000) / 1000
					if maxRerankScoreUpperBound(candScore, fe) < MinAssociationScore {
						if interimAllowedSIDs == nil || interimAllowedSIDs[sr.SessionID] {
							if sIdx, okIdx := cat.sessionIndexByID(sr.SessionID); okIdx {
								se := cat.Sessions[sIdx]
								if se.Damaged == 0 && !slices.Contains(se.ErasedSeqs, sr.StartTurn) {
									isExact := fe.hop <= 1 && len(fe.matchedAnchors) > 0
									admitted := false
									withholdReason := ""
									isPasteFold := false
									switch nm.spanClass {
									case SpanOwner:
										markTraceSession(fe.id, StageAdmitted)
										admitted = true
									case SpanAssistant:
										if excludeLowTrust {
											withholdReason = "low-trust"
										} else {
											markTraceSession(fe.id, StageAdmitted)
											admitted = true
										}
									default:
										if !isExact || excludeLowTrust {
											isPasteFold = true
										} else {
											markTraceSession(fe.id, StageAdmitted)
											admitted = true
										}
									}
									if !admitted {
										if withholdReason != "" {
											recordNode(fe.ref, "sessions", DispWithheld, withholdReason)
										} else if isPasteFold {
											pasteSpansSet[fe.id] = true
											recordNode(fe.ref, "sessions", DispFolded, "")
										}
									} else {
										recordNode(fe.ref, "sessions", DispFolded, "")
										if candScore > preMaxSessionSplat {
											preMaxSessionSplat = candScore
										}
										preLexicalMatchedSIDs[sr.SessionID] = true
									}
									handledSessionNodes[fe.nodeID] = true
									continue
								}
							}
						}
					}
				}
			}
		}
		keptSessionIDs[fe.nodeID] = true
		if _, ok := loadedTurns[fe.id]; !ok {
			missingRefs = append(missingRefs, fe.id)
		}
	}
	if len(missingRefs) > 0 && cat != nil {
		for _, ref := range missingRefs {
			if _, _, lErr := loadSessionRefCached(ref); lErr != nil {
				return AssociateResult{}, lErr
			}
		}
	}

	// Step 4: Materialize AssociationCandidates with active-state & kind priority weighting.
	// Defer policy.Redact and snippet extraction strictly to candidates that can pass
	// MinAssociationScore after reranking.
	var candidates []AssociationCandidate
	qForSnippet := ParseSearchQuery(strings.Join(cleanCues, " "))
	redactMetadataSlice := func(in []string) []string {
		out := make([]string, len(in))
		for i, v := range in {
			out[i] = policy.Redact(v).Text
		}
		return out
	}

	for _, fe := range field {
		rawScore := fe.totalEnergy
		if rawScore <= 0 {
			continue
		}
		if fe.kind == "session" && (handledSessionNodes[fe.nodeID] || !keptSessionIDs[fe.nodeID]) {
			continue
		}
		cand := AssociationCandidate{
			Kind:        fe.kind,
			ID:          fe.id,
			Ref:         fe.ref,
			Hop:         fe.hop,
			Channels:    fe.channels,
			AnchorScore: fe.directEnergy,
			GraphScore:  fe.diffusedEnergy,
			CausalLinks: fe.causalLinks,
		}

		mult := 1.0
		switch fe.kind {
		case "law":
			if opts.Layer == "grain" || opts.Model != "" || opts.Role != "" {
				continue
			}
			r := lawByID[fe.id]
			if opts.PeerScope != nil && !opts.PeerScope.AllowsLawScope(r.Scope) {
				continue
			}
			recordNode(fe.ref, "laws", DispFolded, "")
			mult = 1.35
			candScore := math.Round(rawScore*mult*1000) / 1000
			if candScore > preMaxCuratedScore {
				preMaxCuratedScore = candScore
			}
			if canBoundRerank && maxRerankScoreUpperBound(candScore, fe) < MinAssociationScore {
				continue
			}
			cand.Scope = r.Scope
			cand.Title = policy.Redact(r.Text).Text
			cand.Snippet = cand.Title
			cand.Timestamp = r.UpdatedAt
			cand.EvidenceRefs = r.SourceRefs
			cand.Score = candScore
		case "entry":
			e, ok := entryByNodeRef[fe.id]
			if !ok || entryFilteredOutStructural(e) {
				continue
			}
			if excludeLowTrust && isLowTrustEntry(e) {
				recordNode(fe.ref, "curated", DispWithheld, "low-trust")
				continue
			}
			cand.ID = e.ID
			cand.EntryKind = e.Kind
			cand.TemporalLaw = e.EffectiveTemporalLaw()
			cand.Superseded = superseded[e.ID]
			cand.Contested = fold.ContestedSet[e.ID]
			// R1: Under current-state intent, block diffused superseded entries from
			// masquerading as active current truth (accounted as DispSuperseded).
			if combinedPlan.Intent == IntentCurrent && cand.Superseded {
				recordNode(fe.ref, "curated", DispSuperseded, "")
				continue
			}
			// Lock 3 B3 / C2: Any superseded "state" entry is accounted as DispSuperseded
			// even if its damped score falls below MinAssociationScore.
			if cand.Superseded && cand.TemporalLaw != "grain" {
				recordNode(fe.ref, "curated", DispSuperseded, "")
			} else {
				recordNode(fe.ref, "curated", DispFolded, "")
			}
			headID, isShadowFolded := slotIdx.ShadowFolded[e.ID]
			if isShadowFolded {
				if combinedPlan.Intent == IntentCurrent {
					mult = 0.20
				} else {
					mult = 0.50
				}
			} else if cand.Superseded {
				mult = 0.30
			} else if e.Kind == "observation" {
				mult = 0.45
			} else {
				switch e.Kind {
				case "boundary", "incident":
					mult = 1.25
				case "ethos":
					mult = 1.20
				case "decision", "correction", "resolution":
					mult = 1.15
				case "impression", "reflection", "question":
					mult = 1.05
				default:
					mult = 1.00
				}
				tier := humanTrustTier(e, hasCtrl)
				if tier == 2 {
					mult *= 1.24
				} else if tier == 1 {
					mult *= 1.18
				} else if e.SourceType == "imported" && isArchivedOrOverviewEntry(e) && len(e.Body) > 400 {
					mult *= 0.70
				}
			}
			candScore := math.Round(rawScore*mult*1000) / 1000
			if candScore > preMaxCuratedScore {
				preMaxCuratedScore = candScore
			}
			if canBoundRerank && maxRerankScoreUpperBound(candScore, fe) < MinAssociationScore {
				continue
			}
			cand.Topic = e.Topic
			cand.Scope = e.Scope
			cand.SourceType = e.SourceType
			cand.Provenance = e.Provenance
			if cand.Provenance == "" {
				cand.Provenance = e.SourceType
			}
			cand.ActorRole = e.ActorRole
			cand.Model = e.Model
			cand.Harness = e.Harness
			cand.Title = policy.Redact(e.Title).Text
			cand.Timestamp = e.EventTime.Time
			if cand.Timestamp == "" {
				cand.Timestamp = e.RecordedAt
			}
			if rf, ok := directEntryRF[fe.id]; ok && rf.Eligible {
				cand.IntentDirect = true
				cand.ExactTier = rf.ExactTier
				cand.CurrentTier = rf.CurrentTier
				cand.IntentScore = rf.FinalScore
				cand.TimeBasis = rf.TimeBasis
				if !rf.RankTime.IsZero() {
					cand.RankTimeUnix = rf.RankTime.UnixNano()
				}
			}
			cand.EvidenceRefs = e.EvidenceRefs
			for _, ref := range e.EvidenceRefs {
				if strings.HasPrefix(ref, "session:") {
					cand.SessionRefs = append(cand.SessionRefs, ref)
				}
			}
			cand.ViaPaths = redactMetadataSlice(fe.viaPaths)
			cand.MatchedAnchors = redactMetadataSlice(fe.matchedAnchors)
			cand.MatchedCues = redactMetadataSlice(fe.matchedCues)
			cand.Via = redactMetadataSlice(fe.viaTags)
			redBody := policy.Redact(e.Body).Text
			cand.Snippet = ExtractSnippet(redBody, qForSnippet, cand.MatchedAnchors, 200)
			if isShadowFolded {
				hShort := headID[:min(len(headID), 12)]
				cand.Snippet = fmt.Sprintf("~superseded by %s · %s", hShort, cand.Snippet)
			}
			cand.Score = candScore
			candidates = append(candidates, cand)
			continue
		case "session":
			if opts.Layer == "grain" || peerForbidsSessions {
				continue
			}
			if loadedTurnBadDigest[fe.id] {
				recordNode(fe.ref, "sessions", DispWithheld, "bad-digest")
				continue
			}
			tl, ok := loadedTurns[fe.id]
			if !ok || tl.turn.Erased {
				continue
			}
			// Diffused session turns arriving via hop>=2 must still pass span-level trust admission.
			admitted, _, withholdReason, isPasteFold := classifySessionAdmission(fe.id, tl, fe.hop <= 1 && len(fe.matchedAnchors) > 0)
			if !admitted {
				if withholdReason != "" {
					recordNode(fe.ref, "sessions", DispWithheld, withholdReason)
				} else if isPasteFold {
					pasteSpansSet[fe.id] = true
					recordNode(fe.ref, "sessions", DispFolded, "")
				}
				continue
			}
			if !matchesScopeFilter(tl.turn.Scope, opts.Scope) || !matchesRoleFilter(tl.turn.ActorRole, opts.Role) {
				continue
			}
			var redModel string
			modelRedacted := false
			if opts.Model != "" {
				redModel = policy.Redact(tl.turn.Model).Text
				modelRedacted = true
				if !matchesModelFilter(redModel, opts.Model) {
					continue
				}
			}
			recordNode(fe.ref, "sessions", DispFolded, "")
			if fe.diffusedEnergy >= 8.0 {
				mult = 1.05
			} else {
				mult = 0.95
			}
			candScore := math.Round(rawScore*mult*1000) / 1000
			if candScore > preMaxSessionSplat {
				preMaxSessionSplat = candScore
			}
			preLexicalMatchedSIDs[tl.turn.SessionID] = true
			if canBoundRerank && !cardSearchSIDs[tl.turn.SessionID] && maxRerankScoreUpperBound(candScore, fe) < MinAssociationScore {
				continue
			}
			if !modelRedacted {
				redModel = policy.Redact(tl.turn.Model).Text
			}
			cls := loadedTurnClass[fe.id]
			cand.SpanClass = cls
			cleanTitle := StripSessionPreviewPreambles(tl.title)
			cand.Title = policy.Redact(cleanTitle).Text
			cand.Topic = tl.topic
			cand.Scope = tl.turn.Scope
			cand.SourceType = tl.turn.Role
			cand.ActorRole = tl.turn.ActorRole
			cand.Model = redModel
			cand.Harness = policy.Redact(tl.turn.Harness).Text
			cand.Machine = tl.turn.Machine
			cand.Timestamp = tl.turn.Timestamp
			cand.ViaPaths = redactMetadataSlice(fe.viaPaths)
			cand.MatchedAnchors = redactMetadataSlice(fe.matchedAnchors)
			cand.MatchedCues = redactMetadataSlice(fe.matchedCues)
			cand.Via = redactMetadataSlice(fe.viaTags)
			switch cls {
			case SpanOwner:
				if !linkedSessions[tl.turn.SessionID] {
					cand.SpanTag = "undistilled"
				}
				ownerQuote := OwnerText(&tl.turn, ensureLoadedTurnSpans(fe.id, &tl.turn))
				if ownerQuote == "" {
					if excludeLowTrust {
						pasteSpansSet[fe.id] = true
						recordNode(fe.ref, "sessions", DispFolded, "")
						continue
					}
					ownerQuote = StripSessionPreviewPreambles(tl.turn.Content)
				} else {
					ownerQuote = StripSessionPreviewPreambles(ownerQuote)
				}
				if ownerQuote == "" && strings.TrimSpace(tl.turn.Content) != "" {
					pasteSpansSet[fe.id] = true
					recordNode(fe.ref, "sessions", DispFolded, "")
					continue
				}
				ownerQuote = policy.Redact(ownerQuote).Text
				cand.Snippet = ExtractSnippet(ownerQuote, qForSnippet, cand.MatchedAnchors, 400)
			case SpanAssistant:
				cand.SpanTag = "assistant"
				cleanContent := StripSessionPreviewPreambles(tl.turn.Content)
				if cleanContent == "" && strings.TrimSpace(tl.turn.Content) != "" {
					pasteSpansSet[fe.id] = true
					recordNode(fe.ref, "sessions", DispFolded, "")
					continue
				}
				redContent := policy.Redact(cleanContent).Text
				cand.Snippet = ExtractSnippet(redContent, qForSnippet, cand.MatchedAnchors, 200)
			default:
				cand.SpanTag = cls.String()
				cleanContent := StripSessionPreviewPreambles(tl.turn.Content)
				if cleanContent == "" && strings.TrimSpace(tl.turn.Content) != "" {
					pasteSpansSet[fe.id] = true
					recordNode(fe.ref, "sessions", DispFolded, "")
					continue
				}
				redContent := policy.Redact(cleanContent).Text
				cand.Snippet = ExtractSnippet(redContent, qForSnippet, cand.MatchedAnchors, 200)
			}
			if scDirect, ok := directSessionScore[fe.id]; ok && scDirect > 0 {
				cand.IntentDirect = true
				if combinedPlan.Intent == IntentCurrent {
					cand.CurrentTier = 2
				}
				cand.IntentScore = math.Min(85.0, scDirect*5.5)
				if ts, tErr := time.Parse(time.RFC3339Nano, tl.turn.Timestamp); tErr == nil {
					cand.RankTimeUnix = ts.UTC().UnixNano()
				}
			}
			cand.Score = candScore
			candidates = append(candidates, cand)
			continue
		}

		cand.ViaPaths = redactMetadataSlice(fe.viaPaths)
		cand.MatchedAnchors = redactMetadataSlice(fe.matchedAnchors)
		cand.MatchedCues = redactMetadataSlice(fe.matchedCues)
		cand.Via = redactMetadataSlice(fe.viaTags)
		candidates = append(candidates, cand)
	}

	// Step 4.5 (P2.2/C7): Merge scored recall-v1 + byte-offset delta SessionCards with splat candidates.
	// Normalize session cards against the session-plane scale (never inflating routine sessions above
	// curated causal entries), respect S1-5 SID open caps and black-hole hub suppression, and verify
	// every card span from canonical JSONL before rendering (C7).
	cardBySID := make(map[string]ScoredRecallCard, len(cardSearch.Cards))
	if len(cardSearch.Cards) > 0 && opts.Layer != "grain" && !peerForbidsSessions {
		maxCuratedScore := preMaxCuratedScore
		maxSessionSplat := preMaxSessionSplat
		existingSIDIdx := map[string]int{}
		for i, c := range candidates {
			if c.Kind == "session" {
				if c.Score > maxSessionSplat {
					maxSessionSplat = c.Score
				}
				if sr, ok := ParseSessionRef(c.Ref); ok && sr.SessionID != "" {
					if prev, dup := existingSIDIdx[sr.SessionID]; !dup || c.Score > candidates[prev].Score {
						existingSIDIdx[sr.SessionID] = i
					}
				}
			} else if c.Score > maxCuratedScore {
				maxCuratedScore = c.Score
			}
		}
		scaleRef := maxSessionSplat
		if scaleRef <= 0 {
			scaleRef = 12.0
		}
		if maxCuratedScore > 0 && scaleRef > maxCuratedScore*0.72 {
			scaleRef = maxCuratedScore * 0.72
		}
		queryTokSet := map[string]bool{}
		allTokensBlackHole := true
		allTokensStopwords := true
		for _, f := range mergedFacets {
			for _, alt := range f {
				for _, tok := range TokenizeRecallUnique(alt) {
					queryTokSet[tok] = true
					if !assocStopwords[tok] {
						allTokensStopwords = false
					}
					isBlackHole := lexCombinedDegField[tok] > 650 ||
						(recallView != nil && len(recallView.Cards) >= 10 && cardSearch.IDF[tok] > 0 && cardSearch.IDF[tok] < 0.15)
					if !isBlackHole {
						allTokensBlackHole = false
					}
				}
			}
		}
		if len(queryTokSet) == 0 {
			allTokensBlackHole = false
			allTokensStopwords = false
		}
		for _, sc := range cardSearch.Cards {
			cardBySID[sc.Card.SID] = sc
			maxR := 0.0
			for _, rv := range sc.FacetR {
				if rv > maxR {
					maxR = rv
				}
			}
			if idxPos, exists := existingSIDIdx[sc.Card.SID]; exists {
				if maxSessionSplat > 0 {
					splatNorm := candidates[idxPos].Score / maxSessionSplat
					if sc.NormScore > splatNorm {
						// Lock 3 B1: never lower an existing splat candidate's score on card merge.
						if ns := math.Round(sc.NormScore*scaleRef*1000) / 1000; ns > candidates[idxPos].Score {
							candidates[idxPos].Score = ns
						}
					}
				}
				continue
			}
			// Do not bypass SNR quiet gate for pure stopword noise or corpus-wide black-hole hubs.
			if allTokensStopwords || allTokensBlackHole {
				recordNode("session:"+sc.Card.SID, "sessions", DispFolded, "")
				continue
			}
			// Lock 3 S5: Unconditionally enforce the request-wide 512 unique SID cap across card opens.
			if _, already := openedSIDs[sc.Card.SID]; !already {
				if len(openedSIDs) >= maxAssociateOpenedSIDs {
					recordNode("session:"+sc.Card.SID, "sessions", DispFolded, "")
					continue
				}
			}
			// Guard against weak incidental 1-token noise on unrelated queries while
			// admitting genuine paraphrase, CJK-bigram, cross-lingual facet, and delta hits.
			if maxR < 0.25 && sc.DistinctFacets < 2 {
				recordNode("session:"+sc.Card.SID, "sessions", DispFolded, "")
				continue
			}
			// Lock 3 S4: Under excludeLowTrust, require actual owner turns & owner locators
			// (never fall back to a non-owner Title span).
			if excludeLowTrust && sc.Card.OwnerTurns == 0 {
				recordNode("session:"+sc.Card.SID, "sessions", DispWithheld, "low-trust")
				continue
			}
			openedSIDs[sc.Card.SID] = struct{}{}
			// Pick best matching verified owner span (falling back to Title only when !excludeLowTrust).
			var bestLoc *SpanLoc
			var bestTxt string
			var bestTurn SessionTurn
			bestOverlap := -1
			badDigest := false
			unsignedRejected := false
			checkLoc := func(loc SpanLoc) {
				txt, turn, err := ReadVerifiedSpanForSID(h, cfg, sc.Card.SID, loc)
				if err != nil {
					badDigest = true
					return
				}
				if hasPubKeys && excludeLowTrust && !sessionTurnSigTrusted(h.Root(), cfg, turn) {
					unsignedRejected = true
					return
				}
				cleanTxt := StripSessionPreviewPreambles(txt)
				if cleanTxt == "" {
					return
				}
				overlap := 0
				for _, tok := range TokenizeRecallUnique(cleanTxt) {
					if queryTokSet[tok] {
						overlap++
					}
				}
				if bestLoc == nil || overlap > bestOverlap {
					cp := loc
					bestLoc = &cp
					bestTxt = cleanTxt
					bestTurn = turn
					bestOverlap = overlap
				}
			}
			// Inspect up to 16 candidate owner spans (plus First/Last/Title) to find the sharpest match.
			ownerCount := len(sc.Card.Owner)
			if ownerCount <= 16 {
				for _, loc := range sc.Card.Owner {
					checkLoc(loc)
				}
			} else {
				for i := 0; i < 8; i++ {
					checkLoc(sc.Card.Owner[i])
				}
				for i := ownerCount - 8; i < ownerCount; i++ {
					checkLoc(sc.Card.Owner[i])
				}
			}
			if bestLoc == nil && sc.Card.First != nil {
				checkLoc(*sc.Card.First)
			}
			if bestLoc == nil && !excludeLowTrust && sc.Card.Title != nil {
				checkLoc(*sc.Card.Title)
			}
			if bestLoc == nil {
				if badDigest {
					recordNode("session:"+sc.Card.SID, "sessions", DispWithheld, "bad-digest")
				} else if unsignedRejected || excludeLowTrust {
					recordNode("session:"+sc.Card.SID, "sessions", DispWithheld, "low-trust")
				} else {
					recordNode("session:"+sc.Card.SID, "sessions", DispFolded, "")
				}
				continue
			}
			if !matchesScopeFilter(bestTurn.Scope, opts.Scope) || !matchesRoleFilter(bestTurn.ActorRole, opts.Role) {
				recordNode("session:"+sc.Card.SID, "sessions", DispFolded, "")
				continue
			}
			bestModel := policy.Redact(bestTurn.Model).Text
			if !matchesModelFilter(bestModel, opts.Model) {
				recordNode("session:"+sc.Card.SID, "sessions", DispFolded, "")
				continue
			}
			ref := bestTurn.Ref()
			recordNode(ref, "sessions", DispFolded, "")
			markTraceSession(ref, StageAdmitted)
			markTraceSession(ref, StageActivated)
			tag := ""
			if !linkedSessions[sc.Card.SID] {
				tag = "undistilled"
			}
			redTxt := policy.Redact(bestTxt).Text
			snip := ExtractSnippet(redTxt, qForSnippet, nil, 400)
			if snip == "" {
				snip = clipRunesWithEllipsis(redTxt, 200)
			}
			cardScore := max(MinAssociationScore+0.5, scaleRef*sc.NormScore)
			if maxSessionSplat > 0 && sc.NormScore < 0.35 {
				cardScore = MinAssociationScore + 3.0*sc.NormScore
			}
			// Lock 3 S2: Populate MatchedCues strictly from facets with positive match (FacetR[fi] > 0).
			var matchedCues []string
			for fi, rv := range sc.FacetR {
				if rv > 0 && fi < len(mergedFacets) && len(mergedFacets[fi]) > 0 {
					matchedCues = append(matchedCues, policy.Redact(mergedFacets[fi][0]).Text)
				}
			}
			if len(matchedCues) == 0 && len(cleanCues) > 0 {
				matchedCues = []string{policy.Redact(cleanCues[0]).Text}
			}
			candidates = append(candidates, AssociationCandidate{
				Kind:        "session",
				ID:          ref,
				Ref:         ref,
				Title:       policy.Redact(StripSessionPreviewPreambles(bestTurn.Title)).Text,
				Topic:       bestTurn.Topic,
				Scope:       bestTurn.Scope,
				SourceType:  bestTurn.Role,
				ActorRole:   bestTurn.ActorRole,
				Model:       bestModel,
				Harness:     policy.Redact(bestTurn.Harness).Text,
				Machine:     bestTurn.Machine,
				Timestamp:   bestTurn.Timestamp,
				SpanClass:   SpanOwner,
				SpanTag:     tag,
				Snippet:     snip,
				Score:       math.Round(cardScore*1000) / 1000,
				Hop:         1,
				Channels:    max(1, sc.DistinctFacets),
				MatchedCues: matchedCues,
				Via:         []string{"recall-card"},
			})
		}
	}

	// Lock 3 S3: Record lexically/splat-matched session IDs strictly from surviving candidates
	// (NOT skipped/withheld/filtered cardSearch.Cards) BEFORE injecting alias edges.
	lexicalMatchedSIDs := make(map[string]bool, len(preLexicalMatchedSIDs)+len(candidates))
	for sid := range preLexicalMatchedSIDs {
		lexicalMatchedSIDs[sid] = true
	}
	for _, c := range candidates {
		if c.Kind == "session" {
			if sr, ok := ParseSessionRef(c.Ref); ok && sr.SessionID != "" {
				lexicalMatchedSIDs[sr.SessionID] = true
			}
		}
	}

	// Step 4.6 (P3.4): Inject matched alias edges strictly post-diffusion (zero relay,
	// zero authority, zero effect on degField; verified from canonical JSONL per C7).
	if len(matchedAliases) > 0 && recallView != nil && !peerForbidsSessions && opts.Layer != "grain" {
		for _, edge := range matchedAliases {
			if lexicalMatchedSIDs[edge.SID] {
				// Already lexically matched; attach via=alias:<id> audit tag without duplicating.
				for i := range candidates {
					if candidates[i].Kind == "session" {
						if sr, ok := ParseSessionRef(candidates[i].Ref); ok && sr.SessionID == edge.SID {
							tag := "alias:" + edge.ID
							if !slices.Contains(candidates[i].Via, tag) {
								candidates[i].Via = append(candidates[i].Via, tag)
							}
							break
						}
					}
				}
				continue
			}
			docID, ok := recallView.BySID[edge.SID]
			if !ok {
				continue
			}
			card := recallView.Cards[docID]
			// Lock 3 S4: Under excludeLowTrust, require actual owner turns & owner locators.
			if excludeLowTrust && card.OwnerTurns == 0 {
				recordNode("session:"+edge.SID, "sessions", DispWithheld, "low-trust")
				continue
			}
			var loc *SpanLoc
			if card.First != nil {
				loc = card.First
			} else if len(card.Owner) > 0 {
				loc = &card.Owner[0]
			} else if !excludeLowTrust && card.Title != nil {
				loc = card.Title
			}
			if loc == nil {
				if excludeLowTrust {
					recordNode("session:"+edge.SID, "sessions", DispWithheld, "low-trust")
				}
				continue
			}
			txt, turn, vErr := ReadVerifiedSpanForSID(h, cfg, edge.SID, *loc)
			if vErr != nil {
				recordNode("session:"+edge.SID, "sessions", DispWithheld, "bad-digest")
				continue
			}
			if hasPubKeys && excludeLowTrust && !sessionTurnSigTrusted(h.Root(), cfg, turn) {
				recordNode(turn.Ref(), "sessions", DispWithheld, "low-trust")
				continue
			}
			// Lock 3 B2: Honor scope/model/role filters on alias-injected session candidates.
			if !matchesScopeFilter(turn.Scope, opts.Scope) || !matchesRoleFilter(turn.ActorRole, opts.Role) {
				recordNode(turn.Ref(), "sessions", DispFolded, "")
				continue
			}
			aliasModel := policy.Redact(turn.Model).Text
			if !matchesModelFilter(aliasModel, opts.Model) {
				recordNode(turn.Ref(), "sessions", DispFolded, "")
				continue
			}
			ref := turn.Ref()
			recordNode(ref, "sessions", DispFolded, "")
			tag := ""
			if !linkedSessions[edge.SID] {
				tag = "undistilled"
			}
			redTxt := policy.Redact(StripSessionPreviewPreambles(txt)).Text
			snip := clipRunesWithEllipsis(redTxt, 200)
			// Weight 0.3 (1 proc) -> 7.2, weight 0.6 (>=2 procs) -> 8.4 (above quiet gate,
			// strictly below direct owner hits ~12-18 and curated entries ~14-28).
			aliasScore := math.Round((MinAssociationScore+4.0*edge.Weight())*1000) / 1000
			candidates = append(candidates, AssociationCandidate{
				Kind:        "session",
				ID:          ref,
				Ref:         ref,
				Title:       policy.Redact(StripSessionPreviewPreambles(turn.Title)).Text,
				Topic:       turn.Topic,
				Scope:       turn.Scope,
				SourceType:  turn.Role,
				ActorRole:   turn.ActorRole,
				Model:       aliasModel,
				Harness:     policy.Redact(turn.Harness).Text,
				Machine:     turn.Machine,
				Timestamp:   turn.Timestamp,
				SpanClass:   SpanOwner,
				SpanTag:     tag,
				Snippet:     snip,
				Score:       aliasScore,
				Hop:         1,
				Channels:    1,
				MatchedCues: []string{policy.Redact(edge.Cue).Text},
				Via:         []string{"alias:" + edge.ID},
			})
		}
	}

	// Step 5: Pluggable reranker.
	reranker := s.Reranker
	if reranker == nil {
		reranker = GraphLexicalReranker{}
	}
	ranked, err := reranker.Rerank(ctx, cleanCues, candidates)
	if err != nil {
		return AssociateResult{}, err
	}

	// Step 5.5: Intent & exact-version ordering BEFORE quiet gate & budget selection
	// (Astra §2.2 #7): direct qualified candidates rank ahead of pure diffused neighbors,
	// with deterministic tiering + rankTime desc + S + min(4, 0.1*rerank) tie-break.
	if (combinedPlan.Intent != IntentNone || hasVersionOrPortLiteral(combinedPlan)) && (len(directEntryRF) > 0 || len(directSessionScore) > 0) {
		slices.SortFunc(ranked, func(a, b AssociationCandidate) int {
			if a.IntentDirect != b.IntentDirect {
				if a.IntentDirect {
					return -1
				}
				return 1
			}
			if a.IntentDirect && b.IntentDirect {
				if combinedPlan.PureExact && a.ExactTier != b.ExactTier {
					if a.ExactTier > b.ExactTier {
						return -1
					}
					return 1
				}
				if combinedPlan.Intent == IntentCurrent {
					if a.CurrentTier != b.CurrentTier {
						if a.CurrentTier > b.CurrentTier {
							return -1
						}
						return 1
					}
					// Curated entries take precedence over raw session turns at equal CurrentTier.
					if a.CurrentTier >= 2 && a.Kind != b.Kind && (a.Kind == "entry" || b.Kind == "entry") {
						if a.Kind == "entry" {
							return -1
						}
						return 1
					}
					if a.CurrentTier >= 2 && b.CurrentTier >= 2 && a.RankTimeUnix != b.RankTimeUnix {
						if a.RankTimeUnix > b.RankTimeUnix {
							return -1
						}
						return 1
					}
				}
				sa := a.IntentScore + min(4.0, 0.10*a.Score)
				sb := b.IntentScore + min(4.0, 0.10*b.Score)
				if sa != sb {
					if sa > sb {
						return -1
					}
					return 1
				}
			}
			return compareAssociationCandidates(a, b)
		})
	}

	// Step 6: Strict SNR quiet gate.
	filtered := make([]AssociationCandidate, 0, len(ranked))
	for _, c := range ranked {
		if c.Score >= MinAssociationScore {
			filtered = append(filtered, c)
		}
	}

	// Step 6.2 (Lock 3 B3 / C2): Shared global-fold supersession pre-pass BEFORE mode
	// branch (covers BOTH locate and survey). Never supersedes "grain" entries.
	// Resolves active successor from fold.Canonical, filters via entryFilteredOut,
	// pulls successor in at predecessor's rank if absent, marks predecessor DispSuperseded.
	if len(filtered) > 0 && len(fold.SupersededSet) > 0 {
		directSuccessor := make(map[string]EntryV3)
		for _, e := range fold.Canonical {
			if e.Erased || e.Supersedes == "" {
				continue
			}
			prev, exists := directSuccessor[e.Supersedes]
			if !exists || e.RecordedAt > prev.RecordedAt || (e.RecordedAt == prev.RecordedAt && e.ID > prev.ID) {
				directSuccessor[e.Supersedes] = e
			}
		}
		resolveActiveSuccessor := func(oldID string) (EntryV3, bool) {
			cur := oldID
			seen := map[string]bool{cur: true}
			for hop := 0; hop < 32; hop++ {
				nxt, ok := directSuccessor[cur]
				if !ok || seen[nxt.ID] {
					return EntryV3{}, false
				}
				seen[nxt.ID] = true
				if !superseded[nxt.ID] && !nxt.Erased {
					return nxt, true
				}
				cur = nxt.ID
			}
			return EntryV3{}, false
		}
		presentEntryIDs := map[string]bool{}
		for _, c := range filtered {
			if c.Kind == "entry" {
				presentEntryIDs[c.ID] = true
			}
		}
		resolvedFiltered := make([]AssociationCandidate, 0, len(filtered))
		for _, c := range filtered {
			if c.Kind == "entry" && c.TemporalLaw != "grain" && c.Superseded {
				recordNode(c.Ref, "curated", DispSuperseded, "")
				if succ, ok := resolveActiveSuccessor(c.ID); ok && !presentEntryIDs[succ.ID] {
					if !entryFilteredOutStructural(succ) {
						if excludeLowTrust && isLowTrustEntry(succ) {
							recordNode("entry:"+entryNodeRef(succ, multiSeal), "curated", DispWithheld, "low-trust")
						} else {
							presentEntryIDs[succ.ID] = true
							succRef := "entry:" + entryNodeRef(succ, multiSeal)
							recordNode(succRef, "curated", DispFolded, "")
							redBody := policy.Redact(succ.Body).Text
							prov := succ.Provenance
							if prov == "" {
								prov = succ.SourceType
							}
							ts := succ.EventTime.Time
							if ts == "" {
								ts = succ.RecordedAt
							}
							var sRefs []string
							for _, er := range succ.EvidenceRefs {
								if strings.HasPrefix(er, "session:") {
									sRefs = append(sRefs, er)
								}
							}
							succCand := AssociationCandidate{
								Kind:         "entry",
								ID:           succ.ID,
								Ref:          succRef,
								EntryKind:    succ.Kind,
								TemporalLaw:  succ.EffectiveTemporalLaw(),
								Topic:        succ.Topic,
								Scope:        succ.Scope,
								SourceType:   succ.SourceType,
								Provenance:   prov,
								ActorRole:    succ.ActorRole,
								Model:        succ.Model,
								Harness:      succ.Harness,
								Title:        policy.Redact(succ.Title).Text,
								Timestamp:    ts,
								Contested:    fold.ContestedSet[succ.ID],
								EvidenceRefs: succ.EvidenceRefs,
								SessionRefs:  sRefs,
								Snippet:      ExtractSnippet(redBody, qForSnippet, c.MatchedAnchors, 200),
								Score:        c.Score,
								Hop:          c.Hop,
								Channels:     c.Channels,
								MatchedCues:  c.MatchedCues,
								Via:          []string{"supersedes:" + c.ID},
							}
							resolvedFiltered = append(resolvedFiltered, succCand)
						}
					}
				}
				continue
			}
			resolvedFiltered = append(resolvedFiltered, c)
		}
		filtered = resolvedFiltered
	}

	// Step 6.5 (P3.3): Deterministic locate/survey/auto mode decision (zero keyword/language heuristics).
	totalSessions := 0
	if recallView != nil {
		totalSessions = len(recallView.Cards)
	} else if cat != nil {
		totalSessions = len(cat.Sessions)
	}
	var resolvedSeedIsHub []bool
	if recallView != nil && totalSessions > 0 && len(mergedFacets) > 0 {
		for _, f := range mergedFacets {
			if len(f) == 0 {
				continue
			}
			// Compute max session df across alternatives in this facet.
			bestDF := 0
			for _, alt := range f {
				toks := TokenizeRecallUnique(alt)
				if len(toks) == 0 {
					continue
				}
				// Minimum df across tokens of this alternative (intersection upper bound).
				altDF := -1
				for _, tok := range toks {
					var d int
					if excludeLowTrust {
						d = recallView.DocFreq("o:" + tok)
					} else {
						seen := map[int]struct{}{}
						for _, p := range recallView.LookupPostings("o:" + tok) {
							seen[p.DocID] = struct{}{}
						}
						for _, p := range recallView.LookupPostings("a:" + tok) {
							seen[p.DocID] = struct{}{}
						}
						d = len(seen)
					}
					if altDF < 0 || d < altDF {
						altDF = d
					}
				}
				if altDF > bestDF {
					bestDF = altDF
				}
			}
			if bestDF > 0 {
				resolvedSeedIsHub = append(resolvedSeedIsHub, IsRecallHub(bestDF, totalSessions))
			}
		}
	}
	groupScoreMap := map[string]float64{}
	for _, c := range filtered {
		g := c.Ref
		if c.Kind == "entry" {
			if e, ok := entryByNodeRef[c.ID]; ok {
				if sk := EffectiveSubjectKey(e, amend); sk != "" {
					g = "subj:" + sk
				} else {
					g = "entry:" + c.ID
				}
			}
		} else if c.Kind == "session" {
			if sr, ok := ParseSessionRef(c.Ref); ok && sr.SessionID != "" {
				g = "session:" + sr.SessionID
			}
		}
		if c.Score > groupScoreMap[g] {
			groupScoreMap[g] = c.Score
		}
	}
	groupScores := make([]float64, 0, len(groupScoreMap))
	for _, sc := range groupScoreMap {
		groupScores = append(groupScores, sc)
	}
	// Lock 3 S9: Sort groupScores descending deterministically before DecideRecallMode.
	slices.SortFunc(groupScores, func(a, b float64) int {
		qa, qb := quantizeScore(a), quantizeScore(b)
		if qa != qb {
			if qa > qb {
				return -1
			}
			return 1
		}
		return 0
	})
	effMode, modeChrome := DecideRecallMode(reqMode, resolvedSeedIsHub, groupScores)

	var redRelatedTerms []string
	if len(cardSearch.RelatedTerms) > 0 {
		redRelatedTerms = make([]string, len(cardSearch.RelatedTerms))
		for i, rt := range cardSearch.RelatedTerms {
			redRelatedTerms[i] = policy.Redact(rt).Text
		}
	}

	facetCounts := tallyCuratedFacetCounts(
		baseFacetCounts,
		mergedFacets,
		filtered,
		entryByNodeRef,
		func(v string) string { return policy.Redact(v).Text },
	)

	res := AssociateResult{
		EntityID:            cfg.EntityID,
		Cues:                cleanCues,
		IndexVersion:        idx.IndexVersion,
		Quiet:               len(filtered) == 0,
		Threshold:           MinAssociationScore,
		TotalMatched:        len(filtered),
		Items:               []AssociationCandidate{},
		PasteSpans:          len(pasteSpansSet),
		NotSearchedSessions: notSearchedSessions,
		NotSearchedReason:   notSearchedReason,
		FacetCounts:         facetCounts,
		RelatedTerms:        redRelatedTerms,
		DeltaStats:          deltaStatsPtr,
		Mode:                effMode,
		ModeChrome:          modeChrome,
		LexicalMatchedSIDs:  lexicalMatchedSIDs,
	}
	if res.Quiet {
		cons, warnings, cErr := buildConservation()
		if cErr != nil {
			return AssociateResult{}, cErr
		}
		res.Conservation = cons
		res.Warnings = warnings
		hints := NearestConceptHints(cleanCues, entries, 8)
		for i := range hints {
			hints[i] = policy.Redact(hints[i]).Text
		}
		res.VocabHint = hints
		if len(res.VocabHint) > 0 {
			res.Text = fmt.Sprintf("no strong associations (quiet)\nvocab_hint: %s\n", strings.Join(res.VocabHint, ", "))
		} else {
			res.Text = "no strong associations (quiet)\n"
		}
		return res, nil
	}

	// Step 7: Execute P3.3 survey mode (stratified L0/L1 only, <= 85% item budget + PERIOD/OPEN)
	// OR P2.4 locate transmittance coverage compositor.
	var selected []AssociationCandidate
	var supRefs []string
	var text string
	if effMode == RecallModeSurvey {
		selected, text = selectAssociationSurveyV14(
			filtered, limit, effBudget, entryByNodeRef, amend, s.now(),
		)
		var cardsForPeriods []SessionCard
		if recallView != nil {
			cardsForPeriods = recallView.Cards
		}
		propCount := 0
		if props, pErr := EnumerateProposalsWithHome(h, cfg, entries); pErr == nil {
			propCount = pendingCount(props)
		}
		periods, inv := ComputeSurveyPeriodsAndInventory(cardsForPeriods, fold.Canonical, laws, propCount, linkedSessions)
		res.SurveyPeriods = periods
		res.SurveyInventory = &inv
	} else {
		selected, supRefs, text = selectAssociationCompositorV14(
			filtered, limit, effBudget, mergedFacets, cardBySID, entryByNodeRef,
			fold, amend, hasPubKeys, excludeLowTrust, h, cfg, linkedSessions,
			s.now(), cardSearch.IDF, func(v string) string { return policy.Redact(v).Text },
		)
	}
	for _, sref := range supRefs {
		recordNode(sref, "curated", DispSuperseded, "")
	}
	for _, it := range selected {
		recordNode(it.Ref, "", DispShown, "")
		if it.Kind == "session" {
			markTraceSession(it.Ref, StageRendered)
		}
	}
	cons, warnings, cErr := buildConservation()
	if cErr != nil {
		return AssociateResult{}, cErr
	}
	res.Items = selected
	res.Conservation = cons
	res.Warnings = warnings
	res.SlotCards = slotCards
	res.SlotCardProvenances = slotCardProvs
	res.PremiseMirrors = premiseMirrors
	res.PremiseMirrorProvenances = premiseMirrorProvs

	// Module B mirror channel (max 1 line): cross-domain (Jaccard < 0.1) & cross-time (> 90d) match.
	if len(shapeMatches) > 0 && len(selected) > 0 {
		refEntry, hasRef := EntryV4{}, false
		for _, it := range selected {
			if it.Kind == "entry" {
				if e, ok := entryByNodeRef[it.ID]; ok {
					refEntry, hasRef = e, true
					break
				}
			}
		}
		if hasRef {
			refAnchors := ExtractEntryAnchors(refEntry)
			refTS := entryEffectiveTime(refEntry)
			for _, sm := range shapeMatches {
				if sm.EntryID == refEntry.ID {
					continue
				}
				me, ok := entryByNodeRef[sm.EntryID]
				if !ok || entryFilteredOut(me) {
					continue
				}
				mTS := entryEffectiveTime(me)
				if !refTS.IsZero() && !mTS.IsZero() {
					spanDays := int(math.Abs(refTS.Sub(mTS).Hours()) / 24.0)
					if spanDays > 90 && anchorJaccard(refAnchors, ExtractEntryAnchors(me)) < 0.1 {
						res.MirrorLine = fmt.Sprintf("↻ iso %s(%s): %s (0-overlap)", me.ID[:min(len(me.ID), 12)], mTS.Format("2006-01"), strings.Join(sm.SharedSlugs, "·"))
						if humanTrustTier(me, hasCtrl) < 1 {
							res.MirrorLineProvenance = firstNonEmptyString(me.Provenance, me.SourceType, "told:agent")
						} else {
							res.MirrorLineProvenance = firstNonEmptyString(me.Provenance, "told:human")
						}
						break
					}
				}
			}
		}
	}

	// Module 0 EVI hitchhike prompt strictly on objects already present in this response.
	var eviCands []EVICandidate
	for _, sm := range resolvedSlots {
		if sm.Slot.Challenger != nil {
			eviCands = append(eviCands, EVICandidate{
				Kind:       "fresh-tail",
				ObjectID:   sm.Slot.Key,
				EVI:        9.0,
				PromptLine: fmt.Sprintf("↳ fresh tail %s (%s): bio_record if active", sm.Slot.Key, sm.Slot.Challenger.Ref),
			})
		} else if sm.Slot.Implicit && sm.Slot.Head != "" {
			short := sm.Slot.Head[:min(len(sm.Slot.Head), 12)]
			eviCands = append(eviCands, EVICandidate{
				Kind:       "unkeyed-slot",
				ObjectID:   sm.Slot.Head,
				EVI:        6.5,
				PromptLine: fmt.Sprintf("↳ key implicit slot %s: bio_record{amend:[{t:%q,key:\"<key>\"}]}", short, short),
			})
		}
	}
	for _, it := range selected {
		if it.Kind == "entry" && IsShapeResonanceKind(it.EntryKind) {
			if sc, ok := shapeIdx.Entries[it.ID]; !ok || sc.Has == 0 {
				short := it.ID[:min(len(it.ID), 12)]
				eviCands = append(eviCands, EVICandidate{
					Kind:       "unshaped-entry",
					ObjectID:   it.ID,
					EVI:        5.0,
					PromptLine: fmt.Sprintf("↳ tag shape %s: bio_record{amend:[{t:%q,shape:[...]}]}", short, short),
				})
				break
			}
		}
	}
	res.Hitchhike = SelectTopEVIPrompt(eviCands, 30)

	// Attach up to 2 half-overlap cross-boundary clues (`4c(1-c)`) from query cues.
	if os.Getenv("SULA_BIO_DISABLE_NEAR_CROSS") != "1" && len(cleanCues) > 0 && len(activeEntries) > 0 {
		cueAnchors := map[string]float64{}
		joinedCues := strings.Join(cleanCues, " ")
		for _, a := range ExtractTextAnchors(joinedCues) {
			cueAnchors[a] = 1.0
		}
		for _, a := range ExtractConceptAnchors(joinedCues, ConceptAnchorOptions{IncludeTitleTerms: true, IncludeBodyTerms: true, MaxTerms: 12}) {
			cueAnchors[a] = 1.0
		}
		if len(cueAnchors) > 0 {
			synthNear := []NearSessionCandidate{{
				SessionID:  "query",
				HumanTurns: 1,
				LastTurnAt: s.now(),
				Anchors:    cueAnchors,
			}}
			ncLaws := laws
			if opts.PeerScope != nil && opts.PeerScope.IsRestricted() {
				ncLaws = FilterLawsForPeerScope(laws, opts.PeerScope)
			}
			ncCands := ComputeNearCrossCollisions(activeEntries, ncLaws, nil, synthNear, nil, nil, nil, hasCtrl, func(v string) string { return policy.Redact(v).Text }, s.now())
			selectedRefSet := map[string]bool{}
			for _, it := range selected {
				if len(it.ID) >= 12 {
					selectedRefSet[it.ID[:12]] = true
				}
				selectedRefSet[it.Ref] = true
			}
			for _, nc := range ncCands {
				if selectedRefSet[nc.TargetRef] {
					continue
				}
				line := "⚡ near-cross" + nc.Text
				res.NearCrossLines = append(res.NearCrossLines, line)
				res.NearCrossProvenances = append(res.NearCrossProvenances, nc.Provenance)
				if len(res.NearCrossLines) >= 2 {
					break
				}
			}
		}
	}

	var outText strings.Builder
	for _, card := range slotCards {
		outText.WriteString(card)
		outText.WriteByte('\n')
	}
	if len(slotCards) == 0 {
		for _, pm := range premiseMirrors {
			outText.WriteString(pm)
			outText.WriteByte('\n')
		}
	}
	outText.WriteString(text)
	if res.MirrorLine != "" {
		outText.WriteString(res.MirrorLine)
		outText.WriteByte('\n')
	}
	for _, ncl := range res.NearCrossLines {
		outText.WriteString(ncl)
		outText.WriteByte('\n')
	}
	res.Text = outText.String()
	return res, nil
}

func isCuratedCandidate(c AssociationCandidate) bool {
	if c.Kind == "law" {
		return true
	}
	if c.Kind == "entry" && !c.Superseded && c.EntryKind != "observation" {
		return true
	}
	return false
}

// selectAssociationCompositorV14 runs the P2.4 transmittance coverage compositor
// (with C2 global-fold state supersession and C3 L2+ shingle occlusion), replacing
// the Phase 0 65% curated reservation while preserving the 25% item cap and clip markers.
func selectAssociationCompositorV14(
	filtered []AssociationCandidate,
	limit int,
	totalBudget Budget,
	facets [][]string,
	cardBySID map[string]ScoredRecallCard,
	entryByNodeRef map[string]EntryV3,
	fold FoldResult,
	amend AmendOverlay,
	hasPubKeys, excludeLowTrust bool,
	h *store.Home,
	cfg ConfigV3,
	linkedSessions map[string]bool,
	now time.Time,
	idfByTerm map[string]float64,
	redactFn func(string) string,
) (selected []AssociationCandidate, supersededRefs []string, renderedText string) {
	if len(filtered) == 0 {
		return nil, nil, ""
	}
	if totalBudget.IsZero() {
		totalBudget = Budget{Bytes: DefaultAssocBudget}
	}
	itemBudget := totalBudget
	if totalBudget.Tokens > 0 {
		itemBudget = totalBudget.ItemBudget()
	}
	itemCap := totalBudget.ItemCap()

	// Map session ID -> highest-ranked citing entry's group (P2.4 step 2).
	sidToEntryGroup := map[string]string{}
	entryGroupOf := func(c AssociationCandidate) string {
		if c.Kind == "entry" {
			if e, ok := entryByNodeRef[c.ID]; ok {
				if sk := EffectiveSubjectKey(e, amend); sk != "" {
					return "subj:" + sk
				}
			}
			return "entry:" + c.ID
		}
		if c.Kind == "law" {
			return c.Ref
		}
		if sr, ok := ParseSessionRef(c.Ref); ok && sr.SessionID != "" {
			if g, ok := sidToEntryGroup[sr.SessionID]; ok {
				return g
			}
			return "session:" + sr.SessionID
		}
		return c.Ref
	}
	for _, c := range filtered {
		if c.Kind != "entry" {
			continue
		}
		g := entryGroupOf(c)
		for _, er := range c.EvidenceRefs {
			if sr, ok := ParseSessionRef(er); ok && sr.SessionID != "" {
				if _, exists := sidToEntryGroup[sr.SessionID]; !exists {
					sidToEntryGroup[sr.SessionID] = g
				}
			}
		}
	}

	// Precompute facet tokens for computing r_if on curated entries & laws.
	fCount := len(facets)
	facetAltToks := make([][][]string, fCount)
	for fi, f := range facets {
		facetAltToks[fi] = make([][]string, len(f))
		for ai, alt := range f {
			facetAltToks[fi][ai] = TokenizeRecallUnique(alt)
		}
	}

	maxRank := 0.0
	for _, c := range filtered {
		if c.Score > maxRank {
			maxRank = c.Score
		}
	}
	if maxRank <= 0 {
		maxRank = 1.0
	}

	// Build L0, L1, L2 blocks for each candidate, enforcing the 25% ItemCap on every level.
	type levelRender struct {
		cand   AssociationCandidate
		blocks [3]string
	}
	renders := make([]levelRender, len(filtered))
	compCands := make([]Candidate, len(filtered))

	clipBlock := func(blk, ref string, capB Budget) (string, bool, int) {
		if capB.IsZero() || capB.Fits(EstimateTokens(blk), len(blk)) {
			return blk, false, 0
		}
		// Lock 3 S7: Reserve 1 byte for trailing '\n' before calling ClipToBudget.
		innerCap := capB
		if innerCap.Bytes > 1 {
			innerCap.Bytes--
		}
		clipped, was, om := ClipToBudget(strings.TrimRight(blk, "\n"), innerCap, ref)
		return clipped + "\n", was, om
	}

	for i, orig := range filtered {
		c := orig
		// Prepare L2 block (full formatted association item within itemCap).
		l2Cand := c
		l2Blk := formatAssociationItem(l2Cand)
		if !itemCap.IsZero() && !itemCap.Fits(EstimateTokens(l2Blk), len(l2Blk)) {
			if l2Cand.Snippet != "" {
				hdrOnly := l2Cand
				hdrOnly.Snippet = ""
				hdrBlk := formatAssociationItem(hdrOnly)
				snipCap := Budget{}
				if itemCap.Tokens > 0 {
					snipCap.Tokens = max(8, itemCap.Tokens-EstimateTokens(hdrBlk)-2)
				}
				if itemCap.Bytes > 0 {
					snipCap.Bytes = max(32, itemCap.Bytes-len(hdrBlk)-4)
				}
				clippedSnip, wasClipped, omitted := ClipToBudget(l2Cand.Snippet, snipCap, l2Cand.Ref)
				if wasClipped {
					l2Cand.Snippet = clippedSnip
					l2Cand.Clipped = true
					l2Cand.OmittedTokens = omitted
				}
			}
			l2Blk = formatAssociationItem(l2Cand)
			var was bool
			var om int
			l2Blk, was, om = clipBlock(l2Blk, l2Cand.Ref, itemCap)
			if was {
				l2Cand.Clipped = true
				if om > l2Cand.OmittedTokens {
					l2Cand.OmittedTokens = om
				}
			}
		}

		// Prepare real compact P2.2 L0 (<= 40 tok: handle + subject/date or session card L0)
		// and L1 (<= 90 tok: single compact line without multi-line via bloat).
		l0Cap := Budget{Tokens: 40}
		l1Cap := Budget{Tokens: 90}
		if itemCap.Tokens > 0 {
			l0Cap.Tokens = min(l0Cap.Tokens, itemCap.Tokens)
			l1Cap.Tokens = min(l1Cap.Tokens, itemCap.Tokens)
		}
		if itemCap.Bytes > 0 {
			l0Cap.Bytes = min(160, itemCap.Bytes)
			l1Cap.Bytes = min(360, itemCap.Bytes)
		}

		// Compact L0 line per P2.2 table: handle + subject/date (entry/law) or card L0 (session).
		var rawL0 string
		switch l2Cand.Kind {
		case "session":
			if h != nil {
				if sr, ok := ParseSessionRef(l2Cand.Ref); ok && sr.SessionID != "" {
					if sc, ok := cardBySID[sr.SessionID]; ok {
						if cardL0, err := RenderSessionCardLevel(h, cfg, sc.Card, 0, linkedSessions[sr.SessionID], nil, now, idfByTerm, redactFn); err == nil && cardL0 != "" {
							rawL0 = "- " + cardL0 + "\n"
						}
					}
				}
			}
			if rawL0 == "" {
				tag := l2Cand.SpanTag
				if tag == "" {
					tag = "session"
				}
				rawL0 = fmt.Sprintf("- %s [%s]\n", l2Cand.Ref, tag)
			}
		case "law":
			rawL0 = fmt.Sprintf("- %s [%s]\n", l2Cand.Ref, l2Cand.Scope)
		default:
			date := l2Cand.Timestamp
			if len(date) > 10 {
				date = date[:10]
			}
			shortID := l2Cand.ID
			if len(shortID) > 14 {
				shortID = shortID[:14]
			}
			subj := l2Cand.Topic
			if e, ok := entryByNodeRef[l2Cand.ID]; ok {
				if sk := EffectiveSubjectKey(e, amend); sk != "" {
					subj = sk
				}
			}
			if redactFn != nil && subj != "" {
				subj = redactFn(subj)
			}
			rawL0 = fmt.Sprintf("- entry:%s [%s %s]\n", shortID, subj, date)
		}
		l0Blk, _, _ := clipBlock(rawL0, l2Cand.Ref, l0Cap)

		// Compact L1 line: handle + title/first-line summary (<= 90 tok).
		l1Title := strings.TrimSpace(strings.ReplaceAll(l2Cand.Title, "\n", " "))
		if l1Title == "" {
			l1Title = clipRunesWithEllipsis(l2Cand.Snippet, 60)
		} else {
			l1Title = clipRunesWithEllipsis(l1Title, 60)
		}
		l1First := clipRunesWithEllipsis(l2Cand.Snippet, 70)
		var rawL1 string
		if l1First != "" && l1First != l1Title {
			rawL1 = fmt.Sprintf("- %s [%s %.1f] %s — %s\n", l2Cand.Ref, l2Cand.Kind, l2Cand.Score, l1Title, l1First)
		} else {
			rawL1 = fmt.Sprintf("- %s [%s %.1f] %s\n", l2Cand.Ref, l2Cand.Kind, l2Cand.Score, l1Title)
		}
		l1Blk, _, _ := clipBlock(rawL1, l2Cand.Ref, l1Cap)

		renders[i] = levelRender{
			cand:   l2Cand,
			blocks: [3]string{l0Blk, l1Blk, l2Blk},
		}

		// Compute R = [r_i0, ..., r_i(F-1), fieldMass].
		rVec := make([]float64, fCount+1)
		if l2Cand.Kind == "session" {
			if sr, ok := ParseSessionRef(l2Cand.Ref); ok {
				if sc, ok := cardBySID[sr.SessionID]; ok && len(sc.FacetR) == fCount {
					copy(rVec, sc.FacetR)
				}
			}
		}
		// Fill any zero facet coverage via recall-tok@1 overlap on title+snippet (entries, laws, or splat sessions).
		docTokSet := map[string]bool{}
		for _, tok := range TokenizeRecallUnique(l2Cand.Title + " " + l2Cand.Snippet) {
			docTokSet[tok] = true
		}
		for fi := 0; fi < fCount; fi++ {
			if rVec[fi] > 0 {
				continue
			}
			bestR := 0.0
			for _, toks := range facetAltToks[fi] {
				if len(toks) == 0 {
					continue
				}
				hit := 0
				for _, tok := range toks {
					if docTokSet[tok] {
						hit++
					}
				}
				if r := float64(hit) / float64(len(toks)); r > bestR {
					bestR = r
				}
			}
			rVec[fi] = bestR
		}
		rVec[fCount] = min(1.0, max(0.05, l2Cand.Score/maxRank))

		kind := "state"
		supBy := ""
		switch l2Cand.Kind {
		case "session":
			kind = "session"
		case "entry":
			if l2Cand.TemporalLaw == "grain" {
				kind = "grain"
			} else if l2Cand.Superseded {
				// C2: only superseded "state" entries carry SupersededBy; never "grain".
				supBy = "superseded"
			}
		}

		c0 := Budget{Tokens: max(1, EstimateTokens(l0Blk)), Bytes: len(l0Blk)}
		c1 := Budget{Tokens: max(c0.Tokens, EstimateTokens(l1Blk)), Bytes: max(c0.Bytes, len(l1Blk))}
		c2 := Budget{Tokens: max(c1.Tokens, EstimateTokens(l2Blk)), Bytes: max(c1.Bytes, len(l2Blk))}

		compCands[i] = Candidate{
			ID:           l2Cand.Ref,
			Group:        entryGroupOf(l2Cand),
			Kind:         kind,
			Rank:         l2Cand.Score,
			R:            rVec,
			SupersededBy: supBy,
			Shingles:     ComputeRecallShingles(firstNonEmptyString(l2Cand.Snippet, l2Cand.Title)),
			Cost:         [4]Budget{c0, c1, c2, {}},
		}
	}

	type picked struct {
		idx   int
		level int
	}
	var chosen []picked
	// Lock 3 B5: When limit == 1, preserve S1-5 top-non-superseded guarantee directly at L2
	// without allowing Compose's breadth pass to swap in a different item.
	if limit == 1 {
		for i := range filtered {
			if compCands[i].Kind == "state" && compCands[i].SupersededBy != "" {
				supersededRefs = append(supersededRefs, filtered[i].Ref)
				continue
			}
			if len(chosen) == 0 {
				chosen = append(chosen, picked{idx: i, level: 2})
			}
		}
	} else {
		placements, _ := composeWithLimit(compCands, nil, itemBudget, limit)
		for i, pl := range placements {
			if pl.Disp == DispSuperseded {
				supersededRefs = append(supersededRefs, filtered[i].Ref)
				continue
			}
			if pl.Disp == DispShown && pl.Level >= 0 {
				chosen = append(chosen, picked{idx: i, level: min(pl.Level, 2)})
			}
		}
		// Honor explicit limit by prioritizing items the compositor promoted to higher
		// levels (L2 > L1 > L0, so non-occluded novel items are never chopped behind
		// occluded L0 duplicates), then restore deterministic rank order for display.
		if limit > 0 && len(chosen) > limit {
			slices.SortFunc(chosen, func(a, b picked) int {
				if a.level != b.level {
					if a.level > b.level {
						return -1
					}
					return 1
				}
				return a.idx - b.idx
			})
			chosen = chosen[:limit]
		}
		slices.SortFunc(chosen, func(a, b picked) int { return a.idx - b.idx })
		// Fallback: if itemBudget was tighter than even a single L0 item, guarantee top-1 clipped item.
		if len(chosen) == 0 && len(filtered) > 0 {
			for i := range filtered {
				if placements[i].Disp != DispSuperseded {
					chosen = append(chosen, picked{idx: i, level: 2})
					break
				}
			}
		}
	}

	items := make([]AssociationCandidate, 0, len(chosen))
	var out strings.Builder
	for _, ch := range chosen {
		it := renders[ch.idx].cand
		it.CardLevel = ch.level
		blk := renders[ch.idx].blocks[ch.level]
		if ch.level == 0 {
			it.Snippet = ""
		} else if ch.level == 1 && it.Snippet != "" {
			it.Snippet = clipRunesWithEllipsis(it.Snippet, 90)
		}
		it.CardText = strings.TrimRight(blk, "\n")
		if len(items) == 0 && totalBudget.Bytes > 0 && len(blk) > totalBudget.Bytes {
			clipped, _, _ := ClipToBudget(strings.TrimRight(blk, "\n"), totalBudget, it.Ref)
			blk = clipped + "\n"
		}
		out.WriteString(blk)
		items = append(items, it)
	}
	return items, supersededRefs, out.String()
}

// selectAssociationSurveyV14 runs P3.3 survey mode: stratifies groups by age stratum
// round-robin newest first at L1 or L0 ONLY (NEVER L2+), using at most 85% of item budget.
func selectAssociationSurveyV14(
	filtered []AssociationCandidate,
	limit int,
	totalBudget Budget,
	entryByNodeRef map[string]EntryV3,
	amend AmendOverlay,
	now time.Time,
) ([]AssociationCandidate, string) {
	if len(filtered) == 0 {
		return nil, ""
	}
	if totalBudget.IsZero() {
		totalBudget = Budget{Bytes: DefaultAssocBudget}
	}
	itemBudget := totalBudget
	if totalBudget.Tokens > 0 {
		itemBudget = totalBudget.ItemBudget()
	}
	itemCap := totalBudget.ItemCap()

	l0Cap := Budget{Tokens: 40}
	l1Cap := Budget{Tokens: 90}
	if itemCap.Tokens > 0 {
		l0Cap.Tokens = min(l0Cap.Tokens, itemCap.Tokens)
		l1Cap.Tokens = min(l1Cap.Tokens, itemCap.Tokens)
	}
	if itemCap.Bytes > 0 {
		l0Cap.Bytes = min(160, itemCap.Bytes)
		l1Cap.Bytes = min(360, itemCap.Bytes)
	}
	clipLine := func(blk, ref string, capB Budget) string {
		if capB.IsZero() || capB.Fits(EstimateTokens(blk), len(blk)) {
			return blk
		}
		c, _, _ := ClipToBudget(strings.TrimRight(blk, "\n"), capB, ref)
		return c + "\n"
	}

	cands := make([]SurveyCandidate, 0, len(filtered))
	for i, c := range filtered {
		grp := c.Ref
		if c.Kind == "entry" {
			if e, ok := entryByNodeRef[c.ID]; ok {
				if sk := EffectiveSubjectKey(e, amend); sk != "" {
					grp = "subj:" + sk
				} else {
					grp = "entry:" + c.ID
				}
			}
		} else if c.Kind == "session" {
			if sr, ok := ParseSessionRef(c.Ref); ok && sr.SessionID != "" {
				grp = "session:" + sr.SessionID
			}
		}
		l0 := clipLine(fmt.Sprintf("- %s [%s %.1f]\n", c.Ref, c.Kind, c.Score), c.Ref, l0Cap)
		title := strings.TrimSpace(strings.ReplaceAll(c.Title, "\n", " "))
		if title == "" {
			title = clipRunesWithEllipsis(c.Snippet, 60)
		} else {
			title = clipRunesWithEllipsis(title, 60)
		}
		l1 := clipLine(fmt.Sprintf("- %s [%s %.1f] %s\n", c.Ref, c.Kind, c.Score, title), c.Ref, l1Cap)
		ts := parseTimestampUTC(c.Timestamp)
		cands = append(cands, SurveyCandidate{
			Entity: "@here",
			Group:  grp,
			Index:  i,
			Rank:   c.Score,
			TS:     ts,
			L0:     l0,
			L1:     l1,
			CostL0: Budget{Tokens: max(1, EstimateTokens(l0)), Bytes: len(l0)},
			CostL1: Budget{Tokens: max(1, EstimateTokens(l1)), Bytes: len(l1)},
		})
	}

	picks := RunSurveyStratifiedAt(cands, itemBudget, limit, now)
	items := make([]AssociationCandidate, 0, len(picks))
	var out strings.Builder
	for _, pk := range picks {
		it := filtered[pk.Index]
		it.CardLevel = pk.Level // strictly 0 or 1, NEVER 2+ (P3.3)
		// Strip multi-sentence body in survey mode so L2+ bodies NEVER appear.
		if pk.Level == 0 {
			it.Snippet = ""
		} else {
			it.Snippet = clipRunesWithEllipsis(it.Title, 60)
			if it.Snippet == "" {
				it.Snippet = clipRunesWithEllipsis(filtered[pk.Index].Snippet, 60)
			}
		}
		it.CardText = strings.TrimRight(pk.Line, "\n")
		out.WriteString(pk.Line)
		items = append(items, it)
	}
	return items, out.String()
}

func selectAssociationBudgetedV14(filtered []AssociationCandidate, limit int, totalBudget Budget) ([]AssociationCandidate, string) {
	items, _, txt := selectAssociationCompositorV14(filtered, limit, totalBudget, nil, nil, nil, FoldResult{}, AmendOverlay{}, false, false, nil, ConfigV3{}, nil, time.Time{}, nil, nil)
	return items, txt
}

func selectAssociationBudgeted(filtered []AssociationCandidate, limit, budget int) ([]AssociationCandidate, string) {
	return selectAssociationBudgetedV14(filtered, limit, Budget{Bytes: budget})
}

func isOnlyShortAcronymMatch(rawCue string, matchedTerms []string) bool {
	if len(matchedTerms) == 0 {
		return false
	}
	// Check if every matched term corresponds to a 3-letter all-caps acronym in rawCue.
	upperAcronyms := map[string]bool{}
	for _, f := range strings.Fields(rawCue) {
		clean := strings.Trim(f, `"'()[]{}<>.,;:!?`)
		if len(clean) == 3 {
			allUpper := true
			for i := 0; i < 3; i++ {
				if clean[i] < 'A' || clean[i] > 'Z' {
					allUpper = false
					break
				}
			}
			if allUpper {
				upperAcronyms[strings.ToLower(clean)] = true
			}
		}
	}
	if len(upperAcronyms) == 0 {
		return false
	}
	for _, mt := range matchedTerms {
		if !upperAcronyms[strings.ToLower(mt)] {
			return false
		}
	}
	return true
}

func anchorWeight(a string) float64 {
	switch {
	case strings.HasPrefix(a, "path:"):
		return 22.0
	case strings.HasPrefix(a, "error:"):
		return 22.0
	case strings.HasPrefix(a, "concept:"):
		return 20.0
	case strings.HasPrefix(a, "subject:"):
		return 20.0
	case strings.HasPrefix(a, "symbol:"):
		return 18.0
	case strings.HasPrefix(a, "term:"):
		return 16.0
	case strings.HasPrefix(a, "topic:"), strings.HasPrefix(a, "tag:"):
		return 8.5
	default:
		return 6.5
	}
}

func lexicalHitPassesCoverage(q SearchQuery, m SearchMatch) bool {
	if m.ExactPhraseHit {
		return true
	}
	if len(q.Clauses) == 1 {
		return m.CoveredClauses >= 1
	}
	// Require at least half of clauses covered to avoid weak single-word noise.
	return m.CoveredClauses*2 >= len(q.Clauses)
}

func formatAssociationItem(c AssociationCandidate) string {
	var b strings.Builder
	hop := c.Hop
	if hop <= 0 {
		hop = 1
	}
	ch := c.Channels
	if ch <= 0 {
		ch = 1
	}
	switch c.Kind {
	case "law":
		fmt.Fprintf(&b, "- [law/%s score=%.1f hop=%d channels=%d] %s [law:%s]\n", c.Scope, c.Score, hop, ch, c.Title, c.ID)
	case "entry":
		status := ""
		if c.Superseded {
			status += " [superseded]"
		}
		if c.Contested {
			status += " [contested]"
		}
		lin := FormatLineage(c.ActorRole, c.Model, c.Harness, c.Machine)
		if lin != "" {
			lin = " " + lin
		}
		fmt.Fprintf(&b, "- [%s/%s score=%.1f hop=%d channels=%d] %s (%s)%s%s\n", c.EntryKind, c.Topic, c.Score, hop, ch, c.Title, c.ID[:min(len(c.ID), 12)], lin, status)
		if c.Snippet != "" && c.Snippet != c.Title {
			fmt.Fprintf(&b, "  %s\n", c.Snippet)
		}
		if len(c.SessionRefs) > 0 {
			fmt.Fprintf(&b, "  evidence: %s\n", strings.Join(c.SessionRefs, ", "))
		}
	case "session":
		title := ""
		if c.Title != "" {
			title = fmt.Sprintf(" %q", c.Title)
		}
		lin := FormatLineage(c.ActorRole, c.Model, c.Harness, c.Machine)
		if lin != "" {
			lin = " " + lin
		}
		tag := ""
		if c.SpanTag != "" {
			tag = " [" + c.SpanTag + "]"
		}
		fmt.Fprintf(&b, "- [%s score=%.1f hop=%d channels=%d]%s%s%s\n", c.Ref, c.Score, hop, ch, lin, tag, title)
		if c.Snippet != "" {
			fmt.Fprintf(&b, "  %s\n", c.Snippet)
		}
	}
	if len(c.ViaPaths) > 0 {
		fmt.Fprintf(&b, "  via: %s\n", c.ViaPaths[0])
	}
	return b.String()
}

// isCodeIdentifierToken reports whether a single ASCII token looks like a
// code/system identifier (CamelCase, snake_case, pkg.Func, or uppercase acronym)
// rather than a plain natural-language word.
func sessionTurnSigTrusted(root *os.Root, cfg ConfigV3, t SessionTurn) bool {
	if t.Sig == "" || t.Signer == "" || t.ChainHash == "" {
		return false
	}
	pubkeys := mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(root))
	pk := pubkeys[t.Signer]
	if pk == "" {
		return false
	}
	ctrls := cfg.ActiveControllers()
	if len(ctrls) > 0 && !ctrls[t.Signer] {
		return false
	}
	return VerifySSHSIG(t.Sig, []byte(t.ChainHash), SSHSIGNamespaceSession, pk) == nil
}

func hasVersionOrPortLiteral(p QueryPlan) bool {
	for _, lit := range p.Protected {
		if lit.Kind == LiteralVersion || lit.Kind == LiteralPort {
			return true
		}
	}
	return false
}

func isCodeIdentifierToken(tok string) bool {
	if strings.ContainsAny(tok, "_.") {
		return true
	}
	if camelSymPattern.MatchString(tok) && camelSymPattern.FindString(tok) == tok {
		return true
	}
	if lowerCamelSymPattern.MatchString(tok) && lowerCamelSymPattern.FindString(tok) == tok {
		return true
	}
	if pkgSymPattern.MatchString(tok) && pkgSymPattern.FindString(tok) == tok {
		return true
	}
	if techAcronymPattern.MatchString(tok) && techAcronymPattern.FindString(tok) == tok {
		return true
	}
	return false
}
