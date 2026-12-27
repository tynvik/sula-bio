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
	Cues              []string   `json:"cues"`
	Expand            []string   `json:"expand,omitempty"`
	Shape             []string   `json:"shape,omitempty"` // v1.1 Shape@1 structural query primitives
	Layer             string     `json:"layer,omitempty"` // "" | "all" | "state" | "grain"
	Scope             string     `json:"scope,omitempty"`
	Model             string     `json:"model,omitempty"`
	Role              string     `json:"role,omitempty"`
	Limit             int        `json:"limit,omitempty"`
	BudgetBytes       int        `json:"budget_bytes,omitempty"`
	IncludeLowTrust   bool       `json:"include_low_trust,omitempty"`
	ExcludeLowTrust   bool       `json:"-"`
	PeerScope         *PeerScope `json:"-"`
	maxUniqueSIDOpens int        // package-internal test override; <= 0 defaults to 512
	testLoopEvents    *[]string  // package-internal test hook; nil in production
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
	var cleanCues []string
	for _, c := range slices.Concat(opts.Cues, opts.Expand) {
		if t := strings.TrimSpace(c); t != "" {
			cleanCues = append(cleanCues, t)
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
		return AssociateResult{}, fail("E_INVALID_REQUEST", "at least one cue or shape is required for associate")
	}
	if len(cleanCues) > 16 {
		return AssociateResult{}, fail("E_BUDGET", "associate accepts at most 16 cues")
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = DefaultAssocLimit
	}
	if limit > 20 {
		limit = 20
	}
	budget := opts.BudgetBytes
	if budget <= 0 {
		budget = DefaultAssocBudget
	}
	if budget < 256 || budget > 16384 {
		return AssociateResult{}, fail("E_BUDGET", "associate budget_bytes must be 256..16384")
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

	if combinedPlan.EmptyAfterStrip && explicitQueryShape.IsEmpty() {
		hints := NearestConceptHints(cleanCues, entries, 8)
		for i := range hints {
			hints[i] = policy.Redact(hints[i]).Text
		}
		text := "no strong associations (quiet)\n"
		if len(hints) > 0 {
			text = fmt.Sprintf("no strong associations (quiet)\nvocab_hint: %s\n", strings.Join(hints, ", "))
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

	// Build compact integer-indexed heterogeneous graph (zero full-session scan).
	// T2: Always pass fold.Canonical so graph node keying matches index.go's canonical set.
	// Cache the read-only *splatGraph (including anchorByLower/lexCombinedDeg/allPathAnchorIDs)
	// in-process keyed by exact immutable index heads so warm associate calls on 60k-turn
	// ledgers skip rebuilding 100k+ graph nodes and anchor tables.
	graphKey := ""
	if idx.EntityID != "" && idx.LedgerHead != "" && s.policyOverride == nil {
		graphKey = idx.EntityID + "|" + idx.LedgerHead + "|" + idx.LawsHead + "|" + idx.SessionsDigest + "|" + idx.GovDigest + "|" + s.BlocklistPath
	}
	var graph *splatGraph
	if graphKey != "" {
		splatGraphMemMu.RLock()
		graph = splatGraphMem[graphKey]
		splatGraphMemMu.RUnlock()
	}
	if graph == nil {
		graph = buildSplatGraph(idx, fold.Canonical, superseded, laws, func(s string) string {
			return policy.Redact(s).Text
		})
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
	lexCombinedDeg := graph.lexCombinedDeg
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
	entryByID := make(map[string]EntryV3, len(fold.Canonical))
	for _, e := range fold.Canonical {
		if !e.Erased {
			if _, ok := entryByID[e.ID]; !ok {
				entryByID[e.ID] = e
			}
		}
	}
	excludeLowTrust := opts.ExcludeLowTrust && !opts.IncludeLowTrust
	skipUnverifiedSessionOpens := opts.PeerScope != nil && !opts.PeerScope.SessionsAllowed()
	if !skipUnverifiedSessionOpens && excludeLowTrust && cat != nil && len(cat.Sessions) > 16 {
		pubkeys := mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(h.Root()))
		if len(pubkeys) == 0 {
			skipUnverifiedSessionOpens = true
		}
	}
	entryFilteredOut := func(e EntryV3) bool {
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
		if excludeLowTrust {
			prov := e.Provenance
			if e.SourceType == "inferred" || e.SourceType == "signal" ||
				strings.HasPrefix(prov, "inferred:") || strings.HasPrefix(prov, "signal:") {
				return true
			}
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
		key := fmt.Sprintf("%s\x00%d", cueRaw, sd.nodeID)
		if idxPos, exists := cueSeedIndex[key]; exists {
			if allowUpgrade && sd.energy > seeds[idxPos].energy {
				seeds[idxPos].energy = sd.energy
			}
			return
		}
		cueSeedIndex[key] = len(seeds)
		seeds = append(seeds, sd)
	}

	loadedTurns := map[string]sessionTurnLoc{}
	maxAssociateOpenedSIDs := 512
	if opts.maxUniqueSIDOpens > 0 {
		maxAssociateOpenedSIDs = opts.maxUniqueSIDOpens
	}
	type cachedSIDResult struct {
		turns []sessionTurnLoc // ordered non-erased (and trusted if excludeLowTrust) turns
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
	// S1-5/S1-7: Request-scoped SID parser/verifier cache with shared 512 unique SID cap
	// across anchor seed pre-verification, plan-gated scoring & backfill, non-plan lexical
	// scoring, and post-diffusion materialization. Caches BOTH accepted AND rejected SIDs!
	var sessionDamage []DamagedRecord
	defer func() { noteSessionDamage(h, cat, sessionDamage) }()
	loadSessionSIDCached := func(se SessionCatalogEntry) (cachedSIDResult, bool, error) {
		if res, ok := sidCache[se.SessionID]; ok {
			return res, true, res.err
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
			for _, t := range rec.Parsed.Turns {
				if t.Erased || (excludeLowTrust && !sessionTurnSigTrusted(h.Root(), cfg, t)) {
					continue
				}
				if t.Title != "" {
					effTitle = t.Title
				}
				if t.Topic != "" {
					effTopic = t.Topic
				}
			}
			for _, t := range rec.Parsed.Turns {
				if t.Erased {
					continue
				}
				if excludeLowTrust && !sessionTurnSigTrusted(h.Root(), cfg, t) {
					continue
				}
				ref := t.Ref()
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
	loadSessionRefCached := func(ref string) (sessionTurnLoc, bool, error) {
		if tl, ok := loadedTurns[ref]; ok {
			return tl, true, nil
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

	addPostingSeeds := func(aid int, anchor, cueRaw string, weight float64, cueIdx int) error {
		members := idx.AnchorNodes[aid]
		deg := len(members)
		if deg == 0 {
			return nil
		}
		cueAnchorMatched[cueRaw] = true
		effDeg := deg
		chKey := "anchor:" + anchor
		lowA := strings.ToLower(anchor)
		if v, ok := strings.CutPrefix(lowA, "symbol:"); ok {
			if cd := lexCombinedDeg[v]; cd > effDeg {
				effDeg = cd
			}
			chKey = "anchor:sym:" + v
		} else if v, ok := strings.CutPrefix(lowA, "term:"); ok {
			if cd := lexCombinedDeg[v]; cd > effDeg {
				effDeg = cd
			}
			chKey = "anchor:term:" + v
		}
		scaled := weight * directAnchorHubScale(anchor, effDeg)
		if scaled < splatMinPropagateEnergy {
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

		for _, nid := range members {
			n := idx.Nodes[nid]
			switch n.Kind {
			case NodeKindLaw:
				rule, ok := lawByID[n.Ref]
				if !ok {
					continue
				}
				if useGate && MatchQueryPlanText(qp, rule.Text) <= 0 {
					continue
				}
				addOrBoostSeed(cueRaw, splatSeed{
					channelKey: chKey,
					nodeID:     nid,
					energy:     scaled,
					cueRaw:     cueRaw,
					rootAnchor: anchor,
				}, true)
			case NodeKindEntry:
				e, ok := entryByNodeRef[n.Ref]
				if !ok || entryFilteredOut(e) {
					continue
				}
				if useGate {
					if _, pass := eligMap[n.Ref]; !pass {
						continue
					}
				}
				eWeight := scaled
				if e.Kind == "observation" {
					eWeight = scaled * 0.25
				} else if n.Superseded {
					eWeight = scaled * 0.55
				}
				addOrBoostSeed(cueRaw, splatSeed{
					channelKey: chKey,
					nodeID:     nid,
					energy:     eWeight,
					cueRaw:     cueRaw,
					rootAnchor: anchor,
				}, true)
			case NodeKindSession:
				if restrictSessionsByPlan || opts.Layer == "grain" || skipUnverifiedSessionOpens {
					continue
				}
				// S1-5/S1-7: Under ExcludeLowTrust, verify cryptographic signature BEFORE injecting
				// any session posting seed using the request-wide SID cache & shared 512 SID budget
				// (same SID with N turns opens JSONL ONCE; beyond budget never injects unverified!).
				if excludeLowTrust {
					tl, ok, lErr := loadSessionRefCached(n.Ref)
					if lErr != nil {
						return lErr
					}
					if !ok || tl.turn.Erased || !sessionTurnSigTrusted(h.Root(), cfg, tl.turn) {
						continue
					}
				}
				sWeight := scaled * 0.90
				if dampUngroundedShortAcronym {
					// Keep isolated ungrounded 3-letter acronym hits on raw sessions
					// below MinAssociationScore (4.2 * 0.95 = 3.99 < 6.0) unless another
					// query cue/term co-occurs on the same turn.
					sWeight = min(sWeight, 4.2)
				}
				addOrBoostSeed(cueRaw, splatSeed{
					channelKey: chKey,
					nodeID:     nid,
					energy:     sWeight,
					cueRaw:     cueRaw,
					rootAnchor: anchor,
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
	// incremental session_catalog@1 inverted index (reading only top candidate files).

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
					channelKey: "lex:" + ref,
					nodeID:     nid,
					energy:     norm,
					cueRaw:     pc.raw,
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
					channelKey: "lex:" + ref,
					nodeID:     nid,
					energy:     norm,
					cueRaw:     pc.raw,
					isLexical:  true,
				}, true)
			}
			// Sessions under QueryPlan admission gate with cross-lingual preselect,
			// bounded backfill beyond initial 96-SID window (R4/Q1), and strict pre-scoring
			// low-trust & signature verification (I3).
			if cat != nil && len(cat.Sessions) > 0 && opts.Layer != "grain" && !skipUnverifiedSessionOpens && qp.HasContentTargets() {
				preQ := ExpandQueryForSessionPreselect(qp)
				if len(preQ.Clauses) == 0 {
					continue
				}
				const initWindow = 96
				candEntries, totalMatched, cErr := candidateSessionsWithCatalog(s, h, cfg, cat, preQ, SessionSearchOptions{
					Query:     pc.raw,
					Scope:     opts.Scope,
					Model:     opts.Model,
					ActorRole: opts.Role,
				}, time.Time{}, time.Time{}, nil, initWindow, allowWriteCache)
				if cErr != nil {
					return AssociateResult{}, cErr
				}
				scoreSessionBatch := func(batch []SessionCatalogEntry) (int, error) {
					var turnRefs []string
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
						bm25Scores := ScoreCorpus(qp.Content, sessDocs)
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
							if norm < 2.5 {
								continue
							}
							ref := turnRefs[i]
							nid, ok := graph.lookupNodeID(ref)
							if !ok {
								continue
							}
							if isStructuredVal && pm.Score > directSessionScore[ref] {
								directSessionScore[ref] = pm.Score
							}
							addOrBoostSeed(pc.raw, splatSeed{
								channelKey: "lex:" + ref,
								nodeID:     nid,
								energy:     norm,
								cueRaw:     pc.raw,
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
				if seeded < limit && totalMatched > len(candEntries) {
					remBudget := maxAssociateOpenedSIDs - len(openedSIDs)
					backfillCap := min(totalMatched, maxAssociateOpenedSIDs)
					if remBudget > 0 && backfillCap > len(candEntries) {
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
					channelKey: "lex:" + ref,
					nodeID:     nid,
					energy:     norm,
					cueRaw:     pc.raw,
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
					channelKey: "lex:" + ref,
					nodeID:     nid,
					energy:     norm,
					cueRaw:     pc.raw,
					isLexical:  true,
				}, m.ExactPhraseHit)
			}
		}

		// Shortlist top candidate sessions via merged catalog or fast binary postings cache.
		if cat != nil && len(cat.Sessions) > 0 && opts.Layer != "grain" && !skipUnverifiedSessionOpens {
			candEntries, _, cErr := candidateSessionsWithCatalog(s, h, cfg, cat, q, SessionSearchOptions{
				Query:     pc.lexicalPhrase,
				Scope:     opts.Scope,
				Model:     opts.Model,
				ActorRole: opts.Role,
			}, time.Time{}, time.Time{}, nil, 24, allowWriteCache)
			if cErr != nil {
				return AssociateResult{}, cErr
			}
			var turnRefs []string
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
					norm := min(16.0, m.Score*0.44)
					if m.ExactPhraseHit {
						norm = min(20.0, max(16.0, m.Score*0.60))
					}
					if norm < 2.5 {
						continue
					}
					ref := turnRefs[i]
					nid, ok := graph.lookupNodeID(ref)
					if !ok {
						continue
					}
					addOrBoostSeed(pc.raw, splatSeed{
						channelKey: "lex:" + ref,
						nodeID:     nid,
						energy:     norm,
						cueRaw:     pc.raw,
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

	if len(seeds) == 0 {
		hints := NearestConceptHints(cleanCues, entries, 8)
		for i := range hints {
			hints[i] = policy.Redact(hints[i]).Text
		}
		text := "no strong associations (quiet)\n"
		if len(hints) > 0 {
			text = fmt.Sprintf("no strong associations (quiet)\nvocab_hint: %s\n", strings.Join(hints, ", "))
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
			Text:         text,
		}, nil
	}

	// Step 3: Anisotropic multi-hop damped diffusion + coherent wavefront superposition.
	field := graph.runSplatDiffusion(seeds, s.now())

	// Pre-filter and load only top winning session turns from disk (avoiding full-corpus I/O).
	var sessionFieldEntries []*splatFieldEntry
	for _, fe := range field {
		if fe.kind == "session" && fe.totalEnergy > 0 {
			sessionFieldEntries = append(sessionFieldEntries, fe)
		}
	}
	slices.SortFunc(sessionFieldEntries, func(a, b *splatFieldEntry) int {
		if a.totalEnergy != b.totalEnergy {
			if a.totalEnergy > b.totalEnergy {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ref, b.ref)
	})
	maxSessionMaterialize := max(limit*6, 40)
	if len(sessionFieldEntries) > maxSessionMaterialize {
		sessionFieldEntries = sessionFieldEntries[:maxSessionMaterialize]
	}
	keptSessionIDs := make(map[int32]bool, len(sessionFieldEntries))
	var missingRefs []string
	for _, fe := range sessionFieldEntries {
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
	var candidates []AssociationCandidate
	qForSnippet := ParseSearchQuery(strings.Join(cleanCues, " "))

	for _, fe := range field {
		rawScore := fe.totalEnergy
		if rawScore <= 0 {
			continue
		}
		if fe.kind == "session" && !keptSessionIDs[fe.nodeID] {
			continue
		}
		redViaPaths := make([]string, len(fe.viaPaths))
		for i, vp := range fe.viaPaths {
			redViaPaths[i] = policy.Redact(vp).Text
		}
		redMatchedAnchors := make([]string, len(fe.matchedAnchors))
		for i, ma := range fe.matchedAnchors {
			redMatchedAnchors[i] = policy.Redact(ma).Text
		}
		redMatchedCues := make([]string, len(fe.matchedCues))
		for i, mc := range fe.matchedCues {
			redMatchedCues[i] = policy.Redact(mc).Text
		}
		redViaTags := make([]string, len(fe.viaTags))
		for i, vt := range fe.viaTags {
			redViaTags[i] = policy.Redact(vt).Text
		}
		cand := AssociationCandidate{
			Kind:           fe.kind,
			ID:             fe.id,
			Ref:            fe.ref,
			Hop:            fe.hop,
			Channels:       fe.channels,
			ViaPaths:       redViaPaths,
			AnchorScore:    fe.directEnergy,
			GraphScore:     fe.diffusedEnergy,
			MatchedAnchors: redMatchedAnchors,
			MatchedCues:    redMatchedCues,
			Via:            redViaTags,
			CausalLinks:    fe.causalLinks,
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
			cand.Scope = r.Scope
			cand.Title = policy.Redact(r.Text).Text
			cand.Snippet = cand.Title
			cand.Timestamp = r.UpdatedAt
			cand.EvidenceRefs = r.SourceRefs
			mult = 1.35
		case "entry":
			e, ok := entryByNodeRef[fe.id]
			if !ok || entryFilteredOut(e) {
				continue
			}
			cand.ID = e.ID
			cand.EntryKind = e.Kind
			cand.TemporalLaw = e.EffectiveTemporalLaw()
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
			cand.Superseded = superseded[e.ID]
			cand.Contested = fold.ContestedSet[e.ID]
			// R1: Under current-state intent, block diffused superseded entries from
			// masquerading as active current truth.
			if combinedPlan.Intent == IntentCurrent && cand.Superseded {
				continue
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
			redBody := policy.Redact(e.Body).Text
			cand.Snippet = ExtractSnippet(redBody, qForSnippet, cand.MatchedAnchors, 200)
			if headID, isShadowFolded := slotIdx.ShadowFolded[e.ID]; isShadowFolded {
				if combinedPlan.Intent == IntentCurrent {
					mult = 0.20
				} else {
					mult = 0.50
				}
				hShort := headID[:min(len(headID), 12)]
				cand.Snippet = fmt.Sprintf("~superseded by %s · %s", hShort, cand.Snippet)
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
				// Provenance & overview-density calibration:
				// elevate verified human > ungoverned human > agent, and damp long low-density bulk-imported overviews.
				tier := humanTrustTier(e, len(cfg.ActiveControllers()) > 0)
				if tier == 2 {
					mult *= 1.24
				} else if tier == 1 {
					mult *= 1.18
				} else if e.SourceType == "imported" && isArchivedOrOverviewEntry(e) && len(e.Body) > 400 {
					mult *= 0.70
				}
			}
		case "session":
			if opts.Layer == "grain" || (opts.PeerScope != nil && !opts.PeerScope.SessionsAllowed()) {
				continue
			}
			if excludeLowTrust {
				// SPEC-1.0 §9.4: Exclude unverified session transcripts from automatic
				// associate injection unless explicitly requested via include_low_trust.
				tl, ok := loadedTurns[fe.id]
				if !ok || !sessionTurnSigTrusted(h.Root(), cfg, tl.turn) {
					continue
				}
			}
			tl, ok := loadedTurns[fe.id]
			if !ok || tl.turn.Erased {
				continue
			}
			rt := redactTurnForRead(tl.turn, policy)
			if !matchesScopeFilter(rt.Scope, opts.Scope) || !matchesModelFilter(rt.Model, opts.Model) || !matchesRoleFilter(rt.ActorRole, opts.Role) {
				continue
			}
			cand.Title = policy.Redact(tl.title).Text
			cand.Topic = tl.topic
			cand.Scope = rt.Scope
			cand.SourceType = rt.Role
			cand.ActorRole = rt.ActorRole
			cand.Model = rt.Model
			cand.Harness = rt.Harness
			cand.Machine = rt.Machine
			cand.Timestamp = rt.Timestamp
			cand.Snippet = ExtractSnippet(rt.Content, qForSnippet, cand.MatchedAnchors, 200)
			if scDirect, ok := directSessionScore[fe.id]; ok && scDirect > 0 {
				cand.IntentDirect = true
				if combinedPlan.Intent == IntentCurrent {
					cand.CurrentTier = 2
				}
				cand.IntentScore = math.Min(85.0, scDirect*5.5)
				if ts, tErr := time.Parse(time.RFC3339Nano, rt.Timestamp); tErr == nil {
					cand.RankTimeUnix = ts.UTC().UnixNano()
				}
			}
			if fe.diffusedEnergy >= 8.0 {
				mult = 1.05
			} else {
				mult = 0.95
			}
		}

		cand.Score = math.Round(rawScore*mult*1000) / 1000
		candidates = append(candidates, cand)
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

	res := AssociateResult{
		EntityID:     cfg.EntityID,
		Cues:         cleanCues,
		IndexVersion: idx.IndexVersion,
		Quiet:        len(filtered) == 0,
		Threshold:    MinAssociationScore,
		TotalMatched: len(filtered),
		Items:        []AssociationCandidate{},
	}
	if res.Quiet {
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

	// Step 7: Anti-crowding tiered budget selection.
	// Guarantee at least 60% of budget (and top 2..3 slots) for qualified curated
	// laws/entries (including hop>=2 pulled entries) so massive session corpora
	// never crowd distilled world knowledge out of the 1,536 B default budget.
	selected, text := selectAssociationBudgeted(filtered, limit, budget)
	res.Items = selected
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

func selectAssociationBudgeted(filtered []AssociationCandidate, limit, budget int) ([]AssociationCandidate, string) {
	var curated []int
	var others []int
	for i, c := range filtered {
		if isCuratedCandidate(c) {
			curated = append(curated, i)
		} else {
			others = append(others, i)
		}
	}

	var chosenIdx []int
	usedBytes := 0
	chosen := map[int]bool{}

	tryAdd := func(idx int, maxBytes int) bool {
		if chosen[idx] || len(chosenIdx) >= limit {
			return false
		}
		block := formatAssociationItem(filtered[idx])
		if usedBytes+len(block) > maxBytes && len(chosenIdx) > 0 {
			return false
		}
		chosen[idx] = true
		chosenIdx = append(chosenIdx, idx)
		usedBytes += len(block)
		return true
	}

	// S1-5: When limit == 1, return the exact #1 ranked item without letting curated-slot
	// reservation displace a stronger top-ranked direct session hit with a weak law!
	if limit > 1 && len(curated) > 0 && len(others) > 0 {
		// Reserve >=60% budget (65% target) and up to 3 slots (for limit=5) for laws/entries.
		curatedSlots := min(len(curated), max(2, (limit*3+4)/5))
		curatedBudget := max((budget*65)/100, budget-420)
		if curatedBudget > budget {
			curatedBudget = budget
		}
		addedCurated := 0
		for _, idx := range curated {
			if addedCurated >= curatedSlots {
				break
			}
			// Always admit at least 2 curated items if they fit within overall budget.
			capBytes := curatedBudget
			if addedCurated < 2 {
				capBytes = budget
			}
			if tryAdd(idx, capBytes) {
				addedCurated++
			}
		}
		// Fill remaining slots/budget with top session evidence turns.
		for _, idx := range others {
			if len(chosenIdx) >= limit {
				break
			}
			tryAdd(idx, budget)
		}
		// Backfill any remaining slots/budget from remaining candidates in rank order.
		for i := range filtered {
			if len(chosenIdx) >= limit {
				break
			}
			tryAdd(i, budget)
		}
	} else {
		for i := range filtered {
			if len(chosenIdx) >= limit {
				break
			}
			if !tryAdd(i, budget) && len(chosenIdx) > 0 {
				break
			}
		}
	}

	// Preserve deterministic rank order among selected items.
	slices.Sort(chosenIdx)
	items := make([]AssociationCandidate, 0, len(chosenIdx))
	var rendered strings.Builder
	for _, idx := range chosenIdx {
		item := filtered[idx]
		block := formatAssociationItem(item)
		if len(items) == 0 && len(block) > budget {
			block = LimitUTF8(block, max(64, budget-1)) + "\n"
		}
		rendered.WriteString(block)
		items = append(items, item)
	}
	return items, rendered.String()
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
		fmt.Fprintf(&b, "- [%s score=%.1f hop=%d channels=%d]%s%s\n", c.Ref, c.Score, hop, ch, lin, title)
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
