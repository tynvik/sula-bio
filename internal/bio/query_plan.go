package bio

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// QueryIntent identifies the primary retrieval intent extracted from a natural-language query.
type QueryIntent string

const (
	IntentNone     QueryIntent = ""
	IntentCurrent  QueryIntent = "current"
	IntentWhy      QueryIntent = "why"
	IntentIncident QueryIntent = "incident"
	IntentRecent   QueryIntent = "recent"
)

// LiteralKind classifies a protected literal token extracted before intent/noise stripping.
type LiteralKind string

const (
	LiteralRef     LiteralKind = "ref"
	LiteralAnchor  LiteralKind = "anchor"
	LiteralQuote   LiteralKind = "quote"
	LiteralVersion LiteralKind = "version"
	LiteralError   LiteralKind = "error"
	LiteralPath    LiteralKind = "path"
	LiteralSymbol  LiteralKind = "symbol"
	LiteralPort    LiteralKind = "port"
)

// ProtectedLiteral is a verbatim span protected from intent stripping and concept expansion.
type ProtectedLiteral struct {
	Raw          string
	Lower        string
	Kind         LiteralKind
	AnchorPrefix string
	AnchorValue  string
}

// ConceptTerm is one candidate lexical term inside a bounded meta-concept group.
type ConceptTerm struct {
	Term           string
	Weight         float64
	IsOriginal     bool
	IsAlias        bool
	IsCrossLingual bool
	IsNeighbor     bool
	IsASCIIWord    bool
}

// ConceptGroup groups cross-lingual synonyms and entity aliases under one coverage unit.
type ConceptGroup struct {
	ID                string
	Terms             []ConceptTerm
	MatchedByOriginal bool
	OriginalTerms     []string
}

// QueryPlan is the shared query analysis plan consumed by Recall, Associate, and SessionSearch.
type QueryPlan struct {
	RawText          string
	Raw              SearchQuery
	Content          SearchQuery
	Protected        []ProtectedLiteral
	PureExact        bool
	Intent           QueryIntent
	SecondaryRecent  bool
	HandoverProgress bool
	Groups           []ConceptGroup
	Residual         []SearchClause
	EmptyAfterStrip  bool
	EmptyReason      string
}

// HasContentTargets reports whether the plan has any explicit lexical, literal, or concept targets.
func (p QueryPlan) HasContentTargets() bool {
	return len(p.Protected) > 0 || len(p.Groups) > 0 || len(p.Residual) > 0
}

// HasGroup reports whether the plan contains a meta-concept group with the given ID.
func (p QueryPlan) HasGroup(id string) bool {
	for _, g := range p.Groups {
		if g.ID == id {
			return true
		}
	}
	return false
}

// TotalContentUnits returns the coverage denominator (each protected literal, concept group,
// and residual fragment counts once so synonym expansion never inflates coverage).
func (p QueryPlan) TotalContentUnits() int {
	return len(p.Protected) + len(p.Groups) + len(p.Residual)
}

const (
	maxTermsPerConceptGroup = 8
	maxTotalExpandedTerms   = 32
)

type metaConceptDef struct {
	id        string
	zhTerms   []string
	enTerms   []string
	neighbors []string
}

// Pure general ledger ontology only — zero project names, zero test words.
var metaConcepts = []metaConceptDef{
	{id: "VERSION", zhTerms: []string{"版本号", "版本"}, enTerms: []string{"version", "versions"}, neighbors: []string{"RELEASE"}},
	{id: "RELEASE", zhTerms: []string{"发布", "发版"}, enTerms: []string{"release", "released", "releases"}, neighbors: []string{"VERSION"}},
	{id: "LAW", zhTerms: []string{"规则", "铁律", "约束"}, enTerms: []string{"law", "rule", "boundary", "constraint", "laws", "rules", "constraints"}},
	{id: "CONFIG", zhTerms: []string{"配置", "设置"}, enTerms: []string{"config", "configuration", "setting", "settings"}},
	{id: "PATH", zhTerms: []string{"路径"}, enTerms: []string{"path", "paths"}},
	{id: "PORT", zhTerms: []string{"端口", "监听"}, enTerms: []string{"port", "ports", "listen", "listening"}},
	{id: "INCIDENT", zhTerms: []string{"故障", "报错", "失败"}, enTerms: []string{"incident", "error", "errors", "failure", "bug", "timeout"}, neighbors: []string{"FIX"}},
	{id: "FIX", zhTerms: []string{"修复", "解决", "恢复"}, enTerms: []string{"fix", "fixed", "resolution", "resolved", "recover", "recovery"}, neighbors: []string{"INCIDENT"}},
	{id: "ARCHITECTURE", zhTerms: []string{"架构", "设计"}, enTerms: []string{"architecture", "design"}},
	{id: "UPGRADE", zhTerms: []string{"升级"}, enTerms: []string{"upgrade", "upgraded"}, neighbors: []string{"INSTALL"}},
	{id: "INSTALL", zhTerms: []string{"安装"}, enTerms: []string{"install", "installed"}, neighbors: []string{"UPGRADE"}},
	{id: "PROGRESS", zhTerms: []string{"进展", "进度"}, enTerms: []string{"progress", "checkpoint"}},
}

type zhConceptEntry struct {
	term string
	id   string
}

var (
	metaConceptByID   map[string]metaConceptDef
	metaConceptByTerm map[string]string
	zhConceptTerms    []zhConceptEntry
)

func init() {
	metaConceptByID = make(map[string]metaConceptDef, len(metaConcepts))
	metaConceptByTerm = make(map[string]string, 64)
	for _, mc := range metaConcepts {
		metaConceptByID[mc.id] = mc
		for _, t := range mc.zhTerms {
			metaConceptByTerm[t] = mc.id
			zhConceptTerms = append(zhConceptTerms, zhConceptEntry{term: t, id: mc.id})
		}
		for _, t := range mc.enTerms {
			metaConceptByTerm[t] = mc.id
		}
	}
	slices.SortFunc(zhConceptTerms, func(a, b zhConceptEntry) int {
		if len(a.term) != len(b.term) {
			return len(b.term) - len(a.term)
		}
		return strings.Compare(a.term, b.term)
	})
}

type phraseMarker struct {
	phrase   string
	intent   QueryIntent
	handover bool
	keepWord string // non-empty when the phrase also conveys a content concept term
}

// Ordered longest-first for greedy non-overlapping scanning of Chinese spans.
var zhIntentMarkers = []phraseMarker{
	// Why (priority 1)
	{phrase: "当初为什么", intent: IntentWhy},
	{phrase: "为什么要", intent: IntentWhy},
	{phrase: "为何选择", intent: IntentWhy},
	{phrase: "为什么", intent: IntentWhy},
	{phrase: "为何", intent: IntentWhy},
	{phrase: "当初", intent: IntentWhy},
	{phrase: "原因", intent: IntentWhy},
	{phrase: "权衡", intent: IntentWhy},
	{phrase: "理由", intent: IntentWhy},
	// Incident (priority 2)
	{phrase: "遇到过什么", intent: IntentIncident},
	{phrase: "遇到过", intent: IntentIncident},
	{phrase: "出过错", intent: IntentIncident},
	{phrase: "报错", intent: IntentIncident, keepWord: "报错"},
	{phrase: "故障", intent: IntentIncident, keepWord: "故障"},
	{phrase: "失败", intent: IntentIncident, keepWord: "失败"},
	{phrase: "修复", intent: IntentIncident, keepWord: "修复"},
	// Recent / Progress (priority 3)
	{phrase: "上一次做到哪了", intent: IntentRecent, handover: true},
	{phrase: "上一次做到哪里", intent: IntentRecent, handover: true},
	{phrase: "上一次做到哪", intent: IntentRecent, handover: true},
	{phrase: "上次做到哪了", intent: IntentRecent, handover: true},
	{phrase: "上次做到哪里", intent: IntentRecent, handover: true},
	{phrase: "上次做到哪", intent: IntentRecent, handover: true},
	{phrase: "最近进展", intent: IntentRecent, handover: true, keepWord: "进展"},
	{phrase: "最新进展", intent: IntentRecent, handover: true, keepWord: "进展"},
	{phrase: "最近进度", intent: IntentRecent, handover: true, keepWord: "进度"},
	{phrase: "最新进度", intent: IntentRecent, handover: true, keepWord: "进度"},
	{phrase: "做到哪里了", intent: IntentRecent, handover: true},
	{phrase: "做到哪了", intent: IntentRecent, handover: true},
	{phrase: "做到哪里", intent: IntentRecent, handover: true},
	{phrase: "做到哪", intent: IntentRecent, handover: true},
	{phrase: "上一次", intent: IntentRecent},
	{phrase: "上次", intent: IntentRecent},
	{phrase: "最近", intent: IntentRecent},
	{phrase: "进展", intent: IntentRecent, handover: true, keepWord: "进展"},
	{phrase: "进度", intent: IntentRecent, handover: true, keepWord: "进度"},
	// Current (priority 4)
	{phrase: "现在用的是", intent: IntentCurrent},
	{phrase: "当前用的是", intent: IntentCurrent},
	{phrase: "目前用的是", intent: IntentCurrent},
	{phrase: "正在用的是", intent: IntentCurrent},
	{phrase: "现在是", intent: IntentCurrent},
	{phrase: "当前是", intent: IntentCurrent},
	{phrase: "目前是", intent: IntentCurrent},
	{phrase: "正在用", intent: IntentCurrent},
	{phrase: "最新", intent: IntentCurrent},
	{phrase: "当前", intent: IntentCurrent},
	{phrase: "现在", intent: IntentCurrent},
	{phrase: "目前", intent: IntentCurrent},
	{phrase: "现行", intent: IntentCurrent},
	{phrase: "生效", intent: IntentCurrent},
}

// Chinese question/function fillers stripped outside protected literals.
// Never includes negation words (不/没/非/无/未) or meaningful domain nouns.
var zhFillerPhrases = []string{
	"帮我查一下", "帮忙查一下", "查一下", "请问一下", "告诉我", "到哪里了", "哪一个", "用的是", "是什么", "是多少", "有没有",
	"到哪里", "到哪了", "到哪", "哪里", "哪儿", "多少",
	"请问", "请教", "哪个", "哪些", "什么", "的是", "一下", "如何", "怎么", "怎样", "是否", "选择",
	"吗", "呢", "啊", "吧", "的", "了", "是", "在", "有", "这", "那",
}

var enIntentWords = map[string]struct {
	intent   QueryIntent
	handover bool
	keepWord string
}{
	"why":        {intent: IntentWhy},
	"rationale":  {intent: IntentWhy},
	"reason":     {intent: IntentWhy},
	"reasons":    {intent: IntentWhy},
	"tradeoff":   {intent: IntentWhy},
	"tradeoffs":  {intent: IntentWhy},
	"incident":   {intent: IntentIncident, keepWord: "incident"},
	"incidents":  {intent: IntentIncident, keepWord: "incident"},
	"error":      {intent: IntentIncident, keepWord: "error"},
	"errors":     {intent: IntentIncident, keepWord: "errors"},
	"failure":    {intent: IntentIncident, keepWord: "failure"},
	"failures":   {intent: IntentIncident, keepWord: "failure"},
	"bug":        {intent: IntentIncident, keepWord: "bug"},
	"bugs":       {intent: IntentIncident, keepWord: "bug"},
	"timeout":    {intent: IntentIncident, keepWord: "timeout"},
	"fix":        {intent: IntentIncident, keepWord: "fix"},
	"fixed":      {intent: IntentIncident, keepWord: "fixed"},
	"resolution": {intent: IntentIncident, keepWord: "resolution"},
	"recent":     {intent: IntentRecent},
	"recently":   {intent: IntentRecent},
	"last":       {intent: IntentRecent},
	"previous":   {intent: IntentRecent},
	"progress":   {intent: IntentRecent, handover: true, keepWord: "progress"},
	"checkpoint": {intent: IntentRecent, handover: true, keepWord: "checkpoint"},
	"handover":   {intent: IntentRecent, handover: true},
	"latest":     {intent: IntentCurrent},
	"current":    {intent: IntentCurrent},
	"currently":  {intent: IntentCurrent},
	"active":     {intent: IntentCurrent},
	"now":        {intent: IntentCurrent},
	"present":    {intent: IntentCurrent},
}

// Pure English question/function stopwords (never removes negation: not/no/never/didn't/wasn't).
var enFillerWords = map[string]bool{
	"what": true, "which": true, "who": true, "when": true, "where": true, "how": true,
	"is": true, "are": true, "was": true, "were": true, "be": true, "being": true, "been": true,
	"do": true, "does": true, "did": true, "the": true, "a": true, "an": true,
	"of": true, "in": true, "on": true, "at": true, "to": true, "for": true,
	"with": true, "by": true, "about": true, "from": true, "into": true,
	"please": true, "tell": true, "me": true, "we": true, "our": true, "us": true,
	"use": true, "used": true, "using": true, "have": true, "has": true, "had": true,
	"any": true, "choose": true, "chose": true, "chosen": true,
	"one": true, "ones": true, "this": true, "that": true, "these": true, "those": true, "it": true, "its": true,
}

// Single-character CJK pure function particles that carry no subject or negation meaning.
var zhSingleFillerRunes = map[rune]bool{
	'的': true, '了': true, '吗': true, '呢': true, '啊': true, '吧': true,
	'是': true, '在': true, '有': true, '这': true, '那': true, '和': true,
	'与': true, '及': true, '或': true, '把': true, '被': true, '给': true,
	'对': true, '于': true, '着': true, '过': true, '就': true, '也': true,
	'都': true, '还': true, '很': true, '太': true, '最': true,
}

func intentPriority(in QueryIntent) int {
	switch in {
	case IntentWhy:
		return 4
	case IntentIncident:
		return 3
	case IntentRecent:
		return 2
	case IntentCurrent:
		return 1
	default:
		return 0
	}
}

func mergeIntent(cur, next QueryIntent, secRecent *bool) QueryIntent {
	if next == IntentNone {
		return cur
	}
	if next == IntentRecent || next == IntentCurrent {
		if cur == IntentWhy || cur == IntentIncident {
			*secRecent = true
		}
	}
	if cur == IntentRecent || cur == IntentCurrent {
		if next == IntentWhy || next == IntentIncident {
			*secRecent = true
		}
	}
	if intentPriority(next) > intentPriority(cur) {
		return next
	}
	return cur
}

var (
	// Explicit entity/entry/law/session IDs.
	explicitIDRe = regexp.MustCompile(`\b(?:entry:k-[0-9a-f]{8,64}|law:L-[a-z0-9]{4,32}|session:[A-Za-z0-9._:/-]+(?:#turn:\d+(?:-\d+)?)?|k-[0-9a-f]{8,64}|L-[a-z0-9]{6,32})\b`)
	// Prefixed anchors (path:..., error:..., etc.).
	prefixedAnchorRe = regexp.MustCompile(`(?:^|[\s,(])((?:path|error|symbol|concept|term|subject|topic|tag):[^\s,)"'）]+)`)
	// Semantic versions: v-prefixed (v0.1, v0.1.0, v1.0.1-rc.1+build) or 3-part semver (1.0.1).
	semverExactRe = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9._/-])(v\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?|\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)(?:$|[^A-Za-z0-9._/-])`)
	// Bare 2-part version when explicitly preceded by version/go/release key.
	explicitTwoPartVerRe = regexp.MustCompile(`(?i)\b(?:version|ver|go|release)\s*[=:\s]\s*(v?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)\b`)
	// Date or IPv4 exclusion helpers.
	datePatternRe = regexp.MustCompile(`^\d{4}[-./]\d{1,2}[-./]\d{1,2}$`)
	ipv4PatternRe = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$`)
	// Standalone port number pattern.
	portDigitsRe = regexp.MustCompile(`^\d{2,5}$`)
)

// ExtractTrustedConceptAliases extracts active, non-contested, non-erased, trusted
// entity concept.alias.<slug> mappings without recursion (SPEC-1.0 §5.6).
func ExtractTrustedConceptAliases(fold FoldResult) map[string]string {
	aliases := make(map[string]string)
	for _, e := range fold.ActiveEntries {
		if e.Erased || fold.ContestedSet[e.ID] || e.EffectiveTemporalLaw() != "state" {
			continue
		}
		if e.SourceType == "inferred" || e.SourceType == "signal" ||
			strings.HasPrefix(e.Provenance, "inferred:") || strings.HasPrefix(e.Provenance, "signal:") {
			continue
		}
		slug, ok := strings.CutPrefix(e.SubjectKey, "concept.alias.")
		if !ok || strings.TrimSpace(slug) == "" {
			continue
		}
		slug = strings.ToLower(strings.TrimSpace(slug))
		addAlias := func(raw string) {
			a := strings.ToLower(NormalizeNFC(strings.TrimSpace(raw)))
			if a != "" && a != slug {
				aliases[a] = slug
			}
		}
		for _, c := range e.Concepts {
			addAlias(c)
		}
		for _, t := range e.Tags {
			addAlias(t)
		}
		for line := range strings.SplitSeq(e.Body, "\n") {
			t := strings.TrimSpace(line)
			if v, ok := strings.CutPrefix(t, "alias:"); ok {
				for part := range strings.SplitSeq(v, ",") {
					addAlias(part)
				}
			} else if v, ok := strings.CutPrefix(t, "aliases:"); ok {
				for part := range strings.SplitSeq(v, ",") {
					addAlias(part)
				}
			}
		}
	}
	return aliases
}

// BuildQueryPlan constructs a shared, deterministic QueryPlan for natural-language
// and technical queries. entityAliases maps lowercase alias -> canonical slug.
// New retrieval callers should prefer BuildQueryPlanWithConceptGraph.
func BuildQueryPlan(raw string, entityAliases map[string]string) QueryPlan {
	return BuildQueryPlanWithConceptGraph(raw, conceptGraphFromMap(entityAliases))
}

// BuildQueryPlanWithConceptGraph constructs a shared, deterministic QueryPlan using
// a retrieval-only ConceptGraph (single-hop bidirectional expansion, S2-2 cross-lingual
// quota preserved ahead of entity alias expansion).
func BuildQueryPlanWithConceptGraph(raw string, graph *ConceptGraph) QueryPlan {
	trimmed := strings.TrimSpace(raw)
	plan := QueryPlan{
		RawText: trimmed,
		Raw:     ParseSearchQuery(trimmed),
	}
	if trimmed == "" {
		return plan
	}

	// Step 1: Protect verbatim literals (quotes, explicit refs/anchors, semver,
	// errors, file paths, code symbols, and port numbers) before any stripping.
	remaining, protected := extractProtectedLiterals(trimmed)
	plan.Protected = protected

	// Check if anything remains outside protected literals.
	remClean := strings.TrimSpace(strings.ReplaceAll(remaining, "\x00", " "))
	if remClean == "" && len(protected) > 0 {
		plan.PureExact = true
		plan.Content = buildContentQuery(protected, nil, nil)
		return plan
	}

	// Step 2: Parse intent & strip question/function noise from unprotected segments.
	// Segments are separated by '\x00' so stripped holes NEVER fuse into fake bigrams.
	var (
		intent        QueryIntent
		secRecent     bool
		handoverFlag  bool
		conceptHits   = map[string][]string{} // conceptID -> original matched terms
		conceptOrder  []string
		residualFrags []string
	)
	recordConcept := func(cid, orig string) {
		if _, ok := conceptHits[cid]; !ok {
			conceptOrder = append(conceptOrder, cid)
		}
		low := strings.ToLower(strings.TrimSpace(orig))
		if low != "" && !slices.Contains(conceptHits[cid], low) {
			conceptHits[cid] = append(conceptHits[cid], low)
		}
	}

	rawSegments := strings.Split(remaining, "\x00")
	for _, seg := range rawSegments {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		// Split segment by whitespace and common punctuation into sub-pieces.
		pieces := splitNaturalPieces(seg)
		for _, piece := range pieces {
			if piece == "" {
				continue
			}
			if containsUnspacedOrHangul(piece) {
				in, hand, cHits, resFrags := scanCJKPiece(piece, &secRecent)
				intent = mergeIntent(intent, in, &secRecent)
				if hand {
					handoverFlag = true
				}
				for _, ch := range cHits {
					recordConcept(ch.id, ch.term)
				}
				residualFrags = append(residualFrags, resFrags...)
				continue
			}
			// ASCII / spaced-script word.
			low := strings.ToLower(piece)
			if low == "" {
				continue
			}
			// Protect standalone port numbers when query mentions port or listen.
			if portDigitsRe.MatchString(low) && isPortContextQuery(trimmed) {
				if n, err := strconv.Atoi(low); err == nil && n >= 1 && n <= 65535 {
					plan.Protected = append(plan.Protected, ProtectedLiteral{
						Raw:   piece,
						Lower: low,
						Kind:  LiteralPort,
					})
					continue
				}
			}
			if info, ok := enIntentWords[low]; ok {
				intent = mergeIntent(intent, info.intent, &secRecent)
				if info.handover {
					handoverFlag = true
				}
				if info.keepWord != "" {
					if cid, ok := metaConceptByTerm[info.keepWord]; ok {
						recordConcept(cid, low)
					}
				}
				continue
			}
			if enFillerWords[low] {
				continue
			}
			if cid, ok := metaConceptByTerm[low]; ok {
				recordConcept(cid, low)
				continue
			}
			// Keep negation words and any substantive word as residual.
			if len(low) >= 2 || low == "c" || low == "r" {
				residualFrags = append(residualFrags, piece)
			}
		}
	}

	// Step 3: Build bounded concept groups (original 1.0, S2-2 cross-lingual quota first,
	// single-hop ConceptGraph entity alias 0.6, remaining synonyms 0.65, weak neighbor 0.35).
	plan.Intent = intent
	plan.SecondaryRecent = secRecent
	plan.Groups = buildConceptGroupsWithGraph(conceptOrder, conceptHits, graph)

	// Build independent residual clauses (never concatenating across stripped holes!).
	seenRes := map[string]bool{}
	for _, frag := range residualFrags {
		frag = strings.TrimSpace(frag)
		if frag == "" {
			continue
		}
		low := strings.ToLower(frag)
		if seenRes[low] {
			continue
		}
		// Skip pure single-character CJK filler particle, but preserve single-char negation
		// (未/不/没/非/无) and meaningful single-char CJK entity subjects (e.g. 甲, R3).
		if containsUnspacedOrHangul(low) && utf8.RuneCountInString(low) == 1 {
			r, _ := utf8.DecodeRuneInString(low)
			if zhSingleFillerRunes[r] {
				continue
			}
		}
		seenRes[low] = true
		tokMap := tokenizeText(low)
		toks := make([]string, 0, len(tokMap))
		for tok := range tokMap {
			toks = append(toks, tok)
		}
		slices.Sort(toks)
		if len(toks) == 0 {
			toks = []string{low}
		}
		hasUnspaced := containsUnspacedOrHangul(low)
		core := clauseCoreTokens(low, toks, hasUnspaced)
		plan.Residual = append(plan.Residual, SearchClause{
			Raw:        low,
			Tokens:     toks,
			CoreTokens: core,
			IsCJK:      hasUnspaced,
		})
	}

	// Explicit handover progress list: ONLY when query explicitly expresses progress/checkpoint
	// handover ("最近进展", "上一次做到哪", "recent progress", "last checkpoint") and has no
	// named residual target or protected literal that failed.
	if handoverFlag && len(plan.Residual) == 0 && len(plan.Protected) == 0 {
		plan.HandoverProgress = true
	}

	// If query had only pure intent/question fillers and NO protected literals, NO concept groups,
	// NO residual fragments, and is NOT an explicit handover progress query -> silent empty!
	if !plan.HasContentTargets() && !plan.HandoverProgress {
		plan.EmptyAfterStrip = true
		plan.EmptyReason = "intent_or_filler_only"
	}

	// If query has protected literals + zero intent + zero concept groups + zero residuals -> PureExact.
	if len(plan.Protected) > 0 && plan.Intent == IntentNone && len(plan.Groups) == 0 && len(plan.Residual) == 0 {
		plan.PureExact = true
	}

	plan.Content = buildContentQuery(plan.Protected, plan.Groups, plan.Residual)
	return plan
}

func isPortContextQuery(raw string) bool {
	low := strings.ToLower(raw)
	return strings.Contains(raw, "端口") || strings.Contains(raw, "监听") ||
		hasASCIIWord(low, "port") || hasASCIIWord(low, "ports") ||
		hasASCIIWord(low, "listen") || hasASCIIWord(low, "listening")
}

func extractProtectedLiterals(raw string) (string, []ProtectedLiteral) {
	type span struct {
		start int
		end   int
		lit   ProtectedLiteral
	}
	var spans []span
	overlaps := func(s, e int) bool {
		for _, sp := range spans {
			if s < sp.end && e > sp.start {
				return true
			}
		}
		return false
	}

	// 1. Quoted phrases: "...", “...”, 「...」.
	quotePairs := [][2]rune{{'"', '"'}, {'“', '”'}, {'「', '」'}}
	for _, qp := range quotePairs {
		openS := string(qp[0])
		closeS := string(qp[1])
		pos := 0
		for pos < len(raw) {
			i := strings.Index(raw[pos:], openS)
			if i < 0 {
				break
			}
			absStart := pos + i
			afterOpen := absStart + len(openS)
			j := strings.Index(raw[afterOpen:], closeS)
			if j < 0 {
				break
			}
			absEnd := afterOpen + j + len(closeS)
			inner := strings.TrimSpace(raw[afterOpen : afterOpen+j])
			if utf8.RuneCountInString(inner) >= 2 && !overlaps(absStart, absEnd) {
				spans = append(spans, span{
					start: absStart,
					end:   absEnd,
					lit: ProtectedLiteral{
						Raw:   inner,
						Lower: strings.ToLower(inner),
						Kind:  LiteralQuote,
					},
				})
			}
			pos = absEnd
		}
	}

	// 2. Explicit prefixed anchors (path:..., error:..., etc.).
	for _, loc := range prefixedAnchorRe.FindAllStringSubmatchIndex(raw, -1) {
		s, e := loc[2], loc[3]
		if overlaps(s, e) {
			continue
		}
		tok := strings.TrimRight(raw[s:e], ".,;:!?。，！？")
		if tok == "" {
			continue
		}
		idx := strings.IndexByte(tok, ':')
		if idx <= 0 || idx+1 >= len(tok) {
			continue
		}
		spans = append(spans, span{
			start: s,
			end:   s + len(tok),
			lit: ProtectedLiteral{
				Raw:          tok,
				Lower:        strings.ToLower(tok),
				Kind:         LiteralAnchor,
				AnchorPrefix: tok[:idx+1],
				AnchorValue:  tok[idx+1:],
			},
		})
	}

	// 3. Explicit IDs / refs (k-..., L-..., entry:..., law:..., session:...).
	for _, loc := range explicitIDRe.FindAllStringIndex(raw, -1) {
		s, e := loc[0], loc[1]
		if overlaps(s, e) {
			continue
		}
		tok := raw[s:e]
		spans = append(spans, span{
			start: s,
			end:   e,
			lit: ProtectedLiteral{
				Raw:   tok,
				Lower: strings.ToLower(tok),
				Kind:  LiteralRef,
			},
		})
	}

	// 4. Semantic versions (full-token scan rejecting dates, IPv4, ranges, and comparators, R2).
	for _, vm := range scanVersionTokens(raw, false) {
		if overlaps(vm.start, vm.end) {
			continue
		}
		spans = append(spans, span{
			start: vm.start,
			end:   vm.end,
			lit: ProtectedLiteral{
				Raw:   vm.raw,
				Lower: vm.lower,
				Kind:  LiteralVersion,
			},
		})
	}

	// 5. Scan remaining whitespace/punctuation-delimited ASCII technical tokens:
	// error codes, file paths, code symbols (CamelCase, snake_case, pkg.Func, uppercase acronyms).
	i := 0
	for i < len(raw) {
		r, sz := utf8.DecodeRuneInString(raw[i:])
		if r >= utf8.RuneSelf || unicode.IsSpace(r) || strings.ContainsRune("`\"'()[]{}<>.,;:!?", r) {
			i += sz
			continue
		}
		start := i
		for i < len(raw) {
			c, csz := utf8.DecodeRuneInString(raw[i:])
			if c >= utf8.RuneSelf || unicode.IsSpace(c) || strings.ContainsRune("`\"'()[]{}<>,;!?", c) {
				break
			}
			i += csz
		}
		end := i
		tok := strings.Trim(raw[start:end], ".,;:")
		if tok == "" {
			continue
		}
		adjStart := start + strings.Index(raw[start:end], tok)
		adjEnd := adjStart + len(tok)
		if overlaps(adjStart, adjEnd) {
			continue
		}
		// Error code (E_LOCK_LOST, ENOSPC, etc.)
		if (errCodePattern.MatchString(tok) && errCodePattern.FindString(tok) == tok) ||
			(errnoPattern.MatchString(tok) && errnoPattern.FindString(tok) == tok) {
			spans = append(spans, span{
				start: adjStart,
				end:   adjEnd,
				lit: ProtectedLiteral{
					Raw:          tok,
					Lower:        strings.ToLower(tok),
					Kind:         LiteralError,
					AnchorPrefix: "error:",
					AnchorValue:  tok,
				},
			})
			continue
		}
		// File path (go.mod, internal/store/fscaps.go, Makefile, etc.)
		if cp, ok := cleanRelPathAnchor(tok); ok && isLikelyFilePathLiteral(tok) {
			spans = append(spans, span{
				start: adjStart,
				end:   adjEnd,
				lit: ProtectedLiteral{
					Raw:          tok,
					Lower:        strings.ToLower(tok),
					Kind:         LiteralPath,
					AnchorPrefix: "path:",
					AnchorValue:  cp,
				},
			})
			continue
		}
		// Code symbol (DBPool.Open, FoldEntriesV4, snake_case, CAS, JCL, SSH, MCP).
		if isCodeIdentifierToken(tok) && !metaConceptIsPlainWord(tok) {
			spans = append(spans, span{
				start: adjStart,
				end:   adjEnd,
				lit: ProtectedLiteral{
					Raw:          tok,
					Lower:        strings.ToLower(tok),
					Kind:         LiteralSymbol,
					AnchorPrefix: "symbol:",
					AnchorValue:  tok,
				},
			})
			continue
		}
	}

	if len(spans) == 0 {
		return raw, nil
	}
	slices.SortFunc(spans, func(a, b span) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return a.end - b.end
	})

	var rem strings.Builder
	var lits []ProtectedLiteral
	seen := map[string]bool{}
	cursor := 0
	for _, sp := range spans {
		if sp.start > cursor {
			rem.WriteString(raw[cursor:sp.start])
		}
		rem.WriteByte('\x00')
		cursor = max(cursor, sp.end)
		key := string(sp.lit.Kind) + "\x00" + sp.lit.Lower
		if !seen[key] {
			seen[key] = true
			lits = append(lits, sp.lit)
		}
	}
	if cursor < len(raw) {
		rem.WriteString(raw[cursor:])
	}
	return rem.String(), lits
}

func isLikelyFilePathLiteral(tok string) bool {
	if strings.Contains(tok, "/") || strings.Contains(tok, "\\") {
		return true
	}
	low := strings.ToLower(tok)
	for _, ext := range []string{".go", ".mod", ".sum", ".md", ".json", ".jsonl", ".yml", ".yaml", ".toml", ".py", ".sh", ".ps1", ".ts", ".js", ".bin", ".txt", ".sql", ".env", ".conf", ".cfg"} {
		if strings.HasSuffix(low, ext) && len(low) > len(ext) {
			return true
		}
	}
	return false
}

func metaConceptIsPlainWord(tok string) bool {
	if strings.ContainsAny(tok, "_./") {
		return false
	}
	low := strings.ToLower(tok)
	if _, ok := metaConceptByTerm[low]; ok {
		return true
	}
	if _, ok := enIntentWords[low]; ok {
		return true
	}
	return enFillerWords[low]
}

func splitNaturalPieces(s string) []string {
	var out []string
	var cur strings.Builder
	curKind := 0 // 0=none, 1=unspaced/hangul, 2=spaced
	flush := func() {
		if cur.Len() > 0 {
			tok := strings.Trim(cur.String(), "'’")
			if tok != "" {
				out = append(out, tok)
			}
			cur.Reset()
			curKind = 0
		}
	}
	runes := []rune(s)
	for i, r := range runes {
		// Keep internal apostrophe inside English contractions (didn't, wasn't, isn't, R3).
		if (r == '\'' || r == '’') && curKind == 2 && i+1 < len(runes) && unicode.IsLetter(runes[i+1]) {
			cur.WriteRune('\'')
			continue
		}
		if unicode.IsSpace(r) || strings.ContainsRune(`"'()[]{}<>.,;:!?。，！？：；、（）「」『』《》【】“”·—–`, r) {
			flush()
			continue
		}
		k := 2
		if isUnspacedOrHangul(r) {
			k = 1
		}
		if curKind != 0 && curKind != k {
			flush()
		}
		curKind = k
		cur.WriteRune(r)
	}
	flush()
	return out
}

type zhConceptHit struct {
	id   string
	term string
}

// scanCJKPiece scans a continuous CJK span left-to-right using greedy longest-match
// for intent markers, meta-concept nouns, and question/function fillers, inserting
// hard breaks on every match so stripped holes NEVER fuse into synthetic bigrams.
func scanCJKPiece(piece string, secRecent *bool) (QueryIntent, bool, []zhConceptHit, []string) {
	var (
		intent   QueryIntent
		handover bool
		concepts []zhConceptHit
		resFrags []string
		buf      strings.Builder
	)
	flushBuf := func() {
		if buf.Len() > 0 {
			resFrags = append(resFrags, buf.String())
			buf.Reset()
		}
	}

	i := 0
	for i < len(piece) {
		rest := piece[i:]
		matched := false

		// 1. Check intent markers first (longest match).
		for _, m := range zhIntentMarkers {
			if strings.HasPrefix(rest, m.phrase) {
				flushBuf()
				intent = mergeIntent(intent, m.intent, secRecent)
				if m.handover {
					handover = true
				}
				if m.keepWord != "" {
					if cid, ok := metaConceptByTerm[m.keepWord]; ok {
						concepts = append(concepts, zhConceptHit{id: cid, term: m.keepWord})
					}
				}
				i += len(m.phrase)
				matched = true
				break
			}
		}
		if matched {
			continue
		}

		// 2. Check meta-concept nouns.
		for _, ct := range zhConceptTerms {
			if strings.HasPrefix(rest, ct.term) {
				flushBuf()
				concepts = append(concepts, zhConceptHit{id: ct.id, term: ct.term})
				i += len(ct.term)
				matched = true
				break
			}
		}
		if matched {
			continue
		}

		// 3. Check question/function fillers (never strips negation!).
		for _, f := range zhFillerPhrases {
			if strings.HasPrefix(rest, f) {
				flushBuf()
				i += len(f)
				matched = true
				break
			}
		}
		if matched {
			continue
		}

		r, sz := utf8.DecodeRuneInString(rest)
		buf.WriteRune(r)
		i += sz
	}
	flushBuf()
	return intent, handover, concepts, resFrags
}

func buildConceptGroupsWithGraph(order []string, origHits map[string][]string, graph *ConceptGraph) []ConceptGroup {
	if len(order) == 0 {
		return nil
	}
	totalExpanded := 0
	groups := make([]ConceptGroup, 0, len(order))

	for _, cid := range order {
		mc, ok := metaConceptByID[cid]
		if !ok {
			continue
		}
		origs := origHits[cid]
		g := ConceptGroup{
			ID:                cid,
			MatchedByOriginal: len(origs) > 0,
			OriginalTerms:     slices.Clone(origs),
		}
		seen := map[string]bool{}
		addTerm := func(term string, weight float64, isOrig, isAlias, isCross, isNeighbor bool) {
			low := strings.ToLower(strings.TrimSpace(term))
			if low == "" || seen[low] {
				return
			}
			if len(g.Terms) >= maxTermsPerConceptGroup {
				return
			}
			if !isOrig && totalExpanded >= maxTotalExpandedTerms {
				return
			}
			seen[low] = true
			if !isOrig {
				totalExpanded++
			}
			g.Terms = append(g.Terms, ConceptTerm{
				Term:           low,
				Weight:         weight,
				IsOriginal:     isOrig,
				IsAlias:        isAlias,
				IsCrossLingual: isCross,
				IsNeighbor:     isNeighbor,
				IsASCIIWord:    !containsNonASCII(low),
			})
		}

		// 1. Original terms (1.0)
		for _, ot := range origs {
			addTerm(ot, 1.0, true, false, false, false)
		}
		// 2. Reserve opposite-script cross-lingual quota FIRST (S2-2) so even >=5
		// entity concept.alias entries can NEVER starve core cross-lingual terms
		// (e.g. Chinese "规则" always keeps law/rule/boundary/constraint!).
		origHasCJK := false
		for _, ot := range origs {
			if containsNonASCII(ot) {
				origHasCJK = true
				break
			}
		}
		if origHasCJK {
			for i := 0; i < len(mc.enTerms) && i < 4; i++ {
				addTerm(mc.enTerms[i], 0.65, false, false, true, false)
			}
		} else {
			for i := 0; i < len(mc.zhTerms) && i < 4; i++ {
				addTerm(mc.zhTerms[i], 0.65, false, false, true, false)
			}
		}
		// 3. Entity active concept.alias.<slug> via ConceptGraph (single-hop, non-recursive, preserves all edges).
		if graph != nil && graph.HasEdges() {
			for _, qt := range graph.Expand(origs, conceptMaxTerms) {
				if qt.Original {
					continue
				}
				addTerm(qt.Text, qt.Weight, false, true, false, false)
			}
		}
		// 4. Remaining same-script and cross-lingual synonyms (0.65)
		if origHasCJK {
			for _, zt := range mc.zhTerms {
				addTerm(zt, 0.65, false, false, true, false)
			}
			for i := 4; i < len(mc.enTerms); i++ {
				addTerm(mc.enTerms[i], 0.65, false, false, true, false)
			}
		} else {
			for _, et := range mc.enTerms {
				addTerm(et, 0.65, false, false, true, false)
			}
			for i := 4; i < len(mc.zhTerms); i++ {
				addTerm(mc.zhTerms[i], 0.65, false, false, true, false)
			}
		}
		// 4. Weak neighbor group terms (0.35, gated at scoring time so they require co-occurrence)
		for _, nid := range mc.neighbors {
			if _, alreadyPrimary := origHits[nid]; alreadyPrimary {
				continue
			}
			nmc, ok := metaConceptByID[nid]
			if !ok {
				continue
			}
			for _, zt := range nmc.zhTerms {
				addTerm(zt, 0.35, false, false, false, true)
			}
			for _, et := range nmc.enTerms {
				addTerm(et, 0.35, false, false, false, true)
			}
		}
		groups = append(groups, g)
	}
	return groups
}

func buildContentQuery(protected []ProtectedLiteral, groups []ConceptGroup, residual []SearchClause) SearchQuery {
	var parts []string
	for _, p := range protected {
		parts = append(parts, p.Raw)
	}
	for _, g := range groups {
		for _, ot := range g.OriginalTerms {
			parts = append(parts, ot)
		}
	}
	for _, r := range residual {
		parts = append(parts, r.Raw)
	}
	if len(parts) == 0 {
		return SearchQuery{}
	}
	return ParseSearchQuery(strings.Join(parts, " "))
}

// --- Word-boundary & exact literal matching helpers ---

func isASCIIWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// hasASCIIWord matches word with strict ASCII word boundaries so "port" NEVER matches "support".
func hasASCIIWord(lowerText, lowerWord string) bool {
	if lowerText == "" || lowerWord == "" {
		return false
	}
	start := 0
	for {
		idx := strings.Index(lowerText[start:], lowerWord)
		if idx < 0 {
			return false
		}
		abs := start + idx
		end := abs + len(lowerWord)
		leftOK := abs == 0 || !isASCIIWordChar(lowerText[abs-1])
		rightOK := end == len(lowerText) || !isASCIIWordChar(lowerText[end])
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

func isVersionBoundaryChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-' || b == '+'
}

// hasExactVersionToken matches a complete semantic version token with strict version
// boundaries (trailing sentence punctuation allowed): v0.1 != v0.1.0 != v0.10.
func hasExactVersionToken(lowerText, lowerVer string) bool {
	if lowerText == "" || lowerVer == "" {
		return false
	}
	start := 0
	for {
		idx := strings.Index(lowerText[start:], lowerVer)
		if idx < 0 {
			return false
		}
		abs := start + idx
		end := abs + len(lowerVer)
		leftOK := abs == 0 || !isVersionBoundaryChar(lowerText[abs-1])
		rightOK := true
		if end < len(lowerText) {
			next := lowerText[end]
			if next == '.' {
				// Allow sentence-ending period (followed by space/EOF/non-alnum), reject v0.1.0!
				if end+1 < len(lowerText) && isASCIIWordChar(lowerText[end+1]) {
					rightOK = false
				}
			} else if isVersionBoundaryChar(next) {
				rightOK = false
			}
		}
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

func hasExactPortNumber(lowerText, digits string) bool {
	if lowerText == "" || digits == "" {
		return false
	}
	start := 0
	for {
		idx := strings.Index(lowerText[start:], digits)
		if idx < 0 {
			return false
		}
		abs := start + idx
		end := abs + len(digits)
		leftOK := abs == 0 || !isASCIIWordChar(lowerText[abs-1])
		rightOK := end == len(lowerText) || !isASCIIWordChar(lowerText[end])
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

// ExpandQueryForSessionPreselect builds a SearchQuery for inverted-index session
// shortlisting (R4) that includes protected literals, residuals, non-neighbor
// cross-lingual concept terms, and (for VERSION queries) lifecycle assertion words
// so English-only turns like "v2.0.0 installed" are shortlisted for Chinese "最新版本"
// BEFORE the strict SessionDocPassesPlan admission gate runs.
func ExpandQueryForSessionPreselect(plan QueryPlan) SearchQuery {
	var parts []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		low := strings.ToLower(s)
		if low == "" || seen[low] {
			return
		}
		seen[low] = true
		parts = append(parts, s)
	}
	for _, p := range plan.Protected {
		add(p.Raw)
	}
	for _, r := range plan.Residual {
		add(r.Raw)
	}
	for _, g := range plan.Groups {
		for _, ct := range g.Terms {
			if ct.IsNeighbor {
				continue
			}
			add(ct.Term)
		}
		if g.ID == "VERSION" {
			for _, lc := range []string{"released", "release", "installed", "upgraded", "deployed", "shipped", "active", "live", "current", "rolled", "发布", "发版", "上线", "安装", "升级", "现行", "启用"} {
				add(lc)
			}
		}
	}
	if len(parts) == 0 {
		return plan.Content
	}
	return ParseSearchQuery(strings.Join(parts, " "))
}

type versionTokenMatch struct {
	start int
	end   int
	raw   string
	lower string
}

var (
	semverCoreStrictRe = regexp.MustCompile(`(?i)^(?:v\d+\.\d+(?:\.\d+)?|\d+\.\d+\.\d+)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	twoPartBareRe      = regexp.MustCompile(`^\d+\.\d+$`)
	rangeDashVerRe     = regexp.MustCompile(`(?i)^v?\d+\.\d+(?:\.\d+)?-v?\d+\.\d+(?:\.\d+)?$`)
	explicitVerKeyRe   = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])(?:version|ver|go|release)\s*[=:\s]\s*$`)
)

func isVersionSpanChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '-' || b == '+'
}

func isComparatorPrefixBefore(s string, start int) bool {
	j := start
	for j > 0 && (s[j-1] == ' ' || s[j-1] == '\t') {
		j--
	}
	if j == 0 {
		return false
	}
	c := s[j-1]
	if c == '>' || c == '<' || c == '~' || c == '^' {
		return true
	}
	if c == '=' && j >= 2 && (s[j-2] == '>' || s[j-2] == '<' || s[j-2] == '!' || s[j-2] == '=') {
		return true
	}
	return false
}

func isRangeContextAround(s string, start, end int) bool {
	// Check right side for ".." or range connectors followed by another version.
	rest := s[end:]
	if strings.HasPrefix(rest, "..") {
		return true
	}
	trimR := strings.TrimLeft(rest, " \t")
	if strings.HasPrefix(trimR, "..") || strings.HasPrefix(trimR, "–") || strings.HasPrefix(trimR, "—") || strings.HasPrefix(trimR, "~") {
		return true
	}
	// Check left side for ".." (second half of a..b range).
	left := strings.TrimRight(s[:start], " \t")
	if strings.HasSuffix(left, "..") {
		return true
	}
	return false
}

// scanVersionTokens performs full-span digit-dot token scanning BEFORE boundary
// validation (R2), so 4-part IPs (10.0.0.1), dates (2026.12.11 / 2026-12-11),
// version ranges (v1.2.3-v1.3.0 / v1.2..v1.3), and comparison predicates (>=v1.2.3)
// NEVER yield truncated or false version matches.
func scanVersionTokens(text string, allowExplicitTwoPart bool) []versionTokenMatch {
	var out []versionTokenMatch
	i := 0
	for i < len(text) {
		if !isVersionSpanChar(text[i]) {
			i++
			continue
		}
		start := i
		for i < len(text) && isVersionSpanChar(text[i]) {
			i++
		}
		end := i
		// Trim trailing sentence dots/dashes that aren't part of the token.
		tokEnd := end
		for tokEnd > start && (text[tokEnd-1] == '.' || text[tokEnd-1] == '-' || text[tokEnd-1] == '+') {
			tokEnd--
		}
		tokStart := start
		for tokStart < tokEnd && (text[tokStart] == '.' || text[tokStart] == '-' || text[tokStart] == '+') {
			tokStart++
		}
		if tokStart >= tokEnd {
			continue
		}
		rawTok := text[tokStart:tokEnd]
		// Reject tokens glued to path separators or underscores (e.g. foo/v1.0 or v1.0_bar).
		if tokStart > 0 && (text[tokStart-1] == '/' || text[tokStart-1] == '\\' || text[tokStart-1] == '_') {
			continue
		}
		if tokEnd < len(text) && (text[tokEnd] == '/' || text[tokEnd] == '\\' || text[tokEnd] == '_') {
			continue
		}
		// Reject ".." inside span (e.g. v1.2..v1.3).
		if strings.Contains(rawTok, "..") {
			continue
		}
		// Reject dashed version ranges (v1.2.3-v1.3.0).
		if rangeDashVerRe.MatchString(rawTok) {
			continue
		}
		// Reject comparison predicates (>=v1.2.3, <v2.0.0, ^v1.0.0, ~1.2.3).
		if isComparatorPrefixBefore(text, tokStart) {
			continue
		}
		if isRangeContextAround(text, tokStart, tokEnd) {
			continue
		}
		// Reject dates (2026.12.11, 2026-12-11) and IPv4 (10.0.0.1).
		if datePatternRe.MatchString(rawTok) || ipv4PatternRe.MatchString(rawTok) {
			continue
		}
		// Reject 4-part dotted numeric strings (e.g. 10.0.0.1, 2026.12.11.1).
		basePart := rawTok
		if idx := strings.IndexAny(basePart, "-+"); idx > 0 {
			basePart = basePart[:idx]
		}
		if strings.Count(basePart, ".") >= 3 {
			continue
		}
		// Reject 4-digit year-prefixed dotted triples (e.g. 2026.12.11) without 'v'.
		if len(basePart) >= 5 && basePart[0] >= '1' && basePart[0] <= '2' && basePart[4] == '.' {
			if yr, err := strconv.Atoi(basePart[:4]); err == nil && yr >= 1900 && yr <= 2099 {
				continue
			}
		}

		matched := false
		if semverCoreStrictRe.MatchString(rawTok) {
			matched = true
		} else if allowExplicitTwoPart && twoPartBareRe.MatchString(rawTok) {
			// Only accept bare 2-part version when explicitly preceded by version/ver/go/release key.
			prefix := text[:tokStart]
			if explicitVerKeyRe.MatchString(prefix) {
				matched = true
			}
		}
		if !matched {
			continue
		}
		out = append(out, versionTokenMatch{
			start: tokStart,
			end:   tokEnd,
			raw:   rawTok,
			lower: strings.ToLower(rawTok),
		})
	}
	return out
}

func isPathBoundaryRight(b byte) bool {
	return !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-')
}

func isPathBoundaryLeft(b byte) bool {
	return !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-') || b == '/' || b == '\\'
}

func hasExactSymbolToken(lowerText, lowerSym string) bool {
	if lowerText == "" || lowerSym == "" {
		return false
	}
	start := 0
	for {
		idx := strings.Index(lowerText[start:], lowerSym)
		if idx < 0 {
			return false
		}
		abs := start + idx
		end := abs + len(lowerSym)
		leftOK := abs == 0 || (!isASCIIWordChar(lowerText[abs-1]) && lowerText[abs-1] != '.')
		rightOK := end == len(lowerText) || !isASCIIWordChar(lowerText[end])
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

func hasCamelCaseComponent(rawText, rawSym string) bool {
	if rawText == "" || rawSym == "" || rawSym[0] < 'A' || rawSym[0] > 'Z' {
		return false
	}
	start := 0
	for {
		idx := strings.Index(rawText[start:], rawSym)
		if idx < 0 {
			return false
		}
		abs := start + idx
		end := abs + len(rawSym)
		leftOK := abs == 0 || !isASCIIWordChar(rawText[abs-1]) || (rawText[abs-1] >= 'a' && rawText[abs-1] <= 'z')
		rightOK := end == len(rawText) || !isASCIIWordChar(rawText[end]) || (rawText[end] >= 'A' && rawText[end] <= 'Z')
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

func hasExactPathToken(lowerText, lowerPath string) bool {
	if lowerText == "" || lowerPath == "" {
		return false
	}
	start := 0
	for {
		idx := strings.Index(lowerText[start:], lowerPath)
		if idx < 0 {
			return false
		}
		abs := start + idx
		end := abs + len(lowerPath)
		leftOK := abs == 0 || isPathBoundaryLeft(lowerText[abs-1])
		rightOK := end == len(lowerText) || isPathBoundaryRight(lowerText[end])
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

func hasBoundedQuotedLiteral(lowerText, lowerQuote string) bool {
	if lowerText == "" || lowerQuote == "" {
		return false
	}
	if containsNonASCII(lowerQuote) {
		return strings.Contains(lowerText, lowerQuote)
	}
	// If quoted literal looks like a version, enforce exact version token boundaries ("v0.1" != "v0.10").
	if semverCoreStrictRe.MatchString(lowerQuote) {
		return hasExactVersionToken(lowerText, lowerQuote)
	}
	// If quoted literal is a single dotted/slashed filename or path (e.g. "go.mod"),
	// enforce exact path boundaries so "go.mod" never matches "go.mod.bak" (R3).
	if !strings.ContainsAny(lowerQuote, " \t\n\r") && strings.ContainsAny(lowerQuote, "./\\") {
		return hasExactPathToken(lowerText, lowerQuote)
	}
	start := 0
	for {
		idx := strings.Index(lowerText[start:], lowerQuote)
		if idx < 0 {
			return false
		}
		abs := start + idx
		end := abs + len(lowerQuote)
		leftOK := abs == 0 || !isASCIIWordChar(lowerText[abs-1])
		rightOK := end == len(lowerText) || !isASCIIWordChar(lowerText[end])
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

// MatchProtectedLiteral tests whether a protected literal matches a lowercased text
// and returns match strength tier: 2=exact/case-sensitive, 1=case-insensitive/suffix-path, 0=miss.
func MatchProtectedLiteral(lit ProtectedLiteral, rawText, lowerText string) int {
	if lowerText == "" {
		return 0
	}
	switch lit.Kind {
	case LiteralVersion:
		if hasExactVersionToken(lowerText, lit.Lower) {
			if strings.Contains(rawText, lit.Raw) {
				return 2
			}
			return 1
		}
		return 0
	case LiteralPort:
		if hasExactPortNumber(lowerText, lit.Lower) {
			return 2
		}
		return 0
	case LiteralQuote:
		if hasBoundedQuotedLiteral(lowerText, lit.Lower) {
			if strings.Contains(rawText, lit.Raw) {
				return 2
			}
			return 1
		}
		return 0
	case LiteralRef:
		target := lit.Lower
		if strings.HasPrefix(target, "entry:") {
			target = strings.TrimPrefix(target, "entry:")
		} else if strings.HasPrefix(target, "law:") {
			target = strings.TrimPrefix(target, "law:")
		}
		if hasExactSymbolToken(lowerText, target) {
			return 2
		}
		return 0
	case LiteralAnchor:
		val := strings.ToLower(lit.AnchorValue)
		if lit.AnchorPrefix == "path:" {
			if hasExactPathToken(lowerText, val) {
				return 2
			}
			return 0
		}
		if lit.AnchorPrefix == "symbol:" || lit.AnchorPrefix == "error:" {
			if hasExactSymbolToken(lowerText, val) {
				return 2
			}
			return 0
		}
		if !containsNonASCII(val) {
			if hasASCIIWord(lowerText, val) {
				return 2
			}
			return 0
		}
		if strings.Contains(lowerText, val) {
			return 2
		}
		return 0
	case LiteralError, LiteralSymbol:
		if hasExactSymbolToken(lowerText, lit.Lower) {
			if strings.Contains(rawText, lit.Raw) {
				return 2
			}
			return 1
		}
		// Allow CamelCase component boundary match (e.g. "SecretToken" inside "AlphaSecretToken")
		// ONLY for non-dotted symbols >= 6 chars starting at an uppercase boundary (lower->Upper)
		// and ending at a non-alnum or CamelCase word boundary. Dotted symbols (DBPool.Open) and
		// short prefixes (Foo vs FooBar) remain strictly exact-bounded (R3).
		if lit.Kind == LiteralSymbol && !strings.Contains(lit.Raw, ".") && len(lit.Raw) >= 6 && hasCamelCaseComponent(rawText, lit.Raw) {
			return 1
		}
		return 0
	case LiteralPath:
		p := strings.ToLower(strings.TrimPrefix(lit.AnchorValue, "./"))
		if p == "" {
			p = lit.Lower
		}
		if hasExactPathToken(lowerText, p) {
			if strings.Contains(rawText, lit.Raw) {
				return 2
			}
			return 1
		}
		return 0
	default:
		if strings.Contains(lowerText, lit.Lower) {
			return 1
		}
		return 0
	}
}

// --- Structured VERSION Assertion Detector (Round 1.5 Ruling: weight 0.90, D=1) ---

var (
	structuredVerLifecycleEN = []string{
		"released", "release", "installed", "upgraded", "active", "current",
		"rolled out", "shipped", "deployed", "live", "rollback to", "rolled back to", "switched to", "downgraded to", "bumped to",
	}
	structuredVerLifecycleZH = []string{
		"发布", "发版", "上线", "安装", "升级", "现行", "启用", "切换至", "切换到", "回滚至", "回滚到", "回退至", "回退到",
	}
	structuredVerNegPlanEN = []string{
		"plan", "planned", "planning", "todo", "will", "would", "upcoming", "future",
		"draft", "proposed", "proposal", "failed", "failure", "not", "never",
		"cancel", "cancelled", "canceled", "pending", "next", "unreleased", "deprecated", "abandoned",
		"wasn't", "isn't", "aren't", "won't", "didn't", "doesn't", "don't", "couldn't", "hasn't", "haven't",
	}
	structuredVerNegPlanMetaEN = []string{
		"plan", "planned", "planning", "todo", "draft", "proposed", "proposal",
		"failed", "failure", "unreleased", "deprecated", "pending",
		"cancel", "cancelled", "canceled", "abandoned",
		"not", "never", "inactive", "no",
	}
	structuredVerNegPlanZH = []string{
		"计划", "拟", "待", "将要", "预计", "草案", "提议", "失败",
		"未发布", "未上线", "未安装", "未升级", "未升级至", "未回滚", "尚未", "暂未",
		"取消", "不发布", "不升级", "暂不",
	}
	versionRangeRe = regexp.MustCompile(`(?i)v?\d+\.\d+(?:\.\d+)?\s*(?:\.\.|–|—|~)\s*v?\d+\.\d+(?:\.\d+)?`)
	// Directional transition patterns (R2): capture explicit target version!
	enTargetToRe     = regexp.MustCompile(`(?i)\b(?:upgraded|updated|downgraded|rolled\s+back|rollback|switched|migrated|bumped|pinned|moved|reverted)\s+(?:from\s+\S+\s+)?to\s+`)
	enToFromRe       = regexp.MustCompile(`(?i)\bto\s+(v?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)\s+from\s+(v?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)`)
	enFromToRe       = regexp.MustCompile(`(?i)\bfrom\s+(v?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)\s+to\s+(v?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)`)
	arrowTransRe     = regexp.MustCompile(`(?i)(v?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)\s*(?:->|→|=>)\s*(v?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)`)
	zhTargetToRe     = regexp.MustCompile(`(?:升级至|升级到|回滚至|回滚到|回退至|回退到|切换至|切换到|更新至|更新到|降级至|降级到)\s*`)
	zhFromToRe       = regexp.MustCompile(`(?:从|由)\s*(v?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)\s*(?:升级至|升级到|回滚至|回滚到|回退至|回退到|切换至|切换到|更新至|更新到|降级至|降级到|至|到)\s*(v?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)`)
	zhRangeBetweenRe = regexp.MustCompile(`(?i)(?:^|[^升回切更降])v?\d+\.\d+(?:\.\d+)?\s*(?:至|到)\s*v?\d+\.\d+(?:\.\d+)?`)
)

// ExtractStructuredVersionTransition extracts directional target and prior versions
// from a clause (e.g. "upgraded to v2.0.0 from v1.0.0" -> target="v2.0.0", prior="v1.0.0").
func ExtractStructuredVersionTransition(clause string) (targetVer, priorVer string, isTransition bool) {
	if m := enToFromRe.FindStringSubmatch(clause); len(m) >= 3 {
		return strings.ToLower(m[1]), strings.ToLower(m[2]), true
	}
	if m := enFromToRe.FindStringSubmatch(clause); len(m) >= 3 {
		return strings.ToLower(m[2]), strings.ToLower(m[1]), true
	}
	if m := arrowTransRe.FindStringSubmatch(clause); len(m) >= 3 {
		return strings.ToLower(m[2]), strings.ToLower(m[1]), true
	}
	if m := zhFromToRe.FindStringSubmatch(clause); len(m) >= 3 {
		return strings.ToLower(m[2]), strings.ToLower(m[1]), true
	}
	if loc := enTargetToRe.FindStringIndex(clause); loc != nil {
		if toks := scanVersionTokens(clause[loc[1]:], true); len(toks) > 0 {
			return toks[0].lower, "", true
		}
	}
	if loc := zhTargetToRe.FindStringIndex(clause); loc != nil {
		if toks := scanVersionTokens(clause[loc[1]:], true); len(toks) > 0 {
			return toks[0].lower, "", true
		}
	}
	return "", "", false
}

// DetectStructuredVersionAssertion implements the Round 1.5 ruling:
// Returns (true, versionToken) when an entry's title / subject_key / tags jointly express
// BOTH (1) a complete version token (v-prefixed semver, 3-part semver, or explicit version key;
// excluding dates, IPs, ranges, and comparison operators) AND (2) an effective lifecycle assertion
// (excluding plan/draft/negation/failure modifiers and ambiguous multi-version listings).
// Body-only incidental mentions NEVER trigger this detector (D=0).
func DetectStructuredVersionAssertion(title, subjectKey string, tags []string) (bool, string) {
	header := strings.TrimSpace(title)
	if header == "" && subjectKey == "" && len(tags) == 0 {
		return false, ""
	}
	tagStr := strings.Join(tags, " ")
	metaStr := strings.TrimSpace(subjectKey + " " + tagStr)
	lowMeta := strings.ToLower(metaStr)

	// Reject draft/planned/failed metadata markers immediately across the whole header (R2).
	for _, neg := range structuredVerNegPlanMetaEN {
		if hasASCIIWord(lowMeta, neg) {
			return false, ""
		}
	}
	for _, neg := range structuredVerNegPlanZH {
		if strings.Contains(metaStr, neg) {
			return false, ""
		}
	}

	clauses := splitHeaderClauses(header)
	for _, clause := range clauses {
		// R1: Pair title clause ONLY with explicit tags (NOT dotted subject_key classification
		// prefixes like "release.main"), so subject_key="release.main" + title="Version v9.0.0 audit"
		// never borrows "release" as an effective lifecycle verb!
		if ok, ver := checkStructuredVersionClause(clause, tagStr); ok {
			return true, ver
		}
	}
	// Also scan tags/subject_key when version lives in tags or subject_key (R2), requiring
	// the effective lifecycle assertion to come from header or tags (never solely from a
	// dotted subject_key classification prefix like "release.main"!).
	if metaStr != "" && !clauseHasNegOrPlan(header) {
		normMeta := strings.ReplaceAll(strings.ReplaceAll(metaStr, ".v", " v"), ".V", " V")
		lifecycleCtx := strings.TrimSpace(header + " " + tagStr)
		if lifecycleCtx != "" {
			if ok, ver := checkStructuredVersionClauseWithLifecycle(normMeta, lifecycleCtx); ok {
				return true, ver
			}
		}
	}
	return false, ""
}

func splitHeaderClauses(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	var cur strings.Builder
	runes := []rune(s)
	for i, r := range runes {
		isBreak := r == ';' || r == '；' || r == '\n' || r == '。' || r == '!' || r == '！' || r == '?' || r == '？'
		// ASCII sentence period followed by whitespace or end of string (never breaks v1.0.1 or go.mod).
		if !isBreak && r == '.' && (i+1 == len(runes) || unicode.IsSpace(runes[i+1])) {
			isBreak = true
		}
		if isBreak {
			// Preserve trailing question mark polarity so "v2.0.0 released?" is
			// recognized as a question and NOT an affirmative release statement (R2).
			if r == '?' || r == '？' {
				cur.WriteRune(r)
			}
			if t := strings.TrimSpace(cur.String()); t != "" {
				out = append(out, t)
			}
			cur.Reset()
			continue
		}
		cur.WriteRune(r)
	}
	if t := strings.TrimSpace(cur.String()); t != "" {
		out = append(out, t)
	}
	return out
}

func normalizeCurlyQuotes(s string) string {
	if !strings.ContainsAny(s, "\u2018\u2019\u02bc\u2032") {
		return s
	}
	r := strings.NewReplacer("\u2019", "'", "\u2018", "'", "\u02bc", "'", "\u2032", "'")
	return r.Replace(s)
}

func clauseHasNegOrPlan(clause string) bool {
	trimmed := strings.TrimSpace(clause)
	if trimmed == "" {
		return false
	}
	// Interrogative clauses ("v2.0.0 released?") are questions, never affirmative assertions (R2).
	if strings.HasSuffix(trimmed, "?") || strings.HasSuffix(trimmed, "？") {
		return true
	}
	norm := normalizeCurlyQuotes(trimmed)
	lowClause := strings.ToLower(norm)
	for _, neg := range structuredVerNegPlanEN {
		if strings.Contains(neg, "'") {
			if strings.Contains(lowClause, neg) {
				return true
			}
		} else if hasASCIIWord(lowClause, neg) {
			return true
		}
	}
	for _, neg := range structuredVerNegPlanZH {
		if strings.Contains(norm, neg) {
			return true
		}
	}
	return false
}

// entryHasNegOrPlanOrDraft checks whether an entry's title, subject_key, or tags
// mark it as draft/planned/negated/question/failed so neither structured nor
// lexical paths can elevate it to CurrentTier >= 2 or IntentCurrent active boost (R1).
func entryHasNegOrPlanOrDraft(e EntryV4) bool {
	meta := strings.TrimSpace(e.SubjectKey + " " + strings.Join(e.Tags, " "))
	lowMeta := strings.ToLower(normalizeCurlyQuotes(meta))
	for _, neg := range structuredVerNegPlanMetaEN {
		if hasASCIIWord(lowMeta, neg) {
			return true
		}
	}
	for _, neg := range structuredVerNegPlanZH {
		if strings.Contains(meta, neg) {
			return true
		}
	}
	clauses := splitHeaderClauses(e.Title)
	if len(clauses) == 0 {
		return false
	}
	// If EVERY title clause is negative/planned/interrogative, the entry is not an effective current claim.
	allNegOrPlan := true
	for _, cl := range clauses {
		if !clauseHasNegOrPlan(cl) {
			allNegOrPlan = false
			break
		}
	}
	return allNegOrPlan
}

func checkStructuredVersionClause(clause, pairedMeta string) (bool, string) {
	return checkStructuredVersionClauseWithLifecycle(clause, clause+" "+pairedMeta)
}

func checkStructuredVersionClauseWithLifecycle(clause, lifecycleCtx string) (bool, string) {
	lowClause := strings.ToLower(clause)
	lowLife := strings.ToLower(lifecycleCtx)

	// Reject explicit version ranges like v0.1..v1.0 or v0.1~v1.0.
	if versionRangeRe.MatchString(lowClause) {
		return false, ""
	}
	// Reject bare Chinese range "v0.1至v1.0" unless preceded by directional verb ("从v0.1升级至v1.0").
	if zhRangeBetweenRe.MatchString(clause) && !zhFromToRe.MatchString(clause) && !zhTargetToRe.MatchString(clause) {
		return false, ""
	}

	// Reject plan / future / draft / negation / failure modifiers in the clause or paired lifecycle context.
	if clauseHasNegOrPlan(clause) || clauseHasNegOrPlan(lifecycleCtx) {
		return false, ""
	}

	// Extract distinct complete version tokens using full-token scanner (R2).
	toks := scanVersionTokens(clause, true)
	var versions []string
	seenV := map[string]bool{}
	for _, tm := range toks {
		if !seenV[tm.lower] {
			seenV[tm.lower] = true
			versions = append(versions, tm.lower)
		}
	}
	if len(versions) == 0 {
		return false, ""
	}

	// Ambiguous multi-version listings (e.g. "v0.1 / v0.2 / v0.3") are rejected unless
	// an explicit directional transition ("to X from Y", "A -> B", "回滚至 X") identifies ONE target.
	targetVer := versions[0]
	if len(versions) >= 2 {
		tVer, _, isTrans := ExtractStructuredVersionTransition(clause)
		if !isTrans || tVer == "" {
			return false, ""
		}
		targetVer = tVer
	}

	// Check for effective lifecycle assertion strictly in lifecycleCtx (title/tags, never bare subject_key prefix!).
	hasLifecycle := false
	for _, lc := range structuredVerLifecycleEN {
		if strings.Contains(lc, " ") {
			if strings.Contains(lowLife, lc) {
				hasLifecycle = true
				break
			}
		} else if hasASCIIWord(lowLife, lc) {
			hasLifecycle = true
			break
		}
	}
	if !hasLifecycle {
		for _, lc := range structuredVerLifecycleZH {
			if strings.Contains(lifecycleCtx, lc) {
				hasLifecycle = true
				break
			}
		}
	}
	if !hasLifecycle {
		return false, ""
	}
	return true, targetVer
}
