package bio

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// LangAnalyzerVersion identifies the built-in script-aware multilingual
	// tokenizer and concept-anchor extractor.
	LangAnalyzerVersion = "sula-bio/lang@1"
)

// ConceptAnchorOptions controls multilingual concept-anchor extraction scope.
type ConceptAnchorOptions struct {
	// IncludeTitleTerms extracts high-signal structural terms from short
	// titles, law statements, and query cues (in addition to quoted spans).
	IncludeTitleTerms bool
	// IncludeBodyTerms extracts bounded non-ASCII / domain concept terms from
	// longer prose bodies (entries/laws). Keep false for raw session bodies to
	// avoid index bloat on 50k+ turn ledgers.
	IncludeBodyTerms bool
	// MaxTerms caps emitted term: anchors (<=0 uses a safe default).
	MaxTerms int
}

// LanguageAnalyzer is the extensible zero-dependency contract for global
// multilingual tokenization and concept-anchor extraction. Future versions may
// attach script-specific lemmatizers without changing ledger or index schemas.
type LanguageAnalyzer interface {
	Version() string
	Tokenize(text string) map[string]int
	ExtractConceptAnchors(text string, opts ConceptAnchorOptions) []string
}

// DefaultLanguageAnalyzer is the active built-in script-aware analyzer.
var DefaultLanguageAnalyzer LanguageAnalyzer = UniversalAnalyzer{}

// UniversalAnalyzer implements LanguageAnalyzer using only the Go standard
// library unicode tables (combining-mark safe across all Unicode scripts).
type UniversalAnalyzer struct{}

func (UniversalAnalyzer) Version() string { return LangAnalyzerVersion }

type scriptKind uint8

const (
	scriptOther    scriptKind = iota
	scriptSpaced              // Latin (w/ diacritics), Cyrillic, Arabic, Hebrew, Devanagari, Greek, etc.
	scriptUnspaced            // Han, Hiragana, Katakana (+ prolonged mark), Thai, Lao, Khmer, Myanmar
	scriptHangul              // Korean Hangul (space-delimited + agglutinative particle stems/bigrams)
)

func isCJKScript(r rune) bool {
	if r >= 0x4E00 && r <= 0x9FFF {
		return true
	}
	return unicode.Is(unicode.Han, r) ||
		unicode.Is(unicode.Hiragana, r) ||
		unicode.Is(unicode.Katakana, r) ||
		r == 'ー' // U+30FC Katakana-Hiragana prolonged sound mark
}

func isSEAsianUnspaced(r rune) bool {
	return unicode.Is(unicode.Thai, r) ||
		unicode.Is(unicode.Lao, r) ||
		unicode.Is(unicode.Khmer, r) ||
		unicode.Is(unicode.Myanmar, r)
}

func isUnspacedScript(r rune) bool {
	return isCJKScript(r) || isSEAsianUnspaced(r)
}

func isHangulRune(r rune) bool {
	return unicode.Is(unicode.Hangul, r)
}

func isKatakanaRune(r rune) bool {
	return unicode.Is(unicode.Katakana, r) || r == 'ー'
}

func classifyBaseRune(r rune) scriptKind {
	if r < utf8.RuneSelf {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return scriptSpaced
		}
		return scriptOther
	}
	switch {
	case isUnspacedScript(r):
		return scriptUnspaced
	case isHangulRune(r):
		return scriptHangul
	case unicode.IsLetter(r) || unicode.IsNumber(r):
		return scriptSpaced
	default:
		return scriptOther
	}
}

func isIdentJoinerByte(b byte) bool {
	return b == '-' || b == '_' || b == '/' || b == '.' || b == ':'
}

func decodeAtFast(s string, pos int) (rune, int) {
	if b := s[pos]; b < utf8.RuneSelf {
		return rune(b), 1
	}
	return utf8.DecodeRuneInString(s[pos:])
}

func nextClusterByteEnd(s string, pos, firstSize int) int {
	end := pos + firstSize
	for end < len(s) {
		if s[end] < utf8.RuneSelf {
			break
		}
		r, sz := utf8.DecodeRuneInString(s[end:])
		if !unicode.IsMark(r) {
			break
		}
		end += sz
	}
	return end
}

func isCJK(r rune) bool {
	return isCJKScript(r) || isHangulRune(r)
}

func isUnspacedOrHangul(r rune) bool {
	return isUnspacedScript(r) || isHangulRune(r)
}

func containsUnspacedOrHangul(s string) bool {
	return strings.IndexFunc(s, isUnspacedOrHangul) >= 0
}

func containsNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

// nextCluster reads one base rune plus any immediately following Unicode
// combining marks (Mn, Mc, Me) so diacritics and Indic/Arabic/Thai marks never
// split away from their base letter.
func nextCluster(runes []rune, i int) (cluster string, end int) {
	j := i + 1
	for j < len(runes) && unicode.IsMark(runes[j]) {
		j++
	}
	return string(runes[i:j]), j
}

// Tokenize implements script-aware global Unicode tokenization:
//   - Spaced scripts (Latin w/ diacritics, Cyrillic, Arabic, Hebrew, Devanagari,
//     etc.): preserves combining marks attached to letters/numbers, plus ASCII
//     identifier joiner sub-tokens (-, _, /, ., :).
//   - Unspaced continuous scripts (Han, Hiragana, Katakana, Thai, Lao, Khmer,
//     Myanmar): groups base+combining-mark clusters and emits overlapping
//     2-grams + 3-grams (1-cluster fallback; pure Katakana runs also emit full word).
//   - Korean Hangul: emits full whitespace word + 2-gram roots (+ particle-stripped
//     stem when present) so agglutinative forms (e.g. 프록시에서) match stems (프록시).
func (UniversalAnalyzer) Tokenize(text string) map[string]int {
	counts := map[string]int{}
	if text == "" {
		return counts
	}
	low := strings.ToLower(text)
	tokenizeLowerStream(low, true, func(tok string) {
		counts[tok]++
	}, nil)
	return counts
}

// tokenizeForQuery computes exact BM25 total token length and per-term frequencies
// ONLY for terms in wantSet, avoiding []rune, []string cluster slices, n-gram string
// concatenations, and giant per-document map[string]int allocations.
func tokenizeForQuery(low string, wantSet map[string]struct{}, wantHasNonASCII bool) (map[string]int, int) {
	if low == "" {
		return nil, 0
	}
	if DefaultLanguageAnalyzer != nil {
		if _, isUniv := DefaultLanguageAnalyzer.(UniversalAnalyzer); !isUniv {
			full := DefaultLanguageAnalyzer.Tokenize(low)
			total := 0
			var hits map[string]int
			for tok, c := range full {
				total += c
				if _, ok := wantSet[tok]; ok {
					if hits == nil {
						hits = make(map[string]int, len(wantSet))
					}
					hits[tok] += c
				}
			}
			return hits, total
		}
	}
	var hits map[string]int
	total := 0
	emit := func(tok string) {
		total++
		if _, ok := wantSet[tok]; ok {
			if hits == nil {
				hits = make(map[string]int, len(wantSet))
			}
			hits[tok]++
		}
	}
	var addSkippedCount func(int)
	if !wantHasNonASCII {
		addSkippedCount = func(n int) {
			total += n
		}
	}
	tokenizeLowerStream(low, wantHasNonASCII, emit, addSkippedCount)
	return hits, total
}

func tokenizeLowerStream(low string, emitNonASCII bool, emit func(string), addSkipped func(int)) {
	n := len(low)
	var cOffBuf [128]int
	var hOffBuf [64]int
	pos := 0
	for pos < n {
		r, sz := decodeAtFast(low, pos)
		if r >= utf8.RuneSelf && unicode.IsMark(r) {
			pos += sz
			continue
		}
		sk := classifyBaseRune(r)
		switch sk {
		case scriptUnspaced:
			wantCJK := isCJKScript(r)
			cOff := cOffBuf[:0]
			katStart := -1
			flushKat := func(endCluster int) {
				if katStart < 0 {
					return
				}
				katLen := endCluster - katStart
				if katLen >= 2 && katLen <= 16 {
					if emitNonASCII {
						emit(low[cOff[katStart]:cOff[endCluster]])
					} else if addSkipped != nil {
						addSkipped(1)
					}
				}
				katStart = -1
			}
			for pos < n {
				cur, csz := decodeAtFast(low, pos)
				if classifyBaseRune(cur) != scriptUnspaced || isCJKScript(cur) != wantCJK {
					break
				}
				clIdx := len(cOff)
				cOff = append(cOff, pos)
				nextPos := nextClusterByteEnd(low, pos, csz)
				if wantCJK && isKatakanaRune(cur) {
					if katStart < 0 {
						katStart = clIdx
					}
				} else if katStart >= 0 {
					cOff = append(cOff, nextPos)
					flushKat(clIdx)
					cOff = cOff[:clIdx+1]
				}
				pos = nextPos
			}
			m := len(cOff)
			cOff = append(cOff, pos)
			flushKat(m)
			if m == 1 {
				if emitNonASCII {
					emit(low[cOff[0]:cOff[1]])
				} else if addSkipped != nil {
					addSkipped(1)
				}
			} else if m >= 2 {
				if emitNonASCII {
					for j := 0; j < m-1; j++ {
						emit(low[cOff[j]:cOff[j+2]])
					}
					for j := 0; j < m-2; j++ {
						emit(low[cOff[j]:cOff[j+3]])
					}
				} else if addSkipped != nil {
					ng := m - 1
					if m > 2 {
						ng += m - 2
					}
					addSkipped(ng)
				}
			}

		case scriptHangul:
			hOff := hOffBuf[:0]
			for pos < n {
				cur, csz := decodeAtFast(low, pos)
				if !isHangulRune(cur) && !(cur >= utf8.RuneSelf && unicode.IsMark(cur)) {
					break
				}
				hOff = append(hOff, pos)
				pos += csz
			}
			segLen := len(hOff)
			hOff = append(hOff, pos)
			word := low[hOff[0]:pos]
			if emitNonASCII {
				emit(word)
				if stem := stripKoreanParticle(word); stem != "" && stem != word {
					emit(stem)
				}
				if segLen >= 2 {
					for j := 0; j < segLen-1; j++ {
						emit(low[hOff[j]:hOff[j+2]])
					}
				}
			} else if addSkipped != nil {
				cnt := 1
				if stem := stripKoreanParticle(word); stem != "" && stem != word {
					cnt++
				}
				if segLen >= 2 {
					cnt += segLen - 1
				}
				addSkipped(cnt)
			}

		case scriptSpaced:
			startByte := pos
			hasJoiner := false
			for pos < n {
				b := low[pos]
				if b < utf8.RuneSelf {
					if (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') {
						pos++
						continue
					}
					if isIdentJoinerByte(b) && pos+1 < n {
						nr, _ := decodeAtFast(low, pos+1)
						if classifyBaseRune(nr) == scriptSpaced {
							hasJoiner = true
							pos++
							continue
						}
					}
					break
				}
				cur, csz := utf8.DecodeRuneInString(low[pos:])
				if unicode.IsMark(cur) || classifyBaseRune(cur) == scriptSpaced {
					pos += csz
					continue
				}
				break
			}
			full := low[startByte:pos]
			if full != "" {
				emit(full)
			}
			if hasJoiner {
				subStart := startByte
				for k := startByte; k <= pos; k++ {
					if k == pos || isIdentJoinerByte(low[k]) {
						if k > subStart {
							sub := low[subStart:k]
							if sub != "" && sub != full {
								emit(sub)
							}
						}
						subStart = k + 1
					}
				}
			}

		default:
			pos += sz
		}
	}
}

func emitClusterNgrams(counts map[string]int, clusters []string, allKatakana bool) {
	m := len(clusters)
	if m == 0 {
		return
	}
	if m == 1 {
		counts[clusters[0]]++
		return
	}
	if allKatakana && m >= 2 && m <= 16 {
		counts[strings.Join(clusters, "")]++
	}
	for j := 0; j < m-1; j++ {
		counts[clusters[j]+clusters[j+1]]++
	}
	for j := 0; j < m-2; j++ {
		counts[clusters[j]+clusters[j+1]+clusters[j+2]]++
	}
}

// Common Korean postpositions/particles ordered longest-first for stem extraction.
var koreanParticles = []string{
	"에서는", "에서도", "으로는", "으로도", "에게는", "에게도", "부터는", "까지는",
	"에서", "으로", "에게", "부터", "까지", "처럼", "보다", "하고", "이나", "이며",
	"은", "는", "이", "가", "을", "를", "의", "에", "로", "와", "과", "도", "만",
}

func stripKoreanParticle(word string) string {
	rc := utf8.RuneCountInString(word)
	if rc < 3 {
		return ""
	}
	for _, p := range koreanParticles {
		if stem, ok := strings.CutSuffix(word, p); ok {
			if utf8.RuneCountInString(stem) >= 2 {
				return stem
			}
		}
	}
	return ""
}

// Multilingual stopwords & low-information function words across major scripts.
var multilingualStopwords = map[string]bool{
	// English common & generic prose words
	"the": true, "and": true, "for": true, "with": true, "that": true, "this": true,
	"from": true, "into": true, "about": true, "what": true, "when": true, "where": true,
	"which": true, "while": true, "your": true, "their": true, "there": true, "here": true,
	"have": true, "been": true, "were": true, "will": true, "would": true, "could": true,
	"should": true, "just": true, "only": true, "also": true, "some": true, "more": true,
	"very": true, "much": true, "many": true, "most": true, "such": true, "than": true,
	"then": true, "them": true, "they": true, "does": true, "done": true, "make": true,
	"like": true, "after": true, "before": true, "under": true, "over": true, "between": true,
	"using": true, "used": true, "through": true, "because": true, "other": true, "every": true,
	"first": true, "second": true, "third": true, "still": true, "never": true, "always": true,
	"must": true, "shall": true, "without": true, "within": true, "check": true, "setup": true,
	"record": true, "records": true, "module": true, "single": true, "target": true, "value": true,
	"state": true, "status": true, "update": true, "system": true, "config": true, "report": true,
	"result": true, "entry": true, "entries": true, "session": true, "sessions": true, "index": true,
	"memory": true, "guide": true, "notes": true, "draft": true, "final": true, "daily": true,
	"routine": true, "unrelated": true, "general": true, "ingress": true, "decoy": true, "default": true,
	"convergent": true, "hello": true, "world": true, "please": true, "thanks": true, "allow": true,
	"allowed": true, "initial": true, "requires": true, "references": true, "documented": true,
	"snapshot": true, "workspace": true, "change": true, "changes": true, "issue": true, "error": true,
	// French / German / Spanish / Vietnamese stopwords
	"avec": true, "pour": true, "dans": true, "sans": true, "plus": true, "tout": true,
	"cette": true, "mais": true, "comme": true, "nous": true, "vous": true, "leur": true,
	"nicht": true, "oder": true, "aber": true, "auch": true, "noch": true, "nach": true,
	"über": true, "unter": true, "durch": true, "wird": true, "sind": true, "eine": true,
	"einer": true, "einem": true, "einen": true, "dass": true, "wenn": true, "kann": true,
	"para": true, "como": true, "pero": true, "entre": true, "sobre": true, "desde": true,
	"của": true, "trong": true, "không": true, "được": true, "những": true, "người": true,
	"nhưng": true, "cũng": true, "nhiều": true, "theo": true, "trên": true, "dưới": true,
	// Russian stopwords
	"что": true, "как": true, "для": true, "или": true, "при": true, "без": true,
	"это": true, "все": true, "так": true, "уже": true, "если": true, "только": true,
	"чтобы": true, "когда": true, "после": true, "через": true, "между": true, "можно": true,
	"нужно": true, "было": true, "быть": true, "будет": true, "также": true, "который": true,
	// Arabic stopwords
	"من": true, "في": true, "على": true, "إلى": true, "عن": true, "مع": true,
	"هذا": true, "هذه": true, "ذلك": true, "تلك": true, "التي": true, "الذي": true,
	"كان": true, "يكون": true, "ليس": true, "بين": true, "عند": true, "بعد": true, "قبل": true,
	// Hindi stopwords
	"और": true, "है": true, "हैं": true, "था": true, "थे": true, "कर": true,
	"करने": true, "लिए": true, "साथ": true, "एक": true, "यह": true, "वह": true,
	"इस": true, "उस": true, "पर": true, "तक": true, "नहीं": true, "गया": true, "होता": true,
	// Chinese & Japanese common function words / stop bigrams
	"我们": true, "你们": true, "他们": true, "这个": true, "那个": true, "可以": true,
	"已经": true, "需要": true, "进行": true, "使用": true, "通过": true, "关于": true,
	"如果": true, "因为": true, "所以": true, "但是": true, "以及": true, "或者": true,
	"没有": true, "不是": true, "就是": true, "还是": true, "应该": true, "必须": true,
	"一下": true, "什么": true, "怎么": true, "如何": true, "请问": true, "你好": true,
	"目前": true, "当前": true, "所有": true, "相关": true, "其他": true, "其中": true,
	"これ": true, "それ": true, "あれ": true, "ため": true, "こと": true, "もの": true,
	"する": true, "した": true, "して": true, "ある": true, "いる": true, "なる": true,
	"ない": true, "れる": true, "られる": true, "です": true, "ます": true, "から": true,
	"まで": true, "について": true, "として": true, "による": true, "における": true,
	// Korean common function words
	"그리고": true, "하지만": true, "그러나": true, "또한": true, "위해": true, "통해": true,
	"대한": true, "관련": true, "경우": true, "모든": true, "있는": true, "없는": true,
	"하는": true, "되는": true, "합니다": true, "입니다": true, "있습니다": true,
}

// CJK / Japanese particle runes that split continuous CJK phrases into clean
// content chunks during concept-anchor extraction.
var cjkSplitParticles = map[rune]bool{
	'的': true, '了': true, '在': true, '是': true, '和': true, '与': true, '或': true,
	'将': true, '把': true, '被': true, '为': true, '对': true, '从': true, '到': true,
	'中': true, '不': true, '也': true, '都': true, '就': true, '很': true, '这': true,
	'那': true, '个': true, '一': true, '之': true, '以': true, '及': true, '于': true,
	'而': true, '但': true, '且': true, '吗': true, '呢': true, '啊': true, '吧': true,
	'の': true, 'に': true, 'を': true, 'は': true, 'が': true, 'で': true, 'と': true,
	'も': true, 'へ': true, 'や': true, 'か': true,
}

type quotePair struct {
	open, close rune
}

var conceptQuotePairs = []quotePair{
	{'「', '」'},
	{'『', '』'},
	{'《', '》'},
	{'【', '】'},
	{'“', '”'},
	{'"', '"'},
	{'`', '`'},
}

// ExtractConceptAnchors deterministically extracts high-signal multilingual
// concept anchors (`term:<normalized>`) from text without external dependencies.
func (UniversalAnalyzer) ExtractConceptAnchors(text string, opts ConceptAnchorOptions) []string {
	clean := stripRedactedPlaceholders(text)
	if strings.TrimSpace(clean) == "" {
		return nil
	}
	maxTerms := opts.MaxTerms
	if maxTerms <= 0 {
		maxTerms = 24
	}

	found := map[string]bool{}
	order := make([]string, 0, maxTerms)
	addTerm := func(raw string) {
		norm := normalizeConceptTerm(raw)
		if norm == "" {
			return
		}
		anchor := "term:" + norm
		if !found[anchor] {
			found[anchor] = true
			order = append(order, anchor)
		}
	}

	// 1. Explicit quoted / bracketed concepts (highest signal across all scripts).
	for _, span := range extractBracketedSpans(clean) {
		addConceptPhrase(span, addTerm)
	}

	// 2. Structural terms from titles, laws, cues, or (when enabled) curated bodies.
	if opts.IncludeTitleTerms || opts.IncludeBodyTerms {
		extractScriptConceptTerms(clean, opts.IncludeTitleTerms, addTerm)
	}

	if len(order) > maxTerms {
		order = order[:maxTerms]
	}
	slices.Sort(order)
	return order
}

func extractBracketedSpans(text string) []string {
	runes := []rune(text)
	n := len(runes)
	var spans []string
	for i := 0; i < n; i++ {
		r := runes[i]
		for _, qp := range conceptQuotePairs {
			if r != qp.open {
				continue
			}
			// Find matching closing delimiter within 48 runes on the same line.
			for j := i + 1; j < n && j-i <= 48; j++ {
				if runes[j] == '\n' {
					break
				}
				if runes[j] == qp.close {
					span := strings.TrimSpace(string(runes[i+1 : j]))
					if span != "" {
						spans = append(spans, span)
					}
					i = j
					break
				}
			}
			break
		}
	}
	return spans
}

func addConceptPhrase(span string, addTerm func(string)) {
	rc := utf8.RuneCountInString(span)
	if rc < 2 || rc > 24 {
		return
	}
	// Skip URLs, paths, error codes, pure numbers, or noisy identifiers already handled.
	if strings.Contains(span, "://") || strings.HasPrefix(span, "sula-bio ") {
		return
	}
	if _, isPath := cleanRelPathAnchor(span); isPath {
		return
	}
	if errCodePattern.MatchString(span) && errCodePattern.FindString(span) == span {
		return
	}
	if isNoisyIdentifier(span) {
		return
	}
	// Only add whole span as a term if it contains non-ASCII or whitespace-bounded domain phrase.
	if containsNonASCII(span) {
		addTerm(span)
		// Also decompose quoted CJK/Hangul/multilingual phrases into component terms
		// so partial/stem queries still intersect.
		extractScriptConceptTerms(span, true, addTerm)
	} else if !strings.ContainsAny(span, " \t") {
		// Single ASCII word in quotes is already handled as symbol: when backticked;
		// for double-quoted ASCII domain words >= 5 chars, emit term: too.
		if len(span) >= 5 && isPureWord(span) {
			addTerm(span)
		}
	}
}

func extractScriptConceptTerms(text string, includeASCIIWords bool, addTerm func(string)) {
	lower := strings.ToLower(text)
	runes := []rune(lower)
	n := len(runes)
	i := 0
	for i < n {
		r := runes[i]
		if unicode.IsMark(r) {
			i++
			continue
		}
		sk := classifyBaseRune(r)
		switch sk {
		case scriptUnspaced:
			if isCJKScript(r) {
				// Separate Katakana runs from Han/Hiragana runs for crisp Japanese concepts.
				if isKatakanaRune(r) {
					start := i
					for i < n && (isKatakanaRune(runes[i]) || unicode.IsMark(runes[i])) {
						i++
					}
					kat := string(runes[start:i])
					if utf8.RuneCountInString(kat) >= 2 && utf8.RuneCountInString(kat) <= 16 {
						addTerm(kat)
					}
					continue
				}
				// Collect Han/Hiragana run and split on common particles.
				start := i
				for i < n && (unicode.Is(unicode.Han, runes[i]) || unicode.Is(unicode.Hiragana, runes[i])) {
					i++
				}
				emitCJKConceptChunks(runes[start:i], addTerm)
			} else {
				// SE Asian unspaced scripts (Thai, Lao, Khmer, Myanmar).
				var clusters []string
				for i < n && isSEAsianUnspaced(runes[i]) {
					cl, next := nextCluster(runes, i)
					clusters = append(clusters, cl)
					i = next
				}
				emitSEAsianConceptTerms(clusters, addTerm)
			}

		case scriptHangul:
			start := i
			for i < n && (isHangulRune(runes[i]) || unicode.IsMark(runes[i])) {
				i++
			}
			word := string(runes[start:i])
			if stem := stripKoreanParticle(word); stem != "" {
				addTerm(stem)
			} else if utf8.RuneCountInString(word) >= 2 {
				addTerm(word)
			}

		case scriptSpaced:
			start := i
			hasNonASCII := false
			hasLetter := false
			for i < n {
				cur := runes[i]
				if unicode.IsMark(cur) {
					if cur >= utf8.RuneSelf {
						hasNonASCII = true
					}
					i++
					continue
				}
				if classifyBaseRune(cur) == scriptSpaced {
					if cur >= utf8.RuneSelf {
						hasNonASCII = true
					}
					if unicode.IsLetter(cur) {
						hasLetter = true
					}
					i++
					continue
				}
				break
			}
			if !hasLetter {
				continue
			}
			// Skip words attached to path/identifier separators (handled by path:/symbol:).
			if (start > 0 && (runes[start-1] == '/' || runes[start-1] == '_' || runes[start-1] == '.')) ||
				(i < n && (runes[i] == '/' || runes[i] == '_')) {
				continue
			}
			word := string(runes[start:i])
			if isNoisyIdentifier(word) {
				continue
			}
			if hasNonASCII {
				// Non-ASCII spaced scripts (French/German/Vietnamese w/ diacritics,
				// Cyrillic, Arabic, Hebrew, Devanagari, Greek): allow >= 2 base clusters
				// for diacritic Latin (e.g. Vietnamese "lỗi", "nhớ") and >= 3 runes otherwise.
				rc := utf8.RuneCountInString(word)
				if rc >= 3 || (rc >= 2 && isLatinDiacriticWord(word)) {
					addTerm(word)
				}
			} else if includeASCIIWords {
				// Pure ASCII words only from titles/laws/cues, length >= 5 to avoid generic noise.
				if len(word) >= 5 && isPureAlphaASCII(word) {
					addTerm(word)
				}
			}

		default:
			i++
		}
	}
}

func emitCJKConceptChunks(seg []rune, addTerm func(string)) {
	var chunk []rune
	flush := func() {
		if len(chunk) < 2 {
			chunk = chunk[:0]
			return
		}
		// Keep only Han-containing chunks (skip pure Hiragana inflection tails).
		hasHan := false
		for _, r := range chunk {
			if unicode.Is(unicode.Han, r) {
				hasHan = true
				break
			}
		}
		if !hasHan {
			chunk = chunk[:0]
			return
		}
		// Extract contiguous Han sub-runs inside the chunk.
		subStart := -1
		flushHan := func(end int) {
			if subStart < 0 {
				return
			}
			h := chunk[subStart:end]
			subStart = -1
			if len(h) < 2 {
				return
			}
			if len(h) <= 6 {
				addTerm(string(h))
			}
			// Emit sliding 2-char concept atoms for chunks of length 3..8 so
			// compound phrases like "代理掉线排查" match "代理掉线" cleanly.
			if len(h) >= 3 {
				limit := min(len(h)-1, 8)
				for j := 0; j < limit; j++ {
					addTerm(string(h[j : j+2]))
				}
			}
		}
		for idx, r := range chunk {
			if unicode.Is(unicode.Han, r) {
				if subStart < 0 {
					subStart = idx
				}
			} else {
				flushHan(idx)
			}
		}
		flushHan(len(chunk))
		chunk = chunk[:0]
	}

	for _, r := range seg {
		if cjkSplitParticles[r] {
			flush()
			continue
		}
		chunk = append(chunk, r)
	}
	flush()
}

func emitSEAsianConceptTerms(clusters []string, addTerm func(string)) {
	m := len(clusters)
	if m < 2 {
		return
	}
	if m <= 14 {
		addTerm(strings.Join(clusters, ""))
	}
	// Emit bounded 3-cluster sliding windows (up to 8) so Thai/Lao/Khmer/Myanmar
	// words embedded in unspaced sentences connect across queries & entries.
	if m >= 3 {
		limit := min(m-2, 8)
		for j := 0; j < limit; j++ {
			addTerm(clusters[j] + clusters[j+1] + clusters[j+2])
		}
	}
}

func normalizeConceptTerm(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.Trim(s, `"'()[]{}<>.,;:!?。，！？：；、·-—–_`)
	if s == "" {
		return ""
	}
	rc := utf8.RuneCountInString(s)
	if rc < 2 || rc > 24 {
		return ""
	}
	if multilingualStopwords[s] || ignoredSymbols[s] {
		return ""
	}
	if isNoisyIdentifier(s) {
		return ""
	}
	// Reject pure numbers or punctuation-only strings.
	hasLetter := false
	for _, r := range s {
		if unicode.IsLetter(r) {
			hasLetter = true
			break
		}
	}
	if !hasLetter {
		return ""
	}
	return s
}

func isPureAlphaASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return len(s) > 0
}

func isPureWord(s string) bool {
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) && !unicode.IsMark(r) && r != '-' {
			return false
		}
	}
	return true
}

func isLatinDiacriticWord(s string) bool {
	hasNonASCII := false
	for _, r := range s {
		if unicode.Is(unicode.Latin, r) || unicode.IsMark(r) {
			if r >= utf8.RuneSelf {
				hasNonASCII = true
			}
			continue
		}
		return false
	}
	return hasNonASCII
}

// TokenizeMultilingual delegates to DefaultLanguageAnalyzer.
func TokenizeMultilingual(text string) map[string]int {
	if DefaultLanguageAnalyzer == nil {
		return UniversalAnalyzer{}.Tokenize(text)
	}
	return DefaultLanguageAnalyzer.Tokenize(text)
}

// ExtractConceptAnchors delegates to DefaultLanguageAnalyzer.
func ExtractConceptAnchors(text string, opts ConceptAnchorOptions) []string {
	if DefaultLanguageAnalyzer == nil {
		return UniversalAnalyzer{}.ExtractConceptAnchors(text, opts)
	}
	return DefaultLanguageAnalyzer.ExtractConceptAnchors(text, opts)
}
