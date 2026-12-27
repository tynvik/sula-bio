package bio

import (
	"hash/fnv"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SpanClass classifies the trust and relay plane of a span within a session turn.
// The zero value (SpanPaste) is fail-closed.
type SpanClass uint8

const (
	SpanPaste SpanClass = iota // zero value is the fail-closed class
	SpanTool
	SpanAssistant
	SpanOwner
)

// SpanClassifierVersion identifies the deterministic Phase 0 span classifier ruleset.
const SpanClassifierVersion = "span-class@1"

// String returns the canonical ASCII label for a SpanClass.
func (c SpanClass) String() string {
	switch c {
	case SpanOwner:
		return "owner"
	case SpanAssistant:
		return "assistant"
	case SpanTool:
		return "tool"
	default:
		return "paste"
	}
}

// Span locates one classified slice inside a SessionTurn.
// Part >= 0 indexes ContentObj["content_parts"]; Part == -1 refers to the plain Content string.
type Span struct {
	Part       int       // content_parts index; -1 = plain content string
	Start, End int       // byte offsets in that part's text
	Class      SpanClass
	Reason     string // ASCII code: "role","fence","log","echo",...
}

const (
	echoWindowMaxTurns = 20
	maxRetainedShingle = 512
	shingleWindowRunes = 5
	ownerParaMaxRunes  = 2000
	ownerTurnMaxRunes  = 6000
	ownerTurnKeepRunes = 600
	echoMinRunes       = 80
	echoMinOverlap     = 0.80
)

// EchoWindow tracks 5-rune FNV-1a shingles emitted by assistant and tool spans
// over the previous 20 turns of a session so copied assistant/tool output inside
// a subsequent user turn is downgraded to SpanPaste ("echo").
type EchoWindow struct {
	turns   []map[uint64]struct{}
	counts  map[uint64]int
	maxSize int
}

// NewEchoWindow allocates a sliding 20-turn echo detector for one session.
func NewEchoWindow() *EchoWindow {
	return &EchoWindow{
		counts:  make(map[uint64]int, 256),
		maxSize: echoWindowMaxTurns,
	}
}

// RecordTurn appends assistant and tool spans from t into the sliding echo window.
func (w *EchoWindow) RecordTurn(t *SessionTurn, spans []Span) {
	if w == nil || t == nil {
		return
	}
	if w.maxSize <= 0 {
		w.maxSize = echoWindowMaxTurns
	}
	if w.counts == nil {
		w.counts = make(map[uint64]int, 256)
	}
	turnSet := make(map[uint64]struct{})
	for _, sp := range spans {
		if sp.Class != SpanAssistant && sp.Class != SpanTool {
			continue
		}
		txt := SpanText(t, sp)
		if strings.TrimSpace(txt) == "" {
			continue
		}
		for _, h := range Shingles5Rune(txt) {
			turnSet[h] = struct{}{}
		}
	}
	if len(w.turns) >= w.maxSize {
		evict := w.turns[0]
		copy(w.turns, w.turns[1:])
		w.turns = w.turns[:len(w.turns)-1]
		for h := range evict {
			if c := w.counts[h]; c <= 1 {
				delete(w.counts, h)
			} else {
				w.counts[h] = c - 1
			}
		}
	}
	w.turns = append(w.turns, turnSet)
	for h := range turnSet {
		w.counts[h]++
	}
}

// OverlapRatio returns the fraction of text's 5-rune shingles present in the window.
func (w *EchoWindow) OverlapRatio(text string) float64 {
	if w == nil || len(w.counts) == 0 {
		return 0
	}
	sh := Shingles5Rune(text)
	if len(sh) == 0 {
		return 0
	}
	hits := 0
	for _, h := range sh {
		if w.counts[h] > 0 {
			hits++
		}
	}
	return float64(hits) / float64(len(sh))
}

// NormalizeForShingles maps U+FF01-FF5E to ASCII and U+3000 to space, lowercases,
// and collapses whitespace runs to single ASCII spaces (P2.2/P2.4 normalization).
func NormalizeForShingles(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSpace := true
	for _, r := range s {
		if r >= 0xFF01 && r <= 0xFF5E {
			r = r - 0xFEE0
		} else if r == 0x3000 {
			r = ' '
		}
		if unicode.IsSpace(r) {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteRune(unicode.ToLower(r))
	}
	return strings.TrimSpace(b.String())
}

// Shingles5Rune computes the deterministic sorted set of up to 512 smallest
// distinct FNV-1a 64-bit hashes over 5-rune sliding windows of normalized text.
// Non-empty text shorter than 5 runes produces one shingle.
func Shingles5Rune(text string) []uint64 {
	norm := NormalizeForShingles(text)
	if norm == "" {
		return nil
	}
	runes := []rune(norm)
	if len(runes) < shingleWindowRunes {
		return []uint64{fnv1a64String(norm)}
	}
	seen := make(map[uint64]struct{}, len(runes)-shingleWindowRunes+1)
	var buf [64]byte
	for i := 0; i <= len(runes)-shingleWindowRunes; i++ {
		h := fnv.New64a()
		for j := 0; j < shingleWindowRunes; j++ {
			n := utf8.EncodeRune(buf[:], runes[i+j])
			_, _ = h.Write(buf[:n])
		}
		seen[h.Sum64()] = struct{}{}
	}
	out := make([]uint64, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	slices.Sort(out)
	if len(out) > maxRetainedShingle {
		out = out[:maxRetainedShingle]
	}
	return out
}

func fnv1a64String(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

// partKindAndText extracts (type, text, ok) from one content_parts element.
// Unknown shapes return ok=false so callers fail closed to SpanPaste (0.2).
func partKindAndText(raw any) (partType string, text string, ok bool) {
	m, isMap := raw.(map[string]any)
	if !isMap || m == nil {
		return "", "", false
	}
	rawType, hasType := m["type"]
	if hasType {
		s, isStr := rawType.(string)
		if !isStr {
			return "", "", false
		}
		partType = strings.ToLower(strings.TrimSpace(s))
	}
	if rawText, hasText := m["text"]; hasText && rawText != nil {
		s, isStr := rawText.(string)
		if !isStr {
			return "", "", false
		}
		text = s
	} else if !hasType {
		return "", "", false
	}
	return partType, text, true
}

func contentPartsSlice(t *SessionTurn) []any {
	if t == nil || t.ContentObj == nil {
		return nil
	}
	if parts, ok := t.ContentObj["content_parts"].([]any); ok && len(parts) > 0 {
		return parts
	}
	return nil
}

// SpanText resolves the exact substring in t addressed by sp.
func SpanText(t *SessionTurn, sp Span) string {
	if t == nil || sp.Start < 0 || sp.End <= sp.Start {
		return ""
	}
	var src string
	if sp.Part < 0 {
		src = t.Content
	} else {
		parts := contentPartsSlice(t)
		if sp.Part >= len(parts) {
			return ""
		}
		_, txt, ok := partKindAndText(parts[sp.Part])
		if !ok {
			return ""
		}
		src = txt
	}
	if sp.End > len(src) {
		return ""
	}
	return src[sp.Start:sp.End]
}

// DominantSpanClass returns the highest-trust SpanClass among spans, or SpanPaste if empty.
func DominantSpanClass(spans []Span) SpanClass {
	if len(spans) == 0 {
		return SpanPaste
	}
	best := SpanPaste
	for _, sp := range spans {
		if sp.Class > best {
			best = sp.Class
		}
	}
	return best
}

// TurnHasOwnerSpan reports whether t contains at least one SpanOwner span.
func TurnHasOwnerSpan(t *SessionTurn, echo *EchoWindow) bool {
	for _, sp := range ClassifyTurn(t, echo) {
		if sp.Class == SpanOwner {
			return true
		}
	}
	return false
}

// OwnerText extracts and joins all SpanOwner verbatim slices from t.
func OwnerText(t *SessionTurn, spans []Span) string {
	if t == nil || len(spans) == 0 {
		return ""
	}
	var parts []string
	for _, sp := range spans {
		if sp.Class != SpanOwner {
			continue
		}
		if s := strings.TrimSpace(SpanText(t, sp)); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "\n\n")
}

// ClassifyTurn deterministically partitions t into trust-classified spans
// following P0.3 first-match-wins rules.
func ClassifyTurn(t *SessionTurn, echo *EchoWindow) []Span {
	if t == nil || t.Erased {
		return nil
	}
	role := strings.ToLower(strings.TrimSpace(t.Role))
	parts := contentPartsSlice(t)

	// Rule 1: Role tool or function -> all SpanTool.
	if role == "tool" || role == "function" {
		return classifyUniformPartsOrContent(parts, t.Content, SpanTool, "role")
	}

	// Rule 2: Role assistant -> text parts are SpanAssistant; tool_calls, tool-use,
	// and thinking/reasoning parts are SpanTool; unknown part shapes/types fail closed to SpanPaste.
	if role == "assistant" {
		if len(parts) > 0 {
			out := make([]Span, 0, len(parts))
			for idx, raw := range parts {
				pt, txt, ok := partKindAndText(raw)
				if !ok {
					out = append(out, Span{Part: idx, Start: 0, End: len(txt), Class: SpanPaste, Reason: "unknown-part"})
					continue
				}
				switch pt {
				case "", "text", "output_text":
					if len(txt) > 0 {
						out = append(out, Span{Part: idx, Start: 0, End: len(txt), Class: SpanAssistant, Reason: "role"})
					}
				case "tool_use", "tool_call", "tool_calls", "tool_result", "tool_output", "thinking", "reasoning", "thought":
					out = append(out, Span{Part: idx, Start: 0, End: len(txt), Class: SpanTool, Reason: "role"})
				default:
					out = append(out, Span{Part: idx, Start: 0, End: len(txt), Class: SpanPaste, Reason: "unknown-part"})
				}
			}
			return out
		}
		if t.Content != "" {
			if strings.HasPrefix(t.Content, "[tool_calls] ") {
				return []Span{{Part: -1, Start: 0, End: len(t.Content), Class: SpanTool, Reason: "role"}}
			}
			return []Span{{Part: -1, Start: 0, End: len(t.Content), Class: SpanAssistant, Reason: "role"}}
		}
		if t.ContentObj != nil {
			if tc, ok := t.ContentObj["tool_calls"].([]any); ok && len(tc) > 0 {
				return []Span{{Part: -1, Start: 0, End: 0, Class: SpanTool, Reason: "role"}}
			}
		}
		return nil
	}

	isUserRole := role == "user" || role == "human" || role == "owner"

	// Rule 3: Role user/human/owner with Voice=="dispatched" -> text is SpanAssistant, never owner.
	if isUserRole && strings.EqualFold(strings.TrimSpace(t.Voice), "dispatched") {
		if len(parts) > 0 {
			out := make([]Span, 0, len(parts))
			for idx, raw := range parts {
				pt, txt, ok := partKindAndText(raw)
				if !ok {
					out = append(out, Span{Part: idx, Start: 0, End: len(txt), Class: SpanPaste, Reason: "unknown-part"})
					continue
				}
				switch pt {
				case "", "text", "input_text":
					if len(txt) > 0 {
						out = append(out, Span{Part: idx, Start: 0, End: len(txt), Class: SpanAssistant, Reason: "dispatched"})
					}
				case "tool_result", "tool_output", "tool_use", "tool_call", "attachment", "file", "image", "audio", "video", "document":
					out = append(out, Span{Part: idx, Start: 0, End: len(txt), Class: SpanTool, Reason: "part-type"})
				default:
					out = append(out, Span{Part: idx, Start: 0, End: len(txt), Class: SpanPaste, Reason: "unknown-part"})
				}
			}
			return out
		}
		if t.Content != "" {
			return []Span{{Part: -1, Start: 0, End: len(t.Content), Class: SpanAssistant, Reason: "dispatched"}}
		}
		return nil
	}

	// Rule 4: Role user/human/owner -> segment text parts; tool results/attachments -> SpanTool; unknown -> SpanPaste.
	if isUserRole {
		var out []Span
		if len(parts) > 0 {
			for idx, raw := range parts {
				pt, txt, ok := partKindAndText(raw)
				if !ok {
					out = append(out, Span{Part: idx, Start: 0, End: len(txt), Class: SpanPaste, Reason: "unknown-part"})
					continue
				}
				switch pt {
				case "", "text", "input_text":
					out = append(out, segmentOwnerText(idx, txt, echo)...)
				case "tool_result", "tool_output", "tool_use", "tool_call", "attachment", "file", "image", "audio", "video", "document":
					out = append(out, Span{Part: idx, Start: 0, End: len(txt), Class: SpanTool, Reason: "part-type"})
				default:
					out = append(out, Span{Part: idx, Start: 0, End: len(txt), Class: SpanPaste, Reason: "unknown-part"})
				}
			}
		} else if t.Content != "" {
			out = segmentOwnerText(-1, t.Content, echo)
		}
		applyOversizedOwnerCap(t, out)
		return out
	}

	// Rule 5: Any other role -> SpanPaste.
	return classifyUniformPartsOrContent(parts, t.Content, SpanPaste, "role")
}

func classifyUniformPartsOrContent(parts []any, content string, cls SpanClass, reason string) []Span {
	if len(parts) > 0 {
		out := make([]Span, 0, len(parts))
		for idx, raw := range parts {
			_, txt, ok := partKindAndText(raw)
			if !ok {
				if cls == SpanTool {
					out = append(out, Span{Part: idx, Start: 0, End: 0, Class: SpanTool, Reason: reason})
				} else {
					out = append(out, Span{Part: idx, Start: 0, End: 0, Class: SpanPaste, Reason: "unknown-part"})
				}
				continue
			}
			out = append(out, Span{Part: idx, Start: 0, End: len(txt), Class: cls, Reason: reason})
		}
		return out
	}
	if content != "" {
		return []Span{{Part: -1, Start: 0, End: len(content), Class: cls, Reason: reason}}
	}
	return nil
}

type byteRange struct {
	start, end int
	reason     string
}

var harnessTagNames = []string{
	"system-reminder",
	"pasted_content",
	"command-message",
	"local-command-stdout",
	"tool_result",
	"function_results",
}

// findHarnessRegions locates all spotlighting envelopes and harness tag regions
// in s. Unclosed regions extend to len(s).
func findHarnessRegions(s string) []byteRange {
	var out []byteRange
	low := strings.ToLower(s)
	n := len(s)
	pos := 0
	for pos < n {
		// Find earliest opening marker from pos.
		bestStart := -1
		bestKind := ""
		bestTag := ""

		if idx := strings.Index(s[pos:], "<<<SULA-BIO-DATA"); idx >= 0 {
			bestStart = pos + idx
			bestKind = "envelope"
		}
		for _, tag := range harnessTagNames {
			needle := "<" + tag
			searchFrom := pos
			for searchFrom < n {
				rel := strings.Index(low[searchFrom:], needle)
				if rel < 0 {
					break
				}
				cand := searchFrom + rel
				after := cand + len(needle)
				if after < n {
					c := low[after]
					if c == '>' || c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '/' {
						if bestStart < 0 || cand < bestStart {
							bestStart = cand
							bestKind = "tag"
							bestTag = tag
						}
						break
					}
				}
				searchFrom = cand + len(needle)
			}
		}
		if bestStart < 0 {
			break
		}

		var regionEnd int
		if bestKind == "envelope" {
			closeNeedle := "<<<END-SULA-BIO-DATA"
			if cRel := strings.Index(s[bestStart+len("<<<SULA-BIO-DATA"):], closeNeedle); cRel >= 0 {
				closeStart := bestStart + len("<<<SULA-BIO-DATA") + cRel
				if gtRel := strings.Index(s[closeStart:], ">>>"); gtRel >= 0 {
					regionEnd = closeStart + gtRel + 3
				} else {
					regionEnd = n
				}
			} else {
				regionEnd = n
			}
		} else {
			closeTag := "</" + bestTag + ">"
			if gtRel := strings.IndexByte(s[bestStart:], '>'); gtRel >= 0 {
				bodyStart := bestStart + gtRel + 1
				if cRel := strings.Index(low[bodyStart:], closeTag); cRel >= 0 {
					regionEnd = bodyStart + cRel + len(closeTag)
				} else {
					regionEnd = n
				}
			} else {
				regionEnd = n
			}
		}

		out = append(out, byteRange{start: bestStart, end: regionEnd, reason: "harness"})
		pos = regionEnd
	}
	return out
}

// findFencedRegions locates markdown fenced code blocks (``` or ~~~) inside s[base..end].
// Unclosed fences extend to end.
func findFencedRegions(s string, base, end int) []byteRange {
	var out []byteRange
	pos := base
	for pos < end {
		lineStart := pos
		nlRel := strings.IndexByte(s[pos:end], '\n')
		var lineEnd, nextPos int
		if nlRel >= 0 {
			lineEnd = pos + nlRel
			nextPos = lineEnd + 1
		} else {
			lineEnd = end
			nextPos = end
		}
		trimmed := strings.TrimLeft(s[lineStart:lineEnd], " \t")
		fenceChar, fenceLen := parseFenceMarker(trimmed)
		if fenceChar != 0 {
			blockStart := lineStart
			blockEnd := end // unclosed extends to end of segment
			scan := nextPos
			for scan < end {
				clStart := scan
				clNL := strings.IndexByte(s[scan:end], '\n')
				var clEnd, clNext int
				if clNL >= 0 {
					clEnd = scan + clNL
					clNext = clEnd + 1
				} else {
					clEnd = end
					clNext = end
				}
				clTrim := strings.TrimSpace(s[clStart:clEnd])
				cChar, cLen := parseFenceMarker(clTrim)
				if cChar == fenceChar && cLen >= fenceLen && len(clTrim) == cLen {
					blockEnd = clNext
					break
				}
				scan = clNext
			}
			out = append(out, byteRange{start: blockStart, end: blockEnd, reason: "fence"})
			pos = blockEnd
			continue
		}
		pos = nextPos
	}
	return out
}

func parseFenceMarker(trimmed string) (byte, int) {
	if len(trimmed) < 3 {
		return 0, 0
	}
	ch := trimmed[0]
	if ch != '`' && ch != '~' {
		return 0, 0
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0
	}
	return ch, n
}

func segmentOwnerText(partIdx int, text string, echo *EchoWindow) []Span {
	if text == "" {
		return nil
	}
	var spans []Span

	// Step 1: Harness regions.
	harness := findHarnessRegions(text)
	// Walk gaps between harness regions and apply Step 2 (fences) + Step 3 (paragraphs).
	cur := 0
	for _, hr := range harness {
		if hr.start > cur {
			spans = append(spans, segmentAfterHarness(partIdx, text, cur, hr.start, echo)...)
		}
		if hr.end > hr.start {
			spans = append(spans, Span{Part: partIdx, Start: hr.start, End: hr.end, Class: SpanPaste, Reason: hr.reason})
		}
		cur = hr.end
	}
	if cur < len(text) {
		spans = append(spans, segmentAfterHarness(partIdx, text, cur, len(text), echo)...)
	}
	return spans
}

func segmentAfterHarness(partIdx int, text string, base, end int, echo *EchoWindow) []Span {
	var spans []Span
	fences := findFencedRegions(text, base, end)
	cur := base
	for _, fr := range fences {
		if fr.start > cur {
			spans = append(spans, segmentParagraphs(partIdx, text, cur, fr.start, echo)...)
		}
		if fr.end > fr.start {
			spans = append(spans, Span{Part: partIdx, Start: fr.start, End: fr.end, Class: SpanPaste, Reason: fr.reason})
		}
		cur = fr.end
	}
	if cur < end {
		spans = append(spans, segmentParagraphs(partIdx, text, cur, end, echo)...)
	}
	return spans
}

func segmentParagraphs(partIdx int, text string, base, end int, echo *EchoWindow) []Span {
	var spans []Span
	pos := base
	paraStart := -1
	paraEnd := -1

	flushPara := func() {
		if paraStart < 0 || paraEnd <= paraStart {
			paraStart, paraEnd = -1, -1
			return
		}
		pStart, pEnd := trimSpanBounds(text, paraStart, paraEnd)
		if pEnd > pStart {
			cls, reason := classifyOwnerParagraph(text[pStart:pEnd], echo)
			spans = append(spans, Span{Part: partIdx, Start: pStart, End: pEnd, Class: cls, Reason: reason})
		}
		paraStart, paraEnd = -1, -1
	}

	for pos < end {
		lineStart := pos
		nlRel := strings.IndexByte(text[pos:end], '\n')
		var lineEnd, nextPos int
		if nlRel >= 0 {
			lineEnd = pos + nlRel
			nextPos = lineEnd + 1
		} else {
			lineEnd = end
			nextPos = end
		}
		if strings.TrimSpace(text[lineStart:lineEnd]) == "" {
			flushPara()
		} else {
			if paraStart < 0 {
				paraStart = lineStart
			}
			paraEnd = lineEnd
		}
		pos = nextPos
	}
	flushPara()
	return spans
}

func trimSpanBounds(s string, start, end int) (int, int) {
	for start < end && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\r' || s[end-1] == '\n') {
		end--
	}
	return start, end
}

var (
	logTimestampPrefixRe = regexp.MustCompile(`^(?:\[?\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}|\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\b)`)
	logLevelPrefixRe     = regexp.MustCompile(`^(?:\[)?(?:INFO|WARN|WARNING|ERROR|ERR|DEBUG|TRACE|FATAL|PANIC|CRITICAL)(?:\])?(?:[:\s\t]|$)`)
	escapedControlRe     = regexp.MustCompile(`\[U\+(?:200B|2060|FEFF|202[A-E]|206[6-9]|200[EF]|061C)\]`)
)

func classifyOwnerParagraph(para string, echo *EchoWindow) (SpanClass, string) {
	lines := nonEmptyLines(para)
	if len(lines) == 0 {
		return SpanPaste, "empty"
	}

	// 3a. quote: >= 50% of non-empty lines start with '>'.
	quoteLines := 0
	for _, ln := range lines {
		if strings.HasPrefix(ln, ">") {
			quoteLines++
		}
	}
	if quoteLines*2 >= len(lines) {
		return SpanPaste, "quote"
	}

	// 3b. log: >= 3 non-empty lines and >= 50% start with log/diff/code/table prefixes.
	if len(lines) >= 3 {
		logLines := 0
		for _, ln := range lines {
			if isLogLikeLine(ln) {
				logLines++
			}
		}
		if logLines*2 >= len(lines) {
			return SpanPaste, "log"
		}
	}

	// 3c. long: > 2000 runes.
	runeCount := utf8.RuneCountInString(para)
	if runeCount > ownerParaMaxRunes {
		return SpanPaste, "long"
	}

	// 3d. control: raw bidi controls or U+200B, U+2060, U+FEFF, OR disk-escaped [U+XXXX] equivalents.
	if containsControlCharOrEscaped(para) {
		return SpanPaste, "control"
	}

	// 3e. echo: >= 80 runes and >= 80% shingle overlap with previous 20 turns' assistant/tool spans.
	if runeCount >= echoMinRunes && echo != nil && echo.OverlapRatio(para) >= echoMinOverlap {
		return SpanPaste, "echo"
	}

	return SpanOwner, "owner"
}

func nonEmptyLines(s string) []string {
	var out []string
	for ln := range strings.SplitSeq(s, "\n") {
		tr := strings.TrimSpace(ln)
		if tr != "" {
			out = append(out, tr)
		}
	}
	return out
}

func isLogLikeLine(trimmed string) bool {
	if strings.HasPrefix(trimmed, "at ") ||
		strings.HasPrefix(trimmed, `File "`) ||
		strings.HasPrefix(trimmed, "+++") ||
		strings.HasPrefix(trimmed, "---") ||
		strings.HasPrefix(trimmed, "@@") ||
		strings.HasPrefix(trimmed, "{") ||
		strings.HasPrefix(trimmed, "}") ||
		strings.HasPrefix(trimmed, "[") ||
		strings.HasPrefix(trimmed, "|") {
		return true
	}
	if logTimestampPrefixRe.MatchString(trimmed) || logLevelPrefixRe.MatchString(trimmed) {
		return true
	}
	return false
}

func containsControlCharOrEscaped(s string) bool {
	for _, r := range s {
		switch {
		case r == 0x200B || r == 0x2060 || r == 0xFEFF:
			return true
		case r == 0x061C || r == 0x200E || r == 0x200F:
			return true
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
			return true
		}
	}
	if strings.Contains(s, "[U+") && escapedControlRe.MatchString(s) {
		return true
	}
	return false
}

// applyOversizedOwnerCap implements P0.3 rule 4: if remaining owner text across
// the turn exceeds 6000 runes, keep whole leading paragraphs up to 600 cumulative
// runes, plus the final paragraph if it is <= 600 runes; mark the rest as SpanPaste ("bulk").
func applyOversizedOwnerCap(t *SessionTurn, spans []Span) {
	var ownerIndices []int
	totalRunes := 0
	runeCounts := make([]int, len(spans))
	for i, sp := range spans {
		if sp.Class != SpanOwner {
			continue
		}
		rc := utf8.RuneCountInString(SpanText(t, sp))
		runeCounts[i] = rc
		totalRunes += rc
		ownerIndices = append(ownerIndices, i)
	}
	if totalRunes <= ownerTurnMaxRunes || len(ownerIndices) == 0 {
		return
	}
	keep := make(map[int]bool, len(ownerIndices))
	cum := 0
	for _, idx := range ownerIndices {
		rc := runeCounts[idx]
		if cum+rc <= ownerTurnKeepRunes {
			keep[idx] = true
			cum += rc
		} else {
			break
		}
	}
	lastIdx := ownerIndices[len(ownerIndices)-1]
	if runeCounts[lastIdx] <= ownerTurnKeepRunes {
		keep[lastIdx] = true
	}
	for _, idx := range ownerIndices {
		if !keep[idx] {
			spans[idx].Class = SpanPaste
			spans[idx].Reason = "bulk"
		}
	}
}
