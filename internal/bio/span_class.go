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

// SpanClassifierVersion identifies the deterministic span classifier ruleset.
const SpanClassifierVersion = "span-class@1.2"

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
	Part       int // content_parts index; -1 = plain content string
	Start, End int // byte offsets in that part's text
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

const (
	maxEchoShinglesPerTurn = 16384
	fnvOffset64            = 14695981039346656037
	fnvPrime64             = 1099511628211
)

// shingles5RuneAll computes distinct 5-rune FNV-1a hashes for echo detection without
// the 512-hash sketch truncation (P1-3), bounded per turn to prevent unbounded memory.
// Inlines 64-bit FNV-1a directly to avoid 16k heap interface allocations per turn.
func shingles5RuneAll(text string, maxKeep int) []uint64 {
	norm := NormalizeForShingles(text)
	if norm == "" {
		return nil
	}
	runes := []rune(norm)
	if len(runes) < shingleWindowRunes {
		return []uint64{fnv1a64String(norm)}
	}
	nWin := len(runes) - shingleWindowRunes + 1
	capHint := nWin
	if maxKeep > 0 && capHint > maxKeep {
		capHint = maxKeep
	}
	seen := make(map[uint64]struct{}, capHint)
	var buf [utf8.UTFMax]byte
	for i := 0; i <= len(runes)-shingleWindowRunes; i++ {
		if maxKeep > 0 && len(seen) >= maxKeep {
			break
		}
		h := uint64(fnvOffset64)
		for j := 0; j < shingleWindowRunes; j++ {
			r := runes[i+j]
			if r < utf8.RuneSelf {
				h ^= uint64(byte(r))
				h *= fnvPrime64
			} else {
				n := utf8.EncodeRune(buf[:], r)
				for k := 0; k < n; k++ {
					h ^= uint64(buf[k])
					h *= fnvPrime64
				}
			}
		}
		seen[h] = struct{}{}
	}
	out := make([]uint64, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	return out
}

// RecordTurn appends assistant and tool spans from t into the sliding echo window.
// Lock 3 R2-P1-2: SpanAssistant and SpanTool have independent budgets (maxEchoShinglesPerTurn each)
// so a large tool output can never starve subsequent SpanAssistant text in the same turn.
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
	asstAdded := 0
	toolAdded := 0
	recordClass := func(targetClass SpanClass, added *int) {
		for _, sp := range spans {
			if sp.Class != targetClass {
				continue
			}
			txt := SpanText(t, sp)
			if strings.TrimSpace(txt) == "" {
				continue
			}
			rem := maxEchoShinglesPerTurn - *added
			if rem <= 0 {
				continue
			}
			for _, h := range shingles5RuneAll(txt, rem) {
				if _, exists := turnSet[h]; !exists {
					turnSet[h] = struct{}{}
					(*added)++
					if *added >= maxEchoShinglesPerTurn {
						break
					}
				}
			}
		}
	}
	recordClass(SpanAssistant, &asstAdded)
	recordClass(SpanTool, &toolAdded)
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

// OverlapRatio returns the fraction of text's 5-rune shingles present in the window (P1-3).
func (w *EchoWindow) OverlapRatio(text string) float64 {
	if w == nil || len(w.counts) == 0 {
		return 0
	}
	sh := shingles5RuneAll(text, maxEchoShinglesPerTurn)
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

// hasInvalidContentParts reports whether ContentObj contains a "content_parts" key
// whose value is NOT a valid JSON array (P2: fail closed to SpanPaste instead of falling back).
func hasInvalidContentParts(t *SessionTurn) bool {
	if t == nil || t.ContentObj == nil {
		return false
	}
	raw, exists := t.ContentObj["content_parts"]
	if !exists || raw == nil {
		return false
	}
	_, isSlice := raw.([]any)
	return !isSlice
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
		if hasInvalidContentParts(t) {
			if t.Content != "" {
				return []Span{{Part: -1, Start: 0, End: len(t.Content), Class: SpanPaste, Reason: "invalid-content-parts"}}
			}
			return []Span{{Part: -1, Start: 0, End: 0, Class: SpanPaste, Reason: "invalid-content-parts"}}
		}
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
	preamble   bool
}

var harnessTagNames = []string{
	"system-reminder",
	"system_message",
	"pasted_content",
	"command-message",
	"local-command-stdout",
	"tool_result",
	"function_results",
}

// untrustedContentHarnessTags carry arbitrary untrusted payloads that may contain forged
// closing tags; match with strings.LastIndex so a forged early closer cannot escape (P1-1).
var untrustedContentHarnessTags = map[string]bool{
	"system_message":       true,
	"pasted_content":       true,
	"tool_result":          true,
	"function_results":     true,
	"local-command-stdout": true,
}

// asciiLower folds ONLY ASCII 'A'..'Z' to 'a'..'z', strictly preserving byte length
// and byte offsets across all UTF-8 inputs (fixes P0-1 Kelvin K / Turkish İ / Ⱥ drift).
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func extractEnvelopeNonce(header string) string {
	idx := strings.Index(header, "nonce=")
	if idx < 0 {
		return ""
	}
	rest := header[idx+len("nonce="):]
	end := 0
	for end < len(rest) {
		c := rest[end]
		if c == ' ' || c == '\t' || c == '>' || c == '\n' || c == '\r' {
			break
		}
		end++
	}
	return rest[:end]
}

// extendSystemMessageLeadIn extends a <SYSTEM_MESSAGE> region start backward to
// include an inline or immediately preceding "The following is a <SYSTEM_MESSAGE>..." lead-in line.
func extendSystemMessageLeadIn(low string, regionStart, minStart int) int {
	// Case 1: <SYSTEM_MESSAGE> matched inline inside the lead-in line itself
	// ("The following is a <SYSTEM_MESSAGE> not actually sent by the user.").
	sameLineStart := minStart
	if prevNL := strings.LastIndexByte(low[minStart:regionStart], '\n'); prevNL >= 0 {
		sameLineStart = minStart + prevNL + 1
	}
	sameLineEnd := len(low)
	if nextNL := strings.IndexByte(low[regionStart:], '\n'); nextNL >= 0 {
		sameLineEnd = regionStart + nextNL
	}
	if strings.HasPrefix(strings.TrimSpace(low[sameLineStart:sameLineEnd]), "the following is a <system_message>") {
		return sameLineStart
	}

	// Case 2: <SYSTEM_MESSAGE> is on its own line; scan immediately preceding non-blank line.
	cur := sameLineStart
	if cur > minStart && low[cur-1] == '\n' {
		cur--
	}
	for cur > minStart {
		prevNL := strings.LastIndexByte(low[minStart:cur], '\n')
		var lineStart int
		if prevNL < 0 {
			lineStart = minStart
		} else {
			lineStart = minStart + prevNL + 1
		}
		trimmed := strings.TrimSpace(low[lineStart:cur])
		if trimmed == "" {
			if prevNL < 0 {
				break
			}
			cur = minStart + prevNL
			continue
		}
		if strings.HasPrefix(trimmed, "the following is a <system_message>") {
			return lineStart
		}
		break
	}
	return regionStart
}

// findNextLineHarness scans forward from `from` (O(N) amortized) for line-start harness
// blocks: bracketed client headers (`[<Client>: ...]` / `[Notice ...]` / `[System ...]`
// / `[Your SOUL.md ...]`, matching clientHeaderBracketRe, with optional `<<<`..`>>>`
// fenced body) and `──── From:` / `---- From:` agent-mail headers.
func findNextLineHarness(s, low string, from int) (start, end int, found bool) {
	n := len(s)
	pos := from
	// Align to start of current or next line.
	if pos > 0 && s[pos-1] != '\n' {
		if nl := strings.IndexByte(s[pos:], '\n'); nl >= 0 {
			pos += nl + 1
		} else {
			return -1, -1, false
		}
	}
	const boxDash4 = "────" // 4x U+2500 (12 UTF-8 bytes)
	for pos < n {
		lineStart := pos
		nl := strings.IndexByte(s[pos:], '\n')
		var lineEnd, nextPos int
		if nl >= 0 {
			lineEnd = pos + nl
			nextPos = lineEnd + 1
		} else {
			lineEnd = n
			nextPos = n
		}
		lineLow := strings.TrimLeft(low[lineStart:lineEnd], " \t")
		lineRaw := strings.TrimLeft(s[lineStart:lineEnd], " \t")
		leadWS := len(s[lineStart:lineEnd]) - len(lineRaw)

		// 1. Bracketed client system header blocks ([<Client>: ...] / [Notice ...] / [System ...] / [Your SOUL.md ...] / [Agent mail ...]),
		// matching the exact clientHeaderBracketRe whitelist used by CleanHumanUtterance (preserving user [TODO] and [link](...)).
		if clientHeaderBracketRe.MatchString(lineRaw) {
			regEnd := nextPos
			checkFence := true
			endBracket := findMatchingBracket(lineRaw, 4000)
			if endBracket > 0 {
				closePos := lineStart + leadWS + endBracket + 1
				afterBracket := strings.TrimSpace(s[closePos:lineEnd])
				if afterBracket != "" && afterBracket != "<<<" {
					// Bracket closed mid-line before genuine text on the same line:
					// strip only the bracketed header and trailing spaces.
					regEnd = closePos
					for regEnd < lineEnd && (s[regEnd] == ' ' || s[regEnd] == '\t') {
						regEnd++
					}
					checkFence = false
				}
			} else {
				// Bracket is unclosed on this line: scan until closing ']' line or blank line.
				scan := nextPos
				for scan < n {
					snl := strings.IndexByte(s[scan:], '\n')
					var sEnd, sNext int
					if snl >= 0 {
						sEnd = scan + snl
						sNext = sEnd + 1
					} else {
						sEnd = n
						sNext = n
					}
					st := strings.TrimSpace(s[scan:sEnd])
					if st == "" {
						break
					}
					regEnd = sNext
					if strings.HasSuffix(st, "]") {
						break
					}
					scan = sNext
				}
			}
			// Check whether a fenced `<<<` ... `>>>` payload immediately follows.
			if checkFence {
				fenceScan := regEnd
				for fenceScan < n {
					fnl := strings.IndexByte(s[fenceScan:], '\n')
					var fEnd, fNext int
					if fnl >= 0 {
						fEnd = fenceScan + fnl
						fNext = fEnd + 1
					} else {
						fEnd = n
						fNext = n
					}
					ft := strings.TrimSpace(s[fenceScan:fEnd])
					if ft == "" {
						fenceScan = fNext
						continue
					}
					if ft == "<<<" {
						// Scan through matching `>>>` on its own line (or EOF if unclosed).
						regEnd = n
						closeScan := fNext
						for closeScan < n {
							cnl := strings.IndexByte(s[closeScan:], '\n')
							var cEnd, cNext int
							if cnl >= 0 {
								cEnd = closeScan + cnl
								cNext = cEnd + 1
							} else {
								cEnd = n
								cNext = n
							}
							if strings.TrimSpace(s[closeScan:cEnd]) == ">>>" {
								regEnd = cNext
								break
							}
							closeScan = cNext
						}
					}
					break
				}
			}
			return lineStart, regEnd, true
		}

		// 2. Agent-mail header: `──── From:` or `---- From:`
		if strings.HasPrefix(lineRaw, boxDash4+" From:") || strings.HasPrefix(lineLow, "---- from:") {
			regEnd := nextPos
			scan := nextPos
			foundRule := false
			for scan < n {
				snl := strings.IndexByte(s[scan:], '\n')
				var sEnd, sNext int
				if snl >= 0 {
					sEnd = scan + snl
					sNext = sEnd + 1
				} else {
					sEnd = n
					sNext = n
				}
				st := strings.TrimSpace(s[scan:sEnd])
				if strings.HasPrefix(st, boxDash4+boxDash4) || strings.HasPrefix(st, "--------") {
					regEnd = sNext
					foundRule = true
					break
				}
				scan = sNext
			}
			if !foundRule {
				// No closing rule: consume through the first blank line (paragraph).
				scan = nextPos
				for scan < n {
					snl := strings.IndexByte(s[scan:], '\n')
					var sEnd, sNext int
					if snl >= 0 {
						sEnd = scan + snl
						sNext = sEnd + 1
					} else {
						sEnd = n
						sNext = n
					}
					if strings.TrimSpace(s[scan:sEnd]) == "" {
						regEnd = sNext
						break
					}
					regEnd = sNext
					scan = sNext
				}
			}
			return lineStart, regEnd, true
		}

		pos = nextPos
	}
	return -1, -1, false
}

// findHarnessRegions locates all spotlighting envelopes, harness tag regions
// (including <SYSTEM_MESSAGE> with lead-in), bracketed client headers, and
// agent-mail headers in s in O(N) time with byte-offset-safe ASCII folding (P0-1, P1-1, P2).
// Unclosed regions extend to len(s).
func findHarnessRegions(s string) []byteRange {
	var out []byteRange
	low := asciiLower(s)
	n := len(s)
	pos := 0

	// Per-tag next-match cache avoids O(N*K) quadratic rescans on tag-heavy inputs.
	nextEnv := -2
	nextLineStart, nextLineEnd := -2, -2
	nextTag := make([]int, len(harnessTagNames))
	for i := range nextTag {
		nextTag[i] = -2
	}

	findNextTag := func(ti, from int) int {
		needle := "<" + harnessTagNames[ti]
		searchFrom := from
		for searchFrom < n {
			rel := strings.Index(low[searchFrom:], needle)
			if rel < 0 {
				return -1
			}
			cand := searchFrom + rel
			after := cand + len(needle)
			if after < n {
				c := low[after]
				if c == '>' || c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '/' {
					return cand
				}
			}
			searchFrom = cand + len(needle)
		}
		return -1
	}

	for pos < n {
		bestStart := -1
		bestKind := ""
		bestTag := ""

		if nextEnv == -2 || (nextEnv >= 0 && nextEnv < pos) {
			if rel := strings.Index(s[pos:], "<<<SULA-BIO-DATA"); rel >= 0 {
				nextEnv = pos + rel
			} else {
				nextEnv = -1
			}
		}
		if nextEnv >= 0 {
			bestStart = nextEnv
			bestKind = "envelope"
		}
		if nextLineStart == -2 || (nextLineStart >= 0 && nextLineStart < pos) {
			if ls, le, ok := findNextLineHarness(s, low, pos); ok {
				nextLineStart, nextLineEnd = ls, le
			} else {
				nextLineStart, nextLineEnd = -1, -1
			}
		}
		if nextLineStart >= 0 && (bestStart < 0 || nextLineStart < bestStart) {
			bestStart = nextLineStart
			bestKind = "line_harness"
		}
		for ti, tag := range harnessTagNames {
			if nextTag[ti] == -2 || (nextTag[ti] >= 0 && nextTag[ti] < pos) {
				nextTag[ti] = findNextTag(ti, pos)
			}
			if cand := nextTag[ti]; cand >= 0 && (bestStart < 0 || cand < bestStart) {
				bestStart = cand
				bestKind = "tag"
				bestTag = tag
			}
		}
		if bestStart < 0 {
			break
		}

		regionStart := bestStart
		var regionEnd int
		isPreamble := false
		if bestKind == "envelope" {
			// P1-1: Require closer's nonce to match opener's nonce (when opener carries one).
			openHdrEnd := n
			if gt := strings.Index(s[bestStart:], ">>>"); gt >= 0 {
				openHdrEnd = bestStart + gt + 3
			}
			openNonce := extractEnvelopeNonce(s[bestStart:openHdrEnd])
			closeNeedle := "<<<END-SULA-BIO-DATA"
			searchFrom := openHdrEnd
			regionEnd = n
			for searchFrom < n {
				cRel := strings.Index(s[searchFrom:], closeNeedle)
				if cRel < 0 {
					break
				}
				closeStart := searchFrom + cRel
				gtRel := strings.Index(s[closeStart:], ">>>")
				if gtRel < 0 {
					break
				}
				closeEnd := closeStart + gtRel + 3
				if openNonce == "" || extractEnvelopeNonce(s[closeStart:closeEnd]) == openNonce {
					regionEnd = closeEnd
					break
				}
				searchFrom = closeEnd
			}
		} else if bestKind == "line_harness" {
			regionEnd = nextLineEnd
			isPreamble = true
		} else {
			if bestTag == "system_message" {
				regionStart = extendSystemMessageLeadIn(low, bestStart, pos)
				isPreamble = true
			} else if bestTag == "system-reminder" || bestTag == "command-message" {
				isPreamble = true
			}
			closeTag := "</" + bestTag + ">"
			if gtRel := strings.IndexByte(s[bestStart:], '>'); gtRel >= 0 {
				bodyStart := bestStart + gtRel + 1
				var cRel int
				if untrustedContentHarnessTags[bestTag] {
					// P1-1: LastIndex defeats forged closing tags inside untrusted payloads.
					cRel = strings.LastIndex(low[bodyStart:], closeTag)
				} else {
					cRel = strings.Index(low[bodyStart:], closeTag)
				}
				if cRel >= 0 {
					regionEnd = bodyStart + cRel + len(closeTag)
				} else {
					regionEnd = n
				}
			} else {
				regionEnd = n
			}
		}

		out = append(out, byteRange{start: regionStart, end: regionEnd, reason: "harness", preamble: isPreamble})
		pos = regionEnd
	}
	return out
}

// StripSessionPreviewPreambles removes span-class@1.2 harness preambles
// (<SYSTEM_MESSAGE> with optional lead-in, [Agent mail. ...] / whitelisted
// bracketed client headers with optional <<<...>>> fences, ──── From: / ---- From:
// agent-mail headers, and <system-reminder> / <command-message> blocks) from
// session preview/snippet text without mutating stored session files.
func StripSessionPreviewPreambles(text string) string {
	if text == "" {
		return ""
	}
	regions := findHarnessRegions(text)
	if len(regions) == 0 {
		return text
	}
	hasPreamble := false
	for _, r := range regions {
		if r.preamble {
			hasPreamble = true
			break
		}
	}
	if !hasPreamble {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	cur := 0
	for _, r := range regions {
		if !r.preamble {
			continue
		}
		if r.start > cur {
			seg := text[cur:r.start]
			if b.Len() > 0 && len(seg) > 0 && !strings.HasSuffix(b.String(), "\n") && !strings.HasPrefix(seg, "\n") {
				b.WriteByte('\n')
			}
			b.WriteString(seg)
		}
		if r.end > cur {
			cur = r.end
		}
	}
	if cur < len(text) {
		seg := text[cur:]
		if b.Len() > 0 && len(seg) > 0 && !strings.HasSuffix(b.String(), "\n") && !strings.HasPrefix(seg, "\n") {
			b.WriteByte('\n')
		}
		b.WriteString(seg)
	}
	return strings.TrimSpace(b.String())
}

// stripSystemMessageBlocks removes <SYSTEM_MESSAGE> regions (including optional
// "The following is a <SYSTEM_MESSAGE>..." lead-in) without altering other blocks.
func stripSystemMessageBlocks(text string) string {
	low := asciiLower(text)
	n := len(text)
	var b strings.Builder
	b.Grow(n)
	pos := 0
	const openNeedle = "<system_message"
	const closeNeedle = "</system_message>"
	for pos < n {
		rel := strings.Index(low[pos:], openNeedle)
		if rel < 0 {
			b.WriteString(text[pos:])
			break
		}
		cand := pos + rel
		after := cand + len(openNeedle)
		if after >= n || !(low[after] == '>' || low[after] == ' ' || low[after] == '\t' || low[after] == '\n' || low[after] == '\r' || low[after] == '/') {
			b.WriteString(text[pos:after])
			pos = after
			continue
		}
		regStart := extendSystemMessageLeadIn(low, cand, pos)
		if regStart > pos {
			b.WriteString(text[pos:regStart])
		}
		gtRel := strings.IndexByte(text[cand:], '>')
		if gtRel < 0 {
			pos = n
			break
		}
		bodyStart := cand + gtRel + 1
		cRel := strings.LastIndex(low[bodyStart:], closeNeedle)
		if cRel < 0 {
			pos = n
			break
		}
		pos = bodyStart + cRel + len(closeNeedle)
	}
	return strings.TrimSpace(b.String())
}

func offsetInRanges(pos int, ranges []byteRange) (int, bool) {
	for i, r := range ranges {
		if pos >= r.start && pos < r.end {
			return i, true
		}
		if r.start > pos {
			break
		}
	}
	return -1, false
}

// findFencedRegionsFull locates markdown fenced code blocks (``` or ~~~) across the
// full text in a single pass, ignoring fence openers that lie inside harness regions
// so a harness tag inside a code fence never breaks the open fence (P1-2 / Lock 3 P2 moving cursor).
func findFencedRegionsFull(s string, harness []byteRange) []byteRange {
	var out []byteRange
	end := len(s)
	pos := 0
	hi := 0
	for pos < end {
		for hi < len(harness) && harness[hi].end <= pos {
			hi++
		}
		if hi < len(harness) && pos >= harness[hi].start && pos < harness[hi].end {
			// Advance to the next line after the harness region ends.
			pos = harness[hi].end
			if nlRel := strings.IndexByte(s[pos:end], '\n'); nlRel >= 0 {
				pos += nlRel + 1
			} else {
				pos = end
			}
			continue
		}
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
			blockEnd := end // unclosed extends to end of text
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

// mergePasteRanges merges sorted/unsorted harness + fence ranges into sorted disjoint ranges.
func mergePasteRanges(a, b []byteRange) []byteRange {
	all := make([]byteRange, 0, len(a)+len(b))
	all = append(all, a...)
	all = append(all, b...)
	if len(all) <= 1 {
		return all
	}
	slices.SortFunc(all, func(x, y byteRange) int {
		if x.start != y.start {
			return x.start - y.start
		}
		return y.end - x.end
	})
	merged := []byteRange{all[0]}
	for _, r := range all[1:] {
		last := &merged[len(merged)-1]
		if r.start <= last.end {
			if r.end > last.end {
				last.end = r.end
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged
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

	// Step 1 & Step 2 (P1-2): Compute harness regions, then parse fences over the full
	// text ignoring openers inside harness regions, merge both sets, and segment only
	// the complement into paragraphs.
	harness := findHarnessRegions(text)
	fences := findFencedRegionsFull(text, harness)
	excluded := mergePasteRanges(harness, fences)

	cur := 0
	for _, ex := range excluded {
		if ex.start > cur {
			spans = append(spans, segmentParagraphs(partIdx, text, cur, ex.start, echo)...)
		}
		if ex.end > ex.start {
			spans = append(spans, Span{Part: partIdx, Start: ex.start, End: ex.end, Class: SpanPaste, Reason: ex.reason})
		}
		cur = ex.end
	}
	if cur < len(text) {
		spans = append(spans, segmentParagraphs(partIdx, text, cur, len(text), echo)...)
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
