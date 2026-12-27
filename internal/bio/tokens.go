package bio

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// DefaultMCPAssocBudgetTokens is the Phase 0 default MCP bio_associate token budget.
	DefaultMCPAssocBudgetTokens = 1200
	MinAssocBudgetTokens        = 200
	MaxAssocBudgetTokens        = 8000
	ChromeReserveTokens         = 120
	MaxChromeReserveBytes       = 360
)

// Budget constrains rendered output in tokens and/or UTF-8 bytes.
// A zero value in either dimension leaves that dimension unconstrained.
type Budget struct {
	Tokens int
	Bytes  int
}

// IsZero reports whether both dimensions are unconstrained.
func (b Budget) IsZero() bool {
	return b.Tokens <= 0 && b.Bytes <= 0
}

// ItemCap returns floor(25%) of each nonzero dimension (P0.2/P0.4).
func (b Budget) ItemCap() Budget {
	return Budget{
		Tokens: b.Tokens / 4,
		Bytes:  b.Bytes / 4,
	}
}

// ChromeReserve returns the reserved chrome budget: 120 tokens (when Tokens>0)
// and min(360, floor(25%)) bytes (when Bytes>0).
func (b Budget) ChromeReserve() Budget {
	var r Budget
	if b.Tokens > 0 {
		r.Tokens = min(ChromeReserveTokens, b.Tokens)
	}
	if b.Bytes > 0 {
		r.Bytes = min(MaxChromeReserveBytes, b.Bytes/4)
	}
	return r
}

// ItemBudget returns the remaining budget available for items after subtracting ChromeReserve.
func (b Budget) ItemBudget() Budget {
	res := b.ChromeReserve()
	var out Budget
	if b.Tokens > 0 {
		out.Tokens = max(1, b.Tokens-res.Tokens)
	}
	if b.Bytes > 0 {
		out.Bytes = max(64, b.Bytes-res.Bytes)
	}
	return out
}

// Fits reports whether (tokens, bytes) fits within every nonzero dimension of b.
func (b Budget) Fits(tokens, bytes int) bool {
	if b.Tokens > 0 && tokens > b.Tokens {
		return false
	}
	if b.Bytes > 0 && bytes > b.Bytes {
		return false
	}
	return true
}

// EstimateTokens computes deterministic token counts by summing milli-tokens
// per rune and taking ceil(sum/1000) per P0.4:
//   - ASCII letter or space: 250 mt
//   - Other ASCII (digits, punctuation, newline): 500 mt
//   - Han, Hiragana, Katakana, Hangul, U+3000-303F, U+FF00-FFEF: 1000 mt
//   - Any other valid rune: 750 mt
//   - Invalid UTF-8 byte: 1000 mt
func EstimateTokens(s string) int {
	if s == "" {
		return 0
	}
	var sum int64
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			sum += 1000
			i++
			continue
		}
		sum += int64(runeMilliTokens(r))
		i += size
	}
	return int((sum + 999) / 1000)
}

func runeMilliTokens(r rune) int {
	if r < 128 {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == ' ' {
			return 250
		}
		return 500
	}
	if unicode.Is(unicode.Han, r) ||
		unicode.Is(unicode.Hiragana, r) ||
		unicode.Is(unicode.Katakana, r) ||
		unicode.Is(unicode.Hangul, r) ||
		(r >= 0x3000 && r <= 0x303F) ||
		(r >= 0xFF00 && r <= 0xFFEF) {
		return 1000
	}
	return 750
}

// ClipToBudget clips text at a valid UTF-8 rune boundary so the result
// (including its mandatory clip marker `[+<n> tok: bio_recall <handle>]`)
// fits strictly within every nonzero dimension of cap.
func ClipToBudget(text string, cap Budget, handle string) (clipped string, wasClipped bool, omittedTokens int) {
	if cap.IsZero() {
		return text, false, 0
	}
	totalToks := EstimateTokens(text)
	if cap.Fits(totalToks, len(text)) {
		return text, false, 0
	}
	if strings.TrimSpace(handle) == "" {
		handle = "ref"
	}

	// Collect valid rune boundary byte offsets and cumulative milli-tokens.
	offsets := make([]int, 0, len(text)/2+2)
	cumMT := make([]int64, 0, len(text)/2+2)
	offsets = append(offsets, 0)
	cumMT = append(cumMT, 0)
	var acc int64
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 {
			acc += 1000
			i++
		} else {
			acc += int64(runeMilliTokens(r))
			i += size
		}
		offsets = append(offsets, i)
		cumMT = append(cumMT, acc)
	}

	makeMarker := func(omitted int) string {
		if omitted < 1 {
			omitted = 1
		}
		return fmt.Sprintf(" [+%d tok: bio_recall %s]", omitted, handle)
	}

	// Binary search for the longest prefix such that prefix + marker fits cap.
	lo, hi := 0, len(offsets)-1
	best := -1
	bestOut := ""
	bestOmitted := totalToks
	for lo <= hi {
		mid := (lo + hi) / 2
		pref := strings.TrimRight(text[:offsets[mid]], " \t\n\r")
		prefToks := int((cumMT[mid] + 999) / 1000)
		omitted := max(1, totalToks-prefToks)
		marker := makeMarker(omitted)
		cand := pref + marker
		if pref == "" {
			cand = strings.TrimLeft(marker, " ")
		}
		if cap.Fits(EstimateTokens(cand), len(cand)) {
			best = mid
			bestOut = cand
			bestOmitted = omitted
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if best >= 0 {
		return bestOut, true, bestOmitted
	}

	// Extreme tiny cap fallback: emit shortest clip marker that fits, or truncate marker safely.
	short := strings.TrimLeft(makeMarker(max(1, totalToks)), " ")
	if cap.Fits(EstimateTokens(short), len(short)) {
		return short, true, max(1, totalToks)
	}
	// Fit within rune boundary if cap is smaller than even the marker.
	maxBytes := cap.Bytes
	if maxBytes <= 0 {
		maxBytes = len(short)
	}
	cut := 0
	for i := 0; i < len(short); {
		_, sz := utf8.DecodeRuneInString(short[i:])
		cand := short[:i+sz]
		if !cap.Fits(EstimateTokens(cand), len(cand)) {
			break
		}
		cut = i + sz
		i += sz
	}
	return short[:cut], true, max(1, totalToks)
}
