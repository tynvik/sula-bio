package bio

import (
	"hash/fnv"
	"slices"
	"strings"
	"unicode"
)

// RecallTokenizerVersion identifies the deterministic tokenizer used by recall-v1 (P2.2).
const RecallTokenizerVersion = "recall-tok@1"

// isCJKRecallRune reports whether r belongs to Han, Hiragana, Katakana, Hangul,
// or Japanese prolonged sound marks (U+30FC / U+FF70, Lock 3 P2-14).
func isCJKRecallRune(r rune) bool {
	return unicode.Is(unicode.Han, r) ||
		unicode.Is(unicode.Hiragana, r) ||
		unicode.Is(unicode.Katakana, r) ||
		unicode.Is(unicode.Hangul, r) ||
		r == 0x30FC || r == 0xFF70
}

func foldFullwidthRune(r rune) rune {
	if r >= 0xFF01 && r <= 0xFF5E {
		return r - 0xFEE0
	}
	if r == 0x3000 {
		return ' '
	}
	return r
}

// NormalizeRecallText applies recall-tok@1 character normalization:
// map U+FF01-FF5E to ASCII and U+3000 to space, then lowercase.
func NormalizeRecallText(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		b.WriteRune(unicode.ToLower(foldFullwidthRune(r)))
	}
	return b.String()
}

func isASCIIWordRecallRune(r rune) bool {
	if isCJKRecallRune(r) {
		return false
	}
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// splitCamelSnakePieces splits a case-preserved non-CJK identifier run on
// underscores and camelCase boundaries, returning lowercased pieces of 2..64 runes.
func splitCamelSnakePieces(run []rune) []string {
	var out []string
	flushSeg := func(seg []rune) {
		if len(seg) < 2 {
			return
		}
		start := 0
		for i := 1; i < len(seg); i++ {
			prev := seg[i-1]
			cur := seg[i]
			split := false
			if (unicode.IsLower(prev) || unicode.IsDigit(prev)) && unicode.IsUpper(cur) {
				split = true
			} else if unicode.IsUpper(prev) && unicode.IsUpper(cur) && i+1 < len(seg) && unicode.IsLower(seg[i+1]) {
				split = true
			} else if unicode.IsLetter(prev) && unicode.IsDigit(cur) {
				split = true
			} else if unicode.IsDigit(prev) && unicode.IsLetter(cur) {
				split = true
			}
			if split {
				if i-start >= 2 && i-start <= 64 {
					out = append(out, strings.ToLower(string(seg[start:i])))
				}
				start = i
			}
		}
		if len(seg)-start >= 2 && len(seg)-start <= 64 {
			out = append(out, strings.ToLower(string(seg[start:])))
		}
	}

	segStart := 0
	for i, r := range run {
		if r == '_' {
			if i > segStart {
				flushSeg(run[segStart:i])
			}
			segStart = i + 1
		}
	}
	if len(run) > segStart {
		flushSeg(run[segStart:])
	}
	return out
}

// TokenizeRecall implements recall-tok@1 (P2.2):
//   - Map U+FF01-FF5E to ASCII and U+3000 to space.
//   - Non-CJK letter/digit/underscore runs of 2-64 runes emit the lowercased whole run
//     plus its distinct snake and camelCase pieces (2-64 runes).
//   - CJK runs emit overlapping bigrams; a 1-rune CJK run emits a unigram.
func TokenizeRecall(s string) []string {
	if s == "" {
		return nil
	}
	runes := make([]rune, 0, len(s))
	for _, r := range s {
		runes = append(runes, foldFullwidthRune(r))
	}
	var tokens []string
	n := len(runes)
	for i := 0; i < n; {
		r := runes[i]
		if isCJKRecallRune(r) {
			j := i + 1
			for j < n && isCJKRecallRune(runes[j]) {
				j++
			}
			run := runes[i:j]
			if len(run) == 1 {
				tokens = append(tokens, string(run))
			} else {
				for k := 0; k+1 < len(run); k++ {
					tokens = append(tokens, string(run[k:k+2]))
				}
			}
			i = j
			continue
		}
		if isASCIIWordRecallRune(r) {
			j := i + 1
			for j < n && isASCIIWordRecallRune(runes[j]) {
				j++
			}
			run := runes[i:j]
			if len(run) >= 2 && len(run) <= 64 {
				whole := strings.ToLower(string(run))
				tokens = append(tokens, whole)
				pieces := splitCamelSnakePieces(run)
				if len(pieces) > 0 {
					seen := map[string]struct{}{whole: {}}
					for _, p := range pieces {
						if _, dup := seen[p]; !dup {
							seen[p] = struct{}{}
							tokens = append(tokens, p)
						}
					}
				}
			}
			i = j
			continue
		}
		i++
	}
	return tokens
}

// TokenizeRecallUnique returns deduplicated recall-tok@1 tokens in sorted order.
func TokenizeRecallUnique(s string) []string {
	toks := TokenizeRecall(s)
	if len(toks) == 0 {
		return nil
	}
	slices.Sort(toks)
	return slices.Compact(toks)
}

// ComputeRecallShingles implements P2.4 shingles:
// normalize as in P2.2, collapse whitespace, take 5-rune windows, hash with
// FNV-1a 64, and retain up to the 512 smallest distinct hashes sorted ascending.
// Non-empty text under 5 runes produces one shingle.
func ComputeRecallShingles(s string) []uint64 {
	norm := NormalizeRecallText(s)
	if norm == "" {
		return nil
	}
	var collapsed []rune
	prevSpace := true
	for _, r := range norm {
		if unicode.IsSpace(r) {
			if !prevSpace {
				collapsed = append(collapsed, ' ')
				prevSpace = true
			}
			continue
		}
		collapsed = append(collapsed, r)
		prevSpace = false
	}
	if len(collapsed) > 0 && collapsed[len(collapsed)-1] == ' ' {
		collapsed = collapsed[:len(collapsed)-1]
	}
	if len(collapsed) == 0 {
		return nil
	}
	hashWindow := func(win []rune) uint64 {
		h := fnv.New64a()
		_, _ = h.Write([]byte(string(win)))
		return h.Sum64()
	}
	if len(collapsed) < 5 {
		return []uint64{hashWindow(collapsed)}
	}
	uniq := make(map[uint64]struct{}, min(len(collapsed)-4, 1024))
	for i := 0; i+5 <= len(collapsed); i++ {
		uniq[hashWindow(collapsed[i:i+5])] = struct{}{}
	}
	hashes := make([]uint64, 0, len(uniq))
	for v := range uniq {
		hashes = append(hashes, v)
	}
	slices.Sort(hashes)
	if len(hashes) > 512 {
		hashes = hashes[:512]
	}
	return hashes
}

// ShingleJaccard computes exact Jaccard similarity over two sorted unique shingle slices.
func ShingleJaccard(a, b []uint64) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	i, j, inter := 0, 0, 0
	for i < len(a) && j < len(b) {
		if a[i] == b[j] {
			inter++
			i++
			j++
		} else if a[i] < b[j] {
			i++
		} else {
			j++
		}
	}
	union := len(a) + len(b) - inter
	if union <= 0 {
		return 0
	}
	return float64(inter) / float64(union)
}
