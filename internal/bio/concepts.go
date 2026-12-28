package bio

import (
	"slices"
	"strings"
)

// ConceptCount pairs an active concept slug with its usage frequency.
type ConceptCount struct {
	Concept string `json:"concept"`
	Count   int    `json:"count"`
}

// ExtractConceptAliases derives canonical concept-drift merges from active
// state-law entries with subject_key == "concept.alias.<slug>" (SPEC-1.0 §5.6).
// Returns map[lowercase_alias] -> canonical_slug.
func ExtractConceptAliases(entries []EntryV4) map[string]string {
	return extractConceptAliasesFromFold(FoldEntriesV4(entries))
}

func extractConceptAliasesFromFold(fold FoldResult) map[string]string {
	aliases := make(map[string]string)
	for _, e := range fold.ActiveEntries {
		if e.EffectiveTemporalLaw() != "state" {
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

// ActiveTopConcepts returns up to limit (default 24) active concept slugs
// sorted by descending count then ascending lexicographical order, merging
// aliases declared via subject_key: "concept.alias.<slug>".
func ActiveTopConcepts(entries []EntryV4, limit int) []ConceptCount {
	return activeTopConceptsFromFold(FoldEntriesV4(entries), limit)
}

func activeTopConceptsFromFold(fold FoldResult, limit int) []ConceptCount {
	if limit <= 0 {
		limit = 24
	}
	aliases := extractConceptAliasesFromFold(fold)
	counts := make(map[string]int)
	for _, e := range fold.ActiveEntries {
		seenInEntry := make(map[string]bool)
		for _, c := range e.Concepts {
			norm := NormalizeNFC(strings.TrimSpace(c))
			if norm == "" {
				continue
			}
			if canon, ok := aliases[strings.ToLower(norm)]; ok {
				norm = canon
			}
			if !seenInEntry[norm] {
				seenInEntry[norm] = true
				counts[norm]++
			}
		}
	}
	out := make([]ConceptCount, 0, len(counts))
	for c, n := range counts {
		out = append(out, ConceptCount{Concept: c, Count: n})
	}
	slices.SortFunc(out, func(a, b ConceptCount) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		return strings.Compare(a.Concept, b.Concept)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// NearestConceptHints returns up to limit (default 8) existing concept slugs
// ordered by character n-gram similarity to cues (SPEC-1.0 §5.6) for associate
// vocab_hint when quiet: true.
func NearestConceptHints(cues []string, entries []EntryV4, limit int) []string {
	if limit <= 0 {
		limit = 8
	}
	top := ActiveTopConcepts(entries, 256)
	if len(top) == 0 {
		return nil
	}
	cueGrams := make(map[string]bool)
	for _, cue := range cues {
		for g := range charNGrams(cue) {
			cueGrams[g] = true
		}
	}
	type scored struct {
		concept string
		sim     float64
		count   int
	}
	list := make([]scored, 0, len(top))
	for _, cc := range top {
		cGrams := charNGrams(cc.Concept)
		sim := diceSimilarity(cueGrams, cGrams)
		list = append(list, scored{concept: cc.Concept, sim: sim, count: cc.Count})
	}
	slices.SortFunc(list, func(a, b scored) int {
		if a.sim != b.sim {
			if a.sim > b.sim {
				return -1
			}
			return 1
		}
		if a.count != b.count {
			return b.count - a.count
		}
		return strings.Compare(a.concept, b.concept)
	})
	if len(list) > limit {
		list = list[:limit]
	}
	out := make([]string, len(list))
	for i, item := range list {
		out[i] = item.concept
	}
	return out
}

func charNGrams(s string) map[string]bool {
	norm := strings.ToLower(NormalizeNFC(strings.TrimSpace(s)))
	norm = strings.NewReplacer("-", " ", "_", " ", "/", " ", ":", " ").Replace(norm)
	runes := []rune(norm)
	out := make(map[string]bool)
	if len(runes) == 0 {
		return out
	}
	if len(runes) == 1 {
		out[string(runes)] = true
		return out
	}
	for i := 0; i+2 <= len(runes); i++ {
		if runes[i] == ' ' && runes[i+1] == ' ' {
			continue
		}
		out[string(runes[i:i+2])] = true
	}
	for i := 0; i+3 <= len(runes); i++ {
		out[string(runes[i:i+3])] = true
	}
	return out
}

func diceSimilarity(a, b map[string]bool) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if b[k] {
			inter++
		}
	}
	return 2.0 * float64(inter) / float64(len(a)+len(b))
}
