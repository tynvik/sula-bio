package bio

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

const (
	conceptMaxTerms       = 8
	conceptOriginalWeight = 1.0
	conceptExpandedWeight = 0.6
)

type conceptEdge struct {
	To       string
	SourceID string
}

// QueryTerm represents one original or single-hop ConceptGraph-expanded query term.
type QueryTerm struct {
	Text     string
	Weight   float64
	Original bool
	Via      string // concept.alias.* entry ID producing this expansion
}

// ConceptGraph holds bidirectional single-hop concept alias edges derived
// exclusively from trusted active state concept.alias.<slug> entries.
// It is strictly a retrieval-path structure and must NEVER be reached from
// slot-folding paths (enforced by TestArchConceptGraphIsolatedFromFold).
type ConceptGraph struct {
	adj    map[string][]conceptEdge // bidirectional, sorted & deduplicated by (To, SourceID)
	digest string
}

// isProcessConceptTag rejects workflow/lifecycle tags from becoming concept aliases.
func isProcessConceptTag(tag string) bool {
	switch tag {
	case "reviewed", "resolved", "superseded", "contested", "draft", "wip", "archived", "deprecated", "needs-review", "pinned":
		return true
	default:
		return false
	}
}

// BuildConceptGraph builds a retrieval-only bidirectional ConceptGraph from
// active, non-contested, trusted state concept.alias.<slug> entries in fold.
func BuildConceptGraph(fold FoldResult) *ConceptGraph {
	return BuildConceptGraphFromEntries(fold.ActiveEntries, fold.ContestedSet)
}

// BuildConceptGraphScoped builds a ConceptGraph restricted to entries allowed
// by scope (preventing out-of-scope concept alias leakage on peer queries).
func BuildConceptGraphScoped(fold FoldResult, amend AmendOverlay, scope *PeerScope) *ConceptGraph {
	if scope == nil {
		return BuildConceptGraph(fold)
	}
	allowed := make([]EntryV4, 0, len(fold.ActiveEntries))
	for _, e := range fold.ActiveEntries {
		if scope.AllowsEntry(e, EffectiveSubjectKey(e, amend)) {
			allowed = append(allowed, e)
		}
	}
	return BuildConceptGraphFromEntries(allowed, fold.ContestedSet)
}

// BuildConceptGraphFromEntries constructs a ConceptGraph from pre-filtered active
// entries and contested IDs.
func BuildConceptGraphFromEntries(activeEntries []EntryV4, contestedSet map[string]bool) *ConceptGraph {
	adj := make(map[string][]conceptEdge)
	addPair := func(a, b, sourceID string) {
		if a == "" || b == "" || a == b {
			return
		}
		adj[a] = append(adj[a], conceptEdge{To: b, SourceID: sourceID})
		adj[b] = append(adj[b], conceptEdge{To: a, SourceID: sourceID})
	}

	for _, e := range activeEntries {
		if e.Erased || contestedSet[e.ID] || e.EffectiveTemporalLaw() != "state" {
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
		slug = strings.ToLower(NormalizeNFC(strings.TrimSpace(slug)))
		if slug == "" || isProcessConceptTag(slug) {
			continue
		}
		addAlias := func(raw string) {
			a := strings.ToLower(NormalizeNFC(strings.TrimSpace(raw)))
			if a == "" || a == slug || isProcessConceptTag(a) {
				return
			}
			addPair(a, slug, e.ID)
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
	return finalizeConceptGraph(adj)
}

// conceptGraphFromMap adapts a legacy map[alias]canon into a ConceptGraph for
// backward-compatible BuildQueryPlan callers.
func conceptGraphFromMap(aliases map[string]string) *ConceptGraph {
	if len(aliases) == 0 {
		return &ConceptGraph{digest: "none"}
	}
	adj := make(map[string][]conceptEdge, len(aliases)*2)
	for rawA, rawB := range aliases {
		a := strings.ToLower(NormalizeNFC(strings.TrimSpace(rawA)))
		b := strings.ToLower(NormalizeNFC(strings.TrimSpace(rawB)))
		if a == "" || b == "" || a == b || isProcessConceptTag(a) || isProcessConceptTag(b) {
			continue
		}
		adj[a] = append(adj[a], conceptEdge{To: b})
		adj[b] = append(adj[b], conceptEdge{To: a})
	}
	return finalizeConceptGraph(adj)
}

func finalizeConceptGraph(adj map[string][]conceptEdge) *ConceptGraph {
	if len(adj) == 0 {
		return &ConceptGraph{digest: "none"}
	}
	keys := make([]string, 0, len(adj))
	for k, edges := range adj {
		slices.SortFunc(edges, func(a, b conceptEdge) int {
			if n := strings.Compare(a.To, b.To); n != 0 {
				return n
			}
			return strings.Compare(a.SourceID, b.SourceID)
		})
		edges = slices.Compact(edges)
		adj[k] = edges
		keys = append(keys, k)
	}
	slices.Sort(keys)
	h := sha256.New()
	_, _ = h.Write([]byte("sula-bio/concept-graph/v1\x00"))
	for _, k := range keys {
		for _, e := range adj[k] {
			_, _ = fmt.Fprintf(h, "%s\x00%s\x00%s\n", k, e.To, e.SourceID)
		}
	}
	return &ConceptGraph{
		adj:    adj,
		digest: hex.EncodeToString(h.Sum(nil))[:32],
	}
}

// Digest returns a deterministic content digest of all edges in the ConceptGraph,
// or "none" when the graph is nil or empty.
func (g *ConceptGraph) Digest() string {
	if g == nil || g.digest == "" {
		return "none"
	}
	return g.digest
}

// HasEdges reports whether the graph contains at least one alias edge.
func (g *ConceptGraph) HasEdges() bool {
	return g != nil && len(g.adj) > 0
}

// Neighbors returns the sorted, deduplicated single-hop alias neighbors of term.
func (g *ConceptGraph) Neighbors(term string) []conceptEdge {
	if g == nil || len(g.adj) == 0 {
		return nil
	}
	k := strings.ToLower(NormalizeNFC(strings.TrimSpace(term)))
	if k == "" {
		return nil
	}
	edges := g.adj[k]
	if len(edges) == 0 {
		return nil
	}
	return slices.Clone(edges)
}

// Expand preserves all unique original terms at weight 1.0 and deterministically
// fills remaining capacity up to maxTerms (default 8) with strictly single-hop
// neighbors at weight 0.6 ordered by (original_index, target_term).
// If original terms already reach or exceed maxTerms, all original terms are
// preserved and zero expansions are added.
func (g *ConceptGraph) Expand(terms []string, maxTerms int) []QueryTerm {
	if maxTerms <= 0 {
		maxTerms = conceptMaxTerms
	}
	seen := make(map[string]bool, len(terms))
	out := make([]QueryTerm, 0, min(max(len(terms), maxTerms), len(terms)+maxTerms))
	origs := make([]string, 0, len(terms))
	for _, raw := range terms {
		norm := strings.ToLower(NormalizeNFC(strings.TrimSpace(raw)))
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		origs = append(origs, norm)
		out = append(out, QueryTerm{
			Text:     norm,
			Weight:   conceptOriginalWeight,
			Original: true,
		})
	}
	if g == nil || len(g.adj) == 0 || len(out) >= maxTerms {
		return out
	}
	for _, orig := range origs {
		for _, edge := range g.adj[orig] {
			if len(out) >= maxTerms {
				return out
			}
			if seen[edge.To] {
				continue
			}
			seen[edge.To] = true
			out = append(out, QueryTerm{
				Text:     edge.To,
				Weight:   conceptExpandedWeight,
				Original: false,
				Via:      edge.SourceID,
			})
		}
	}
	return out
}
