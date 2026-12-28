package bio

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// splatMaxHops bounds damped graph diffusion depth (1 = direct hit, 2..3 = multi-hop).
	splatMaxHops = 3
	// splatDamping is the per-hop energy attenuation factor alpha.
	splatDamping = 0.62
	// splatChannelEpsilon is the minimum per-channel energy required to count as
	// an independent converging wavefront channel.
	splatChannelEpsilon = 1.5
	// splatMinPropagateEnergy prunes negligible wave tails early.
	splatMinPropagateEnergy = 1.2
	// splatSuperpositionStep is the per-extra-channel coherent wave boost (0.20).
	splatSuperpositionStep = 0.20
	// splatSuperpositionMaxExtra caps coherent wave boost at 1 + 0.20*3 = 1.60x.
	splatSuperpositionMaxExtra = 3
)

// HubPenalty computes inverse-degree hub attenuation:
//
//	1 / (log2(2 + d) * sqrt(1 + 0.5 * d))
//
// Rare high-signal anchors transmit strongly across hops while high-degree
// generic hubs (e.g. a topic with 50 unrelated records) are strongly suppressed.
func HubPenalty(degree int) float64 {
	if degree < 1 {
		degree = 1
	}
	d := float64(degree)
	return 1.0 / (math.Log2(2.0+d) * math.Sqrt(1.0+0.5*d))
}

var hubPenaltyRef2 = HubPenalty(2)

// NormalizedHubFactor scales HubPenalty(degree) relative to a degree-2 bridge
// so a 2-node precise anchor passes at 1.0 while a 50-node hub drops to ~0.097.
func NormalizedHubFactor(degree int) float64 {
	if degree <= 2 {
		return 1.0
	}
	return min(1.0, HubPenalty(degree)/hubPenaltyRef2)
}

// directAnchorHubScale scales direct cue-to-anchor injection weights to prevent
// high-degree generic topics or ubiquitous filenames from acting as black holes
// while preserving direct lookups on specific symbols/files/errors/terms even
// in 50k+ turn ledgers where active concepts recur across dozens of sessions.
// splatSeedMassWithExplicit computes direct seed energy for a node (P2.5):
// an explicit seed keeps full weight (bypassing directAnchorHubScale), while
// its outflow in runSplatDiffusion still takes HubPenalty (NormalizedHubFactor).
func splatSeedMassWithExplicit(anchor string, degree int, explicitSeed bool, weight float64) float64 {
	if explicitSeed {
		return weight
	}
	return weight * directAnchorHubScale(anchor, max(1, degree))
}

func directAnchorHubScale(anchor string, degree int) float64 {
	if degree <= 2 {
		return 1.0
	}
	if strings.HasPrefix(anchor, "topic:") || strings.HasPrefix(anchor, "tag:") {
		return NormalizedHubFactor(degree)
	}
	if pval, ok := strings.CutPrefix(anchor, "path:"); ok {
		lowBase := strings.ToLower(pval)
		if idx := strings.LastIndex(lowBase, "/"); idx >= 0 {
			lowBase = lowBase[idx+1:]
		}
		if genericFileNames[lowBase] {
			return NormalizedHubFactor(degree)
		}
	}
	if strings.HasPrefix(anchor, "term:") {
		if degree <= 4 {
			return 1.0
		}
		if degree <= 200 {
			// Strictly decreasing IDF curve across 5..200 so rarer concepts
			// (e.g. deg=48) consistently outrank broader ones (e.g. deg=93).
			return 0.50 + 0.50*math.Sqrt(NormalizedHubFactor(degree))
		}
		if degree <= 650 {
			return 0.36 + 0.20*math.Sqrt(NormalizedHubFactor(degree))
		}
		// Ultra-high-degree generic hub (>650 nodes): allow true inverse-degree
		// attenuation so corpus-wide black holes fall below MinAssociationScore.
		return min(0.36, NormalizedHubFactor(degree)*6.0)
	}
	if strings.HasPrefix(anchor, "error:") || strings.HasPrefix(anchor, "path:") {
		if degree <= 4 {
			return 1.0
		}
		if degree <= 200 {
			return max(0.75, math.Sqrt(NormalizedHubFactor(degree)))
		}
		return max(0.50, math.Sqrt(NormalizedHubFactor(degree)))
	}
	// Specific symbol: and subject: anchors explicitly queried by the caller.
	if degree <= 4 {
		return 1.0
	}
	if degree <= 200 {
		return 0.62 + 0.38*math.Sqrt(NormalizedHubFactor(degree))
	}
	if degree <= 650 {
		return 0.40 + 0.25*math.Sqrt(NormalizedHubFactor(degree))
	}
	// Corpus-wide ultra-high-degree generic symbols (e.g. macOS at deg>=1000)
	// smoothly attenuate below MinAssociationScore so hub noise stays quiet.
	return min(0.40, NormalizedHubFactor(degree)*6.0)
}

type splatEdgeKind uint8

const (
	edgeCausalSource splatEdgeKind = iota + 1
	edgeCausalEvidence
	edgeCausalSupersedes
	edgeCausalConflict
	edgeSessionAdjacent
)

type splatDirectEdge struct {
	to    int32
	kind  splatEdgeKind
	label string
}

type splatNodeMeta struct {
	kind         uint8 // NodeKindLaw | NodeKindEntry | NodeKindSession
	entryKind    string
	temporalLaw  string
	superseded   bool
	secondhand   bool // C6: cites only other entries with no direct session/human root (0.7x)
	canRelay     bool
	explicitSeed bool // P2.5: explicit seed keeps full seed mass; outflow still takes HubPenalty
	spanClass    SpanClass
	spanKnown    bool
	isPaste      bool
	timestamp    time.Time
	label        string
	evRoots      []string // C6: independent reachable root session/entry IDs
}

type sessionNodeSpan struct {
	startID int32
	count   int
}

type splatGraph struct {
	idx                 WorldIndex
	nodes               []splatNodeMeta
	curatedID           map[string]int32 // "law:..." or "entry:..." -> nodeID
	sessionSpans        map[string]sessionNodeSpan
	sessionFirstActive  map[string][]int32
	extraSessionID      map[string]int32
	direct              map[int32][]splatDirectEdge
	anchorByLower       map[string][]int
	lexCombinedDeg      map[string]int
	lexCombinedDegField map[string]int
	lexCombinedDegPaste map[string]int
	degField            []int
	degPaste            []int
	allPathAnchorIDs    []int
}

type splatSeed struct {
	channelKey   string
	nodeID       int32
	energy       float64
	cueRaw       string
	rootAnchor   string
	facetIdx     int  // >= 0 when originating from a 2D facet (P2.5 coherence counts distinct facets only)
	explicit     bool // P2.5: explicit seed keeps full seed mass (no directAnchorHubScale)
	isLexical    bool
	isStructural bool
}

type splatChannelHit struct {
	channelKey   string
	energy       float64
	hop          int
	path         string
	cueRaw       string
	rootAnchor   string
	facetIdx     int
	isLexical    bool
	isStructural bool
	sourceRoots  []string // C6: independent root session/entry IDs backing this wavefront channel
}

type splatFieldEntry struct {
	nodeID           int32
	ref              string
	kind             string // "law" | "entry" | "session"
	id               string
	directEnergy     float64
	diffusedEnergy   float64
	totalEnergy      float64
	hop              int
	channels         int
	independentRoots int // C6: count of independent reachable source roots
	viaPaths         []string
	viaTags          []string
	matchedAnchors   []string
	matchedCues      []string
	causalLinks      int
}

func truncateRunes(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxRunes-1 {
			b.WriteRune('…')
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func formatNodeLabel(kind, id, title string) string {
	switch kind {
	case "law":
		return id
	case "entry":
		short := id[:min(len(id), 12)]
		t := truncateRunes(title, 28)
		if t != "" {
			return fmt.Sprintf("%s(%s)", short, t)
		}
		return short
	case "session":
		return id
	default:
		return id
	}
}

func parseTimestampUTC(raw string) time.Time {
	if raw == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

// freshnessWeight applies gentle time decay (floor 0.88, 180-day decay scale)
// to decision/fact nodes while keeping laws strictly decay-free.
func freshnessWeight(ts, now time.Time) float64 {
	if ts.IsZero() || now.IsZero() {
		return 1.0
	}
	ageDays := now.Sub(ts).Hours() / 24.0
	if ageDays <= 0 {
		return 1.0
	}
	return 0.88 + 0.12*math.Exp(-ageDays/180.0)
}

func isBroadAnchor(anchor string) bool {
	return strings.HasPrefix(anchor, "topic:") || strings.HasPrefix(anchor, "tag:")
}

func isTermAnchor(anchor string) bool {
	return strings.HasPrefix(anchor, "term:")
}

// anchorConductivity returns the anisotropic kernel conductivity Sigma_kind
// when node src radiates across the given anchor type.
func anchorConductivity(src *splatNodeMeta, anchor string, now time.Time) float64 {
	if !src.canRelay {
		return 0.0
	}
	broad := isBroadAnchor(anchor)
	term := isTermAnchor(anchor)
	var base float64
	switch src.kind {
	case NodeKindLaw:
		if broad {
			base = 0.45
		} else if term {
			base = 0.84
		} else {
			base = 0.92
		}
	case NodeKindSession:
		if broad {
			base = 0.15
		} else if term {
			base = 0.62
		} else {
			base = 0.70
		}
	case NodeKindEntry:
		switch src.entryKind {
		case "observation":
			return 0.0
		case "incident", "correction", "boundary":
			if broad {
				base = 0.20
			} else if term {
				base = 0.78
			} else {
				base = 0.85
			}
		case "ethos":
			// Long-axis constant core: strictly decay-free like standing laws.
			if broad {
				base = 0.40
			} else if term {
				base = 0.82
			} else {
				base = 0.88
			}
		case "impression", "reflection", "question":
			if broad {
				base = 0.28
			} else if term {
				base = 0.76
			} else {
				base = 0.72
			}
		default: // decision, fact, resolution, annotation, ...
			if broad {
				base = 0.25
			} else if term {
				base = 0.72 * freshnessWeight(src.timestamp, now)
			} else {
				base = 0.75 * freshnessWeight(src.timestamp, now)
			}
		}
		if src.superseded {
			base *= 0.55
		}
		if src.secondhand {
			base *= 0.70
		}
	}
	return base
}

// directEdgeConductivity returns the anisotropic kernel conductivity Sigma_kind
// along a direct causal/relational edge between two memory nodes.
func directEdgeConductivity(src *splatNodeMeta, kind splatEdgeKind, now time.Time) float64 {
	if !src.canRelay {
		return 0.0
	}
	if kind == edgeCausalSupersedes {
		if src.superseded {
			return 0.90
		}
		if src.entryKind == "incident" || src.entryKind == "correction" || src.entryKind == "boundary" {
			return 0.85
		}
		return 0.75
	}
	switch src.kind {
	case NodeKindLaw:
		return 0.92
	case NodeKindSession:
		switch kind {
		case edgeCausalEvidence, edgeCausalSource:
			return 0.88
		case edgeSessionAdjacent:
			return 0.50
		default:
			return 0.70
		}
	case NodeKindEntry:
		if src.entryKind == "observation" {
			return 0.0
		}
		var base float64
		switch src.entryKind {
		case "incident", "correction", "boundary":
			base = 0.85
		case "ethos":
			base = 0.88
		case "impression", "reflection", "question":
			base = 0.76
		default:
			base = 0.75 * freshnessWeight(src.timestamp, now)
		}
		if src.superseded {
			base *= 0.65
		}
		if src.secondhand {
			base *= 0.70
		}
		return base
	}
	return 0.0
}

func nodeKindString(k uint8) string {
	switch k {
	case NodeKindLaw:
		return "law"
	case NodeKindEntry:
		return "entry"
	default:
		return "session"
	}
}

func (g *splatGraph) nodeLabel(nid int32) string {
	lbl := g.nodes[nid].label
	if lbl != "" {
		return lbl
	}
	return g.idx.Nodes[nid].Ref
}

func (g *splatGraph) lookupNodeID(ref string) (int32, bool) {
	if id, ok := g.curatedID[ref]; ok {
		return id, true
	}
	if sr, ok := ParseSessionRef(ref); ok && sr.StartTurn > 0 {
		if sp, exists := g.sessionSpans[sr.SessionID]; exists && sr.StartTurn <= sp.count {
			cand := sp.startID + int32(sr.StartTurn-1)
			if int(cand) < len(g.idx.Nodes) && g.idx.Nodes[cand].Ref == ref {
				return cand, true
			}
		}
	}
	if g.extraSessionID != nil {
		if id, ok := g.extraSessionID[ref]; ok {
			return id, true
		}
	}
	return -1, false
}

func buildSplatGraph(
	idx WorldIndex,
	entries []EntryV3,
	superseded map[string]bool,
	laws LawLedger,
	redactFn func(string) string,
) *splatGraph {
	return buildSplatGraphWithSpans(idx, entries, superseded, laws, redactFn, nil)
}

func buildSplatGraphWithSpans(
	idx WorldIndex,
	entries []EntryV3,
	superseded map[string]bool,
	laws LawLedger,
	redactFn func(string) string,
	spanClassByRef map[string]SpanClass,
) *splatGraph {
	multiSeal := multiSealEntryIDs(entries)
	evRootsByID, secondhandByID, _ := ComputeEntryEvidenceRoots(entries)
	entryByNodeRef := make(map[string]EntryV3, len(entries))
	for _, e := range entries {
		if e.Erased {
			continue
		}
		nref := entryNodeRef(e, multiSeal)
		entryByNodeRef[nref] = e
		// Fallback key by bare ID only when unambiguous.
		if !multiSeal[e.ID] {
			entryByNodeRef[e.ID] = e
		}
	}
	lawByID := make(map[string]StandingLaw, len(laws.Rules))
	for _, r := range laws.Rules {
		lawByID[r.ID] = r
	}

	anchorByLower := make(map[string][]int, len(idx.Anchors))
	lexCombinedDeg := make(map[string]int, len(idx.Anchors)/2+1)
	var allPathAnchorIDs []int
	for aid, a := range idx.Anchors {
		low := strings.ToLower(a)
		anchorByLower[low] = append(anchorByLower[low], aid)
		if strings.HasPrefix(a, "path:") {
			allPathAnchorIDs = append(allPathAnchorIDs, aid)
		} else if v, ok := strings.CutPrefix(low, "symbol:"); ok {
			lexCombinedDeg[v] += len(idx.AnchorNodes[aid])
		} else if v, ok := strings.CutPrefix(low, "term:"); ok {
			lexCombinedDeg[v] += len(idx.AnchorNodes[aid])
		}
	}

	g := &splatGraph{
		idx:                 idx,
		nodes:               make([]splatNodeMeta, len(idx.Nodes)),
		anchorByLower:       anchorByLower,
		lexCombinedDeg:      lexCombinedDeg,
		lexCombinedDegField: make(map[string]int, len(idx.Anchors)/2+1),
		lexCombinedDegPaste: make(map[string]int, len(idx.Anchors)/8+1),
		degField:            make([]int, len(idx.Anchors)),
		degPaste:            make([]int, len(idx.Anchors)),
		allPathAnchorIDs:    allPathAnchorIDs,
		curatedID:           make(map[string]int32, len(entries)+len(laws.Rules)),
		sessionSpans:        make(map[string]sessionNodeSpan, idx.Stats.IndexedSessions+1),
		sessionFirstActive:  make(map[string][]int32, idx.Stats.IndexedSessions+1),
		direct:              map[int32][]splatDirectEdge{},
	}
	entryNodesByBareID := make(map[string][]int32, len(entries))
	sessionRootsBySID := make(map[string][]string, idx.Stats.IndexedSessions+1)

	// Single linear pass over compact interned Nodes — zero per-session heap allocs.
	for i, n := range idx.Nodes {
		nid := int32(i)
		switch n.Kind {
		case NodeKindLaw:
			r, ok := lawByID[n.Ref]
			if !ok {
				continue
			}
			g.curatedID["law:"+n.Ref] = nid
			var lawRoots []string
			for _, sref := range r.SourceRefs {
				if sr, ok := ParseSessionRef(sref); ok {
					lawRoots = append(lawRoots, "session:"+sr.SessionID)
				} else if eid, ok := strings.CutPrefix(sref, "entry:"); ok {
					lawRoots = append(lawRoots, evRootsByID[eid]...)
				}
			}
			if len(lawRoots) == 0 {
				lawRoots = []string{"law:" + r.ID}
			}
			slices.Sort(lawRoots)
			lawRoots = slices.Compact(lawRoots)
			g.nodes[nid] = splatNodeMeta{
				kind:      NodeKindLaw,
				canRelay:  true,
				timestamp: parseTimestampUTC(r.UpdatedAt),
				label:     formatNodeLabel("law", r.ID, ""),
				evRoots:   lawRoots,
			}
		case NodeKindEntry:
			e, ok := entryByNodeRef[n.Ref]
			if !ok {
				continue
			}
			ts := e.EventTime.Time
			if ts == "" {
				ts = e.RecordedAt
			}
			title := e.Title
			if redactFn != nil {
				title = redactFn(title)
			}
			g.curatedID["entry:"+n.Ref] = nid
			entryNodesByBareID[e.ID] = append(entryNodesByBareID[e.ID], nid)
			g.nodes[nid] = splatNodeMeta{
				kind:        NodeKindEntry,
				entryKind:   e.Kind,
				temporalLaw: e.EffectiveTemporalLaw(),
				superseded:  superseded[e.ID],
				secondhand:  secondhandByID[e.ID],
				canRelay:    e.Kind != "observation",
				timestamp:   parseTimestampUTC(ts),
				label:       formatNodeLabel("entry", e.ID, title),
				evRoots:     evRootsByID[e.ID],
			}
		case NodeKindSession:
			sr, okSR := ParseSessionRef(n.Ref)
			var sRoots []string
			if okSR && sr.SessionID != "" {
				sRoots = sessionRootsBySID[sr.SessionID]
				if sRoots == nil {
					sRoots = []string{"session:" + sr.SessionID}
					sessionRootsBySID[sr.SessionID] = sRoots
				}
			}
			cls := SpanOwner
			spanKnown := false
			if spanClassByRef != nil {
				if c, known := spanClassByRef[n.Ref]; known {
					cls = c
					spanKnown = true
				}
			}
			isPaste := cls == SpanPaste || cls == SpanTool
			g.nodes[nid] = splatNodeMeta{
				kind:      NodeKindSession,
				canRelay:  !isPaste,
				spanClass: cls,
				spanKnown: spanKnown,
				isPaste:   isPaste,
				evRoots:   sRoots,
			}
			// Track contiguous turn spans per session for O(1) lookup & turn±1 traversal,
			// plus first 2 active node IDs per SID so whole-SID evidence still links even if turn 1 was erased (S2-3).
			if okSR && sr.StartTurn > 0 {
				if len(g.sessionFirstActive[sr.SessionID]) < 2 {
					g.sessionFirstActive[sr.SessionID] = append(g.sessionFirstActive[sr.SessionID], nid)
				}
				sp, exists := g.sessionSpans[sr.SessionID]
				if !exists && sr.StartTurn == 1 {
					g.sessionSpans[sr.SessionID] = sessionNodeSpan{startID: nid, count: 1}
				} else if exists && sr.StartTurn == sp.count+1 && nid == sp.startID+int32(sp.count) {
					sp.count++
					g.sessionSpans[sr.SessionID] = sp
				} else {
					if g.extraSessionID == nil {
						g.extraSessionID = map[string]int32{}
					}
					g.extraSessionID[n.Ref] = nid
				}
			}
		}
	}

	// Wire direct causal edges from laws and entries only (~1,000 items max).
	// Bare entry:<id> references wire to all variant nodes for <id> (preserving ambiguity, T2),
	// while each entry's outgoing edges originate strictly from its own ID#Seal node!
	for _, r := range laws.Rules {
		lID, ok := g.curatedID["law:"+r.ID]
		if !ok {
			continue
		}
		for _, sref := range r.SourceRefs {
			if eid, ok := strings.CutPrefix(sref, "entry:"); ok {
				for _, eID := range entryNodesByBareID[eid] {
					g.addDirectEdge(lID, eID, edgeCausalSource, "source_ref")
					g.addDirectEdge(eID, lID, edgeCausalSource, "source_ref")
				}
			} else if sr, ok := ParseSessionRef(sref); ok {
				g.wireSessionRefEdges(lID, sr, edgeCausalSource, "source_ref")
			}
		}
	}

	for _, e := range entries {
		if e.Erased {
			continue
		}
		eID, ok := g.curatedID["entry:"+entryNodeRef(e, multiSeal)]
		if !ok {
			continue
		}
		for _, eref := range e.EvidenceRefs {
			if eid, ok := strings.CutPrefix(eref, "entry:"); ok {
				for _, tID := range entryNodesByBareID[eid] {
					g.addDirectEdge(eID, tID, edgeCausalEvidence, "evidence")
					g.addDirectEdge(tID, eID, edgeCausalEvidence, "evidence")
				}
			} else if sr, ok := ParseSessionRef(eref); ok {
				g.wireSessionRefEdges(eID, sr, edgeCausalEvidence, "evidence")
			}
		}
		for _, p := range e.parents() {
			for _, pID := range entryNodesByBareID[p] {
				g.addDirectEdge(eID, pID, edgeCausalSupersedes, "supersedes")
				g.addDirectEdge(pID, eID, edgeCausalSupersedes, "superseded_by")
			}
		}
		for _, c := range e.ConflictsWith {
			for _, cID := range entryNodesByBareID[c] {
				g.addDirectEdge(eID, cID, edgeCausalConflict, "conflicts")
				g.addDirectEdge(cID, eID, edgeCausalConflict, "conflicts")
			}
		}
	}

	for nid := range g.direct {
		edges := g.direct[nid]
		if len(edges) > 1 {
			slices.SortFunc(edges, func(a, b splatDirectEdge) int {
				if a.to != b.to {
					return int(a.to - b.to)
				}
				return int(a.kind) - int(b.kind)
			})
			g.direct[nid] = edges
		}
	}

	// Split anchor degrees into degField (curated, owner, assistant) vs degPaste (tool, paste)
	// so pasted/tool content never dilutes HubPenalty or field-plane hub scaling (P0.3).
	g.recomputeSplitDegrees()

	return g
}

func (g *splatGraph) recomputeSplitDegrees() {
	clear(g.lexCombinedDegField)
	clear(g.lexCombinedDegPaste)
	for aid, members := range g.idx.AnchorNodes {
		df, dp := 0, 0
		for _, nid := range members {
			if int(nid) < len(g.nodes) && g.nodes[nid].isPaste {
				dp++
			} else {
				df++
			}
		}
		g.degField[aid] = df
		g.degPaste[aid] = dp
		low := strings.ToLower(g.idx.Anchors[aid])
		if v, ok := strings.CutPrefix(low, "symbol:"); ok {
			g.lexCombinedDegField[v] += df
			g.lexCombinedDegPaste[v] += dp
		} else if v, ok := strings.CutPrefix(low, "term:"); ok {
			g.lexCombinedDegField[v] += df
			g.lexCombinedDegPaste[v] += dp
		}
	}
}

func (g *splatGraph) setSessionNodeSpanClass(nid int32, cls SpanClass) bool {
	if nid < 0 || int(nid) >= len(g.nodes) || g.nodes[nid].kind != NodeKindSession {
		return false
	}
	isPaste := cls == SpanPaste || cls == SpanTool
	if g.nodes[nid].spanClass == cls && g.nodes[nid].isPaste == isPaste {
		return false
	}
	g.nodes[nid].spanClass = cls
	g.nodes[nid].isPaste = isPaste
	g.nodes[nid].canRelay = !isPaste
	return true
}

func (g *splatGraph) addDirectEdge(from, to int32, kind splatEdgeKind, label string) {
	if from == to {
		return
	}
	for _, existing := range g.direct[from] {
		if existing.to == to && existing.kind == kind {
			return
		}
	}
	g.direct[from] = append(g.direct[from], splatDirectEdge{to: to, kind: kind, label: label})
}

func (g *splatGraph) wireSessionRefEdges(nodeID int32, sr SessionRef, kind splatEdgeKind, label string) {
	if sr.StartTurn > 0 {
		limit := min(sr.EndTurn, sr.StartTurn+2)
		for seq := sr.StartTurn; seq <= limit; seq++ {
			tRef := formatSessionTurnRef(sr.SessionID, seq)
			if tID, exists := g.lookupNodeID(tRef); exists {
				g.addDirectEdge(nodeID, tID, kind, label)
				g.addDirectEdge(tID, nodeID, kind, label)
			}
		}
		return
	}
	if firstActive := g.sessionFirstActive[sr.SessionID]; len(firstActive) > 0 {
		for _, tID := range firstActive {
			g.addDirectEdge(nodeID, tID, kind, label)
			g.addDirectEdge(tID, nodeID, kind, label)
		}
		return
	}
	if sp, exists := g.sessionSpans[sr.SessionID]; exists {
		limit := min(sp.count, 2)
		for i := 0; i < limit; i++ {
			tID := sp.startID + int32(i)
			g.addDirectEdge(nodeID, tID, kind, label)
			g.addDirectEdge(tID, nodeID, kind, label)
		}
	}
}

// adjacentSessionTurns yields turn±1 neighbors of a session node on demand
// without pre-materializing 100k+ edges across 50k session turns.
func (g *splatGraph) adjacentSessionTurns(nid int32) [2]int32 {
	out := [2]int32{-1, -1}
	if g.nodes[nid].kind != NodeKindSession {
		return out
	}
	sr, ok := ParseSessionRef(g.idx.Nodes[nid].Ref)
	if !ok || sr.StartTurn <= 0 {
		return out
	}
	if sr.StartTurn > 1 {
		if prevID, ok := g.lookupNodeID(formatSessionTurnRef(sr.SessionID, sr.StartTurn-1)); ok {
			out[0] = prevID
		}
	}
	if nextID, ok := g.lookupNodeID(formatSessionTurnRef(sr.SessionID, sr.StartTurn+1)); ok {
		out[1] = nextID
	}
	return out
}

// runSplatDiffusion executes anisotropic multi-hop damped diffusion across the
// compact integer-indexed memory-anchor graph and superimposes independent
// channel wavefronts.
func (g *splatGraph) runSplatDiffusion(seeds []splatSeed, now time.Time) map[int32]*splatFieldEntry {
	if len(seeds) == 0 {
		return nil
	}

	byChannel := map[string]map[int32]splatSeed{}
	for _, sd := range seeds {
		if sd.energy <= 0 || sd.nodeID < 0 || int(sd.nodeID) >= len(g.nodes) {
			continue
		}
		m, ok := byChannel[sd.channelKey]
		if !ok {
			m = map[int32]splatSeed{}
			byChannel[sd.channelKey] = m
		}
		if prev, exists := m[sd.nodeID]; !exists || sd.energy > prev.energy {
			m[sd.nodeID] = sd
		}
	}
	if len(byChannel) == 0 {
		return nil
	}

	channelKeys := make([]string, 0, len(byChannel))
	for ck := range byChannel {
		channelKeys = append(channelKeys, ck)
	}
	slices.Sort(channelKeys)

	type waveState struct {
		energy  float64
		hop     int
		path    string
		visited []int32
	}

	hitsByNode := map[int32][]splatChannelHit{}
	directByNode := map[int32]float64{}
	causalLinksByNode := map[int32]int{}
	anchorsByNode := map[int32]map[string]bool{}
	cuesByNode := map[int32]map[string]bool{}
	viaTagsByNode := map[int32]map[string]bool{}

	recordMeta := func(nid int32, cueRaw, anchor, viaTag string, causal bool) {
		if cueRaw != "" {
			if cuesByNode[nid] == nil {
				cuesByNode[nid] = map[string]bool{}
			}
			cuesByNode[nid][cueRaw] = true
		}
		if anchor != "" {
			if anchorsByNode[nid] == nil {
				anchorsByNode[nid] = map[string]bool{}
			}
			anchorsByNode[nid][anchor] = true
		}
		if viaTag != "" {
			if viaTagsByNode[nid] == nil {
				viaTagsByNode[nid] = map[string]bool{}
			}
			viaTagsByNode[nid][viaTag] = true
		}
		if causal {
			causalLinksByNode[nid]++
		}
	}

	for _, ck := range channelKeys {
		seedMap := byChannel[ck]
		best := make(map[int32]waveState, len(seedMap)*4)
		frontier := make(map[int32]waveState, len(seedMap))

		seedIDs := make([]int32, 0, len(seedMap))
		for nid := range seedMap {
			seedIDs = append(seedIDs, nid)
		}
		slices.Sort(seedIDs)

		var repSeed splatSeed
		chRootSet := map[string]bool{}
		for _, nid := range seedIDs {
			sd := seedMap[nid]
			repSeed = sd
			for _, rt := range g.nodes[nid].evRoots {
				chRootSet[rt] = true
			}
			cueLabel := truncateRunes(sd.cueRaw, 24)
			var p string
			if sd.isStructural {
				p = fmt.Sprintf("shape:%s -> %s", cueLabel, g.nodeLabel(nid))
				// Do NOT inflate MatchedCues/MatchedAnchors with synthetic shape strings so
				// rerank multi-cue/multi-anchor bonuses stay faithful to real lexical/anchor hits.
				recordMeta(nid, "", "", "shape:"+sd.rootAnchor, false)
			} else if sd.rootAnchor != "" {
				p = fmt.Sprintf("cue:%s -[%s]-> %s", cueLabel, sd.rootAnchor, g.nodeLabel(nid))
				recordMeta(nid, sd.cueRaw, sd.rootAnchor, "anchor:"+sd.rootAnchor, false)
			} else {
				p = fmt.Sprintf("cue:%s -> %s", cueLabel, g.nodeLabel(nid))
				recordMeta(nid, sd.cueRaw, "", "lexical", false)
			}
			seedE := sd.energy
			if g.nodes[nid].secondhand {
				seedE *= 0.70
			}
			ws := waveState{
				energy:  seedE,
				hop:     1,
				path:    p,
				visited: []int32{nid},
			}
			best[nid] = ws
			frontier[nid] = ws
			directByNode[nid] += seedE
		}
		chRoots := sortedSetKeys(chRootSet)

		for hop := 2; hop <= splatMaxHops && len(frontier) > 0; hop++ {
			nextFrontier := map[int32]waveState{}
			fIDs := make([]int32, 0, len(frontier))
			for nid := range frontier {
				fIDs = append(fIDs, nid)
			}
			slices.Sort(fIDs)

			for _, uID := range fIDs {
				uState := frontier[uID]
				if uState.energy < splatMinPropagateEnergy {
					continue
				}
				uNode := &g.nodes[uID]
				if !uNode.canRelay {
					continue
				}

				// 1. Direct causal / lineage edges.
				for _, edge := range g.direct[uID] {
					if slices.Contains(uState.visited, edge.to) {
						continue
					}
					cond := directEdgeConductivity(uNode, edge.kind, now)
					if cond <= 0 {
						continue
					}
					nextE := uState.energy * splatDamping * cond
					// An admitted SpanAssistant seed carries 0.35x seed weight (P0.3), which
					// would otherwise drop curated evidence links below MinAssociationScore=6.0.
					// Preserve assistant relay to curated entries that explicitly cite the session
					// while remaining strictly weaker than SpanOwner relay.
					if uNode.kind == NodeKindSession && uNode.spanClass == SpanAssistant &&
						(edge.kind == edgeCausalEvidence || edge.kind == edgeCausalSource) &&
						int(edge.to) < len(g.nodes) && g.nodes[edge.to].kind != NodeKindSession {
						nextE *= 1.85
					}
					if nextE < splatMinPropagateEnergy {
						continue
					}
					if prev, exists := best[edge.to]; !exists || nextE > prev.energy {
						nextPath := uState.path + " -> " + g.nodeLabel(edge.to)
						vis := append(slices.Clone(uState.visited), edge.to)
						ws := waveState{energy: nextE, hop: hop, path: nextPath, visited: vis}
						best[edge.to] = ws
						nextFrontier[edge.to] = ws
						recordMeta(edge.to, repSeed.cueRaw, "", "causal:"+edge.label, true)
					}
				}

				// 1b. Lazy adjacent turn±1 edges for session nodes.
				if uNode.kind == NodeKindSession {
					cond := directEdgeConductivity(uNode, edgeSessionAdjacent, now)
					nextE := uState.energy * splatDamping * cond
					if nextE >= splatMinPropagateEnergy {
						for _, adjID := range g.adjacentSessionTurns(uID) {
							if adjID < 0 || slices.Contains(uState.visited, adjID) {
								continue
							}
							if prev, exists := best[adjID]; !exists || nextE > prev.energy {
								nextPath := uState.path + " -> " + g.nodeLabel(adjID)
								vis := append(slices.Clone(uState.visited), adjID)
								ws := waveState{energy: nextE, hop: hop, path: nextPath, visited: vis}
								best[adjID] = ws
								nextFrontier[adjID] = ws
								recordMeta(adjID, repSeed.cueRaw, "", "causal:turn±1", true)
							}
						}
					}
				}

				// 2. Anchor-mediated 2-step bridges (u -> anchor -> v) with O(1) hub pruning.
				// P0.3: HubPenalty reads ONLY degField so pasted/tool anchors never distort field hubs.
				for _, aID := range g.idx.NodeAnchors[uID] {
					anchor := g.idx.Anchors[aID]
					cond := anchorConductivity(uNode, anchor, now)
					if cond <= 0 {
						continue
					}
					members := g.idx.AnchorNodes[aID]
					fieldDeg := len(members)
					if int(aID) < len(g.degField) {
						fieldDeg = g.degField[aID]
					}
					hub := NormalizedHubFactor(fieldDeg)
					nextE := uState.energy * splatDamping * cond * hub
					if nextE < splatMinPropagateEnergy {
						continue
					}
					for _, vID := range members {
						if vID == uID || slices.Contains(uState.visited, vID) {
							continue
						}
						if prev, exists := best[vID]; !exists || nextE > prev.energy {
							nextPath := fmt.Sprintf("%s -[%s]-> %s", uState.path, anchor, g.nodeLabel(vID))
							vis := append(slices.Clone(uState.visited), vID)
							ws := waveState{energy: nextE, hop: hop, path: nextPath, visited: vis}
							best[vID] = ws
							nextFrontier[vID] = ws
							recordMeta(vID, repSeed.cueRaw, anchor, "splat:"+anchor, false)
						}
					}
				}
			}

			frontier = nextFrontier
		}

		for nid, ws := range best {
			hitsByNode[nid] = append(hitsByNode[nid], splatChannelHit{
				channelKey:   ck,
				energy:       ws.energy,
				hop:          ws.hop,
				path:         ws.path,
				cueRaw:       repSeed.cueRaw,
				rootAnchor:   repSeed.rootAnchor,
				facetIdx:     repSeed.facetIdx,
				isLexical:    repSeed.isLexical,
				isStructural: repSeed.isStructural,
				sourceRoots:  chRoots,
			})
		}
	}

	out := make(map[int32]*splatFieldEntry, len(hitsByNode))
	for nid, hits := range hitsByNode {
		node := g.idx.Nodes[nid]
		slices.SortFunc(hits, func(a, b splatChannelHit) int {
			if a.energy != b.energy {
				if a.energy > b.energy {
					return -1
				}
				return 1
			}
			if a.hop != b.hop {
				return a.hop - b.hop
			}
			return strings.Compare(a.path, b.path)
		})

		sumEnergy := 0.0
		sigChannels := 0
		indepChannels := 0
		seenRoots := map[string]bool{}
		seenFacets := map[int]bool{}
		facetCues := map[string]bool{}
		facetAnchors := map[string]bool{}
		usedFacets := false
		allReachableRoots := map[string]bool{}
		for _, rt := range g.nodes[nid].evRoots {
			allReachableRoots[rt] = true
		}
		minSigHop := splatMaxHops + 1
		minAnyHop := splatMaxHops + 1
		viaPaths := make([]string, 0, min(3, len(hits)))
		seenPaths := map[string]bool{}

		for _, h := range hits {
			// P2.5: Synonyms within the same facet (facetIdx >= 1) never add coherent
			// superposition mass, extra independent channel counts, or rerank multi-cue
			// bonuses — take only the winning hit per facet (hits are sorted by energy desc).
			sameFacetDup := false
			if h.facetIdx > 0 {
				usedFacets = true
				if seenFacets[h.facetIdx] {
					sameFacetDup = true
				} else {
					seenFacets[h.facetIdx] = true
					if h.cueRaw != "" {
						facetCues[h.cueRaw] = true
					}
					if h.rootAnchor != "" {
						facetAnchors[h.rootAnchor] = true
					}
				}
			}
			if !sameFacetDup {
				sumEnergy += h.energy
			}
			if h.hop < minAnyHop {
				minAnyHop = h.hop
			}
			for _, rt := range h.sourceRoots {
				allReachableRoots[rt] = true
			}
			if !sameFacetDup && h.energy >= splatChannelEpsilon {
				sigChannels++
				if h.hop < minSigHop {
					minSigHop = h.hop
				}
				// C6 Anti-Echo-Chamber: coherent superposition boost (+0.20x) is granted ONLY
				// when a channel's root session_id set is disjoint from already-counted channels.
				disjoint := true
				hasSessionRoot := false
				for _, rt := range h.sourceRoots {
					if strings.HasPrefix(rt, "session:") {
						hasSessionRoot = true
						if seenRoots[rt] {
							disjoint = false
							break
						}
					}
				}
				// Distinct facet/cue channels without shared session roots count as independent.
				if !hasSessionRoot || disjoint {
					indepChannels++
					for _, rt := range h.sourceRoots {
						if strings.HasPrefix(rt, "session:") {
							seenRoots[rt] = true
						}
					}
				}
			}
			if len(viaPaths) < 3 && !seenPaths[h.path] {
				seenPaths[h.path] = true
				viaPaths = append(viaPaths, h.path)
			}
		}

		hop := minSigHop
		if hop > splatMaxHops {
			hop = minAnyHop
		}
		channels := indepChannels
		if channels == 0 && len(hits) > 0 {
			channels = 1
		}

		if indepChannels >= 2 {
			extra := min(indepChannels-1, splatSuperpositionMaxExtra)
			sumEnergy *= 1.0 + splatSuperpositionStep*float64(extra)
		}
		if g.nodes[nid].secondhand {
			sumEnergy *= 0.70
		}

		directE := directByNode[nid]
		diffusedE := max(0.0, sumEnergy-directE)

		matchedAnchors := sortedSetKeys(anchorsByNode[nid])
		matchedCues := sortedSetKeys(cuesByNode[nid])
		if usedFacets {
			matchedAnchors = sortedSetKeys(facetAnchors)
			matchedCues = sortedSetKeys(facetCues)
		}

		out[nid] = &splatFieldEntry{
			nodeID:           nid,
			ref:              node.CanonicalRef(),
			kind:             nodeKindString(node.Kind),
			id:               node.Ref,
			directEnergy:     directE,
			diffusedEnergy:   diffusedE,
			totalEnergy:      sumEnergy,
			hop:              hop,
			channels:         channels,
			independentRoots: len(allReachableRoots),
			viaPaths:         viaPaths,
			viaTags:          sortedSetKeys(viaTagsByNode[nid]),
			matchedAnchors:   matchedAnchors,
			matchedCues:      matchedCues,
			causalLinks:      causalLinksByNode[nid],
		}
	}

	return out
}
