package bio

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

// TraceOptions configures a bidirectional trace query.
type TraceOptions struct {
	Target          string     `json:"target"`
	ContextTurns    *int       `json:"context_turns,omitempty"`
	SuggestSessions *bool      `json:"suggest_sessions,omitempty"`
	PeerScope       *PeerScope `json:"-"`
}

// TraceEntrySummary is a compact reference to a related entry in a trace graph.
type TraceEntrySummary struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	TemporalLaw string `json:"temporal_law,omitempty"`
	Topic       string `json:"topic"`
	Title       string `json:"title"`
	SourceType  string `json:"source_type"`
	ActorRole   string `json:"actor_role,omitempty"`
	Model       string `json:"model,omitempty"`
	Harness     string `json:"harness,omitempty"`
	Machine     string `json:"machine,omitempty"`
	Scope       string `json:"scope,omitempty"`
	EventTime   string `json:"event_time,omitempty"`
	RecordedAt  string `json:"recorded_at"`
	Superseded  bool   `json:"superseded,omitempty"`
}

// TraceSessionEvidence expands one session: evidence reference into verbatim turns.
type TraceSessionEvidence struct {
	Ref       string               `json:"ref"`
	Source    string               `json:"source,omitempty"` // "direct" | "via_entry"
	SessionID string               `json:"session_id"`
	Title     string               `json:"title,omitempty"`
	StartTurn int                  `json:"start_turn,omitempty"`
	EndTurn   int                  `json:"end_turn,omitempty"`
	Missing   bool                 `json:"missing,omitempty"`
	Error     string               `json:"error,omitempty"`
	Turns     []SessionContextTurn `json:"turns,omitempty"`
}

// TraceLawSummary summarizes the evaluated state of a traced standing law.
type TraceLawSummary struct {
	LawID     string   `json:"law_id"`
	Scope     string   `json:"scope,omitempty"`
	Status    string   `json:"status"` // "active" | "contested" | "retracted" | "proposal"
	Texts     []string `json:"texts,omitempty"`
	Enforced  bool     `json:"enforced"`
	Heads     []string `json:"heads,omitempty"`
	ExpectRev string   `json:"expect_rev,omitempty"`
}

// TraceLawEvent represents one causal DAG event in a standing law's history.
type TraceLawEvent struct {
	EventHash  string   `json:"event_hash"`
	Op         string   `json:"op"` // "add" | "edit" | "retract" | "resolve"
	Parents    []string `json:"parents,omitempty"`
	At         string   `json:"at,omitempty"`
	By         string   `json:"by,omitempty"`
	Why        string   `json:"why,omitempty"`
	Text       string   `json:"text,omitempty"`
	Scope      string   `json:"scope,omitempty"`
	Outcome    string   `json:"outcome,omitempty"`
	SourceRefs []string `json:"source_refs,omitempty"`
	Enforced   bool     `json:"enforced"`
}

// TraceResult represents Direction A (entry -> graph/laws/sessions),
// Direction B (session[#turn] -> turns/derived entries/affected laws),
// or Direction C (law -> summary/DAG history/related entries/sessions).
type TraceResult struct {
	Direction         string                 `json:"direction"` // "entry" | "session" | "law"
	Target            string                 `json:"target"`
	EntityID          string                 `json:"entity_id"`
	Entry             *RecallHit             `json:"entry,omitempty"`
	Law               *TraceLawSummary       `json:"law,omitempty"`
	LawEvents         []TraceLawEvent        `json:"law_events,omitempty"`
	RelatedEntries    []TraceEntrySummary    `json:"related_entries,omitempty"`
	SourceEntries     []TraceEntrySummary    `json:"source_entries,omitempty"`
	MentionedBy       []TraceEntrySummary    `json:"mentioned_by,omitempty"`
	Predecessors      []TraceEntrySummary    `json:"predecessors,omitempty"`
	Successors        []TraceEntrySummary    `json:"successors,omitempty"`
	AdditionalParents []TraceEntrySummary    `json:"additional_parents,omitempty"`
	ConflictsWith     []TraceEntrySummary    `json:"conflicts_with,omitempty"`
	Resolves          []TraceEntrySummary    `json:"resolves,omitempty"`
	ResolvedBy        []TraceEntrySummary    `json:"resolved_by,omitempty"`
	Annotations       []TraceEntrySummary    `json:"annotations,omitempty"`
	Annotates         *TraceEntrySummary     `json:"annotates,omitempty"`
	EvidenceEntries   []TraceEntrySummary    `json:"evidence_entries,omitempty"`
	ReferencedBy      []TraceEntrySummary    `json:"referenced_by,omitempty"`
	RelatedLaws             []StandingLaw          `json:"related_laws,omitempty"`
	SessionEvidence         []TraceSessionEvidence `json:"session_evidence,omitempty"`
	DirectSessionEvidence   []TraceSessionEvidence `json:"direct_session_evidence,omitempty"`
	ViaEntrySessionEvidence []TraceSessionEvidence `json:"via_entry_session_evidence,omitempty"`
	SuggestedSessions       []SessionSearchHit     `json:"suggested_sessions,omitempty"`
	Session           *SessionSummary        `json:"session,omitempty"`
	SessionTurns      []SessionContextTurn   `json:"session_turns,omitempty"`
	DerivedEntries    []TraceEntrySummary    `json:"derived_entries,omitempty"`
	AliasEdge         *AliasEdge             `json:"alias_edge,omitempty"`
}

// Trace resolves an entry:<id>/k-<id>, law:<id>/L-<id>, or session:<id>[#turn:<seq>[-<end>]]
// reference bidirectionally without writing derived caches to disk.
func (s *Service) Trace(h *store.Home, cfg ConfigV3, opts TraceOptions) (TraceResult, error) {
	return s.TraceCached(h, cfg, opts, false)
}

// TraceCached resolves an entry, law, or session reference, using the incremental
// session_catalog@1 inverted index for fast suggested_sessions completion.
// When allowWriteCache is false (readonly/guard mode), zero disk writes occur.
func (s *Service) TraceCached(h *store.Home, cfg ConfigV3, opts TraceOptions, allowWriteCache bool) (TraceResult, error) {
	target := strings.TrimSpace(opts.Target)
	if target == "" {
		return TraceResult{}, fail("E_INVALID_REQUEST", "trace target is required")
	}
	ctxTurns := 1
	if opts.ContextTurns != nil {
		ctxTurns = *opts.ContextTurns
	}
	if ctxTurns < 0 {
		ctxTurns = 0
	}
	if ctxTurns > 5 {
		ctxTurns = 5
	}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return TraceResult{}, err
	}
	entries, err := LoadEntriesCataloged(h, cfg, allowWriteCache)
	if err != nil {
		return TraceResult{}, err
	}
	laws, lawErr := ReadLawsTolerant(h, cfg)

	if strings.HasPrefix(target, "alias:") {
		if opts.PeerScope != nil && !opts.PeerScope.SessionsAllowed() {
			return TraceResult{}, fail(ErrPeerScopeDenied, "peer scope forbids tracing alias edges")
		}
		edge, found, aErr := LookupAliasEdge(h, target, s.now())
		if aErr != nil {
			return TraceResult{}, aErr
		}
		if !found {
			return TraceResult{}, fail(ErrEntityNotFound, fmt.Sprintf("alias edge %s not found", target))
		}
		edge.Cue = policy.Redact(edge.Cue).Text
		return TraceResult{
			Direction: "alias",
			Target:    "alias:" + edge.ID,
			EntityID:  cfg.EntityID,
			AliasEdge: &edge,
		}, nil
	}
	if strings.HasPrefix(target, "session:") {
		if opts.PeerScope != nil && !opts.PeerScope.SessionsAllowed() {
			return TraceResult{}, fail(ErrPeerScopeDenied, "peer scope forbids tracing session transcripts")
		}
		res, err := s.traceSession(h, cfg, target, ctxTurns, entries, laws, policy)
		if err != nil {
			return TraceResult{}, err
		}
		return filterTraceResultByPeerScope(res, entries, cfg, opts.PeerScope), nil
	}
	if rawLaw, ok := strings.CutPrefix(target, "law:"); ok {
		lawQuery := strings.TrimSpace(rawLaw)
		if lawQuery == "" {
			return TraceResult{}, fail(ErrInvalidRequest, "law target ID is required (use law:L-<id> or L-<id>)")
		}
		if lawErr != nil {
			return TraceResult{}, lawErr
		}
		suggest := opts.SuggestSessions
		if opts.PeerScope != nil && !opts.PeerScope.SessionsAllowed() {
			f := false
			suggest = &f
		}
		res, err := s.traceLaw(h, cfg, lawQuery, ctxTurns, suggest, entries, laws, policy, allowWriteCache)
		if err != nil {
			return TraceResult{}, err
		}
		if opts.PeerScope != nil && res.Law != nil && !opts.PeerScope.AllowsLawScope(res.Law.Scope) {
			return TraceResult{}, fail(ErrPeerScopeDenied, "peer scope forbids tracing law outside allowed topics")
		}
		return filterTraceResultByPeerScope(res, entries, cfg, opts.PeerScope), nil
	}
	if rawEntry, ok := strings.CutPrefix(target, "entry:"); ok {
		entryQuery := strings.TrimSpace(rawEntry)
		if entryQuery == "" {
			return TraceResult{}, fail(ErrInvalidRequest, "entry target ID is required (use entry:k-<id> or k-<id>)")
		}
		suggest := opts.SuggestSessions
		if opts.PeerScope != nil && !opts.PeerScope.SessionsAllowed() {
			f := false
			suggest = &f
		}
		res, err := s.traceEntry(h, cfg, entryQuery, ctxTurns, suggest, entries, laws, policy, allowWriteCache)
		if err != nil {
			return TraceResult{}, err
		}
		if opts.PeerScope != nil && res.Entry != nil {
			amend := ApplyAmendmentsWithGovernance(entries, len(cfg.ActiveControllers()) > 0)
			if !opts.PeerScope.AllowsEntry(res.Entry.EntryV3, EffectiveSubjectKey(res.Entry.EntryV3, amend)) {
				return TraceResult{}, fail(ErrPeerScopeDenied, "peer scope forbids tracing entry outside authorized scope")
			}
		}
		return filterTraceResultByPeerScope(res, entries, cfg, opts.PeerScope), nil
	}
	if strings.HasPrefix(target, "L-") {
		if lawErr != nil {
			return TraceResult{}, lawErr
		}
		suggest := opts.SuggestSessions
		if opts.PeerScope != nil && !opts.PeerScope.SessionsAllowed() {
			f := false
			suggest = &f
		}
		res, err := s.traceLaw(h, cfg, target, ctxTurns, suggest, entries, laws, policy, allowWriteCache)
		if err != nil {
			return TraceResult{}, err
		}
		if opts.PeerScope != nil && res.Law != nil && !opts.PeerScope.AllowsLawScope(res.Law.Scope) {
			return TraceResult{}, fail(ErrPeerScopeDenied, "peer scope forbids tracing law outside allowed topics")
		}
		return filterTraceResultByPeerScope(res, entries, cfg, opts.PeerScope), nil
	}
	suggest := opts.SuggestSessions
	if opts.PeerScope != nil && !opts.PeerScope.SessionsAllowed() {
		f := false
		suggest = &f
	}
	res, err := s.traceEntry(h, cfg, target, ctxTurns, suggest, entries, laws, policy, allowWriteCache)
	if err != nil {
		return TraceResult{}, err
	}
	if opts.PeerScope != nil && res.Entry != nil {
		amend := ApplyAmendmentsWithGovernance(entries, len(cfg.ActiveControllers()) > 0)
		if !opts.PeerScope.AllowsEntry(res.Entry.EntryV3, EffectiveSubjectKey(res.Entry.EntryV3, amend)) {
			return TraceResult{}, fail(ErrPeerScopeDenied, "peer scope forbids tracing entry outside authorized scope")
		}
	}
	return filterTraceResultByPeerScope(res, entries, cfg, opts.PeerScope), nil
}

func filterTraceResultByPeerScope(res TraceResult, entries []EntryV3, cfg ConfigV3, scope *PeerScope) TraceResult {
	if scope == nil || !scope.IsRestricted() {
		return res
	}
	amend := ApplyAmendmentsWithGovernance(entries, len(cfg.ActiveControllers()) > 0)
	byID := make(map[string]EntryV3, len(entries))
	for _, e := range entries {
		if _, ok := byID[e.ID]; !ok {
			byID[e.ID] = e
		}
	}
	allowedSummary := func(sum TraceEntrySummary) bool {
		e, ok := byID[sum.ID]
		if !ok {
			return false
		}
		return scope.AllowsEntry(e, EffectiveSubjectKey(e, amend))
	}
	filterSums := func(in []TraceEntrySummary) []TraceEntrySummary {
		if len(in) == 0 {
			return nil
		}
		var out []TraceEntrySummary
		for _, s := range in {
			if allowedSummary(s) {
				out = append(out, s)
			}
		}
		return out
	}
	res.RelatedEntries = filterSums(res.RelatedEntries)
	res.SourceEntries = filterSums(res.SourceEntries)
	res.MentionedBy = filterSums(res.MentionedBy)
	res.Predecessors = filterSums(res.Predecessors)
	res.Successors = filterSums(res.Successors)
	res.AdditionalParents = filterSums(res.AdditionalParents)
	res.ConflictsWith = filterSums(res.ConflictsWith)
	res.Resolves = filterSums(res.Resolves)
	res.ResolvedBy = filterSums(res.ResolvedBy)
	res.Annotations = filterSums(res.Annotations)
	res.EvidenceEntries = filterSums(res.EvidenceEntries)
	res.ReferencedBy = filterSums(res.ReferencedBy)
	res.DerivedEntries = filterSums(res.DerivedEntries)
	if res.Annotates != nil && !allowedSummary(*res.Annotates) {
		res.Annotates = nil
	}
	if len(res.RelatedLaws) > 0 {
		var kept []StandingLaw
		for _, r := range res.RelatedLaws {
			if scope.AllowsLawScope(r.Scope) {
				kept = append(kept, r)
			}
		}
		res.RelatedLaws = kept
	}
	if !scope.SessionsAllowed() {
		res.SessionEvidence = nil
		res.DirectSessionEvidence = nil
		res.ViaEntrySessionEvidence = nil
		res.SuggestedSessions = nil
		res.Session = nil
		res.SessionTurns = nil
	}
	return res
}

func summarizeTraceEntry(e EntryV3, superseded map[string]bool, policy redact.Policy) TraceEntrySummary {
	return TraceEntrySummary{
		ID:          e.ID,
		Kind:        e.Kind,
		TemporalLaw: e.EffectiveTemporalLaw(),
		Topic:       e.Topic,
		Title:       policy.Redact(e.Title).Text,
		SourceType:  e.SourceType,
		ActorRole:   e.ActorRole,
		Model:       e.Model,
		Harness:     e.Harness,
		Scope:       e.Scope,
		EventTime:   e.EventTime.Time,
		RecordedAt:  e.RecordedAt,
		Superseded:  superseded[e.ID],
	}
}

func (s *Service) traceEntry(
	h *store.Home,
	cfg ConfigV3,
	target string,
	ctxTurns int,
	suggestFlag *bool,
	entries []EntryV3,
	laws LawLedger,
	policy redact.Policy,
	allowWriteCache bool,
) (TraceResult, error) {
	byID := make(map[string]EntryV3, len(entries))
	byIDVariants := make(map[string][]EntryV3, len(entries))
	for _, e := range entries {
		byIDVariants[e.ID] = append(byIDVariants[e.ID], e)
		if prev, exists := byID[e.ID]; !exists || (prev.Erased && !e.Erased) || (prev.Erased == e.Erased && e.Seal < prev.Seal) {
			byID[e.ID] = e
		}
	}
	var matchedIDs []string
	if _, ok := byID[target]; ok {
		matchedIDs = []string{target}
	} else {
		seenMatch := map[string]bool{}
		for _, e := range entries {
			if strings.HasPrefix(e.ID, target) && !seenMatch[e.ID] {
				seenMatch[e.ID] = true
				matchedIDs = append(matchedIDs, e.ID)
			}
		}
	}
	if len(matchedIDs) == 0 {
		return TraceResult{}, fail("E_ENTITY_NOT_FOUND", "entry not found: "+target)
	}
	if len(matchedIDs) > 1 {
		return TraceResult{}, fail("E_ENTITY_AMBIGUOUS", "entry ID prefix is ambiguous: "+target)
	}
	entry := byID[matchedIDs[0]]
	sameHKVariants := byIDVariants[entry.ID]
	fold := FoldEntriesV4(entries)
	superseded := fold.SupersededSet

	redEntry := entry
	redEntry.Title = policy.Redact(redEntry.Title).Text
	redEntry.Actor = policy.Redact(redEntry.Actor).Text
	hit := RecallHit{
		EntryV3:    redEntry,
		Body:       policy.Redact(entry.Body).Text,
		Superseded: superseded[entry.ID],
		Contested:  fold.ContestedSet[entry.ID],
	}

	res := TraceResult{
		Direction: "entry",
		Target:    entry.ID,
		EntityID:  cfg.EntityID,
		Entry:     &hit,
	}
	// Preserve distinct same-HK multi-seal contested variants without silent overwrite (T2).
	if len(sameHKVariants) > 1 {
		for _, v := range sameHKVariants {
			if v.Seal != entry.Seal {
				res.ConflictsWith = append(res.ConflictsWith, summarizeTraceEntry(v, superseded, policy))
			}
		}
	}

	// Predecessors chain via Supersedes (immediate parent first).
	seenPred := map[string]bool{entry.ID: true}
	for cur := entry.Supersedes; cur != "" && len(res.Predecessors) < 64; {
		if seenPred[cur] {
			break
		}
		seenPred[cur] = true
		parent, ok := byID[cur]
		if !ok {
			break
		}
		res.Predecessors = append(res.Predecessors, summarizeTraceEntry(parent, superseded, policy))
		cur = parent.Supersedes
	}

	// Successors chain via entries whose Supersedes points forward (BFS/ordered).
	seenSucc := map[string]bool{entry.ID: true}
	queue := []string{entry.ID}
	for len(queue) > 0 && len(res.Successors) < 64 {
		cur := queue[0]
		queue = queue[1:]
		var children []EntryV3
		for _, other := range entries {
			if other.Supersedes == cur && !seenSucc[other.ID] {
				children = append(children, other)
			}
		}
		slices.SortFunc(children, func(a, b EntryV3) int { return CompareEntries(a, b, "recorded") })
		for _, ch := range children {
			seenSucc[ch.ID] = true
			res.Successors = append(res.Successors, summarizeTraceEntry(ch, superseded, policy))
			queue = append(queue, ch.ID)
		}
	}

	// Additional parents.
	for _, pid := range entry.AdditionalParents {
		if p, ok := byID[pid]; ok {
			res.AdditionalParents = append(res.AdditionalParents, summarizeTraceEntry(p, superseded, policy))
		}
	}

	// Bidirectional conflicts_with.
	conflictSeen := map[string]bool{}
	for _, cid := range entry.ConflictsWith {
		if c, ok := byID[cid]; ok && !conflictSeen[cid] {
			conflictSeen[cid] = true
			res.ConflictsWith = append(res.ConflictsWith, summarizeTraceEntry(c, superseded, policy))
		}
	}
	for _, other := range entries {
		if other.ID != entry.ID && slices.Contains(other.ConflictsWith, entry.ID) && !conflictSeen[other.ID] {
			conflictSeen[other.ID] = true
			res.ConflictsWith = append(res.ConflictsWith, summarizeTraceEntry(other, superseded, policy))
		}
	}

	// Resolves / ResolvedBy.
	for _, rid := range entry.Resolves {
		if r, ok := byID[rid]; ok {
			res.Resolves = append(res.Resolves, summarizeTraceEntry(r, superseded, policy))
		}
	}
	for _, other := range entries {
		if slices.Contains(other.Resolves, entry.ID) {
			res.ResolvedBy = append(res.ResolvedBy, summarizeTraceEntry(other, superseded, policy))
		}
	}

	// Annotates / Annotations.
	if entry.Annotates != "" {
		if t, ok := byID[entry.Annotates]; ok {
			sum := summarizeTraceEntry(t, superseded, policy)
			res.Annotates = &sum
		}
	}
	for _, other := range entries {
		if other.Annotates == entry.ID {
			res.Annotations = append(res.Annotations, summarizeTraceEntry(other, superseded, policy))
		}
	}

	// Entry evidence references & reverse references.
	for _, ref := range entry.EvidenceRefs {
		if id, ok := strings.CutPrefix(ref, "entry:"); ok {
			if targetEntry, exists := byID[id]; exists {
				res.EvidenceEntries = append(res.EvidenceEntries, summarizeTraceEntry(targetEntry, superseded, policy))
			}
		}
	}
	entryRef := "entry:" + entry.ID
	for _, other := range entries {
		if other.ID != entry.ID && slices.Contains(other.EvidenceRefs, entryRef) {
			res.ReferencedBy = append(res.ReferencedBy, summarizeTraceEntry(other, superseded, policy))
		}
	}

	// Active standing laws whose source_refs point to this entry, or cited by entry's evidence_refs.
	citedLawIDs := map[string]bool{}
	for _, ref := range entry.EvidenceRefs {
		if lid, ok := strings.CutPrefix(ref, "law:"); ok && lid != "" {
			citedLawIDs[lid] = true
		}
	}
	seenLaw := map[string]bool{}
	for _, rule := range laws.Rules {
		if slices.Contains(rule.SourceRefs, entryRef) || citedLawIDs[rule.ID] {
			key := rule.ID + "\x00" + rule.EventHash
			if seenLaw[key] {
				continue
			}
			seenLaw[key] = true
			r := rule
			r.Text = policy.Redact(r.Text).Text
			res.RelatedLaws = append(res.RelatedLaws, r)
		}
	}

	// Resolve explicit session: evidence refs.
	linked := linkedEntryCountsBySession(entries)
	explicitSessionTurns := map[string]bool{}
	for _, ref := range entry.EvidenceRefs {
		sr, ok := ParseSessionRef(ref)
		if !ok {
			continue
		}
		ev := resolveSessionEvidence(h.SessionsRoot(), cfg, sr, ctxTurns, linked, policy)
		for _, t := range ev.Turns {
			if t.IsTarget {
				explicitSessionTurns[fmt.Sprintf("%s#%d", sr.SessionID, t.TurnSeq)] = true
			}
		}
		res.SessionEvidence = append(res.SessionEvidence, ev)
	}

	// High-precision candidate completion via inverted session_catalog@1 (strictly marked
	// as suggested_sessions, never formal evidence). Reads at most 10 candidate session files
	// and enforces Q >= 0.70 + rare-anchor/version-boundary abstention so unrelated turns never leak.
	wantSuggest := (suggestFlag == nil && len(res.SessionEvidence) == 0) || (suggestFlag != nil && *suggestFlag)
	if wantSuggest {
		// Reuse EntryRankTime so precision=="unknown"/basis=="unknown" properly
		// falls back to RecordedAt (T3).
		anchor, _, _, _ := EntryRankTime(entry, time.Time{})
		res.SuggestedSessions = s.suggestSessionsForTrace(
			h, cfg,
			traceSuggestTarget{
				Title:       entry.Title,
				Topic:       entry.Topic,
				SubjectKey:  entry.SubjectKey,
				Tags:        entry.Tags,
				Concepts:    entry.Concepts,
				Body:        searchText(entry.Body),
				Scope:       entry.Scope,
				AnchorTime:  anchor,
			},
			ctxTurns, policy, explicitSessionTurns, allowWriteCache,
		)
	}

	return res, nil
}

func resolveSessionEvidence(root *os.Root, cfg ConfigV3, sr SessionRef, ctxTurns int, linked map[string]int, policy redact.Policy) TraceSessionEvidence {
	ev := TraceSessionEvidence{
		Ref:       sr.Raw,
		SessionID: sr.SessionID,
		StartTurn: sr.StartTurn,
		EndTurn:   sr.EndTurn,
	}
	ps, err := ReadSession(root, cfg, sr.SessionID)
	if errors.Is(err, os.ErrNotExist) {
		ev.Missing = true
		ev.Error = "session file not found"
		return ev
	}
	if err != nil && len(ps.Turns) == 0 {
		ev.Missing = true
		ev.Error = err.Error()
		return ev
	}
	sum := summarizeSession(ps, linked, policy)
	ev.Title = sum.Title
	if len(ps.Turns) == 0 {
		ev.Missing = true
		ev.Error = "session has no turns"
		return ev
	}
	if sr.StartTurn == 0 {
		endIdx := min(len(ps.Turns)-1, 19)
		ev.Turns = buildContextWindow(ps.Turns, 0, endIdx, 0, policy, 0)
		return ev
	}
	if sr.StartTurn > len(ps.Turns) || sr.EndTurn > len(ps.Turns) {
		ev.Missing = true
		ev.Error = fmt.Sprintf("turn out of range (session has %d turns)", len(ps.Turns))
		return ev
	}
	ev.Turns = buildContextWindow(ps.Turns, sr.StartTurn-1, sr.EndTurn-1, ctxTurns, policy, 0)
	return ev
}

func (s *Service) traceSession(
	h *store.Home,
	cfg ConfigV3,
	target string,
	ctxTurns int,
	entries []EntryV3,
	laws LawLedger,
	policy redact.Policy,
) (TraceResult, error) {
	sr, ok := ParseSessionRef(target)
	if !ok {
		return TraceResult{}, fail("E_INVALID_REQUEST", "invalid session reference (use session:<id> or session:<id>#turn:<seq>)")
	}
	ps, err := ReadSession(h.SessionsRoot(), cfg, sr.SessionID)
	if errors.Is(err, os.ErrNotExist) {
		return TraceResult{}, fail("E_ENTITY_NOT_FOUND", "session not found: "+sr.SessionID)
	}
	if err != nil && len(ps.Turns) == 0 {
		return TraceResult{}, err
	}
	if sr.StartTurn > 0 && (sr.StartTurn > len(ps.Turns) || sr.EndTurn > len(ps.Turns)) {
		return TraceResult{}, fail("E_ENTITY_NOT_FOUND", fmt.Sprintf("turn %d-%d out of range for session %s (%d turns)", sr.StartTurn, sr.EndTurn, sr.SessionID, len(ps.Turns)))
	}
	linked := linkedEntryCountsBySession(entries)
	sum := summarizeSession(ps, linked, policy)
	res := TraceResult{
		Direction: "session",
		Target:    sr.Raw,
		EntityID:  cfg.EntityID,
		Session:   &sum,
	}
	if len(ps.Turns) > 0 {
		if sr.StartTurn == 0 {
			endIdx := min(len(ps.Turns)-1, 19)
			res.SessionTurns = buildContextWindow(ps.Turns, 0, endIdx, 0, policy, 0)
		} else {
			res.SessionTurns = buildContextWindow(ps.Turns, sr.StartTurn-1, sr.EndTurn-1, ctxTurns, policy, 0)
		}
	}

	superseded := SupersededEntries(entries)
	var derived []EntryV3
	derivedIDs := map[string]bool{}
	for _, e := range entries {
		for _, ref := range e.EvidenceRefs {
			if er, ok := ParseSessionRef(ref); ok && sr.Overlaps(er) {
				derived = append(derived, e)
				derivedIDs[e.ID] = true
				break
			}
		}
	}
	slices.SortFunc(derived, func(a, b EntryV3) int { return CompareEntries(a, b, "event") })
	for _, e := range derived {
		res.DerivedEntries = append(res.DerivedEntries, summarizeTraceEntry(e, superseded, policy))
	}

	// Active laws referencing this session directly or citing any derived entry.
	for _, rule := range laws.Rules {
		matched := false
		for _, ref := range rule.SourceRefs {
			if er, ok := ParseSessionRef(ref); ok && sr.Overlaps(er) {
				matched = true
				break
			}
			if eid, ok := strings.CutPrefix(ref, "entry:"); ok && derivedIDs[eid] {
				matched = true
				break
			}
		}
		if matched {
			r := rule
			r.Text = policy.Redact(r.Text).Text
			res.RelatedLaws = append(res.RelatedLaws, r)
		}
	}
	return res, nil
}

func lawEventLawID(w LawEventWrapper) string {
	if w.Event == nil {
		return ""
	}
	if stringField(w.Event, "op") == "add" {
		lid, err := DeriveLawIDV4(w.EventHash)
		if err == nil {
			return lid
		}
		return ""
	}
	return stringField(w.Event, "law_id")
}

func isLawIDTokenChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func containsLawIDToken(text, lawID string) bool {
	if text == "" || lawID == "" {
		return false
	}
	start := 0
	for {
		idx := strings.Index(text[start:], lawID)
		if idx < 0 {
			return false
		}
		abs := start + idx
		end := abs + len(lawID)
		leftOK := abs == 0 || !isLawIDTokenChar(text[abs-1])
		rightOK := end == len(text) || !isLawIDTokenChar(text[end])
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

func entryCitesLaw(e EntryV3, lawID string) bool {
	lawRef := "law:" + lawID
	for _, ref := range e.EvidenceRefs {
		if ref == lawRef || ref == lawID || containsLawIDToken(ref, lawID) {
			return true
		}
	}
	for _, a := range e.Anchors {
		if a == lawRef || a == lawID || containsLawIDToken(a, lawID) {
			return true
		}
	}
	for _, tg := range e.Tags {
		if tg == lawRef || tg == lawID || containsLawIDToken(tg, lawID) {
			return true
		}
	}
	if containsLawIDToken(e.Title, lawID) || containsLawIDToken(e.Body, lawID) {
		return true
	}
	return false
}

func (s *Service) traceLaw(
	h *store.Home,
	cfg ConfigV3,
	lawQuery string,
	ctxTurns int,
	suggestFlag *bool,
	entries []EntryV3,
	laws LawLedger,
	policy redact.Policy,
	allowWriteCache bool,
) (TraceResult, error) {
	wrapperByHash := make(map[string]LawEventWrapper, len(laws.Events))
	proposalSet := make(map[string]bool, len(laws.Proposals))
	for _, ph := range laws.Proposals {
		proposalSet[ph] = true
	}
	allLawIDsSet := make(map[string]bool, len(laws.Laws)+len(laws.Events))
	for lid := range laws.Laws {
		allLawIDsSet[lid] = true
	}
	for _, w := range laws.Events {
		wrapperByHash[w.EventHash] = w
		if lid := lawEventLawID(w); lid != "" {
			allLawIDsSet[lid] = true
		}
	}
	allLawIDs := sortedSetKeys(allLawIDsSet)

	var matched []string
	for _, lid := range allLawIDs {
		if lid == lawQuery {
			matched = []string{lid}
			break
		}
		if strings.HasPrefix(lid, lawQuery) {
			matched = append(matched, lid)
		}
	}
	if len(matched) == 0 {
		return TraceResult{}, fail(ErrEntityNotFound, "law not found: "+lawQuery)
	}
	if len(matched) > 1 {
		return TraceResult{}, fail(ErrEntityAmbiguous, "law ID prefix is ambiguous: "+lawQuery)
	}
	lawID := matched[0]

	// Collect ordered causal DAG history for this LawID (following AuditOrder).
	seenHash := make(map[string]bool)
	var lawEvents []TraceLawEvent
	appendEvent := func(w LawEventWrapper) {
		if w.Event == nil || seenHash[w.EventHash] || lawEventLawID(w) != lawID {
			return
		}
		seenHash[w.EventHash] = true
		at := stringField(w.Event, "at")
		if at == "" {
			at = stringField(w.Event, "recorded_at")
		}
		lawEvents = append(lawEvents, TraceLawEvent{
			EventHash:  w.EventHash,
			Op:         stringField(w.Event, "op"),
			Parents:    stringSliceField(w.Event, "parents"),
			At:         at,
			By:         policy.Redact(stringField(w.Event, "by")).Text,
			Why:        policy.Redact(stringField(w.Event, "why")).Text,
			Text:       policy.Redact(stringField(w.Event, "text")).Text,
			Scope:      stringField(w.Event, "scope"),
			Outcome:    stringField(w.Event, "outcome"),
			SourceRefs: stringSliceField(w.Event, "source_refs"),
			Enforced:   !proposalSet[w.EventHash],
		})
	}
	for _, eh := range laws.AuditOrder {
		if w, ok := wrapperByHash[eh]; ok {
			appendEvent(w)
		}
	}
	for _, w := range laws.Events {
		appendEvent(w)
	}

	// Build evaluated summary covering active, contested, retracted, and proposal-only laws.
	summary := TraceLawSummary{LawID: lawID}
	if evLaw, ok := laws.Laws[lawID]; ok {
		summary.Status = evLaw.Status
		summary.Enforced = evLaw.Status == "active" || evLaw.Status == "contested"
		summary.Heads = slices.Clone(evLaw.Frontier)
		summary.ExpectRev = evLaw.ExpectRev
		for _, txt := range evLaw.Texts {
			if txt != "" {
				summary.Texts = append(summary.Texts, policy.Redact(txt).Text)
			}
		}
		if len(evLaw.Variants) > 0 && evLaw.Variants[0].Scope != "" {
			summary.Scope = evLaw.Variants[0].Scope
		}
	} else {
		summary.Status = "proposal"
		summary.Enforced = false
		parentReferenced := make(map[string]bool, len(lawEvents))
		for _, ev := range lawEvents {
			for _, p := range ev.Parents {
				parentReferenced[p] = true
			}
		}
		seenText := map[string]bool{}
		for _, ev := range lawEvents {
			if !parentReferenced[ev.EventHash] {
				summary.Heads = append(summary.Heads, ev.EventHash)
				if ev.Text != "" && !seenText[ev.Text] {
					seenText[ev.Text] = true
					summary.Texts = append(summary.Texts, ev.Text)
				}
			}
		}
		slices.Sort(summary.Heads)
	}
	if summary.Scope == "" {
		for i := len(lawEvents) - 1; i >= 0; i-- {
			if lawEvents[i].Scope != "" {
				summary.Scope = lawEvents[i].Scope
				break
			}
		}
	}
	if summary.Scope == "" {
		summary.Scope = "core"
	}

	res := TraceResult{
		Direction: "law",
		Target:    "law:" + lawID,
		EntityID:  cfg.EntityID,
		Law:       &summary,
		LawEvents: lawEvents,
	}

	// Collect related entries with strict separation (T3):
	// (a) SourceEntries: direct entries cited in any law event's source_refs (entry:<id>)
	// (b) MentionedBy: reverse mentions (entries citing law:<LawID> or <LawID> in text/refs)
	// RelatedEntries retains the union for backward compatibility, while SessionEvidence
	// is pulled ONLY from direct law source_refs and direct SourceEntries (NEVER from reverse mentions!).
	// Key contested same-HK variants by ID+Seal so distinct variants are never clobbered (T2).
	byIDVariants := make(map[string][]EntryV3, len(entries))
	for _, e := range entries {
		byIDVariants[e.ID] = append(byIDVariants[e.ID], e)
	}
	superseded := SupersededEntries(entries)
	sourceMap := make(map[string]EntryV3)
	mentionMap := make(map[string]EntryV3)
	sourceIDSet := make(map[string]bool)
	for _, ev := range lawEvents {
		for _, ref := range ev.SourceRefs {
			if eid, ok := strings.CutPrefix(ref, "entry:"); ok && eid != "" {
				for _, e := range byIDVariants[eid] {
					sourceMap[e.ID+"#"+e.Seal] = e
					sourceIDSet[e.ID] = true
				}
			}
		}
	}
	for _, e := range entries {
		if sourceIDSet[e.ID] {
			continue
		}
		if entryCitesLaw(e, lawID) {
			mentionMap[e.ID+"#"+e.Seal] = e
		}
	}
	var sourceList, mentionList, relatedList []EntryV3
	for _, e := range sourceMap {
		sourceList = append(sourceList, e)
		relatedList = append(relatedList, e)
	}
	for _, e := range mentionMap {
		mentionList = append(mentionList, e)
		relatedList = append(relatedList, e)
	}
	slices.SortFunc(sourceList, func(a, b EntryV3) int { return CompareEntries(a, b, "event") })
	slices.SortFunc(mentionList, func(a, b EntryV3) int { return CompareEntries(a, b, "event") })
	slices.SortFunc(relatedList, func(a, b EntryV3) int { return CompareEntries(a, b, "event") })
	for _, e := range sourceList {
		res.SourceEntries = append(res.SourceEntries, summarizeTraceEntry(e, superseded, policy))
	}
	for _, e := range mentionList {
		res.MentionedBy = append(res.MentionedBy, summarizeTraceEntry(e, superseded, policy))
	}
	for _, e := range relatedList {
		res.RelatedEntries = append(res.RelatedEntries, summarizeTraceEntry(e, superseded, policy))
	}

	// Resolve explicit session: evidence ONLY from law events' source_refs (direct)
	// and direct SourceEntries (via_entry), clearly distinguishing both (T3).
	linked := linkedEntryCountsBySession(entries)
	seenSessRef := map[string]bool{}
	explicitSessionTurns := map[string]bool{}
	addSessionRef := func(ref, source string) {
		sr, ok := ParseSessionRef(ref)
		if !ok || seenSessRef[sr.Raw] {
			return
		}
		seenSessRef[sr.Raw] = true
		ev := resolveSessionEvidence(h.SessionsRoot(), cfg, sr, ctxTurns, linked, policy)
		ev.Source = source
		for _, t := range ev.Turns {
			if t.IsTarget {
				explicitSessionTurns[fmt.Sprintf("%s#%d", sr.SessionID, t.TurnSeq)] = true
			}
		}
		if source == "direct" {
			res.DirectSessionEvidence = append(res.DirectSessionEvidence, ev)
		} else {
			res.ViaEntrySessionEvidence = append(res.ViaEntrySessionEvidence, ev)
		}
		res.SessionEvidence = append(res.SessionEvidence, ev)
	}
	for _, ev := range lawEvents {
		for _, ref := range ev.SourceRefs {
			addSessionRef(ref, "direct")
		}
	}
	for _, e := range sourceList {
		for _, ref := range e.EvidenceRefs {
			addSessionRef(ref, "via_entry")
		}
	}

	// High-precision candidate completion via session_catalog@1 when no explicit session evidence exists (or requested).
	wantSuggest := (suggestFlag == nil && len(res.SessionEvidence) == 0) || (suggestFlag != nil && *suggestFlag)
	if wantSuggest {
		var titleParts []string
		titleParts = append(titleParts, summary.Texts...)
		if len(titleParts) == 0 {
			for i := len(lawEvents) - 1; i >= 0; i-- {
				if lawEvents[i].Text != "" {
					titleParts = append(titleParts, lawEvents[i].Text)
					break
				}
			}
		}
		var whyText string
		for i := len(lawEvents) - 1; i >= 0; i-- {
			if lawEvents[i].Why != "" {
				whyText = lawEvents[i].Why
				break
			}
		}
		var anchor time.Time
		for i := len(lawEvents) - 1; i >= 0; i-- {
			if lawEvents[i].At != "" {
				if parsed, err := time.Parse(time.RFC3339Nano, lawEvents[i].At); err == nil {
					anchor = parsed
					break
				}
			}
		}
		res.SuggestedSessions = s.suggestSessionsForTrace(
			h, cfg,
			traceSuggestTarget{
				Title:      strings.Join(titleParts, " "),
				Topic:      summary.Scope,
				Body:       whyText,
				AnchorTime: anchor,
			},
			ctxTurns, policy, explicitSessionTurns, allowWriteCache,
		)
	}

	return res, nil
}

type traceSuggestTarget struct {
	Title      string
	Topic      string
	SubjectKey string
	Tags       []string
	Concepts   []string
	Body       string
	Scope      string
	AnchorTime time.Time
}

// suggestSessionsForTrace implements the Astra §3.1 + T3 high-precision session suggestion gate:
//   - Extracts rare anchors (versions with directional target/prior separation, paths, error codes,
//     code symbols, subject, concepts, tags, non-overlapping CJK & ASCII rare terms).
//   - Shortlists <=10 candidate sessions directly from session_catalog@1 without forcing AND-all
//     user query rules on title boilerplate.
//   - Evaluates strictly against EACH TURN'S OWN title, summary, and content (NEVER an inherited
//     session title from another turn, T3!).
//   - Computes global DF across candidate turns, drops overly common terms, rejects turns that
//     mention ONLY a conflicting/prior version, and enforces Q >= 0.70 + (1 hard anchor OR >=2 rare terms).
func (s *Service) suggestSessionsForTrace(
	h *store.Home,
	cfg ConfigV3,
	tgt traceSuggestTarget,
	ctxTurns int,
	policy redact.Policy,
	explicitSessionTurns map[string]bool,
	allowWriteCache bool,
) []SessionSearchHit {
	headerText := strings.TrimSpace(strings.Join([]string{
		tgt.Title,
		tgt.SubjectKey,
		strings.Join(tgt.Tags, " "),
		strings.Join(tgt.Concepts, " "),
	}, " "))
	bodyExcerpt := LimitUTF8(collapseWhitespace(tgt.Body), 320)
	fullExtract := strings.TrimSpace(headerText + " " + bodyExcerpt)
	if fullExtract == "" {
		return nil
	}

	plan := BuildQueryPlan(headerText, nil)
	bodyPlan := BuildQueryPlan(bodyExcerpt, nil)

	// Directional version separation (T3): when title says "upgraded to v2.0.0 from v1.0.0" or
	// "rolled back to v1.0.1 from v1.2.1", treat targetVer as required target and priorVer as
	// conflicting prior-only version.
	dirTargetVer, dirPriorVer, hasDirVer := ExtractStructuredVersionTransition(tgt.Title)

	var versionLits []ProtectedLiteral
	var hardAnchors []ProtectedLiteral
	seenHard := map[string]bool{}
	addHard := func(lit ProtectedLiteral) {
		if hasDirVer && lit.Kind == LiteralVersion && dirPriorVer != "" && lit.Lower == dirPriorVer && lit.Lower != dirTargetVer {
			return // Never treat the superseded/prior version in a transition as target version!
		}
		key := string(lit.Kind) + "\x00" + lit.Lower
		if seenHard[key] {
			return
		}
		seenHard[key] = true
		if lit.Kind == LiteralVersion {
			versionLits = append(versionLits, lit)
		}
		hardAnchors = append(hardAnchors, lit)
	}
	if hasDirVer && dirTargetVer != "" {
		addHard(ProtectedLiteral{Raw: dirTargetVer, Lower: dirTargetVer, Kind: LiteralVersion})
	}
	for _, lit := range plan.Protected {
		addHard(lit)
	}
	headerHardCount := len(hardAnchors)
	for _, lit := range bodyPlan.Protected {
		// T3: NEVER extract body-only incidental versions as target versionLits (only title/subject/tags
		// determine target version; body versions may be historical/prior mentions!).
		if lit.Kind == LiteralPath || lit.Kind == LiteralError || lit.Kind == LiteralRef {
			addHard(lit)
		} else if headerHardCount == 0 && lit.Kind == LiteralSymbol && len(lit.Raw) >= 8 {
			addHard(lit)
		}
	}

	// Collect independent rare lexical terms using non-overlapping CJK chunks (T3).
	var rareTerms []string
	seenTerm := map[string]bool{}
	addRare := func(tok string) {
		low := strings.ToLower(strings.TrimSpace(tok))
		if low == "" || seenTerm[low] || assocStopwords[low] || multilingualStopwords[low] {
			return
		}
		if portDigitsRe.MatchString(low) || (!containsNonASCII(low) && len(low) < 4) {
			return
		}
		if containsNonASCII(low) && countBaseClusters(low) < 2 {
			return
		}
		seenTerm[low] = true
		rareTerms = append(rareTerms, low)
	}
	for _, rc := range plan.Residual {
		if rc.IsCJK {
			runes := []rune(rc.Raw)
			if len(runes) <= 3 {
				addRare(rc.Raw)
			} else {
				// Non-overlapping 2-rune segments so one 4-char word does not create 3 overlapping hits!
				for i := 0; i+1 < len(runes); i += 2 {
					addRare(string(runes[i : i+2]))
				}
			}
		} else {
			addRare(rc.Raw)
		}
	}
	for _, c := range tgt.Concepts {
		addRare(c)
	}
	for _, tg := range tgt.Tags {
		if tg != tgt.Topic && tg != "unsorted" {
			addRare(tg)
		}
	}
	if len(hardAnchors) == 0 && len(rareTerms) == 0 {
		return nil
	}

	var qParts []string
	for _, ha := range hardAnchors {
		qParts = append(qParts, ha.Raw)
	}
	for i, rt := range rareTerms {
		if i >= 8 {
			break
		}
		qParts = append(qParts, rt)
	}
	queryText := LimitUTF8(strings.TrimSpace(strings.Join(qParts, " ")), 240)
	if queryText == "" {
		return nil
	}
	var anchorPtr *time.Time
	if !tgt.AnchorTime.IsZero() {
		a := tgt.AnchorTime
		anchorPtr = &a
	}

	// Shortlist <=10 candidate sessions directly from the catalog (T3).
	rawQ := ParseSearchQuery(queryText)
	if len(rawQ.Clauses) == 0 {
		return nil
	}
	candEntries, _ := s.candidateSessionsFast(h, cfg, rawQ, SessionSearchOptions{Query: queryText}, time.Time{}, time.Time{}, anchorPtr, 10, allowWriteCache)
	if len(candEntries) == 0 {
		return nil
	}
	records := LoadCandidateRecordsWithOptions(h.SessionsRoot(), cfg, candEntries, sessionVerifyOptsForConfig(h, cfg))
	if len(records) == 0 {
		return nil
	}

	type turnCand struct {
		rec      SessionFileRecord
		turnIdx  int
		turn     SessionTurn
		ownRaw   string // Strictly THIS turn's own title + summary + content (NEVER inherited, T3!)
		ownLow   string
		effTitle string
		effTopic string
	}
	var cands []turnCand
	var docs []SearchDocument
	for _, rec := range records {
		effTitle, effTopic := "", ""
		for _, t := range rec.Parsed.Turns {
			if t.Erased {
				continue
			}
			if t.Title != "" {
				effTitle = t.Title
			}
			if t.Topic != "" {
				effTopic = t.Topic
			}
		}
		for i, t := range rec.Parsed.Turns {
			if t.Erased {
				continue
			}
			turnKey := fmt.Sprintf("%s#%d", t.SessionID, t.TurnSeq)
			if explicitSessionTurns[turnKey] {
				continue
			}
			// Own-turn text ONLY for admission & version matching!
			ownRaw := strings.TrimSpace(strings.Join([]string{t.Title, t.Summary, t.Content}, "\n"))
			if ownRaw == "" {
				continue
			}
			ownLow := strings.ToLower(ownRaw)
			turnTopic := t.Topic
			if turnTopic == "" {
				turnTopic = effTopic
			}
			turnTitle := t.Title
			if turnTitle == "" {
				turnTitle = effTitle
			}
			cands = append(cands, turnCand{
				rec:      rec,
				turnIdx:  i,
				turn:     t,
				ownRaw:   ownRaw,
				ownLow:   ownLow,
				effTitle: turnTitle,
				effTopic: turnTopic,
			})
			docs = append(docs, SearchDocument{
				Title:       t.Title,
				Topic:       turnTopic,
				Tags:        strings.Join(t.Tags, " "),
				Summary:     t.Summary,
				Body:        t.Content,
				ActiveBoost: 1.0,
			})
		}
	}
	if len(cands) == 0 {
		return nil
	}

	bm25 := ScoreCorpus(rawQ, docs)

	// Compute global DF across candidate turns for rareTerms (T3).
	df := make(map[string]int, len(rareTerms))
	for _, rt := range rareTerms {
		isASCII := !containsNonASCII(rt)
		cnt := 0
		for _, tc := range cands {
			if isASCII {
				if hasASCIIWord(tc.ownLow, rt) {
					cnt++
				}
			} else if strings.Contains(tc.ownLow, rt) {
				cnt++
			}
		}
		df[rt] = cnt
	}
	maxCommonDF := max(4, (len(cands)*6)/10)

	// Build set of target version lowers for conflict detection.
	targetVerSet := map[string]bool{}
	for _, vl := range versionLits {
		targetVerSet[vl.Lower] = true
	}

	// Compute session-level uniqueness (hardSessDF) for non-ref hard anchors so generic
	// repeated paths/error codes/symbols across multiple sessions cannot bypass version/rare gates (T3).
	hardSessDF := make(map[string]int, len(hardAnchors))
	for _, ha := range hardAnchors {
		if ha.Kind == LiteralRef || ha.Kind == LiteralVersion {
			continue
		}
		seenSess := map[string]bool{}
		for _, tc := range cands {
			if MatchProtectedLiteral(ha, tc.ownRaw, tc.ownLow) > 0 {
				seenSess[tc.turn.SessionID] = true
			}
		}
		hardSessDF[string(ha.Kind)+"\x00"+ha.Lower] = len(seenSess)
	}

	type scoredSuggestion struct {
		hit SessionSearchHit
		q   float64
	}
	var accepted []scoredSuggestion
	seenTurn := map[string]bool{}

	for i, tc := range cands {
		turnKey := fmt.Sprintf("%s#%d", tc.turn.SessionID, tc.turn.TurnSeq)
		if seenTurn[turnKey] {
			continue
		}

		// 1. Directional version conflict abstention & hard anchor matching on OWN-TURN text ONLY!
		hardHits := 0
		versionMatched := false
		explicitRefMatched := false
		uniqueNonVerHardMatched := false
		var matchedRationale []string
		for _, ha := range hardAnchors {
			if MatchProtectedLiteral(ha, tc.ownRaw, tc.ownLow) > 0 {
				hardHits++
				matchedRationale = append(matchedRationale, ha.Raw)
				if ha.Kind == LiteralVersion {
					versionMatched = true
				} else if ha.Kind == LiteralRef {
					explicitRefMatched = true
					uniqueNonVerHardMatched = true
				} else if ha.Kind == LiteralError || ha.Kind == LiteralPath || (ha.Kind == LiteralSymbol && len(ha.Raw) >= 6) {
					if hardSessDF[string(ha.Kind)+"\x00"+ha.Lower] <= 1 {
						uniqueNonVerHardMatched = true
					}
				}
			}
		}
		if len(versionLits) > 0 {
			// Bidirectional directional-transition check (T3): if candidate turn itself
			// expresses a directional transition ("从 v1.0.1 升级到 v2.0.0") whose explicit
			// target version does NOT match our target versions, ABSTAIN even if it mentions
			// our version as the prior/old version!
			if candTarget, _, isCandTrans := ExtractStructuredVersionTransition(tc.ownRaw); isCandTrans && candTarget != "" {
				if !targetVerSet[candTarget] {
					continue
				}
			}
			// T3: When target has explicit version(s), a turn that does NOT match any target
			// version MUST abstain unless it carries an explicit ref (entry:/law:). Generic
			// paths/error codes/symbols NEVER override a missing or conflicting version!
			if !versionMatched && !explicitRefMatched {
				continue
			}
		} else if hardHits > 0 && !uniqueNonVerHardMatched {
			// Generic non-unique path/error/symbol across multiple sessions does not auto-pass as hard anchor.
			hardHits = 0
		}

		// 2. Independent rare term hits filtered by global DF (T3).
		rareHits := 0
		activeRareDenom := 0
		for _, rt := range rareTerms {
			if len(cands) >= 6 && df[rt] > maxCommonDF {
				continue // Too common across candidate turns to serve as a discriminating rare anchor.
			}
			activeRareDenom++
			hit := false
			if !containsNonASCII(rt) {
				hit = hasASCIIWord(tc.ownLow, rt)
			} else {
				hit = strings.Contains(tc.ownLow, rt)
			}
			if hit {
				rareHits++
				matchedRationale = append(matchedRationale, rt)
			}
		}

		// Gate: require at least 1 hard anchor hit OR at least 2 independent rare term hits.
		if hardHits == 0 && rareHits < 2 {
			continue
		}

		// 3. Compute Q = 0.60*rareAnchorCov + 0.25*contentNorm + 0.10*timeProx + 0.05*contextFit.
		var rareAnchorCov float64
		if hardHits > 0 {
			denom := float64(min(len(hardAnchors), 2))
			if denom < 1 {
				denom = 1
			}
			rareAnchorCov = min(1.0, float64(hardHits)/denom)
		} else {
			denom := float64(min(max(2, activeRareDenom), 3))
			rareAnchorCov = min(1.0, float64(rareHits)/denom)
		}
		rawScore := bm25[i].Score
		if rawScore <= 0 && hardHits > 0 {
			rawScore = float64(hardHits) * 14.0
		}
		contentNorm := min(1.0, rawScore/(rawScore+12.0))
		timeProx := 0.0
		var timeDeltaTag string
		if anchorPtr != nil && !anchorPtr.IsZero() {
			if ts, err := time.Parse(time.RFC3339Nano, tc.turn.Timestamp); err == nil {
				diff := ts.Sub(*anchorPtr)
				if diff < 0 {
					diff = -diff
				}
				switch {
				case diff <= 24*time.Hour:
					timeProx = 1.0
					timeDeltaTag = fmt.Sprintf("delta:%dh", int(diff.Hours()))
				case diff <= 7*24*time.Hour:
					timeProx = 0.65
					timeDeltaTag = fmt.Sprintf("delta:%dd", int(diff.Hours()/24))
				case diff <= 30*24*time.Hour:
					timeProx = 0.35
					timeDeltaTag = fmt.Sprintf("delta:%dd", int(diff.Hours()/24))
				default:
					timeDeltaTag = fmt.Sprintf("delta:%dd", int(diff.Hours()/24))
				}
			}
		}
		contextFit := 0.0
		if tgt.Topic != "" && tgt.Topic != "unsorted" && tgt.Topic != "core" && tc.effTopic == tgt.Topic {
			contextFit += 0.5
		}
		if tgt.Scope != "" && tc.turn.Scope == tgt.Scope {
			contextFit += 0.5
		}

		qScore := 0.60*rareAnchorCov + 0.25*contentNorm + 0.10*timeProx + 0.05*contextFit
		if qScore < 0.70 {
			continue
		}
		seenTurn[turnKey] = true

		rt := redactTurnForRead(tc.turn, policy)
		redTitle := policy.Redact(StripSessionPreviewPreambles(tc.effTitle)).Text
		cleanBody := policy.Redact(StripSessionPreviewPreambles(tc.turn.Content)).Text
		rationale := unique(matchedRationale)
		if timeDeltaTag != "" {
			rationale = append(rationale, timeDeltaTag)
		}
		sh := SessionSearchHit{
			Ref:          rt.Ref(),
			SessionID:    rt.SessionID,
			TurnSeq:      rt.TurnSeq,
			TurnID:       rt.TurnID,
			Timestamp:    rt.Timestamp,
			Role:         rt.Role,
			Actor:        rt.Actor,
			Agent:        rt.Agent,
			ActorRole:    rt.ActorRole,
			Model:        rt.Model,
			Harness:      rt.Harness,
			Machine:      rt.Machine,
			Voice:        rt.Voice,
			Scope:        rt.Scope,
			Title:        redTitle,
			Topic:        tc.effTopic,
			Score:        float64(int(qScore*10000+0.5)) / 10000.0,
			MatchedTerms: rationale,
			Snippet:      ExtractSnippet(cleanBody, rawQ, matchedRationale, 220),
		}
		if ctxTurns > 0 {
			sh.Context = buildContextWindow(tc.rec.Parsed.Turns, tc.turnIdx, tc.turnIdx, ctxTurns, policy, 600)
		}
		accepted = append(accepted, scoredSuggestion{hit: sh, q: qScore})
	}

	slices.SortFunc(accepted, func(a, b scoredSuggestion) int {
		if a.q != b.q {
			if a.q > b.q {
				return -1
			}
			return 1
		}
		return CompareSessionHits(a.hit, b.hit)
	})
	out := make([]SessionSearchHit, 0, min(2, len(accepted)))
	for i := 0; i < len(accepted) && i < 2; i++ {
		out = append(out, accepted[i].hit)
	}
	return out
}
