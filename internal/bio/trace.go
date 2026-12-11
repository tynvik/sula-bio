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
	Target          string `json:"target"`
	ContextTurns    *int   `json:"context_turns,omitempty"`
	SuggestSessions *bool  `json:"suggest_sessions,omitempty"`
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
	RelatedLaws       []StandingLaw          `json:"related_laws,omitempty"`
	SessionEvidence   []TraceSessionEvidence `json:"session_evidence,omitempty"`
	SuggestedSessions []SessionSearchHit     `json:"suggested_sessions,omitempty"`
	Session           *SessionSummary        `json:"session,omitempty"`
	SessionTurns      []SessionContextTurn   `json:"session_turns,omitempty"`
	DerivedEntries    []TraceEntrySummary    `json:"derived_entries,omitempty"`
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
	entries, err := EnumerateEntries(h.Root(), cfg)
	if err != nil {
		return TraceResult{}, err
	}
	laws, lawErr := ReadLawsTolerant(h, cfg)

	if strings.HasPrefix(target, "session:") {
		return s.traceSession(h, cfg, target, ctxTurns, entries, laws, policy)
	}
	if rawLaw, ok := strings.CutPrefix(target, "law:"); ok {
		lawQuery := strings.TrimSpace(rawLaw)
		if lawQuery == "" {
			return TraceResult{}, fail(ErrInvalidRequest, "law target ID is required (use law:L-<id> or L-<id>)")
		}
		if lawErr != nil {
			return TraceResult{}, lawErr
		}
		return s.traceLaw(h, cfg, lawQuery, ctxTurns, opts.SuggestSessions, entries, laws, policy, allowWriteCache)
	}
	if rawEntry, ok := strings.CutPrefix(target, "entry:"); ok {
		entryQuery := strings.TrimSpace(rawEntry)
		if entryQuery == "" {
			return TraceResult{}, fail(ErrInvalidRequest, "entry target ID is required (use entry:k-<id> or k-<id>)")
		}
		return s.traceEntry(h, cfg, entryQuery, ctxTurns, opts.SuggestSessions, entries, laws, policy, allowWriteCache)
	}
	if strings.HasPrefix(target, "L-") {
		if lawErr != nil {
			return TraceResult{}, lawErr
		}
		return s.traceLaw(h, cfg, target, ctxTurns, opts.SuggestSessions, entries, laws, policy, allowWriteCache)
	}
	return s.traceEntry(h, cfg, target, ctxTurns, opts.SuggestSessions, entries, laws, policy, allowWriteCache)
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
	var matched []EntryV3
	for _, e := range entries {
		byID[e.ID] = e
		if e.ID == target {
			matched = []EntryV3{e}
			break
		}
		if strings.HasPrefix(e.ID, target) {
			matched = append(matched, e)
		}
	}
	if len(matched) == 0 {
		return TraceResult{}, fail("E_ENTITY_NOT_FOUND", "entry not found: "+target)
	}
	if len(matched) > 1 {
		return TraceResult{}, fail("E_ENTITY_AMBIGUOUS", "entry ID prefix is ambiguous: "+target)
	}
	entry := matched[0]
	superseded := SupersededEntries(entries)

	redEntry := entry
	redEntry.Title = policy.Redact(redEntry.Title).Text
	redEntry.Actor = policy.Redact(redEntry.Actor).Text
	hit := RecallHit{EntryV3: redEntry, Body: policy.Redact(entry.Body).Text}

	res := TraceResult{
		Direction: "entry",
		Target:    entry.ID,
		EntityID:  cfg.EntityID,
		Entry:     &hit,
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

	// Smart candidate completion via inverted session_catalog@1 (strictly marked
	// as suggested_sessions, never formal evidence). Reads at most top-10 candidate
	// session files so 50k+ turn ledgers finish in sub-200ms instead of scanning all JSONL.
	wantSuggest := (suggestFlag == nil && len(res.SessionEvidence) == 0) || (suggestFlag != nil && *suggestFlag)
	if wantSuggest {
		var qParts []string
		if entry.Title != "" {
			qParts = append(qParts, entry.Title)
		}
		if entry.Topic != "" && entry.Topic != "unsorted" {
			qParts = append(qParts, entry.Topic)
		}
		if len(entry.Tags) > 0 {
			qParts = append(qParts, strings.Join(entry.Tags, " "))
		}
		if len([]rune(entry.Title)) < 12 {
			excerpt := LimitUTF8(collapseWhitespace(searchText(entry.Body)), 120)
			if excerpt != "" {
				qParts = append(qParts, excerpt)
			}
		}
		queryText := LimitUTF8(strings.TrimSpace(strings.Join(qParts, " ")), 240)
		if queryText != "" {
			var anchor time.Time
			if entry.EventTime.Time != "" {
				anchor, _ = time.Parse(time.RFC3339Nano, entry.EventTime.Time)
			}
			if anchor.IsZero() {
				anchor, _ = time.Parse(time.RFC3339Nano, entry.RecordedAt)
			}
			sp := s.searchSessionsFast(h, cfg, SessionSearchOptions{Query: queryText}, time.Time{}, time.Time{}, 6, ctxTurns, policy, &anchor, 10, allowWriteCache)
			for _, sh := range sp.Hits {
				if explicitSessionTurns[fmt.Sprintf("%s#%d", sh.SessionID, sh.TurnSeq)] {
					continue
				}
				res.SuggestedSessions = append(res.SuggestedSessions, sh)
				if len(res.SuggestedSessions) == 2 {
					break
				}
			}
		}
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

	// Collect related entries bidirectionally:
	// (a) entries cited in any law event's source_refs (entry:<id>)
	// (b) entries citing law:<LawID> or <LawID> in evidence_refs, anchors, tags, title, or body.
	byID := make(map[string]EntryV3, len(entries))
	for _, e := range entries {
		byID[e.ID] = e
	}
	superseded := SupersededEntries(entries)
	relatedMap := make(map[string]EntryV3)
	for _, ev := range lawEvents {
		for _, ref := range ev.SourceRefs {
			if eid, ok := strings.CutPrefix(ref, "entry:"); ok && eid != "" {
				if e, exists := byID[eid]; exists {
					relatedMap[e.ID] = e
				}
			}
		}
	}
	for _, e := range entries {
		if _, already := relatedMap[e.ID]; already {
			continue
		}
		if entryCitesLaw(e, lawID) {
			relatedMap[e.ID] = e
		}
	}
	var relatedList []EntryV3
	for _, e := range relatedMap {
		relatedList = append(relatedList, e)
	}
	slices.SortFunc(relatedList, func(a, b EntryV3) int { return CompareEntries(a, b, "event") })
	for _, e := range relatedList {
		res.RelatedEntries = append(res.RelatedEntries, summarizeTraceEntry(e, superseded, policy))
	}

	// Resolve explicit session: evidence from law events' source_refs and related entries' evidence_refs.
	linked := linkedEntryCountsBySession(entries)
	seenSessRef := map[string]bool{}
	explicitSessionTurns := map[string]bool{}
	addSessionRef := func(ref string) {
		sr, ok := ParseSessionRef(ref)
		if !ok || seenSessRef[sr.Raw] {
			return
		}
		seenSessRef[sr.Raw] = true
		ev := resolveSessionEvidence(h.SessionsRoot(), cfg, sr, ctxTurns, linked, policy)
		for _, t := range ev.Turns {
			if t.IsTarget {
				explicitSessionTurns[fmt.Sprintf("%s#%d", sr.SessionID, t.TurnSeq)] = true
			}
		}
		res.SessionEvidence = append(res.SessionEvidence, ev)
	}
	for _, ev := range lawEvents {
		for _, ref := range ev.SourceRefs {
			addSessionRef(ref)
		}
	}
	for _, e := range relatedList {
		for _, ref := range e.EvidenceRefs {
			addSessionRef(ref)
		}
	}

	// Smart candidate completion via session_catalog@1 when no explicit session evidence exists (or requested).
	wantSuggest := (suggestFlag == nil && len(res.SessionEvidence) == 0) || (suggestFlag != nil && *suggestFlag)
	if wantSuggest {
		var qParts []string
		qParts = append(qParts, summary.Texts...)
		if len(qParts) == 0 {
			for i := len(lawEvents) - 1; i >= 0; i-- {
				if lawEvents[i].Text != "" {
					qParts = append(qParts, lawEvents[i].Text)
					break
				}
			}
		}
		for i := len(lawEvents) - 1; i >= 0; i-- {
			if lawEvents[i].Why != "" {
				qParts = append(qParts, lawEvents[i].Why)
				break
			}
		}
		if summary.Scope != "" && summary.Scope != "core" {
			qParts = append(qParts, summary.Scope)
		}
		queryText := LimitUTF8(strings.TrimSpace(strings.Join(qParts, " ")), 240)
		if queryText != "" {
			var anchor time.Time
			for i := len(lawEvents) - 1; i >= 0; i-- {
				if lawEvents[i].At != "" {
					if parsed, err := time.Parse(time.RFC3339Nano, lawEvents[i].At); err == nil {
						anchor = parsed
						break
					}
				}
			}
			var anchorPtr *time.Time
			if !anchor.IsZero() {
				anchorPtr = &anchor
			}
			sp := s.searchSessionsFast(h, cfg, SessionSearchOptions{Query: queryText}, time.Time{}, time.Time{}, 6, ctxTurns, policy, anchorPtr, 10, allowWriteCache)
			for _, sh := range sp.Hits {
				if explicitSessionTurns[fmt.Sprintf("%s#%d", sh.SessionID, sh.TurnSeq)] {
					continue
				}
				res.SuggestedSessions = append(res.SuggestedSessions, sh)
				if len(res.SuggestedSessions) == 2 {
					break
				}
			}
		}
	}

	return res, nil
}
