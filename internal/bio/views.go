package bio

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

type RecallOptions struct {
	ID                  string   `json:"id,omitempty"`
	Query               string   `json:"query,omitempty"`
	Topic               string   `json:"topic,omitempty"`
	Kinds               []string `json:"kinds,omitempty"`
	SourceTypes         []string `json:"source_types,omitempty"`
	Layer               string   `json:"layer,omitempty"` // "" | "all" | "state" | "grain"
	Scope               string   `json:"scope,omitempty"`
	Model               string   `json:"model,omitempty"`
	Role                string   `json:"role,omitempty"` // actor_role filter
	Since               string   `json:"since,omitempty"`
	Until               string   `json:"until,omitempty"`
	Axis                string   `json:"axis,omitempty"`
	ViaLaws             *bool    `json:"via_laws,omitempty"`
	IncludeSuperseded   bool     `json:"include_superseded,omitempty"`
	IncludeObservations bool     `json:"include_observations,omitempty"`
	IncludeSessions     bool     `json:"include_sessions,omitempty"`
	SessionLimit        int      `json:"session_limit,omitempty"`
	Limit               int      `json:"limit,omitempty"`
	Cursor              string   `json:"cursor,omitempty"`
	Budget              int      `json:"budget_bytes,omitempty"`
}

type RecallHit struct {
	EntryV3
	Body         string   `json:"body,omitempty"`
	MatchedVia   string   `json:"matched_via,omitempty"`
	EntityHandle string   `json:"entity_handle,omitempty"`
	Score        float64  `json:"score,omitempty"`
	MatchedTerms []string `json:"matched_terms,omitempty"`
}

type RecallPage struct {
	Entries          []RecallHit        `json:"entries"`
	Cursor           string             `json:"cursor,omitempty"`
	LedgerHead       string             `json:"ledger_head"`
	LawsHead         string             `json:"laws_head"`
	SessionHitsCount int                `json:"session_hits_count,omitempty"`
	SessionHints     []SessionHint      `json:"session_hints,omitempty"`
	SessionHits      []SessionSearchHit `json:"session_hits,omitempty"`
}

type pageCursor struct {
	EntityID    string `json:"entity_id"`
	Filter      string `json:"filter_digest"`
	Axis        string `json:"axis"`
	SortVersion int    `json:"sort_ver"`
	Ledger      string `json:"ledger_head"`
	Laws        string `json:"laws_head"`
	LastID      string `json:"last_id"`
}

func newRecallCursor(entityID string, query RecallOptions, ledgerHead, lawsHead string) pageCursor {
	if query.Axis == "" {
		query.Axis = "event"
	}
	query.Kinds = unique(slices.Clone(query.Kinds))
	query.SourceTypes = unique(slices.Clone(query.SourceTypes))
	selection := query
	selection.Cursor, selection.Limit, selection.Budget = "", 0, 0
	filter, _ := canonicalJSON(selection)
	return pageCursor{
		EntityID:    entityID,
		Filter:      digest(filter),
		Axis:        query.Axis,
		SortVersion: 3,
		Ledger:      ledgerHead,
		Laws:        lawsHead,
	}
}

// EncodeRecallCursor builds a snapshot-consistent c3.<base64> pagination cursor
// resuming immediately after lastID for the same entity, query, and ledger/laws heads.
func EncodeRecallCursor(entityID string, query RecallOptions, ledgerHead, lawsHead, lastID string) string {
	cursor := newRecallCursor(entityID, query, ledgerHead, lawsHead)
	cursor.LastID = lastID
	raw, _ := canonicalJSON(cursor)
	return "c3." + base64.RawURLEncoding.EncodeToString(raw)
}

// SupersededEntries returns the set of entry IDs superseded by a successor.
// Entries under temporal_law=="grain" are exempt from supersession folding
// except by an explicit kind=="correction" that directly supersedes that ID.
func SupersededEntries(entries []EntryV3) map[string]bool {
	byID := make(map[string]EntryV3, len(entries))
	for _, e := range entries {
		byID[e.ID] = e
	}
	out := map[string]bool{}
	for _, e := range entries {
		for _, id := range e.parents() {
			if target, ok := byID[id]; ok && target.EffectiveTemporalLaw() == "grain" {
				if e.Kind == "correction" && e.Supersedes == id {
					out[id] = true
				}
				continue
			}
			out[id] = true
		}
	}
	return out
}

// DueReview represents an entry with a review_at date that is overdue or due
// within the upcoming 7-day calibration window.
type DueReview struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Topic     string `json:"topic"`
	Title     string `json:"title"`
	ReviewAt  string `json:"review_at"`
	Overdue   bool   `json:"overdue,omitempty"`
	DaysUntil int    `json:"days_until"`
	Scope     string `json:"scope,omitempty"`
}

// CollectDueReviews returns active entries whose review_at date is overdue or
// within 7 days of now, excluding entries tagged "reviewed" or annotated as reviewed.
func CollectDueReviews(entries []EntryV3, superseded map[string]bool, now time.Time, scopeFilter, topicFilter, layerFilter string, policy redact.Policy) []DueReview {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	reviewed := map[string]bool{}
	for _, e := range entries {
		if superseded[e.ID] {
			continue
		}
		if e.Kind == "annotation" && e.Annotates != "" && slices.Contains(e.Tags, "reviewed") {
			reviewed[e.Annotates] = true
		}
	}
	today := now.UTC().Truncate(24 * time.Hour)
	var due []DueReview
	for _, e := range entries {
		if e.ReviewAt == "" || e.Kind == "observation" || superseded[e.ID] {
			continue
		}
		if slices.Contains(e.Tags, "reviewed") || reviewed[e.ID] {
			continue
		}
		if scopeFilter != "" && !matchesScopeFilter(e.Scope, scopeFilter) {
			continue
		}
		if topicFilter != "" && e.Topic != topicFilter {
			continue
		}
		if !matchesLayerFilter(e.EffectiveTemporalLaw(), layerFilter) {
			continue
		}
		rt, err := ParseReviewAt(e.ReviewAt)
		if err != nil {
			continue
		}
		dueDay := rt.UTC().Truncate(24 * time.Hour)
		daysUntil := int(dueDay.Sub(today).Hours() / 24)
		if daysUntil <= 7 {
			title := e.Title
			if policy.ID() != "" {
				title = policy.Redact(title).Text
			}
			due = append(due, DueReview{
				ID:        e.ID,
				Kind:      e.Kind,
				Topic:     e.Topic,
				Title:     title,
				ReviewAt:  e.ReviewAt,
				Overdue:   daysUntil < 0,
				DaysUntil: daysUntil,
				Scope:     e.Scope,
			})
		}
	}
	slices.SortFunc(due, func(a, b DueReview) int {
		if a.DaysUntil != b.DaysUntil {
			return a.DaysUntil - b.DaysUntil
		}
		if n := strings.Compare(a.ReviewAt, b.ReviewAt); n != 0 {
			return n
		}
		return strings.Compare(a.ID, b.ID)
	})
	return due
}

func matchesLayerFilter(temporalLaw, filter string) bool {
	switch strings.ToLower(strings.TrimSpace(filter)) {
	case "", "all":
		return true
	case "state":
		return temporalLaw == "state"
	case "grain":
		return temporalLaw == "grain"
	default:
		return false
	}
}

func matchesScopeFilter(itemScope, filter string) bool {
	f := strings.TrimSpace(filter)
	if f == "" {
		return true
	}
	if itemScope == "" {
		return false
	}
	if itemScope == f {
		return true
	}
	if strings.HasSuffix(f, ":*") {
		prefix := strings.TrimSuffix(f, "*")
		return strings.HasPrefix(itemScope, prefix)
	}
	return false
}

func matchesModelFilter(itemModel, filter string) bool {
	f := strings.ToLower(strings.TrimSpace(filter))
	if f == "" {
		return true
	}
	if itemModel == "" {
		return false
	}
	return strings.Contains(strings.ToLower(itemModel), f)
}

func matchesRoleFilter(itemRole, filter string) bool {
	f := strings.ToLower(strings.TrimSpace(filter))
	if f == "" {
		return true
	}
	return strings.ToLower(itemRole) == f
}

func validateLayerOption(layer string) error {
	switch strings.ToLower(strings.TrimSpace(layer)) {
	case "", "all", "state", "grain":
		return nil
	default:
		return fail("E_INVALID_REQUEST", "layer must be all|state|grain")
	}
}

func validateScopeOption(scope string) error {
	s := strings.TrimSpace(scope)
	if s == "" {
		return nil
	}
	if strings.HasSuffix(s, ":*") {
		base := strings.TrimSuffix(s, ":*")
		if IsScope(base) {
			return nil
		}
		return fail("E_INVALID_REQUEST", "invalid scope filter")
	}
	if !IsScope(s) {
		return fail("E_INVALID_REQUEST", "invalid scope filter")
	}
	return nil
}

func validateRoleOption(role string) error {
	r := strings.TrimSpace(role)
	if r == "" || IsActorRole(r) {
		return nil
	}
	return fail("E_INVALID_REQUEST", "role must be owner|coordinator|executor|reviewer|observer|guard|imported")
}

func (s *Service) RecallV3(h *store.Home, cfg ConfigV3, query RecallOptions) (RecallPage, error) {
	return s.RecallV3Cached(h, cfg, query, false)
}

func (s *Service) RecallV3Cached(h *store.Home, cfg ConfigV3, query RecallOptions, allowWriteCache bool) (RecallPage, error) {
	entries, err := EnumerateEntries(h.Root(), cfg)
	if err != nil {
		return RecallPage{}, err
	}
	laws, err := ReadLawsTolerant(h, cfg)
	if err != nil && laws.Head == "" {
		return RecallPage{}, err
	}
	return s.recall(h, cfg, entries, laws, query, allowWriteCache)
}

func (s *Service) recall(h *store.Home, cfg ConfigV3, entries []EntryV3, laws LawLedger, query RecallOptions, allowWriteCache bool) (RecallPage, error) {
	if query.Axis == "" {
		query.Axis = "event"
	}
	if !oneOf(query.Axis, "event", "recorded") {
		return RecallPage{}, errors.New("invalid recall axis")
	}
	if query.Limit == 0 {
		query.Limit = 20
	}
	if query.Limit < 1 || query.Limit > 100 {
		return RecallPage{}, errors.New("recall limit must be 1..100")
	}
	if query.Budget < 0 || query.Budget > 1<<20 {
		return RecallPage{}, fail("E_BUDGET", "invalid recall budget")
	}
	if err := validateLayerOption(query.Layer); err != nil {
		return RecallPage{}, err
	}
	if err := validateScopeOption(query.Scope); err != nil {
		return RecallPage{}, err
	}
	if err := validateRoleOption(query.Role); err != nil {
		return RecallPage{}, err
	}
	since, err := optionalTime(query.Since)
	if err != nil {
		return RecallPage{}, err
	}
	until, err := optionalTime(query.Until)
	if err != nil {
		return RecallPage{}, err
	}
	head := LedgerHead(entries)
	page := RecallPage{Entries: []RecallHit{}, LedgerHead: head, LawsHead: laws.Head}
	query.Kinds = unique(slices.Clone(query.Kinds))
	query.SourceTypes = unique(slices.Clone(query.SourceTypes))
	encoded := query.Cursor
	cursor := newRecallCursor(cfg.EntityID, query, head, laws.Head)
	if encoded != "" {
		var old pageCursor
		if len(encoded) > 4096 || !strings.HasPrefix(encoded, "c3.") {
			return RecallPage{}, fail("E_CURSOR_MISMATCH", "invalid cursor")
		}
		raw, err := base64.RawURLEncoding.DecodeString(encoded[3:])
		if err != nil || json.Unmarshal(raw, &old) != nil || old.EntityID != cursor.EntityID || old.Filter != cursor.Filter || old.Axis != cursor.Axis || old.SortVersion != 3 {
			return RecallPage{}, fail("E_CURSOR_MISMATCH", "cursor does not match the query")
		}
		if old.Ledger != cursor.Ledger || old.Laws != cursor.Laws {
			return RecallPage{}, fail("E_CURSOR_STALE", "ledger changed; restart pagination")
		}
		cursor.LastID = old.LastID
	}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return RecallPage{}, err
	}
	fold := FoldEntriesV4(entries)
	entries = fold.Canonical
	superseded := fold.SupersededSet
	parsedQuery := ParseSearchQuery(query.Query)
	hasQuery := len(parsedQuery.Clauses) > 0
	type lawMatch struct {
		via   string
		score float64
	}
	matched := map[string]lawMatch{}
	if hasQuery && (query.ViaLaws == nil || *query.ViaLaws) {
		for _, rule := range laws.Rules {
			if sc := MatchQueryText(parsedQuery, rule.Text); sc > 0 {
				for _, ref := range rule.SourceRefs {
					if id, ok := strings.CutPrefix(ref, "entry:"); ok {
						if prev, exists := matched[id]; !exists || sc > prev.score {
							matched[id] = lawMatch{via: "law:" + rule.ID, score: sc}
						}
					}
				}
			}
		}
	}
	var cands []EntryV3
	var docs []SearchDocument
	for _, e := range entries {
		if e.Erased && query.ID == "" {
			continue
		}
		if query.ID != "" && !strings.HasPrefix(e.ID, query.ID) || !query.IncludeSuperseded && superseded[e.ID] && query.ID == "" ||
			!query.IncludeObservations && e.Kind == "observation" && query.ID == "" ||
			query.Topic != "" && e.Topic != query.Topic ||
			len(query.Kinds) > 0 && !slices.Contains(query.Kinds, e.Kind) ||
			len(query.SourceTypes) > 0 && !slices.Contains(query.SourceTypes, e.SourceType) ||
			!matchesLayerFilter(e.EffectiveTemporalLaw(), query.Layer) ||
			!matchesScopeFilter(e.Scope, query.Scope) ||
			!matchesModelFilter(e.Model, query.Model) ||
			!matchesRoleFilter(e.ActorRole, query.Role) {
			continue
		}
		at := sortTime(e, query.Axis)
		if !since.IsZero() && (at.IsZero() || at.Before(since)) || !until.IsZero() && (at.IsZero() || at.After(until)) {
			continue
		}
		cands = append(cands, e)
		if hasQuery {
			boost := 1.25
			if superseded[e.ID] {
				boost = 1.0
			}
			docs = append(docs, SearchDocument{
				Title:       e.Title,
				Topic:       e.Topic,
				Tags:        strings.Join(append(slices.Clone(e.Tags), e.Concepts...), " "),
				Body:        searchText(e.Body),
				ActiveBoost: boost,
			})
		}
	}
	var scores []SearchMatch
	if hasQuery {
		scores = ScoreCorpus(parsedQuery, docs)
	}
	hits := []RecallHit{}
	for i, e := range cands {
		via := ""
		var score float64
		var matchedTerms []string
		if hasQuery {
			m := scores[i]
			if m.Score > 0 {
				score = m.Score
				matchedTerms = m.MatchedTerms
			} else if lm, ok := matched[e.ID]; ok {
				via = lm.via
				score = lm.score * 0.85
			} else {
				continue
			}
		}
		e.Title = policy.Redact(e.Title).Text
		e.Actor = policy.Redact(e.Actor).Text
		hit := RecallHit{EntryV3: e, Body: policy.Redact(e.Body).Text, MatchedVia: via, Score: score, MatchedTerms: matchedTerms}
		hits = append(hits, hit)
	}
	slices.SortFunc(hits, func(a, b RecallHit) int {
		if hasQuery && a.Score != b.Score {
			if a.Score > b.Score {
				return -1
			}
			return 1
		}
		return CompareEntries(a.EntryV3, b.EntryV3, query.Axis)
	})
	if cursor.LastID != "" {
		i := slices.IndexFunc(hits, func(hit RecallHit) bool { return hit.ID == cursor.LastID })
		if i < 0 {
			return RecallPage{}, fail("E_CURSOR_MISMATCH", "cursor position is unavailable")
		}
		hits = hits[i+1:]
	}
	if query.ID != "" && len(hits) > 1 {
		return RecallPage{}, errors.New("entry ID prefix is ambiguous")
	}
	take := min(query.Limit, len(hits))
	for i := 0; i < take; i++ {
		hit := hits[i]
		if query.Budget > 0 {
			tentative := page
			tentative.Entries = append(slices.Clone(page.Entries), hit)
			encoded, err := canonicalJSON(tentative)
			if err != nil {
				return RecallPage{}, err
			}
			if len(encoded)+512 > query.Budget {
				if i == 0 {
					return RecallPage{}, fail("E_BUDGET", "entry does not fit recall budget")
				}
				break
			}
		}
		page.Entries = append(page.Entries, hit)
	}
	if len(page.Entries) < len(hits) && len(page.Entries) > 0 {
		cursor.LastID = page.Entries[len(page.Entries)-1].ID
		raw, _ := canonicalJSON(cursor)
		page.Cursor = "c3." + base64.RawURLEncoding.EncodeToString(raw)
	}
	if hasQuery && query.ID == "" && encoded == "" {
		sessLim := query.SessionLimit
		if sessLim <= 0 {
			if query.IncludeSessions {
				sessLim = min(query.Limit, 10)
			} else {
				sessLim = 3
			}
		}
		ctxTurns := 0
		maxCands := 16
		if query.IncludeSessions {
			ctxTurns = 1
			maxCands = max(sessLim*4, 32)
		}
		sp := s.searchSessionsFast(h, cfg, SessionSearchOptions{
			Query:     query.Query,
			Topic:     query.Topic,
			Scope:     query.Scope,
			Model:     query.Model,
			ActorRole: query.Role,
		}, since, until, sessLim, ctxTurns, policy, nil, maxCands, allowWriteCache)
		if sp.TotalHits > 0 {
			page.SessionHitsCount = sp.TotalHits
			if query.IncludeSessions {
				page.SessionHits = sp.Hits
			} else {
				hints := make([]SessionHint, 0, min(3, len(sp.Hits)))
				for _, sh := range sp.Hits[:min(3, len(sp.Hits))] {
					hints = append(hints, SessionHint{
						Ref:       sh.Ref,
						SessionID: sh.SessionID,
						TurnSeq:   sh.TurnSeq,
						Title:     sh.Title,
						Timestamp: sh.Timestamp,
						Score:     sh.Score,
						Snippet:   sh.Snippet,
					})
				}
				page.SessionHints = hints
			}
		}
	}
	return page, nil
}

func optionalTime(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	return parseZonedTime(value)
}

func sortTime(e EntryV3, axis string) time.Time {
	text := e.EventTime.Time
	if axis == "recorded" {
		text = e.RecordedAt
	}
	t, _ := time.Parse(time.RFC3339Nano, text)
	return t
}

func CompareEntries(a, b EntryV3, axis string) int {
	if axis != "recorded" {
		au, bu := a.EventTime.Precision == "unknown" || a.EventTime.Time == "", b.EventTime.Precision == "unknown" || b.EventTime.Time == ""
		if au != bu {
			if au {
				return 1
			}
			return -1
		}
	}
	at, bt := sortTime(a, axis), sortTime(b, axis)
	if axis != "recorded" && !at.IsZero() && !bt.IsZero() {
		at, bt = at.Truncate(time.Second), bt.Truncate(time.Second)
	}
	if n := bt.Compare(at); n != 0 {
		return n
	}
	if axis == "recorded" {
		return strings.Compare(b.ID, a.ID)
	}
	return strings.Compare(a.ID, b.ID)
}

func searchText(s string) string {
	var b strings.Builder
	fenced := false
	for line := range strings.SplitSeq(s, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			fenced = !fenced
			continue
		}
		if fenced || strings.HasPrefix(trimmed, "$ ") || strings.HasPrefix(trimmed, ">>> ") || strings.HasPrefix(trimmed, "at ") {
			continue
		}
		b.WriteString(line)
		b.WriteByte(' ')
	}
	return b.String()
}

func SourcePrefix(e EntryV3) string {
	if e.SourceType == "inferred" {
		return "[inferred · " + e.Confidence + "]"
	}
	return "[" + e.SourceType + "]"
}

func RenderTopics(entries []EntryV3) string {
	counts := map[string]int{}
	superseded := SupersededEntries(entries)
	for _, entry := range entries {
		if !superseded[entry.ID] {
			counts[entry.Topic]++
		}
	}
	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	slices.Sort(names)
	var b strings.Builder
	b.WriteString("# Topics\n")
	for _, name := range names {
		fmt.Fprintf(&b, "- %s (%d)\n", name, counts[name])
	}
	return b.String()
}

func RenderBrief(cfg Config, entries []EntryV4, laws LawLedger) string {
	return DescribeV3(cfg, entries, laws, "", "", -1, 3500)
}

// HostNote is the describe block that keeps host red lines visible from
// project entities.
func HostNote(host ConfigV3, laws LawLedger) string {
	var b strings.Builder
	n := 0
	for _, law := range laws.Rules {
		if law.Scope == "core" && n < 2 {
			if n == 0 {
				fmt.Fprintf(&b, "## Host @host (%s)\n", host.DisplayName)
			}
			fmt.Fprintf(&b, "- %s\n", law.Text)
			n++
		}
	}
	return b.String()
}

// Describe keeps the v0.2 signature for callers that do not count proposals.
func Describe(cfg ConfigV3, entries []EntryV3, laws LawLedger, live, host string, budget int) string {
	return DescribeV3(cfg, entries, laws, live, host, -1, budget)
}

// DescribeV3 renders six budgeted blocks; unused budget carries forward.
func DescribeV3(cfg ConfigV3, entries []EntryV3, laws LawLedger, live, host string, pending, budget int) string {
	return DescribeWithSessions(cfg, entries, laws, live, host, pending, budget, nil)
}

func renderSessionsBlock(overview *SessionOverview, maxItems int) string {
	if overview == nil || overview.TotalSessions == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "## Sessions\ntotal: %d sessions, %d turns (trace via `sula-bio trace` / `session search`)\n",
		overview.TotalSessions, overview.TotalTurns)
	n := min(maxItems, len(overview.Recent))
	for i := 0; i < n; i++ {
		s := overview.Recent[i]
		label := s.Title
		if label == "" {
			label = s.Topic
		}
		if label == "" {
			label = "(untitled)"
		}
		label = LimitUTF8(label, 64)
		when := s.LastAt
		if len(when) > 19 {
			when = when[:19] + "Z"
		}
		fmt.Fprintf(&b, "- %s [%s] %s (%d turns, %d entries)\n", s.SessionID, when, label, s.TurnCount, s.LinkedEntries)
	}
	return b.String()
}

func renderDueReviewsBlock(due []DueReview, maxItems int) string {
	if len(due) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Due reviews\n")
	n := min(maxItems, len(due))
	for i := 0; i < n; i++ {
		d := due[i]
		status := fmt.Sprintf("in %dd", d.DaysUntil)
		if d.DaysUntil < 0 {
			status = fmt.Sprintf("overdue %dd", -d.DaysUntil)
		} else if d.DaysUntil == 0 {
			status = "due today"
		}
		fmt.Fprintf(&b, "- %s [%s · %s] %s (%s)\n", d.ID[:min(len(d.ID), 12)], d.ReviewAt, status, d.Title, d.Topic)
	}
	if len(due) > n {
		fmt.Fprintf(&b, "+%d more due reviews\n", len(due)-n)
	}
	return b.String()
}

func renderGrainBlock(sorted []EntryV3, superseded map[string]bool, maxEthos, maxPulse int) string {
	var ethos []EntryV3
	var pulse []EntryV3
	for _, e := range sorted {
		if superseded[e.ID] || e.Kind == "observation" || e.EffectiveTemporalLaw() != "grain" {
			continue
		}
		if e.Kind == "ethos" {
			ethos = append(ethos, e)
		} else {
			pulse = append(pulse, e)
		}
	}
	if len(ethos) == 0 && len(pulse) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Grain\n")
	for i := 0; i < min(maxEthos, len(ethos)); i++ {
		e := ethos[i]
		fmt.Fprintf(&b, "- [ethos/%s] %s\n", e.Topic, e.Title)
	}
	for i := 0; i < min(maxPulse, len(pulse)); i++ {
		e := pulse[i]
		when := e.EventTime.Time
		if len(when) >= 10 {
			when = when[:10]
		} else if len(e.RecordedAt) >= 10 {
			when = e.RecordedAt[:10]
		}
		fmt.Fprintf(&b, "- [%s/%s %s] %s\n", e.Kind, e.Topic, when, e.Title)
	}
	return b.String()
}

// DescribeWithSessions renders the compact entity portrait, appending bounded
// ## Due reviews, ## Grain, and ## Sessions sections when present while strictly
// respecting budget (zero overhead when absent).
func DescribeWithSessions(cfg ConfigV3, entries []EntryV3, laws LawLedger, live, host string, pending, budget int, sessions *SessionOverview) string {
	return DescribeWithNow(cfg, entries, laws, live, host, pending, budget, sessions, time.Now().UTC())
}

// DescribeWithNow renders the compact entity portrait using an explicit clock
// for deterministic due-review evaluation.
func DescribeWithNow(cfg ConfigV3, entries []EntryV3, laws LawLedger, live, host string, pending, budget int, sessions *SessionOverview, now time.Time) string {
	if budget <= 0 {
		budget = 3072
	}
	fold := FoldEntriesV4(entries)
	sorted := slices.Clone(fold.Canonical)
	slices.SortFunc(sorted, func(a, b EntryV4) int { return CompareEntries(a, b, "event") })
	superseded := fold.SupersededSet
	var recent strings.Builder
	recent.WriteString("## Recent\n")
	n := 0
	topics := map[string]int{}
	contested := len(fold.Contested)
	for _, entry := range sorted {
		if superseded[entry.ID] || entry.Kind == "observation" || entry.Erased {
			continue
		}
		topics[entry.Topic]++
		if n < 5 {
			when := entry.EventTime.Time
			if when == "" {
				when = "time=unknown"
			}
			fmt.Fprintf(&recent, "- %s %s (%s)\n", SourcePrefix(entry), entry.Title, when)
			n++
		}
	}
	var core strings.Builder
	core.WriteString("## Core laws\n")
	other := 0
	for _, rule := range laws.Rules {
		if rule.Scope == "core" {
			fmt.Fprintf(&core, "- %s [law:%s]\n", rule.Text, rule.ID)
		} else {
			other++
		}
	}
	if other > 0 {
		fmt.Fprintf(&core, "+%d rules in scopes\n", other)
	}
	names := make([]string, 0, len(topics))
	for name := range topics {
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int {
		if topics[a] != topics[b] {
			return topics[b] - topics[a]
		}
		return strings.Compare(a, b)
	})
	var active strings.Builder
	active.WriteString("## Topics\n")
	for i, name := range names {
		if i == 8 {
			break
		}
		fmt.Fprintf(&active, "%s(%d) ", name, topics[name])
	}
	active.WriteString("\n")
	if pending >= 0 {
		fmt.Fprintf(&active, "pending proposals: %d · contested: %d\n", pending, contested)
	}
	if topConcepts := ActiveTopConcepts(entries, 24); len(topConcepts) > 0 {
		slugs := make([]string, len(topConcepts))
		for i, cc := range topConcepts {
			slugs[i] = cc.Concept
		}
		fmt.Fprintf(&active, "## Concepts\n%s\n", strings.Join(slugs, ", "))
	}
	if live != "" {
		live = "## Live\n" + live
	}
	header := fmt.Sprintf("# %s\n%s · %s · %s · laws %s\n", cfg.DisplayName, cfg.EntityKind, cfg.EntityID, cfg.RoleKind, laws.Head[:min(len(laws.Head), 17)])
	dueBlock := renderDueReviewsBlock(CollectDueReviews(entries, superseded, now, "", "", "", redact.Policy{}), 3)
	grainBlock := renderGrainBlock(sorted, superseded, 3, 3)
	sessBlock := renderSessionsBlock(sessions, 3)

	blocks := []string{header, live, recent.String(), core.String()}
	alloc := []int{200, 560, 560, 820}
	if dueBlock != "" {
		blocks = append(blocks, dueBlock)
		alloc = append(alloc, 260)
	}
	if grainBlock != "" {
		blocks = append(blocks, grainBlock)
		alloc = append(alloc, 340)
	}
	blocks = append(blocks, active.String())
	alloc = append(alloc, 280)
	if sessBlock != "" {
		blocks = append(blocks, sessBlock)
		alloc = append(alloc, 320)
	}
	blocks = append(blocks, host)
	alloc = append(alloc, 252)
	if dueBlock == "" && grainBlock == "" && sessBlock == "" {
		alloc = []int{200, 700, 650, 950, 320, 252}
	}
	carry := max(0, budget-3072)
	var b strings.Builder
	for i, block := range blocks {
		available := min(budget-b.Len(), alloc[i]+carry)
		if available <= 0 {
			break
		}
		text := limitBlockLines(block, available)
		b.WriteString(text)
		carry = available - len(text)
	}
	return b.String()
}

func limitBlockLines(block string, available int) string {
	if len(block) <= available {
		return block
	}
	trimmed := LimitUTF8(block, available)
	if idx := strings.LastIndexByte(trimmed, '\n'); idx >= 0 {
		return trimmed[:idx+1]
	}
	if available >= 1 && len(trimmed) > 0 {
		if len(trimmed) == available {
			trimmed = LimitUTF8(block, available-1)
		}
		return trimmed + "\n"
	}
	return trimmed
}

// DescribeExtra supplies resolved runtime details for full-mode portraits.
type DescribeExtra struct {
	LedgerRoot       string
	IncompleteGroups []string
	OpenArchaeology  []string
	Sessions         *SessionOverview
	Now              time.Time
}

// DescribeFull renders an expanded entity portrait for --mode full:
// resolved attachment path and policy, up to 20 recent entries with IDs and
// excerpts, all law scopes, full topic catalog with uncatalogued topics, and
// incomplete observation / open archaeology state.
func DescribeFull(cfg ConfigV3, entries []EntryV3, laws LawLedger, live, host string, pending, budget int, extra DescribeExtra) string {
	if budget <= 0 {
		budget = 16384
	}
	fold := FoldEntriesV4(entries)
	sorted := slices.Clone(fold.Canonical)
	slices.SortFunc(sorted, func(a, b EntryV4) int { return CompareEntries(a, b, "event") })
	superseded := fold.SupersededSet

	var header strings.Builder
	fmt.Fprintf(&header, "# %s\n%s · %s · %s · laws %s\n", cfg.DisplayName, cfg.EntityKind, cfg.EntityID, cfg.RoleKind, laws.Head[:min(len(laws.Head), 17)])
	if extra.LedgerRoot != "" {
		fmt.Fprintf(&header, "ledger: %s\n", extra.LedgerRoot)
	}
	if cfg.Tenant != "" {
		fmt.Fprintf(&header, "tenant: %s\n", cfg.Tenant)
	}
	if cfg.Lifecycle != "" && cfg.Lifecycle != "active" {
		fmt.Fprintf(&header, "lifecycle: %s\n", cfg.Lifecycle)
	}

	var recent strings.Builder
	recent.WriteString("## Recent\n")
	n := 0
	topics := map[string]int{}
	observations, unsorted := 0, 0
	contested := len(fold.Contested)
	for _, entry := range sorted {
		if entry.Erased {
			continue
		}
		if entry.Kind == "observation" {
			observations++
			continue
		}
		if superseded[entry.ID] {
			continue
		}
		topics[entry.Topic]++
		if entry.Topic == "unsorted" {
			unsorted++
		}
		if n < 20 {
			when := entry.EventTime.Time
			if when == "" {
				when = "time=unknown"
			}
			idShort := entry.ID[:min(len(entry.ID), 12)]
			fmt.Fprintf(&recent, "- %s [%s/%s] %s %s (%s)\n", idShort, entry.Kind, entry.Topic, SourcePrefix(entry), entry.Title, when)
			n++
		}
	}
	if n == 0 {
		recent.WriteString("- (none)\n")
	}

	var rulesBlock strings.Builder
	rulesBlock.WriteString("## Standing laws\n")
	if len(laws.Rules) == 0 {
		rulesBlock.WriteString("- (none)\n")
	} else {
		scopes := []string{}
		byScope := map[string][]StandingLaw{}
		for _, rule := range laws.Rules {
			if _, ok := byScope[rule.Scope]; !ok {
				scopes = append(scopes, rule.Scope)
			}
			byScope[rule.Scope] = append(byScope[rule.Scope], rule)
		}
		slices.SortFunc(scopes, func(a, b string) int {
			if a == "core" && b != "core" {
				return -1
			}
			if b == "core" && a != "core" {
				return 1
			}
			return strings.Compare(a, b)
		})
		for _, sc := range scopes {
			fmt.Fprintf(&rulesBlock, "### %s\n", sc)
			for _, rule := range byScope[sc] {
				fmt.Fprintf(&rulesBlock, "- %s [law:%s]\n", rule.Text, rule.ID)
			}
		}
	}

	names := make([]string, 0, len(topics))
	for name := range topics {
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int {
		if topics[a] != topics[b] {
			return topics[b] - topics[a]
		}
		return strings.Compare(a, b)
	})
	var state strings.Builder
	state.WriteString("## Topics & State\n")
	if len(names) > 0 {
		for _, name := range names {
			fmt.Fprintf(&state, "%s(%d) ", name, topics[name])
		}
		state.WriteString("\n")
	}
	if topConcepts := ActiveTopConcepts(entries, 24); len(topConcepts) > 0 {
		slugs := make([]string, len(topConcepts))
		for i, cc := range topConcepts {
			slugs[i] = cc.Concept
		}
		fmt.Fprintf(&state, "concepts: %s\n", strings.Join(slugs, ", "))
	}
	fmt.Fprintf(&state, "entries: %d total (%d observations, %d unsorted)\n", len(entries), observations, unsorted)
	if pending >= 0 {
		fmt.Fprintf(&state, "pending proposals: %d · contested: %d\n", pending, contested)
	}
	if len(extra.IncompleteGroups) > 0 {
		fmt.Fprintf(&state, "incomplete observation groups: %s\n", strings.Join(extra.IncompleteGroups, ", "))
	}
	if len(extra.OpenArchaeology) > 0 {
		fmt.Fprintf(&state, "open archaeology cursors: %s\n", strings.Join(extra.OpenArchaeology, ", "))
	}

	if live != "" {
		live = "## Live\n" + live
	}
	now := extra.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	dueBlock := renderDueReviewsBlock(CollectDueReviews(entries, superseded, now, "", "", "", redact.Policy{}), 8)
	grainBlock := renderGrainBlock(sorted, superseded, 6, 6)
	sessBlock := renderSessionsBlock(extra.Sessions, 5)
	blocks := []string{header.String(), live, recent.String(), rulesBlock.String()}
	alloc := []int{600, 1800, 4400, 4400}
	if dueBlock != "" {
		blocks = append(blocks, dueBlock)
		alloc = append(alloc, 800)
	}
	if grainBlock != "" {
		blocks = append(blocks, grainBlock)
		alloc = append(alloc, 1200)
	}
	blocks = append(blocks, state.String())
	alloc = append(alloc, 2400)
	if sessBlock != "" {
		blocks = append(blocks, sessBlock)
		alloc = append(alloc, 1200)
	}
	blocks = append(blocks, host)
	alloc = append(alloc, 1184)
	if dueBlock == "" && grainBlock == "" && sessBlock == "" {
		alloc = []int{600, 2000, 5000, 5000, 2600, 1184}
	}
	carry := max(0, budget-16384)
	var b strings.Builder
	for i, block := range blocks {
		available := min(budget-b.Len(), alloc[i]+carry)
		if available <= 0 {
			break
		}
		text := limitBlockLines(block, available)
		b.WriteString(text)
		carry = available - len(text)
	}
	return b.String()
}

func RebuildViews(h *store.Home, cfg ConfigV3, check bool) error {
	if !check {
		if err := CheckFormatWrite(cfg.FormatAccess); err != nil {
			return err
		}
	}
	entries, err := EnumerateEntries(h.Root(), cfg)
	if err != nil {
		return err
	}
	laws, err := ReadLawsTolerant(h, cfg)
	if err != nil {
		return err
	}
	prefix := fmt.Sprintf("<!-- ledger_head=%s laws_head=%s -->\n", LedgerHead(entries), laws.Head)
	for _, file := range []struct{ name, text string }{{"brief.md", RenderBrief(cfg, entries, laws)}, {"topics.md", RenderTopics(entries)}} {
		expected := prefix + file.text
		if check {
			data, err := store.ReadRegularBounded(h.Root(), "views/"+file.name, 1<<20)
			if err != nil || string(data) != expected {
				return errors.New("views snapshot is stale")
			}
		} else {
			if err := h.WriteDerivedFile("views/"+file.name, []byte(expected)); err != nil {
				return err
			}
		}
	}
	return nil
}

func EntryMarkdown(e EntryV3) string {
	return fmt.Sprintf("# %s\n\n%s\n\n%s", e.Title, SourcePrefix(e), e.Body)
}
