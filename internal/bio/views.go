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
	ID                  string     `json:"id,omitempty"`
	Query               string     `json:"query,omitempty"`
	Topic               string     `json:"topic,omitempty"`
	Kinds               []string   `json:"kinds,omitempty"`
	SourceTypes         []string   `json:"source_types,omitempty"`
	Layer               string     `json:"layer,omitempty"` // "" | "all" | "state" | "grain"
	Scope               string     `json:"scope,omitempty"`
	Model               string     `json:"model,omitempty"`
	Role                string     `json:"role,omitempty"` // actor_role filter
	Since               string     `json:"since,omitempty"`
	Until               string     `json:"until,omitempty"`
	Axis                string     `json:"axis,omitempty"`
	ViaLaws             *bool      `json:"via_laws,omitempty"`
	IncludeSuperseded   bool       `json:"include_superseded,omitempty"`
	IncludeObservations bool       `json:"include_observations,omitempty"`
	IncludeSessions     bool       `json:"include_sessions,omitempty"`
	SessionLimit        int        `json:"session_limit,omitempty"`
	Limit               int        `json:"limit,omitempty"`
	Cursor              string     `json:"cursor,omitempty"`
	Budget              int        `json:"budget_bytes,omitempty"`
	Ore                 string     `json:"ore,omitempty"` // v1.1 "top" | "<ore-id>" distillation packet
	PeerScope           *PeerScope `json:"-"`
}

type RecallHit struct {
	EntryV3
	Body           string     `json:"body,omitempty"`
	MatchedVia     string     `json:"matched_via,omitempty"`
	EntityHandle   string     `json:"entity_handle,omitempty"`
	Score          float64    `json:"score,omitempty"`
	MatchedTerms   []string   `json:"matched_terms,omitempty"`
	TimeBasis      TimeSource `json:"time_basis,omitempty"`
	Superseded     bool       `json:"superseded,omitempty"`
	Contested      bool       `json:"contested,omitempty"`
	ExactTier      int        `json:"-"`
	CurrentTier    int        `json:"-"`
	EntityRoleKind string     `json:"-"`
	EntityHasCtrl  bool       `json:"-"`
}

// SessionDrillResult holds P2.6 explicit session drill-down output from bio_recall.
// Tool and paste spans appear ONLY through explicit #turn:<n> or #turn:<a>-<b> requests,
// and every drill-down payload is always rendered inside a Spotlighting envelope.
type SessionDrillResult struct {
	Mode       string `json:"mode"` // "card" | "turn" | "range"
	SessionID  string `json:"session_id"`
	FromTurn   int    `json:"from_turn,omitempty"`
	ToTurn     int    `json:"to_turn,omitempty"`
	Provenance string `json:"provenance,omitempty"`
	Text       string `json:"text"`
}

type RecallPage struct {
	Entries                  []RecallHit         `json:"entries"`
	Cursor                   string              `json:"cursor,omitempty"`
	LedgerHead               string              `json:"ledger_head"`
	LawsHead                 string              `json:"laws_head"`
	SessionHitsCount         int                 `json:"session_hits_count,omitempty"`
	SessionHints             []SessionHint       `json:"session_hints,omitempty"`
	SessionHits              []SessionSearchHit  `json:"session_hits,omitempty"`
	Distill                  *DistillPacket      `json:"distill,omitempty"`
	SessionDrill             *SessionDrillResult `json:"session_drill,omitempty"`
	SlotCards                []string            `json:"slot_cards,omitempty"`
	PremiseMirrors           []string            `json:"premise_mirrors,omitempty"`
	Hitchhike                string              `json:"hitchhike,omitempty"`
	Errors                   []WorldEntityError  `json:"errors,omitempty"`
	Incomplete               bool                `json:"incomplete,omitempty"`
	AsOf                     string              `json:"-"`
	WallNow                  string              `json:"-"`
	SlotCardProvenances      []string            `json:"-"`
	PremiseMirrorProvenances []string            `json:"-"`
}

type pageCursor struct {
	EntityID    string `json:"entity_id"`
	Filter      string `json:"filter_digest"`
	Axis        string `json:"axis"`
	SortVersion int    `json:"sort_ver"`
	Ledger      string `json:"ledger_head"`
	Laws        string `json:"laws_head"`
	AsOf        string `json:"as_of,omitempty"`
	WallNow     string `json:"wall_now,omitempty"`
	LastID      string `json:"last_id"`
	LastSeal    string `json:"last_seal,omitempty"`
}

const recallSortVersion = 4

func newRecallCursor(entityID string, query RecallOptions, ledgerHead, lawsHead, asOf, wallNow string) pageCursor {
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
		SortVersion: recallSortVersion,
		Ledger:      ledgerHead,
		Laws:        lawsHead,
		AsOf:        asOf,
		WallNow:     wallNow,
	}
}

// EncodeRecallCursorWithPosition builds a snapshot-consistent c3.<base64> pagination
// cursor freezing BOTH asOf and wallNow along with exact (lastID, lastSeal) position
// across pages (preventing cross-activation-boundary skips and same-HK multi-seal drift, R5).
func EncodeRecallCursorWithPosition(entityID string, query RecallOptions, ledgerHead, lawsHead, asOf, wallNow, lastID, lastSeal string) string {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	if strings.TrimSpace(asOf) == "" {
		asOf = nowStr
	}
	if strings.TrimSpace(wallNow) == "" {
		wallNow = nowStr
	}
	cursor := newRecallCursor(entityID, query, ledgerHead, lawsHead, asOf, wallNow)
	cursor.LastID = lastID
	cursor.LastSeal = lastSeal
	raw, _ := canonicalJSON(cursor)
	return "c3." + base64.RawURLEncoding.EncodeToString(raw)
}

// SupersededEntries returns the set of entry IDs superseded by a successor using
// FoldEntriesV4 as the single folding source of truth.
func SupersededEntries(entries []EntryV3) map[string]bool {
	return FoldEntriesV4(entries).SupersededSet
}

// DueReview represents an entry with a review_at date that is overdue or due
// within the requested calibration window (default 7 days).
type DueReview struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Topic      string `json:"topic"`
	SubjectKey string `json:"subject_key,omitempty"`
	Title      string `json:"title"`
	ReviewAt   string `json:"review_at"`
	Overdue    bool   `json:"overdue,omitempty"`
	DaysUntil  int    `json:"days_until"`
	Scope      string `json:"scope,omitempty"`
	FoldedInto string `json:"folded_into,omitempty"`
}

// DueReviewOptions configures review_at windowing and attribute filtering.
type DueReviewOptions struct {
	Scope          string
	Topic          string
	Layer          string
	Model          string
	Role           string
	Subject        string
	SubjectPrefix  string
	DueWithin      *int
	DueBefore      string
	Amend          AmendOverlay
	SlotIndex      *SlotIndex
	ContestedSet   map[string]bool
	HasControllers bool
	PeerScope      *PeerScope
	Zone           *time.Location // optional fixed zone for --as-of calibration (defaults to time.Local)
}

// ValidateDueWindow validates due_within and due_before inputs, rejecting
// negative windows or malformed dates with E_INVALID_INPUT.
func ValidateDueWindow(dueWithin *int, dueBefore string) error {
	if dueWithin != nil && *dueWithin < 0 {
		return fail(ErrInvalidInput, "due_within must be >= 0")
	}
	if b := strings.TrimSpace(dueBefore); b != "" {
		if _, err := ParseReviewAt(b); err != nil {
			return fail(ErrInvalidInput, "due_before must be YYYY-MM-DD or RFC 3339 with zone")
		}
	}
	return nil
}

// ValidateDueReviewOptions validates due review window parameters prior to ledger load.
func ValidateDueReviewOptions(dueWithin *int, dueBefore string) error {
	return ValidateDueWindow(dueWithin, dueBefore)
}

type dueReviewWindow struct {
	zone             *time.Location
	todayLocal       time.Time
	hasWithin        bool
	withinDays       int
	hasBefore        bool
	beforeIsDateOnly bool
	beforeDay        time.Time
	beforeTime       time.Time
}

func newDueReviewWindow(dueWithin *int, dueBefore string, now time.Time) (dueReviewWindow, error) {
	return newDueReviewWindowInZone(dueWithin, dueBefore, now, time.Local)
}

func newDueReviewWindowInZone(dueWithin *int, dueBefore string, now time.Time, zone *time.Location) (dueReviewWindow, error) {
	if err := ValidateDueWindow(dueWithin, dueBefore); err != nil {
		return dueReviewWindow{}, err
	}
	if zone == nil {
		zone = time.Local
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ny, nm, nd := now.In(zone).Date()
	w := dueReviewWindow{
		zone:       zone,
		todayLocal: time.Date(ny, nm, nd, 0, 0, 0, 0, time.UTC),
		hasWithin:  dueWithin != nil,
		withinDays: 7,
	}
	if w.hasWithin {
		w.withinDays = *dueWithin
	}
	beforeStr := strings.TrimSpace(dueBefore)
	if beforeStr != "" {
		bt, err := ParseReviewAt(beforeStr)
		if err != nil {
			return dueReviewWindow{}, fail(ErrInvalidInput, "due_before must be YYYY-MM-DD or RFC 3339 with zone")
		}
		w.hasBefore = true
		w.beforeIsDateOnly = dateOnlyPattern.MatchString(beforeStr)
		if w.beforeIsDateOnly {
			by, bm, bd := bt.UTC().Date()
			w.beforeDay = time.Date(by, bm, bd, 0, 0, 0, 0, time.UTC)
		} else {
			w.beforeTime = bt.UTC()
		}
	}
	return w, nil
}

func (w dueReviewWindow) match(reviewAt string) (int, bool) {
	rt, err := ParseReviewAt(reviewAt)
	if err != nil {
		return 0, false
	}
	isDateOnly := dateOnlyPattern.MatchString(strings.TrimSpace(reviewAt))
	var dueDay time.Time
	if isDateOnly {
		ry, rm, rd := rt.UTC().Date()
		dueDay = time.Date(ry, rm, rd, 0, 0, 0, 0, time.UTC)
	} else {
		loc := w.zone
		if loc == nil {
			loc = time.Local
		}
		ry, rm, rd := rt.In(loc).Date()
		dueDay = time.Date(ry, rm, rd, 0, 0, 0, 0, time.UTC)
	}
	// Pure Unix day arithmetic avoids time.Duration 292-year saturation and DST skew.
	daysUntil := int((dueDay.Unix() - w.todayLocal.Unix()) / 86400)
	if !w.hasBefore {
		if daysUntil > w.withinDays {
			return 0, false
		}
		return daysUntil, true
	}
	if w.beforeIsDateOnly {
		// Pure calendar-day comparison eliminates midnight DST transition ambiguity (e.g. Africa/Cairo).
		if dueDay.After(w.beforeDay) {
			return 0, false
		}
	} else if rt.UTC().After(w.beforeTime) {
		return 0, false
	}
	if w.hasWithin && daysUntil > w.withinDays {
		return 0, false
	}
	return daysUntil, true
}

// matchesEntrySubjectPrefix performs a segment-boundary-safe prefix match on
// non-empty subject_key (incorporating amend key remaps and key_given).
func matchesEntrySubjectPrefix(e EntryV4, prefix string) bool {
	return matchesEntrySubjectPrefixWithAmend(e, AmendOverlay{}, prefix)
}

func matchesEntrySubjectPrefixWithAmend(e EntryV4, amend AmendOverlay, prefix string) bool {
	if prefix == "" {
		return true
	}
	eff := EffectiveSubjectKey(e, amend)
	if eff != "" && SubjectPrefixMatches(eff, prefix) {
		return true
	}
	return e.KeyGiven != "" && SubjectPrefixMatches(e.KeyGiven, prefix)
}

// CollectDueReviews returns active entries whose review_at date is overdue or
// within 7 days of now, excluding erased entries and entries tagged "reviewed"
// or annotated as reviewed. Uses strict shadow-fold dismissal consistently.
func CollectDueReviews(entries []EntryV3, superseded map[string]bool, now time.Time, scopeFilter, topicFilter, layerFilter string, policy redact.Policy) []DueReview {
	return CollectEntityDueReviews(entries, FoldEntriesV4(entries), ConfigV3{}, now, DueReviewOptions{
		Scope: scopeFilter,
		Topic: topicFilter,
		Layer: layerFilter,
	}, policy)
}

// CollectEntityDueReviews is the single unified due-review collector shared by
// World, PortraitV2, DescribeWithNow, DescribeFull, and RenderBrief so all views
// apply identical strict shadow-folding, amend-key resolution, and PeerScope rules.
func CollectEntityDueReviews(entries []EntryV3, fold FoldResult, cfg ConfigV3, now time.Time, opts DueReviewOptions, policy redact.Policy) []DueReview {
	win, err := newDueReviewWindowInZone(opts.DueWithin, opts.DueBefore, now, opts.Zone)
	if err != nil {
		return nil
	}
	hasCtrl := opts.HasControllers || len(cfg.ActiveControllers()) > 0
	opts.HasControllers = hasCtrl
	if opts.ContestedSet == nil {
		opts.ContestedSet = fold.ContestedSet
	}
	if opts.Amend.KeyByTarget == nil && opts.Amend.AliasGroups == nil && opts.Amend.FoldByTarget == nil {
		opts.Amend = ApplyAmendmentsWithGovernance(fold.Canonical, hasCtrl)
	}
	// Pre-screen strictly by necessary conditions before building any SlotIndex.
	hasCandidate := false
	hasStateCandidate := false
	for _, e := range fold.Canonical {
		if e.Erased || e.ReviewAt == "" || fold.SupersededSet[e.ID] || e.Kind == "observation" || e.Kind == "amend" {
			continue
		}
		if slices.Contains(e.Tags, "reviewed") {
			continue
		}
		effKey := EffectiveSubjectKey(e, opts.Amend)
		if opts.PeerScope != nil && !opts.PeerScope.AllowsEntry(e, effKey) {
			continue
		}
		if opts.Scope != "" && !matchesScopeFilter(e.Scope, opts.Scope) {
			continue
		}
		if opts.Topic != "" && e.Topic != opts.Topic {
			continue
		}
		law := e.EffectiveTemporalLaw()
		if !matchesLayerFilter(law, opts.Layer) {
			continue
		}
		if !matchesModelFilter(e.Model, opts.Model) || !matchesRoleFilter(e.ActorRole, opts.Role) {
			continue
		}
		if opts.SubjectPrefix != "" && !matchesEntrySubjectPrefixWithAmend(e, opts.Amend, opts.SubjectPrefix) {
			continue
		}
		if opts.Subject != "" && !matchesSubjectFilter(effKey, e, opts.Subject) {
			continue
		}
		if _, ok := win.match(e.ReviewAt); !ok {
			continue
		}
		hasCandidate = true
		if law == "state" {
			hasStateCandidate = true
			break
		}
	}
	if !hasCandidate {
		return nil
	}
	if opts.SlotIndex == nil {
		if !hasStateCandidate {
			// Grain candidates can never appear in ShadowFolded or splitSlotEntry.
			opts.SlotIndex = &SlotIndex{FoldRev: FoldRev}
		} else {
			opts.SlotIndex = buildSlotIndexForDueReviews(fold, opts.Amend, hasCtrl)
		}
	}
	return CollectDueReviewsWithOptions(fold.Canonical, fold.SupersededSet, opts.SlotIndex.ShadowFolded, now, opts, policy)
}

func slotEntryIsExplicitlyAliased(kA, kB string, amend AmendOverlay) bool {
	if kA == "" || kB == "" {
		return false
	}
	for _, grp := range amend.AliasGroups {
		hasA, hasB := false, false
		for _, raw := range grp {
			ck := canonExactKey(raw)
			if ck == kA {
				hasA = true
			}
			if ck == kB {
				hasB = true
			}
		}
		if hasA && hasB {
			return true
		}
	}
	return false
}

// CollectDueReviewsWithOptions returns active entries whose review_at matches
// the requested calibration window, skipping erased entries, explicitly superseded
// entries, strictly shadow-folded same-key same-scope same-or-higher-trust state
// entries, and reviewed entries. Implicitly folded entries that fail strict
// dismissal criteria are preserved with FoldedInto populated.
func CollectDueReviewsWithOptions(entries []EntryV3, superseded map[string]bool, shadowFolded map[string]string, now time.Time, opts DueReviewOptions, policy redact.Policy) []DueReview {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	byID := make(map[string]EntryV3, len(entries))
	for _, e := range entries {
		if _, exists := byID[e.ID]; !exists {
			byID[e.ID] = e
		}
	}
	splitSlotEntry := map[string]bool{}
	if opts.SlotIndex != nil {
		for _, sl := range opts.SlotIndex.Slots {
			if sl.Split {
				splitSlotEntry[sl.Head] = true
				for _, id := range sl.SplitHeads {
					splitSlotEntry[id] = true
				}
				for _, id := range sl.Chain {
					splitSlotEntry[id] = true
				}
			}
		}
	}
	explicitConflictEntry := map[string]bool{}
	for _, e := range entries {
		if e.Erased || superseded[e.ID] {
			continue
		}
		for _, cid := range e.ConflictsWith {
			if cid != "" && !superseded[cid] {
				explicitConflictEntry[e.ID] = true
				explicitConflictEntry[cid] = true
			}
		}
	}
	reviewed := map[string]bool{}
	for _, e := range entries {
		if e.Erased || superseded[e.ID] {
			continue
		}
		if e.Kind == "annotation" && e.Annotates != "" && slices.Contains(e.Tags, "reviewed") {
			if target, ok := byID[e.Annotates]; ok {
				if humanTrustTier(e, opts.HasControllers) < humanTrustTier(target, opts.HasControllers) {
					continue
				}
			}
			reviewed[e.Annotates] = true
		}
	}

	win, err := newDueReviewWindowInZone(opts.DueWithin, opts.DueBefore, now, opts.Zone)
	if err != nil {
		return nil
	}
	var due []DueReview
	for _, e := range entries {
		if e.Erased || e.ReviewAt == "" || e.Kind == "observation" || e.Kind == "amend" || superseded[e.ID] {
			continue
		}
		effKey := EffectiveSubjectKey(e, opts.Amend)
		if opts.PeerScope != nil && !opts.PeerScope.AllowsEntry(e, effKey) {
			continue
		}
		foldedInto := ""
		if shadowFolded != nil {
			if headID := shadowFolded[e.ID]; headID != "" {
				strictDismiss := false
				if head, ok := byID[headID]; ok {
					kE := canonExactKey(GivenSubjectKey(e, opts.Amend))
					kH := canonExactKey(GivenSubjectKey(head, opts.Amend))
					explicitSlot := kE != "" && kH != "" && (kE == kH || slotEntryIsExplicitlyAliased(kE, kH, opts.Amend))
					sameScope := head.Scope == e.Scope
					trustOK := humanTrustTier(head, opts.HasControllers) >= humanTrustTier(e, opts.HasControllers)
					contested := explicitConflictEntry[e.ID] || explicitConflictEntry[head.ID] ||
						splitSlotEntry[e.ID] || splitSlotEntry[head.ID]
					if explicitSlot && sameScope && trustOK && !contested {
						strictDismiss = true
					}
				}
				if strictDismiss {
					continue
				}
				// R4: Never leak an out-of-scope head entry ID via FoldedInto.
				if opts.PeerScope == nil {
					foldedInto = headID
				} else if head, ok := byID[headID]; ok && opts.PeerScope.AllowsEntry(head, EffectiveSubjectKey(head, opts.Amend)) {
					foldedInto = headID
				}
			}
		}
		if slices.Contains(e.Tags, "reviewed") || reviewed[e.ID] {
			continue
		}
		if opts.Scope != "" && !matchesScopeFilter(e.Scope, opts.Scope) {
			continue
		}
		if opts.Topic != "" && e.Topic != opts.Topic {
			continue
		}
		if !matchesLayerFilter(e.EffectiveTemporalLaw(), opts.Layer) {
			continue
		}
		if !matchesModelFilter(e.Model, opts.Model) || !matchesRoleFilter(e.ActorRole, opts.Role) {
			continue
		}
		if opts.SubjectPrefix != "" && !matchesEntrySubjectPrefixWithAmend(e, opts.Amend, opts.SubjectPrefix) {
			continue
		}
		if opts.Subject != "" && !matchesSubjectFilter(effKey, e, opts.Subject) {
			continue
		}
		daysUntil, ok := win.match(e.ReviewAt)
		if !ok {
			continue
		}
		title := e.Title
		subj := effKey
		if policy.ID() != "" {
			title = policy.Redact(title).Text
			if subj != "" {
				subj = policy.Redact(subj).Text
			}
		}
		title, _ = NormalizeInvisibleUnicode(title)
		if subj != "" {
			subj, _ = NormalizeInvisibleUnicode(subj)
		}
		due = append(due, DueReview{
			ID:         e.ID,
			Kind:       e.Kind,
			Topic:      e.Topic,
			SubjectKey: subj,
			Title:      title,
			ReviewAt:   e.ReviewAt,
			Overdue:    daysUntil < 0,
			DaysUntil:  daysUntil,
			Scope:      e.Scope,
			FoldedInto: foldedInto,
		})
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

func slotProvenanceForCard(sl Slot, entryByID map[string]EntryV3, hasCtrl bool) string {
	if sl.Challenger != nil {
		return "sessions/"
	}
	checkIDs := make([]string, 0, 1+len(sl.SplitHeads))
	if sl.Head != "" {
		checkIDs = append(checkIDs, sl.Head)
	}
	checkIDs = append(checkIDs, sl.SplitHeads...)
	if len(checkIDs) == 0 {
		return "told:agent"
	}
	for _, id := range checkIDs {
		e, ok := entryByID[id]
		if !ok {
			return "told:agent"
		}
		if humanTrustTier(e, hasCtrl) < 1 {
			if e.Provenance != "" {
				return e.Provenance
			}
			if e.SourceType != "" {
				return e.SourceType
			}
			return "told:agent"
		}
	}
	if head, ok := entryByID[sl.Head]; ok && head.Provenance != "" {
		return head.Provenance
	}
	if hasCtrl {
		return "told:human✓"
	}
	return "told:human"
}

// FilterEntriesForPeerScope filters entries while preserving true FoldEntriesV4
// supersession semantics (never resurrecting a superseded or erased entry when
// its successor falls outside scope).
func FilterEntriesForPeerScope(entries []EntryV3, cfg ConfigV3, scope *PeerScope) []EntryV3 {
	if scope == nil || !scope.IsRestricted() {
		return entries
	}
	fold := FoldEntriesV4(entries)
	hasCtrl := len(cfg.ActiveControllers()) > 0
	amend := ApplyAmendmentsWithGovernance(fold.Canonical, hasCtrl)
	out := make([]EntryV3, 0, len(fold.ActiveEntries))
	for _, e := range fold.ActiveEntries {
		if e.Erased || e.Kind == "amend" {
			continue
		}
		if scope.AllowsEntry(e, EffectiveSubjectKey(e, amend)) {
			out = append(out, e)
		}
	}
	return out
}

// FilterLawsForPeerScope filters standing laws and evaluated law records to
// scopes permitted by PeerScope.
func FilterLawsForPeerScope(laws LawLedger, scope *PeerScope) LawLedger {
	if scope == nil || !scope.IsRestricted() {
		return laws
	}
	out := laws
	out.Rules = nil
	for _, r := range laws.Rules {
		if scope.AllowsLawScope(r.Scope) {
			out.Rules = append(out.Rules, r)
		}
	}
	if laws.Laws != nil {
		out.Laws = make(map[string]EvaluatedLaw)
		for lid, el := range laws.Laws {
			lawScope := "core"
			if len(el.Variants) > 0 && el.Variants[0].Scope != "" {
				lawScope = el.Variants[0].Scope
			}
			if scope.AllowsLawScope(lawScope) {
				out.Laws[lid] = el
			}
		}
	}
	return out
}

func (s *Service) RecallV3(h *store.Home, cfg ConfigV3, query RecallOptions) (RecallPage, error) {
	return s.RecallV3Cached(h, cfg, query, false)
}

func (s *Service) RecallV3Cached(h *store.Home, cfg ConfigV3, query RecallOptions, allowWriteCache bool) (RecallPage, error) {
	if strings.HasPrefix(strings.TrimSpace(query.ID), "session:") {
		return s.recallSessionDrill(h, cfg, query)
	}
	if strings.TrimSpace(query.Ore) != "" {
		if hasPurgeInProgressMarker(h) {
			return RecallPage{}, fail(ErrPurgeIncomplete, "unfinished purge in progress; complete purge recovery before reading")
		}
		if query.PeerScope != nil && (!query.PeerScope.SessionsAllowed() || query.PeerScope.IsRestricted()) {
			return RecallPage{}, fail(ErrPeerScopeDenied, "peer scope forbids ore session distillation")
		}
		pkt, err := s.BuildDistillPacketWithOptions(h, cfg, DistillOptions{
			Ore:             query.Ore,
			Cursor:          query.Cursor,
			AllowWriteCache: allowWriteCache,
		})
		if err != nil {
			return RecallPage{}, err
		}
		return RecallPage{Entries: []RecallHit{}, Cursor: pkt.NextCursor, Distill: &pkt}, nil
	}
	entries, err := LoadEntriesCataloged(h, cfg, allowWriteCache)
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
	if hasPurgeInProgressMarker(h) {
		return RecallPage{}, fail(ErrPurgeIncomplete, "unfinished purge in progress; complete purge recovery before reading")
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
	wallNow := s.now().UTC()
	asOf := SnapshotAsOf(entries, wallNow)
	asOfStr := asOf.UTC().Format(time.RFC3339Nano)
	wallNowStr := wallNow.Format(time.RFC3339Nano)
	cursor := newRecallCursor(cfg.EntityID, query, head, laws.Head, asOfStr, wallNowStr)
	if encoded != "" {
		var old pageCursor
		if len(encoded) > 4096 || !strings.HasPrefix(encoded, "c3.") {
			return RecallPage{}, fail("E_CURSOR_MISMATCH", "invalid cursor")
		}
		raw, err := base64.RawURLEncoding.DecodeString(encoded[3:])
		if err != nil || json.Unmarshal(raw, &old) != nil || old.EntityID != cursor.EntityID || old.Filter != cursor.Filter || old.Axis != cursor.Axis || old.SortVersion != recallSortVersion {
			return RecallPage{}, fail("E_CURSOR_MISMATCH", "cursor does not match the query")
		}
		if old.Ledger != cursor.Ledger || old.Laws != cursor.Laws {
			return RecallPage{}, fail("E_CURSOR_STALE", "ledger changed; restart pagination")
		}
		if old.AsOf == "" || old.WallNow == "" {
			return RecallPage{}, fail("E_CURSOR_MISMATCH", "cursor missing frozen snapshot timestamps")
		}
		if old.LastID != "" && old.LastSeal == "" {
			return RecallPage{}, fail("E_CURSOR_MISMATCH", "cursor missing last_seal position")
		}
		parsedAsOf, aErr := time.Parse(time.RFC3339Nano, old.AsOf)
		if aErr != nil {
			return RecallPage{}, fail("E_CURSOR_MISMATCH", "cursor has invalid as_of timestamp")
		}
		parsedWallNow, wErr := time.Parse(time.RFC3339Nano, old.WallNow)
		if wErr != nil {
			return RecallPage{}, fail("E_CURSOR_MISMATCH", "cursor has invalid wall_now timestamp")
		}
		asOf = parsedAsOf.UTC()
		asOfStr = old.AsOf
		wallNow = parsedWallNow.UTC()
		wallNowStr = old.WallNow
		cursor.AsOf = asOfStr
		cursor.WallNow = wallNowStr
		cursor.LastID = old.LastID
		cursor.LastSeal = old.LastSeal
	}
	page.AsOf = asOfStr
	page.WallNow = wallNowStr
	policy, err := s.PolicyFor(h)
	if err != nil {
		return RecallPage{}, err
	}
	fold := FoldEntriesV4(entries)
	entries = fold.Canonical
	superseded := fold.SupersededSet
	hasCtrl := len(cfg.ActiveControllers()) > 0
	amend := ApplyAmendmentsWithGovernance(entries, hasCtrl)
	entryByID := make(map[string]EntryV3, len(entries))
	for _, e := range entries {
		if _, ok := entryByID[e.ID]; !ok {
			entryByID[e.ID] = e
		}
	}
	govDigest, _, _ := entryGovDigest(h, cfg)
	slotIdx, _, _ := LoadOrBuildQuantizeCaches(h, cfg, entries, govDigest, allowWriteCache)
	cg := BuildConceptGraphScoped(fold, amend, query.PeerScope)
	plan := BuildQueryPlanWithConceptGraph(query.Query, cg)
	hasQuery := strings.TrimSpace(query.Query) != ""
	if hasQuery && plan.EmptyAfterStrip {
		return page, nil
	}
	if hasQuery && slotIdx != nil && len(slotIdx.Slots) > 0 {
		resolved := slotIdx.ResolveSlotsForQuery(query.Query, 3)
		for _, sm := range resolved {
			headEntry, hasHead := entryByID[sm.Slot.Head]
			if query.PeerScope != nil && (!hasHead || !query.PeerScope.AllowsEntry(headEntry, EffectiveSubjectKey(headEntry, amend))) {
				continue
			}
			cardProv := slotProvenanceForCard(sm.Slot, entryByID, hasCtrl)
			if sm.PremiseConflict != "" {
				page.PremiseMirrors = append(page.PremiseMirrors, sm.PremiseConflict)
				page.PremiseMirrorProvenances = append(page.PremiseMirrorProvenances, cardProv)
			}
			if plan.Intent == IntentCurrent {
				sl := sm.Slot
				if query.PeerScope != nil && !query.PeerScope.SessionsAllowed() {
					sl.Challenger = nil
				}
				page.SlotCards = append(page.SlotCards, FormatSlotAnswerCard(sl, sm.PremiseConflict))
				page.SlotCardProvenances = append(page.SlotCardProvenances, cardProv)
			}
		}
	}
	type lawMatch struct {
		via   string
		score float64
	}
	matched := map[string]lawMatch{}
	if hasQuery && !plan.HandoverProgress && (query.ViaLaws == nil || *query.ViaLaws) {
		for _, rule := range laws.Rules {
			if query.PeerScope != nil && !query.PeerScope.AllowsLawScope(rule.Scope) {
				continue
			}
			if sc := MatchQueryPlanText(plan, rule.Text); sc > 0 {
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
	for _, e := range entries {
		if e.Erased && query.ID == "" {
			continue
		}
		if e.Kind == "amend" && query.ID == "" && !slices.Contains(query.Kinds, "amend") {
			continue
		}
		if query.PeerScope != nil && !query.PeerScope.AllowsEntry(e, EffectiveSubjectKey(e, amend)) {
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
	}
	var features []RankFeatures
	if hasQuery {
		features = ScoreEntriesWithPlanAt(plan, cands, fold, wallNow, asOf)
	}
	hits := []RecallHit{}
	for i, e := range cands {
		via := ""
		var score float64
		var matchedTerms []string
		var exactTier, currentTier int
		var timeBasis TimeSource
		if hasQuery {
			rf := features[i]
			if rf.Eligible {
				score = rf.FinalScore
				matchedTerms = rf.MatchedTerms
				exactTier = rf.ExactTier
				currentTier = rf.CurrentTier
				timeBasis = rf.TimeBasis
				if !query.IncludeSuperseded && plan.Intent == IntentCurrent {
					if _, isShadowFolded := slotIdx.ShadowFolded[e.ID]; isShadowFolded {
						score *= 0.20
						if currentTier > 0 {
							currentTier--
						}
					}
				}
			} else if lm, ok := matched[e.ID]; ok {
				via = lm.via
				score = lm.score * 0.85
				_, timeBasis, _, _ = EntryRankTime(e, asOf)
			} else {
				continue
			}
		}
		hit := RecallHit{
			EntryV3:      e,
			Body:         e.Body,
			MatchedVia:   via,
			Score:        score,
			MatchedTerms: matchedTerms,
			TimeBasis:    timeBasis,
			Superseded:   superseded[e.ID],
			Contested:    fold.ContestedSet[e.ID],
			ExactTier:    exactTier,
			CurrentTier:  currentTier,
		}
		hits = append(hits, hit)
	}
	slices.SortFunc(hits, func(a, b RecallHit) int {
		return CompareRecallHitsWithPlan(a, b, plan, query.Axis)
	})
	if cursor.LastID != "" {
		i := slices.IndexFunc(hits, func(hit RecallHit) bool {
			return hit.ID == cursor.LastID && hit.Seal == cursor.LastSeal
		})
		if i < 0 {
			return RecallPage{}, fail("E_CURSOR_MISMATCH", "cursor position is unavailable")
		}
		hits = hits[i+1:]
	}
	if query.ID != "" && len(hits) > 1 {
		return RecallPage{}, errors.New("entry ID prefix is ambiguous")
	}
	take := min(query.Limit, len(hits))
	redactStrSlice := func(items []string) []string {
		if len(items) == 0 {
			return items
		}
		out := make([]string, len(items))
		for j, v := range items {
			out[j] = policy.Redact(v).Text
		}
		return out
	}
	for i := 0; i < take; i++ {
		hit := hits[i]
		hit.Title = policy.Redact(hit.Title).Text
		hit.Actor = policy.Redact(hit.Actor).Text
		hit.Body = policy.Redact(hit.Body).Text
		if hit.SubjectKey != "" {
			hit.SubjectKey = policy.Redact(hit.SubjectKey).Text
		}
		hit.Tags = redactStrSlice(hit.Tags)
		hit.Concepts = redactStrSlice(hit.Concepts)
		hit.Anchors = redactStrSlice(hit.Anchors)
		hit.MatchedTerms = redactStrSlice(hit.MatchedTerms)
		if hit.MatchedVia != "" {
			hit.MatchedVia = policy.Redact(hit.MatchedVia).Text
		}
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
		last := page.Entries[len(page.Entries)-1]
		cursor.LastID = last.ID
		cursor.LastSeal = last.Seal
		raw, _ := canonicalJSON(cursor)
		page.Cursor = "c3." + base64.RawURLEncoding.EncodeToString(raw)
	}
	if hasQuery && query.ID == "" && encoded == "" && (query.PeerScope == nil || query.PeerScope.SessionsAllowed()) {
		sessLim := query.SessionLimit
		if sessLim <= 0 {
			if query.IncludeSessions {
				sessLim = min(query.Limit, 10)
			} else {
				sessLim = 3
			}
		}
		// S1-5: Clamp external session_limit and total candidate window to <= 512.
		if sessLim > 64 {
			sessLim = 64
		}
		ctxTurns := 0
		maxCands := min(max(sessLim*2, 6), 12)
		if query.IncludeSessions {
			ctxTurns = 1
			maxCands = min(max(sessLim*16, 96), 512)
		}
		sp, spErr := s.searchSessionsFast(h, cfg, SessionSearchOptions{
			Query:     query.Query,
			Topic:     query.Topic,
			Scope:     query.Scope,
			Model:     query.Model,
			ActorRole: query.Role,
		}, since, until, sessLim, ctxTurns, policy, nil, maxCands, allowWriteCache)
		if spErr != nil {
			return RecallPage{}, spErr
		}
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
		if au && bu {
			ar, br := sortTime(a, "recorded"), sortTime(b, "recorded")
			if n := br.Compare(ar); n != 0 {
				return n
			}
			return strings.Compare(a.ID, b.ID)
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

func renderDueReviewsBlock(due []DueReview, maxItems int, byID map[string]EntryV3, titleFn func(EntryV3) string) string {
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
		title := d.Title
		if titleFn != nil {
			if e, ok := byID[d.ID]; ok {
				title = titleFn(e)
			}
		}
		fmt.Fprintf(&b, "- %s [%s · %s] %s (%s)\n", d.ID[:min(len(d.ID), 12)], d.ReviewAt, status, title, d.Topic)
	}
	if len(due) > n {
		fmt.Fprintf(&b, "+%d more due reviews\n", len(due)-n)
	}
	return b.String()
}

func renderGrainBlock(sorted []EntryV3, superseded map[string]bool, maxEthos, maxPulse int, titleFn func(EntryV3) string) string {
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
	fmtTitle := func(e EntryV3) string {
		if titleFn != nil {
			return titleFn(e)
		}
		return e.Title
	}
	var b strings.Builder
	b.WriteString("## Grain\n")
	for i := 0; i < min(maxEthos, len(ethos)); i++ {
		e := ethos[i]
		fmt.Fprintf(&b, "- [ethos/%s] %s\n", e.Topic, fmtTitle(e))
	}
	for i := 0; i < min(maxPulse, len(pulse)); i++ {
		e := pulse[i]
		when := e.EventTime.Time
		if len(when) >= 10 {
			when = when[:10]
		} else if len(e.RecordedAt) >= 10 {
			when = e.RecordedAt[:10]
		}
		fmt.Fprintf(&b, "- [%s/%s %s] %s\n", e.Kind, e.Topic, when, fmtTitle(e))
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
	return DescribeWithExtra(cfg, entries, laws, live, host, pending, budget, DescribeExtra{
		Sessions: sessions,
		Now:      now,
	})
}

// DescribeWithExtra renders the compact entity portrait with optional render-time
// TitleTransform and TextRedact hooks so callers (e.g. MCP Spotlighting) redact
// and wrap strictly every rendered line without pre-guessing a superset.
func DescribeWithExtra(cfg ConfigV3, entries []EntryV3, laws LawLedger, live, host string, pending, budget int, extra DescribeExtra) string {
	if budget <= 0 {
		budget = 3072
	}
	now := extra.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	fmtTitle := func(e EntryV3) string {
		if extra.TitleTransform != nil {
			return extra.TitleTransform(e)
		}
		return e.Title
	}
	redText := func(s string) string {
		if extra.TextRedact != nil {
			return extra.TextRedact(s)
		}
		return s
	}
	fold := FoldEntriesV4(entries)
	sorted := slices.Clone(fold.Canonical)
	slices.SortFunc(sorted, fastCompareEntriesEvent)
	superseded := fold.SupersededSet
	byID := make(map[string]EntryV3, len(fold.Canonical))
	for _, e := range fold.Canonical {
		byID[e.ID] = e
	}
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
			fmt.Fprintf(&recent, "- %s %s (%s)\n", SourcePrefix(entry), fmtTitle(entry), when)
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
	if topConcepts := activeTopConceptsFromFold(fold, 24); len(topConcepts) > 0 {
		slugs := make([]string, len(topConcepts))
		for i, cc := range topConcepts {
			slugs[i] = redText(cc.Concept)
		}
		fmt.Fprintf(&active, "## Concepts\n%s\n", strings.Join(slugs, ", "))
	}
	if live != "" {
		live = "## Live\n" + live
	}
	hiddenTag := ""
	if cfg.Hidden {
		hiddenTag = " · hidden"
	}
	header := fmt.Sprintf("# %s\n%s · %s · %s%s · laws %s\n", redText(cfg.DisplayName), cfg.EntityKind, cfg.EntityID, cfg.RoleKind, hiddenTag, laws.Head[:min(len(laws.Head), 17)])
	dueBlock := renderDueReviewsBlock(CollectEntityDueReviews(entries, fold, cfg, now, DueReviewOptions{}, redact.Policy{}), 3, byID, extra.TitleTransform)
	grainBlock := renderGrainBlock(sorted, superseded, 3, 3, extra.TitleTransform)
	sessBlock := renderSessionsBlock(extra.Sessions, 3)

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
	// Reserve space for the final @host block so project sections never crowd out
	// standing host constraints (SPEC-1.0: @here never hides @host).
	hostReserve := 0
	if host != "" {
		hostReserve = min(len(host), 340)
	}
	carry := max(0, budget-3072)
	var b strings.Builder
	for i, block := range blocks {
		isLast := i == len(blocks)-1
		remaining := budget - b.Len()
		if !isLast && hostReserve > 0 {
			remaining -= hostReserve
		}
		available := min(remaining, alloc[i]+carry)
		if isLast && host != "" {
			available = min(budget-b.Len(), max(alloc[i]+carry, hostReserve))
		}
		if available <= 0 {
			continue
		}
		text := limitBlockLines(block, available)
		// Drop a section that got clipped down to a bare "## Heading\n" with zero content lines.
		if strings.HasPrefix(text, "## ") && strings.Count(text, "\n") <= 1 && strings.Count(block, "\n") > 1 {
			continue
		}
		b.WriteString(text)
		carry = max(0, alloc[i]+carry-len(text))
	}
	return b.String()
}

func limitBlockLines(block string, available int) string {
	if len(block) <= available {
		return block
	}
	trimmed := LimitUTF8(block, available)
	if idx := strings.LastIndexByte(trimmed, '\n'); idx >= 0 {
		trimmed = trimmed[:idx+1]
	} else if available >= 1 && len(trimmed) > 0 {
		if len(trimmed) == available {
			trimmed = LimitUTF8(block, available-1)
		}
		trimmed += "\n"
	}
	// Never leave an unclosed Spotlighting delimiter envelope after line truncation.
	const openMarker = "<<<SULA-BIO-DATA "
	const closeMarker = "<<<END-SULA-BIO-DATA "
	if lastOpen := strings.LastIndex(trimmed, openMarker); lastOpen >= 0 {
		if !strings.Contains(trimmed[lastOpen:], closeMarker) {
			cut := strings.LastIndexByte(trimmed[:lastOpen], '\n')
			if cut < 0 {
				return ""
			}
			return trimmed[:cut+1]
		}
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
	// TitleTransform, when non-nil, formats each rendered entry title at emit time
	// (used by MCP to redact & apply Spotlighting strictly to rendered entries).
	TitleTransform func(EntryV3) string
	// TextRedact, when non-nil, redacts auxiliary text fields (display name, concepts).
	TextRedact func(string) string
}

// DescribeFull renders an expanded entity portrait for --mode full:
// resolved attachment path and policy, up to 20 recent entries with IDs and
// excerpts, all law scopes, full topic catalog with uncatalogued topics, and
// incomplete observation / open archaeology state.
func DescribeFull(cfg ConfigV3, entries []EntryV3, laws LawLedger, live, host string, pending, budget int, extra DescribeExtra) string {
	if budget <= 0 {
		budget = 16384
	}
	fmtTitle := func(e EntryV3) string {
		if extra.TitleTransform != nil {
			return extra.TitleTransform(e)
		}
		return e.Title
	}
	redText := func(s string) string {
		if extra.TextRedact != nil {
			return extra.TextRedact(s)
		}
		return s
	}
	fold := FoldEntriesV4(entries)
	sorted := slices.Clone(fold.Canonical)
	slices.SortFunc(sorted, fastCompareEntriesEvent)
	superseded := fold.SupersededSet
	byID := make(map[string]EntryV3, len(fold.Canonical))
	for _, e := range fold.Canonical {
		byID[e.ID] = e
	}

	var header strings.Builder
	hiddenTag := ""
	if cfg.Hidden {
		hiddenTag = " · hidden"
	}
	fmt.Fprintf(&header, "# %s\n%s · %s · %s%s · laws %s\n", redText(cfg.DisplayName), cfg.EntityKind, cfg.EntityID, cfg.RoleKind, hiddenTag, laws.Head[:min(len(laws.Head), 17)])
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
			fmt.Fprintf(&recent, "- %s [%s/%s] %s %s (%s)\n", idShort, entry.Kind, entry.Topic, SourcePrefix(entry), fmtTitle(entry), when)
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
	if topConcepts := activeTopConceptsFromFold(fold, 24); len(topConcepts) > 0 {
		slugs := make([]string, len(topConcepts))
		for i, cc := range topConcepts {
			slugs[i] = redText(cc.Concept)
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
	dueBlock := renderDueReviewsBlock(CollectEntityDueReviews(entries, fold, cfg, now, DueReviewOptions{}, redact.Policy{}), 8, byID, extra.TitleTransform)
	grainBlock := renderGrainBlock(sorted, superseded, 6, 6, extra.TitleTransform)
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
		// Drop a section that got clipped down to a bare "## Heading\n" with zero content lines.
		if strings.HasPrefix(text, "## ") && strings.Count(text, "\n") <= 1 && strings.Count(block, "\n") > 1 {
			continue
		}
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

// ParseSessionDrillID parses the P2.6 bio_recall session drill-down grammar:
//
//	session:<sid>              -> mode "card" (L1 + owner-turn list)
//	session:<sid>#turn:<n>     -> mode "turn" (L3, one turn)
//	session:<sid>#turn:<a>-<b> -> mode "range" (L3, at most 20 turns)
func ParseSessionDrillID(raw string) (mode, sid string, fromTurn, toTurn int, err error) {
	s := strings.TrimSpace(raw)
	rest, ok := strings.CutPrefix(s, "session:")
	if !ok || strings.TrimSpace(rest) == "" {
		return "", "", 0, 0, fail(ErrInvalidInput, "invalid session drill-down handle")
	}
	if idx := strings.Index(rest, "#"); idx < 0 {
		sid = strings.TrimSpace(rest)
		if sid == "" || strings.ContainsAny(sid, " \t\r\n/\\") {
			return "", "", 0, 0, fail(ErrInvalidInput, "invalid session ID")
		}
		return "card", sid, 0, 0, nil
	} else {
		sid = strings.TrimSpace(rest[:idx])
		frag := strings.TrimSpace(rest[idx+1:])
		if sid == "" || strings.ContainsAny(sid, " \t\r\n/\\") {
			return "", "", 0, 0, fail(ErrInvalidInput, "invalid session ID")
		}
		turnSpec, hasTurn := strings.CutPrefix(frag, "turn:")
		if !hasTurn || turnSpec == "" {
			return "", "", 0, 0, fail(ErrInvalidInput, "expected #turn:<n> or #turn:<a>-<b>")
		}
		if dash := strings.IndexByte(turnSpec, '-'); dash >= 0 {
			a, e1 := parsePositiveIntStrict(turnSpec[:dash])
			b, e2 := parsePositiveIntStrict(turnSpec[dash+1:])
			if e1 != nil || e2 != nil || a <= 0 || b < a {
				return "", "", 0, 0, fail(ErrInvalidInput, "invalid turn range; expected #turn:<a>-<b> with 1 <= a <= b")
			}
			if b-a+1 > 20 {
				return "", "", 0, 0, fail(ErrInvalidInput, "turn range exceeds maximum of 20 turns")
			}
			return "range", sid, a, b, nil
		}
		n, e1 := parsePositiveIntStrict(turnSpec)
		if e1 != nil || n <= 0 {
			return "", "", 0, 0, fail(ErrInvalidInput, "invalid turn number; expected positive integer")
		}
		return "turn", sid, n, n, nil
	}
}

func parsePositiveIntStrict(s string) (int, error) {
	if s == "" || len(s) > 9 {
		return 0, errors.New("invalid int")
	}
	v := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, errors.New("non-digit")
		}
		v = v*10 + int(c-'0')
	}
	if v <= 0 {
		return 0, errors.New("must be > 0")
	}
	return v, nil
}

// recallSessionDrill executes P2.6 drill-down directly inside bio_recall's ID parameter.
func (s *Service) recallSessionDrill(h *store.Home, cfg ConfigV3, query RecallOptions) (RecallPage, error) {
	if query.PeerScope != nil && (!query.PeerScope.SessionsAllowed() || query.PeerScope.IsRestricted()) {
		return RecallPage{}, fail(ErrPeerScopeDenied, "peer scope forbids session drill-down")
	}
	if hasPurgeInProgressMarker(h) {
		return RecallPage{}, fail(ErrPurgeIncomplete, "unfinished purge in progress; complete purge recovery before reading")
	}
	mode, sid, fromTurn, toTurn, err := ParseSessionDrillID(query.ID)
	if err != nil {
		return RecallPage{}, err
	}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return RecallPage{}, err
	}
	redactFn := func(v string) string { return policy.Redact(v).Text }

	if mode == "card" {
		view, vErr := LoadEffectiveRecallCardsOnly(h, cfg, DefaultDeltaMaxBytes, policy)
		if vErr != nil {
			return RecallPage{}, vErr
		}
		docID, ok := view.BySID[sid]
		if !ok {
			if ns := view.Delta.FormatNotSearchedDelta(); ns != "" {
				return RecallPage{}, fail(ErrEntityNotFound, fmt.Sprintf("session %s not found (%s)", sid, ns))
			}
			return RecallPage{}, fail(ErrEntityNotFound, fmt.Sprintf("session %s not found", sid))
		}
		card := view.Cards[docID]
		entries, _ := LoadEntriesCataloged(h, cfg, false)
		distilled := false
		for _, e := range entries {
			if e.Erased {
				continue
			}
			for _, ref := range e.EvidenceRefs {
				if sr, ok := ParseSessionRef(ref); ok && sr.SessionID == sid {
					distilled = true
					break
				}
			}
			if distilled {
				break
			}
		}
		l1, rErr := RenderSessionCardLevel(h, cfg, card, 1, distilled, nil, s.now(), nil, redactFn)
		if rErr != nil {
			return RecallPage{}, fail(ErrSessionCorrupt, "session card failed canonical digest verification")
		}
		var b strings.Builder
		b.WriteString(l1)
		b.WriteByte('\n')
		// Owner-turn list (re-read and digest-verified from canonical JSONL; tool/paste excluded).
		seenTurns := map[int]bool{}
		badDigest := 0
		for _, loc := range card.Owner {
			txt, _, err := ReadVerifiedSpanForSID(h, cfg, sid, loc)
			if err != nil {
				badDigest++
				continue
			}
			clean := clipRunesWithEllipsis(redactFn(StripSessionPreviewPreambles(txt)), 140)
			if clean == "" {
				continue
			}
			if !seenTurns[loc.Turn] {
				seenTurns[loc.Turn] = true
				fmt.Fprintf(&b, "- session:%s#turn:%d %s\n", sid, loc.Turn, clean)
			} else {
				fmt.Fprintf(&b, "  %s\n", clean)
			}
		}
		if badDigest > 0 {
			fmt.Fprintf(&b, "WARNING withheld=bad-digest count=%d\n", badDigest)
		}
		if ns := view.Delta.FormatNotSearchedDelta(); ns != "" {
			b.WriteString(ns)
			b.WriteByte('\n')
		}
		return RecallPage{
			Entries: []RecallHit{},
			SessionDrill: &SessionDrillResult{
				Mode:       mode,
				SessionID:  sid,
				Provenance: "sessions/",
				Text:       strings.TrimRight(b.String(), "\n"),
			},
		}, nil
	}

	// L3 explicit turn or range drill-down (tool/paste spans appear ONLY here, always enveloped).
	_, _, raw, found, fErr := findSessionFile(h.SessionsRoot(), sid)
	if fErr != nil {
		return RecallPage{}, fErr
	}
	if !found {
		return RecallPage{}, fail(ErrEntityNotFound, fmt.Sprintf("session %s not found", sid))
	}
	vOpts, voErr := sessionVerifyOptsForConfigStrict(h, cfg)
	if voErr != nil {
		return RecallPage{}, voErr
	}
	parsed, pErr := ParseSessionFileWithOptions(raw, cfg.EntityID, sid, vOpts)
	if pErr != nil {
		return RecallPage{}, pErr
	}
	writeIndented := func(dst *strings.Builder, body string) {
		norm := strings.ReplaceAll(body, "\r\n", "\n")
		norm = strings.ReplaceAll(norm, "\r", "\n")
		norm = strings.ReplaceAll(norm, "\u0085", "\n")
		norm = strings.ReplaceAll(norm, "\u2028", "\n")
		norm = strings.ReplaceAll(norm, "\u2029", "\n")
		for _, ln := range strings.Split(strings.TrimRight(norm, "\n"), "\n") {
			dst.WriteString("  ")
			dst.WriteString(ln)
			dst.WriteByte('\n')
		}
	}
	var b strings.Builder
	matched := 0
	for _, t := range parsed.Turns {
		if t.TurnSeq < fromTurn || t.TurnSeq > toTurn {
			continue
		}
		if t.Erased {
			fmt.Fprintf(&b, "[session:%s#turn:%d erased]\n", sid, t.TurnSeq)
			matched++
			continue
		}
		if t.Damaged {
			fmt.Fprintf(&b, "[session:%s#turn:%d withheld:bad-digest]\n", sid, t.TurnSeq)
			matched++
			continue
		}
		rt := redactTurnForRead(t, policy)
		header := fmt.Sprintf("[session:%s#turn:%d role=%s ts=%s]", sid, rt.TurnSeq, rt.Role, rt.Timestamp)
		if rt.Title != "" {
			cleanTitle := strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ", "\u0085", " ", "\u2028", " ", "\u2029", " ").Replace(rt.Title)
			header += " " + strings.TrimSpace(cleanTitle)
		}
		b.WriteString(header)
		b.WriteByte('\n')
		// Lock 3 P2-3 (conditional P1): render structured content_parts (tool_use/tool_result/paste)
		// when present so non-text parts are never omitted at L3.
		renderedParts := false
		if rt.ContentObj != nil {
			if parts, ok := rt.ContentObj["content_parts"].([]any); ok && len(parts) > 0 {
				for _, p := range parts {
					kind, txt, _ := partKindAndText(p)
					if txt != "" {
						renderedParts = true
						if kind != "" && kind != "text" && kind != "input_text" && kind != "output_text" {
							writeIndented(&b, fmt.Sprintf("[%s] %s", kind, redactFn(txt)))
						} else {
							writeIndented(&b, redactFn(txt))
						}
						continue
					}
					if rawPart, mErr := json.Marshal(p); mErr == nil {
						renderedParts = true
						writeIndented(&b, redactFn(string(rawPart)))
					}
				}
			}
		}
		if !renderedParts && strings.TrimSpace(rt.Content) != "" {
			writeIndented(&b, rt.Content)
		}
		matched++
	}
	if matched == 0 {
		return RecallPage{}, fail(ErrEntityNotFound, fmt.Sprintf("session %s turns %d..%d not found", sid, fromTurn, toTurn))
	}
	return RecallPage{
		Entries: []RecallHit{},
		SessionDrill: &SessionDrillResult{
			Mode:       mode,
			SessionID:  sid,
			FromTurn:   fromTurn,
			ToTurn:     toTurn,
			Provenance: "sessions/",
			Text:       strings.TrimRight(b.String(), "\n"),
		},
	}, nil
}
