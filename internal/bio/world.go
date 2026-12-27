package bio

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/tynvik/sula-bio/internal/store"
)

// WorldOptions filters, paginates, and budgets the folded entity world-state view.
type WorldOptions struct {
	Topic                  string     `json:"topic,omitempty"`
	Subject                string     `json:"subject,omitempty"`
	SubjectPrefix          string     `json:"subject_prefix,omitempty"`
	Layer                  string     `json:"layer,omitempty"` // "" | "all" | "state" | "grain"
	Scope                  string     `json:"scope,omitempty"`
	Model                  string     `json:"model,omitempty"`
	Role                   string     `json:"role,omitempty"`
	DueWithin              *int       `json:"due_within,omitempty"`
	DueBefore              string     `json:"due_before,omitempty"`
	DueOnly                bool       `json:"due_only,omitempty"`
	Cursor                 string     `json:"cursor,omitempty"`
	BudgetBytes            int        `json:"budget_bytes,omitempty"`
	StateLimit             int        `json:"-"` // optional caller cap for state claims window (e.g. bio_world json limit)
	PeerScope              *PeerScope `json:"-"`
	AllowSessionCacheWrite bool       `json:"-"` // opt-in for non-peer full-world session catalog warming; strictly false for peers
}

// WorldEntityError surfaces an explicit per-entity read/fold failure in multi-entity
// world aggregation (never silently dropped).
type WorldEntityError struct {
	Handle   string `json:"handle"`
	EntityID string `json:"entity_id,omitempty"`
	Code     string `json:"code"`
	Message  string `json:"message"`
}

// WorldEntityEntry pairs one entity's routing metadata with its independently folded snapshot.
type WorldEntityEntry struct {
	Handle    string        `json:"handle"`
	EntityID  string        `json:"entity_id"`
	RoleKind  string        `json:"role_kind"`
	Truncated bool          `json:"truncated,omitempty"`
	Snapshot  WorldSnapshot `json:"snapshot"`
}

// WorldMultiSnapshot aggregates independently folded world snapshots across @peers or *.
type WorldMultiSnapshot struct {
	Selector         string             `json:"selector"`
	ScannedEntities  int                `json:"scanned_entities"`
	MatchedEntities  int                `json:"matched_entities"`
	ReturnedEntities int                `json:"returned_entities"`
	DueTotal         int                `json:"due_total"`
	ContestedTotal   int                `json:"contested_total"`
	Entities         []WorldEntityEntry `json:"entities"`
	Errors           []WorldEntityError `json:"errors,omitempty"`
	Incomplete       bool               `json:"incomplete"`
	Truncated        bool               `json:"truncated"`
	SnapshotDrift    bool               `json:"snapshot_drift,omitempty"`
	NextCursor       string             `json:"next_cursor,omitempty"`
	Text             string             `json:"text,omitempty"`
}

// WorldClaim represents one currently active (non-superseded) folded claim.
type WorldClaim struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`
	TemporalLaw  string   `json:"temporal_law,omitempty"`
	Topic        string   `json:"topic"`
	SubjectKey   string   `json:"subject_key,omitempty"`
	Title        string   `json:"title"`
	Summary      string   `json:"summary"`
	SourceType   string   `json:"source_type"`
	Provenance   string   `json:"provenance,omitempty"`
	EventTime    string   `json:"event_time,omitempty"`
	RecordedAt   string   `json:"recorded_at"`
	ReviewAt     string   `json:"review_at,omitempty"`
	ActorRole    string   `json:"actor_role,omitempty"`
	Model        string   `json:"model,omitempty"`
	Harness      string   `json:"harness,omitempty"`
	Machine      string   `json:"machine,omitempty"`
	Scope        string   `json:"scope,omitempty"`
	Concepts     []string `json:"concepts,omitempty"`
	Revisions    int      `json:"revisions"`
	Contested    bool     `json:"contested,omitempty"`
	Conflicts    []string `json:"conflicts,omitempty"`
	Anchors      []string `json:"anchors,omitempty"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
}

// WorldTopicState groups currently active claims under one topic.
type WorldTopicState struct {
	Topic      string       `json:"topic"`
	Claims     []WorldClaim `json:"claims"`
	TotalCount int          `json:"total_count"`
}

// WorldConflict describes an unresolved structural conflict among active entries.
type WorldConflict struct {
	Reason            string   `json:"reason,omitempty"`
	Key               string   `json:"key,omitempty"`
	EntryA            string   `json:"entry_a"`
	TitleA            string   `json:"title_a"`
	EntryB            string   `json:"entry_b,omitempty"`
	TitleB            string   `json:"title_b,omitempty"`
	Entries           []string `json:"entries,omitempty"`
	Topic             string   `json:"topic,omitempty"`
	Subject           string   `json:"subject_key,omitempty"`
	CounterpartHidden bool     `json:"counterpart_hidden,omitempty"`
}

// ContestedLawAlert highlights a standing law with >=2 frontier variants under OR-Set Add-Wins.
type ContestedLawAlert struct {
	LawID     string   `json:"law_id"`
	Variants  int      `json:"variants"`
	ExpectRev string   `json:"expect_rev"`
	Texts     []string `json:"texts"`
}

// AnchorCount pairs a high-signal anchor with its active reference count.
type AnchorCount struct {
	Anchor string `json:"anchor"`
	Count  int    `json:"count"`
}

// WorldFocus highlights hot anchors and recent session activity.
type WorldFocus struct {
	HotAnchors     []AnchorCount    `json:"hot_anchors"`
	RecentSessions []SessionSummary `json:"recent_sessions,omitempty"`
}

// WorldSnapshot is the folded "current world" of one entity.
type WorldSnapshot struct {
	EntityID          string                   `json:"entity_id"`
	DisplayName       string                   `json:"display_name"`
	EntityKind        string                   `json:"entity_kind"`
	FoldRev           int                      `json:"fold_rev"`
	IndexVersion      string                   `json:"index_version"`
	IndexRebuilt      bool                     `json:"index_rebuilt,omitempty"`
	CatalogHit        bool                     `json:"catalog_hit,omitempty"`
	LedgerHead        string                   `json:"ledger_head"`
	LawsHead          string                   `json:"laws_head"`
	LawsByScope       map[string][]StandingLaw `json:"laws_by_scope"`
	ContestedLaws     []ContestedLawAlert      `json:"contested_laws,omitempty"`
	Topics            []WorldTopicState        `json:"topics"`
	Grain             []WorldClaim             `json:"grain,omitempty"`
	DueReviews        []DueReview              `json:"due_reviews,omitempty"`
	Contested         []WorldConflict          `json:"contested"`
	Focus             WorldFocus               `json:"focus"`
	Cursors           map[string]string        `json:"cursors,omitempty"`
	Truncated         map[string]int           `json:"truncated,omitempty"`
	Warnings          []string                 `json:"warnings,omitempty"`
	TotalActive       int                      `json:"total_active"`
	TotalFolded       int                      `json:"total_folded"`
	OmittedPartitions []string                 `json:"omitted_partitions,omitempty"`
	GitBanner         string                   `json:"git_banner,omitempty"`
	IdentityBanner    string                   `json:"identity_banner,omitempty"`
	Text              string                   `json:"text,omitempty"`
	GrainOffset       int                      `json:"-"`
	TotalGrain        int                      `json:"-"`
	StateOffset       int                      `json:"-"`
	TotalState        int                      `json:"-"`
}

// WorldSectionCursor represents a single-entity wc1: pagination cursor.
type WorldSectionCursor struct {
	Section string `json:"s"`
	Offset  int    `json:"o"`
	Head    string `json:"h,omitempty"`
}

// ValidWorldSection reports whether section is one of the 6 normative world sections.
func ValidWorldSection(section string) bool {
	switch section {
	case "contested", "laws", "due_reviews", "focus", "state", "grain":
		return true
	default:
		return false
	}
}

// EncodeWorldCursor encodes a wc1: single-entity section cursor bound to ledger head.
func EncodeWorldCursor(section string, offset int, head string) string {
	shortHead := head
	if len(shortHead) > 12 {
		shortHead = shortHead[:12]
	}
	raw, _ := json.Marshal(WorldSectionCursor{Section: section, Offset: offset, Head: shortHead})
	return "wc1:" + base64.RawURLEncoding.EncodeToString(raw)
}

func isWorldCursorHexHead(h string) bool {
	if len(h) < 12 {
		return false
	}
	for i := 0; i < len(h); i++ {
		if hexNibble(h[i]) < 0 {
			return false
		}
	}
	return true
}

func isDueOnlyCursorSection(section string) bool {
	return section == "due_reviews" || section == "contested"
}

// DecodeWorldCursor parses and validates a wc1: single-entity section cursor.
func DecodeWorldCursor(tok string) (WorldSectionCursor, bool) {
	b64, ok := strings.CutPrefix(strings.TrimSpace(tok), "wc1:")
	if !ok || b64 == "" {
		return WorldSectionCursor{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return WorldSectionCursor{}, false
	}
	var c WorldSectionCursor
	if err := json.Unmarshal(raw, &c); err != nil || !ValidWorldSection(c.Section) || c.Offset < 0 {
		return WorldSectionCursor{}, false
	}
	if c.Head != "" && !isWorldCursorHexHead(c.Head) {
		return WorldSectionCursor{}, false
	}
	return c, true
}

func encodeWorldCursor(section string, offset int, head string) string {
	return EncodeWorldCursor(section, offset, head)
}

func decodeWorldCursor(tok string) (WorldSectionCursor, bool) {
	return DecodeWorldCursor(tok)
}

func fastCompareEntriesEvent(a, b EntryV4) int {
	at, bt := a.EventTime.Time, b.EventTime.Time
	au := a.EventTime.Precision == "unknown" || at == ""
	bu := b.EventTime.Precision == "unknown" || bt == ""
	if au != bu {
		if au {
			return 1
		}
		return -1
	}
	if au && bu {
		return CompareEntries(a, b, "event")
	}
	// Fast path: standard 20-byte RFC3339 UTC timestamps compare lexicographically with zero allocations.
	if len(at) == 20 && len(bt) == 20 && at[19] == 'Z' && bt[19] == 'Z' {
		if n := strings.Compare(bt, at); n != 0 {
			return n
		}
		return strings.Compare(a.ID, b.ID)
	}
	return CompareEntries(a, b, "event")
}

func worldKindRank(kind string) int {
	switch kind {
	case "boundary":
		return 0
	case "decision":
		return 1
	case "incident":
		return 2
	case "correction", "resolution":
		return 3
	case "fact":
		return 4
	case "event":
		return 5
	default:
		return 6
	}
}

func countRevisions(id string, byID map[string]EntryV4) int {
	visited := map[string]bool{id: true}
	queue := []string{id}
	for len(queue) > 0 && len(visited) < 256 {
		cur := queue[0]
		queue = queue[1:]
		e, ok := byID[cur]
		if !ok {
			continue
		}
		for _, parent := range e.Parents() {
			if parent != "" && !visited[parent] {
				visited[parent] = true
				queue = append(queue, parent)
			}
		}
	}
	return len(visited)
}

func firstSummaryLine(body string) string {
	for line := range strings.SplitSeq(body, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "```") || strings.HasPrefix(t, "[inferred") {
			continue
		}
		return LimitUTF8(collapseWhitespace(t), 180)
	}
	return LimitUTF8(collapseWhitespace(body), 180)
}

// ValidateWorldOptions validates filtering, due-window, cursor format, and budget parameters
// for both single-entity and multi-entity world queries.
func ValidateWorldOptions(opts WorldOptions) error {
	if opts.Topic != "" && !IsTopic(opts.Topic) {
		return fail(ErrInvalidRequest, "invalid topic filter")
	}
	if opts.BudgetBytes < 0 || opts.BudgetBytes > 1<<20 {
		return fail(ErrBudget, "invalid world budget_bytes")
	}
	if err := validateLayerOption(opts.Layer); err != nil {
		return err
	}
	if err := validateScopeOption(opts.Scope); err != nil {
		return err
	}
	if err := validateRoleOption(opts.Role); err != nil {
		return err
	}
	if tok := strings.TrimSpace(opts.Cursor); tok != "" {
		if strings.HasPrefix(tok, "wc1:") {
			cur, ok := DecodeWorldCursor(tok)
			if !ok {
				return fail(ErrCursorMismatch, "invalid single-entity world cursor")
			}
			if opts.DueOnly && !isDueOnlyCursorSection(cur.Section) {
				return fail(ErrCursorMismatch, fmt.Sprintf("world cursor section %q is not available in due_only mode", cur.Section))
			}
		} else if !strings.HasPrefix(tok, "wmc1:") {
			return fail(ErrCursorMismatch, "invalid world cursor")
		}
	}
	return ValidateDueWindow(opts.DueWithin, opts.DueBefore)
}

// World folds all entries (via SBEC01 incremental catalog), standing laws DAG,
// and recent sessions into the entity's current state with strict priority-waterfall
// budgeting (Contested -> Standing Laws -> Due Reviews -> Active Focus -> Active State -> Grain).
// When allowWriteCache is false, it performs zero disk writes.
func (s *Service) World(h *store.Home, cfg Config, opts WorldOptions, allowWriteCache bool) (WorldSnapshot, error) {
	snap, _, _, err := s.WorldWithEntries(h, cfg, opts, allowWriteCache)
	return snap, err
}

// WorldWithEntries loads the ledger once via LoadLedger, optionally persists the
// SBEC01 catalog when allowWriteCache is true, and returns the folded WorldSnapshot
// alongside the loaded entries and law ledger for downstream Spotlighting.
func (s *Service) WorldWithEntries(h *store.Home, cfg Config, opts WorldOptions, allowWriteCache bool) (WorldSnapshot, []EntryV4, LawLedger, error) {
	if err := ValidateWorldOptions(opts); err != nil {
		return WorldSnapshot{}, nil, LawLedger{}, err
	}
	led, err := LoadLedger(context.Background(), h, cfg)
	if err != nil {
		return WorldSnapshot{}, nil, LawLedger{}, err
	}
	if allowWriteCache {
		_ = led.PersistCatalog(h)
	}
	opts.AllowSessionCacheWrite = allowWriteCache
	return s.WorldFromLedger(context.Background(), h, cfg, led, opts)
}

// WorldFromLedger folds the entity's current world view from an already-loaded
// read-only LoadedLedger snapshot without re-reading the SBEC01 entry catalog.
func (s *Service) WorldFromLedger(ctx context.Context, h *store.Home, cfg Config, led *LoadedLedger, opts WorldOptions) (WorldSnapshot, []EntryV4, LawLedger, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return WorldSnapshot{}, nil, LawLedger{}, err
	}
	if err := ValidateWorldOptions(opts); err != nil {
		return WorldSnapshot{}, nil, LawLedger{}, err
	}
	if led == nil {
		return WorldSnapshot{}, nil, LawLedger{}, fail(ErrInvalidRequest, "loaded ledger is required")
	}
	// INV-1.1d: reject any LoadedLedger/Config entity mismatch.
	if led.EntityID() != cfg.EntityID {
		return WorldSnapshot{}, nil, LawLedger{}, fail(ErrEntityChanged, "loaded ledger entity_id does not match config")
	}
	var parsedCur WorldSectionCursor
	hasCur := false
	if tok := strings.TrimSpace(opts.Cursor); tok != "" {
		var ok bool
		parsedCur, ok = DecodeWorldCursor(tok)
		if !ok {
			return WorldSnapshot{}, nil, LawLedger{}, fail(ErrCursorMismatch, "invalid single-entity world cursor")
		}
		if opts.DueOnly && !isDueOnlyCursorSection(parsedCur.Section) {
			return WorldSnapshot{}, nil, LawLedger{}, fail(ErrCursorMismatch, fmt.Sprintf("world cursor section %q is not available in due_only mode", parsedCur.Section))
		}
		hasCur = true
	}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return WorldSnapshot{}, nil, LawLedger{}, err
	}
	entries := led.Entries()
	catHit := led.CatalogHit()
	laws, err := ReadLawsTolerant(h, cfg)
	if err != nil && laws.Head == "" {
		return WorldSnapshot{}, nil, LawLedger{}, err
	}

	fold := led.Fold()
	ledgerHead := LedgerHead(entries)
	if hasCur && parsedCur.Head != "" && !strings.HasPrefix(ledgerHead, parsedCur.Head) {
		return WorldSnapshot{}, nil, LawLedger{}, fail(ErrCursorMismatch, "ledger changed since world cursor was issued")
	}
	hasCtrl := len(cfg.ActiveControllers()) > 0
	amend := ApplyAmendmentsWithGovernance(fold.Canonical, hasCtrl)
	scoped := ScopeFold(fold, amend, opts.PeerScope)
	byID := scoped.byID

	var warnings []string
	if opts.PeerScope == nil {
		warnings = append(warnings, fold.Warnings...)
	}
	warnings = append(warnings, laws.Warnings...)
	for _, e := range entries {
		if opts.PeerScope != nil && !opts.PeerScope.AllowsEntry(e, EffectiveSubjectKey(e, amend)) {
			continue
		}
		if len(e.InvisibleTags) > 0 {
			warnings = append(warnings, WarnInvisibleUnicode)
			break
		}
	}
	warnings = unique(warnings)

	// Fold standing laws by scope (skipped in DueOnly) and collect contested law alerts.
	lawsByScope := map[string][]StandingLaw{}
	if !opts.DueOnly {
		for _, r := range laws.Rules {
			sc := r.Scope
			if sc == "" {
				sc = "core"
			}
			if opts.PeerScope != nil && !opts.PeerScope.AllowsLawScope(sc) {
				continue
			}
			if opts.Topic != "" && sc != "core" && sc != opts.Topic {
				continue
			}
			red := r
			red.Scope = sc
			red.Text, _ = NormalizeInvisibleUnicode(policy.Redact(r.Text).Text)
			lawsByScope[sc] = append(lawsByScope[sc], red)
		}
	}
	var contestedLaws []ContestedLawAlert
	if opts.SubjectPrefix == "" && opts.Subject == "" && opts.Layer != "grain" && opts.Model == "" && opts.Role == "" &&
		(opts.PeerScope == nil || len(opts.PeerScope.AllowSubjectPrefixes) == 0) {
		for _, lid := range sortedMapKeys(laws.Laws) {
			el := laws.Laws[lid]
			if el.Status != "contested" {
				continue
			}
			lawScope := "core"
			if len(el.Variants) > 0 && el.Variants[0].Scope != "" {
				lawScope = el.Variants[0].Scope
			}
			if opts.PeerScope != nil && !opts.PeerScope.AllowsLawScope(lawScope) {
				continue
			}
			if opts.Topic != "" && lawScope != "core" && lawScope != opts.Topic {
				continue
			}
			redTexts := make([]string, len(el.Texts))
			for i, t := range el.Texts {
				redTexts[i], _ = NormalizeInvisibleUnicode(policy.Redact(t).Text)
			}
			contestedLaws = append(contestedLaws, ContestedLawAlert{
				LawID:     lid,
				Variants:  len(el.Texts),
				ExpectRev: el.ExpectRev,
				Texts:     redTexts,
			})
		}
	}

	entryMatchesFilters := func(e EntryV4) bool {
		if e.Kind == "observation" || e.Kind == "amend" {
			return false
		}
		effKey := EffectiveSubjectKey(e, amend)
		if opts.PeerScope != nil && !opts.PeerScope.AllowsEntry(e, effKey) {
			return false
		}
		if opts.Topic != "" && e.Topic != opts.Topic {
			return false
		}
		law := e.EffectiveTemporalLaw()
		if !matchesLayerFilter(law, opts.Layer) {
			return false
		}
		if !matchesScopeFilter(e.Scope, opts.Scope) || !matchesModelFilter(e.Model, opts.Model) || !matchesRoleFilter(e.ActorRole, opts.Role) {
			return false
		}
		if opts.SubjectPrefix != "" && !matchesEntrySubjectPrefixWithAmend(e, amend, opts.SubjectPrefix) {
			return false
		}
		if opts.Subject != "" && !matchesSubjectFilter(effKey, e, opts.Subject) {
			return false
		}
		return true
	}

	// Build active conflict groups from ScopeFold (post-fold PeerScope filtering, R3+R4),
	// applying the remaining view filter set (layer/scope/model/role/topic/subject).
	conflictMap := map[string][]string{}
	var contested []WorldConflict
	for _, grp := range scoped.ConflictGroups() {
		activeIDs := make([]string, 0, len(grp.VisibleEntryIDs))
		for _, id := range grp.VisibleEntryIDs {
			e, ok := byID[id]
			if !ok {
				continue
			}
			if !entryMatchesFilters(e) {
				continue
			}
			activeIDs = append(activeIDs, id)
		}
		if len(activeIDs) == 0 {
			continue
		}
		ea := byID[activeIDs[0]]
		var eb EntryV4
		if len(activeIDs) > 1 {
			eb = byID[activeIDs[1]]
		}
		subj := EffectiveSubjectKey(ea, amend)
		if subj == "" {
			subj = EffectiveSubjectKey(eb, amend)
		}
		titleA, _ := NormalizeInvisibleUnicode(policy.Redact(ea.Title).Text)
		titleB, _ := NormalizeInvisibleUnicode(policy.Redact(eb.Title).Text)
		redSubj, _ := NormalizeInvisibleUnicode(policy.Redact(subj).Text)
		redKey, _ := NormalizeInvisibleUnicode(policy.Redact(grp.Key).Text)
		contested = append(contested, WorldConflict{
			Reason:            string(grp.Reason),
			Key:               redKey,
			EntryA:            ea.ID,
			TitleA:            titleA,
			EntryB:            eb.ID,
			TitleB:            titleB,
			Entries:           activeIDs,
			Topic:             ea.Topic,
			Subject:           redSubj,
			CounterpartHidden: grp.CounterpartHidden,
		})
		for _, a := range activeIDs {
			for _, b := range activeIDs {
				if a != b {
					conflictMap[a] = append(conflictMap[a], b)
				}
			}
		}
	}
	slices.SortFunc(contested, func(a, b WorldConflict) int {
		if n := strings.Compare(a.Topic, b.Topic); n != 0 {
			return n
		}
		if n := strings.Compare(a.EntryA, b.EntryA); n != 0 {
			return n
		}
		return strings.Compare(a.Reason, b.Reason)
	})

	// Resolve due reviews via the unified strict shadow-folding collector (shared by both paths).
	dueReviews := CollectEntityDueReviews(fold.Canonical, fold, cfg, s.now(), DueReviewOptions{
		Scope:          opts.Scope,
		Topic:          opts.Topic,
		Layer:          opts.Layer,
		Model:          opts.Model,
		Role:           opts.Role,
		Subject:        opts.Subject,
		SubjectPrefix:  opts.SubjectPrefix,
		DueWithin:      opts.DueWithin,
		DueBefore:      opts.DueBefore,
		Amend:          amend,
		ContestedSet:   fold.ContestedSet,
		HasControllers: hasCtrl,
		PeerScope:      opts.PeerScope,
	}, policy)

	// Content-filter predicate (excludes opts.DueOnly so TotalFolded/TotalActive match
	// full-world projections identically under K5).
	hasContentFilter := opts.Topic != "" || opts.Subject != "" || opts.SubjectPrefix != "" || opts.Layer != "" || opts.Scope != "" || opts.Model != "" || opts.Role != "" || (opts.PeerScope != nil && opts.PeerScope.IsRestricted())
	totalActive := 0
	totalFolded := 0
	if !hasContentFilter {
		totalFolded = len(fold.Superseded)
	} else {
		for _, id := range fold.Superseded {
			if e, ok := byID[id]; ok && entryMatchesFilters(e) {
				totalFolded++
			}
		}
	}

	idBanner := ""
	if cfg.IdentityCopied {
		idBanner = "⚠ E_IDENTITY_COPIED: " + cfg.IdentityCopiedWarning
	}

	// DueOnly fast path: skip Topics/Grain/HotAnchors/RecentSessions construction completely.
	if opts.DueOnly {
		for _, e := range fold.ActiveEntries {
			if entryMatchesFilters(e) {
				totalActive++
			}
		}
		snap := WorldSnapshot{
			EntityID:          cfg.EntityID,
			DisplayName:       policy.Redact(cfg.DisplayName).Text,
			EntityKind:        cfg.EntityKind,
			FoldRev:           FoldRev,
			IndexVersion:      "SBEC01",
			IndexRebuilt:      !catHit,
			CatalogHit:        catHit,
			LedgerHead:        ledgerHead,
			LawsHead:          laws.Head,
			LawsByScope:       lawsByScope,
			ContestedLaws:     contestedLaws,
			Topics:            []WorldTopicState{},
			DueReviews:        dueReviews,
			Contested:         contested,
			Focus:             WorldFocus{},
			Warnings:          warnings,
			TotalActive:       totalActive,
			TotalFolded:       totalFolded,
			OmittedPartitions: []string{"laws", "topics", "grain", "focus"},
			GitBanner:         h.GitState().Banner(),
			IdentityBanner:    idBanner,
		}
		snap.Text, snap.Cursors, snap.Truncated = renderWorldWaterfall(snap, opts.BudgetBytes, opts.Cursor)
		return snap, entries, laws, nil
	}

	// Fold active non-observation state & grain entries + count hot anchors directly in O(N).
	// Lazy redaction: keep raw active state entries grouped by topic and redact/materialize
	// strictly the active cursor/budget window (matching grain's O(window) redaction bound).
	byTopicRaw := map[string][]EntryV4{}
	var grainRaw []EntryV4
	anchorCounts := map[string]int{}
	uniqueSubjectCount := map[string]int{}
	hasFilter := hasContentFilter
	smallActive := len(fold.ActiveEntries) <= 1500
	totalState := 0

	for _, e := range fold.ActiveEntries {
		law := e.EffectiveTemporalLaw()
		effKey := EffectiveSubjectKey(e, amend)
		if law == "state" && !fold.ContestedSet[e.ID] && effKey != "" {
			uniqueSubjectCount[effKey]++
		}
		if !entryMatchesFilters(e) {
			continue
		}
		// Lightweight high-signal anchor/concept extraction (fast even at 30,000+ active entries).
		for _, c := range e.Concepts {
			anchorCounts["concept:"+c]++
		}
		for _, a := range e.Anchors {
			anchorCounts[a]++
		}
		if effKey != "" {
			anchorCounts["subject:"+effKey]++
		}
		if smallActive {
			for _, a := range ExtractEntryAnchors(e) {
				if isHighSignalAnchor(a) {
					anchorCounts[a]++
				}
			}
		}

		totalActive++
		if law == "grain" {
			grainRaw = append(grainRaw, e)
			continue
		}
		t := e.Topic
		if t == "" {
			t = "unsorted"
		}
		byTopicRaw[t] = append(byTopicRaw[t], e)
		totalState++
	}

	redactSlice := func(items []string) []string {
		if len(items) == 0 {
			return items
		}
		out := make([]string, len(items))
		for i, v := range items {
			out[i], _ = NormalizeInvisibleUnicode(policy.Redact(v).Text)
		}
		return out
	}

	buildSigAnchors := func(e EntryV4) []string {
		var sigAnchors []string
		for _, c := range e.Concepts {
			if len(sigAnchors) < 6 {
				sigAnchors = append(sigAnchors, "concept:"+c)
			}
		}
		for _, a := range e.Anchors {
			if len(sigAnchors) < 6 {
				sigAnchors = append(sigAnchors, a)
			}
		}
		if smallActive {
			for _, a := range ExtractEntryAnchors(e) {
				if isHighSignalAnchor(a) {
					if len(sigAnchors) < 6 && !slices.Contains(sigAnchors, a) {
						sigAnchors = append(sigAnchors, a)
					}
				}
			}
		}
		return redactSlice(sigAnchors)
	}

	// Order topics identically by (-total_count, topic), then sort & redact ONLY the
	// active cursor/budget window of state claims (never O(N) regex over 30k hidden items).
	type rawTopicBucket struct {
		topic   string
		entries []EntryV4
	}
	topicBuckets := make([]rawTopicBucket, 0, len(byTopicRaw))
	for t, list := range byTopicRaw {
		topicBuckets = append(topicBuckets, rawTopicBucket{topic: t, entries: list})
	}
	slices.SortFunc(topicBuckets, func(a, b rawTopicBucket) int {
		if len(a.entries) != len(b.entries) {
			return len(b.entries) - len(a.entries)
		}
		return strings.Compare(a.topic, b.topic)
	})

	stateStart := 0
	if hasCur && parsedCur.Section == "state" && parsedCur.Offset > 0 {
		stateStart = min(parsedCur.Offset, totalState)
	}
	effBudget := opts.BudgetBytes
	if effBudget <= 0 {
		effBudget = 4096
	}
	stateWindow := max(200, effBudget/24+64)
	if opts.StateLimit > 0 {
		stateWindow = max(opts.StateLimit, 200)
	}
	stateWindowEnd := min(totalState, stateStart+stateWindow)

	topics := make([]WorldTopicState, 0, len(topicBuckets))
	stateCursorPos := 0
	for _, tb := range topicBuckets {
		bucketStart := stateCursorPos
		bucketEnd := bucketStart + len(tb.entries)
		stateCursorPos = bucketEnd

		winLo := max(0, stateStart-bucketStart)
		winHi := min(len(tb.entries), stateWindowEnd-bucketStart)
		if winLo >= winHi {
			continue
		}

		slices.SortFunc(tb.entries, func(a, b EntryV4) int {
			aKey := EffectiveSubjectKey(a, amend)
			bKey := EffectiveSubjectKey(b, amend)
			aSlotted := aKey != "" && uniqueSubjectCount[aKey] == 1 && !fold.ContestedSet[a.ID]
			bSlotted := bKey != "" && uniqueSubjectCount[bKey] == 1 && !fold.ContestedSet[b.ID]
			if aSlotted != bSlotted {
				if aSlotted {
					return -1
				}
				return 1
			}
			ra, rb := worldKindRank(a.Kind), worldKindRank(b.Kind)
			if ra != rb {
				return ra - rb
			}
			return fastCompareEntriesEvent(a, b)
		})

		claims := make([]WorldClaim, 0, winHi-winLo)
		for i := winLo; i < winHi; i++ {
			e := tb.entries[i]
			effKey := EffectiveSubjectKey(e, amend)
			title, _ := NormalizeInvisibleUnicode(policy.Redact(e.Title).Text)
			summary, _ := NormalizeInvisibleUnicode(policy.Redact(firstSummaryLine(e.Body)).Text)
			redKey, _ := NormalizeInvisibleUnicode(policy.Redact(effKey).Text)
			confs := unique(conflictMap[e.ID])
			claims = append(claims, WorldClaim{
				ID:           e.ID,
				Kind:         e.Kind,
				TemporalLaw:  e.EffectiveTemporalLaw(),
				Topic:        e.Topic,
				SubjectKey:   redKey,
				Title:        title,
				Summary:      summary,
				SourceType:   e.SourceType,
				Provenance:   e.Provenance,
				EventTime:    e.EventTime.Time,
				RecordedAt:   e.RecordedAt,
				ReviewAt:     e.ReviewAt,
				ActorRole:    policy.Redact(e.ActorRole).Text,
				Model:        policy.Redact(e.Model).Text,
				Harness:      policy.Redact(e.Harness).Text,
				Scope:        e.Scope,
				Concepts:     redactSlice(e.Concepts),
				Revisions:    scoped.VisibleRevisions(e.ID),
				Contested:    fold.ContestedSet[e.ID],
				Conflicts:    confs,
				Anchors:      buildSigAnchors(e),
				EvidenceRefs: scoped.FilterEvidenceRefs(e.EvidenceRefs),
			})
		}
		topics = append(topics, WorldTopicState{
			Topic:      tb.topic,
			Claims:     claims,
			TotalCount: len(tb.entries),
		})
	}

	// Sort raw grain entries in O(N log N) using fast UTC string comparison (zero time.Parse for RFC3339 Z)
	// and materialize/redact strictly the active cursor window (up to 200 items, zero blank placeholders).
	slices.SortFunc(grainRaw, func(a, b EntryV4) int {
		aEthos := a.Kind == "ethos"
		bEthos := b.Kind == "ethos"
		if aEthos != bEthos {
			if aEthos {
				return -1
			}
			return 1
		}
		return fastCompareEntriesEvent(a, b)
	})
	grainStart := 0
	if hasCur && parsedCur.Section == "grain" && parsedCur.Offset > 0 {
		grainStart = min(parsedCur.Offset, len(grainRaw))
	}
	grainWindow := 200
	if opts.StateLimit > 0 {
		grainWindow = max(opts.StateLimit, 200)
	}
	grainWindowEnd := min(len(grainRaw), grainStart+grainWindow)
	grainClaims := make([]WorldClaim, 0, grainWindowEnd-grainStart)
	for i := grainStart; i < grainWindowEnd; i++ {
		e := grainRaw[i]
		title, _ := NormalizeInvisibleUnicode(policy.Redact(e.Title).Text)
		summary, _ := NormalizeInvisibleUnicode(policy.Redact(firstSummaryLine(e.Body)).Text)
		redKey, _ := NormalizeInvisibleUnicode(policy.Redact(EffectiveSubjectKey(e, amend)).Text)
		grainClaims = append(grainClaims, WorldClaim{
			ID:           e.ID,
			Kind:         e.Kind,
			TemporalLaw:  "grain",
			Topic:        e.Topic,
			SubjectKey:   redKey,
			Title:        title,
			Summary:      summary,
			SourceType:   e.SourceType,
			Provenance:   e.Provenance,
			EventTime:    e.EventTime.Time,
			RecordedAt:   e.RecordedAt,
			ReviewAt:     e.ReviewAt,
			ActorRole:    policy.Redact(e.ActorRole).Text,
			Model:        policy.Redact(e.Model).Text,
			Harness:      policy.Redact(e.Harness).Text,
			Scope:        e.Scope,
			Concepts:     redactSlice(e.Concepts),
			Revisions:    1,
			Contested:    fold.ContestedSet[e.ID],
			EvidenceRefs: scoped.FilterEvidenceRefs(e.EvidenceRefs),
		})
	}

	// Recent sessions via disposable session catalog (suppressed when PeerScope forbids sessions).
	// Session cache writes only occur when caller explicitly opts in for non-peer writable ledgers.
	var recentSessions []SessionSummary
	if opts.PeerScope == nil || opts.PeerScope.SessionsAllowed() {
		if sessOverview, allSessions := ListSessionsCached(h, cfg, fold.Canonical, policy, 5, opts.AllowSessionCacheWrite); len(allSessions) > 0 {
			if !hasFilter {
				recentSessions = sessOverview.Recent
			} else {
				for _, ss := range allSessions {
					if opts.Topic != "" && ss.Topic != opts.Topic {
						continue
					}
					if !matchesScopeFilter(ss.Scope, opts.Scope) {
						continue
					}
					recentSessions = append(recentSessions, ss)
					if len(recentSessions) >= 5 {
						break
					}
				}
			}
		}
	}

	hot := make([]AnchorCount, 0, len(anchorCounts))
	for a, c := range anchorCounts {
		if c > 0 {
			hot = append(hot, AnchorCount{Anchor: a, Count: c})
		}
	}
	slices.SortFunc(hot, func(a, b AnchorCount) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		return strings.Compare(a.Anchor, b.Anchor)
	})
	if len(hot) > 10 {
		hot = hot[:10]
	}
	for i := range hot {
		hot[i].Anchor, _ = NormalizeInvisibleUnicode(policy.Redact(hot[i].Anchor).Text)
	}

	snap := WorldSnapshot{
		EntityID:      cfg.EntityID,
		DisplayName:   policy.Redact(cfg.DisplayName).Text,
		EntityKind:    cfg.EntityKind,
		FoldRev:       FoldRev,
		IndexVersion:  "SBEC01",
		IndexRebuilt:  !catHit,
		CatalogHit:    catHit,
		LedgerHead:    ledgerHead,
		LawsHead:      laws.Head,
		LawsByScope:   lawsByScope,
		ContestedLaws: contestedLaws,
		Topics:        topics,
		Grain:         grainClaims,
		DueReviews:    dueReviews,
		Contested:     contested,
		Focus: WorldFocus{
			HotAnchors:     hot,
			RecentSessions: recentSessions,
		},
		Warnings:       warnings,
		TotalActive:    totalActive,
		TotalFolded:    totalFolded,
		GitBanner:      h.GitState().Banner(),
		IdentityBanner: idBanner,
		GrainOffset:    grainStart,
		TotalGrain:     len(grainRaw),
		StateOffset:    stateStart,
		TotalState:     totalState,
	}
	snap.Text, snap.Cursors, snap.Truncated = renderWorldWaterfall(snap, opts.BudgetBytes, opts.Cursor)
	return snap, entries, laws, nil
}

func matchesSubjectFilter(subjectKey string, e EntryV4, filter string) bool {
	f := strings.ToLower(strings.TrimSpace(filter))
	if f == "" {
		return true
	}
	if strings.ToLower(subjectKey) == f || strings.Contains(strings.ToLower(subjectKey), f) {
		return true
	}
	for _, c := range e.Concepts {
		if strings.Contains(strings.ToLower(c), f) {
			return true
		}
	}
	for _, a := range ExtractEntryAnchors(e) {
		low := strings.ToLower(a)
		if low == f || strings.HasSuffix(low, ":"+f) || strings.Contains(low, f) {
			return true
		}
	}
	return false
}

// RenderWorld renders the priority-waterfalled world-state view within budget.
func RenderWorld(w WorldSnapshot, budget int) string {
	text, _, _ := renderWorldWaterfall(w, budget, "")
	return text
}

// renderWorldWaterfall allocates budget in strict descending priority order
// per SPEC-1.0 §9.3:
//
//	Contested -> Standing Laws -> Due Reviews -> Active Focus -> Active State -> Grain
//
// Unused budget cascades downward; any truncated section emits `+<N> more` and
// an opaque pagination cursor while strictly obeying total byte budget.
func renderWorldWaterfall(w WorldSnapshot, budget int, cursorTok string) (string, map[string]string, map[string]int) {
	if budget <= 0 {
		budget = 4096
	}
	cur, hasCur := decodeWorldCursor(cursorTok)

	var out strings.Builder
	writeHeader := func(line string) {
		if out.Len()+len(line) <= budget {
			out.WriteString(line)
		}
	}
	if w.GitBanner != "" {
		writeHeader(w.GitBanner + "\n")
	}
	if w.IdentityBanner != "" {
		writeHeader(w.IdentityBanner + "\n")
	}
	writeHeader(fmt.Sprintf("# World: %s (%s)\n", w.DisplayName, w.EntityKind))
	writeHeader(fmt.Sprintf("active: %d · folded: %d · contested: %d · index: %s\n",
		w.TotalActive, w.TotalFolded, len(w.Contested)+len(w.ContestedLaws), w.IndexVersion))

	cursors := map[string]string{}
	truncated := map[string]int{}

	type section struct {
		name  string
		title string
		lines []string
	}

	// 1. Contested (highest priority: contested laws + contested entry conflicts).
	var contestedLines []string
	for _, cl := range w.ContestedLaws {
		contestedLines = append(contestedLines, fmt.Sprintf("- ⚠ %s %d variants — all enforced (rev:%s)\n", cl.LawID, cl.Variants, cl.ExpectRev))
	}
	for _, cf := range w.Contested {
		idA := cf.EntryA[:min(len(cf.EntryA), 14)]
		if cf.EntryB != "" {
			idB := cf.EntryB[:min(len(cf.EntryB), 14)]
			contestedLines = append(contestedLines, fmt.Sprintf("- [%s] %s (%s) <> %s (%s)\n", cf.Reason, idA, cf.TitleA, idB, cf.TitleB))
		} else {
			contestedLines = append(contestedLines, fmt.Sprintf("- [%s] %s (%s)\n", cf.Reason, idA, cf.TitleA))
		}
	}

	// 2. Standing Laws.
	var lawLines []string
	if len(w.LawsByScope) > 0 {
		scopes := sortedMapKeys(w.LawsByScope)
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
			for _, r := range w.LawsByScope[sc] {
				if r.Contested {
					lawLines = append(lawLines, fmt.Sprintf("- ⚠ [%s] %s [law:%s]\n", sc, r.Text, r.ID))
				} else {
					lawLines = append(lawLines, fmt.Sprintf("- [%s] %s [law:%s]\n", sc, r.Text, r.ID))
				}
			}
		}
	}

	// 3. Due Reviews.
	var dueLines []string
	for _, dr := range w.DueReviews {
		state := fmt.Sprintf("in %dd", dr.DaysUntil)
		if dr.Overdue {
			state = fmt.Sprintf("OVERDUE %dd", -dr.DaysUntil)
		}
		subjTag := ""
		if dr.SubjectKey != "" {
			subjTag = " [" + dr.SubjectKey + "]"
		}
		dueLines = append(dueLines, fmt.Sprintf("- %s [%s/%s %s]%s %s (review_at: %s)\n",
			dr.ID[:min(len(dr.ID), 14)], dr.Kind, dr.Topic, state, subjTag, dr.Title, dr.ReviewAt))
	}

	// 4. Active Focus.
	var focusLines []string
	if len(w.Focus.HotAnchors) > 0 {
		parts := make([]string, 0, len(w.Focus.HotAnchors))
		for _, ha := range w.Focus.HotAnchors {
			parts = append(parts, fmt.Sprintf("%s(%d)", ha.Anchor, ha.Count))
		}
		focusLines = append(focusLines, fmt.Sprintf("anchors: %s\n", strings.Join(parts, ", ")))
	}
	for _, ss := range w.Focus.RecentSessions {
		label := ss.Title
		if label == "" {
			label = ss.Topic
		}
		if label == "" {
			label = "(untitled)"
		}
		focusLines = append(focusLines, fmt.Sprintf("- session:%s (%d turns) %s\n", ss.SessionID, ss.TurnCount, LimitUTF8(label, 64)))
	}

	// 5. Active State.
	var stateLines []string
	for _, ts := range w.Topics {
		for _, c := range ts.Claims {
			idShort := c.ID[:min(len(c.ID), 14)]
			subjTag := ""
			if c.SubjectKey != "" {
				subjTag = " [" + c.SubjectKey + "]"
			}
			revTag := ""
			if c.Revisions > 1 {
				revTag = fmt.Sprintf(" (rev:%d)", c.Revisions)
			}
			confTag := ""
			if c.Contested {
				confTag = " [CONTESTED]"
			}
			line := fmt.Sprintf("- [%s/%s] %s%s %s%s%s\n", ts.Topic, c.Kind, idShort, subjTag, c.Title, revTag, confTag)
			stateLines = append(stateLines, line)
		}
	}

	// 6. Grain.
	var grainLines []string
	for _, c := range w.Grain {
		idShort := c.ID[:min(len(c.ID), 14)]
		when := c.EventTime
		if len(when) >= 10 {
			when = when[:10]
		} else if len(c.RecordedAt) >= 10 {
			when = c.RecordedAt[:10]
		}
		grainLines = append(grainLines, fmt.Sprintf("- %s [%s/%s %s] %s\n", idShort, c.Kind, c.Topic, when, c.Title))
	}

	sections := []section{
		{name: "contested", title: "\n## Contested\n", lines: contestedLines},
		{name: "laws", title: "\n## Standing Laws\n", lines: lawLines},
		{name: "due_reviews", title: "\n## Due Reviews\n", lines: dueLines},
		{name: "focus", title: "\n## Active Focus\n", lines: focusLines},
		{name: "state", title: "\n## Active State\n", lines: stateLines},
		{name: "grain", title: "\n## Grain\n", lines: grainLines},
	}

	for _, sec := range sections {
		if len(sec.lines) == 0 {
			continue
		}
		if hasCur && cur.Section != sec.name {
			continue
		}
		baseOffset := 0
		totalLines := len(sec.lines)
		if sec.name == "grain" {
			baseOffset = w.GrainOffset
			if w.TotalGrain > totalLines+baseOffset {
				totalLines = w.TotalGrain
			} else {
				totalLines = baseOffset + len(sec.lines)
			}
		} else if sec.name == "state" {
			baseOffset = w.StateOffset
			if w.TotalState > totalLines+baseOffset {
				totalLines = w.TotalState
			} else {
				totalLines = baseOffset + len(sec.lines)
			}
		}
		start := 0
		if hasCur && cur.Section == sec.name {
			if sec.name == "grain" || sec.name == "state" {
				start = max(0, cur.Offset-baseOffset)
			} else {
				start = cur.Offset
			}
			if start >= len(sec.lines) {
				continue
			}
		}
		lines := sec.lines[start:]
		absStart := baseOffset + start
		totalRemainingFromStart := totalLines - absStart
		rem := budget - out.Len()
		if rem <= len(sec.title) {
			nextCur := encodeWorldCursor(sec.name, absStart, w.LedgerHead)
			cursors[sec.name] = nextCur
			truncated[sec.name] = totalRemainingFromStart
			continue
		}

		// Reserve room for a potential truncation trailer line "+N more (cursor: ...)\n".
		out.WriteString(sec.title)
		written := 0
		for i, line := range lines {
			remainingAfter := totalLines - (absStart + i + 1)
			var trailer string
			if remainingAfter > 0 {
				nextCur := encodeWorldCursor(sec.name, absStart+i+1, w.LedgerHead)
				trailer = fmt.Sprintf("+%d more (cursor: %s)\n", remainingAfter, nextCur)
			}
			needed := len(line) + len(trailer)
			if out.Len()+needed > budget {
				remCount := totalLines - (absStart + i)
				nextCur := encodeWorldCursor(sec.name, absStart+i, w.LedgerHead)
				tLine := fmt.Sprintf("+%d more (cursor: %s)\n", remCount, nextCur)
				if out.Len()+len(tLine) <= budget {
					out.WriteString(tLine)
				}
				cursors[sec.name] = nextCur
				truncated[sec.name] = remCount
				break
			}
			out.WriteString(line)
			written++
		}
		// If the materialized grain window ended before TotalGrain, emit the continuation cursor.
		if written == len(lines) && absStart+written < totalLines {
			remCount := totalLines - (absStart + written)
			nextCur := encodeWorldCursor(sec.name, absStart+written, w.LedgerHead)
			tLine := fmt.Sprintf("+%d more (cursor: %s)\n", remCount, nextCur)
			if out.Len()+len(tLine) <= budget {
				out.WriteString(tLine)
			}
			cursors[sec.name] = nextCur
			truncated[sec.name] = remCount
		}
	}

	if len(cursors) == 0 {
		cursors = nil
	}
	if len(truncated) == 0 {
		truncated = nil
	}
	return out.String(), cursors, truncated
}
