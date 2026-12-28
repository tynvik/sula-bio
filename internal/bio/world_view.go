package bio

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

// Atomic instrumentation counters verifying single-run invariants per entity per request.
var (
	BindVerifiedRuns atomic.Int64
	FoldRuns         atomic.Int64
	AmendApplyRuns   atomic.Int64
)

// WorldPartition names one orthogonal data partition in a multi-view world projection.
type WorldPartition string

const (
	PartDue           WorldPartition = "due"
	PartContested     WorldPartition = "contested"
	PartContestedLaws WorldPartition = "contested_laws"
	PartActive        WorldPartition = "active"
	PartGrain         WorldPartition = "grain"
	PartLaws          WorldPartition = "laws"
	PartSessions      WorldPartition = "sessions"
	PartFocus         WorldPartition = "focus"
)

const (
	MaxWorldViews         = 8
	MaxWorldViewLimit     = 200
	DefaultWorldViewLimit = 50
)

var (
	worldViewNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	allWorldParts   = []WorldPartition{
		PartDue, PartContested, PartContestedLaws, PartActive,
		PartGrain, PartLaws, PartSessions, PartFocus,
	}
)

// ValidWorldPartition reports whether p is one of the 8 valid multi-view partitions.
func ValidWorldPartition(p WorldPartition) bool {
	return slices.Contains(allWorldParts, p)
}

// WorldViewSpec defines one named projection inside a multi-view world query.
type WorldViewSpec struct {
	Name          string           `json:"name"`
	Partitions    []WorldPartition `json:"partitions"`
	Topic         string           `json:"topic,omitempty"`
	Subject       string           `json:"subject,omitempty"`
	SubjectPrefix string           `json:"subject_prefix,omitempty"`
	Layer         string           `json:"layer,omitempty"`
	Scope         string           `json:"scope,omitempty"`
	Model         string           `json:"model,omitempty"`
	Role          string           `json:"role,omitempty"`
	DueWithin     *int             `json:"due_within,omitempty"`
	DueBefore     string           `json:"due_before,omitempty"`
	Limit         int              `json:"limit,omitempty"`
}

// WorldAsOf captures the single, fixed reference instant and fixed-offset timezone
// used throughout a multi-view world request (and preserved in wmc2: cursors to
// eliminate midnight drift, R7).
type WorldAsOf struct {
	Instant  time.Time
	Zone     *time.Location
	Label    string // RFC3339 with explicit offset
	Explicit bool
}

// WorldMultiViewQuery describes a multi-view federated or single-entity world query.
type WorldMultiViewQuery struct {
	Selector    string          `json:"selector"`
	Views       []WorldViewSpec `json:"views"`
	AsOf        string          `json:"as_of,omitempty"`
	Cursor      string          `json:"cursor,omitempty"`
	BudgetBytes int             `json:"budget_bytes,omitempty"`
	DeadlineMS  int             `json:"deadline_ms,omitempty"`
	Format      string          `json:"format,omitempty"`
}

// WorldViewResult holds the projected partitions for one named view on one entity.
type WorldViewResult struct {
	Name          string                   `json:"name"`
	DueReviews    []DueReview              `json:"due_reviews,omitempty"`
	Contested     []WorldConflict          `json:"contested,omitempty"`
	ContestedLaws []ContestedLawAlert      `json:"contested_laws,omitempty"`
	Topics        []WorldTopicState        `json:"topics,omitempty"`
	Grain         []WorldClaim             `json:"grain,omitempty"`
	LawsByScope   map[string][]StandingLaw `json:"laws_by_scope,omitempty"`
	Focus         *WorldFocus              `json:"focus,omitempty"`
	TotalActive   int                      `json:"total_active"`
	TotalFolded   int                      `json:"total_folded"`
	Omitted       []WorldPartition         `json:"omitted,omitempty"`
	Truncated     bool                     `json:"truncated"`
}

// WorldFaultClass classifies non-OK entity outcomes in WorldCoverage.
type WorldFaultClass string

const (
	FaultDenied   WorldFaultClass = "denied"
	FaultTimedOut WorldFaultClass = "timed_out"
	FaultFailed   WorldFaultClass = "failed"
)

// WorldEntityFault records an explicit per-entity denial, timeout, or read failure.
type WorldEntityFault struct {
	Handle   string          `json:"handle"`
	EntityID string          `json:"entity_id,omitempty"`
	Class    WorldFaultClass `json:"class"`
	Phase    string          `json:"phase"` // queued|bind|load|fold|render|stuck_io
	Code     string          `json:"code"`
	Message  string          `json:"message"`
}

// WorldCoverage accounts for every targeted entity under the strict identity:
// Targets == OK + Denied + HiddenDropped + TimedOut + Failed,
// Complete == (Denied + TimedOut + Failed == 0).
type WorldCoverage struct {
	Targets       int                `json:"targets"`
	OK            int                `json:"ok"`
	Denied        int                `json:"denied"`
	HiddenDropped int                `json:"hidden_dropped"`
	TimedOut      int                `json:"timed_out"`
	Failed        int                `json:"failed"`
	Complete      bool               `json:"complete"`
	Faults        []WorldEntityFault `json:"faults,omitempty"`
}

// Finalize computes Complete and enforces the coverage accounting invariant.
func (c *WorldCoverage) Finalize() error {
	if c == nil {
		return fail(ErrInternal, "nil WorldCoverage")
	}
	if c.Targets < 0 || c.OK < 0 || c.Denied < 0 || c.HiddenDropped < 0 || c.TimedOut < 0 || c.Failed < 0 {
		return fail(ErrInternal, "negative WorldCoverage counter")
	}
	sum := c.OK + c.Denied + c.HiddenDropped + c.TimedOut + c.Failed
	if c.Targets != sum {
		return fail(ErrInternal, fmt.Sprintf("WorldCoverage accounting mismatch: targets=%d != sum=%d (ok=%d denied=%d hidden=%d timed_out=%d failed=%d)",
			c.Targets, sum, c.OK, c.Denied, c.HiddenDropped, c.TimedOut, c.Failed))
	}
	c.Complete = (c.Denied + c.TimedOut + c.Failed) == 0
	return nil
}

// WorldEntityViews pairs one entity's metadata with its projected named views.
type WorldEntityViews struct {
	Handle     string            `json:"handle"`
	EntityID   string            `json:"entity_id"`
	RoleKind   string            `json:"role_kind"`
	LedgerHead string            `json:"ledger_head"`
	Warnings   []string          `json:"warnings,omitempty"`
	Views      []WorldViewResult `json:"views"`
}

// WorldMultiViewSnapshot is the top-level response for multi-view world queries.
type WorldMultiViewSnapshot struct {
	AsOf          string             `json:"as_of"`
	FoldRev       int                `json:"fold_rev"`
	Coverage      WorldCoverage      `json:"coverage"`
	Entities      []WorldEntityViews `json:"entities"`
	SnapshotDrift bool               `json:"snapshot_drift,omitempty"`
	NextCursor    string             `json:"next_cursor,omitempty"`
	Text          string             `json:"text,omitempty"`
}

// ParseWorldViewArg parses CLI --view syntax:
//
//	NAME:PART[+PART...][,KEY=VALUE...]
//	KEY ∈ topic|subject|prefix|layer|scope|model|role|within|before|limit
func ParseWorldViewArg(raw string) (WorldViewSpec, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 1024 {
		return WorldViewSpec{}, fail(ErrInvalidRequest, "invalid --view specification")
	}
	name, rest, ok := strings.Cut(s, ":")
	if !ok || !worldViewNameRe.MatchString(name) {
		return WorldViewSpec{}, fail(ErrInvalidRequest, fmt.Sprintf("invalid view name %q (must match ^[a-z][a-z0-9_-]{0,31}$)", name))
	}
	partsRaw, kvRaw, _ := strings.Cut(rest, ",")
	if strings.TrimSpace(partsRaw) == "" {
		return WorldViewSpec{}, fail(ErrInvalidRequest, fmt.Sprintf("view %q requires at least one partition", name))
	}
	var parts []WorldPartition
	seenPart := map[WorldPartition]bool{}
	for pStr := range strings.SplitSeq(partsRaw, "+") {
		p := WorldPartition(strings.TrimSpace(pStr))
		if !ValidWorldPartition(p) {
			return WorldViewSpec{}, fail(ErrInvalidRequest, fmt.Sprintf("view %q: unknown partition %q", name, pStr))
		}
		if !seenPart[p] {
			seenPart[p] = true
			parts = append(parts, p)
		}
	}
	spec := WorldViewSpec{Name: name, Partitions: parts}
	if strings.TrimSpace(kvRaw) != "" {
		seenKey := map[string]bool{}
		for item := range strings.SplitSeq(kvRaw, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			k, v, hasEq := strings.Cut(item, "=")
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if !hasEq || k == "" || v == "" {
				return WorldViewSpec{}, fail(ErrInvalidRequest, fmt.Sprintf("view %q: invalid filter %q (expected key=value)", name, item))
			}
			if seenKey[k] {
				return WorldViewSpec{}, fail(ErrInvalidRequest, fmt.Sprintf("view %q: duplicate filter key %q", name, k))
			}
			seenKey[k] = true
			switch k {
			case "topic":
				spec.Topic = v
			case "subject":
				spec.Subject = v
			case "prefix":
				spec.SubjectPrefix = v
			case "layer":
				spec.Layer = v
			case "scope":
				spec.Scope = v
			case "model":
				spec.Model = v
			case "role":
				spec.Role = v
			case "within":
				n, err := strconv.Atoi(v)
				if err != nil {
					return WorldViewSpec{}, fail(ErrInvalidRequest, fmt.Sprintf("view %q: invalid within=%q", name, v))
				}
				spec.DueWithin = &n
			case "before":
				spec.DueBefore = v
			case "limit":
				n, err := strconv.Atoi(v)
				if err != nil {
					return WorldViewSpec{}, fail(ErrInvalidRequest, fmt.Sprintf("view %q: invalid limit=%q", name, v))
				}
				spec.Limit = n
			default:
				return WorldViewSpec{}, fail(ErrInvalidRequest, fmt.Sprintf("view %q: unknown filter key %q", name, k))
			}
		}
	}
	if err := spec.Validate(); err != nil {
		return WorldViewSpec{}, err
	}
	return spec, nil
}

// Validate checks view name, partitions, filters, due window, and limit.
func (v WorldViewSpec) Validate() error {
	if !worldViewNameRe.MatchString(v.Name) {
		return fail(ErrInvalidRequest, fmt.Sprintf("invalid view name %q", v.Name))
	}
	if len(v.Partitions) == 0 {
		return fail(ErrInvalidRequest, fmt.Sprintf("view %q requires at least one partition", v.Name))
	}
	for _, p := range v.Partitions {
		if !ValidWorldPartition(p) {
			return fail(ErrInvalidRequest, fmt.Sprintf("view %q: invalid partition %q", v.Name, p))
		}
	}
	if v.Topic != "" && !IsTopic(v.Topic) {
		return fail(ErrInvalidRequest, fmt.Sprintf("view %q: invalid topic %q", v.Name, v.Topic))
	}
	if err := validateLayerOption(v.Layer); err != nil {
		return err
	}
	if err := validateScopeOption(v.Scope); err != nil {
		return err
	}
	if err := validateRoleOption(v.Role); err != nil {
		return err
	}
	if v.Limit < 0 || v.Limit > MaxWorldViewLimit {
		return fail(ErrBudget, fmt.Sprintf("view %q: limit must be 0..%d", v.Name, MaxWorldViewLimit))
	}
	return ValidateDueWindow(v.DueWithin, v.DueBefore)
}

func (v WorldViewSpec) hasPart(p WorldPartition) bool {
	return slices.Contains(v.Partitions, p)
}

func (v WorldViewSpec) normalized() WorldViewSpec {
	out := v
	seen := map[WorldPartition]bool{}
	parts := make([]WorldPartition, 0, len(v.Partitions))
	for _, p := range v.Partitions {
		if !seen[p] {
			seen[p] = true
			parts = append(parts, p)
		}
	}
	slices.Sort(parts)
	out.Partitions = parts
	return out
}

// ParseWorldAsOf parses an optional --as-of timestamp:
//   - empty: now.In(local), preserving local offset (evaluated once per request)
//   - YYYY-MM-DD: UTC midnight of that calendar date
//   - RFC3339 (Z or ±HH:MM fixed offset): preserves the input's fixed offset
//
// Rejects IANA zone names or malformed dates with ErrInvalidRequest.
func ParseWorldAsOf(raw string, now time.Time, local *time.Location) (WorldAsOf, error) {
	if local == nil {
		local = time.Local
	}
	if now.IsZero() {
		now = time.Now()
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		t := now.In(local).Truncate(time.Second)
		_, off := t.Zone()
		loc := time.FixedZone("", off)
		if off == 0 && local == time.UTC {
			loc = time.UTC
		}
		t = t.In(loc)
		return WorldAsOf{
			Instant:  t,
			Zone:     loc,
			Label:    t.Format(time.RFC3339),
			Explicit: false,
		}, nil
	}
	if len(s) == 10 && s[4] == '-' && s[7] == '-' {
		t, err := time.Parse("2006-01-02", s)
		if err != nil {
			return WorldAsOf{}, fail(ErrInvalidRequest, fmt.Sprintf("invalid as_of date %q: %v", raw, err))
		}
		t = t.UTC()
		return WorldAsOf{
			Instant:  t,
			Zone:     time.UTC,
			Label:    t.Format(time.RFC3339),
			Explicit: true,
		}, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return WorldAsOf{}, fail(ErrInvalidRequest, fmt.Sprintf("invalid as_of timestamp %q (expected YYYY-MM-DD or RFC3339 with offset)", raw))
	}
	// Preserve explicit fixed offset so day boundaries match the caller's declared offset.
	_, off := t.Zone()
	loc := time.FixedZone("", off)
	if off == 0 && strings.HasSuffix(s, "Z") {
		loc = time.UTC
	}
	t = t.In(loc)
	return WorldAsOf{
		Instant:  t,
		Zone:     loc,
		Label:    t.Format(time.RFC3339),
		Explicit: true,
	}, nil
}

// Validate validates a WorldMultiViewQuery prior to any ledger or catalog loads.
func (q *WorldMultiViewQuery) Validate() error {
	if q == nil {
		return fail(ErrInvalidRequest, "nil multi-view query")
	}
	if len(q.Views) == 0 {
		return fail(ErrInvalidRequest, "multi-view world query requires at least 1 view")
	}
	if len(q.Views) > MaxWorldViews {
		return fail(ErrInvalidRequest, fmt.Sprintf("too many views (%d > %d)", len(q.Views), MaxWorldViews))
	}
	seenNames := map[string]bool{}
	for _, v := range q.Views {
		if err := v.Validate(); err != nil {
			return err
		}
		if seenNames[v.Name] {
			return fail(ErrInvalidRequest, fmt.Sprintf("duplicate view name %q", v.Name))
		}
		seenNames[v.Name] = true
	}
	if strings.TrimSpace(q.AsOf) != "" {
		if _, err := ParseWorldAsOf(q.AsOf, time.Now(), time.UTC); err != nil {
			return err
		}
	}
	if q.BudgetBytes < 0 || q.BudgetBytes > 4<<20 {
		return fail(ErrBudget, "invalid world budget_bytes")
	}
	if q.DeadlineMS < 0 || q.DeadlineMS > 300_000 {
		return fail(ErrInvalidRequest, "invalid deadline_ms (must be 0..300000)")
	}
	if f := strings.TrimSpace(q.Format); f != "" && f != "text" && f != "json" {
		return fail(ErrInvalidRequest, "format must be \"text\" or \"json\"")
	}
	if tok := strings.TrimSpace(q.Cursor); tok != "" {
		if strings.HasPrefix(tok, "wmc1:") || strings.HasPrefix(tok, "wc1:") {
			return fail(ErrCursorMismatch, "single-view cursor is not valid for multi-view world queries")
		}
		if _, err := DecodeWorldCursorV2(tok); err != nil {
			return err
		}
	}
	return nil
}

// ViewSpec converts legacy single-view WorldOptions into an equivalent WorldViewSpec.
func (o WorldOptions) ViewSpec() WorldViewSpec {
	parts := []WorldPartition{PartDue, PartContested, PartContestedLaws, PartActive, PartGrain, PartLaws, PartSessions, PartFocus}
	if o.DueOnly {
		parts = []WorldPartition{PartDue, PartContested, PartContestedLaws}
	}
	return WorldViewSpec{
		Name:          "default",
		Partitions:    parts,
		Topic:         o.Topic,
		Subject:       o.Subject,
		SubjectPrefix: o.SubjectPrefix,
		Layer:         o.Layer,
		Scope:         o.Scope,
		Model:         o.Model,
		Role:          o.Role,
		DueWithin:     o.DueWithin,
		DueBefore:     o.DueBefore,
	}
}

// WorldBase holds the once-per-entity folded, amended, and PeerScope-filtered
// base state shared across all views in a single multi-view world request.
type WorldBase struct {
	svc             *Service
	home            *store.Home
	cfg             ConfigV3
	led             *LoadedLedger
	laws            LawLedger
	policy          redact.Policy
	scoped          ScopedFold
	hasCtrl         bool
	allowSessWrite  bool
	needFullSlots   bool
	slotOnce        sync.Once
	slotIdx         *SlotIndex
	slotErr         error
	cachedSessions  []SessionSummary
	sessionsLoaded  bool
	sessionsRecent5 []SessionSummary
}

// BuildWorldBase performs exactly ONE FoldEntriesV4, ONE ApplyAmendmentsWithGovernance,
// ONE ScopeFold, and ONE ReadLawsTolerant for an entity regardless of how many views
// (1..8) are projected from it.
func (s *Service) BuildWorldBase(
	ctx context.Context,
	h *store.Home,
	cfg ConfigV3,
	led *LoadedLedger,
	scope *PeerScope,
	views []WorldViewSpec,
) (*WorldBase, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if led == nil {
		return nil, fail(ErrInvalidRequest, "loaded ledger is required")
	}
	if led.EntityID() != cfg.EntityID {
		return nil, fail(ErrEntityChanged, "loaded ledger entity_id does not match config")
	}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fold := led.Fold()
	FoldRuns.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	hasCtrl := len(cfg.ActiveControllers()) > 0
	amend := ApplyAmendmentsWithGovernance(fold.Canonical, hasCtrl)
	AmendApplyRuns.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	scoped := ScopeFold(fold, amend, scope)

	laws, lErr := ReadLawsTolerant(h, cfg)
	if lErr != nil && laws.Head == "" {
		return nil, lErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	needFull := false
	for _, v := range views {
		if v.hasPart(PartFocus) || v.hasPart(PartActive) {
			needFull = true
			break
		}
	}

	return &WorldBase{
		svc:           s,
		home:          h,
		cfg:           cfg,
		led:           led,
		laws:          laws,
		policy:        policy,
		scoped:        scoped,
		hasCtrl:       hasCtrl,
		needFullSlots: needFull,
	}, nil
}

// SetAllowSessionCacheWrite controls whether session catalog warming is allowed
// (strictly false for peers).
func (b *WorldBase) SetAllowSessionCacheWrite(allow bool) {
	if b != nil {
		b.allowSessWrite = allow
	}
}

func (b *WorldBase) ScopedFold() ScopedFold { return b.scoped }
func (b *WorldBase) Laws() LawLedger        { return b.laws }
func (b *WorldBase) Entries() []EntryV4     { return b.led.Entries() }
func (b *WorldBase) LedgerHead() string     { return b.scoped.LedgerHead() }
func (b *WorldBase) Warnings() []string {
	var out []string
	out = append(out, b.scoped.Warnings()...)
	if b.scoped.Scope() == nil {
		out = append(out, b.laws.Warnings...)
	}
	return unique(out)
}

func (b *WorldBase) ensureSlotIndex(ctx context.Context) (*SlotIndex, error) {
	b.slotOnce.Do(func() {
		if err := ctx.Err(); err != nil {
			b.slotErr = err
			return
		}
		skipCore := !b.needFullSlots
		si, oracle := buildSlotIndexSemCtx(ctx, b.scoped.Fold(), b.scoped.Amend(), b.hasCtrl, skipCore, defaultSlotSemantics())
		if oracle != nil && oracle.canceled {
			b.slotErr = ctx.Err()
			return
		}
		b.slotIdx = si
	})
	return b.slotIdx, b.slotErr
}

// Project projects a single named WorldViewSpec from the shared WorldBase at the
// fixed reference instant asOf.
func (b *WorldBase) Project(ctx context.Context, v WorldViewSpec, asOf WorldAsOf) (WorldViewResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return WorldViewResult{}, err
	}
	if err := v.Validate(); err != nil {
		return WorldViewResult{}, err
	}
	scope := b.scoped.Scope()
	amend := b.scoped.Amend()
	fold := b.scoped.Fold()

	want := map[WorldPartition]bool{}
	for _, p := range v.Partitions {
		want[p] = true
	}
	var omitted []WorldPartition
	for _, p := range allWorldParts {
		if !want[p] {
			omitted = append(omitted, p)
		}
	}

	entryMatchesView := func(e EntryV4) bool {
		if e.Kind == "observation" || e.Kind == "amend" {
			return false
		}
		if !b.scoped.Allows(e) {
			return false
		}
		effKey := EffectiveSubjectKey(e, amend)
		if v.Topic != "" && e.Topic != v.Topic {
			return false
		}
		law := e.EffectiveTemporalLaw()
		if !matchesLayerFilter(law, v.Layer) {
			return false
		}
		if !matchesScopeFilter(e.Scope, v.Scope) || !matchesModelFilter(e.Model, v.Model) || !matchesRoleFilter(e.ActorRole, v.Role) {
			return false
		}
		if v.SubjectPrefix != "" && !matchesEntrySubjectPrefixWithAmend(e, amend, v.SubjectPrefix) {
			return false
		}
		if v.Subject != "" && !matchesSubjectFilter(effKey, e, v.Subject) {
			return false
		}
		return true
	}

	res := WorldViewResult{
		Name:    v.Name,
		Omitted: omitted,
	}

	// Count filtered active & folded strictly within PeerScope and view filters.
	hasViewFilter := v.Topic != "" || v.Subject != "" || v.SubjectPrefix != "" ||
		v.Layer != "" || v.Scope != "" || v.Model != "" || v.Role != ""
	for _, e := range b.scoped.ActiveEntries() {
		if entryMatchesView(e) {
			res.TotalActive++
		}
	}
	if !hasViewFilter && scope == nil {
		res.TotalFolded = b.scoped.FoldedCount()
	} else {
		for _, id := range fold.Superseded {
			if e, ok := b.scoped.EntryByID(id); ok && entryMatchesView(e) {
				res.TotalFolded++
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return WorldViewResult{}, err
	}

	// 1. Contested entries (shared projection logic)
	conflictMap := map[string][]string{}
	if want[PartContested] || want[PartActive] {
		res.Contested, conflictMap = projectContestedForView(b.scoped.ConflictGroups(), b.scoped.byID, amend, entryMatchesView, want[PartContested], b.policy)
	}

	// 2 & 3. Contested laws & Standing laws (shared projection logic)
	if want[PartContestedLaws] || want[PartContested] || want[PartLaws] {
		lawsByScope, contestedLaws := projectLawsForView(b.laws, v, scope, want[PartLaws], want[PartContestedLaws] || want[PartContested], b.policy)
		if len(contestedLaws) > 0 {
			res.ContestedLaws = contestedLaws
		}
		if len(lawsByScope) > 0 {
			res.LawsByScope = lawsByScope
		}
	}

	if err := ctx.Err(); err != nil {
		return WorldViewResult{}, err
	}

	// 4. Due reviews (calibrated against fixed asOf instant+zone!)
	if want[PartDue] {
		// Pre-check whether any state due candidate exists before touching SlotIndex.
		asOfNow := asOf.Instant
		if asOf.Zone != nil {
			asOfNow = asOfNow.In(asOf.Zone)
		}
		var si *SlotIndex
		hasStateDue := false
		for _, e := range b.scoped.ActiveEntries() {
			if e.ReviewAt != "" && e.EffectiveTemporalLaw() == "state" && entryMatchesView(e) {
				hasStateDue = true
				break
			}
		}
		if hasStateDue {
			var sErr error
			si, sErr = b.ensureSlotIndex(ctx)
			if sErr != nil {
				return WorldViewResult{}, sErr
			}
		} else {
			si = &SlotIndex{FoldRev: FoldRev}
		}
		res.DueReviews = CollectEntityDueReviews(fold.Canonical, fold, b.cfg, asOfNow, DueReviewOptions{
			Scope:          v.Scope,
			Topic:          v.Topic,
			Layer:          v.Layer,
			Model:          v.Model,
			Role:           v.Role,
			Subject:        v.Subject,
			SubjectPrefix:  v.SubjectPrefix,
			DueWithin:      v.DueWithin,
			DueBefore:      v.DueBefore,
			Amend:          amend,
			SlotIndex:      si,
			ContestedSet:   fold.ContestedSet,
			HasControllers: b.hasCtrl,
			PeerScope:      scope,
			Zone:           asOf.Zone,
		}, b.policy)
	}

	if err := ctx.Err(); err != nil {
		return WorldViewResult{}, err
	}

	effLimit := effectiveViewLimit(v.Limit)

	// 5. Active topics, grain, and focus hot anchors (shared projection logic)
	if want[PartActive] || want[PartGrain] || want[PartFocus] {
		byTopicRaw := map[string][]EntryV4{}
		var grainRaw []EntryV4
		anchorCounts := map[string]int{}
		uniqueSubjectCount := map[string]int{}

		for _, e := range b.scoped.ActiveEntries() {
			if !entryMatchesView(e) {
				continue
			}
			law := e.EffectiveTemporalLaw()
			effKey := EffectiveSubjectKey(e, amend)
			if law == "state" && effKey != "" && !fold.ContestedSet[e.ID] {
				uniqueSubjectCount[effKey]++
			}
			if want[PartFocus] {
				_ = collectSigAnchors(e, effKey, anchorCounts)
			}
			if law == "grain" {
				if want[PartGrain] {
					grainRaw = append(grainRaw, e)
				}
				continue
			}
			if !want[PartActive] {
				continue
			}
			t := e.Topic
			if t == "" {
				t = "unsorted"
			}
			byTopicRaw[t] = append(byTopicRaw[t], e)
		}

		if want[PartActive] {
			var sTrunc bool
			res.Topics, sTrunc = projectStateTopicsForView(
				byTopicRaw, amend, conflictMap, fold.ContestedSet, uniqueSubjectCount,
				func(e EntryV4) int { return b.scoped.VisibleRevisions(e.ID) },
				b.scoped.FilterEvidenceRefs, effLimit, b.policy,
			)
			if sTrunc {
				res.Truncated = true
			}
		}

		if want[PartGrain] && len(grainRaw) > 0 {
			var gTrunc bool
			res.Grain, gTrunc = projectGrainForView(grainRaw, amend, fold.ContestedSet, b.scoped.FilterEvidenceRefs, effLimit, b.policy)
			if gTrunc {
				res.Truncated = true
			}
		}

		if want[PartFocus] {
			hot := make([]AnchorCount, 0, len(anchorCounts))
			for a, c := range anchorCounts {
				if c > 0 {
					hot = append(hot, AnchorCount{Anchor: a, Count: c})
				}
			}
			slices.SortFunc(hot, func(a, c AnchorCount) int {
				if a.Count != c.Count {
					return c.Count - a.Count
				}
				return strings.Compare(a.Anchor, c.Anchor)
			})
			if len(hot) > 10 {
				hot = hot[:10]
			}
			for i := range hot {
				hot[i].Anchor, _ = NormalizeInvisibleUnicode(b.policy.Redact(hot[i].Anchor).Text)
			}
			res.Focus = &WorldFocus{HotAnchors: hot}
		}
	}

	// 6. Sessions (strictly gated by scope.SessionsAllowed() which also rejects state-only!)
	if want[PartSessions] || want[PartFocus] {
		if scope == nil || scope.SessionsAllowed() {
			if !b.sessionsLoaded {
				ov, all := ListSessionsCached(b.home, b.cfg, fold.Canonical, b.policy, 5, b.allowSessWrite)
				b.sessionsRecent5 = slices.Clone(ov.Recent)
				b.cachedSessions = slices.Clone(all)
				b.sessionsLoaded = true
			}
			matched := projectSessionsForView(b.cachedSessions, b.sessionsRecent5, v, hasViewFilter)
			if len(matched) > 0 {
				if res.Focus == nil {
					res.Focus = &WorldFocus{}
				}
				res.Focus.RecentSessions = matched
			}
		}
	}

	// Apply effective per-view limit (DefaultWorldViewLimit when v.Limit == 0, P1-9).
	applyViewLimit(&res, effLimit)

	return res, nil
}

func effectiveViewLimit(limit int) int {
	if limit <= 0 {
		return DefaultWorldViewLimit
	}
	if limit > MaxWorldViewLimit {
		return MaxWorldViewLimit
	}
	return limit
}

func collectSigAnchors(e EntryV4, effKey string, anchorCounts map[string]int) []string {
	var sigAnchors []string
	for _, c := range e.Concepts {
		a := "concept:" + c
		if anchorCounts != nil {
			anchorCounts[a]++
		}
		if len(sigAnchors) < 6 {
			sigAnchors = append(sigAnchors, a)
		}
	}
	for _, a := range e.Anchors {
		if anchorCounts != nil {
			anchorCounts[a]++
		}
		if len(sigAnchors) < 6 {
			sigAnchors = append(sigAnchors, a)
		}
	}
	if effKey != "" && anchorCounts != nil {
		anchorCounts["subject:"+effKey]++
	}
	return sigAnchors
}

func projectContestedForView(
	groups []ScopedConflictGroup,
	byID map[string]EntryV4,
	amend AmendOverlay,
	matches func(EntryV4) bool,
	wantContested bool,
	policy redact.Policy,
) ([]WorldConflict, map[string][]string) {
	conflictMap := map[string][]string{}
	var out []WorldConflict
	for _, grp := range groups {
		var visIDs []string
		for _, id := range grp.VisibleEntryIDs {
			e, ok := byID[id]
			if !ok || !matches(e) {
				continue
			}
			visIDs = append(visIDs, id)
		}
		if len(visIDs) == 0 {
			continue
		}
		for _, a := range visIDs {
			for _, c := range visIDs {
				if a != c {
					conflictMap[a] = append(conflictMap[a], c)
				}
			}
		}
		if !wantContested {
			continue
		}
		ea := byID[visIDs[0]]
		var eb EntryV4
		if len(visIDs) > 1 {
			eb = byID[visIDs[1]]
		}
		subj := EffectiveSubjectKey(ea, amend)
		if subj == "" {
			subj = EffectiveSubjectKey(eb, amend)
		}
		titleA, _ := NormalizeInvisibleUnicode(policy.Redact(ea.Title).Text)
		titleB, _ := NormalizeInvisibleUnicode(policy.Redact(eb.Title).Text)
		redSubj, _ := NormalizeInvisibleUnicode(policy.Redact(subj).Text)
		redKey, _ := NormalizeInvisibleUnicode(policy.Redact(grp.Key).Text)
		out = append(out, WorldConflict{
			Reason:            string(grp.Reason),
			Key:               redKey,
			EntryA:            ea.ID,
			TitleA:            titleA,
			EntryB:            eb.ID,
			TitleB:            titleB,
			Entries:           visIDs,
			Topic:             ea.Topic,
			Subject:           redSubj,
			CounterpartHidden: grp.CounterpartHidden,
		})
	}
	slices.SortFunc(out, func(a, b WorldConflict) int {
		if n := strings.Compare(a.Topic, b.Topic); n != 0 {
			return n
		}
		if n := strings.Compare(a.EntryA, b.EntryA); n != 0 {
			return n
		}
		if n := strings.Compare(a.Reason, b.Reason); n != 0 {
			return n
		}
		return strings.Compare(a.Key, b.Key)
	})
	return out, conflictMap
}

func projectLawsForView(
	laws LawLedger,
	v WorldViewSpec,
	scope *PeerScope,
	wantLaws bool,
	wantContestedLaws bool,
	policy redact.Policy,
) (map[string][]StandingLaw, []ContestedLawAlert) {
	var contestedLaws []ContestedLawAlert
	if wantContestedLaws {
		if v.SubjectPrefix == "" && v.Subject == "" && v.Layer != "grain" && v.Model == "" && v.Role == "" &&
			(scope == nil || len(scope.AllowSubjectPrefixes) == 0) {
			for _, lid := range sortedMapKeys(laws.Laws) {
				el := laws.Laws[lid]
				if el.Status != "contested" {
					continue
				}
				lawScope := "core"
				if len(el.Variants) > 0 && el.Variants[0].Scope != "" {
					lawScope = el.Variants[0].Scope
				}
				if scope != nil && !scope.AllowsLawScope(lawScope) {
					continue
				}
				if v.Topic != "" && lawScope != "core" && lawScope != v.Topic {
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
	}
	var lawsByScope map[string][]StandingLaw
	if wantLaws {
		tmp := map[string][]StandingLaw{}
		for _, r := range laws.Rules {
			sc := r.Scope
			if sc == "" {
				sc = "core"
			}
			if scope != nil && !scope.AllowsLawScope(sc) {
				continue
			}
			if v.Topic != "" && sc != "core" && sc != v.Topic {
				continue
			}
			red := r
			red.Scope = sc
			red.Text, _ = NormalizeInvisibleUnicode(policy.Redact(r.Text).Text)
			tmp[sc] = append(tmp[sc], red)
		}
		if len(tmp) > 0 {
			lawsByScope = tmp
		}
	}
	return lawsByScope, contestedLaws
}

func buildWorldClaimForView(
	e EntryV4,
	amend AmendOverlay,
	conflictIDs []string,
	revisions int,
	contested bool,
	sigAnchors []string,
	filterEvidence func([]string) []string,
	policy redact.Policy,
) WorldClaim {
	title, _ := NormalizeInvisibleUnicode(policy.Redact(e.Title).Text)
	summary, _ := NormalizeInvisibleUnicode(policy.Redact(firstSummaryLine(e.Body)).Text)
	redKey, _ := NormalizeInvisibleUnicode(policy.Redact(EffectiveSubjectKey(e, amend)).Text)
	redConcepts := slices.Clone(e.Concepts)
	for i := range redConcepts {
		redConcepts[i], _ = NormalizeInvisibleUnicode(policy.Redact(redConcepts[i]).Text)
	}
	redAnchors := slices.Clone(sigAnchors)
	for i := range redAnchors {
		redAnchors[i], _ = NormalizeInvisibleUnicode(policy.Redact(redAnchors[i]).Text)
	}
	confs := unique(conflictIDs)
	evRefs := e.EvidenceRefs
	if filterEvidence != nil {
		evRefs = filterEvidence(evRefs)
	}
	return WorldClaim{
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
		Concepts:     redConcepts,
		Revisions:    revisions,
		Contested:    contested,
		Conflicts:    confs,
		Anchors:      redAnchors,
		EvidenceRefs: slices.Clone(evRefs),
	}
}

func projectStateTopicsForView(
	byTopicRaw map[string][]EntryV4,
	amend AmendOverlay,
	conflictMap map[string][]string,
	contestedSet map[string]bool,
	uniqueSubjectCount map[string]int,
	revisionsFn func(EntryV4) int,
	filterEvidence func([]string) []string,
	effLimit int,
	policy redact.Policy,
) ([]WorldTopicState, bool) {
	type rawTopic struct {
		topic   string
		entries []EntryV4
	}
	buckets := make([]rawTopic, 0, len(byTopicRaw))
	for t, list := range byTopicRaw {
		buckets = append(buckets, rawTopic{topic: t, entries: list})
	}
	slices.SortFunc(buckets, func(a, b rawTopic) int {
		if len(a.entries) != len(b.entries) {
			return len(b.entries) - len(a.entries)
		}
		return strings.Compare(a.topic, b.topic)
	})

	lim := effLimit
	if lim <= 0 {
		lim = MaxWorldViewLimit
	}
	rem := lim
	truncated := false
	topics := make([]WorldTopicState, 0, len(buckets))
	for _, bk := range buckets {
		if rem <= 0 {
			truncated = true
			break
		}
		slices.SortFunc(bk.entries, func(a, b EntryV4) int {
			aKey := EffectiveSubjectKey(a, amend)
			bKey := EffectiveSubjectKey(b, amend)
			aSlotted := aKey != "" && uniqueSubjectCount[aKey] == 1 && !contestedSet[a.ID]
			bSlotted := bKey != "" && uniqueSubjectCount[bKey] == 1 && !contestedSet[b.ID]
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
		take := len(bk.entries)
		if take > rem {
			take = rem
			truncated = true
		}
		claims := make([]WorldClaim, 0, take)
		for i := 0; i < take; i++ {
			e := bk.entries[i]
			effKey := EffectiveSubjectKey(e, amend)
			sigAnchors := collectSigAnchors(e, effKey, nil)
			revs := 1
			if revisionsFn != nil {
				revs = revisionsFn(e)
			}
			claims = append(claims, buildWorldClaimForView(
				e, amend, conflictMap[e.ID], revs,
				contestedSet[e.ID], sigAnchors, filterEvidence, policy,
			))
		}
		rem -= len(claims)
		topics = append(topics, WorldTopicState{
			Topic:      bk.topic,
			Claims:     claims,
			TotalCount: len(bk.entries),
		})
	}
	return topics, truncated
}

func sortWorldTopics(byTopic map[string][]WorldClaim, byID map[string]EntryV4, uniqueSubjectCount map[string]int) []WorldTopicState {
	topics := make([]WorldTopicState, 0, len(byTopic))
	for t, claims := range byTopic {
		slices.SortFunc(claims, func(a, c WorldClaim) int {
			aSlotted := a.SubjectKey != "" && uniqueSubjectCount[a.SubjectKey] == 1 && !a.Contested
			bSlotted := c.SubjectKey != "" && uniqueSubjectCount[c.SubjectKey] == 1 && !c.Contested
			if aSlotted != bSlotted {
				if aSlotted {
					return -1
				}
				return 1
			}
			ra, rb := worldKindRank(a.Kind), worldKindRank(c.Kind)
			if ra != rb {
				return ra - rb
			}
			ea := byID[a.ID]
			eb := byID[c.ID]
			return CompareEntries(ea, eb, "event")
		})
		topics = append(topics, WorldTopicState{
			Topic:      t,
			Claims:     claims,
			TotalCount: len(claims),
		})
	}
	slices.SortFunc(topics, func(a, c WorldTopicState) int {
		if a.TotalCount != c.TotalCount {
			return c.TotalCount - a.TotalCount
		}
		return strings.Compare(a.Topic, c.Topic)
	})
	return topics
}

func projectGrainForView(
	grainRaw []EntryV4,
	amend AmendOverlay,
	contestedSet map[string]bool,
	filterEvidence func([]string) []string,
	effLimit int,
	policy redact.Policy,
) ([]WorldClaim, bool) {
	slices.SortFunc(grainRaw, func(a, c EntryV4) int {
		aEthos := a.Kind == "ethos"
		bEthos := c.Kind == "ethos"
		if aEthos != bEthos {
			if aEthos {
				return -1
			}
			return 1
		}
		return fastCompareEntriesEvent(a, c)
	})
	lim := len(grainRaw)
	truncated := false
	if effLimit > 0 && lim > effLimit {
		lim = effLimit
		truncated = true
	} else if lim > MaxWorldViewLimit {
		lim = MaxWorldViewLimit
		truncated = true
	}
	out := make([]WorldClaim, 0, lim)
	for i := 0; i < lim; i++ {
		e := grainRaw[i]
		title, _ := NormalizeInvisibleUnicode(policy.Redact(e.Title).Text)
		summary, _ := NormalizeInvisibleUnicode(policy.Redact(firstSummaryLine(e.Body)).Text)
		redKey, _ := NormalizeInvisibleUnicode(policy.Redact(EffectiveSubjectKey(e, amend)).Text)
		redConcepts := slices.Clone(e.Concepts)
		for j := range redConcepts {
			redConcepts[j], _ = NormalizeInvisibleUnicode(policy.Redact(redConcepts[j]).Text)
		}
		evRefs := e.EvidenceRefs
		if filterEvidence != nil {
			evRefs = filterEvidence(evRefs)
		}
		out = append(out, WorldClaim{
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
			Concepts:     redConcepts,
			Revisions:    1,
			Contested:    contestedSet[e.ID],
			EvidenceRefs: slices.Clone(evRefs),
		})
	}
	return out, truncated
}

func projectSessionsForView(all, recent5 []SessionSummary, v WorldViewSpec, hasViewFilter bool) []SessionSummary {
	if !hasViewFilter {
		return slices.Clone(recent5)
	}
	var matched []SessionSummary
	for _, ss := range all {
		if v.Topic != "" && ss.Topic != v.Topic {
			continue
		}
		if !matchesScopeFilter(ss.Scope, v.Scope) {
			continue
		}
		matched = append(matched, ss)
		if len(matched) >= 5 {
			break
		}
	}
	return matched
}

func applyViewLimit(res *WorldViewResult, effLimit int) {
	if res == nil || effLimit <= 0 {
		return
	}
	if len(res.DueReviews) > effLimit {
		res.DueReviews = res.DueReviews[:effLimit]
		res.Truncated = true
	}
	if len(res.Contested) > effLimit {
		res.Contested = res.Contested[:effLimit]
		res.Truncated = true
	}
	if len(res.Topics) > 0 {
		rem := effLimit
		var capped []WorldTopicState
		for _, ts := range res.Topics {
			if rem <= 0 {
				res.Truncated = true
				break
			}
			if len(ts.Claims) > rem {
				ts.Claims = ts.Claims[:rem]
				res.Truncated = true
			}
			rem -= len(ts.Claims)
			capped = append(capped, ts)
		}
		res.Topics = capped
	}
}

// RenderWorldMultiViewText renders a human-readable summary of a WorldMultiViewSnapshot.
// Coverage rule (§2.1): only emits "no pending items" when Coverage.Complete == true;
// whenever Complete == false, the very first line explicitly states the incomplete count.
func RenderWorldMultiViewText(snap WorldMultiViewSnapshot) string {
	var b strings.Builder
	unverified := snap.Coverage.Denied + snap.Coverage.TimedOut + snap.Coverage.Failed
	if !snap.Coverage.Complete {
		fmt.Fprintf(&b, "⚠ INCOMPLETE: %d entity/entities unverified (denied=%d timed_out=%d failed=%d)\n",
			unverified, snap.Coverage.Denied, snap.Coverage.TimedOut, snap.Coverage.Failed)
	}
	if snap.SnapshotDrift {
		b.WriteString("⚠ snapshot_drift=true (ledger changed since cursor was issued)\n")
	}
	if snap.NextCursor != "" {
		fmt.Fprintf(&b, "next_cursor: %s\n", snap.NextCursor)
	}
	fmt.Fprintf(&b, "# World Multi-View (as_of=%s fold_rev=%d): targets=%d ok=%d complete=%t\n",
		snap.AsOf, snap.FoldRev, snap.Coverage.Targets, snap.Coverage.OK, snap.Coverage.Complete)

	if len(snap.Coverage.Faults) > 0 {
		fmt.Fprintf(&b, "\n## Faults (%d)\n", len(snap.Coverage.Faults))
		for _, f := range snap.Coverage.Faults {
			if f.EntityID != "" {
				fmt.Fprintf(&b, "- [%s/%s] %s (%s) %s: %s\n", f.Class, f.Phase, f.Handle, f.EntityID, f.Code, f.Message)
			} else {
				fmt.Fprintf(&b, "- [%s/%s] %s %s: %s\n", f.Class, f.Phase, f.Handle, f.Code, f.Message)
			}
		}
	}

	totalItems := 0
	for _, ent := range snap.Entities {
		fmt.Fprintf(&b, "\n## %s [%s] (%s)\n", ent.Handle, ent.EntityID, ent.RoleKind)
		for _, vw := range ent.Views {
			fmt.Fprintf(&b, "### view:%s (active=%d folded=%d)\n", vw.Name, vw.TotalActive, vw.TotalFolded)
			for _, d := range vw.DueReviews {
				totalItems++
				fmt.Fprintf(&b, "- [due %s] %s %s\n", d.ReviewAt, d.ID[:min(len(d.ID), 14)], d.Title)
			}
			for _, cf := range vw.Contested {
				totalItems++
				extra := ""
				if cf.CounterpartHidden {
					extra = " [counterpart_hidden]"
				}
				fmt.Fprintf(&b, "- [contested:%s] %s (%s)%s\n", cf.Reason, cf.EntryA[:min(len(cf.EntryA), 14)], cf.TitleA, extra)
			}
			for _, cl := range vw.ContestedLaws {
				totalItems++
				fmt.Fprintf(&b, "- [contested_law] %s (%d variants)\n", cl.LawID, cl.Variants)
			}
			for _, ts := range vw.Topics {
				for _, c := range ts.Claims {
					totalItems++
					fmt.Fprintf(&b, "- [%s] %s %s\n", ts.Topic, c.ID[:min(len(c.ID), 14)], c.Title)
				}
			}
			for _, g := range vw.Grain {
				totalItems++
				fmt.Fprintf(&b, "- [grain:%s] %s %s\n", g.Topic, g.ID[:min(len(g.ID), 14)], g.Title)
			}
			for _, sc := range sortedMapKeys(vw.LawsByScope) {
				for _, r := range vw.LawsByScope[sc] {
					totalItems++
					fmt.Fprintf(&b, "- [law:%s] %s %s\n", sc, r.ID, r.Text)
				}
			}
			if vw.Focus != nil {
				for _, a := range vw.Focus.HotAnchors {
					totalItems++
					fmt.Fprintf(&b, "- [anchor] %s (%d)\n", a.Anchor, a.Count)
				}
				for _, ss := range vw.Focus.RecentSessions {
					totalItems++
					lbl := ss.Title
					if lbl == "" {
						lbl = ss.Topic
					}
					fmt.Fprintf(&b, "- [session] %s %s\n", ss.SessionID, lbl)
				}
			}
		}
	}
	if totalItems == 0 && snap.Coverage.Complete && snap.NextCursor == "" {
		b.WriteString("\nNo matching items.\n")
	}
	return b.String()
}
