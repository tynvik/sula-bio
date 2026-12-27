package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	worldAllHardWorkers       = 16
	worldHereHardWorkers      = 4 // dedicated capped @here lane (N-P1-1: never starves @here AND never spawns unbounded @here goroutines)
	defaultWorldEntityTimeout = 5 * time.Second
	defaultWorldWallMCP       = 8 * time.Second
	defaultWorldWallCLI       = 30 * time.Second
)

var mvPartitionOrder = []bio.WorldPartition{
	bio.PartDue,
	bio.PartContested,
	bio.PartContestedLaws,
	bio.PartActive,
	bio.PartGrain,
	bio.PartLaws,
	bio.PartSessions,
	bio.PartFocus,
}

func worldWorkerCount(targets int) int {
	return min(worldAllHardWorkers, 2*runtime.NumCPU(), max(1, targets))
}

// worldGate enforces process-wide concurrency <= worldAllHardWorkers (16) for
// peers, a separate capped concurrency <= worldHereHardWorkers (4) for @here
// (N-P1-1), and tracks per-root overdue goroutines so hung NFS/SMB mounts fail
// fast with phase="stuck_io" without spawning unbounded goroutines (R2).
type worldGate struct {
	sem     chan struct{}
	hereSem chan struct{}
	mu      sync.Mutex
	overdue map[string]int
}

func newWorldGate() *worldGate {
	return &worldGate{
		sem:     make(chan struct{}, worldAllHardWorkers),
		hereSem: make(chan struct{}, worldHereHardWorkers),
		overdue: make(map[string]int),
	}
}

func (g *worldGate) isOverdue(root string) bool {
	if root == "" {
		return false
	}
	g.mu.Lock()
	stuck := g.overdue[root] > 0
	g.mu.Unlock()
	return stuck
}

// acquire reserves a concurrency slot in either the dedicated @here lane
// (isHereLane=true, capped at worldHereHardWorkers=4 so 16 hung peers cannot
// starve @here AND hung @here cannot spawn unbounded goroutines, N-P1-1) or the
// shared peer lane (worldAllHardWorkers=16). Rechecks overdue AFTER acquiring.
func (g *worldGate) acquire(ctx context.Context, root string, isHereLane bool) (release func(), phase string, ok bool) {
	if g.isOverdue(root) {
		return nil, "stuck_io", false
	}
	sem := g.sem
	if isHereLane {
		sem = g.hereSem
	}
	select {
	case sem <- struct{}{}:
		if g.isOverdue(root) {
			<-sem
			return nil, "stuck_io", false
		}
		var once sync.Once
		return func() {
			once.Do(func() {
				<-sem
			})
		}, "", true
	case <-ctx.Done():
		return nil, "queued", false
	}
}

// runBoundedIO executes a short pre-worker disk/metadata open under a bounded
// timeout and panic recovery so no ungated I/O ever blocks the request goroutine (P1-5).
func runBoundedIO[T any](ctx context.Context, limit time.Duration, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	ioCtx, cancel := context.WithTimeout(ctx, limit)
	type res struct {
		val T
		err error
	}
	ch := make(chan res, 1)
	go func() {
		defer cancel()
		defer func() {
			if r := recover(); r != nil {
				ch <- res{err: domainError(bio.ErrInternal, fmt.Sprintf("internal bounded I/O panic: %v", r))}
			}
		}()
		v, err := fn(ioCtx)
		ch <- res{val: v, err: err}
	}()
	select {
	case out := <-ch:
		return out.val, out.err
	case <-ioCtx.Done():
		select {
		case out := <-ch:
			return out.val, out.err
		default:
		}
		return zero, domainError(bio.ErrEntityOffline, "entity open timed out: "+ioCtx.Err().Error())
	}
}

func (g *worldGate) markOverdue(root string) func() {
	if root == "" {
		return func() {}
	}
	g.mu.Lock()
	g.overdue[root]++
	g.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			if g.overdue[root] > 1 {
				g.overdue[root]--
			} else {
				delete(g.overdue, root)
			}
			g.mu.Unlock()
		})
	}
}

func (e *Engine) getWorldGate() *worldGate {
	e.worldGateOnce.Do(func() {
		e.worldGate = newWorldGate()
	})
	return e.worldGate
}

// hasMultiViewPayload reports whether raw JSON bio_world arguments include a
// non-null "views" field (routing even empty "views": [] into worldMultiView so
// q.Validate() explicitly rejects it with E_INVALID_REQUEST).
func hasMultiViewPayload(raw []byte) bool {
	var probe struct {
		Views json.RawMessage `json:"views"`
	}
	if json.Unmarshal(raw, &probe) != nil {
		return false
	}
	trimmed := strings.TrimSpace(string(probe.Views))
	return trimmed != "" && trimmed != "null"
}

func hasLegacyWorldFilterPayload(raw []byte) bool {
	var probe struct {
		Topic         string `json:"topic"`
		Subject       string `json:"subject"`
		SubjectPrefix string `json:"subject_prefix"`
		Layer         string `json:"layer"`
		Scope         string `json:"scope"`
		Model         string `json:"model"`
		Role          string `json:"role"`
		DueWithin     *int   `json:"due_within"`
		DueBefore     string `json:"due_before"`
		DueOnly       bool   `json:"due_only"`
	}
	if json.Unmarshal(raw, &probe) != nil {
		return false
	}
	return strings.TrimSpace(probe.Topic) != "" ||
		strings.TrimSpace(probe.Subject) != "" ||
		strings.TrimSpace(probe.SubjectPrefix) != "" ||
		strings.TrimSpace(probe.Layer) != "" ||
		strings.TrimSpace(probe.Scope) != "" ||
		strings.TrimSpace(probe.Model) != "" ||
		strings.TrimSpace(probe.Role) != "" ||
		probe.DueWithin != nil ||
		strings.TrimSpace(probe.DueBefore) != "" ||
		probe.DueOnly
}

type mvWorkerResult struct {
	hasEntity     bool
	entity        bio.WorldEntityViews
	isHere        bool
	tenant        string
	hiddenDropped bool
	hasFault      bool
	fault         bio.WorldEntityFault
	fatalErr      error
}

func (e *Engine) runWorldTargetMV(
	ctx context.Context,
	b route.BoundEntity,
	limit time.Duration,
	bypassSem bool,
	fold func(context.Context, route.BoundEntity) mvWorkerResult,
) mvWorkerResult {
	gate := e.getWorldGate()
	release, phase, ok := gate.acquire(ctx, b.RootPath, bypassSem)
	if !ok {
		return mvWorkerResult{
			hasFault: true,
			fault: bio.WorldEntityFault{
				Handle:   b.Handle,
				EntityID: b.EntityID,
				Class:    bio.FaultTimedOut,
				Phase:    phase,
				Code:     bio.ErrEntityOffline,
				Message:  "entity world skipped: " + phase,
			},
		}
	}
	startedAt := time.Now()
	entCtx, cancel := context.WithTimeout(ctx, limit)
	done := make(chan mvWorkerResult, 1)
	workerDone := make(chan struct{})
	var overdueMu sync.Mutex
	var clearOverdue func()
	var finished bool

	go func() {
		defer func() {
			overdueMu.Lock()
			finished = true
			cl := clearOverdue
			overdueMu.Unlock()
			close(workerDone)
			if cl != nil {
				cl()
			}
			cancel()
			release()
		}()
		defer func() {
			if r := recover(); r != nil {
				done <- mvWorkerResult{
					hasFault: true,
					fault: bio.WorldEntityFault{
						Handle:   b.Handle,
						EntityID: b.EntityID,
						Class:    bio.FaultFailed,
						Phase:    "fold",
						Code:     bio.ErrInternal,
						Message:  fmt.Sprintf("internal worker panic: %v", r),
					},
				}
			}
		}()
		done <- fold(entCtx, b)
	}()

	select {
	case r := <-done:
		return r
	case <-entCtx.Done():
		select {
		case r := <-done:
			return r
		default:
		}
		// N-P1-1: On genuine timeout, mark overdue immediately. On early client
		// cancellation before perEntityTimeout, attach a bounded watcher until the
		// remaining entity timeout elapses so healthy roots are not falsely poisoned
		// while truly hung workers still transition to stuck_io (preventing slot starvation).
		if !errors.Is(ctx.Err(), context.Canceled) {
			overdueMu.Lock()
			if !finished {
				clearOverdue = gate.markOverdue(b.RootPath)
			}
			overdueMu.Unlock()
		} else {
			rem := limit - time.Since(startedAt)
			if rem <= 0 {
				overdueMu.Lock()
				if !finished {
					clearOverdue = gate.markOverdue(b.RootPath)
				}
				overdueMu.Unlock()
			} else {
				go func() {
					defer func() { _ = recover() }()
					timer := time.NewTimer(rem)
					defer timer.Stop()
					select {
					case <-workerDone:
						return
					case <-timer.C:
						overdueMu.Lock()
						if !finished {
							clearOverdue = gate.markOverdue(b.RootPath)
						}
						overdueMu.Unlock()
					}
				}()
			}
		}
		return mvWorkerResult{
			hasFault: true,
			fault: bio.WorldEntityFault{
				Handle:   b.Handle,
				EntityID: b.EntityID,
				Class:    bio.FaultTimedOut,
				Phase:    "fold",
				Code:     bio.ErrEntityOffline,
				Message:  "entity world fold timed out: " + entCtx.Err().Error(),
			},
		}
	}
}

func validateCursorPositionAgainstViews(cur bio.WorldCursorV2, views []bio.WorldViewSpec) error {
	if cur.V == "" {
		if cur.P != "" || cur.O != 0 {
			return domainError(bio.ErrCursorMismatch, "cursor partition/offset requires a view name")
		}
		return nil
	}
	var matched *bio.WorldViewSpec
	for i := range views {
		if views[i].Name == cur.V {
			matched = &views[i]
			break
		}
	}
	if matched == nil {
		return domainError(bio.ErrCursorMismatch, fmt.Sprintf("cursor view %q is not present in query", cur.V))
	}
	if cur.P == "" {
		if cur.O != 0 {
			return domainError(bio.ErrCursorMismatch, "cursor offset requires a partition name")
		}
		return nil
	}
	if !slices.Contains(matched.Partitions, bio.WorldPartition(cur.P)) {
		return domainError(bio.ErrCursorMismatch, fmt.Sprintf("cursor partition %q is not in view %q", cur.P, cur.V))
	}
	return nil
}

// worldMultiView implements the SB-2 federated multi-view world contract (§2.1–§2.5):
//   - validates query, views, mutual exclusion, as_of, and wmc2: cursor before any ledger loads
//   - preserves as_of across wmc2: pagination (eliminating midnight & DST drift, R7)
//   - enforces tenant firewall across ALL selectors & cwd switches (P0-1)
//   - resolves peers metadata-only so all peer I/O runs inside worldGate workers (P1-5)
//   - denies revoked peers & purges both .bin and .bad-* skeletons by configured entity ID (P1-6)
//   - uses SBWS01 zero-plaintext reader-side skeleton hydration with immutable SkeletonStore (P1-8)
//   - enforces budget_bytes (including Text) with real (entity, V, P, O) cursor resume (P1-9)
//   - enforces strict WorldCoverage.Finalize() accounting and complete Spotlighting (P1-12)
func (e *Engine) worldMultiView(ctx context.Context, cs callSession, selector string, raw []byte) (bio.WorldMultiViewSnapshot, error) {
	sess := cs.sess
	if ctx == nil {
		ctx = context.Background()
	}
	if hasLegacyWorldFilterPayload(raw) {
		return bio.WorldMultiViewSnapshot{}, domainError(bio.ErrInvalidRequest, "views cannot be combined with legacy single-view filter fields or due_only")
	}
	var q bio.WorldMultiViewQuery
	if err := json.Unmarshal(raw, &q); err != nil {
		return bio.WorldMultiViewSnapshot{}, err
	}
	if selector == "" {
		selector = "@here"
	}
	q.Selector = selector
	if err := q.Validate(); err != nil {
		return bio.WorldMultiViewSnapshot{}, err
	}

	nowFn := time.Now
	if e.Bio != nil && e.Bio.Clock != nil {
		nowFn = e.Bio.Clock
	}

	// Resolve as_of and validate wmc2: cursor (R7: continuation preserves cur.D).
	var asOf bio.WorldAsOf
	var cur bio.WorldCursorV2
	hasCur := false
	if tok := strings.TrimSpace(q.Cursor); tok != "" {
		var err error
		cur, err = bio.DecodeWorldCursorV2(tok)
		if err != nil {
			return bio.WorldMultiViewSnapshot{}, err
		}
		if err := validateCursorPositionAgainstViews(cur, q.Views); err != nil {
			return bio.WorldMultiViewSnapshot{}, err
		}
		asOf, err = bio.ParseWorldAsOf(cur.D, nowFn(), time.Local)
		if err != nil {
			return bio.WorldMultiViewSnapshot{}, domainError(bio.ErrCursorMismatch, "cursor as_of invalid")
		}
		if strings.TrimSpace(q.AsOf) != "" {
			explicitAsOf, aErr := bio.ParseWorldAsOf(q.AsOf, nowFn(), time.Local)
			if aErr != nil || explicitAsOf.Label != asOf.Label {
				return bio.WorldMultiViewSnapshot{}, domainError(bio.ErrCursorMismatch, "as_of does not match cursor")
			}
		}
		wantQ := bio.MultiViewQueryDigest(selector, q.Views, asOf.Label, bio.FoldRev)
		if cur.Q != wantQ {
			return bio.WorldMultiViewSnapshot{}, domainError(bio.ErrCursorMismatch, "multi-view world cursor query digest mismatch")
		}
		hasCur = true
	} else {
		var err error
		asOf, err = bio.ParseWorldAsOf(q.AsOf, nowFn(), time.Local)
		if err != nil {
			return bio.WorldMultiViewSnapshot{}, err
		}
	}

	queryDigest := bio.MultiViewQueryDigest(selector, q.Views, asOf.Label, bio.FoldRev)
	budget := q.BudgetBytes
	if budget <= 0 {
		budget = defaultMultiWorldMCPBudget
	}
	perEntityTimeout := e.WorldEntityTimeout
	if perEntityTimeout <= 0 {
		perEntityTimeout = defaultWorldEntityTimeout
	}
	wallBudget := e.WorldWallTimeout
	if wallBudget <= 0 {
		wallBudget = defaultWorldWallMCP
	}
	if q.DeadlineMS > 0 {
		wallBudget = time.Duration(q.DeadlineMS) * time.Millisecond
	}

	wallCtx, wallCancel := context.WithTimeout(ctx, wallBudget)
	defer wallCancel()

	// P0-1: Verify base session tenant whenever cwd/workspace switched so it is
	// enforced against EVERY target (including explicit non-@here selectors).
	var baseTenant string
	if cs.wsSwitched && !cs.baseAmbiguous {
		var bErr error
		baseTenant, bErr = e.resolveCallerTenantBounded(wallCtx, cs.baseSess)
		if bErr != nil {
			return bio.WorldMultiViewSnapshot{}, bErr
		}
	}

	// P1-8 & P1-5: Snapshot immutable caller-side SkeletonStore (paths + allowCacheWrite)
	// inside bounded I/O and close callerHome BEFORE launching workers so no ungated
	// disk I/O runs on the request goroutine and overdue workers never touch a closed Home.
	var callerSkelStore bio.SkeletonStore
	if hereEnts := sess.ListEntities(); len(hereEnts) > 0 {
		for _, he := range hereEnts {
			if isHereBound(he) && he.RootPath != "" && he.Online {
				hereCopy := he
				if st, sErr := runBoundedIO(wallCtx, perEntityTimeout, func(ioCtx context.Context) (bio.SkeletonStore, error) {
					if e.testCallerHomeOpenHook != nil {
						e.testCallerHomeOpenHook(ioCtx, hereCopy.RootPath)
						if err := ioCtx.Err(); err != nil {
							return bio.SkeletonStore{}, err
						}
					}
					ch, cErr := store.OpenHome(hereCopy.RootPath, false, sess.Options().UserHome)
					if cErr != nil {
						return bio.SkeletonStore{}, cErr
					}
					ss := bio.SkeletonStoreFromHome(ch, e.allowCacheWrite(hereCopy))
					_ = ch.Close()
					return ss, nil
				}); sErr == nil {
					callerSkelStore = st
				} else if e.testCallerHomeOpenHook != nil && (errors.Is(sErr, context.DeadlineExceeded) || bio.ErrorPayload(sErr).Code == bio.ErrEntityOffline) {
					// If caller @here home itself timed out on open, surface timeout cleanly when @here is targeted.
					if selector == "@here" || selector == "@peers" {
						return bio.WorldMultiViewSnapshot{}, sErr
					}
				}
				break
			}
		}
	}

	// P1-5 & P1-6: Resolve targets inside bounded I/O with ZERO peer disk I/O before worldGate.
	var targets []route.BoundEntity
	var initialFaults []bio.WorldEntityFault
	isGroup := selector == "@peers" || selector == "*"
	type peerMetaRes struct {
		ts []route.BoundEntity
		es []route.SessionRootError
	}
	if selector == "@peers" {
		pm, rErr := runBoundedIO(wallCtx, perEntityTimeout, func(ioCtx context.Context) (peerMetaRes, error) {
			if e.testResolveTargetHook != nil {
				e.testResolveTargetHook(ioCtx, selector)
				if err := ioCtx.Err(); err != nil {
					return peerMetaRes{}, err
				}
			}
			ts, es, err := sess.ResolvePeersMetadataOnly(ioCtx)
			return peerMetaRes{ts: ts, es: es}, err
		})
		if rErr != nil {
			return bio.WorldMultiViewSnapshot{}, rErr
		}
		targets = pm.ts
		for _, er := range pm.es {
			initialFaults = append(initialFaults, bio.WorldEntityFault{
				Handle: er.Handle, EntityID: er.EntityID, Class: bio.FaultTimedOut, Phase: "bind", Code: er.Code, Message: er.Message,
			})
		}
	} else if selector == "*" {
		ts, es, rErr := resolveGroupTargetsCtx(wallCtx, sess, selector, "", true)
		if rErr != nil {
			return bio.WorldMultiViewSnapshot{}, rErr
		}
		targets = ts
		seenEID := make(map[string]bool, len(targets))
		for _, t := range targets {
			if t.EntityID != "" {
				seenEID[t.EntityID] = true
			}
		}
		// Include any declared outbound peers not in ListEntities (e.g. revoked at open time)
		// inside bounded I/O so they are checked inside worldGate, counted as Denied, and skeleton-purged (P1-6).
		if pm, pErr := runBoundedIO(wallCtx, perEntityTimeout, func(ioCtx context.Context) (peerMetaRes, error) {
			pts, pes, err := sess.ResolvePeersMetadataOnly(ioCtx)
			return peerMetaRes{ts: pts, es: pes}, err
		}); pErr == nil {
			for _, pt := range pm.ts {
				if pt.EntityID != "" && !seenEID[pt.EntityID] {
					seenEID[pt.EntityID] = true
					targets = append(targets, pt)
				}
			}
		}
		for _, er := range es {
			cls := bio.FaultFailed
			if er.Code == bio.ErrPeerUnauthorized || er.Code == bio.ErrPeerScopeDenied || er.Code == bio.ErrTenantIsolation {
				cls = bio.FaultDenied
			} else if er.Code == bio.ErrEntityOffline {
				cls = bio.FaultTimedOut
			}
			initialFaults = append(initialFaults, bio.WorldEntityFault{
				Handle: er.Handle, EntityID: er.EntityID, Class: cls, Phase: "bind", Code: er.Code, Message: er.Message,
			})
		}
	} else {
		// P1-5: Single-entity selector (including path: via ResolvePathLedger) runs inside bounded I/O!
		b, rErr := runBoundedIO(wallCtx, perEntityTimeout, func(ioCtx context.Context) (route.BoundEntity, error) {
			if e.testResolveTargetHook != nil {
				e.testResolveTargetHook(ioCtx, selector)
				if err := ioCtx.Err(); err != nil {
					return route.BoundEntity{}, err
				}
			}
			return sess.ResolveReadTarget(selector)
		})
		if rErr != nil {
			return bio.WorldMultiViewSnapshot{}, rErr
		}
		targets = []route.BoundEntity{b}
	}

	nonce, err := GenerateSpotlightingNonce()
	if err != nil {
		return bio.WorldMultiViewSnapshot{}, err
	}

	hydrator := bio.SkeletonHydrator{
		Store: callerSkelStore,
		Now:   nowFn(),
	}

	foldOne := func(entCtx context.Context, bound route.BoundEntity, verifiedTenant string) mvWorkerResult {
		if e.testWorldFoldHook != nil {
			e.testWorldFoldHook(entCtx, bound)
			if err := entCtx.Err(); err != nil {
				return mvWorkerResult{
					hasFault: true,
					fault: bio.WorldEntityFault{
						Handle: bound.Handle, EntityID: bound.EntityID,
						Class: bio.FaultTimedOut, Phase: "fold", Code: bio.ErrEntityOffline,
						Message: "entity world fold timed out: " + err.Error(),
					},
				}
			}
		}
		scanStarted := nowFn()
		h, liveBound, hyd, bErr := sess.BindVerifiedHydrated(entCtx, bound, hydrator)
		if bErr != nil {
			ep := bio.ErrorPayload(bErr)
			purgeID := liveBound.EntityID
			if purgeID == "" {
				purgeID = bound.EntityID
			}
			// P1-11: Do not expose newly discovered cfg.EntityID in faults if caller did
			// not already know it (e.g. path: target failing before visibility was proven).
			faultEID := bound.EntityID
			if errors.Is(bErr, context.DeadlineExceeded) || errors.Is(bErr, context.Canceled) {
				return mvWorkerResult{
					hasFault: true,
					fault: bio.WorldEntityFault{
						Handle: bound.Handle, EntityID: faultEID,
						Class: bio.FaultTimedOut, Phase: "bind", Code: bio.ErrEntityOffline, Message: bErr.Error(),
					},
				}
			}
			if ep.Code == bio.ErrEntityNotFound {
				bio.DeleteWorldSkeleton(callerSkelStore, purgeID)
				// P1-11: HiddenDropped is strictly for roster/group selectors; explicit single selectors fail with generic E_ENTITY_NOT_FOUND.
				if !isGroup {
					return mvWorkerResult{fatalErr: domainError(bio.ErrEntityNotFound, "entity not found or unavailable")}
				}
				return mvWorkerResult{hiddenDropped: true}
			}
			if ep.Code == bio.ErrPeerUnauthorized || ep.Code == bio.ErrPeerScopeDenied {
				bio.DeleteWorldSkeleton(callerSkelStore, purgeID)
				if !isGroup {
					return mvWorkerResult{fatalErr: bErr}
				}
				return mvWorkerResult{
					hasFault: true,
					fault: bio.WorldEntityFault{
						Handle: bound.Handle, EntityID: purgeID,
						Class: bio.FaultDenied, Phase: "bind", Code: ep.Code, Message: ep.Message,
					},
				}
			}
			if ep.Code == bio.ErrTenantIsolation {
				bio.DeleteWorldSkeleton(callerSkelStore, purgeID)
				if !isGroup || selector == "@peers" {
					return mvWorkerResult{fatalErr: bErr}
				}
				return mvWorkerResult{
					hasFault: true,
					fault: bio.WorldEntityFault{
						Handle: bound.Handle, EntityID: purgeID,
						Class: bio.FaultDenied, Phase: "bind", Code: ep.Code, Message: ep.Message,
					},
				}
			}
			return mvWorkerResult{
				hasFault: true,
				fault: bio.WorldEntityFault{
					Handle: bound.Handle, EntityID: faultEID,
					Class: bio.FaultFailed, Phase: "bind", Code: ep.Code, Message: ep.Message,
				},
			}
		}
		defer h.Close()

		// EmptyIntersection peer scope counts as FaultDenied (never OK-empty!) and deletes skeleton (§2.1).
		if liveBound.PeerScope != nil && liveBound.PeerScope.EmptyIntersection {
			bio.DeleteWorldSkeleton(callerSkelStore, liveBound.EntityID)
			return mvWorkerResult{
				hasFault: true,
				fault: bio.WorldEntityFault{
					Handle: bound.Handle, EntityID: liveBound.EntityID,
					Class: bio.FaultDenied, Phase: "bind", Code: bio.ErrPeerScopeDenied,
					Message: "bilateral peer scope intersection is empty",
				},
			}
		}

		cfg, cfgErr := bio.OpenConfig(h)
		if cfgErr != nil {
			return mvWorkerResult{
				hasFault: true,
				fault: bio.WorldEntityFault{
					Handle: bound.Handle, EntityID: liveBound.EntityID,
					Class: bio.FaultFailed, Phase: "load", Code: bio.ErrorPayload(cfgErr).Code, Message: cfgErr.Error(),
				},
			}
		}
		cfg.DisplayName = liveBound.Name
		cfg.Tenant = liveBound.Tenant

		// P0-1: Enforce BOTH verified caller tenant AND base session tenant (after cwd switch) on EVERY target.
		targetTenant := strings.TrimSpace(cfg.Tenant)
		checkTenant := func(expected string, reason string) *bio.Error {
			if expected != "" && targetTenant != "" && targetTenant != expected {
				return &bio.Error{
					Code:    bio.ErrTenantIsolation,
					Message: fmt.Sprintf("cross-tenant %s from %q to %q is forbidden", reason, expected, targetTenant),
					Detail:  map[string]any{"caller_tenant": expected, "target_tenant": targetTenant},
				}
			}
			return nil
		}
		if tErr := checkTenant(baseTenant, "cwd/workspace switch"); tErr != nil {
			bio.DeleteWorldSkeleton(callerSkelStore, cfg.EntityID)
			return mvWorkerResult{fatalErr: tErr}
		}
		if tErr := checkTenant(verifiedTenant, selector+" access"); tErr != nil {
			bio.DeleteWorldSkeleton(callerSkelStore, cfg.EntityID)
			if !isGroup || selector == "@peers" {
				return mvWorkerResult{fatalErr: tErr}
			}
			return mvWorkerResult{
				hasFault: true,
				fault: bio.WorldEntityFault{
					Handle: bound.Handle, EntityID: cfg.EntityID,
					Class: bio.FaultDenied, Phase: "bind", Code: bio.ErrTenantIsolation,
					Message: "cross-tenant entity denied",
				},
			}
		}

		isHere := isHereBound(liveBound)
		effRole := effectiveReadRole(liveBound, isHere)
		// R11: strictly NEVER write caches into peer directories.
		allowCache := effRole != "peer" && e.allowCacheWrite(liveBound)

		// 1. Try SBWS01 hot path if hydration yielded a verified SkeletonView matching live PeerScope.
		if hyd != nil && hyd.Skeleton != nil && hyd.Skeleton.CheckScope(liveBound.PeerScope) {
			vRes, loadedEntries, laws, hotOK, hErr := e.Bio.ProjectFromSkeleton(
				entCtx, h, cfg, hyd.Skeleton, hyd.Listing, liveBound.PeerScope, q.Views, asOf,
			)
			if hErr != nil {
				cls := bio.FaultFailed
				if errors.Is(hErr, context.DeadlineExceeded) || errors.Is(hErr, context.Canceled) {
					cls = bio.FaultTimedOut
				}
				return mvWorkerResult{
					hasFault: true,
					fault: bio.WorldEntityFault{
						Handle: bound.Handle, EntityID: cfg.EntityID,
						Class: cls, Phase: "fold", Code: bio.ErrorPayload(hErr).Code, Message: hErr.Error(),
					},
				}
			}
			if hotOK {
				ev := bio.WorldEntityViews{
					Handle:     bound.Handle,
					EntityID:   cfg.EntityID,
					RoleKind:   effRole,
					LedgerHead: hyd.Skeleton.Header.LedgerHead,
					Warnings:   hyd.Skeleton.HotWarnings(laws, liveBound.PeerScope),
					Views:      vRes,
				}
				spotlightWorldMultiViewEntity(nonce, cfg.EntityID, effRole, cfg, loadedEntries, laws, &ev)
				return mvWorkerResult{
					hasEntity: true,
					entity:    ev,
					isHere:    isHere,
					tenant:    targetTenant,
				}
			}
		}

		// 2. Cold path: ensure LoadedLedger (reuse hyd.Ledger if already loaded), persist catalog only if non-peer.
		var led *bio.LoadedLedger
		if hyd != nil && hyd.Ledger != nil {
			led = hyd.Ledger
		} else {
			var lErr error
			led, lErr = bio.LoadLedger(entCtx, h, cfg)
			if lErr != nil {
				cls := bio.FaultFailed
				if errors.Is(lErr, context.DeadlineExceeded) || errors.Is(lErr, context.Canceled) {
					cls = bio.FaultTimedOut
				}
				return mvWorkerResult{
					hasFault: true,
					fault: bio.WorldEntityFault{
						Handle: bound.Handle, EntityID: cfg.EntityID,
						Class: cls, Phase: "load", Code: bio.ErrorPayload(lErr).Code, Message: lErr.Error(),
					},
				}
			}
		}
		if allowCache && entCtx.Err() == nil {
			_ = led.PersistCatalog(h)
		}

		base, bErr2 := e.Bio.BuildWorldBase(entCtx, h, cfg, led, liveBound.PeerScope, q.Views)
		if bErr2 != nil {
			cls := bio.FaultFailed
			if errors.Is(bErr2, context.DeadlineExceeded) || errors.Is(bErr2, context.Canceled) {
				cls = bio.FaultTimedOut
			}
			return mvWorkerResult{
				hasFault: true,
				fault: bio.WorldEntityFault{
					Handle: bound.Handle, EntityID: cfg.EntityID,
					Class: cls, Phase: "fold", Code: bio.ErrorPayload(bErr2).Code, Message: bErr2.Error(),
				},
			}
		}
		base.SetAllowSessionCacheWrite(allowCache)

		vResults := make([]bio.WorldViewResult, 0, len(q.Views))
		for _, vSpec := range q.Views {
			vr, pErr := base.Project(entCtx, vSpec, asOf)
			if pErr != nil {
				cls := bio.FaultFailed
				if errors.Is(pErr, context.DeadlineExceeded) || errors.Is(pErr, context.Canceled) {
					cls = bio.FaultTimedOut
				}
				return mvWorkerResult{
					hasFault: true,
					fault: bio.WorldEntityFault{
						Handle: bound.Handle, EntityID: cfg.EntityID,
						Class: cls, Phase: "render", Code: bio.ErrorPayload(pErr).Code, Message: pErr.Error(),
					},
				}
			}
			vResults = append(vResults, vr)
		}

		entDamage, damaged := damageError(bound.Handle, cfg.EntityID, h.Path())

		// Persist SBWS01 skeleton strictly under callerSkelStore (NEVER into peer dir!) if S1==S2,
		// ctx is healthy, AllowWrite is true, AND we don't already have an up-to-date valid skeleton (P2).
		alreadyValid := hyd != nil && hyd.SkeletonWasValid && hyd.Skeleton != nil && hyd.Skeleton.CheckScope(liveBound.PeerScope)
		if callerSkelStore.AllowWrite && !alreadyValid && hyd != nil && hyd.Cacheable && hyd.Listing != nil && entCtx.Err() == nil && !damaged {
			_ = bio.PersistWorldSkeleton(entCtx, callerSkelStore, h, cfg, base, hyd.Root, hyd.Listing, hyd.Cacheable, scanStarted, e.SkeletonHooks)
		}

		ev := bio.WorldEntityViews{
			Handle:     bound.Handle,
			EntityID:   cfg.EntityID,
			RoleKind:   effRole,
			LedgerHead: base.LedgerHead(),
			Warnings:   base.Warnings(),
			Views:      vResults,
		}
		if damaged {
			ev.Warnings = append(slices.Clone(ev.Warnings), entDamage.Message)
		}
		spotlightWorldMultiViewEntity(nonce, cfg.EntityID, effRole, cfg, base.Entries(), base.Laws(), &ev)
		return mvWorkerResult{
			hasEntity: true,
			entity:    ev,
			isHere:    isHere,
			tenant:    targetTenant,
		}
	}

	results := make([]mvWorkerResult, len(targets))
	hereIdx := -1
	for i, b := range targets {
		if isHereBound(b) {
			hereIdx = i
			break
		}
	}

	callerTenant := ""
	tenantVerified := false
	hereFailed := false
	if hereIdx >= 0 {
		// P2: @here uses a dedicated semaphore-bypass lane so 16 hung peers can never starve @here.
		results[hereIdx] = e.runWorldTargetMV(wallCtx, targets[hereIdx], perEntityTimeout, true, func(c context.Context, b route.BoundEntity) mvWorkerResult {
			return foldOne(c, b, "")
		})
		if results[hereIdx].fatalErr != nil {
			return bio.WorldMultiViewSnapshot{}, results[hereIdx].fatalErr
		}
		if results[hereIdx].hasFault {
			hereFailed = true
		} else if results[hereIdx].hasEntity {
			callerTenant = results[hereIdx].tenant
			tenantVerified = true
			if cs.wsSwitched && !cs.baseAmbiguous && baseTenant != "" && callerTenant != "" && callerTenant != baseTenant {
				return bio.WorldMultiViewSnapshot{}, domainError(bio.ErrTenantIsolation, fmt.Sprintf("cross-tenant cwd/workspace switch from %q to %q is forbidden", baseTenant, callerTenant))
			}
		}
	} else {
		// P0-1: When @here is NOT among targets (explicit <handle>, @id:..., path:..., or * without @here),
		// ALWAYS resolve & verify caller tenant BEFORE any fold! Never pass an unverified "" tenant!
		t, tErr := e.resolveCallTenantBounded(wallCtx, cs)
		if tErr != nil {
			return bio.WorldMultiViewSnapshot{}, tErr
		}
		callerTenant = t
		tenantVerified = !cs.ambiguousHere
	}

	var remaining []int
	if !hereFailed {
		if selector == "*" && callerTenant == "" {
			seenTenants := map[string]bool{}
			for _, b := range targets {
				if t := strings.TrimSpace(b.Tenant); t != "" {
					seenTenants[t] = true
				}
			}
			if len(seenTenants) >= 2 {
				return bio.WorldMultiViewSnapshot{}, domainError(bio.ErrTenantIsolation, "wildcard query across multiple distinct non-empty tenants is forbidden; pass cwd, workspace, or an explicit entity handle")
			}
		}
		for i := range targets {
			if i == hereIdx {
				continue
			}
			remaining = append(remaining, i)
		}
	} else {
		// @here failed: mark remaining targets as Denied (fail closed on unverified tenant).
		for i := range targets {
			if i == hereIdx {
				continue
			}
			results[i] = mvWorkerResult{
				hasFault: true,
				fault: bio.WorldEntityFault{
					Handle: targets[i].Handle, EntityID: targets[i].EntityID,
					Class: bio.FaultDenied, Phase: "bind", Code: bio.ErrEntityChanged,
					Message: "caller @here tenant could not be verified",
				},
			}
		}
	}

	if len(remaining) > 0 {
		// P0-1: Only attach WithVerifiedCallerTenant when callerTenant was actually verified!
		peerCtx := wallCtx
		if tenantVerified {
			peerCtx = route.WithVerifiedCallerTenant(wallCtx, sess, callerTenant)
		}
		workers := worldWorkerCount(len(remaining))
		jobs := make(chan int, len(remaining))
		for _, idx := range remaining {
			jobs <- idx
		}
		close(jobs)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					if wallCtx.Err() != nil {
						results[idx] = mvWorkerResult{
							hasFault: true,
							fault: bio.WorldEntityFault{
								Handle: targets[idx].Handle, EntityID: targets[idx].EntityID,
								Class: bio.FaultTimedOut, Phase: "queued", Code: bio.ErrEntityOffline,
								Message: "wall-clock deadline reached before target started",
							},
						}
						continue
					}
					results[idx] = e.runWorldTargetMV(peerCtx, targets[idx], perEntityTimeout, false, func(c context.Context, b route.BoundEntity) mvWorkerResult {
						return foldOne(c, b, callerTenant)
					})
				}
			}()
		}
		wg.Wait()
	}

	type healthyItem struct {
		ev     bio.WorldEntityViews
		isHere bool
	}
	var healthy []healthyItem
	faults := slices.Clone(initialFaults)
	cov := bio.WorldCoverage{
		Targets: len(targets) + len(initialFaults),
	}
	for _, f := range initialFaults {
		switch f.Class {
		case bio.FaultDenied:
			cov.Denied++
		case bio.FaultTimedOut:
			cov.TimedOut++
		default:
			cov.Failed++
		}
	}

	seenPeerTenants := map[string]bool{}
	for _, r := range results {
		if r.fatalErr != nil {
			return bio.WorldMultiViewSnapshot{}, r.fatalErr
		}
		if r.hiddenDropped {
			cov.HiddenDropped++
			continue
		}
		if r.hasFault {
			faults = append(faults, r.fault)
			switch r.fault.Class {
			case bio.FaultDenied:
				cov.Denied++
			case bio.FaultTimedOut:
				cov.TimedOut++
			default:
				cov.Failed++
			}
			continue
		}
		if r.hasEntity {
			if callerTenant == "" && r.tenant != "" {
				seenPeerTenants[r.tenant] = true
				if len(seenPeerTenants) >= 2 {
					return bio.WorldMultiViewSnapshot{}, domainError(bio.ErrTenantIsolation, fmt.Sprintf("cross-tenant %s access across multiple distinct non-empty tenants is forbidden", selector))
				}
			}
			cov.OK++
			healthy = append(healthy, healthyItem{ev: r.entity, isHere: r.isHere})
		} else {
			cov.Failed++
			faults = append(faults, bio.WorldEntityFault{
				Class: bio.FaultFailed, Phase: "fold", Code: bio.ErrInternal, Message: "empty worker result",
			})
		}
	}

	slices.SortFunc(healthy, func(a, b healthyItem) int {
		return compareMultiWorldSortKey(a.isHere, bio.CanonicalCursorHandle(a.ev.Handle), a.ev.EntityID, b.isHere, bio.CanonicalCursorHandle(b.ev.Handle), b.ev.EntityID)
	})
	slices.SortFunc(faults, func(a, b bio.WorldEntityFault) int {
		if n := strings.Compare(a.Handle, b.Handle); n != 0 {
			return n
		}
		if n := strings.Compare(a.EntityID, b.EntityID); n != 0 {
			return n
		}
		return strings.Compare(a.Code, b.Code)
	})
	cov.Faults = spotlightWorldEntityFaults(nonce, faults)
	if err := cov.Finalize(); err != nil {
		return bio.WorldMultiViewSnapshot{}, err
	}

	// P1-9: Apply wmc2: cursor resumption (entity + V/P/O) & snapshot_drift detection.
	startIdx := 0
	resumingSameEntity := false
	snapshotDrift := false
	if hasCur {
		startIdx = len(healthy)
		for i, it := range healthy {
			cmp := compareMultiWorldSortKey(it.isHere, bio.CanonicalCursorHandle(it.ev.Handle), it.ev.EntityID, cur.T, cur.N, cur.E)
			if cmp == 0 {
				if cur.H != "" && bio.ShortHead16(it.ev.LedgerHead) != cur.H {
					// Entity ledger head drifted: flag snapshot_drift and restart from this entity's first view (§2.2).
					snapshotDrift = true
					startIdx = i
				} else if cur.V != "" {
					// Mid-entity continuation: resume inside this entity at (cur.V, cur.P, cur.O).
					resumingSameEntity = true
					startIdx = i
				} else {
					startIdx = i + 1
				}
				break
			}
			if cmp > 0 {
				startIdx = i
				break
			}
		}
	}

	// P1-9: Pack healthy[startIdx:] strictly within budget_bytes (counting BOTH JSON AND Text),
	// paginating within an entity via (V, P, O) whenever a single entity exceeds budget_bytes.
	baseSnap := bio.WorldMultiViewSnapshot{
		AsOf:          asOf.Label,
		FoldRev:       bio.FoldRev,
		Coverage:      cov,
		Entities:      []bio.WorldEntityViews{},
		SnapshotDrift: snapshotDrift,
	}
	baseSnap.Text = bio.RenderWorldMultiViewText(baseSnap)
	baseOverhead := len(encode(baseSnap)) + 160 // reserve cursor framing overhead

	entityTotalCost := func(ev bio.WorldEntityViews) int {
		probe := bio.WorldMultiViewSnapshot{
			AsOf:     asOf.Label,
			FoldRev:  bio.FoldRev,
			Coverage: cov,
			Entities: []bio.WorldEntityViews{ev},
		}
		txtLen := len(bio.RenderWorldMultiViewText(probe)) - len(baseSnap.Text)
		if txtLen < 0 {
			txtLen = 0
		}
		return len(encode(ev)) + txtLen + 2
	}

	var pageEntities []bio.WorldEntityViews
	var nextCursor string
	used := baseOverhead

	for i := startIdx; i < len(healthy); i++ {
		it := healthy[i]
		candEV := it.ev
		baseV, baseP, baseO := "", "", 0
		if i == startIdx && resumingSameEntity {
			// Verify cur.O does not exceed actual partition size on unchanged ledger head (reject tampered O).
			if cur.P != "" {
				pLen := entityPartitionItemCount(it.ev, cur.V, bio.WorldPartition(cur.P))
				if cur.O > pLen {
					return bio.WorldMultiViewSnapshot{}, domainError(bio.ErrCursorMismatch, "cursor offset exceeds partition length")
				}
			}
			sliced, hasAny := sliceEntityFromCursor(it.ev, cur.V, cur.P, cur.O)
			if !hasAny {
				continue
			}
			candEV = sliced
			baseV, baseP, baseO = cur.V, cur.P, cur.O
		}

		cost := entityTotalCost(candEV)
		if len(pageEntities) > 0 && used+cost > budget {
			// Emit entity-boundary cursor pointing to the last fully emitted entity.
			last := healthy[i-1]
			tok, cErr := bio.EncodeWorldCursorV2(bio.WorldCursorV2{
				Q: queryDigest,
				D: asOf.Label,
				T: last.isHere,
				N: bio.CanonicalCursorHandle(last.ev.Handle),
				E: last.ev.EntityID,
				H: bio.ShortHead16(last.ev.LedgerHead),
			})
			if cErr != nil {
				return bio.WorldMultiViewSnapshot{}, cErr
			}
			nextCursor = tok
			break
		}

		if len(pageEntities) == 0 && used+cost > budget {
			// Single entity exceeds remaining budget: pack as many views/partitions/items as fit
			// (always >= 1 item for forward progress) and emit a mid-entity (V, P, O) cursor!
			avail := max(128, budget-used)
			fitted, nV, nP, nO, moreInEnt := truncateEntityToBudget(candEV, avail, baseV, baseP, baseO, entityTotalCost)
			pageEntities = append(pageEntities, fitted)
			if moreInEnt {
				tok, cErr := bio.EncodeWorldCursorV2(bio.WorldCursorV2{
					Q: queryDigest,
					D: asOf.Label,
					T: it.isHere,
					N: bio.CanonicalCursorHandle(it.ev.Handle),
					E: it.ev.EntityID,
					H: bio.ShortHead16(it.ev.LedgerHead),
					V: nV,
					P: nP,
					O: nO,
				})
				if cErr != nil {
					return bio.WorldMultiViewSnapshot{}, cErr
				}
				nextCursor = tok
				break
			}
			used += entityTotalCost(fitted)
			continue
		}

		used += cost
		pageEntities = append(pageEntities, candEV)
	}

	if pageEntities == nil {
		pageEntities = []bio.WorldEntityViews{}
	}

	out := bio.WorldMultiViewSnapshot{
		AsOf:          asOf.Label,
		FoldRev:       bio.FoldRev,
		Coverage:      cov,
		Entities:      pageEntities,
		SnapshotDrift: snapshotDrift,
		NextCursor:    nextCursor,
	}
	out.Text = bio.RenderWorldMultiViewText(out)
	return out, nil
}

// --- Mid-entity (V, P, O) pagination helpers (P1-9) ---

func viewPartitionItemCount(vw bio.WorldViewResult, p bio.WorldPartition) int {
	switch p {
	case bio.PartDue:
		return len(vw.DueReviews)
	case bio.PartContested:
		return len(vw.Contested)
	case bio.PartContestedLaws:
		return len(vw.ContestedLaws)
	case bio.PartActive:
		n := 0
		for _, ts := range vw.Topics {
			n += len(ts.Claims)
		}
		return n
	case bio.PartGrain:
		return len(vw.Grain)
	case bio.PartLaws:
		n := 0
		for _, rules := range vw.LawsByScope {
			n += len(rules)
		}
		return n
	case bio.PartSessions:
		if vw.Focus != nil {
			return len(vw.Focus.RecentSessions)
		}
		return 0
	case bio.PartFocus:
		if vw.Focus != nil {
			return len(vw.Focus.HotAnchors)
		}
		return 0
	default:
		return 0
	}
}

func entityPartitionItemCount(ev bio.WorldEntityViews, viewName string, p bio.WorldPartition) int {
	for _, vw := range ev.Views {
		if vw.Name == viewName {
			return viewPartitionItemCount(vw, p)
		}
	}
	return 0
}

func sliceTopics(topics []bio.WorldTopicState, start, end int) []bio.WorldTopicState {
	if start >= end {
		return nil
	}
	var out []bio.WorldTopicState
	idx := 0
	for _, ts := range topics {
		tsEnd := idx + len(ts.Claims)
		if tsEnd <= start {
			idx = tsEnd
			continue
		}
		if idx >= end {
			break
		}
		lo := max(0, start-idx)
		hi := min(len(ts.Claims), end-idx)
		if lo < hi {
			cp := ts
			cp.Claims = slices.Clone(ts.Claims[lo:hi])
			out = append(out, cp)
		}
		idx = tsEnd
	}
	return out
}

func sliceLawsMap(laws map[string][]bio.StandingLaw, start, end int) map[string][]bio.StandingLaw {
	if start >= end || len(laws) == 0 {
		return nil
	}
	scopes := make([]string, 0, len(laws))
	for sc := range laws {
		scopes = append(scopes, sc)
	}
	slices.Sort(scopes)
	out := map[string][]bio.StandingLaw{}
	idx := 0
	for _, sc := range scopes {
		rules := laws[sc]
		rEnd := idx + len(rules)
		if rEnd <= start {
			idx = rEnd
			continue
		}
		if idx >= end {
			break
		}
		lo := max(0, start-idx)
		hi := min(len(rules), end-idx)
		if lo < hi {
			out[sc] = slices.Clone(rules[lo:hi])
		}
		idx = rEnd
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sliceViewPartitionRange(dst *bio.WorldViewResult, src bio.WorldViewResult, p bio.WorldPartition, start, end int) {
	if start >= end {
		return
	}
	switch p {
	case bio.PartDue:
		hi := min(end, len(src.DueReviews))
		if start < hi {
			dst.DueReviews = slices.Clone(src.DueReviews[start:hi])
		}
	case bio.PartContested:
		hi := min(end, len(src.Contested))
		if start < hi {
			dst.Contested = slices.Clone(src.Contested[start:hi])
		}
	case bio.PartContestedLaws:
		hi := min(end, len(src.ContestedLaws))
		if start < hi {
			dst.ContestedLaws = slices.Clone(src.ContestedLaws[start:hi])
		}
	case bio.PartActive:
		dst.Topics = sliceTopics(src.Topics, start, end)
	case bio.PartGrain:
		hi := min(end, len(src.Grain))
		if start < hi {
			dst.Grain = slices.Clone(src.Grain[start:hi])
		}
	case bio.PartLaws:
		dst.LawsByScope = sliceLawsMap(src.LawsByScope, start, end)
	case bio.PartSessions:
		if src.Focus != nil {
			hi := min(end, len(src.Focus.RecentSessions))
			if start < hi {
				if dst.Focus == nil {
					dst.Focus = &bio.WorldFocus{}
				}
				dst.Focus.RecentSessions = slices.Clone(src.Focus.RecentSessions[start:hi])
			}
		}
	case bio.PartFocus:
		if src.Focus != nil {
			hi := min(end, len(src.Focus.HotAnchors))
			if start < hi {
				if dst.Focus == nil {
					dst.Focus = &bio.WorldFocus{}
				}
				dst.Focus.HotAnchors = slices.Clone(src.Focus.HotAnchors[start:hi])
			}
		}
	}
}

func sliceEntityFromCursor(ev bio.WorldEntityViews, curV, curP string, curO int) (bio.WorldEntityViews, bool) {
	out := ev
	out.Views = nil
	foundView := curV == ""
	hasAny := false
	for _, vw := range ev.Views {
		if !foundView {
			if vw.Name != curV {
				continue
			}
			foundView = true
			if curP == "" {
				out.Views = append(out.Views, vw)
				hasAny = true
				continue
			}
			trimmed := bio.WorldViewResult{
				Name:        vw.Name,
				TotalActive: vw.TotalActive,
				TotalFolded: vw.TotalFolded,
				Omitted:     vw.Omitted,
				Truncated:   vw.Truncated,
			}
			foundPart := false
			viewHasItems := false
			for _, p := range mvPartitionOrder {
				cnt := viewPartitionItemCount(vw, p)
				if !foundPart {
					if string(p) != curP {
						continue
					}
					foundPart = true
					if curO < cnt {
						sliceViewPartitionRange(&trimmed, vw, p, curO, cnt)
						viewHasItems = true
					}
					continue
				}
				if cnt > 0 {
					sliceViewPartitionRange(&trimmed, vw, p, 0, cnt)
					viewHasItems = true
				}
			}
			if viewHasItems {
				out.Views = append(out.Views, trimmed)
				hasAny = true
			}
			continue
		}
		out.Views = append(out.Views, vw)
		hasAny = true
	}
	return out, hasAny
}

func truncateEntityToBudget(
	ev bio.WorldEntityViews,
	maxBytes int,
	baseV, baseP string,
	baseO int,
	costFn func(bio.WorldEntityViews) int,
) (fitted bio.WorldEntityViews, nextV, nextP string, nextO int, more bool) {
	fitted = ev
	fitted.Views = nil
	totalKeptItems := 0

	for vi, vw := range ev.Views {
		partBaseO := func(p bio.WorldPartition) int {
			if vi == 0 && baseV == vw.Name && baseP == string(p) {
				return baseO
			}
			return 0
		}
		built := bio.WorldViewResult{
			Name:        vw.Name,
			TotalActive: vw.TotalActive,
			TotalFolded: vw.TotalFolded,
			Omitted:     vw.Omitted,
			Truncated:   vw.Truncated,
		}
		viewTouched := false
		for _, p := range mvPartitionOrder {
			cnt := viewPartitionItemCount(vw, p)
			if cnt == 0 {
				continue
			}
			// Try keeping whole partition first; if over budget, binary-search/step items.
			candView := built
			sliceViewPartitionRange(&candView, vw, p, 0, cnt)
			candEV := fitted
			candEV.Views = append(slices.Clone(fitted.Views), candView)
			if costFn(candEV) <= maxBytes {
				built = candView
				totalKeptItems += cnt
				viewTouched = true
				continue
			}
			// Fit prefix [0..k) within maxBytes (always >= 1 item if totalKeptItems == 0).
			lo, hi := 0, cnt
			if totalKeptItems == 0 {
				lo = 1
			}
			best := lo
			for lo <= hi {
				mid := (lo + hi) / 2
				tryV := built
				sliceViewPartitionRange(&tryV, vw, p, 0, mid)
				tryEV := fitted
				tryEV.Views = append(slices.Clone(fitted.Views), tryV)
				if costFn(tryEV) <= maxBytes {
					best = mid
					lo = mid + 1
				} else {
					hi = mid - 1
				}
			}
			if best == cnt {
				sliceViewPartitionRange(&built, vw, p, 0, cnt)
				totalKeptItems += cnt
				viewTouched = true
				continue
			}
			if best > 0 {
				sliceViewPartitionRange(&built, vw, p, 0, best)
				built.Truncated = true
				fitted.Views = append(fitted.Views, built)
				return fitted, vw.Name, string(p), partBaseO(p) + best, true
			}
			// best == 0 (already kept items in an earlier view/partition): stop right before (vw.Name, p, 0).
			if viewTouched {
				built.Truncated = true
				fitted.Views = append(fitted.Views, built)
			}
			return fitted, vw.Name, string(p), partBaseO(p), true
		}
		if viewTouched {
			fitted.Views = append(fitted.Views, built)
		} else {
			// Empty view (0 items across all partitions): preserve metadata (TotalActive/TotalFolded/Omitted)
			// unless we already kept earlier views and adding this empty view exceeds maxBytes.
			candEV := fitted
			candEV.Views = append(slices.Clone(fitted.Views), built)
			if len(fitted.Views) == 0 || costFn(candEV) <= maxBytes {
				fitted.Views = append(fitted.Views, built)
			} else {
				return fitted, vw.Name, "", 0, true
			}
		}
	}
	return fitted, "", "", 0, false
}
