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
	defaultWorldEntityTimeout = 5 * time.Second
	defaultWorldWallMCP       = 8 * time.Second
	defaultWorldWallCLI       = 30 * time.Second
)

func worldWorkerCount(targets int) int {
	return min(worldAllHardWorkers, 2*runtime.NumCPU(), max(1, targets))
}

// worldGate enforces process-wide concurrency <= worldAllHardWorkers (16) and
// tracks per-root overdue goroutines so hung NFS/SMB mounts fail fast with
// phase="stuck_io" without spawning unbounded goroutines (R2).
type worldGate struct {
	sem     chan struct{}
	mu      sync.Mutex
	overdue map[string]int
}

func newWorldGate() *worldGate {
	return &worldGate{
		sem:     make(chan struct{}, worldAllHardWorkers),
		overdue: make(map[string]int),
	}
}

func (g *worldGate) acquire(ctx context.Context, root string) (release func(), phase string, ok bool) {
	if root != "" {
		g.mu.Lock()
		stuck := g.overdue[root] > 0
		g.mu.Unlock()
		if stuck {
			return nil, "stuck_io", false
		}
	}
	select {
	case g.sem <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() {
				<-g.sem
			})
		}, "", true
	case <-ctx.Done():
		return nil, "queued", false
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
	fold func(context.Context, route.BoundEntity) mvWorkerResult,
) mvWorkerResult {
	gate := e.getWorldGate()
	release, phase, ok := gate.acquire(ctx, b.RootPath)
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
	entCtx, cancel := context.WithTimeout(ctx, limit)
	done := make(chan mvWorkerResult, 1)
	var overdueMu sync.Mutex
	var clearOverdue func()
	var finished bool

	go func() {
		defer func() {
			overdueMu.Lock()
			finished = true
			cl := clearOverdue
			overdueMu.Unlock()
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
		overdueMu.Lock()
		if !finished {
			clearOverdue = gate.markOverdue(b.RootPath)
		}
		overdueMu.Unlock()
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

// worldMultiView implements the SB-2 federated multi-view world contract (§2.1–§2.5):
//   - validates query, views, as_of, and wmc2: cursor before any ledger loads
//   - preserves as_of across wmc2: pagination (eliminating midnight drift, R7)
//   - runs bounded concurrency through process-level worldGate with stuck_io fast-fail (R2)
//   - uses SBWS01 zero-plaintext reader-side skeleton hydration with transparent cold fallback
//   - never writes to peer directories (R11) and deletes skeletons on Denied/Hidden
//   - enforces strict WorldCoverage.Finalize() accounting and fail-closed Spotlighting
func (e *Engine) worldMultiView(ctx context.Context, cs callSession, selector string, raw []byte) (bio.WorldMultiViewSnapshot, error) {
	sess := cs.sess
	if ctx == nil {
		ctx = context.Background()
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

	// Verify base session tenant if cwd/workspace switched.
	var baseTenant string
	if cs.wsSwitched && !cs.baseAmbiguous {
		var bErr error
		baseTenant, bErr = e.resolveCallerTenantBounded(wallCtx, cs.baseSess)
		if bErr != nil {
			return bio.WorldMultiViewSnapshot{}, bErr
		}
	}

	// Open caller @here Home read-only for reader-side SBWS01 skeleton storage
	// (strictly stored under callerHome.CachePath()/world_skel/, NEVER in peer dirs).
	var callerHome *store.Home
	if hereEnts := sess.ListEntities(); len(hereEnts) > 0 {
		for _, he := range hereEnts {
			if isHereBound(he) && he.RootPath != "" && he.Online {
				if ch, cErr := store.OpenHome(he.RootPath, false, sess.Options().UserHome); cErr == nil {
					callerHome = ch
					defer callerHome.Close()
				}
				break
			}
		}
	}

	// Resolve targets for single-entity vs @peers / *.
	var targets []route.BoundEntity
	var initialFaults []bio.WorldEntityFault
	isGroup := selector == "@peers" || selector == "*"
	if isGroup {
		ts, es, rErr := resolveGroupTargetsCtx(wallCtx, sess, selector, "", true)
		if rErr != nil {
			return bio.WorldMultiViewSnapshot{}, rErr
		}
		targets = ts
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
		// Single-entity selector: resolve metadata ONLY (0 catalog loads before BindVerifiedHydrated).
		b, rErr := sess.ResolveReadTarget(selector)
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
		CallerHome: callerHome,
		Now:        nowFn(),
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
			if errors.Is(bErr, context.DeadlineExceeded) || errors.Is(bErr, context.Canceled) {
				return mvWorkerResult{
					hasFault: true,
					fault: bio.WorldEntityFault{
						Handle: bound.Handle, EntityID: bound.EntityID,
						Class: bio.FaultTimedOut, Phase: "bind", Code: bio.ErrEntityOffline, Message: bErr.Error(),
					},
				}
			}
			if ep.Code == bio.ErrEntityNotFound {
				// Hidden vault in self-roster: delete reader skeleton, count HiddenDropped only (zero handle/ID leak).
				bio.DeleteWorldSkeleton(callerHome, bound.EntityID)
				return mvWorkerResult{hiddenDropped: true}
			}
			if ep.Code == bio.ErrPeerUnauthorized || ep.Code == bio.ErrPeerScopeDenied {
				bio.DeleteWorldSkeleton(callerHome, bound.EntityID)
				return mvWorkerResult{
					hasFault: true,
					fault: bio.WorldEntityFault{
						Handle: bound.Handle, EntityID: bound.EntityID,
						Class: bio.FaultDenied, Phase: "bind", Code: ep.Code, Message: ep.Message,
					},
				}
			}
			if ep.Code == bio.ErrTenantIsolation {
				bio.DeleteWorldSkeleton(callerHome, bound.EntityID)
				if selector == "@peers" {
					return mvWorkerResult{fatalErr: bErr}
				}
				return mvWorkerResult{
					hasFault: true,
					fault: bio.WorldEntityFault{
						Handle: bound.Handle, EntityID: bound.EntityID,
						Class: bio.FaultDenied, Phase: "bind", Code: ep.Code, Message: ep.Message,
					},
				}
			}
			return mvWorkerResult{
				hasFault: true,
				fault: bio.WorldEntityFault{
					Handle: bound.Handle, EntityID: bound.EntityID,
					Class: bio.FaultFailed, Phase: "bind", Code: ep.Code, Message: ep.Message,
				},
			}
		}
		defer h.Close()

		// EmptyIntersection peer scope counts as FaultDenied (never OK-empty!) and deletes skeleton (§2.1).
		if liveBound.PeerScope != nil && liveBound.PeerScope.EmptyIntersection {
			bio.DeleteWorldSkeleton(callerHome, liveBound.EntityID)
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

		if verifiedTenant != "" && cfg.Tenant != "" && cfg.Tenant != verifiedTenant {
			bio.DeleteWorldSkeleton(callerHome, cfg.EntityID)
			if selector == "@peers" {
				return mvWorkerResult{
					fatalErr: &bio.Error{
						Code:    bio.ErrTenantIsolation,
						Message: fmt.Sprintf("cross-tenant @peers access from %q to %q is forbidden", verifiedTenant, cfg.Tenant),
						Detail:  map[string]any{"caller_tenant": verifiedTenant, "target_tenant": cfg.Tenant},
					},
				}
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
				var warns []string
				if hyd.Skeleton.Header.WarnBits&1 != 0 {
					warns = append(warns, bio.WarnInvisibleUnicode)
				}
				ev := bio.WorldEntityViews{
					Handle:     bound.Handle,
					EntityID:   cfg.EntityID,
					RoleKind:   effRole,
					LedgerHead: hyd.Skeleton.Header.LedgerHead,
					Warnings:   warns,
					Views:      vRes,
				}
				spotlightWorldMultiViewEntity(nonce, cfg.EntityID, effRole, cfg, loadedEntries, laws, &ev)
				return mvWorkerResult{
					hasEntity: true,
					entity:    ev,
					isHere:    isHere,
					tenant:    strings.TrimSpace(cfg.Tenant),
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

		// Persist SBWS01 skeleton strictly under callerHome (NEVER into peer dir!) if S1==S2 and ctx healthy.
		if callerHome != nil && hyd != nil && hyd.Cacheable && hyd.Listing != nil && entCtx.Err() == nil {
			_ = bio.PersistWorldSkeleton(entCtx, callerHome, h, cfg, base, hyd.Root, hyd.Listing, hyd.Cacheable, scanStarted, e.SkeletonHooks)
		}

		ev := bio.WorldEntityViews{
			Handle:     bound.Handle,
			EntityID:   cfg.EntityID,
			RoleKind:   effRole,
			LedgerHead: base.LedgerHead(),
			Warnings:   base.Warnings(),
			Views:      vResults,
		}
		spotlightWorldMultiViewEntity(nonce, cfg.EntityID, effRole, cfg, base.Entries(), base.Laws(), &ev)
		return mvWorkerResult{
			hasEntity: true,
			entity:    ev,
			isHere:    isHere,
			tenant:    strings.TrimSpace(cfg.Tenant),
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
	hereFailed := false
	if hereIdx >= 0 {
		results[hereIdx] = e.runWorldTargetMV(wallCtx, targets[hereIdx], perEntityTimeout, func(c context.Context, b route.BoundEntity) mvWorkerResult {
			return foldOne(c, b, "")
		})
		if results[hereIdx].fatalErr != nil {
			return bio.WorldMultiViewSnapshot{}, results[hereIdx].fatalErr
		}
		if results[hereIdx].hasFault {
			hereFailed = true
		} else if results[hereIdx].hasEntity {
			callerTenant = results[hereIdx].tenant
			if cs.wsSwitched && !cs.baseAmbiguous && baseTenant != "" && callerTenant != "" && callerTenant != baseTenant {
				return bio.WorldMultiViewSnapshot{}, domainError(bio.ErrTenantIsolation, fmt.Sprintf("cross-tenant cwd/workspace switch from %q to %q is forbidden", baseTenant, callerTenant))
			}
		}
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
		peerCtx := route.WithVerifiedCallerTenant(wallCtx, sess, callerTenant)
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
					results[idx] = e.runWorldTargetMV(peerCtx, targets[idx], perEntityTimeout, func(c context.Context, b route.BoundEntity) mvWorkerResult {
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
			// Should never happen, but maintain strict coverage identity defensively.
			cov.Failed++
			faults = append(faults, bio.WorldEntityFault{
				Class: bio.FaultFailed, Phase: "fold", Code: bio.ErrInternal, Message: "empty worker result",
			})
		}
	}

	slices.SortFunc(healthy, func(a, b healthyItem) int {
		return compareMultiWorldSortKey(a.isHere, a.ev.Handle, a.ev.EntityID, b.isHere, b.ev.Handle, b.ev.EntityID)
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

	// Apply wmc2: cursor resumption & snapshot_drift detection.
	startIdx := 0
	snapshotDrift := false
	if hasCur {
		startIdx = len(healthy)
		for i, it := range healthy {
			cmp := compareMultiWorldSortKey(it.isHere, it.ev.Handle, it.ev.EntityID, cur.T, cur.N, cur.E)
			if cmp == 0 {
				if cur.H != "" && bio.ShortHead16(it.ev.LedgerHead) != cur.H {
					// Entity ledger head drifted: flag snapshot_drift and restart from this entity's first view (§2.2).
					snapshotDrift = true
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

	// Pack healthy[startIdx:] within byte budget, guaranteeing >= 1 entity per non-empty page.
	var pageEntities []bio.WorldEntityViews
	var nextCursor string
	if startIdx < len(healthy) {
		rem := healthy[startIdx:]
		used := 512 // base header overhead
		count := 0
		for i, it := range rem {
			cost := len(encode(it.ev)) + 1
			if i > 0 && used+cost > budget {
				break
			}
			used += cost
			count++
			pageEntities = append(pageEntities, it.ev)
		}
		if count < len(rem) {
			last := rem[count-1]
			if tok, cErr := bio.EncodeWorldCursorV2(bio.WorldCursorV2{
				Q: queryDigest,
				D: asOf.Label,
				T: last.isHere,
				N: last.ev.Handle,
				E: last.ev.EntityID,
				H: bio.ShortHead16(last.ev.LedgerHead),
				O: startIdx + count,
			}); cErr == nil {
				nextCursor = tok
			}
		}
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
