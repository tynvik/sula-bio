package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/capture"
	"github.com/tynvik/sula-bio/internal/doctor"
	"github.com/tynvik/sula-bio/internal/guard"
	"github.com/tynvik/sula-bio/internal/observe"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

// Engine serves one MCP connection. Its active route.Session may be refreshed
// concurrently when the client supplies workspace roots (unless WorkspaceLocked
// is set via --workspace).
type Engine struct {
	Session            *route.Session
	Bio                *bio.Service
	Guard              *guard.Engine
	NoRefresh          bool
	Version            string
	WorkspaceLocked    bool
	RootsTimeout       time.Duration
	WorldEntityTimeout time.Duration
	HostConfigDir      string
	HostDataDir        string
	TraceWriter        *capture.TraceWriter
	WitnessEnabled     bool

	sessionMu              sync.RWMutex
	multiRootAmbiguous     bool
	rootCandidates         []RootCandidate
	hitchhikeCount         int // v1.1 Module 0: in-memory per-session cap of 3 EVI hitchhike prompts
	healthCacheMu          sync.Mutex
	healthCacheKey         string
	healthCacheAt          time.Time
	healthCache            capture.CaptureHealthReport
	hostNoteCacheMu        sync.Mutex
	hostNoteKey            string
	hostNoteAt             time.Time
	hostNoteVal            string
	witnessMu              sync.Mutex
	witnessSID             string
	witnessClient          string
	witnessCalls           map[string]int
	witnessEmitted         map[string]int
	witnessAttrib          map[string]bool
	witnessProcStart       int64
	witnessBirths          map[string]witnessBirthEntry // key: p|g|ib
	witnessedRootDirs      map[string]bool
	MCPProcessID           string // optional override for multi-process alias tests (defaults to random per-process ID)
	aliasMu                sync.Mutex
	toolCallSeq            int64
	recentAssoc            []recentAssocRecord
	worldGateOnce          sync.Once
	worldGate              *worldGate
	WorldWallTimeout       time.Duration                                      // optional override for multi-view wall budget (default 8s MCP / 30s CLI)
	SkeletonHooks          *bio.SkeletonTestHooks                             // test-only hook (nil in production)
	testWorldFoldHook      func(ctx context.Context, bound route.BoundEntity) // test-only hook (nil in production)
	testCallerHomeOpenHook func(ctx context.Context, rootPath string)         // test-only hook (nil in production)
	testResolveTargetHook  func(ctx context.Context, selector string)         // test-only hook (nil in production)
}

type witnessBirthEntry struct {
	obs          capture.WitnessObsRecord
	gitCommonDir string
}

type recentAssocRecord struct {
	callSeq         int64
	at              time.Time
	entityID        string
	facetsFirstAlts []string
	matchedSIDs     map[string]bool
}

func (e *Engine) ensureMCPProcessID() string {
	e.aliasMu.Lock()
	defer e.aliasMu.Unlock()
	if e.MCPProcessID == "" {
		e.MCPProcessID = capture.NewMCPSessionID()
	}
	return e.MCPProcessID
}

func (e *Engine) nextToolCallSeq() int64 {
	e.aliasMu.Lock()
	defer e.aliasMu.Unlock()
	e.toolCallSeq++
	return e.toolCallSeq
}

func (e *Engine) recordAssociateForAliases(entityID string, opts bio.AssociateOptions, res bio.AssociateResult) {
	if entityID == "" {
		return
	}
	var firstAlts []string
	if len(opts.Facets) > 0 {
		for _, f := range opts.Facets {
			if len(f) > 0 && strings.TrimSpace(f[0]) != "" {
				firstAlts = append(firstAlts, strings.TrimSpace(f[0]))
			}
		}
	}
	for _, c := range opts.Cues {
		if t := strings.TrimSpace(c); t != "" {
			firstAlts = append(firstAlts, t)
		}
	}
	if len(firstAlts) == 0 {
		return
	}
	matched := make(map[string]bool, len(res.LexicalMatchedSIDs))
	for k, v := range res.LexicalMatchedSIDs {
		matched[k] = v
	}
	e.aliasMu.Lock()
	defer e.aliasMu.Unlock()
	e.recentAssoc = append(e.recentAssoc, recentAssocRecord{
		callSeq:         e.toolCallSeq,
		at:              e.now(),
		entityID:        entityID,
		facetsFirstAlts: firstAlts,
		matchedSIDs:     matched,
	})
	if len(e.recentAssoc) > 8 {
		e.recentAssoc = e.recentAssoc[len(e.recentAssoc)-8:]
	}
}

// maybeCreateAliasEdgesOnRecall implements P3.4 alias creation:
// creates 1 edge per facet (using its first alternative) when bio_recall opens a session
// within 5 tool calls and 10 minutes of a bio_associate in the same MCP process where that
// session had no lexical match for the cues. Stored strictly in the vault owning the session.
func (e *Engine) maybeCreateAliasEdgesOnRecall(h *store.Home, bound route.BoundEntity, entityID, sid string) {
	if h == nil || entityID == "" || sid == "" || !e.allowCacheWrite(bound) {
		return
	}
	now := e.now()
	procID := e.ensureMCPProcessID()
	e.aliasMu.Lock()
	curSeq := e.toolCallSeq
	var cuesToBind []string
	for i := len(e.recentAssoc) - 1; i >= 0; i-- {
		rec := e.recentAssoc[i]
		// Strictly same owning vault (never write a hidden vault's edge elsewhere, P3.4).
		if rec.entityID != entityID {
			continue
		}
		if curSeq-rec.callSeq > 5 {
			continue
		}
		if now.Sub(rec.at) > 10*time.Minute {
			continue
		}
		if rec.matchedSIDs[sid] {
			// Session already had a lexical match: do NOT create an alias edge!
			break
		}
		cuesToBind = append(cuesToBind, rec.facetsFirstAlts...)
		break
	}
	e.aliasMu.Unlock()
	for _, cue := range cuesToBind {
		_, _ = bio.RecordAliasEdge(h, cue, sid, procID, now)
	}
}

const maxSessionHitchhikes = 3

// takeHitchhike enforces the v1.1 hard per-session budget of 3 low-tax `↳` prompts
// in process memory (zero persistence, zero daemon).
func (e *Engine) takeHitchhike(prompt string) string {
	p := strings.TrimSpace(prompt)
	if p == "" {
		return ""
	}
	if bio.EstimateConservativeTokens(p) > 30 {
		return ""
	}
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if e.hitchhikeCount >= maxSessionHitchhikes {
		return ""
	}
	e.hitchhikeCount++
	return p
}

func (e *Engine) session() *route.Session {
	e.sessionMu.RLock()
	s := e.Session
	e.sessionMu.RUnlock()
	return s
}

func (e *Engine) rootsState() (*route.Session, bool, []RootCandidate) {
	e.sessionMu.RLock()
	s := e.Session
	amb := e.multiRootAmbiguous
	cands := slices.Clone(e.rootCandidates)
	e.sessionMu.RUnlock()
	return s, amb, cands
}

func (e *Engine) setSession(s *route.Session) {
	e.sessionMu.Lock()
	e.Session = s
	e.sessionMu.Unlock()
}

func (e *Engine) rootsTimeout() time.Duration {
	if e.RootsTimeout > 0 {
		return e.RootsTimeout
	}
	return DefaultRootsTimeout
}

func (e *Engine) rebindWorkspace(dir string) error {
	cur := e.session()
	if cur == nil {
		return nil
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	opts := cur.Options()
	opts.WorkspaceCWD = absDir
	opts.DisableImplicitHere = false
	next, err := route.OpenSession(opts)
	if err != nil {
		return err
	}
	e.sessionMu.Lock()
	e.Session = next
	e.multiRootAmbiguous = false
	e.rootCandidates = nil
	e.sessionMu.Unlock()
	return nil
}

// applyClientRoots updates the MCP session from a client's roots/list response
// per SPEC-1.0 §9.2:
//   - <= 1 distinct ledger across roots: implicit @here binding is allowed.
//   - >= 2 distinct ledgers across roots: NEVER silently bind @here to roots[0];
//     register every root ledger as @root:<n> (+ @id:<eid>) and require per-call
//     cwd/workspace or explicit handle disambiguation.
func (e *Engine) applyClientRoots(roots []mcpRoot, initialWorkspace string) error {
	cur := e.session()
	if cur == nil {
		return nil
	}
	opts := cur.Options()
	analysis := analyzeRoots(roots, opts.UserHome)

	bindings := make([]route.RootHandleSpec, 0, len(analysis.Candidates))
	for _, c := range analysis.Candidates {
		bindings = append(bindings, route.RootHandleSpec{
			Handle:     c.Handle,
			LedgerPath: c.LedgerPath,
			ExpectedID: c.EntityID,
		})
	}
	opts.RootBindings = bindings

	if analysis.DistinctLedgers >= 2 {
		if initialWorkspace != "" {
			opts.WorkspaceCWD = initialWorkspace
		}
		opts.DisableImplicitHere = true
		next, err := route.OpenSession(opts)
		if err != nil {
			return err
		}
		e.sessionMu.Lock()
		e.Session = next
		e.multiRootAmbiguous = true
		e.rootCandidates = analysis.Candidates
		e.sessionMu.Unlock()
		e.witnessClientRoots(roots)
		return nil
	}

	target := analysis.SingleLedgerDir
	if target == "" {
		target = analysis.FirstValidDir
	}
	if target == "" {
		target = initialWorkspace
	}
	if target != "" {
		if absDir, err := filepath.Abs(target); err == nil {
			opts.WorkspaceCWD = absDir
		}
	}
	opts.DisableImplicitHere = false
	next, err := route.OpenSession(opts)
	if err != nil {
		return err
	}
	e.sessionMu.Lock()
	e.Session = next
	e.multiRootAmbiguous = false
	e.rootCandidates = analysis.Candidates
	e.sessionMu.Unlock()
	e.witnessClientRoots(roots)
	return nil
}

type callSession struct {
	sess          *route.Session
	baseSess      *route.Session
	ambiguousHere bool
	baseAmbiguous bool
	candidates    []RootCandidate
	wsSwitched    bool
}

// resolveCallSession selects the route.Session for one tool call without
// touching @here's ledger entries on disk (N1: argument validation runs BEFORE
// any bounded caller-tenant lookup or ledger load).
func (e *Engine) resolveCallSession(cwdArg, workspaceArg string) (callSession, error) {
	sess, amb, cands := e.rootsState()
	wsArg := strings.TrimSpace(cwdArg)
	if wsArg == "" {
		wsArg = strings.TrimSpace(workspaceArg)
	}
	if wsArg != "" {
		dir, err := parseWorkspaceParam(wsArg)
		if err != nil {
			return callSession{candidates: cands}, err
		}
		// Enforce --workspace lock: never allow per-call cwd/workspace to escape locked workspace.
		if e.WorkspaceLocked {
			lockedDir := store.CanonicalPath(sess.Options().WorkspaceCWD)
			reqDir := store.CanonicalPath(dir)
			if lockedDir != "" && !store.IsSameOrDescendant(lockedDir, reqDir) {
				return callSession{candidates: cands}, domainError(bio.ErrTenantIsolation, "workspace is locked (--workspace); per-call cwd/workspace outside locked workspace is forbidden")
			}
		}
		// Prevent bypassing a hidden entity's visibility boundary via per-call cwd/workspace switch.
		if err := sess.CheckHiddenWorkspaceSwitch(dir); err != nil {
			return callSession{candidates: cands}, err
		}
		opts := sess.Options()
		opts.WorkspaceCWD = dir
		opts.DisableImplicitHere = false
		perCall, err := route.OpenSession(opts)
		if err != nil {
			return callSession{candidates: cands}, err
		}
		return callSession{
			sess:          perCall,
			baseSess:      sess,
			ambiguousHere: false,
			baseAmbiguous: amb,
			candidates:    cands,
			wsSwitched:    true,
		}, nil
	}
	return callSession{
		sess:          sess,
		baseSess:      sess,
		ambiguousHere: amb,
		baseAmbiguous: amb,
		candidates:    cands,
		wsSwitched:    false,
	}, nil
}

// resolveCallerTenantBounded resolves @here's live tenant once inside a
// per-entity timeout + panic-recovery wrapper and fails closed on any error,
// timeout, or panic (N1 + P0-1 engine fail-closed).
func (e *Engine) resolveCallerTenantBounded(ctx context.Context, sess *route.Session) (string, error) {
	if sess == nil {
		return "", nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := e.WorldEntityTimeout
	if timeout <= 0 {
		timeout = defaultWorldAllEntityTimeout
	}
	entCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type res struct {
		tenant string
		err    error
	}
	done := make(chan res, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- res{err: domainError(bio.ErrInternal, fmt.Sprintf("caller entity tenant verification panicked: %v", r))}
			}
		}()
		t, err := sess.HereTenantChecked(entCtx)
		done <- res{tenant: t, err: err}
	}()
	select {
	case out := <-done:
		if out.err != nil {
			if errors.Is(out.err, context.Canceled) || errors.Is(out.err, context.DeadlineExceeded) {
				return "", domainError(bio.ErrEntityOffline, "caller entity tenant verification timed out: "+out.err.Error())
			}
			return "", routeErrorOrDomain(out.err, bio.ErrEntityChanged, "caller entity configuration could not be verified")
		}
		return out.tenant, nil
	case <-entCtx.Done():
		return "", domainError(bio.ErrEntityOffline, "caller entity tenant verification timed out: "+entCtx.Err().Error())
	}
}

func routeErrorOrDomain(err error, fallbackCode, fallbackMsg string) error {
	if err == nil {
		return nil
	}
	ep := bio.ErrorPayload(err)
	if ep.Code != "" && ep.Code != bio.ErrInternal {
		return err
	}
	return domainError(fallbackCode, fallbackMsg)
}

func (e *Engine) resolveCallTenantBounded(ctx context.Context, cs callSession) (string, error) {
	if cs.ambiguousHere {
		return "", nil
	}
	callerTenant, err := e.resolveCallerTenantBounded(ctx, cs.sess)
	if err != nil {
		return "", err
	}
	if cs.wsSwitched && !cs.baseAmbiguous {
		pinnedTenant, pErr := e.resolveCallerTenantBounded(ctx, cs.baseSess)
		if pErr != nil {
			return "", pErr
		}
		if pinnedTenant != "" && callerTenant != "" && callerTenant != pinnedTenant {
			return "", domainError(bio.ErrTenantIsolation, fmt.Sprintf("cross-tenant cwd/workspace switch from %q to %q is forbidden", pinnedTenant, callerTenant))
		}
	}
	return callerTenant, nil
}

func domainError(code, message string) *bio.Error { return &bio.Error{Code: code, Message: message} }

// ParseEntityURI decodes sula-bio://entity/<handle>/<path>[/<arg>] exactly once
// and rejects retired bio:// URIs, traversal, nested separators, whitespace,
// query and fragments (SPEC-1.0 §9.1).
func ParseEntityURI(raw string) (handle, path, argument string, err error) {
	invalid := domainError("E_INVALID_URI", "invalid entity resource URI (Standard 1.0 requires sula-bio:// scheme)")
	suffix, ok := strings.CutPrefix(raw, "sula-bio://entity/")
	if !ok || len(suffix) > 512 || strings.ContainsAny(suffix, "?#") {
		return "", "", "", invalid
	}
	parts := strings.Split(suffix, "/")
	if len(parts) < 2 || len(parts) > 3 {
		return "", "", "", invalid
	}
	for i, part := range parts {
		decoded, err := url.PathUnescape(part)
		if err != nil || decoded == "" || strings.ContainsAny(decoded, "/%?#\\") || strings.Contains(decoded, "..") ||
			strings.IndexFunc(decoded, func(r rune) bool { return r > 127 || unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return "", "", "", invalid
		}
		parts[i] = decoded
	}
	if !route.ValidHandle(parts[0]) {
		return "", "", "", invalid
	}
	if len(parts) == 3 {
		switch parts[1] {
		case "laws":
			if !bio.IsTopic(parts[2]) {
				return "", "", "", invalid
			}
		case "entries":
			if !bio.IsEntryID(parts[2]) {
				return "", "", "", invalid
			}
		default:
			return "", "", "", invalid
		}
		return parts[0], parts[1], parts[2], nil
	}
	if !slices.Contains([]string{"describe", "live", "laws", "brief", "topics", "status", "sessions", "world"}, parts[1]) {
		return "", "", "", invalid
	}
	return parts[0], parts[1], "", nil
}

func (e *Engine) Profile() route.Profile { return e.session().Options().Profile }

// Truth-Layer Read Purity vs Disposable Derived-Cache Self-Healing:
// Read handlers NEVER mutate ledger truth files (entries/, laws/, bio.json,
// FORMAT, erasures/, journal/, sessions/) or trigger harvesting. Disposable
// local derived caches under PrivateRoot/local/ may self-heal atomically ONLY
// for writable local non-peer, non-cross-entity ledgers in core/full profiles
// unless SULA_BIO_READONLY_CACHE=1 is set.
func (e *Engine) allowCacheWrite(bound route.BoundEntity) bool {
	prof := e.Profile()
	if prof == route.Readonly || prof == route.Guard {
		return false
	}
	if !bound.Writable || bound.IsPeer || bound.RoleKind == "peer" || bound.CrossEntity {
		return false
	}
	if os.Getenv("SULA_BIO_READONLY_CACHE") == "1" {
		return false
	}
	return true
}

// effectiveSingleWorldRole resolves the unified effective read role for single-entity
// bio_world and sula-bio://entity/<handle>/world resource reads via effectiveReadRole
// so peer/cross-entity targets are always downgraded to "peer" and never write caches (P1-7).
func effectiveSingleWorldRole(bound route.BoundEntity) string {
	isOwn := isHereBound(bound) || bound.Handle == "@host" || slices.Contains(bound.Aliases, "@host") ||
		(!bound.IsPeer && !bound.CrossEntity && bound.RoleKind != "peer")
	return effectiveReadRole(bound, isOwn)
}

func (e *Engine) now() time.Time {
	if e.Bio != nil && e.Bio.Clock != nil {
		return e.Bio.Clock().UTC()
	}
	return time.Now().UTC()
}

// readHarvestAgeSec computes seconds since the last host/entity harvest strictly read-only
// from host spool health.json (C1). Never mutates disk or reads client transcripts.
func (e *Engine) readHarvestAgeSec(entityID string) (int, bool) {
	sess := e.session()
	userHome := ""
	if sess != nil {
		userHome = sess.Options().UserHome
	}
	if userHome == "" && e.HostDataDir == "" {
		return 0, false
	}
	sp, err := capture.ResolveSpoolPaths(e.HostDataDir, userHome)
	if err != nil {
		return 0, false
	}
	hs := capture.LoadHealthState(sp)
	rawTS := ""
	if entityID != "" && hs.EntityLastProjectedAt != nil {
		rawTS = hs.EntityLastProjectedAt[entityID]
	}
	if rawTS == "" {
		rawTS = hs.LastHarvestAt
	}
	if rawTS == "" {
		return 0, false
	}
	ts, err := time.Parse(time.RFC3339, rawTS)
	if err != nil {
		ts, err = time.Parse(time.RFC3339Nano, rawTS)
		if err != nil {
			return 0, false
		}
	}
	age := int(e.now().Sub(ts.UTC()).Seconds())
	if age < 0 {
		age = 0
	}
	return age, true
}

func (e *Engine) emitTrace(tool, entity, status, summary string) {
	if e.TraceWriter != nil {
		e.TraceWriter.Emit(tool, entity, status, summary)
	}
}

func (e *Engine) evaluateCaptureHealth() capture.CaptureHealthReport {
	return e.evaluateCaptureHealthWithBound(nil, route.BoundEntity{}, "")
}

func (e *Engine) evaluateCaptureHealthForEntity(h *store.Home, entityID string) capture.CaptureHealthReport {
	return e.evaluateCaptureHealthWithBound(h, route.BoundEntity{EntityID: entityID}, entityID)
}

func (e *Engine) evaluateCaptureHealthWithBound(h *store.Home, bound route.BoundEntity, entityID string) capture.CaptureHealthReport {
	return e.evaluateCaptureHealthWithBoundAndScan(h, bound, entityID, nil)
}

func (e *Engine) evaluateCaptureHealthWithBoundAndScan(h *store.Home, bound route.BoundEntity, entityID string, scanCache *capture.AdapterScanCache) capture.CaptureHealthReport {
	sess := e.session()
	userHome := ""
	if sess != nil {
		userHome = sess.Options().UserHome
	}
	cfgDir := e.HostConfigDir
	if cfgDir == "" {
		cfgDir = store.DefaultConfigDir(userHome)
	}
	dataDir := e.HostDataDir
	if dataDir == "" {
		dataDir = store.DefaultDataDir(userHome)
	}
	now := e.now()
	var latestCap time.Time
	if h != nil && entityID != "" {
		latestCap = capture.LatestEntitySessionCapturedAt(h)
	}
	isHost := entityID == "" || bound.Handle == "@host" || slices.Contains(bound.Aliases, "@host")
	allowLocalNearMiss := !isHost && entityID != "" && !bound.CrossEntity && bound.RoleKind != "peer"

	// Short 30s TTL keyed by (cfgDir, dataDir, entityID, isHost, allowLocalNearMiss, health.json, unattributed, witness.jsonl, latestCap),
	// active ONLY when health_state.json exists and is > 3s old (respecting the 3s racy window).
	hsStatKey := ""
	if sp, err := capture.ResolveSpoolPaths(dataDir, userHome); err == nil {
		if st, sErr := os.Stat(sp.HealthFile); sErr == nil && time.Since(st.ModTime()) > 3*time.Second {
			wRacy := false
			wKey := "w:0"
			if wst, wErr := os.Stat(sp.WitnessFile); wErr == nil {
				if time.Since(wst.ModTime()) <= 3*time.Second {
					wRacy = true
				}
				wKey = fmt.Sprintf("w:%d:%d", wst.Size(), wst.ModTime().UnixNano())
			}
			if !wRacy {
				uMtime := int64(0)
				if ust, uErr := os.Stat(sp.Unattributed); uErr == nil {
					uMtime = ust.ModTime().UnixNano()
				}
				linksKey := "l:0"
				if lp := route.HostLinksPath(cfgDir, userHome); lp != "" {
					if lst, lErr := os.Stat(lp); lErr == nil {
						linksKey = fmt.Sprintf("l:%d:%d", lst.Size(), lst.ModTime().UnixNano())
					}
				}
				hsStatKey = fmt.Sprintf("%s|%s|%s|%t|%t|%d:%d|u:%d|%s|%s|lc:%d",
					cfgDir, dataDir, entityID, isHost, allowLocalNearMiss,
					st.Size(), st.ModTime().UnixNano(), uMtime, wKey, linksKey, latestCap.UnixNano())
			}
		}
	}
	if hsStatKey != "" {
		e.healthCacheMu.Lock()
		if e.healthCacheKey == hsStatKey && !e.healthCacheAt.IsZero() {
			delta := now.Sub(e.healthCacheAt)
			if delta >= 0 && delta < 30*time.Second {
				cached := e.healthCache
				e.healthCacheMu.Unlock()
				return cached
			}
		}
		e.healthCacheMu.Unlock()
	}

	rep := capture.EvaluateCaptureHealthWithOptions(cfgDir, dataDir, userHome, now, capture.HealthEvalOptions{
		EntityID:               entityID,
		IsHost:                 isHost,
		AllowLocalNearMiss:     allowLocalNearMiss,
		EntityLatestCapturedAt: latestCap,
		ScanCache:              scanCache,
	})
	if hsStatKey != "" {
		e.healthCacheMu.Lock()
		e.healthCacheKey = hsStatKey
		e.healthCacheAt = now
		e.healthCache = rep
		e.healthCacheMu.Unlock()
	}
	return rep
}

// SetWitnessClient records the MCP clientInfo.name reported during initialize.
func (e *Engine) SetWitnessClient(name string) {
	e.witnessMu.Lock()
	defer e.witnessMu.Unlock()
	e.witnessClient = capture.SanitizeWitnessClient(name)
}

func (e *Engine) witnessDataPaths() (dataDir, userHome string, ok bool) {
	prof := e.Profile()
	if prof != route.Core && prof != route.Full {
		return "", "", false
	}
	if !e.WitnessEnabled && e.HostDataDir == "" {
		return "", "", false
	}
	sess := e.session()
	if sess != nil {
		userHome = sess.Options().UserHome
	}
	dataDir = e.HostDataDir
	if dataDir == "" {
		dataDir = store.DefaultDataDir(userHome)
	}
	if dataDir == "" {
		return "", "", false
	}
	return dataDir, userHome, true
}

// witnessWorkspaceBirth inspects dir purely via filesystem (zero subprocesses),
// appends an obs(ev:"birth") line, caches the birth struct in memory for death
// emission immune to concurrent rm -rf, and runs a <0.2ms symbiotic sibling scan.
func (e *Engine) witnessWorkspaceBirth(dir, src string) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return
	}
	dataDir, userHome, ok := e.witnessDataPaths()
	if !ok {
		return
	}
	now := e.now()
	e.witnessMu.Lock()
	if e.witnessProcStart == 0 {
		e.witnessProcStart = now.Unix()
	}
	pst := e.witnessProcStart
	e.witnessMu.Unlock()

	pid := os.Getpid()
	obs, gitCommonDir, observed := capture.ObserveGitPath(dataDir, userHome, dir, "birth", src, "", pid, pst, now)
	if !observed {
		return
	}
	key := fmt.Sprintf("%s|%s|%d", obs.P, obs.G, obs.IB)
	e.witnessMu.Lock()
	if e.witnessBirths == nil {
		e.witnessBirths = make(map[string]witnessBirthEntry)
	}
	e.witnessBirths[key] = witnessBirthEntry{obs: obs, gitCommonDir: gitCommonDir}
	e.witnessMu.Unlock()

	if gitCommonDir != "" {
		capture.EmitSiblingWorktreeObs(dataDir, userHome, gitCommonDir, now)
		if route.HasWorkspaceLedger(dir, userHome) {
			capture.RecordKnownGitDir(dataDir, userHome, gitCommonDir)
		}
	}
}

func (e *Engine) witnessClientRoots(roots []mcpRoot) {
	if len(roots) == 0 {
		return
	}
	if _, _, ok := e.witnessDataPaths(); !ok {
		return
	}
	var fresh []string
	e.witnessMu.Lock()
	if e.witnessedRootDirs == nil {
		e.witnessedRootDirs = make(map[string]bool)
	}
	for _, r := range roots {
		dir, ok := parseFileURI(r.URI)
		if !ok {
			continue
		}
		canon := store.CanonicalPath(dir)
		if canon != "" && !e.witnessedRootDirs[canon] {
			e.witnessedRootDirs[canon] = true
			fresh = append(fresh, canon)
		}
	}
	e.witnessMu.Unlock()
	for _, dir := range fresh {
		e.witnessWorkspaceBirth(dir, "mcp.root")
	}
}

// resolveWitnessAttributable checks whether the session's current workspace CWD
// actually attributes captured turns to bound (evaluating links.json & .sula-bio-link
// for @host so $HOME presumed:null is attributable=false while linked dirs like
// /srv/ops -> @host are attributable=true).
func (e *Engine) resolveWitnessAttributable(bound route.BoundEntity) bool {
	isHost := bound.Handle == "@host" || slices.Contains(bound.Aliases, "@host")
	if !isHost {
		return true
	}
	sess := e.session()
	if sess == nil {
		return false
	}
	ws := strings.TrimSpace(sess.Options().WorkspaceCWD)
	uh := sess.Options().UserHome
	if ws == "" {
		return false
	}
	// Check in-tree .sula-bio-link first.
	if linkDir, _, found := route.FindWorkspaceLink(ws, uh); found {
		if link, _, lErr := route.VerifyWorkspaceLink(linkDir, uh); lErr == nil {
			if link.EntityID == bound.EntityID || (bound.RootPath != "" && store.SamePath(link.Home, bound.RootPath)) {
				return true
			}
		}
	}
	cfgDir := e.HostConfigDir
	if cfgDir == "" {
		cfgDir = store.DefaultConfigDir(uh)
	}
	links, _, lErr := route.ReadHostLinks(cfgDir, uh)
	if lErr != nil || len(links.Links) == 0 {
		return false
	}
	ancHashes := store.AncestorPathHashes(ws, uh)
	if len(ancHashes) == 0 {
		return false
	}
	bestDepth := 1 << 20
	var best *route.HostLink
	for i := range links.Links {
		hl := &links.Links[i]
		if hl.Hash == "" {
			continue
		}
		d := 1 << 20
		if hl.Scope == route.LinkScopeExact {
			if ancHashes[0] == hl.Hash {
				d = 0
			}
		} else if idx := slices.Index(ancHashes, hl.Hash); idx >= 0 {
			d = idx
		}
		if d < bestDepth || (d == bestDepth && best != nil && hl.Scope == route.LinkScopeExact && best.Scope != route.LinkScopeExact) {
			bestDepth = d
			best = hl
		}
	}
	if best == nil || best.To == nil {
		return false
	}
	if *best.To == "@host" || *best.To == bound.EntityID {
		return true
	}
	if best.Home != "" && bound.RootPath != "" && store.SamePath(best.Home, bound.RootPath) {
		return true
	}
	return false
}

func (e *Engine) recordMCPWitness(bound route.BoundEntity) {
	if bound.CrossEntity || bound.RoleKind == "peer" || !bound.Writable || bound.EntityID == "" {
		return
	}
	attributable := e.resolveWitnessAttributable(bound)
	dataDir, userHome, ok := e.witnessDataPaths()
	if !ok {
		return
	}
	now := e.now()
	e.witnessMu.Lock()
	if e.witnessSID == "" {
		e.witnessSID = capture.NewMCPSessionID()
	}
	if e.witnessCalls == nil {
		e.witnessCalls = make(map[string]int)
		e.witnessEmitted = make(map[string]int)
		e.witnessAttrib = make(map[string]bool)
	}
	n := e.witnessCalls[bound.EntityID] + 1
	e.witnessCalls[bound.EntityID] = n
	if attributable {
		e.witnessAttrib[bound.EntityID] = true
	}
	attribFinal := e.witnessAttrib[bound.EntityID]
	// Law 5 Strengthening (v1.1.4): ZERO disk writes on call #1 (e.g. bio_describe)!
	// Only write mid-session when n == 3 (catching long-running >2h sessions for Trigger 4);
	// calls == 1 or 2 are flushed cleanly at EOF/shutdown in flushMCPWitnesses().
	shouldEmit := n == 3
	if shouldEmit {
		e.witnessEmitted[bound.EntityID] = n
	}
	sid := e.witnessSID
	client := e.witnessClient
	e.witnessMu.Unlock()
	if !shouldEmit {
		return
	}
	capture.AppendMCPWitness(dataDir, userHome, capture.MCPWitnessRecord{
		MCPSID:       sid,
		TS:           now.UTC().Format(time.RFC3339),
		Client:       client,
		EntityID:     bound.EntityID,
		Calls:        n,
		Attributable: &attribFinal,
	})
}

func (e *Engine) flushMCPWitnesses() {
	dataDir, userHome, ok := e.witnessDataPaths()
	if !ok {
		return
	}
	now := e.now()
	e.witnessMu.Lock()
	sid := e.witnessSID
	client := e.witnessClient
	births := make([]witnessBirthEntry, 0, len(e.witnessBirths))
	for _, b := range e.witnessBirths {
		births = append(births, b)
	}
	e.witnessBirths = nil
	type pending struct {
		eid    string
		calls  int
		attrib bool
	}
	var toEmit []pending
	for eid, calls := range e.witnessCalls {
		emitted := e.witnessEmitted[eid]
		if calls >= 1 && emitted < calls && emitted < 3 {
			e.witnessEmitted[eid] = calls
			toEmit = append(toEmit, pending{eid: eid, calls: calls, attrib: e.witnessAttrib[eid]})
		}
	}
	e.witnessMu.Unlock()

	// 1. FIRST action on exit: emit death obs strictly from in-memory cached birth structs
	//    (ZERO disk reads of the worktree, 100% immune to concurrent rm -rf!).
	seenGitDirs := make(map[string]bool)
	for _, b := range births {
		death := b.obs
		death.Ev = "death"
		death.T = now.Unix()
		capture.AppendWitnessObs(dataDir, userHome, death)
		if b.gitCommonDir != "" {
			seenGitDirs[b.gitCommonDir] = true
		}
	}
	// 2. Symbiotic sibling scan after death emission.
	for gcd := range seenGitDirs {
		capture.EmitSiblingWorktreeObs(dataDir, userHome, gcd, now)
	}
	// 3. Flush call witness records ONLY for entities that actually received >= 1 tool call
	//    (idle 0-call MCP tabs emit 0 call records and never false-trigger Trigger 4!).
	for _, p := range toEmit {
		attrib := p.attrib
		capture.AppendMCPWitness(dataDir, userHome, capture.MCPWitnessRecord{
			MCPSID:       sid,
			TS:           now.UTC().Format(time.RFC3339),
			Client:       client,
			EntityID:     p.eid,
			Calls:        p.calls,
			Attributable: &attrib,
		})
	}
}

func (e *Engine) cachedHostNote(bound route.BoundEntity) string {
	if bound.Handle == "@host" || slices.Contains(bound.Aliases, "@host") {
		return ""
	}
	now := e.now()
	sess := e.session()
	if sess == nil {
		return ""
	}
	e.hostNoteCacheMu.Lock()
	if e.hostNoteKey == bound.EntityID && !e.hostNoteAt.IsZero() {
		delta := now.Sub(e.hostNoteAt)
		if delta >= 0 && delta < 30*time.Second {
			val := e.hostNoteVal
			e.hostNoteCacheMu.Unlock()
			return val
		}
	}
	e.hostNoteCacheMu.Unlock()

	hostNote := ""
	if host, hb, err := sess.BindRead("@host"); err == nil {
		if hb.EntityID != bound.EntityID {
			if hostCfg, err := bio.LoadConfigV3(host.Root()); err == nil {
				if hl, err := bio.ReadLawsTolerant(host, hostCfg); err == nil {
					hostNote = bio.HostNote(hostCfg, hl)
				}
			}
		}
		host.Close()
	}
	e.hostNoteCacheMu.Lock()
	e.hostNoteKey = bound.EntityID
	e.hostNoteAt = now
	e.hostNoteVal = hostNote
	e.hostNoteCacheMu.Unlock()
	return hostNote
}

func formatContextText(entities []route.BoundEntity, health capture.CaptureHealthReport) string {
	var b strings.Builder
	if !health.Healthy && health.Line != "" {
		b.WriteString(health.Line)
		b.WriteByte('\n')
	}
	if len(entities) == 0 {
		b.WriteString("no entities bound\n")
		return b.String()
	}
	for _, ent := range entities {
		state := "offline"
		if ent.Online {
			state = "online"
		}
		fmt.Fprintf(&b, "%s %s (%s, %s, writable=%t)\n", ent.Handle, ent.EntityID, ent.EntityKind, state, ent.Writable)
	}
	return b.String()
}

// Describe renders the compact six-block portrait; host constraints are appended
// when the target is not @host so a project never hides the machine.
func (e *Engine) Describe(ctx context.Context, h *store.Home, bound route.BoundEntity, cfg bio.ConfigV3, budget int) (map[string]any, error) {
	return e.DescribeWithMode(ctx, h, bound, cfg, "compact", budget)
}

// DescribeWithMode renders either the compact portrait or the expanded full
// portrait (including resolved attachment, up to 20 recent entries, all law
// scopes, uncatalogued topics, and incomplete/open observation state).
func (e *Engine) DescribeWithMode(ctx context.Context, h *store.Home, bound route.BoundEntity, cfg bio.ConfigV3, mode string, budget int) (map[string]any, error) {
	if mode == "" {
		mode = "compact"
	}
	if mode != "compact" && mode != "full" {
		return nil, domainError("E_INVALID_REQUEST", "describe mode must be compact or full")
	}
	if budget != 0 && (budget < 512 || budget > 16384) {
		return nil, domainError("E_BUDGET", "describe budget must be 512..16384")
	}
	if bound.RoleKind == "peer" || bound.CrossEntity {
		// Hidden visibility state is strictly private to the entity itself.
		cfg.Hidden = false
	}
	sess := e.session()
	userHome := ""
	if sess != nil {
		userHome = sess.Options().UserHome
	}
	isHost := cfg.EntityID == "" || bound.Handle == "@host" || slices.Contains(bound.Aliases, "@host")
	needNearProbe := mode == "compact" &&
		(bound.PeerScope == nil || !bound.PeerScope.IsRestricted()) &&
		!isHost && !bound.CrossEntity && bound.RoleKind != "peer" &&
		(userHome != "" || e.HostConfigDir != "" || e.HostDataDir != "")

	var scanCache *capture.AdapterScanCache
	if needNearProbe {
		cfgDir := e.HostConfigDir
		if cfgDir == "" {
			cfgDir = store.DefaultConfigDir(userHome)
		}
		dataDir := e.HostDataDir
		if dataDir == "" {
			dataDir = store.DefaultDataDir(userHome)
		}
		scanCache = capture.BuildAdapterScanCache(cfgDir, dataDir, userHome)
	}

	healthLine := ""
	if health := e.evaluateCaptureHealthWithBoundAndScan(h, bound, cfg.EntityID, scanCache); !health.Healthy && health.Line != "" {
		healthLine = health.Line
	}
	refresh := "skipped:read-purity"
	hostNote := e.cachedHostNote(bound)

	// v1.1 Module D fast path: Portrait v2 compact mode with < 20 ms local/portrait.cache hit!
	if mode == "compact" {
		tokBudget := bio.DefaultPortraitTokenBudget
		if budget > 0 && budget < 2048 {
			tokBudget = min(bio.DefaultPortraitTokenBudget, max(250, budget/3))
		}
		now := e.now()
		var pv bio.PortraitV2
		var pvErr error
		if bound.PeerScope != nil && bound.PeerScope.IsRestricted() {
			rawEntries, eErr := bio.LoadEntriesCataloged(h, cfg, false)
			if eErr != nil {
				return nil, eErr
			}
			rawLaws, _ := bio.ReadLawsTolerant(h, cfg)
			scopedEntries := bio.FilterEntriesForPeerScope(rawEntries, cfg, bound.PeerScope)
			scopedLaws := bio.FilterLawsForPeerScope(rawLaws, bound.PeerScope)
			pol, pErr := e.Bio.PolicyFor(h)
			if pErr != nil {
				return nil, pErr
			}
			var sessOv *bio.SessionOverview
			if bound.PeerScope.SessionsAllowed() {
				ov := bio.ListSessionsOverviewCached(h, cfg, scopedEntries, pol, 3, false)
				if ov.TotalSessions > 0 {
					sessOv = &ov
				}
			}
			pv = bio.AssemblePortraitV2(cfg, scopedEntries, scopedLaws, sessOv, bio.OreState{}, nil, "", hostNote, pol, now, tokBudget)
		} else {
			var nearSnap bio.NearFieldSnapshot
			if needNearProbe {
				pol, _ := e.Bio.PolicyFor(h)
				nearSnap = capture.ProbeNearFieldReadOnly(ctx, capture.NearProbeOptions{
					EntityID:      cfg.EntityID,
					EntityRoot:    filepath.Dir(h.Path()),
					LedgerDir:     h.Path(),
					UserHome:      userHome,
					HostConfigDir: e.HostConfigDir,
					HostDataDir:   e.HostDataDir,
					Policy:        pol,
					Now:           now,
					ScanCache:     scanCache,
				})
			}
			nearFP := bio.NearFieldFingerprint(nearSnap)
			fp, racy := bio.ComputePortraitFingerprintWithNear(h, cfg, hostNote, nearFP, now)
			if !racy && fp != "" {
				if cached, ok := bio.LoadPortraitCache(h, cfg.EntityID, fp); ok && cached.EstimatedToks <= tokBudget+50 {
					pv = cached
				}
			}
			if pv.Version == "" {
				live := ""
				if sample, sErr := observe.SampleSubjectAt(ctx, cfg, h.Path()); sErr == nil {
					live = observe.SummarizeSampleCompact(sample)
				}
				pv, pvErr = e.Bio.BuildPortraitV2WithNear(h, cfg, live, hostNote, nearSnap, "", tokBudget, e.allowCacheWrite(bound))
				if pvErr != nil {
					return nil, pvErr
				}
			}
		}
		nonce, err := GenerateSpotlightingNonce()
		if err != nil {
			return nil, err
		}
		p, err := e.Bio.PolicyFor(h)
		if err != nil {
			return nil, err
		}
		redactFn := func(s string) string { return p.Redact(s).Text }
		var rendered string
		if bound.RoleKind == "peer" {
			plain := pv.RenderPlain()
			if gitBanner := h.GitState().Banner(); gitBanner != "" {
				plain = gitBanner + "\n" + plain
			}
			rendered = WrapSpotlighting(nonce, "peer:told:agent", cfg.EntityID, redactFn(plain))
		} else {
			hitch := ""
			if pv.Hitchhike != "" && pv.EstimatedToks+bio.EstimateConservativeTokens(pv.Hitchhike) <= bio.HardPortraitTokenCeiling-10 {
				hitch = e.takeHitchhike(pv.Hitchhike)
			}
			rendered = renderPortraitV2Spotlighted(nonce, cfg.EntityID, bound.RoleKind, pv, hitch)
			if e.Profile() != route.Core && pv.Sessions != nil && len(pv.Sessions.Recent) > 0 {
				var sb strings.Builder
				sb.WriteString("## Sessions\n")
				for _, rs := range pv.Sessions.Recent {
					when := rs.LastAt[:min(len(rs.LastAt), 10)]
					lbl := rs.Title
					if lbl == "" {
						lbl = rs.Topic
					}
					fmt.Fprintf(&sb, "- %s [%s] %s (%d turns)\n", rs.SessionID, when, bio.LimitUTF8(lbl, 48), rs.TurnCount)
				}
				rendered += WrapSpotlighting(nonce, "sessions/", cfg.EntityID, redactFn(sb.String())) + "\n"
			}
			if gitBanner := h.GitState().Banner(); gitBanner != "" {
				rendered = gitBanner + "\n" + rendered
			}
			rendered = p.Redact(rendered).Text
		}
		if healthLine != "" {
			rendered = healthLine + "\n" + rendered
		}
		out := map[string]any{
			"text":        rendered,
			"refresh":     refresh,
			"entity":      bound,
			"ledger_head": pv.LedgerHead,
			"laws_head":   pv.LawsHead,
			"cache_hit":   pv.CacheHit,
		}
		if pv.Sessions != nil && pv.Sessions.TotalSessions > 0 {
			sessCopy := *pv.Sessions
			sessCopy.Recent = slices.Clone(pv.Sessions.Recent)
			sessProv := "sessions/"
			if bound.RoleKind == "peer" {
				sessProv = "peer:sessions/"
			}
			for i := range sessCopy.Recent {
				if sessCopy.Recent[i].Title != "" {
					sessCopy.Recent[i].Title = WrapSpotlighting(nonce, sessProv, cfg.EntityID, sessCopy.Recent[i].Title)
				}
			}
			out["sessions_summary"] = sessCopy
		}
		if gitBanner := h.GitState().Banner(); gitBanner != "" {
			out["git_banner"] = gitBanner
		}
		return out, nil
	}

	entries, err := bio.LoadEntriesCataloged(h, cfg, e.allowCacheWrite(bound))
	if err != nil {
		return nil, err
	}
	laws, lawErr := bio.ReadLawsTolerant(h, cfg)
	if bound.PeerScope != nil && bound.PeerScope.IsRestricted() {
		entries = bio.FilterEntriesForPeerScope(entries, cfg, bound.PeerScope)
		laws = bio.FilterLawsForPeerScope(laws, bound.PeerScope)
	}
	live := ""
	var incomplete []string
	if bound.PeerScope == nil || !bound.PeerScope.IsRestricted() {
		if sample, err := observe.SampleSubjectAt(ctx, cfg, h.Path()); err == nil {
			live = observe.SummarizeSample(sample)
			for gName, g := range sample.Groups {
				if !g.Complete {
					incomplete = append(incomplete, gName+":"+g.Reason)
				}
			}
			slices.Sort(incomplete)
		}
	}
	p, err := e.Bio.PolicyFor(h)
	if err != nil {
		return nil, err
	}
	pending := 0
	if list, err := bio.EnumerateProposalsWithHome(h, cfg, entries); err == nil {
		for _, pr := range list {
			if pr.Status == "pending" {
				pending++
			}
		}
	}
	recentSess := 3
	if mode == "full" {
		recentSess = 5
	}
	var sessOverview bio.SessionOverview
	var sessPtr *bio.SessionOverview
	if bound.PeerScope == nil || bound.PeerScope.SessionsAllowed() {
		sessOverview = bio.ListSessionsOverviewCached(h, cfg, entries, p, recentSess, e.allowCacheWrite(bound))
		if sessOverview.TotalSessions > 0 {
			sessPtr = &sessOverview
		}
	}
	now := time.Now().UTC()
	if e.Bio.Clock != nil {
		now = e.Bio.Clock().UTC()
	}
	redactFn := func(s string) string { return p.Redact(s).Text }
	nonce, err := GenerateSpotlightingNonce()
	if err != nil {
		return nil, err
	}
	var text string
	if bound.RoleKind == "peer" {
		if mode == "full" {
			openArch := readOpenArchaeology(h)
			text = bio.DescribeFull(cfg, entries, laws, live, hostNote, pending, budget, bio.DescribeExtra{
				LedgerRoot:       h.Path(),
				IncompleteGroups: incomplete,
				OpenArchaeology:  openArch,
				Sessions:         sessPtr,
				Now:              now,
			})
		} else {
			text = bio.DescribeWithNow(cfg, entries, laws, live, hostNote, pending, budget, sessPtr, now)
		}
		gitBanner := h.GitState().Banner()
		if gitBanner != "" {
			text = gitBanner + "\n" + text
		}
		redText := WrapSpotlighting(nonce, "peer:told:agent", cfg.EntityID, redactFn(text))
		if healthLine != "" {
			redText = healthLine + "\n" + redText
		}
		if sessPtr != nil {
			for i := range sessOverview.Recent {
				if sessOverview.Recent[i].Title != "" {
					sessOverview.Recent[i].Title = WrapSpotlighting(nonce, "peer:sessions/", cfg.EntityID, sessOverview.Recent[i].Title)
				}
			}
		}
		out := map[string]any{"text": redText, "refresh": refresh, "entity": bound, "ledger_head": bio.LedgerHead(entries), "laws_head": laws.Head}
		if gitBanner != "" {
			out["git_banner"] = gitBanner
		}
		if sessPtr != nil {
			out["sessions_summary"] = sessOverview
		}
		if lawErr != nil {
			out["warning"] = bio.ErrorPayload(lawErr).Code
		}
		return out, nil
	}

	// Non-peer entity: spotlight each rendered untrusted item/segment individually
	// at emit time with its true provenance so trusted told:human✓ lines remain
	// outside untrusted envelopes, untrusted entries can never spoof trusted
	// sections, and no timezone mix or supersede chain can ever bypass wrapping.
	hasCtrl := len(cfg.ActiveControllers()) > 0
	titleTransform := describeTitleFormatter(nonce, cfg.EntityID, bound.RoleKind, hasCtrl, redactFn)
	spotLaws := spotlightLawLedger(nonce, cfg.EntityID, bound.RoleKind, cfg, laws, redactFn)
	spotLive := ""
	if live != "" {
		spotLive = WrapSpotlighting(nonce, "observed", cfg.EntityID, redactFn(live)) + "\n"
	}
	// Pass an unwrapped copy of sessOverview into Describe so LimitUTF8(64) does
	// not chop delimiters, then wrap the ## Sessions lines individually.
	var renderSessPtr *bio.SessionOverview
	if sessPtr != nil {
		cp := sessOverview
		cp.Recent = slices.Clone(sessOverview.Recent)
		renderSessPtr = &cp
	}
	renderBudget := budget
	headroom := 2048
	if renderBudget == 0 {
		if mode == "full" {
			renderBudget = 16384
		} else if e.Profile() == route.Core {
			renderBudget = DefaultMCPCoreDescribeBudgetBytes
			headroom = 512
		} else {
			renderBudget = 3072
		}
	}
	// Allow bounded headroom for spotlighting delimiter framing when untrusted items exist.
	effectiveBudget := renderBudget + headroom
	if mode == "full" {
		openArch := readOpenArchaeology(h)
		text = bio.DescribeFull(cfg, entries, spotLaws, spotLive, redactFn(hostNote), pending, effectiveBudget, bio.DescribeExtra{
			LedgerRoot:       h.Path(),
			IncompleteGroups: incomplete,
			OpenArchaeology:  openArch,
			Sessions:         renderSessPtr,
			Now:              now,
			TitleTransform:   titleTransform,
			TextRedact:       redactFn,
		})
	} else {
		text = bio.DescribeWithExtra(cfg, entries, spotLaws, spotLive, redactFn(hostNote), pending, effectiveBudget, bio.DescribeExtra{
			Sessions:       renderSessPtr,
			Now:            now,
			TitleTransform: titleTransform,
			TextRedact:     redactFn,
		})
	}
	text = spotlightSessionsSectionInText(text, nonce, cfg.EntityID, bound.RoleKind)
	text = mergeAdjacentSpotlightingBlocks(text, nonce)
	text = ensureClosedEnvelopes(text, nonce)
	gitBanner := h.GitState().Banner()
	if gitBanner != "" {
		text = gitBanner + "\n" + text
	}
	if healthLine != "" {
		text = healthLine + "\n" + text
	}
	redText := p.Redact(text).Text
	if sessPtr != nil {
		for i := range sessOverview.Recent {
			if sessOverview.Recent[i].Title != "" {
				sessOverview.Recent[i].Title = WrapSpotlighting(nonce, "sessions/", cfg.EntityID, sessOverview.Recent[i].Title)
			}
		}
	}
	out := map[string]any{"text": redText, "refresh": refresh, "entity": bound, "ledger_head": bio.LedgerHead(entries), "laws_head": laws.Head}
	if gitBanner != "" {
		out["git_banner"] = gitBanner
	}
	if sessPtr != nil {
		out["sessions_summary"] = sessOverview
	}
	if lawErr != nil {
		out["warning"] = bio.ErrorPayload(lawErr).Code
	}
	return out, nil
}

func readOpenArchaeology(h *store.Home) []string {
	if h.CachePath() == "" {
		return nil
	}
	root, err := store.OpenDirPinned(h.CachePath())
	if err != nil {
		return nil
	}
	defer root.Close()
	raw, err := store.ReadRegularBounded(root, "cursors.json", 1<<20)
	if err != nil {
		return nil
	}
	var cursors map[string]struct {
		Completed bool `json:"completed"`
	}
	if json.Unmarshal(raw, &cursors) != nil {
		return nil
	}
	var open []string
	for name, c := range cursors {
		if !c.Completed {
			open = append(open, name)
		}
	}
	slices.Sort(open)
	return open
}

// Call executes one tool after the profile registry admits it.
func (e *Engine) Call(ctx context.Context, name string, raw json.RawMessage) (_ any, retErr error) {
	e.nextToolCallSeq()
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	spec, ok := profileTool(e.Profile(), name)
	if !ok {
		if e.Profile() == route.Guard {
			return nil, domainError("E_GUARD_FORBIDDEN", "tool unavailable in guard profile")
		}
		return nil, domainError("E_PROFILE_FORBIDDEN", "tool unavailable in this profile")
	}
	if e.Profile() == route.Guard {
		return e.callGuard(ctx, spec, raw)
	}
	if name == "bio_law_propose" {
		var args map[string]json.RawMessage
		if json.Unmarshal(raw, &args) != nil || args == nil {
			return nil, domainError("E_INVALID_REQUEST", "invalid arguments")
		}
		if !checkFields(spec.Name, raw, spec.Fields) {
			return nil, domainError("E_INVALID_REQUEST", "invalid tool arguments")
		}
		args["action"] = json.RawMessage(`"add"`)
		raw, _ = json.Marshal(args)
		spec, _ = profileTool(e.Profile(), "bio_law_update")
	}
	var common struct {
		Entity    string `json:"entity"`
		CWD       string `json:"cwd"`
		Workspace string `json:"workspace"`
		Op        string `json:"op"`
		Apply     bool   `json:"apply"`
	}
	if err := json.Unmarshal(raw, &common); err != nil {
		return nil, domainError("E_INVALID_REQUEST", err.Error())
	}
	write := spec.Write && !(spec.Name == "bio_observe" || spec.Name == "bio_archaeology") || common.Apply ||
		spec.Name == "bio_proposals" && slices.Contains([]string{"accept", "reject"}, common.Op)
	if write && e.Profile() == route.Readonly {
		return nil, domainError("E_PROFILE_FORBIDDEN", "profile is read-only")
	}
	if !checkFields(spec.Name, raw, spec.Fields) {
		return nil, domainError("E_INVALID_REQUEST", "invalid tool arguments")
	}
	cs, err := e.resolveCallSession(common.CWD, common.Workspace)
	if err != nil {
		return nil, err
	}
	sess := cs.sess
	ambiguousHere := cs.ambiguousHere
	candidates := cs.candidates
	if spec.Name == "bio_context" {
		if cs.wsSwitched && !cs.baseAmbiguous {
			if _, tErr := e.resolveCallTenantBounded(ctx, cs); tErr != nil {
				return nil, tErr
			}
		}
		entities := sess.ListEntities()
		health := e.evaluateCaptureHealth()
		defRead := sess.DefaultRead()
		if ambiguousHere {
			defRead = ""
		}
		out := map[string]any{
			"entities":     entities,
			"default_read": defRead,
			"profile":      sess.Options().Profile,
			"text":         formatContextText(entities, health),
		}
		if ambiguousHere {
			out["ambiguous_here"] = true
			out["candidates"] = candidates
		}
		if !health.Healthy {
			out["capture_health"] = health
		}
		e.emitTrace("bio_context", "", "ok", fmt.Sprintf("entities=%d healthy=%t", len(entities), health.Healthy))
		return out, nil
	}
	if spec.Name == "bio_proposals" && !slices.Contains([]string{"list", "show", "accept", "reject"}, common.Op) {
		return nil, domainError("E_INVALID_REQUEST", "op must be list|show|accept|reject")
	}
	if (spec.Write || write) && common.Entity == "" {
		return nil, domainError("E_ENTITY_REQUIRED", "entity is required for writes")
	}
	if name == "bio_probe" {
		common.Entity = "@host"
	}
	// SPEC-1.0 §9.2: Per-call multi-root @here disambiguation (Fixes Anomaly A).
	if ambiguousHere && (common.Entity == "" || common.Entity == "@here" || common.Entity == "@peers") {
		if write || spec.Write || common.Entity == "@peers" {
			return nil, &bio.Error{
				Code:    bio.ErrHereAmbiguous,
				Message: "multiple workspace roots contain ledgers; pass cwd, workspace, or an explicit @root:<n> / @id:<eid> handle",
				Detail:  map[string]any{"candidates": candidates},
			}
		}
		return map[string]any{
			"ambiguous":  true,
			"code":       bio.ErrHereAmbiguous,
			"message":    "multiple workspace roots contain ledgers; pass cwd, workspace, or an explicit @root:<n> / @id:<eid> handle",
			"candidates": candidates,
		}, nil
	}
	if e.WorkspaceLocked {
		if err := checkWorkspaceLockedSelector(sess, common.Entity, spec.Name == "bio_associate"); err != nil {
			return nil, err
		}
	}
	if common.Entity == "*" || common.Entity == "@peers" {
		// Witness @here on group calls too so Trigger 4 sees active MCP sessions using * / @peers (P3-09).
		witnessGroup := func(res any, err error) (any, error) {
			if err == nil {
				for _, b := range sess.ListEntities() {
					if b.Handle == "@here" && b.Online && b.Writable {
						e.recordMCPWitness(b)
						break
					}
				}
			}
			return res, err
		}
		switch spec.Name {
		case "bio_world":
			if hasMultiViewPayload(raw) {
				return witnessGroup(e.worldMultiView(ctx, cs, common.Entity, raw))
			}
			return witnessGroup(e.worldAll(ctx, cs, common.Entity, raw))
		case "bio_associate":
			if common.Entity == "*" {
				return nil, domainError(bio.ErrEntityNotFound, "\"*\" is not valid for bio_associate; pass explicit entity handles or \"@peers\"")
			}
			return witnessGroup(e.associateFederated(ctx, cs, common.Entity, raw))
		case "bio_recall":
			return witnessGroup(e.recallAll(ctx, cs, common.Entity, raw))
		case "bio_session_search":
			return witnessGroup(e.sessionSearchAll(ctx, cs, common.Entity, raw))
		default:
			return nil, domainError("E_ENTITY_NOT_FOUND", "\"*\" and \"@peers\" are only valid for bio_world, bio_associate, bio_recall, and bio_session_search")
		}
	}
	if spec.Name == "bio_associate" && (common.Entity == "" || strings.Contains(common.Entity, ",")) {
		if common.Entity == "" && cs.sess.Explicit() != "" {
			common.Entity = cs.sess.Explicit()
		} else {
			return e.associateFederated(ctx, cs, common.Entity, raw)
		}
	}
	if spec.Name == "bio_world" {
		if hasMultiViewPayload(raw) {
			res, err := e.worldMultiView(ctx, cs, common.Entity, raw)
			if err != nil {
				return nil, err
			}
			return res, nil
		}
		// Single-entity bio_world fast path (N1): validate ALL options BEFORE any
		// caller-tenant lookup or ledger load (0 EntryCatalogLoads on invalid input
		// even in non-deferred MCP sessions), then bind once via BindReadLedger.
		var args struct {
			bio.WorldOptions
			Format     string `json:"format"`
			Limit      int    `json:"limit"`
			AsOf       string `json:"as_of"`
			DeadlineMS int    `json:"deadline_ms"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		if strings.TrimSpace(args.AsOf) != "" || args.DeadlineMS != 0 {
			return nil, domainError(bio.ErrInvalidRequest, "as_of and deadline_ms require multi-view mode (pass views)")
		}
		format := strings.TrimSpace(args.Format)
		if format == "" {
			format = "text"
		}
		if format != "text" && format != "json" {
			return nil, domainError(bio.ErrInvalidRequest, "bio_world format must be \"text\" or \"json\"")
		}
		if format == "text" && args.Limit != 0 {
			return nil, domainError(bio.ErrInvalidRequest, "bio_world limit is only supported with format=\"json\"")
		}
		if format == "json" {
			if args.Limit < 0 {
				return nil, domainError(bio.ErrInvalidRequest, "bio_world limit must be >= 0")
			}
			if args.Limit > 200 {
				return nil, domainError(bio.ErrBudget, "bio_world format=json enforces limit <= 200 claims per call")
			}
		}
		if strings.HasPrefix(strings.TrimSpace(args.Cursor), "wmc1:") {
			return nil, domainError(bio.ErrCursorMismatch, "multi-entity cursor is not valid for single-entity bio_world")
		}
		if err := bio.ValidateWorldOptions(args.WorldOptions); err != nil {
			return nil, err
		}
		var callerTenant string
		var baseTenant string
		bindCtx := ctx
		isHereSelector := common.Entity == "" || common.Entity == "@here"
		if isHereSelector {
			if cs.wsSwitched && !cs.baseAmbiguous {
				var bErr error
				baseTenant, bErr = e.resolveCallerTenantBounded(ctx, cs.baseSess)
				if bErr != nil {
					return nil, bErr
				}
			}
		} else {
			var tErr error
			callerTenant, tErr = e.resolveCallTenantBounded(ctx, cs)
			if tErr != nil {
				return nil, tErr
			}
			bindCtx = route.WithVerifiedCallerTenant(ctx, sess, callerTenant)
		}
		h, bound, led, err := sess.BindReadLedger(bindCtx, common.Entity)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		cfg := led.Config()
		if isHereSelector && cs.wsSwitched && !cs.baseAmbiguous && baseTenant != "" && cfg.Tenant != "" && cfg.Tenant != baseTenant {
			return nil, domainError(bio.ErrTenantIsolation, fmt.Sprintf("cross-tenant cwd/workspace switch from %q to %q is forbidden", baseTenant, cfg.Tenant))
		}
		// SPEC-1.0 §9.2: Tenant Firewall — block explicit cross-tenant access.
		if callerTenant != "" && cfg.Tenant != "" && cfg.Tenant != callerTenant {
			return nil, &bio.Error{
				Code:    bio.ErrTenantIsolation,
				Message: fmt.Sprintf("cross-tenant %s from %q to %q is forbidden", spec.Name, callerTenant, cfg.Tenant),
				Detail:  map[string]any{"caller_tenant": callerTenant, "target_tenant": cfg.Tenant},
			}
		}
		defer func() {
			if retErr == nil {
				e.recordMCPWitness(bound)
			}
		}()
		// P1-7 / INV-1.1b: unified effectiveReadRole + allowCacheWrite gate; peers NEVER write caches.
		effRole := effectiveSingleWorldRole(bound)
		allowCache := effRole != "peer" && e.allowCacheWrite(bound)
		if allowCache {
			_ = led.PersistCatalog(h)
		}
		args.WorldOptions.PeerScope = bound.PeerScope
		args.WorldOptions.AllowSessionCacheWrite = allowCache
		if format == "json" {
			limit := args.Limit
			if limit == 0 {
				limit = 200
			}
			args.WorldOptions.StateLimit = limit
		}
		snap, entries, laws, err := e.Bio.WorldFromLedger(ctx, h, cfg, led, args.WorldOptions)
		if err != nil {
			return nil, err
		}
		nonce, err := GenerateSpotlightingNonce()
		if err != nil {
			return nil, err
		}
		if format == "json" {
			limit := args.Limit
			if limit == 0 {
				limit = 200
			}
			capWorldClaimsWithCursor(&snap, limit, args.Cursor)
			spotlightWorldSnapshot(nonce, cfg.EntityID, effRole, cfg, entries, laws, args.BudgetBytes, args.Cursor, &snap)
			e.emitTrace("bio_world", bound.EntityID, "ok", "json")
			return snap, nil
		}
		spotlightWorldSnapshot(nonce, cfg.EntityID, effRole, cfg, entries, laws, args.BudgetBytes, args.Cursor, &snap)
		e.emitTrace("bio_world", bound.EntityID, "ok", "text")
		return snap.Text, nil
	}
	var callerTenant string
	bindCtx := ctx
	isDirectHere := !cs.wsSwitched && (common.Entity == "" || common.Entity == "@here")
	if !isDirectHere {
		var tErr error
		callerTenant, tErr = e.resolveCallTenantBounded(ctx, cs)
		if tErr != nil {
			return nil, tErr
		}
		bindCtx = route.WithVerifiedCallerTenant(ctx, sess, callerTenant)
	}
	bind := sess.BindReadCtx
	if write {
		bind = sess.BindWriteCtx
	}
	h, bound, err := bind(bindCtx, common.Entity)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return nil, err
	}
	bio.HydrateConfig(h, &cfg)
	// SPEC-1.0 §9.2: Tenant Firewall — block explicit cross-tenant access across ALL entity tools.
	if callerTenant != "" && cfg.Tenant != "" && cfg.Tenant != callerTenant {
		return nil, &bio.Error{
			Code:    bio.ErrTenantIsolation,
			Message: fmt.Sprintf("cross-tenant %s from %q to %q is forbidden", spec.Name, callerTenant, cfg.Tenant),
			Detail:  map[string]any{"caller_tenant": callerTenant, "target_tenant": cfg.Tenant},
		}
	}
	defer func() {
		if retErr == nil {
			e.recordMCPWitness(bound)
		}
	}()
	switch spec.Name {
	case "bio_describe":
		var args struct {
			Mode   string `json:"mode"`
			Budget int    `json:"budget_bytes"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		if args.Mode == "full" && args.Budget == 0 {
			args.Budget = 16384
		}
		out, err := e.DescribeWithMode(ctx, h, bound, cfg, args.Mode, args.Budget)
		if err != nil {
			return nil, err
		}
		if e.Profile() == route.Core {
			return out["text"].(string), nil
		}
		return out, nil
	case "bio_live":
		sample, err := observe.SampleSubjectAt(ctx, cfg, h.Path())
		if err != nil {
			return nil, err
		}
		red, err := observe.RedactSample(e.Bio, h, sample)
		if err != nil {
			return nil, err
		}
		nonce, err := GenerateSpotlightingNonce()
		if err != nil {
			return nil, err
		}
		return spotlightLiveSample(nonce, cfg.EntityID, bound.RoleKind, red), nil
	case "bio_laws":
		var args struct {
			Scopes []string `json:"scopes"`
			Budget int      `json:"budget_bytes"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		laws, err := bio.ReadLawsTolerant(h, cfg)
		if err != nil {
			return nil, err
		}
		if bound.PeerScope != nil && bound.PeerScope.IsRestricted() {
			laws = bio.FilterLawsForPeerScope(laws, bound.PeerScope)
		}
		p, err := e.Bio.PolicyFor(h)
		if err != nil {
			return nil, err
		}
		nonce, err := GenerateSpotlightingNonce()
		if err != nil {
			return nil, err
		}
		spotLaws := spotlightLawLedger(nonce, cfg.EntityID, bound.RoleKind, cfg, laws, func(s string) string { return p.Redact(s).Text })
		text, fallback := bio.RenderLawsV4(spotLaws, args.Scopes, args.Budget)
		text = mergeAdjacentSpotlightingBlocks(text, nonce)
		text = ensureClosedEnvelopes(text, nonce)
		redText := p.Redact(text).Text
		if e.Profile() == route.Core {
			var b strings.Builder
			fmt.Fprintf(&b, "laws_head: %s (%d rules)\n", laws.Head, len(laws.Rules))
			if fallback != "" {
				fmt.Fprintf(&b, "fallback: %s\n", fallback)
			}
			b.WriteString(redText)
			return b.String(), nil
		}
		out := map[string]any{"text": redText, "laws_head": laws.Head, "rules": len(laws.Rules)}
		if fallback != "" {
			out["fallback"] = fallback
		}
		return out, nil
	case "bio_associate":
		var opts bio.AssociateOptions
		if err := json.Unmarshal(raw, &opts); err != nil {
			return nil, err
		}
		// P0.4 MCP budget defaults: neither supplied -> {Tokens: 1200}; only budget_bytes -> {Bytes: n};
		// both given -> enforce both. Clamp tokens to 200..8000.
		if opts.BudgetTokens < 0 {
			return nil, domainError(bio.ErrBudget, "budget_tokens must be >= 0")
		}
		if opts.BudgetBytes < 0 {
			return nil, domainError(bio.ErrBudget, "budget_bytes must be >= 0")
		}
		if opts.BudgetTokens == 0 && opts.BudgetBytes == 0 {
			opts.BudgetTokens = bio.DefaultMCPAssocBudgetTokens
		} else if opts.BudgetTokens > 0 {
			opts.BudgetTokens = min(bio.MaxAssocBudgetTokens, max(bio.MinAssocBudgetTokens, opts.BudgetTokens))
		}
		// SPEC-1.0 §9.4 + P0.3: Exclude low-trust unless explicitly requested via include_low_trust.
		opts.ExcludeLowTrust = !opts.IncludeLowTrust
		opts.PeerScope = bound.PeerScope
		res, err := e.Bio.Associate(ctx, h, cfg, opts, e.allowCacheWrite(bound))
		if err != nil {
			return nil, err
		}
		e.recordAssociateForAliases(cfg.EntityID, opts, res)
		// C1: Disclose harvest_age=<s>s strictly read-only from host spool health.json if present.
		if ageSec, ok := e.readHarvestAgeSec(cfg.EntityID); ok {
			res.HarvestAgeSec = &ageSec
		}
		nonce, err := GenerateSpotlightingNonce()
		if err != nil {
			return nil, err
		}
		hasCtrl := len(cfg.ActiveControllers()) > 0
		effBudget := bio.Budget{Tokens: opts.BudgetTokens, Bytes: opts.BudgetBytes}
		if e.Profile() == route.Core {
			e.emitTrace("bio_associate", bound.EntityID, "ok", "core")
			hitch := e.takeHitchhike(res.Hitchhike)
			return renderCoreAssociate(nonce, cfg.EntityID, bound.RoleKind, hasCtrl, res, effBudget, hitch), nil
		}
		if res.Hitchhike != "" {
			res.Hitchhike = e.takeHitchhike(res.Hitchhike)
		}
		spotlightAssociateResult(nonce, cfg.EntityID, bound.RoleKind, hasCtrl, &res)
		e.emitTrace("bio_associate", bound.EntityID, "ok", "")
		return res, nil
	case "bio_recall":
		var filter bio.RecallOptions
		if err := json.Unmarshal(raw, &filter); err != nil {
			return nil, err
		}
		if filter.Budget < 0 || filter.Budget > 1<<20 {
			return nil, domainError(bio.ErrBudget, "invalid recall budget")
		}
		effectiveBudget := filter.Budget
		if effectiveBudget == 0 {
			if e.Profile() == route.Core {
				effectiveBudget = DefaultMCPCoreRecallBudgetBytes
			} else {
				effectiveBudget = DefaultMCPRecallBudgetBytes
			}
		}
		fetchFilter := filter
		fetchFilter.Budget = 0
		fetchFilter.PeerScope = bound.PeerScope
		refresh := "skipped:read-purity"
		page, err := e.Bio.RecallV3Cached(h, cfg, fetchFilter, e.allowCacheWrite(bound))
		if err != nil {
			return nil, err
		}
		if page.SessionDrill != nil {
			e.maybeCreateAliasEdgesOnRecall(h, bound, cfg.EntityID, page.SessionDrill.SessionID)
		}
		includeSeal := filter.ID != ""
		origSeals := make([]string, len(page.Entries))
		for i := range page.Entries {
			origSeals[i] = page.Entries[i].Seal
			page.Entries[i].EntityHandle = bound.Handle
			compactRecallHitForWire(&page.Entries[i], includeSeal)
		}
		for i := range page.SessionHints {
			page.SessionHints[i].EntityHandle = bound.Handle
			page.SessionHints[i].EntityRoleKind = bound.RoleKind
		}
		for i := range page.SessionHits {
			page.SessionHits[i].EntityHandle = bound.Handle
			page.SessionHits[i].EntityRoleKind = bound.RoleKind
		}
		nonce, err := GenerateSpotlightingNonce()
		if err != nil {
			return nil, err
		}
		hasCtrl := len(cfg.ActiveControllers()) > 0
		if e.Profile() == route.Core {
			hitch := e.takeHitchhike(page.Hitchhike)
			return renderCoreRecall(nonce, cfg.EntityID, bound.RoleKind, hasCtrl, page, filter, origSeals, effectiveBudget, hitch), nil
		}
		if page.SessionDrill != nil {
			wrapped := WrapSpotlighting(nonce, sessionProvenance(bound.RoleKind), cfg.EntityID, prefixEnvelopeLines(page.SessionDrill.Text))
			drillCopy := *page.SessionDrill
			drillCopy.Text = wrapped
			return map[string]any{"session_drill": &drillCopy, "text": wrapped, "refresh": refresh}, nil
		}
		if page.Distill != nil {
			prov := sessionProvenance(bound.RoleKind)
			wrapped := WrapSpotlighting(nonce, prov, cfg.EntityID, prefixEnvelopeLines(page.Distill.Text))
			distillCopy := *page.Distill
			distillCopy.Text = wrapped
			if strings.TrimSpace(distillCopy.Label) != "" {
				distillCopy.Label = WrapSpotlighting(nonce, prov, cfg.EntityID, prefixEnvelopeLines(distillCopy.Label))
			}
			return map[string]any{"distill": &distillCopy, "text": wrapped, "refresh": refresh}, nil
		}
		spotlightRecallPage(nonce, cfg.EntityID, bound.RoleKind, hasCtrl, &page)
		applyPostSpotlightingRecallBudget(&page, refresh, cfg.EntityID, filter, origSeals, effectiveBudget)
		return map[string]any{"page": page, "refresh": refresh}, nil
	case "bio_session_append":
		var args bio.SessionAppendInput
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		args.Channel = "mcp"
		res, err := e.Bio.SessionAppend(ctx, h, cfg.EntityID, args)
		if err == nil {
			e.emitTrace("bio_session_append", cfg.EntityID, "ok", res.Ref)
		}
		return res, err
	case "bio_checkpoint":
		var args struct {
			SessionID      string   `json:"session_id"`
			Summary        string   `json:"summary"`
			Content        string   `json:"content"`
			Role           string   `json:"role"`
			IdempotencyKey string   `json:"idempotency_key"`
			Timestamp      string   `json:"timestamp"`
			Topic          string   `json:"topic"`
			Tags           []string `json:"tags"`
			EvidenceRefs   []string `json:"evidence_refs"`
			Completeness   string   `json:"completeness"`
			ActorRole      string   `json:"actor_role"`
			Model          string   `json:"model"`
			Harness        string   `json:"harness"`
			Scope          string   `json:"scope"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		if strings.TrimSpace(args.Summary) == "" {
			return nil, domainError("E_INVALID_REQUEST", "summary is required for bio_checkpoint")
		}
		content := strings.TrimSpace(args.Content)
		if content == "" {
			content = strings.TrimSpace(args.Summary)
		}
		role := strings.TrimSpace(args.Role)
		if role == "" {
			role = "note"
		}
		completeness := strings.TrimSpace(args.Completeness)
		if completeness == "" {
			completeness = "complete"
		}
		res, err := e.Bio.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
			SessionID:      args.SessionID,
			Role:           role,
			Content:        content,
			Summary:        args.Summary,
			IdempotencyKey: args.IdempotencyKey,
			Timestamp:      args.Timestamp,
			Client:         "mcp-checkpoint",
			Completeness:   completeness,
			Provenance:     "told:agent",
			Topic:          args.Topic,
			Tags:           args.Tags,
			EvidenceRefs:   args.EvidenceRefs,
			ActorRole:      args.ActorRole,
			Model:          args.Model,
			Harness:        args.Harness,
			Scope:          args.Scope,
			Channel:        "mcp",
		})
		if err == nil {
			e.emitTrace("bio_checkpoint", cfg.EntityID, "ok", res.Ref)
		}
		return res, err
	case "bio_session_show":
		if bound.PeerScope != nil && !bound.PeerScope.SessionsAllowed() {
			return nil, domainError(bio.ErrPeerScopeDenied, "peer scope forbids reading session transcripts")
		}
		var args bio.SessionShowOptions
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		res, err := e.Bio.SessionShowCached(h, cfg, args, e.allowCacheWrite(bound))
		if err != nil {
			return nil, err
		}
		nonce, err := GenerateSpotlightingNonce()
		if err != nil {
			return nil, err
		}
		spotlightSessionShow(nonce, cfg.EntityID, bound.RoleKind, &res)
		return res, nil
	case "bio_session_search":
		if bound.PeerScope != nil && !bound.PeerScope.SessionsAllowed() {
			return nil, domainError(bio.ErrPeerScopeDenied, "peer scope forbids searching session transcripts")
		}
		var args bio.SessionSearchOptions
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		page, err := e.Bio.SessionSearchCached(h, cfg, args, e.allowCacheWrite(bound))
		if err != nil {
			return nil, err
		}
		for i := range page.Hits {
			page.Hits[i].EntityHandle = bound.Handle
			page.Hits[i].EntityRoleKind = bound.RoleKind
		}
		nonce, err := GenerateSpotlightingNonce()
		if err != nil {
			return nil, err
		}
		spotlightSessionSearch(nonce, cfg.EntityID, bound.RoleKind, &page)
		return page, nil
	case "bio_trace":
		var args bio.TraceOptions
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		args.PeerScope = bound.PeerScope
		res, err := e.Bio.TraceCached(h, cfg, args, e.allowCacheWrite(bound))
		if err != nil {
			return nil, err
		}
		entries, _ := bio.LoadEntriesCataloged(h, cfg, e.allowCacheWrite(bound))
		laws, _ := bio.ReadLawsTolerant(h, cfg)
		nonce, err := GenerateSpotlightingNonce()
		if err != nil {
			return nil, err
		}
		if e.Profile() == route.Core {
			return renderCoreTrace(nonce, cfg.EntityID, bound.RoleKind, cfg, entries, laws, res), nil
		}
		spotlightTraceResult(nonce, cfg.EntityID, bound.RoleKind, cfg, entries, laws, &res)
		return res, nil
	case "bio_record":
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rawMap); err != nil {
			return nil, err
		}
		var amendSpecs []bio.AmendSpec
		if rawAmend, hasAmend := rawMap["amend"]; hasAmend {
			var aErr error
			amendSpecs, aErr = bio.ParseAmendSpecs(rawAmend)
			if aErr != nil {
				return nil, aErr
			}
			delete(rawMap, "amend")
		}
		cleanRaw, _ := json.Marshal(rawMap)
		var args bio.RecordInput
		if err := json.Unmarshal(cleanRaw, &args); err != nil {
			return nil, err
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(args.SubjectKey)), "entity.") {
			return nil, domainError(bio.ErrProvenance, fmt.Sprintf("MCP channel cannot write reserved entity attribute %q", strings.TrimSpace(args.SubjectKey)))
		}
		args.Channel = "mcp"
		// Pure amend call via bio_record{entity, idempotency_key, amend:[...]} without title/body.
		if len(amendSpecs) > 0 && strings.TrimSpace(args.Title) == "" && strings.TrimSpace(args.Body) == "" {
			if strings.TrimSpace(args.ReviewAt) != "" {
				return nil, domainError(bio.ErrInvalidInput, "amend entries cannot carry review_at")
			}
			var receipts []bio.Receipt
			for i, spec := range amendSpecs {
				meta := args
				if len(amendSpecs) > 1 && meta.IdempotencyKey != "" {
					meta.IdempotencyKey = fmt.Sprintf("%s:a%d", meta.IdempotencyKey, i)
				}
				r, aErr := e.Bio.RecordAmend(ctx, h, cfg.EntityID, spec, meta)
				if aErr != nil {
					return nil, aErr
				}
				receipts = append(receipts, r)
			}
			if len(receipts) == 1 {
				return receipts[0], nil
			}
			return map[string]any{"amended": len(receipts), "receipts": receipts}, nil
		}
		rec, err := e.Bio.Record(ctx, h, cfg.EntityID, args)
		if err != nil {
			return nil, err
		}
		for i, spec := range amendSpecs {
			meta := args
			meta.Title = ""
			meta.Body = ""
			if meta.IdempotencyKey != "" {
				meta.IdempotencyKey = fmt.Sprintf("%s:a%d", meta.IdempotencyKey, i)
			}
			if _, aErr := e.Bio.RecordAmend(ctx, h, cfg.EntityID, spec, meta); aErr != nil {
				return nil, aErr
			}
		}
		return rec, nil
	case "bio_signal_ingest":
		var args struct {
			Signals []bio.SignalInput `json:"signals"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		return e.Bio.IngestSignals(ctx, h, cfg.EntityID, args.Signals)
	case "bio_law_update":
		var args bio.LawOp
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		return e.Bio.ApplyLaw(ctx, h, cfg.EntityID, args)
	case "bio_observe":
		var args struct {
			Flush bool `json:"flush_volatile"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		return observe.ObserveSubject(ctx, e.Bio, h, cfg, common.Apply, args.Flush, false)
	case "bio_archaeology":
		var args struct {
			Max int `json:"max"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		if args.Max == 0 {
			args.Max = 200
		}
		return observe.RunArchaeology(ctx, e.Bio, h, cfg, common.Apply, false, args.Max)
	case "bio_status":
		return doctor.BuildStatus(ctx, doctor.Options{
			Path:         h.Path(),
			WorkspaceDir: sess.Options().WorkspaceCWD,
			UserHome:     sess.Options().UserHome,
			Service:      e.Bio,
		})
	case "bio_doctor":
		return doctor.Run(ctx, doctor.Options{Path: h.Path(), WorkspaceDir: sess.Options().WorkspaceCWD, UserHome: sess.Options().UserHome, Service: e.Bio}), nil
	case "bio_proposals":
		var args struct {
			ID     string `json:"id"`
			Status string `json:"status"`
			Why    string `json:"why"`
			Limit  int    `json:"limit"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		switch common.Op {
		case "list":
			list, err := bio.ListProposals(h.Root(), cfg, args.Status, args.Limit)
			if err != nil {
				return nil, err
			}
			nonce, err := GenerateSpotlightingNonce()
			if err != nil {
				return nil, err
			}
			propProv := "proposals/"
			if bound.RoleKind == "peer" {
				propProv = "peer:proposals/"
			}
			for i := range list {
				if list[i].ProposedTitle != "" {
					list[i].ProposedTitle = WrapSpotlighting(nonce, propProv, cfg.EntityID, list[i].ProposedTitle)
				}
				if list[i].Decision != nil && list[i].Decision.Why != "" {
					cp := *list[i].Decision
					cp.Why = WrapSpotlighting(nonce, propProv, cfg.EntityID, cp.Why)
					list[i].Decision = &cp
				}
			}
			return list, nil
		case "show":
			prop, err := bio.ShowProposal(h.Root(), cfg, args.ID)
			if err != nil {
				return nil, err
			}
			nonce, err := GenerateSpotlightingNonce()
			if err != nil {
				return nil, err
			}
			propProv := "proposals/"
			if bound.RoleKind == "peer" {
				propProv = "peer:proposals/"
			}
			for _, field := range []string{"body", "text", "title", "proposed_title", "why", "summary"} {
				if val, ok := prop[field].(string); ok && val != "" {
					prop[field] = WrapSpotlighting(nonce, propProv, cfg.EntityID, val)
				}
			}
			if dec, ok := prop["decision"].(map[string]any); ok {
				if val, ok := dec["why"].(string); ok && val != "" {
					dec["why"] = WrapSpotlighting(nonce, propProv, cfg.EntityID, val)
				}
			}
			return prop, nil
		default:
			return e.Bio.AdjudicateProposal(ctx, h, cfg.EntityID, bio.AdjudicateInput{ID: args.ID, Action: common.Op, Why: args.Why, Reviewer: "mcp-l1"})
		}
	}
	return nil, domainError("E_PROFILE_FORBIDDEN", "tool action unavailable")
}

func (e *Engine) callGuard(ctx context.Context, spec toolSpec, raw json.RawMessage) (any, error) {
	if e.Guard == nil {
		e.Guard = &guard.Engine{Bio: e.Bio}
	}
	sess, ambiguousHere, candidates := e.rootsState()
	guardCandidates := make([]RootCandidate, len(candidates))
	for i, c := range candidates {
		// Guard profile never leaks host filesystem paths or URIs.
		c.RootURI = ""
		guardCandidates[i] = c
	}
	checkGuardEntity := func(entity string) error {
		if entity == "" {
			return domainError("E_ENTITY_REQUIRED", "entity is required")
		}
		if entity == "*" {
			return domainError("E_GUARD_FORBIDDEN", "guard cannot address all entities")
		}
		if ambiguousHere && entity == "@here" {
			return &bio.Error{
				Code:    bio.ErrHereAmbiguous,
				Message: "multiple workspace roots contain ledgers; pass an explicit @root:<n> or @id:<eid> handle",
				Detail:  map[string]any{"candidates": guardCandidates},
			}
		}
		return nil
	}
	resolveGuardTenant := func(entity string) (string, context.Context, error) {
		if ambiguousHere || entity == "@here" {
			return "", ctx, nil
		}
		t, err := e.resolveCallerTenantBounded(ctx, sess)
		if err != nil {
			return "", ctx, err
		}
		return t, route.WithVerifiedCallerTenant(ctx, sess, t), nil
	}
	checkGuardTenant := func(h *store.Home, callerTenant string) (bio.ConfigV3, error) {
		cfg, err := bio.OpenConfig(h)
		if err != nil {
			return bio.ConfigV3{}, err
		}
		if err := bio.HydrateConfigCheckedCtx(ctx, h, &cfg); err != nil && callerTenant != "" {
			return bio.ConfigV3{}, domainError(bio.ErrEntityChanged, "entity configuration could not be verified")
		}
		if callerTenant != "" && cfg.Tenant != "" && cfg.Tenant != callerTenant {
			return bio.ConfigV3{}, &bio.Error{
				Code:    bio.ErrTenantIsolation,
				Message: fmt.Sprintf("cross-tenant %s from %q to %q is forbidden", spec.Name, callerTenant, cfg.Tenant),
				Detail:  map[string]any{"caller_tenant": callerTenant, "target_tenant": cfg.Tenant},
			}
		}
		return cfg, nil
	}
	switch spec.Name {
	case "guard_brief", "guard_recall", "guard_next":
		var args struct {
			Entity string `json:"entity"`
			Topic  string `json:"topic"`
			Query  string `json:"query"`
			Task   string `json:"task"`
		}
		if err := guard.DecodeSimple(raw, spec.Fields, &args); err != nil {
			return nil, err
		}
		if err := checkGuardEntity(args.Entity); err != nil {
			return nil, err
		}
		callerTenant, callCtx, err := resolveGuardTenant(args.Entity)
		if err != nil {
			return nil, err
		}
		h, _, err := sess.BindReadCtx(callCtx, args.Entity)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		if _, err := checkGuardTenant(h, callerTenant); err != nil {
			return nil, err
		}
		switch spec.Name {
		case "guard_brief":
			return e.Guard.Brief(h)
		case "guard_recall":
			return e.Guard.Recall(h, "connection", args.Topic, args.Query)
		default:
			return e.Guard.Next(h, args.Task)
		}
	case "guard_answer":
		a, err := guard.DecodeAnswer(raw)
		if err != nil {
			return nil, err
		}
		if err := checkGuardEntity(a.Entity); err != nil {
			return nil, err
		}
		callerTenant, callCtx, err := resolveGuardTenant(a.Entity)
		if err != nil {
			return nil, err
		}
		h, bound, err := sess.BindWriteCtx(callCtx, a.Entity)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		if _, err := checkGuardTenant(h, callerTenant); err != nil {
			return nil, err
		}
		return e.Guard.Answer(ctx, h, bound.EntityID, a)
	case "guard_tell":
		t, err := guard.DecodeTell(raw)
		if err != nil {
			return nil, err
		}
		if err := checkGuardEntity(t.Entity); err != nil {
			return nil, err
		}
		callerTenant, callCtx, err := resolveGuardTenant(t.Entity)
		if err != nil {
			return nil, err
		}
		h, bound, err := sess.BindWriteCtx(callCtx, t.Entity)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		if _, err := checkGuardTenant(h, callerTenant); err != nil {
			return nil, err
		}
		return e.Guard.Tell(ctx, h, bound.EntityID, t)
	}
	return nil, domainError("E_GUARD_FORBIDDEN", "unknown guard tool")
}

func capWorldClaimsWithCursor(snap *bio.WorldSnapshot, limit int, cursorTok string) {
	if snap == nil || limit <= 0 {
		return
	}
	cur, hasCur := bio.DecodeWorldCursor(cursorTok)

	// Flatten state claims count so offset & continuation cursors are exact even when
	// WorldFromLedger materialized a bounded cursor window (StateOffset/TotalState).
	totalState := 0
	for _, ts := range snap.Topics {
		totalState += len(ts.Claims)
	}
	if snap.TotalState > snap.StateOffset+totalState {
		totalState = snap.TotalState
	} else if snap.StateOffset+totalState > totalState {
		totalState = snap.StateOffset + totalState
	}
	totalGrain := snap.TotalGrain
	if totalGrain < snap.GrainOffset+len(snap.Grain) {
		totalGrain = snap.GrainOffset + len(snap.Grain)
	}

	setTrunc := func(sec string, rem int, nextOff int) {
		if rem <= 0 {
			return
		}
		if snap.Truncated == nil {
			snap.Truncated = map[string]int{}
		}
		if snap.Cursors == nil {
			snap.Cursors = map[string]string{}
		}
		snap.Truncated[sec] = rem
		snap.Cursors[sec] = bio.EncodeWorldCursor(sec, nextOff, snap.LedgerHead)
	}

	if hasCur && cur.Section == "grain" {
		snap.Topics = []bio.WorldTopicState{}
		start := max(0, cur.Offset-snap.GrainOffset)
		if start >= len(snap.Grain) {
			snap.Grain = nil
			return
		}
		slice := snap.Grain[start:]
		kept := min(limit, len(slice))
		snap.Grain = slice[:kept]
		absEnd := snap.GrainOffset + start + kept
		if absEnd < totalGrain {
			setTrunc("grain", totalGrain-absEnd, absEnd)
		} else if snap.Truncated != nil {
			delete(snap.Truncated, "grain")
			delete(snap.Cursors, "grain")
		}
		return
	}

	if hasCur && cur.Section == "state" {
		snap.Grain = nil
		skip := max(0, cur.Offset-snap.StateOffset)
		remaining := limit
		keptTopics := make([]bio.WorldTopicState, 0, len(snap.Topics))
		keptCount := 0
		for _, ts := range snap.Topics {
			if skip >= len(ts.Claims) {
				skip -= len(ts.Claims)
				continue
			}
			claims := ts.Claims[skip:]
			skip = 0
			if remaining <= 0 {
				break
			}
			if len(claims) > remaining {
				claims = claims[:remaining]
			}
			ts.Claims = claims
			keptCount += len(claims)
			remaining -= len(claims)
			keptTopics = append(keptTopics, ts)
		}
		snap.Topics = keptTopics
		nextOff := max(cur.Offset, snap.StateOffset) + keptCount
		if nextOff < totalState {
			setTrunc("state", totalState-nextOff, nextOff)
		} else if snap.Truncated != nil {
			delete(snap.Truncated, "state")
			delete(snap.Cursors, "state")
		}
		return
	}

	// Default (no section cursor or non-state/grain section cursor):
	// cap state claims first, then spend remaining limit on grain claims.
	remaining := limit
	keptTopics := make([]bio.WorldTopicState, 0, len(snap.Topics))
	keptState := 0
	for _, ts := range snap.Topics {
		if remaining <= 0 {
			continue
		}
		claims := ts.Claims
		if len(claims) > remaining {
			claims = claims[:remaining]
		}
		ts.Claims = claims
		keptState += len(claims)
		remaining -= len(claims)
		keptTopics = append(keptTopics, ts)
	}
	snap.Topics = keptTopics
	if snap.StateOffset+keptState < totalState {
		setTrunc("state", totalState-(snap.StateOffset+keptState), snap.StateOffset+keptState)
	}
	if remaining <= 0 {
		snap.Grain = nil
		if totalGrain > 0 {
			setTrunc("grain", totalGrain, 0)
		}
		return
	}
	keptGrain := min(remaining, len(snap.Grain))
	snap.Grain = snap.Grain[:keptGrain]
	if snap.GrainOffset+keptGrain < totalGrain {
		setTrunc("grain", totalGrain-(snap.GrainOffset+keptGrain), snap.GrainOffset+keptGrain)
	}
}

// DefaultMCPRecallBudgetBytes caps default MCP bio_recall wire responses
// post-Spotlighting at 16 KiB so responses stay safely inside inline MCP
// client limits without spilling to temp files, while paginating remaining
// matches via snapshot-consistent cursors.
const DefaultMCPRecallBudgetBytes = 16 * 1024

// compactRecallHitForWire strips internal disk-plumbing and redundant
// cryptographic storage fields from MCP bio_recall hits without altering
// any semantic, provenance, or SPEC-1.0 §9.4 Spotlighting guarantee.
func compactRecallHitForWire(h *bio.RecallHit, includeSeal bool) {
	if h == nil {
		return
	}
	if h.Lineage != nil {
		if h.ActorRole == "" {
			h.ActorRole = h.Lineage.Role
		}
		if h.Model == "" {
			h.Model = h.Lineage.Model
		}
		if h.Harness == "" {
			h.Harness = h.Lineage.Harness
		}
		h.Lineage = nil
	}
	h.Format = ""
	h.KeyNS = ""
	h.ContentDigest = ""
	h.OpDigest = ""
	h.Salt = ""
	h.Sig = ""
	if !includeSeal {
		h.Seal = ""
	}
}

func recallWireSize(page bio.RecallPage, refresh string) int {
	if refresh != "" {
		return len(bytes.TrimSpace(encode(map[string]any{"page": page, "refresh": refresh})))
	}
	return len(bytes.TrimSpace(encode(page)))
}

// applyPostSpotlightingRecallBudget packs spotlighted RecallPage entries to fit
// within budget bytes on the actual post-Spotlighting JSON wire payload.
// It always retains at least 1 entry when entries exist and recomputes a valid
// snapshot cursor whenever entries are trimmed so callers can paginate cleanly.
func applyPostSpotlightingRecallBudget(page *bio.RecallPage, refresh, entityID string, filter bio.RecallOptions, origSeals []string, budget int) {
	if page == nil || budget <= 0 {
		return
	}
	if recallWireSize(*page, refresh) <= budget {
		return
	}
	sealAt := func(idx int) string {
		if idx >= 0 && idx < len(origSeals) && origSeals[idx] != "" {
			return origSeals[idx]
		}
		if idx >= 0 && idx < len(page.Entries) {
			return page.Entries[idx].Seal
		}
		return ""
	}
	origEntries := page.Entries
	if len(origEntries) > 1 {
		best := *page
		best.Entries = origEntries[:1]
		if entityID != "" {
			best.Cursor = bio.EncodeRecallCursorWithPosition(entityID, filter, page.LedgerHead, page.LawsHead, page.AsOf, page.WallNow, origEntries[0].ID, sealAt(0))
		}
		for k := 2; k <= len(origEntries); k++ {
			cand := *page
			cand.Entries = origEntries[:k]
			if k < len(origEntries) && entityID != "" {
				cand.Cursor = bio.EncodeRecallCursorWithPosition(entityID, filter, page.LedgerHead, page.LawsHead, page.AsOf, page.WallNow, origEntries[k-1].ID, sealAt(k-1))
			}
			if recallWireSize(cand, refresh) > budget {
				break
			}
			best = cand
		}
		*page = best
	}
	for len(page.SessionHits) > 1 && recallWireSize(*page, refresh) > budget {
		page.SessionHits = page.SessionHits[:len(page.SessionHits)-1]
	}
}

func isHereBound(bound route.BoundEntity) bool {
	return bound.Handle == "@here" || slices.Contains(bound.Aliases, "@here")
}

// effectiveReadRole unifies Spotlighting role-tier downgrading across worldAll,
// recallAll, and sessionSearchAll: anything outside @here (or marked CrossEntity
// or peer) is downgraded to "peer".
func effectiveReadRole(bound route.BoundEntity, isHere bool) string {
	if !isHere || bound.CrossEntity || bound.IsPeer || bound.RoleKind == "peer" {
		return "peer"
	}
	if bound.RoleKind == "" {
		return "primary"
	}
	return bound.RoleKind
}

// resolveGroupTargetsCtx resolves "@peers" or "*" with unified tenant-firewall
// enforcement, high-trust EntityID deduplication, and explicit error surfacing
// for declared unreachable/corrupt peers, offline registry entries, and --root errors.
// When deferTenantFilter is true (used by worldAll so @here is folded inside runOne
// before tenant filtering), entry hydration and caller-tenant filtering are deferred
// to worldAll's bounded @here step.
func resolveGroupTargetsCtx(ctx context.Context, sess *route.Session, selector, callerTenant string, deferTenantFilter bool) ([]route.BoundEntity, []bio.WorldEntityError, error) {
	var targets []route.BoundEntity
	var errs []bio.WorldEntityError
	if selector == "@peers" {
		peers, peerErrs, pErr := sess.ResolvePeersGroupCtx(ctx, deferTenantFilter || sess.Options().DeferHydrate)
		if pErr != nil {
			return nil, nil, pErr
		}
		targets = peers
		for _, pe := range peerErrs {
			errs = append(errs, bio.WorldEntityError{
				Handle:   pe.Handle,
				EntityID: pe.EntityID,
				Code:     pe.Code,
				Message:  pe.Message,
			})
		}
		return targets, errs, nil
	}

	all := sess.ListEntities()
	if !deferTenantFilter && callerTenant == "" {
		seenTenants := map[string]bool{}
		for _, b := range all {
			if b.Online && strings.TrimSpace(b.Tenant) != "" {
				seenTenants[strings.TrimSpace(b.Tenant)] = true
			}
		}
		if len(seenTenants) >= 2 {
			return nil, nil, domainError(bio.ErrTenantIsolation, "wildcard query across multiple distinct non-empty tenants is forbidden; pass cwd, workspace, or an explicit entity handle")
		}
	}
	// Prioritize online high-trust bindings (@here > peers > registered aliases > extra roots)
	// before recording offline stubs so a live --root replaces an offline registry entry cleanly.
	onlineEIDs := make(map[string]bool, len(all))
	for _, b := range all {
		if b.Online && b.EntityID != "" {
			onlineEIDs[b.EntityID] = true
		}
	}
	seenEID := make(map[string]bool, len(all))
	for _, b := range all {
		if !b.Online {
			if b.EntityID != "" && onlineEIDs[b.EntityID] {
				continue
			}
			errs = append(errs, bio.WorldEntityError{
				Handle:   b.Handle,
				EntityID: b.EntityID,
				Code:     bio.ErrEntityOffline,
				Message:  "registered entity is offline",
			})
			continue
		}
		if !deferTenantFilter && callerTenant != "" && b.Tenant != "" && b.Tenant != callerTenant {
			continue
		}
		if b.EntityID != "" {
			if seenEID[b.EntityID] {
				continue
			}
			seenEID[b.EntityID] = true
		}
		targets = append(targets, b)
	}
	for _, re := range sess.ExtraRootErrors() {
		errs = append(errs, bio.WorldEntityError{
			Handle:   re.Handle,
			EntityID: re.EntityID,
			Code:     re.Code,
			Message:  re.Message,
		})
	}
	return targets, errs, nil
}

func spotlightEntityErrors(nonce string, errs []bio.WorldEntityError) []bio.WorldEntityError {
	if len(errs) == 0 {
		return errs
	}
	out := make([]bio.WorldEntityError, len(errs))
	for i, er := range errs {
		cp := er
		if cp.Handle != "" {
			cp.Handle = WrapSpotlighting(nonce, "peer:error", cp.EntityID, cp.Handle)
		}
		if cp.Message != "" {
			cp.Message = WrapSpotlighting(nonce, "peer:error", cp.EntityID, cp.Message)
		}
		out[i] = cp
	}
	return out
}

func checkWorkspaceLockedPath(sess *route.Session, lockedDir, tok string) error {
	if tok == "" || !route.IsPathSelector(tok) {
		return nil
	}
	lp, rErr := route.ResolvePathLedger(tok, sess.Options().WorkspaceCWD, sess.Options().UserHome)
	if rErr != nil {
		return domainError(bio.ErrTenantIsolation, "workspace is locked (--workspace); cross-directory path access outside locked workspace is forbidden")
	}
	targetDir := lp
	if filepath.Base(filepath.Clean(lp)) == ".sula-bio" {
		targetDir = filepath.Dir(filepath.Clean(lp))
	}
	if lockedDir != "" && !store.IsSameOrDescendant(lockedDir, store.CanonicalPath(targetDir)) {
		return domainError(bio.ErrTenantIsolation, "workspace is locked (--workspace); cross-directory path access outside locked workspace is forbidden")
	}
	return nil
}

// checkWorkspaceLockedSelector validates entity path selectors against --workspace.
// Lock 3 R2-P1-1: Split on ',' ONLY when allowCommaSplit is true (bio_associate);
// single-entity tools validate the whole unsplit selector so sibling paths containing
// commas cannot bypass the lock and locked workspaces whose name contains a comma work.
func checkWorkspaceLockedSelector(sess *route.Session, sel string, allowCommaSplit bool) error {
	trimmed := strings.TrimSpace(sel)
	if trimmed == "" {
		return nil
	}
	lockedDir := store.CanonicalPath(sess.Options().WorkspaceCWD)
	if !allowCommaSplit {
		return checkWorkspaceLockedPath(sess, lockedDir, trimmed)
	}
	for _, rawTok := range strings.Split(sel, ",") {
		if err := checkWorkspaceLockedPath(sess, lockedDir, strings.TrimSpace(rawTok)); err != nil {
			return err
		}
	}
	return nil
}

// associateFederated executes P2.7 federated bio_associate (@here+@host 75%/25% default,
// unused budget redistributed @here first then @host, zero-oracle hidden vault isolation,
// and constant NOT SEARCHED disclosure line).
func (e *Engine) associateFederated(ctx context.Context, cs callSession, selector string, raw []byte) (any, error) {
	var opts bio.AssociateOptions
	if err := json.Unmarshal(raw, &opts); err != nil {
		return nil, err
	}
	if opts.BudgetTokens < 0 {
		return nil, domainError(bio.ErrBudget, "budget_tokens must be >= 0")
	}
	if opts.BudgetBytes < 0 {
		return nil, domainError(bio.ErrBudget, "budget_bytes must be >= 0")
	}
	if opts.BudgetTokens == 0 && opts.BudgetBytes == 0 {
		opts.BudgetTokens = bio.DefaultMCPAssocBudgetTokens
	} else if opts.BudgetTokens > 0 {
		opts.BudgetTokens = min(bio.MaxAssocBudgetTokens, max(bio.MinAssocBudgetTokens, opts.BudgetTokens))
	}
	opts.ExcludeLowTrust = !opts.IncludeLowTrust

	// Enforce Tenant Firewall BEFORE opening any federated target or disclosing handles (SPEC-1.0 §9.2).
	callerTenant, tErr := e.resolveCallTenantBounded(ctx, cs)
	if tErr != nil {
		return nil, tErr
	}
	bindCtx := route.WithVerifiedCallerTenant(ctx, cs.sess, callerTenant)

	// Resolve visibility BEFORE opening any index, allocating quota, or computing statistics (P2.7).
	plan, err := cs.sess.ResolveAssociateFederationWithTenant(bindCtx, selector, callerTenant)
	if err != nil {
		return nil, err
	}
	notSearchedLine := route.FormatNotSearchedFederation(plan.VisibleNotSearched)
	effBudget := bio.Budget{Tokens: opts.BudgetTokens, Bytes: opts.BudgetBytes}

	type openedTarget struct {
		handle string
		quota  int
		h      *store.Home
		bound  route.BoundEntity
		cfg    bio.ConfigV3
		hasCtr bool
	}
	var opened []openedTarget
	defer func() {
		for _, ot := range opened {
			if ot.h != nil {
				ot.h.Close()
			}
		}
	}()
	for _, tgt := range plan.Targets {
		h, bound, bErr := cs.sess.BindReadCtx(bindCtx, tgt.Handle)
		if bErr != nil {
			// If an implicit @host failed to open, treat it as absent rather than leaking.
			if selector == "" && tgt.Handle == "@host" {
				continue
			}
			return nil, bErr
		}
		cfg, cErr := bio.OpenConfig(h)
		if cErr != nil {
			h.Close()
			if selector == "" && tgt.Handle == "@host" {
				continue
			}
			return nil, cErr
		}
		if hErr := bio.HydrateConfigChecked(h, &cfg); hErr != nil && callerTenant != "" {
			h.Close()
			if selector == "" && tgt.Handle == "@host" {
				continue
			}
			return nil, hErr
		}
		if callerTenant != "" && cfg.Tenant != "" && cfg.Tenant != callerTenant {
			h.Close()
			if selector == "" && tgt.Handle == "@host" {
				continue
			}
			return nil, &bio.Error{
				Code:    bio.ErrTenantIsolation,
				Message: fmt.Sprintf("cross-tenant bio_associate from %q to %q is forbidden", callerTenant, cfg.Tenant),
				Detail:  map[string]any{"caller_tenant": callerTenant, "target_tenant": cfg.Tenant},
			}
		}
		opened = append(opened, openedTarget{
			handle: tgt.Handle,
			quota:  tgt.Quota,
			h:      h,
			bound:  bound,
			cfg:    cfg,
			hasCtr: len(cfg.ActiveControllers()) > 0,
		})
	}
	if len(opened) == 0 {
		return nil, domainError(bio.ErrEntityNotFound, "no visible entities available for associate")
	}
	if len(opened) == 1 {
		opened[0].quota = 100
	}

	totalItemBudget := effBudget
	if effBudget.Tokens > 0 {
		totalItemBudget = effBudget.ItemBudget()
	}

	runOne := func(ot openedTarget, shareBudget bio.Budget) (bio.AssociateResult, error) {
		o := opts
		o.PeerScope = ot.bound.PeerScope
		if shareBudget.Tokens > 0 {
			o.BudgetTokens = min(bio.MaxAssocBudgetTokens, max(bio.MinAssocBudgetTokens, shareBudget.Tokens))
		}
		if shareBudget.Bytes > 0 {
			o.BudgetBytes = shareBudget.Bytes
		}
		res, aErr := e.Bio.Associate(ctx, ot.h, ot.cfg, o, e.allowCacheWrite(ot.bound))
		if aErr != nil {
			return bio.AssociateResult{}, aErr
		}
		if ageSec, ok := e.readHarvestAgeSec(ot.cfg.EntityID); ok {
			res.HarvestAgeSec = &ageSec
		}
		e.recordAssociateForAliases(ot.cfg.EntityID, o, res)
		return res, nil
	}

	shares := make([]bio.Budget, 0, len(opened))
	results := make([]bio.AssociateResult, 0, len(opened))
	keptOpened := make([]openedTarget, 0, len(opened))
	droppedImplicitHost := false
	for _, ot := range opened {
		var share bio.Budget
		if len(opened) == 1 {
			share = effBudget
		} else {
			share = bio.Budget{
				Tokens: (totalItemBudget.Tokens*ot.quota)/100 + 120,
				Bytes:  (totalItemBudget.Bytes * ot.quota) / 100,
			}
			if effBudget.Tokens > 0 && share.Tokens < bio.MinAssocBudgetTokens {
				share.Tokens = bio.MinAssocBudgetTokens
			}
		}
		res, rErr := runOne(ot, share)
		if rErr != nil {
			// Lock 3 P2: an implicit @host failing Associate must degrade gracefully
			// rather than failing the caller's @here recall or leaking host state.
			if selector == "" && ot.handle == "@host" {
				droppedImplicitHost = true
				continue
			}
			return nil, rErr
		}
		keptOpened = append(keptOpened, ot)
		shares = append(shares, share)
		results = append(results, res)
	}
	opened = keptOpened
	if len(opened) == 0 {
		return nil, domainError(bio.ErrEntityNotFound, "no visible entities available for associate")
	}
	// If implicit @host dropped during Associate, rebalance remaining @here to 100%.
	if droppedImplicitHost && len(opened) == 1 {
		opened[0].quota = 100
		if results[0].Conservation != nil && results[0].Conservation.Folded > 0 {
			if r2, rErr := runOne(opened[0], effBudget); rErr == nil {
				results[0] = r2
				shares[0] = effBudget
			}
		}
	}

	// P2.7: Redistribute unused item budget to @here first, then @host second.
	if len(opened) >= 2 && effBudget.Tokens > 0 {
		unusedTotal := 0
		usedByTarget := make([]int, len(opened))
		for i := range opened {
			used := bio.EstimateTokens(results[i].Text)
			usedByTarget[i] = used
			alloc := (totalItemBudget.Tokens * opened[i].quota) / 100
			if alloc > used {
				unusedTotal += alloc - used
			}
		}
		for i := range opened {
			if unusedTotal <= 20 {
				break
			}
			if results[i].Conservation != nil && results[i].Conservation.Folded > 0 {
				boosted := shares[i]
				boosted.Tokens = min(effBudget.Tokens, shares[i].Tokens+unusedTotal)
				if boosted.Tokens > shares[i].Tokens {
					if r2, rErr := runOne(opened[i], boosted); rErr == nil {
						deltaUsed := max(0, bio.EstimateTokens(r2.Text)-usedByTarget[i])
						results[i] = r2
						unusedTotal = max(0, unusedTotal-deltaUsed)
					}
				}
			}
		}
	}

	nonce, err := GenerateSpotlightingNonce()
	if err != nil {
		return nil, err
	}
	slicesOut := make([]federatedAssociateSlice, len(opened))
	var hitch string
	for i, ot := range opened {
		slicesOut[i] = federatedAssociateSlice{
			Handle:   ot.handle,
			EntityID: ot.cfg.EntityID,
			RoleKind: ot.bound.RoleKind,
			HasCtrl:  ot.hasCtr,
			Result:   results[i],
		}
		if hitch == "" && results[i].Hitchhike != "" {
			hitch = e.takeHitchhike(results[i].Hitchhike)
		}
	}

	if e.Profile() == route.Core {
		e.emitTrace("bio_associate", selector, "ok", "core-federated")
		return renderCoreAssociateFederated(nonce, slicesOut, notSearchedLine, effBudget, hitch), nil
	}
	// Full profile federated response: preserve single bio.AssociateResult when only one entity ran.
	if len(opened) == 1 && selector == "" {
		res := results[0]
		res.NotSearchedFederation = notSearchedLine
		spotlightAssociateResult(nonce, opened[0].cfg.EntityID, opened[0].bound.RoleKind, opened[0].hasCtr, &res)
		if res.Hitchhike != "" {
			res.Hitchhike = hitch
		}
		return res, nil
	}
	outEntities := make([]map[string]any, 0, len(opened))
	for i, ot := range opened {
		res := results[i]
		spotlightAssociateResult(nonce, ot.cfg.EntityID, ot.bound.RoleKind, ot.hasCtr, &res)
		outEntities = append(outEntities, map[string]any{
			"handle": ot.handle,
			"result": res,
		})
	}
	return map[string]any{
		"entities":     outEntities,
		"not_searched": notSearchedLine,
	}, nil
}

func (e *Engine) recallAll(ctx context.Context, cs callSession, selector string, raw []byte) (any, error) {
	sess := cs.sess
	var filter bio.RecallOptions
	if err := json.Unmarshal(raw, &filter); err != nil {
		return nil, err
	}
	if filter.Budget < 0 || filter.Budget > 1<<20 {
		return nil, domainError(bio.ErrBudget, "invalid recall budget")
	}
	if filter.Cursor != "" {
		return nil, domainError(bio.ErrCursorMismatch, "cross-entity queries do not support cursors")
	}
	if filter.Limit == 0 {
		filter.Limit = 20
	}
	effectiveBudget := filter.Budget
	if effectiveBudget == 0 {
		if e.Profile() == route.Core {
			effectiveBudget = DefaultMCPCoreRecallBudgetBytes
		} else {
			effectiveBudget = DefaultMCPRecallBudgetBytes
		}
	}
	includeSeal := filter.ID != ""
	callerTenant, err := e.resolveCallTenantBounded(ctx, cs)
	if err != nil {
		return nil, err
	}
	callCtx := route.WithVerifiedCallerTenant(ctx, sess, callerTenant)
	targets, errs, err := resolveGroupTargetsCtx(callCtx, sess, selector, callerTenant, false)
	if err != nil {
		return nil, err
	}
	nonce, err := GenerateSpotlightingNonce()
	if err != nil {
		return nil, err
	}
	out := bio.RecallPage{Entries: []bio.RecallHit{}}
	for _, bound := range targets {
		if ctx != nil && ctx.Err() != nil {
			errs = append(errs, bio.WorldEntityError{
				Handle:   bound.Handle,
				EntityID: bound.EntityID,
				Code:     bio.ErrEntityOffline,
				Message:  ctx.Err().Error(),
			})
			continue
		}
		h, liveBound, bErr := sess.BindVerifiedCtx(callCtx, bound)
		if bErr != nil {
			ep := bio.ErrorPayload(bErr)
			if ep.Code == bio.ErrPeerUnauthorized || ep.Code == bio.ErrEntityNotFound {
				// Revoked peer or newly hidden vault: drop silently with zero leak.
				continue
			}
			if ep.Code == bio.ErrTenantIsolation {
				if selector == "@peers" {
					return nil, bErr
				}
				continue
			}
			errs = append(errs, bio.WorldEntityError{
				Handle:   bound.Handle,
				EntityID: bound.EntityID,
				Code:     ep.Code,
				Message:  ep.Message,
			})
			continue
		}
		cfg, cErr := bio.OpenConfig(h)
		if cErr != nil {
			h.Close()
			ep := bio.ErrorPayload(cErr)
			errs = append(errs, bio.WorldEntityError{
				Handle:   bound.Handle,
				EntityID: bound.EntityID,
				Code:     ep.Code,
				Message:  ep.Message,
			})
			continue
		}
		bio.HydrateConfig(h, &cfg)
		if callerTenant != "" && cfg.Tenant != "" && cfg.Tenant != callerTenant {
			h.Close()
			if selector == "@peers" {
				return nil, &bio.Error{
					Code:    bio.ErrTenantIsolation,
					Message: fmt.Sprintf("cross-tenant @peers recall from %q to %q is forbidden", callerTenant, cfg.Tenant),
					Detail:  map[string]any{"caller_tenant": callerTenant, "target_tenant": cfg.Tenant},
				}
			}
			continue
		}
		isHere := isHereBound(liveBound)
		effRole := effectiveReadRole(liveBound, isHere)
		allowCache := effRole != "peer" && e.allowCacheWrite(liveBound)
		fetchFilter := filter
		fetchFilter.Budget = 0
		fetchFilter.PeerScope = liveBound.PeerScope
		page, rErr := e.Bio.RecallV3Cached(h, cfg, fetchFilter, allowCache)
		entDamage, damaged := damageError(bound.Handle, cfg.EntityID, h.Path())
		h.Close()
		if rErr == nil && damaged {
			errs = append(errs, entDamage)
		}
		if rErr != nil {
			ep := bio.ErrorPayload(rErr)
			if ep.Code == bio.ErrPeerScopeDenied {
				continue
			}
			errs = append(errs, bio.WorldEntityError{
				Handle:   bound.Handle,
				EntityID: cfg.EntityID,
				Code:     ep.Code,
				Message:  ep.Message,
			})
			continue
		}
		entHasCtrl := len(cfg.ActiveControllers()) > 0
		for i := range page.Entries {
			compactRecallHitForWire(&page.Entries[i], includeSeal)
		}
		if e.Profile() != route.Core {
			spotlightRecallPage(nonce, cfg.EntityID, effRole, entHasCtrl, &page)
		}
		for _, hit := range page.Entries {
			hit.EntityHandle = bound.Handle
			hit.EntityRoleKind = effRole
			hit.EntityHasCtrl = entHasCtrl
			if hit.EntityID == "" {
				hit.EntityID = cfg.EntityID
			}
			out.Entries = append(out.Entries, hit)
		}
		if liveBound.PeerScope == nil || liveBound.PeerScope.SessionsAllowed() {
			out.SessionHitsCount += page.SessionHitsCount
			for _, sh := range page.SessionHints {
				sh.EntityHandle = bound.Handle
				sh.EntityRoleKind = effRole
				out.SessionHints = append(out.SessionHints, sh)
			}
			for _, sh := range page.SessionHits {
				sh.EntityHandle = bound.Handle
				sh.EntityRoleKind = effRole
				out.SessionHits = append(out.SessionHits, sh)
			}
		}
	}
	if len(errs) > 0 {
		out.Errors = spotlightEntityErrors(nonce, errs)
		out.Incomplete = true
	}
	mergePlan := bio.BuildQueryPlan(filter.Query, nil)
	slices.SortFunc(out.Entries, func(a, b bio.RecallHit) int {
		return bio.CompareRecallHitsWithPlan(a, b, mergePlan, filter.Axis)
	})
	out.Entries = out.Entries[:min(len(out.Entries), filter.Limit)]
	if len(out.SessionHints) > 0 {
		slices.SortFunc(out.SessionHints, func(a, b bio.SessionHint) int {
			if a.Score != b.Score {
				if a.Score > b.Score {
					return -1
				}
				return 1
			}
			return strings.Compare(a.Ref, b.Ref)
		})
		out.SessionHints = out.SessionHints[:min(len(out.SessionHints), 3)]
	}
	if len(out.SessionHits) > 0 {
		slices.SortFunc(out.SessionHits, bio.CompareSessionHits)
		out.SessionHits = out.SessionHits[:min(len(out.SessionHits), filter.Limit)]
	}
	if e.Profile() == route.Core {
		txt := renderCoreRecall(nonce, "", "primary", false, out, filter, nil, effectiveBudget, "")
		if out.Incomplete {
			txt = fmt.Sprintf("⚠ INCOMPLETE: errors=%d\n", len(out.Errors)) + txt
		}
		return txt, nil
	}
	applyPostSpotlightingRecallBudget(&out, "", "", filter, nil, effectiveBudget)
	return out, nil
}

type multiWorldCursor struct {
	Selector       string `json:"sel"`
	FilterDigest   string `json:"fd"`
	Format         string `json:"fmt"`
	Limit          int    `json:"lim,omitempty"`
	LastIsHere     bool   `json:"lh,omitempty"`
	LastHandle     string `json:"lhn,omitempty"`
	LastEntityID   string `json:"lid,omitempty"`
	MatchSetDigest string `json:"md,omitempty"`
}

func multiWorldFilterDigest(opts bio.WorldOptions) string {
	norm := opts
	norm.Cursor = ""
	norm.BudgetBytes = 0
	norm.PeerScope = nil
	raw, _ := json.Marshal(norm)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

func multiWorldMatchSetDigest(ids []string) string {
	sum := sha256.Sum256([]byte(strings.Join(ids, "\x00")))
	return hex.EncodeToString(sum[:8])
}

func compareMultiWorldSortKey(aIsHere bool, aHandle, aEID string, bIsHere bool, bHandle, bEID string) int {
	if aIsHere != bIsHere {
		if aIsHere {
			return -1
		}
		return 1
	}
	if n := strings.Compare(aHandle, bHandle); n != 0 {
		return n
	}
	return strings.Compare(aEID, bEID)
}

func encodeMultiWorldCursor(c multiWorldCursor) string {
	raw, _ := json.Marshal(c)
	return "wmc1:" + base64.RawURLEncoding.EncodeToString(raw)
}

func decodeMultiWorldCursor(tok string) (multiWorldCursor, bool) {
	b64, ok := strings.CutPrefix(strings.TrimSpace(tok), "wmc1:")
	if !ok || b64 == "" {
		return multiWorldCursor{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return multiWorldCursor{}, false
	}
	var c multiWorldCursor
	if err := json.Unmarshal(raw, &c); err != nil || c.Selector == "" || c.FilterDigest == "" || c.Format == "" || c.LastEntityID == "" {
		return multiWorldCursor{}, false
	}
	return c, true
}

func renderMultiWorldText(out bio.WorldMultiSnapshot, entityTexts []string) string {
	var b strings.Builder
	entityTruncated := 0
	for _, ent := range out.Entities {
		if ent.Truncated {
			entityTruncated++
		}
	}
	if out.Incomplete || out.Truncated || len(out.Errors) > 0 || out.SnapshotDrift || entityTruncated > 0 {
		fmt.Fprintf(&b, "⚠ INCOMPLETE: errors=%d truncated=%t", len(out.Errors), out.Truncated)
		if entityTruncated > 0 {
			fmt.Fprintf(&b, " entity_truncated=%d", entityTruncated)
		}
		if out.SnapshotDrift {
			b.WriteString(" snapshot_drift=true")
		}
		if out.NextCursor != "" {
			fmt.Fprintf(&b, " next_cursor=%s", out.NextCursor)
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "# World (%s): scanned=%d matched=%d returned=%d due=%d contested=%d\n",
		out.Selector, out.ScannedEntities, out.MatchedEntities, out.ReturnedEntities, out.DueTotal, out.ContestedTotal)
	if len(out.Errors) > 0 {
		fmt.Fprintf(&b, "\n## Errors (%d)\n", len(out.Errors))
		for _, er := range out.Errors {
			if er.EntityID != "" {
				fmt.Fprintf(&b, "- %s (%s) [%s]: %s\n", er.Handle, er.EntityID, er.Code, er.Message)
			} else {
				fmt.Fprintf(&b, "- %s [%s]: %s\n", er.Handle, er.Code, er.Message)
			}
		}
	}
	for i, ent := range out.Entities {
		fmt.Fprintf(&b, "\n## %s [%s]\n", ent.Handle, ent.EntityID)
		if i < len(entityTexts) && entityTexts[i] != "" {
			b.WriteString(entityTexts[i])
			if !strings.HasSuffix(entityTexts[i], "\n") {
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

const (
	defaultMultiWorldMCPBudget   = 16 * 1024
	worldAllMaxWorkers           = 8
	defaultWorldAllEntityTimeout = 5 * time.Second
)

// worldAll performs bounded-concurrency independent per-entity world folding across
// @peers or * with live BindVerified auth, per-entity timeout & panic isolation,
// explicit Spotlighted error reporting, sort-key cursor pagination, and per-entity
// Spotlighting sharing one 64-bit CSPRNG response nonce.
func (e *Engine) worldAll(ctx context.Context, cs callSession, selector string, raw []byte) (any, error) {
	sess := cs.sess
	if ctx == nil {
		ctx = context.Background()
	}
	var args struct {
		bio.WorldOptions
		Format     string `json:"format"`
		Limit      int    `json:"limit"`
		AsOf       string `json:"as_of"`
		DeadlineMS int    `json:"deadline_ms"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.AsOf) != "" || args.DeadlineMS != 0 {
		return nil, domainError(bio.ErrInvalidRequest, "as_of and deadline_ms require multi-view mode (pass views)")
	}
	format := strings.TrimSpace(args.Format)
	if format == "" {
		format = "text"
	}
	if format != "text" && format != "json" {
		return nil, domainError(bio.ErrInvalidRequest, "bio_world format must be \"text\" or \"json\"")
	}
	if format == "text" && args.Limit != 0 {
		return nil, domainError(bio.ErrInvalidRequest, "bio_world limit is only supported with format=\"json\"")
	}
	effectiveLimit := 0
	if format == "json" {
		if args.Limit < 0 {
			return nil, domainError(bio.ErrInvalidRequest, "bio_world limit must be >= 0")
		}
		if args.Limit > 200 {
			return nil, domainError(bio.ErrBudget, "bio_world format=json enforces limit <= 200 claims per call")
		}
		effectiveLimit = args.Limit
		if effectiveLimit == 0 {
			effectiveLimit = 200
		}
	}
	if err := bio.ValidateWorldOptions(args.WorldOptions); err != nil {
		return nil, err
	}
	filterDigest := multiWorldFilterDigest(args.WorldOptions)
	var cur multiWorldCursor
	hasCur := false
	if strings.TrimSpace(args.Cursor) != "" {
		var ok bool
		cur, ok = decodeMultiWorldCursor(args.Cursor)
		if !ok || cur.Selector != selector || cur.FilterDigest != filterDigest || cur.Format != format || (format == "json" && cur.Limit != effectiveLimit) {
			return nil, domainError(bio.ErrCursorMismatch, "invalid or mismatched multi-entity world cursor")
		}
		hasCur = true
	}

	budget := args.BudgetBytes
	if budget == 0 {
		budget = defaultMultiWorldMCPBudget
	}

	perEntityTimeout := e.WorldEntityTimeout
	if perEntityTimeout <= 0 {
		perEntityTimeout = defaultWorldAllEntityTimeout
	}

	// If per-call cwd/workspace switched sessions, verify base session tenant
	// boundedly first (fail-closed) before exposing any target entity.
	var baseTenant string
	if cs.wsSwitched && !cs.baseAmbiguous {
		var bErr error
		baseTenant, bErr = e.resolveCallerTenantBounded(ctx, cs.baseSess)
		if bErr != nil {
			return nil, bErr
		}
	}

	// Resolve targets with entry-level hydration deferred to runOne so @here is
	// folded ONCE inside the timeout + recover wrapper (N1).
	var targets []route.BoundEntity
	var errs []bio.WorldEntityError
	if selector == "@peers" {
		resCtx, cancel := context.WithTimeout(ctx, perEntityTimeout)
		type resOut struct {
			targets []route.BoundEntity
			errs    []bio.WorldEntityError
			err     error
		}
		done := make(chan resOut, 1)
		go func() {
			defer func() {
				if r := recover(); r != nil {
					done <- resOut{err: domainError(bio.ErrInternal, fmt.Sprintf("peer group resolution panicked: %v", r))}
				}
			}()
			ts, es, rErr := resolveGroupTargetsCtx(resCtx, sess, selector, "", true)
			done <- resOut{targets: ts, errs: es, err: rErr}
		}()
		var out resOut
		select {
		case out = <-done:
			cancel()
		case <-resCtx.Done():
			cancel()
			out.err = domainError(bio.ErrEntityOffline, "@peers resolution timed out: "+resCtx.Err().Error())
		}
		if out.err != nil {
			return nil, out.err
		}
		targets, errs = out.targets, out.errs
	} else {
		var rErr error
		targets, errs, rErr = resolveGroupTargetsCtx(ctx, sess, selector, "", true)
		if rErr != nil {
			return nil, rErr
		}
	}

	nonce, err := GenerateSpotlightingNonce()
	if err != nil {
		return nil, err
	}

	perEntityOpts := args.WorldOptions
	perEntityOpts.Cursor = ""
	perEntityOpts.BudgetBytes = min(4096, max(512, budget))

	type workerResult struct {
		hasEntry  bool
		entry     bio.WorldEntityEntry
		text      string
		isHere    bool
		tenant    string
		damaged   bool
		entDamage bio.WorldEntityError
		hasErr    bool
		entErr    bio.WorldEntityError
		fatalErr  error
	}

	callerTenant := ""
	foldOne := func(entCtx context.Context, bound route.BoundEntity, verifiedTenant string) workerResult {
		if e.testWorldFoldHook != nil {
			e.testWorldFoldHook(entCtx, bound)
			if err := entCtx.Err(); err != nil {
				return workerResult{
					hasErr: true,
					entErr: bio.WorldEntityError{
						Handle:   bound.Handle,
						EntityID: bound.EntityID,
						Code:     bio.ErrEntityOffline,
						Message:  "entity world fold timed out: " + err.Error(),
					},
				}
			}
		}
		h, liveBound, led, bErr := sess.BindVerifiedLedger(entCtx, bound)
		if bErr != nil {
			ep := bio.ErrorPayload(bErr)
			if ep.Code == bio.ErrPeerUnauthorized || ep.Code == bio.ErrEntityNotFound {
				// Revoked peer or newly hidden vault: drop silently with zero existence leak.
				return workerResult{}
			}
			if ep.Code == bio.ErrTenantIsolation {
				if selector == "@peers" {
					return workerResult{fatalErr: bErr}
				}
				return workerResult{}
			}
			return workerResult{
				hasErr: true,
				entErr: bio.WorldEntityError{
					Handle:   bound.Handle,
					EntityID: bound.EntityID,
					Code:     ep.Code,
					Message:  ep.Message,
				},
			}
		}
		cfg := led.Config()
		if verifiedTenant != "" && cfg.Tenant != "" && cfg.Tenant != verifiedTenant {
			h.Close()
			if selector == "@peers" {
				return workerResult{
					fatalErr: &bio.Error{
						Code:    bio.ErrTenantIsolation,
						Message: fmt.Sprintf("cross-tenant @peers access from %q to %q is forbidden", verifiedTenant, cfg.Tenant),
						Detail:  map[string]any{"caller_tenant": verifiedTenant, "target_tenant": cfg.Tenant},
					},
				}
			}
			return workerResult{}
		}

		isHere := isHereBound(liveBound)
		effRole := effectiveReadRole(liveBound, isHere)
		// INV-1.1b / R11: PersistCatalog ONLY after final effRole is known and strictly never for peers.
		allowCache := effRole != "peer" && e.allowCacheWrite(liveBound)
		if allowCache {
			_ = led.PersistCatalog(h)
		}

		entOpts := perEntityOpts
		entOpts.PeerScope = liveBound.PeerScope
		entOpts.AllowSessionCacheWrite = allowCache
		snap, entries, laws, wErr := e.Bio.WorldFromLedger(entCtx, h, cfg, led, entOpts)
		entDamage, damaged := damageError(bound.Handle, cfg.EntityID, h.Path())
		h.Close()
		if wErr != nil {
			ep := bio.ErrorPayload(wErr)
			return workerResult{
				hasErr: true,
				entErr: bio.WorldEntityError{
					Handle:   bound.Handle,
					EntityID: cfg.EntityID,
					Code:     ep.Code,
					Message:  ep.Message,
				},
			}
		}

		if format == "json" {
			capWorldClaimsWithCursor(&snap, effectiveLimit, "")
		}
		spotlightWorldSnapshot(nonce, cfg.EntityID, effRole, cfg, entries, laws, entOpts.BudgetBytes, "", &snap)
		entText := snap.Text
		snap.Text = ""
		entTrunc := len(snap.Truncated) > 0

		return workerResult{
			hasEntry:  true,
			damaged:   damaged,
			entDamage: entDamage,
			entry: bio.WorldEntityEntry{
				Handle:    bound.Handle,
				EntityID:  cfg.EntityID,
				RoleKind:  effRole,
				Truncated: entTrunc,
				Snapshot:  snap,
			},
			text:   entText,
			isHere: isHere,
			tenant: strings.TrimSpace(cfg.Tenant),
		}
	}

	// P1-5 / N1: unified timeout + recover + entCtx cancellation wrapper used for BOTH
	// @here and every peer target so a hung or panicking @here cannot stall or crash worldAll.
	runOne := func(parentCtx context.Context, bound route.BoundEntity, verifiedTenant string) workerResult {
		entCtx, cancel := context.WithTimeout(parentCtx, perEntityTimeout)
		defer cancel()
		done := make(chan workerResult, 1)
		go func(b route.BoundEntity) {
			defer func() {
				if r := recover(); r != nil {
					done <- workerResult{
						hasErr: true,
						entErr: bio.WorldEntityError{
							Handle:   b.Handle,
							EntityID: b.EntityID,
							Code:     bio.ErrInternal,
							Message:  fmt.Sprintf("internal worker panic: %v", r),
						},
					}
				}
			}()
			done <- foldOne(entCtx, b, verifiedTenant)
		}(bound)
		select {
		case res := <-done:
			return res
		case <-entCtx.Done():
			return workerResult{
				hasErr: true,
				entErr: bio.WorldEntityError{
					Handle:   bound.Handle,
					EntityID: bound.EntityID,
					Code:     bio.ErrEntityOffline,
					Message:  "entity world fold timed out: " + entCtx.Err().Error(),
				},
			}
		}
	}

	results := make([]workerResult, len(targets))
	hereTargetIdx := -1
	for i, b := range targets {
		if isHereBound(b) {
			hereTargetIdx = i
			break
		}
	}
	hereFailed := false
	// Fold @here FIRST inside runOne (with timeout & panic recovery) so callerTenant
	// is resolved ONCE per call and reused for all peers without re-hydrating @here (N1).
	if hereTargetIdx >= 0 {
		results[hereTargetIdx] = runOne(ctx, targets[hereTargetIdx], "")
		if results[hereTargetIdx].fatalErr != nil {
			return nil, results[hereTargetIdx].fatalErr
		}
		if results[hereTargetIdx].hasErr {
			// Fail closed: do NOT fold peers when @here's tenant could not be verified
			// (prevents cross-tenant leaks AND prevents peer workers from hanging/leaking on @here).
			hereFailed = true
		} else {
			callerTenant = results[hereTargetIdx].tenant
			if cs.wsSwitched && !cs.baseAmbiguous && baseTenant != "" && callerTenant != "" && callerTenant != baseTenant {
				return nil, domainError(bio.ErrTenantIsolation, fmt.Sprintf("cross-tenant cwd/workspace switch from %q to %q is forbidden", baseTenant, callerTenant))
			}
		}
	}

	remaining := make([]int, 0, len(targets))
	if !hereFailed {
		if selector == "*" && callerTenant == "" {
			seenTenants := map[string]bool{}
			for _, b := range targets {
				if t := strings.TrimSpace(b.Tenant); t != "" {
					seenTenants[t] = true
				}
			}
			if len(seenTenants) >= 2 {
				return nil, domainError(bio.ErrTenantIsolation, "wildcard query across multiple distinct non-empty tenants is forbidden; pass cwd, workspace, or an explicit entity handle")
			}
		}
		for i := range targets {
			if i == hereTargetIdx {
				continue
			}
			if selector == "*" && callerTenant != "" && targets[i].Tenant != "" && targets[i].Tenant != callerTenant {
				continue
			}
			remaining = append(remaining, i)
		}
	}
	peerCtx := route.WithVerifiedCallerTenant(ctx, sess, callerTenant)
	workerCount := min(worldAllMaxWorkers, max(1, len(remaining)))
	jobs := make(chan int, len(remaining))
	for _, idx := range remaining {
		jobs <- idx
	}
	close(jobs)

	var wg sync.WaitGroup
	if len(remaining) > 0 {
		for w := 0; w < workerCount; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					results[idx] = runOne(peerCtx, targets[idx], callerTenant)
				}
			}()
		}
		wg.Wait()
	}

	type healthyItem struct {
		entry  bio.WorldEntityEntry
		text   string
		isHere bool
	}
	var healthy []healthyItem
	seenPeerTenants := map[string]bool{}
	for _, r := range results {
		if r.fatalErr != nil {
			return nil, r.fatalErr
		}
		if r.hasErr {
			errs = append(errs, r.entErr)
			continue
		}
		if r.damaged {
			errs = append(errs, r.entDamage)
		}
		if r.hasEntry {
			if callerTenant == "" && r.tenant != "" {
				seenPeerTenants[r.tenant] = true
				if len(seenPeerTenants) >= 2 {
					return nil, domainError(bio.ErrTenantIsolation, fmt.Sprintf("cross-tenant %s access across multiple distinct non-empty tenants is forbidden", selector))
				}
			}
			healthy = append(healthy, healthyItem{entry: r.entry, text: r.text, isHere: r.isHere})
		}
	}

	slices.SortFunc(healthy, func(a, b healthyItem) int {
		return compareMultiWorldSortKey(a.isHere, a.entry.Handle, a.entry.EntityID, b.isHere, b.entry.Handle, b.entry.EntityID)
	})
	slices.SortFunc(errs, func(a, b bio.WorldEntityError) int {
		if n := strings.Compare(a.Handle, b.Handle); n != 0 {
			return n
		}
		if n := strings.Compare(a.EntityID, b.EntityID); n != 0 {
			return n
		}
		return strings.Compare(a.Code, b.Code)
	})
	errs = spotlightEntityErrors(nonce, errs)

	hasFilter := args.Topic != "" || args.Subject != "" || args.SubjectPrefix != "" ||
		args.Layer != "" || args.Scope != "" || args.Model != "" || args.Role != "" || args.DueOnly

	var matched []healthyItem
	dueTotal := 0
	contestedTotal := 0
	for _, it := range healthy {
		sn := it.entry.Snapshot
		keep := true
		if args.DueOnly {
			keep = len(sn.DueReviews) > 0 || len(sn.Contested) > 0 || len(sn.ContestedLaws) > 0
		} else if hasFilter {
			keep = len(sn.Topics) > 0 || len(sn.Grain) > 0 || len(sn.DueReviews) > 0 || len(sn.Contested) > 0 || len(sn.ContestedLaws) > 0
		}
		if !keep {
			continue
		}
		matched = append(matched, it)
		dueTotal += len(sn.DueReviews)
		contestedTotal += len(sn.Contested) + len(sn.ContestedLaws)
	}

	matchIDs := make([]string, len(matched))
	for i, it := range matched {
		matchIDs[i] = it.entry.EntityID
	}
	matchDigest := multiWorldMatchSetDigest(matchIDs)

	startIdx := 0
	snapshotDrift := false
	if hasCur {
		if cur.MatchSetDigest != "" && cur.MatchSetDigest != matchDigest {
			snapshotDrift = true
		}
		startIdx = len(matched)
		for i, it := range matched {
			if compareMultiWorldSortKey(it.isHere, it.entry.Handle, it.entry.EntityID, cur.LastIsHere, cur.LastHandle, cur.LastEntityID) > 0 {
				startIdx = i
				break
			}
		}
	}

	out := bio.WorldMultiSnapshot{
		Selector:        selector,
		ScannedEntities: len(healthy) + len(errs),
		MatchedEntities: len(matched),
		DueTotal:        dueTotal,
		ContestedTotal:  contestedTotal,
		Entities:        []bio.WorldEntityEntry{},
		Errors:          errs,
		Incomplete:      len(errs) > 0,
		SnapshotDrift:   snapshotDrift,
	}

	// Pack matched[startIdx:] within budget in O(N) using precomputed item sizes,
	// guaranteeing at least 1 entity per non-empty page so cursor pagination always progresses.
	var returnedTexts []string
	if startIdx < len(matched) {
		rem := matched[startIdx:]
		lastRem := rem[len(rem)-1]
		baseSnap := out
		baseSnap.Incomplete = true
		baseSnap.Truncated = true
		baseSnap.NextCursor = encodeMultiWorldCursor(multiWorldCursor{
			Selector:       selector,
			FilterDigest:   filterDigest,
			Format:         format,
			Limit:          effectiveLimit,
			LastIsHere:     lastRem.isHere,
			LastHandle:     lastRem.entry.Handle,
			LastEntityID:   lastRem.entry.EntityID,
			MatchSetDigest: matchDigest,
		})
		var baseOverhead int
		if format == "json" {
			baseOverhead = len(encode(baseSnap))
		} else {
			baseOverhead = len(renderMultiWorldText(baseSnap, nil))
		}

		usedBytes := baseOverhead
		count := 0
		for i, it := range rem {
			var itemCost int
			if format == "json" {
				itemCost = len(encode(it.entry)) + 1
			} else {
				itemCost = len("\n## ") + len(it.entry.Handle) + len(" [") + len(it.entry.EntityID) + len("]\n") + len(it.text) + 1
			}
			if i > 0 && usedBytes+itemCost > budget {
				break
			}
			usedBytes += itemCost
			count = i + 1
		}
		if count == 0 {
			count = 1
		}
		out.Entities = make([]bio.WorldEntityEntry, count)
		returnedTexts = make([]string, count)
		for i := 0; i < count; i++ {
			out.Entities[i] = rem[i].entry
			returnedTexts[i] = rem[i].text
			if rem[i].entry.Truncated {
				out.Incomplete = true
			}
		}
		out.ReturnedEntities = count
		if startIdx+count < len(matched) {
			lastItem := rem[count-1]
			out.Truncated = true
			out.Incomplete = true
			out.NextCursor = encodeMultiWorldCursor(multiWorldCursor{
				Selector:       selector,
				FilterDigest:   filterDigest,
				Format:         format,
				Limit:          effectiveLimit,
				LastIsHere:     lastItem.isHere,
				LastHandle:     lastItem.entry.Handle,
				LastEntityID:   lastItem.entry.EntityID,
				MatchSetDigest: matchDigest,
			})
		}
	}

	out.Text = renderMultiWorldText(out, returnedTexts)
	e.emitTrace("bio_world", selector, "ok", fmt.Sprintf("format=%s scanned=%d matched=%d returned=%d errors=%d truncated=%t",
		format, out.ScannedEntities, out.MatchedEntities, out.ReturnedEntities, len(out.Errors), out.Truncated))
	if format == "json" {
		return out, nil
	}
	return out.Text, nil
}

func (e *Engine) sessionSearchAll(ctx context.Context, cs callSession, selector string, raw []byte) (bio.SessionSearchPage, error) {
	sess := cs.sess
	var opts bio.SessionSearchOptions
	if err := json.Unmarshal(raw, &opts); err != nil {
		return bio.SessionSearchPage{}, err
	}
	if strings.TrimSpace(opts.Query) == "" {
		return bio.SessionSearchPage{}, domainError("E_INVALID_REQUEST", "query is required for session search")
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 10
	}
	if limit > 50 {
		limit = 50
	}
	callerTenant, err := e.resolveCallTenantBounded(ctx, cs)
	if err != nil {
		return bio.SessionSearchPage{}, err
	}
	callCtx := route.WithVerifiedCallerTenant(ctx, sess, callerTenant)
	targets, errs, err := resolveGroupTargetsCtx(callCtx, sess, selector, callerTenant, false)
	if err != nil {
		return bio.SessionSearchPage{}, err
	}
	nonce, err := GenerateSpotlightingNonce()
	if err != nil {
		return bio.SessionSearchPage{}, err
	}
	out := bio.SessionSearchPage{Query: opts.Query, Hits: []bio.SessionSearchHit{}}
	for _, bound := range targets {
		if ctx != nil && ctx.Err() != nil {
			errs = append(errs, bio.WorldEntityError{
				Handle:   bound.Handle,
				EntityID: bound.EntityID,
				Code:     bio.ErrEntityOffline,
				Message:  ctx.Err().Error(),
			})
			continue
		}
		h, liveBound, bErr := sess.BindVerifiedCtx(callCtx, bound)
		if bErr != nil {
			ep := bio.ErrorPayload(bErr)
			if ep.Code == bio.ErrPeerUnauthorized || ep.Code == bio.ErrEntityNotFound {
				continue
			}
			if ep.Code == bio.ErrTenantIsolation {
				if selector == "@peers" {
					return bio.SessionSearchPage{}, bErr
				}
				continue
			}
			errs = append(errs, bio.WorldEntityError{
				Handle:   bound.Handle,
				EntityID: bound.EntityID,
				Code:     ep.Code,
				Message:  ep.Message,
			})
			continue
		}
		// Automatically skip scoped peers whose effective PeerScope forbids session access.
		if liveBound.PeerScope != nil && !liveBound.PeerScope.SessionsAllowed() {
			h.Close()
			continue
		}
		cfg, cErr := bio.OpenConfig(h)
		if cErr != nil {
			h.Close()
			ep := bio.ErrorPayload(cErr)
			errs = append(errs, bio.WorldEntityError{
				Handle:   bound.Handle,
				EntityID: bound.EntityID,
				Code:     ep.Code,
				Message:  ep.Message,
			})
			continue
		}
		bio.HydrateConfig(h, &cfg)
		if callerTenant != "" && cfg.Tenant != "" && cfg.Tenant != callerTenant {
			h.Close()
			if selector == "@peers" {
				return bio.SessionSearchPage{}, &bio.Error{
					Code:    bio.ErrTenantIsolation,
					Message: fmt.Sprintf("cross-tenant @peers session search from %q to %q is forbidden", callerTenant, cfg.Tenant),
					Detail:  map[string]any{"caller_tenant": callerTenant, "target_tenant": cfg.Tenant},
				}
			}
			continue
		}
		isHere := isHereBound(liveBound)
		effRole := effectiveReadRole(liveBound, isHere)
		allowCache := effRole != "peer" && e.allowCacheWrite(liveBound)
		page, sErr := e.Bio.SessionSearchCached(h, cfg, opts, allowCache)
		h.Close()
		if sErr != nil {
			ep := bio.ErrorPayload(sErr)
			errs = append(errs, bio.WorldEntityError{
				Handle:   bound.Handle,
				EntityID: cfg.EntityID,
				Code:     ep.Code,
				Message:  ep.Message,
			})
			continue
		}
		spotlightSessionSearch(nonce, cfg.EntityID, effRole, &page)
		out.TotalHits += page.TotalHits
		for _, hit := range page.Hits {
			hit.EntityHandle = bound.Handle
			hit.EntityRoleKind = effRole
			out.Hits = append(out.Hits, hit)
		}
	}
	if len(errs) > 0 {
		out.Errors = spotlightEntityErrors(nonce, errs)
		out.Incomplete = true
	}
	slices.SortFunc(out.Hits, bio.CompareSessionHits)
	out.Hits = out.Hits[:min(len(out.Hits), limit)]
	return out, nil
}

// Resource reads one sula-bio:// resource; guard sessions have none.
func (e *Engine) Resource(ctx context.Context, uri string) (string, string, error) {
	sess, ambiguousHere, candidates := e.rootsState()
	if sess.Options().Profile == route.Guard {
		return "", "", domainError("E_GUARD_FORBIDDEN", "resources are unavailable in guard profile")
	}
	const md, js = "text/markdown", "application/json"
	if uri == "sula-bio://context" {
		raw, err := json.Marshal(sess.ListEntities())
		return string(raw), js, err
	}
	var handle, path, arg string
	switch uri {
	case "sula-bio://describe":
		path = "describe"
	case "sula-bio://laws":
		path = "laws"
	case "sula-bio://probe":
		handle, path = "@host", "live"
	default:
		var err error
		if handle, path, arg, err = ParseEntityURI(uri); err != nil {
			return "", "", err
		}
	}
	if ambiguousHere && (handle == "" || handle == "@here") {
		raw, _ := json.Marshal(map[string]any{
			"ambiguous":  true,
			"code":       bio.ErrHereAmbiguous,
			"candidates": candidates,
		})
		return string(raw), js, nil
	}
	var callerTenant string
	bindCtx := ctx
	if !ambiguousHere && handle != "" && handle != "@here" {
		var tErr error
		callerTenant, tErr = e.resolveCallerTenantBounded(ctx, sess)
		if tErr != nil {
			return "", "", tErr
		}
		bindCtx = route.WithVerifiedCallerTenant(ctx, sess, callerTenant)
	}
	h, bound, err := sess.BindReadCtx(bindCtx, handle)
	if err != nil {
		return "", "", err
	}
	defer h.Close()
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return "", "", err
	}
	if err := bio.HydrateConfigCheckedCtx(ctx, h, &cfg); err != nil && callerTenant != "" {
		return "", "", domainError(bio.ErrEntityChanged, "entity configuration could not be verified")
	}
	if !ambiguousHere && callerTenant != "" && cfg.Tenant != "" && cfg.Tenant != callerTenant {
		return "", "", &bio.Error{
			Code:    bio.ErrTenantIsolation,
			Message: fmt.Sprintf("cross-tenant resource read from %q to %q is forbidden", callerTenant, cfg.Tenant),
			Detail:  map[string]any{"caller_tenant": callerTenant, "target_tenant": cfg.Tenant},
		}
	}
	p, err := e.Bio.PolicyFor(h)
	if err != nil {
		return "", "", err
	}
	switch path {
	case "describe":
		result, err := e.Describe(ctx, h, bound, cfg, 3072)
		if err != nil {
			return "", "", err
		}
		return result["text"].(string), md, nil
	case "live":
		sample, err := observe.SampleSubjectAt(ctx, cfg, h.Path())
		if err != nil {
			return "", "", err
		}
		red, err := observe.RedactSample(e.Bio, h, sample)
		if err != nil {
			return "", "", err
		}
		nonce, nErr := GenerateSpotlightingNonce()
		if nErr != nil {
			return "", "", nErr
		}
		spot := spotlightLiveSample(nonce, cfg.EntityID, bound.RoleKind, red)
		return strings.TrimSpace(string(encode(spot))), js, nil
	case "entries":
		item, err := bio.ReadEntry(h.Root(), cfg, arg)
		if err != nil {
			return "", "", domainError("E_ENTITY_NOT_FOUND", "entry not found")
		}
		if bound.PeerScope != nil && bound.PeerScope.IsRestricted() {
			allEnts, _ := bio.LoadEntriesCataloged(h, cfg, false)
			amend := bio.ApplyAmendmentsWithGovernance(allEnts, len(cfg.ActiveControllers()) > 0)
			if !bound.PeerScope.AllowsEntry(item, bio.EffectiveSubjectKey(item, amend)) {
				return "", "", domainError(bio.ErrPeerScopeDenied, "peer scope forbids reading entry outside authorized scope")
			}
		}
		out := p.Redact(bio.EntryMarkdown(item)).Text
		if IsUntrustedProvenanceWithGovernance(item.Provenance, item.SourceType, bound.RoleKind, len(cfg.ActiveControllers()) > 0) {
			nonce, nErr := GenerateSpotlightingNonce()
			if nErr != nil {
				return "", "", nErr
			}
			out = WrapSpotlighting(nonce, effectiveEntryProvenance(item, bound.RoleKind), cfg.EntityID, out)
		}
		return out, md, nil
	case "laws":
		ledger, err := bio.ReadLawsTolerant(h, cfg)
		if err != nil && ledger.Head == "" {
			return "", "", err
		}
		if bound.PeerScope != nil && bound.PeerScope.IsRestricted() {
			ledger = bio.FilterLawsForPeerScope(ledger, bound.PeerScope)
		}
		var scopes []string
		if arg != "" {
			scopes = []string{arg}
		}
		nonce, nErr := GenerateSpotlightingNonce()
		if nErr != nil {
			return "", "", nErr
		}
		spotLaws := spotlightLawLedger(nonce, cfg.EntityID, bound.RoleKind, cfg, ledger, func(s string) string { return p.Redact(s).Text })
		text, _ := bio.RenderLawsV3(spotLaws, scopes, 0)
		return p.Redact(text).Text, md, nil
	case "world":
		// P1-7 / INV-1.1b: unify effectiveReadRole + allowCacheWrite gate on world resource too.
		effRole := effectiveSingleWorldRole(bound)
		allowCache := effRole != "peer" && e.allowCacheWrite(bound)
		snap, entries, laws, err := e.Bio.WorldWithEntries(h, cfg, bio.WorldOptions{BudgetBytes: 4096, PeerScope: bound.PeerScope}, allowCache)
		if err != nil {
			return "", "", err
		}
		nonce, err := GenerateSpotlightingNonce()
		if err != nil {
			return "", "", err
		}
		spotlightWorldSnapshot(nonce, cfg.EntityID, effRole, cfg, entries, laws, 4096, "", &snap)
		return snap.Text, md, nil
	case "sessions":
		if bound.PeerScope != nil && !bound.PeerScope.SessionsAllowed() {
			return "", "", domainError(bio.ErrPeerScopeDenied, "peer scope forbids reading session transcripts")
		}
		entries, _ := bio.LoadEntriesCataloged(h, cfg, e.allowCacheWrite(bound))
		overview, list := bio.ListSessionsCached(h, cfg, entries, p, 20, e.allowCacheWrite(bound))
		if len(list) > 0 {
			nonce, nErr := GenerateSpotlightingNonce()
			if nErr != nil {
				return "", "", nErr
			}
			sessProv := sessionProvenance(bound.RoleKind)
			for i := range list {
				if list[i].Title != "" {
					list[i].Title = WrapSpotlighting(nonce, sessProv, cfg.EntityID, list[i].Title)
				}
			}
		}
		raw := encode(map[string]any{
			"entity_id":      cfg.EntityID,
			"total_sessions": overview.TotalSessions,
			"total_turns":    overview.TotalTurns,
			"sessions":       list,
		})
		return strings.TrimSpace(string(raw)), js, nil
	case "status":
		st, err := doctor.BuildStatus(ctx, doctor.Options{
			Path:         h.Path(),
			WorkspaceDir: sess.Options().WorkspaceCWD,
			UserHome:     sess.Options().UserHome,
			Service:      e.Bio,
		})
		if err != nil {
			return "", "", err
		}
		raw, err := json.Marshal(st)
		return string(raw), js, err
	case "topics", "brief":
		entries, err := bio.LoadEntriesCataloged(h, cfg, e.allowCacheWrite(bound))
		if err != nil {
			return "", "", err
		}
		if bound.PeerScope != nil && bound.PeerScope.IsRestricted() {
			entries = bio.FilterEntriesForPeerScope(entries, cfg, bound.PeerScope)
		}
		hasCtrl := len(cfg.ActiveControllers()) > 0
		nonce, nErr := GenerateSpotlightingNonce()
		if nErr != nil {
			return "", "", nErr
		}
		if path == "topics" {
			topicsText := p.Redact(bio.RenderTopics(entries)).Text
			if bound.RoleKind == "peer" {
				return WrapSpotlighting(nonce, "peer:topics", cfg.EntityID, topicsText), md, nil
			}
			// Wrap any topic line backed exclusively by untrusted entries.
			trustedTopic := map[string]bool{}
			untrustedTopicProv := map[string]string{}
			superseded := bio.SupersededEntries(entries)
			for _, ent := range entries {
				if superseded[ent.ID] {
					continue
				}
				if IsUntrustedProvenanceWithGovernance(ent.Provenance, ent.SourceType, bound.RoleKind, hasCtrl) {
					if _, exists := untrustedTopicProv[ent.Topic]; !exists {
						untrustedTopicProv[ent.Topic] = effectiveEntryProvenance(ent, bound.RoleKind)
					}
				} else {
					trustedTopic[ent.Topic] = true
				}
			}
			lines := strings.Split(topicsText, "\n")
			for i, line := range lines {
				if rest, ok := strings.CutPrefix(line, "- "); ok {
					topicName, _, _ := strings.Cut(rest, " ")
					if !trustedTopic[topicName] {
						if prov, ok := untrustedTopicProv[topicName]; ok {
							lines[i] = "- " + WrapSpotlighting(nonce, prov, cfg.EntityID, rest)
						}
					}
				}
			}
			return strings.Join(lines, "\n"), md, nil
		}
		ledger, _ := bio.ReadLawsTolerant(h, cfg)
		if bound.PeerScope != nil && bound.PeerScope.IsRestricted() {
			ledger = bio.FilterLawsForPeerScope(ledger, bound.PeerScope)
		}
		redactFn := func(s string) string { return p.Redact(s).Text }
		if bound.RoleKind == "peer" {
			briefText := redactFn(bio.RenderBrief(cfg, entries, ledger))
			return WrapSpotlighting(nonce, "peer:told:agent", cfg.EntityID, briefText), md, nil
		}
		titleTransform := describeTitleFormatter(nonce, cfg.EntityID, bound.RoleKind, hasCtrl, redactFn)
		spotLaws := spotlightLawLedger(nonce, cfg.EntityID, bound.RoleKind, cfg, ledger, redactFn)
		briefText := bio.DescribeWithExtra(cfg, entries, spotLaws, "", "", -1, 5500, bio.DescribeExtra{
			Now:            e.now(),
			TitleTransform: titleTransform,
			TextRedact:     redactFn,
		})
		briefText = mergeAdjacentSpotlightingBlocks(briefText, nonce)
		briefText = ensureClosedEnvelopes(briefText, nonce)
		return redactFn(briefText), md, nil
	}
	return "", "", errors.New("unknown resource")
}
