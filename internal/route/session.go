package route

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

type Profile string

const (
	Core     Profile = "core"
	Full     Profile = "full"
	Readonly Profile = "readonly"
	Guard    Profile = "guard"
)

type BoundEntity struct {
	Handle      string         `json:"handle"`
	Aliases     []string       `json:"aliases,omitempty"`
	RootPath    string         `json:"root_path,omitempty"`
	EntityID    string         `json:"entity_id"`
	EntityKind  string         `json:"entity_kind"`
	Name        string         `json:"display_name"`
	Tenant      string         `json:"tenant,omitempty"`
	RoleKind    string         `json:"role_kind"`
	SchemaVer   string         `json:"schema_version"`
	FSType      string         `json:"fs_type,omitempty"`
	LockMode    string         `json:"lock_mode,omitempty"`
	Online      bool           `json:"online"`
	Writable    bool           `json:"writable"`
	Hidden      bool           `json:"hidden,omitempty"`
	ReplicaKind string         `json:"replica_kind,omitempty"`
	Conflict    string         `json:"conflict,omitempty"`
	PeerScope   *bio.PeerScope `json:"peer_scope,omitempty"`
	CrossEntity bool           `json:"-"`
	IsPeer      bool           `json:"-"`
	CallerID    string         `json:"-"`
	CallerPath  string         `json:"-"`
}

// RootHandleSpec binds a discovered multi-root workspace ledger to @root:<n>.
type RootHandleSpec struct {
	Handle     string
	LedgerPath string
	ExpectedID string
}

type SessionOptions struct {
	Profile             Profile
	WorkspaceCWD        string
	FlagHome            string
	FlagHere            bool
	DisableImplicitHere bool
	RootBindings        []RootHandleSpec
	ExtraRoots          []string
	EnvHome             string
	UserHome            string
	UserConfig          string
	SystemRoot          string
	DeferHydrate        bool
}

type binding struct {
	BoundEntity
	dev, ino       uint64
	stableInode    bool
	isPeer         bool
	peerCallerID   string
	peerCallerPath string
	peerOutbound   string
	peerEffective  string
}

type deniedPeer struct {
	Alias    string
	EntityID string
	Status   string
	Error    string
}

// SessionRootError records a readable/corrupt non-hidden --root ledger or
// declared peer that failed to open so multi-entity aggregation can surface it
// explicitly instead of swallowing the failure or aborting the whole scan.
type SessionRootError struct {
	Handle   string `json:"handle"`
	EntityID string `json:"entity_id,omitempty"`
	RootPath string `json:"root_path,omitempty"`
	Code     string `json:"code"`
	Message  string `json:"message"`
}

type Session struct {
	opts                  SessionOptions
	entries               []binding // immutable after OpenSession returns (P1-4 race-free)
	handles               map[string]int
	deniedPeers           []deniedPeer
	extraRootErrors       []SessionRootError
	workspaceLinkPath     string
	workspaceLinkErr      error
	defaultRead, explicit string
}

type callerTenantCtxKey struct{}

type callerTenantCache struct {
	session *Session
	tenant  string
}

// WithVerifiedCallerTenant attaches a pre-verified @here caller tenant for s
// onto ctx so downstream BindReadLedger / BindVerifiedLedger / BindReadCtx /
// BindWriteCtx / ResolvePeersGroupCtx calls within the same request reuse it
// without re-hydrating @here on every peer (N1).
func WithVerifiedCallerTenant(ctx context.Context, s *Session, tenant string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, callerTenantCtxKey{}, callerTenantCache{
		session: s,
		tenant:  strings.TrimSpace(tenant),
	})
}

func verifiedCallerTenantFromCtx(ctx context.Context, s *Session) (string, bool) {
	if ctx == nil || s == nil {
		return "", false
	}
	if cached, ok := ctx.Value(callerTenantCtxKey{}).(callerTenantCache); ok && cached.session == s {
		return cached.tenant, true
	}
	return "", false
}

var aliasPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
var idPrefix = regexp.MustCompile(`^(?:e2[a-z2-7]{6,32}|[0-9a-f]{8,32})$`)
var rootHandlePattern = regexp.MustCompile(`^@root:[1-9][0-9]*$`)

func ValidHandle(handle string) bool {
	if handle == "@host" || handle == "@here" || slices.Contains([]string{"@here^1", "@here^2", "@here^3", "@here^4"}, handle) {
		return true
	}
	if rootHandlePattern.MatchString(handle) {
		return true
	}
	if prefix, ok := strings.CutPrefix(handle, "@id:"); ok {
		return idPrefix.MatchString(prefix)
	}
	return aliasPattern.MatchString(handle)
}

// IsPathSelector reports whether selector is an on-demand directory path
// selector (path:<dir>, /abs, ~/..., ./..., ../..., or Windows drive/UNC path)
// rather than a symbolic handle (@here, @host, @root:<n>, @id:<eid>, alias).
func IsPathSelector(selector string) bool {
	s := strings.TrimSpace(selector)
	if s == "" || s == "*" {
		return false
	}
	if strings.HasPrefix(s, "path:") {
		return len(s) > len("path:")
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\\`) {
		return true
	}
	if s == "~" || strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		return true
	}
	if s == "." || s == ".." || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, `.\`) || strings.HasPrefix(s, `..\`) {
		return true
	}
	return store.HasWindowsDrivePrefix(s)
}

// ResolvePathLedger resolves a directory path selector to a verified Sula Bio
// ledger directory (containing FORMAT + bio.json, or a verified .sula-bio-link).
// Rejects non-existent paths and arbitrary non-ledger directories cleanly.
func ResolvePathLedger(raw, workspaceCWD, userHome string) (string, error) {
	s := strings.TrimSpace(raw)
	if rest, ok := strings.CutPrefix(s, "path:"); ok {
		s = strings.TrimSpace(rest)
	}
	if s == "" {
		return "", routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
	}
	if s == "~" || strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		uh := userHome
		if uh == "" {
			uh, _ = os.UserHomeDir()
		}
		if uh == "" {
			return "", routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
		}
		if s == "~" {
			s = uh
		} else {
			s = filepath.Join(uh, s[2:])
		}
	}
	if !filepath.IsAbs(s) && !store.HasWindowsDrivePrefix(s) {
		base := workspaceCWD
		if base == "" {
			base, _ = os.Getwd()
		}
		s = filepath.Join(base, s)
	}
	abs, err := filepath.Abs(s)
	if err != nil {
		return "", routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
	}
	abs = filepath.Clean(abs)
	st, err := os.Stat(abs)
	if err != nil || !st.IsDir() {
		return "", routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
	}
	// Direct ledger directory (<dir>/FORMAT + <dir>/bio.json).
	if isLedgerDir(abs) {
		return abs, nil
	}
	// Embedded project/directory ledger (<dir>/.sula-bio).
	embedded := filepath.Join(abs, ".sula-bio")
	if isLedgerDir(embedded) {
		return embedded, nil
	}
	// Verified workspace link (<dir>/.sula-bio-link).
	if _, err := os.Lstat(filepath.Join(abs, WorkspaceLinkFile)); err == nil {
		if link, _, lErr := VerifyWorkspaceLink(abs, userHome); lErr == nil && link.Home != "" {
			return link.Home, nil
		}
	}
	return "", routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
}

func isLedgerDir(dir string) bool {
	stF, errF := os.Lstat(filepath.Join(dir, "FORMAT"))
	stB, errB := os.Lstat(filepath.Join(dir, "bio.json"))
	return errF == nil && errB == nil && stF.Mode().IsRegular() && stB.Mode().IsRegular()
}

func routeError(code, message string) *bio.Error { return &bio.Error{Code: code, Message: message} }

func OpenSession(opts SessionOptions) (*Session, error) {
	if opts.Profile == "" {
		opts.Profile = Full
	}
	if !slices.Contains([]Profile{Core, Full, Readonly, Guard}, opts.Profile) {
		return nil, errors.New("invalid profile")
	}
	var err error
	if opts.WorkspaceCWD == "" {
		opts.WorkspaceCWD, err = os.Getwd()
		if err != nil {
			return nil, err
		}
	}
	opts.WorkspaceCWD, err = filepath.Abs(opts.WorkspaceCWD)
	if err != nil {
		return nil, err
	}
	if opts.UserHome == "" {
		if uh, uErr := os.UserHomeDir(); uErr == nil {
			opts.UserHome = uh
		}
	}
	if opts.UserConfig == "" {
		if uc, cErr := os.UserConfigDir(); cErr == nil {
			opts.UserConfig = uc
		}
	}
	if opts.SystemRoot == "" {
		opts.SystemRoot = store.DefaultSystemRoot()
	}
	if opts.EnvHome == "" {
		opts.EnvHome = os.Getenv("SULA_BIO_HOME")
	}
	session := &Session{opts: opts, handles: map[string]int{}}
	var hostCandidates []string
	if opts.SystemRoot != "" {
		hostCandidates = append(hostCandidates, opts.SystemRoot)
	}
	if opts.UserHome != "" {
		hostCandidates = append(hostCandidates, filepath.Join(opts.UserHome, ".sula-bio"))
	}
	for _, path := range hostCandidates {
		index, err := session.capture(path, "@host", "")
		if err == nil {
			if kind := session.entries[index].EntityKind; kind == "machine" || kind == "server" {
				break
			}
			delete(session.handles, "@host")
			session.entries = session.entries[:index]
		}
	}
	workspace := opts.WorkspaceCWD
	if !opts.DisableImplicitHere {
		path := workspace
		base, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		device, hasDev := store.FileDev(base)
		for depth := 0; depth < 5; {
			if (opts.UserHome != "" && store.SamePath(path, opts.UserHome)) || path == filepath.Dir(path) {
				break
			}
			st, err := os.Stat(path)
			if err != nil {
				break
			}
			if d, ok := store.FileDev(st); hasDev && ok && d != device {
				break
			}
			homePath := filepath.Join(path, ".sula-bio")
			handle := "@here"
			if depth > 0 {
				handle = fmt.Sprintf("@here^%d", depth)
			}
			if h, err := store.OpenHome(homePath, false, opts.UserHome); err == nil {
				cfg, err := bio.OpenConfig(h)
				h.Close()
				if err == nil && cfg.LocalAttachment {
					if _, err := session.capture(homePath, handle, ""); err == nil {
						depth++
					}
				}
			}
			path = filepath.Dir(path)
		}
		if _, hasHere := session.handles["@here"]; !hasHere {
			if linkDir, linkPath, found := FindWorkspaceLink(workspace, opts.UserHome); found {
				session.workspaceLinkPath = linkPath
				link, _, err := VerifyWorkspaceLink(linkDir, opts.UserHome)
				if err != nil {
					session.workspaceLinkErr = err
				} else if _, err := session.capture(link.Home, "@here", link.EntityID); err != nil {
					session.workspaceLinkErr = err
				}
			}
		}
	}
	for _, rb := range opts.RootBindings {
		if rb.Handle == "" || rb.LedgerPath == "" {
			continue
		}
		_, _ = session.captureExternal(rb.LedgerPath, rb.Handle, rb.ExpectedID)
	}
	var records map[string]Registration
	if opts.UserConfig != "" {
		records, err = readRegistry(opts.UserConfig)
		if err != nil {
			return nil, err
		}
	}
	keys := make([]string, 0, len(records))
	for alias := range records {
		keys = append(keys, alias)
	}
	slices.Sort(keys)
	for _, alias := range keys {
		record := records[alias]
		if _, err := session.captureExternal(record.Path, alias, record.EntityID); err != nil {
			if bio.ErrorPayload(err).Code == bio.ErrEntityNotFound {
				// Hidden entity: silently omit from session handles and listings.
				continue
			}
			session.handles[alias] = len(session.entries)
			session.entries = append(session.entries, binding{BoundEntity: BoundEntity{Handle: alias, RootPath: record.Path, EntityID: record.EntityID, Online: false}})
		}
	}
	if opts.EnvHome != "" {
		if index, err := session.captureExternal(opts.EnvHome, "", ""); err == nil {
			session.defaultRead = session.entries[index].Handle
		}
	}
	if opts.FlagHere && opts.FlagHome != "" {
		return nil, errors.New("--home and --here are mutually exclusive")
	}
	if opts.FlagHome != "" || opts.FlagHere {
		root := opts.FlagHome
		expectedID := ""
		if opts.FlagHere {
			root = filepath.Join(workspace, ".sula-bio")
			if _, statErr := os.Lstat(root); errors.Is(statErr, os.ErrNotExist) {
				if _, linkStatErr := os.Lstat(filepath.Join(workspace, WorkspaceLinkFile)); linkStatErr == nil {
					link, _, linkErr := VerifyWorkspaceLink(workspace, opts.UserHome)
					if linkErr != nil {
						return nil, linkErr
					}
					root = link.Home
					expectedID = link.EntityID
				}
			}
		}
		var index int
		if opts.FlagHere {
			index, err = session.capture(root, "", expectedID)
		} else {
			index, err = session.captureFlagHome(root, expectedID)
		}
		if err != nil {
			return nil, err
		}
		session.explicit, session.defaultRead = session.entries[index].Handle, session.entries[index].Handle
	}
	if session.defaultRead == "" {
		for _, handle := range []string{"@here", "@host"} {
			if _, ok := session.handles[handle]; ok {
				session.defaultRead = handle
				break
			}
		}
	}
	// Target-verified peer mounting for the active primary ledger (@here / --home / defaultRead)
	// runs BEFORE opts.ExtraRoots so verified peers (including hidden: true peers) keep their
	// peer role and alias, and repeated --root <dir> deduplicates cleanly by EntityID.
	var peerCallers []int
	addCaller := func(handle string) {
		if handle == "" {
			return
		}
		if idx, ok := session.handles[handle]; ok && !slices.Contains(peerCallers, idx) {
			peerCallers = append(peerCallers, idx)
		}
	}
	addCaller(session.explicit)
	addCaller("@here")
	if len(peerCallers) == 0 {
		addCaller(session.defaultRead)
	}
	for _, idx := range peerCallers {
		session.mountPeersFor(idx)
	}
	// Mount arbitrary repeated --root <dir> targets (no 64-peer cap):
	//   - Non-ledger / missing directories: silently skipped (zero oracle leak).
	//   - Unauthorized hidden: true ledgers: silently skipped (zero existence leak).
	//   - Already-bound EntityIDs (@here, verified peers, earlier roots): deduplicated with
	//     higher-priority binding winning (sibling git worktrees preserve ReplicaKind).
	//   - Corrupt non-hidden ledgers: recorded in extraRootErrors for explicit reporting.
	for _, root := range opts.ExtraRoots {
		session.captureExtraRoot(root)
	}
	if session.defaultRead == "" && len(session.entries) == 1 {
		session.defaultRead = session.entries[0].Handle
	}
	for i := range session.entries {
		entry := &session.entries[i]
		if !entry.Online || entry.RoleKind != "primary" {
			continue
		}
		for j := range session.entries {
			other := &session.entries[j]
			if i != j && other.Online && other.EntityID == entry.EntityID && other.RoleKind == "primary" {
				if store.SameGitCommonDir(entry.RootPath, other.RootPath) {
					entry.ReplicaKind = "sibling-worktree"
					continue
				}
				entry.Conflict, entry.Writable = "duplicate-primary", false
			}
		}
	}
	return session, nil
}

func (s *Session) capture(path, handle, expected string) (int, error) {
	return s.captureWithVisibility(path, handle, expected, true, false)
}

func (s *Session) captureExternal(path, handle, expected string) (int, error) {
	return s.captureWithVisibility(path, handle, expected, false, false)
}

func (s *Session) captureFlagHome(path, expected string) (int, error) {
	return s.captureWithVisibility(path, "", expected, false, true)
}

func (s *Session) captureExtraRoot(raw string) {
	ledgerPath, err := ResolvePathLedger(raw, s.opts.WorkspaceCWD, s.opts.UserHome)
	if err != nil {
		// Non-ledger directory or missing path: silently skip.
		return
	}
	absolute, err := filepath.Abs(ledgerPath)
	if err != nil {
		return
	}
	displayDir := filepath.Clean(absolute)
	if filepath.Base(displayDir) == ".sula-bio" {
		displayDir = filepath.Dir(displayDir)
	}
	h, err := store.OpenHome(absolute, false, s.opts.UserHome)
	if err != nil {
		ep := bio.ErrorPayload(err)
		if ep.Code != bio.ErrEntityNotFound {
			// Cannot verify whether the unreadable directory is hidden; fail closed on path disclosure.
			s.extraRootErrors = append(s.extraRootErrors, SessionRootError{
				Handle:  "root:unreadable",
				Code:    ep.Code,
				Message: "root ledger could not be opened",
			})
		}
		return
	}
	defer h.Close()
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		// Never leak existence of hidden ledgers even on config errors.
		if bio.IsHidden(h) {
			return
		}
		ep := bio.ErrorPayload(err)
		s.extraRootErrors = append(s.extraRootErrors, SessionRootError{
			Handle:   "path:" + displayDir,
			RootPath: absolute,
			Code:     ep.Code,
			Message:  ep.Message,
		})
		return
	}
	if !s.opts.DeferHydrate {
		if hErr := bio.HydrateConfigChecked(h, &cfg); hErr != nil && len(bio.SeriousDamage(h.Path())) == 0 {
			if bio.IsHidden(h) {
				return
			}
			ep := bio.ErrorPayload(hErr)
			s.extraRootErrors = append(s.extraRootErrors, SessionRootError{
				Handle:   "path:" + displayDir,
				RootPath: absolute,
				Code:     ep.Code,
				Message:  ep.Message,
			})
			return
		}
	}
	caps := h.Caps()
	isSelf := s.isWorkspaceInsideLedger(absolute, cfg)
	// Deduplicate strictly by EntityID among online bindings so higher-priority
	// bindings (@here, verified peers, registered aliases, earlier roots) win and
	// offline registry stubs never shadow a live --root.
	for i := range s.entries {
		e := &s.entries[i]
		if !e.Online || e.EntityID != cfg.EntityID {
			continue
		}
		sameInode := e.stableInode && caps.StableInode && e.dev != 0 && caps.Dev != 0 && e.ino != 0 && caps.RootIno != 0 && e.dev == caps.Dev && e.ino == caps.RootIno
		if sameInode || store.SamePath(e.RootPath, absolute) || e.isPeer {
			return
		}
		if store.SameGitCommonDir(e.RootPath, absolute) {
			e.ReplicaKind = "sibling-worktree"
			return
		}
		// Distinct non-sibling copy with identical EntityID: never leak hidden copy;
		// for visible copies, flag duplicate-primary conflict, lock writes, and record error.
		if cfg.Hidden && !isSelf {
			return
		}
		e.Conflict = "duplicate-primary"
		e.Writable = false
		s.extraRootErrors = append(s.extraRootErrors, SessionRootError{
			Handle:   "@id:" + cfg.EntityID,
			EntityID: cfg.EntityID,
			Code:     bio.ErrIdentityCopied,
			Message:  "duplicate non-sibling ledger copy with identical entity_id detected; writes disabled",
		})
		return
	}
	if cfg.Hidden && !isSelf {
		// Unauthorized hidden entity: silently omit (zero existence oracle).
		return
	}
	handle := "@id:" + cfg.EntityID
	index := len(s.entries)
	s.entries = append(s.entries, binding{
		BoundEntity: BoundEntity{
			Handle:      handle,
			RootPath:    absolute,
			EntityID:    cfg.EntityID,
			EntityKind:  cfg.EntityKind,
			Name:        cfg.DisplayName,
			Tenant:      cfg.Tenant,
			RoleKind:    cfg.RoleKind,
			SchemaVer:   cfg.SchemaVersion,
			FSType:      caps.FSType,
			LockMode:    caps.LockMode(),
			Online:      true,
			Writable:    false,
			Hidden:      cfg.Hidden && isSelf,
			CrossEntity: !isSelf,
		},
		dev:         caps.Dev,
		ino:         caps.RootIno,
		stableInode: caps.StableInode,
	})
	s.handles[handle] = index
}

// ExtraRootErrors returns any non-hidden --root ledgers that failed to open.
func (s *Session) ExtraRootErrors() []SessionRootError {
	return slices.Clone(s.extraRootErrors)
}

// testBindVerifiedOpenHook is a race-free atomic test hook invoked inside
// BindVerifiedHydrated before opening the target ledger directory so R2 tests
// can deterministically simulate resolution/open-stage mount hangs under worldGate.
var testBindVerifiedOpenHook atomic.Pointer[func(ctx context.Context, bound BoundEntity)]

// SetTestBindVerifiedOpenHook installs (or clears when fn == nil) a test hook
// invoked before store.OpenHome inside BindVerifiedHydrated, returning the
// previous hook for deferred restoration.
func SetTestBindVerifiedOpenHook(fn func(ctx context.Context, bound BoundEntity)) func(ctx context.Context, bound BoundEntity) {
	var ptr *func(ctx context.Context, bound BoundEntity)
	if fn != nil {
		f := fn
		ptr = &f
	}
	prev := testBindVerifiedOpenHook.Swap(ptr)
	if prev == nil {
		return nil
	}
	return *prev
}

// ResolvePeersMetadataOnly resolves "@peers" strictly from @here's local config
// (bio.json / peers.json) with ZERO peer disk I/O (P1-5). All peer opens,
// bilateral grant checks, and skeleton hydration run later inside worldGate-bounded
// workers via BindVerifiedHydrated so a hung peer mount can never block resolution
// and revoked peers are explicitly reported as FaultDenied + skeleton-purged (P1-6).
func (s *Session) ResolvePeersMetadataOnly(ctx context.Context) ([]BoundEntity, []SessionRootError, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	hereIdx, ok := s.handles["@here"]
	if !ok || !s.entries[hereIdx].Online {
		return nil, nil, routeError(bio.ErrEntityNotFound, "@here is required to resolve @peers")
	}
	here := s.entries[hereIdx]
	h, err := store.OpenHome(here.RootPath, false, s.opts.UserHome)
	if err != nil {
		return nil, nil, routeError(bio.ErrEntityOffline, "authorized @here entity is offline")
	}
	hereCfg, err := bio.OpenConfig(h)
	h.Close()
	if err != nil {
		return nil, nil, err
	}

	out := []BoundEntity{here.BoundEntity}
	var rootErrs []SessionRootError
	seenEID := map[string]bool{hereCfg.EntityID: true}

	for _, p := range hereCfg.Peers {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if p.OutboundAccess == bio.PeerAccessNone || seenEID[p.EntityID] {
			continue
		}
		peerHandle := p.Alias
		if peerHandle == "" {
			peerHandle = "@id:" + p.EntityID
		}
		absPath, aErr := filepath.Abs(p.Path)
		if aErr != nil {
			rootErrs = append(rootErrs, SessionRootError{
				Handle:   peerHandle,
				EntityID: p.EntityID,
				Code:     bio.ErrEntityOffline,
				Message:  aErr.Error(),
			})
			continue
		}
		handle := peerHandle
		for _, ent := range s.entries {
			if ent.Online && ent.EntityID == p.EntityID && store.SamePath(ent.RootPath, absPath) {
				handle = ent.Handle
				break
			}
		}
		seenEID[p.EntityID] = true
		out = append(out, BoundEntity{
			Handle:      handle,
			RootPath:    absPath,
			EntityID:    p.EntityID,
			RoleKind:    "peer",
			Online:      true,
			Writable:    false,
			CrossEntity: true,
			IsPeer:      true,
			CallerID:    hereCfg.EntityID,
			CallerPath:  here.RootPath,
		})
	}
	return out, rootErrs, nil
}

// ResolvePeersGroup resolves the "@peers" group selector strictly to @here plus
// @here's one-hop bilaterally verified peers from peers.json (excluding @host,
// global registry entries, and non-peer --root directories).
func (s *Session) ResolvePeersGroup() ([]BoundEntity, []SessionRootError, error) {
	return s.ResolvePeersGroupCtx(context.Background(), s.opts.DeferHydrate)
}

// ResolvePeersGroupCtx resolves "@peers" while honoring ctx cancellation/timeouts
// and reusing any pre-verified caller tenant attached via WithVerifiedCallerTenant.
// When deferEntryHydrate is true (e.g. worldAll, which immediately hydrates @here
// and every peer via BindVerifiedLedger inside runOne), entry-level hydration is
// deferred to BindVerifiedLedger so each ledger is loaded at most once (N1).
func (s *Session) ResolvePeersGroupCtx(ctx context.Context, deferEntryHydrate bool) ([]BoundEntity, []SessionRootError, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	hereIdx, ok := s.handles["@here"]
	if !ok || !s.entries[hereIdx].Online {
		return nil, nil, routeError(bio.ErrEntityNotFound, "@here is required to resolve @peers")
	}
	here := s.entries[hereIdx]
	h, err := store.OpenHome(here.RootPath, false, s.opts.UserHome)
	if err != nil {
		return nil, nil, routeError(bio.ErrEntityOffline, "authorized @here entity is offline")
	}
	hereCfg, err := bio.OpenConfig(h)
	if err != nil {
		h.Close()
		return nil, nil, err
	}
	hereTenant := strings.TrimSpace(hereCfg.Tenant)
	if cachedTenant, hasCached := verifiedCallerTenantFromCtx(ctx, s); hasCached {
		hereTenant = cachedTenant
	} else if !deferEntryHydrate {
		if hErr := bio.HydrateConfigCheckedCtx(ctx, h, &hereCfg); hErr != nil {
			h.Close()
			if errors.Is(hErr, context.Canceled) || errors.Is(hErr, context.DeadlineExceeded) {
				return nil, nil, hErr
			}
			return nil, nil, routeError(bio.ErrEntityChanged, "caller @here configuration could not be verified")
		}
		hereTenant = strings.TrimSpace(hereCfg.Tenant)
	}
	h.Close()

	out := []BoundEntity{here.BoundEntity}
	var rootErrs []SessionRootError
	seenEID := map[string]bool{hereCfg.EntityID: true}
	seenTenants := map[string]bool{}
	if hereTenant != "" {
		seenTenants[hereTenant] = true
	}

	for _, p := range hereCfg.Peers {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if p.OutboundAccess == bio.PeerAccessNone || seenEID[p.EntityID] {
			continue
		}
		peerHandle := p.Alias
		if peerHandle == "" {
			peerHandle = "@id:" + p.EntityID
		}
		insp := bio.InspectPeer(hereCfg, p, s.opts.UserHome)
		if insp.EffectiveAccess == bio.PeerAccessNone {
			if insp.Status == "unreachable" || insp.Status == "entity_mismatch" {
				code := bio.ErrEntityOffline
				if insp.Status == "entity_mismatch" {
					code = bio.ErrEntityChanged
				}
				msg := insp.Error
				if msg == "" {
					msg = "declared peer ledger is " + insp.Status
				}
				rootErrs = append(rootErrs, SessionRootError{
					Handle:   peerHandle,
					EntityID: p.EntityID,
					Code:     code,
					Message:  msg,
				})
			}
			// Pure revocation (unauthorized / grant-only): silently omit with zero leak.
			continue
		}
		absPath, err := filepath.Abs(p.Path)
		if err != nil {
			rootErrs = append(rootErrs, SessionRootError{
				Handle:   peerHandle,
				EntityID: p.EntityID,
				Code:     bio.ErrEntityOffline,
				Message:  err.Error(),
			})
			continue
		}
		ph, err := store.OpenHome(absPath, false, s.opts.UserHome)
		if err != nil {
			ep := bio.ErrorPayload(err)
			rootErrs = append(rootErrs, SessionRootError{
				Handle:   peerHandle,
				EntityID: p.EntityID,
				Code:     ep.Code,
				Message:  ep.Message,
			})
			continue
		}
		pcfg, cfgErr := bio.OpenConfig(ph)
		if cfgErr == nil && !deferEntryHydrate {
			if hErr := bio.HydrateConfigCheckedCtx(ctx, ph, &pcfg); hErr != nil && hereTenant != "" {
				cfgErr = routeError(bio.ErrEntityChanged, "peer configuration could not be verified")
			}
		}
		caps := ph.Caps()
		ph.Close()
		if cfgErr != nil {
			ep := bio.ErrorPayload(cfgErr)
			rootErrs = append(rootErrs, SessionRootError{
				Handle:   peerHandle,
				EntityID: p.EntityID,
				Code:     ep.Code,
				Message:  ep.Message,
			})
			continue
		}
		if pcfg.EntityID != p.EntityID {
			rootErrs = append(rootErrs, SessionRootError{
				Handle:   peerHandle,
				EntityID: p.EntityID,
				Code:     bio.ErrEntityChanged,
				Message:  fmt.Sprintf("peer entity_id mismatch: expected %s, found %s", p.EntityID, pcfg.EntityID),
			})
			continue
		}
		targetTenant := strings.TrimSpace(pcfg.Tenant)
		if hereTenant != "" && targetTenant != "" && targetTenant != hereTenant {
			return nil, nil, &bio.Error{
				Code:    bio.ErrTenantIsolation,
				Message: fmt.Sprintf("cross-tenant @peers access from %q to %q is forbidden", hereTenant, targetTenant),
				Detail:  map[string]any{"caller_tenant": hereTenant, "target_tenant": targetTenant},
			}
		}
		if targetTenant != "" {
			seenTenants[targetTenant] = true
			if hereTenant == "" && len(seenTenants) >= 2 {
				return nil, nil, routeError(bio.ErrTenantIsolation, "cross-tenant @peers access across multiple distinct non-empty tenants is forbidden")
			}
		}
		handle := peerHandle
		for _, ent := range s.entries {
			if ent.Online && ent.EntityID == pcfg.EntityID && store.SamePath(ent.RootPath, absPath) {
				handle = ent.Handle
				break
			}
		}
		seenEID[pcfg.EntityID] = true
		out = append(out, BoundEntity{
			Handle:      handle,
			RootPath:    absPath,
			EntityID:    pcfg.EntityID,
			EntityKind:  pcfg.EntityKind,
			Name:        pcfg.DisplayName,
			Tenant:      pcfg.Tenant,
			RoleKind:    "peer",
			SchemaVer:   pcfg.SchemaVersion,
			FSType:      caps.FSType,
			LockMode:    caps.LockMode(),
			Online:      true,
			Writable:    false,
			PeerScope:   insp.EffectiveScope,
			CrossEntity: true,
			IsPeer:      true,
			CallerID:    hereCfg.EntityID,
			CallerPath:  here.RootPath,
		})
	}
	return out, rootErrs, nil
}

func (s *Session) isWorkspaceInsideLedger(ledgerPath string, cfg bio.ConfigV3) bool {
	if hereIdx, ok := s.handles["@here"]; ok {
		here := s.entries[hereIdx]
		if here.Online && here.EntityID == cfg.EntityID &&
			(store.SamePath(here.RootPath, ledgerPath) || store.SameGitCommonDir(here.RootPath, ledgerPath)) {
			return true
		}
	}
	ws := store.CanonicalPath(s.opts.WorkspaceCWD)
	if ws == "" {
		return false
	}
	cleanLedger := filepath.Clean(ledgerPath)
	entityRoot := cleanLedger
	if filepath.Base(cleanLedger) == ".sula-bio" {
		entityRoot = filepath.Dir(cleanLedger)
	}
	if store.IsSameOrDescendant(store.CanonicalPath(entityRoot), ws) {
		return true
	}
	if subj := cfg.ResolveSubjectPath(cleanLedger); subj != "" {
		if store.IsSameOrDescendant(store.CanonicalPath(subj), ws) {
			return true
		}
	}
	if store.SameGitCommonDir(filepath.Join(s.opts.WorkspaceCWD, ".sula-bio"), cleanLedger) {
		return true
	}
	return false
}

func (s *Session) callerEntityIDs() []string {
	var ids []string
	if hereIdx, ok := s.handles["@here"]; ok && s.entries[hereIdx].Online && s.entries[hereIdx].EntityID != "" {
		ids = append(ids, s.entries[hereIdx].EntityID)
	}
	if len(ids) == 0 {
		if hostIdx, ok := s.handles["@host"]; ok && s.entries[hostIdx].Online && s.entries[hostIdx].EntityID != "" {
			ids = append(ids, s.entries[hostIdx].EntityID)
		}
	}
	return ids
}

// isHereTarget reports whether (entityID, ledgerPath) strictly refers to the
// session's bound @here entity (requiring BOTH matching EntityID AND same path
// or same git common dir so a copied ledger at an unrelated path with another
// tenant cannot bypass route-level tenant isolation).
func (s *Session) isHereTarget(entityID, ledgerPath string) bool {
	if entityID == "" || ledgerPath == "" {
		return false
	}
	hereIdx, ok := s.handles["@here"]
	if !ok || !s.entries[hereIdx].Online {
		return false
	}
	here := s.entries[hereIdx]
	return here.EntityID == entityID &&
		(store.SamePath(here.RootPath, ledgerPath) || store.SameGitCommonDir(here.RootPath, ledgerPath))
}

// HereTenantChecked performs a live, non-sticky, context-cancellable checked
// hydration of @here's tenant (reusing WithVerifiedCallerTenant if present on
// ctx, and backed by hydrateMem on warm steady-state) and fails closed on any
// load/governance/corruption error (P0-1 / N1). Never mutates s.entries (P1-4).
func (s *Session) HereTenantChecked(ctx context.Context) (string, error) {
	return s.hereTenantChecked(ctx)
}

func (s *Session) hereTenantChecked(ctx context.Context) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cached, ok := verifiedCallerTenantFromCtx(ctx, s); ok {
		return cached, nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	hereIdx, ok := s.handles["@here"]
	if !ok || !s.entries[hereIdx].Online {
		return "", nil
	}
	here := s.entries[hereIdx]
	h, err := store.OpenHome(here.RootPath, false, s.opts.UserHome)
	if err != nil {
		return "", err
	}
	cfg, err := bio.OpenConfig(h)
	if err == nil {
		err = bio.HydrateConfigCheckedCtx(ctx, h, &cfg)
	}
	h.Close()
	if err != nil {
		return "", err
	}
	if here.EntityID != "" && cfg.EntityID != here.EntityID {
		return "", routeError(bio.ErrEntityChanged, "@here entity identity changed")
	}
	return strings.TrimSpace(cfg.Tenant), nil
}

func (s *Session) targetGrantsPeer(targetHome *store.Home, targetCfg bio.ConfigV3) (grant, callerID string) {
	if err := bio.VerifyPeerHomePermissions(targetHome, targetCfg); err != nil {
		return bio.PeerAccessNone, ""
	}
	for _, cid := range s.callerEntityIDs() {
		if g := bio.FindPeerInboundGrant(targetCfg, cid); g != bio.PeerAccessNone {
			return g, cid
		}
	}
	return bio.PeerAccessNone, ""
}

// CheckHiddenWorkspaceSwitch validates whether switching a session's workspace
// to targetDir would cross into a hidden entity outside the current workspace.
func (s *Session) CheckHiddenWorkspaceSwitch(targetDir string) error {
	ledgerPath, cfg, ok := ResolveWorkspaceLedger(targetDir, s.opts.UserHome)
	if !ok || !cfg.Hidden {
		return nil
	}
	if s.isWorkspaceInsideLedger(ledgerPath, cfg) {
		return nil
	}
	h, err := store.OpenHome(ledgerPath, false, s.opts.UserHome)
	if err != nil {
		return routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
	}
	defer h.Close()
	if grant, _ := s.targetGrantsPeer(h, cfg); grant != bio.PeerAccessNone {
		return nil
	}
	return routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
}

func (s *Session) captureWithVisibility(path, handle, expected string, allowSelf, checkPeerOnHidden bool) (int, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return 0, err
	}
	h, err := store.OpenHome(absolute, false, s.opts.UserHome)
	if err != nil {
		return 0, err
	}
	defer h.Close()
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return 0, err
	}
	if !s.opts.DeferHydrate {
		_ = bio.HydrateConfigChecked(h, &cfg)
	}
	if expected != "" && cfg.EntityID != expected {
		return 0, routeError("E_ENTITY_CHANGED", "registered entity identity changed")
	}
	isSelf := allowSelf || s.isWorkspaceInsideLedger(absolute, cfg)
	peerViaHiddenGrant := ""
	if cfg.Hidden && !isSelf {
		if checkPeerOnHidden {
			grant, _ := s.targetGrantsPeer(h, cfg)
			if grant == bio.PeerAccessNone {
				return 0, routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
			}
			peerViaHiddenGrant = grant
		} else {
			return 0, routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
		}
	}
	caps := h.Caps()
	for i := range s.entries {
		e := &s.entries[i]
		sameInode := e.stableInode && caps.StableInode && e.dev != 0 && caps.Dev != 0 && e.ino != 0 && caps.RootIno != 0 && e.dev == caps.Dev && e.ino == caps.RootIno
		if e.EntityID == cfg.EntityID && (sameInode || store.SamePath(e.RootPath, absolute)) {
			if handle != "" && handle != e.Handle && !slices.Contains(e.Aliases, handle) {
				e.Aliases = append(e.Aliases, handle)
				s.handles[handle] = i
			}
			return i, nil
		}
	}
	if handle == "" {
		handle = "@id:" + cfg.EntityID
	}
	visibleHidden := cfg.Hidden && isSelf
	roleKind := cfg.RoleKind
	writable := s.opts.Profile != Readonly && cfg.FormatAccess.CanWrite() && cfg.SchemaVersion == bio.CurrentSchema && cfg.RoleKind != "backup_readonly" && h.PotentiallyWritable()
	if peerViaHiddenGrant != "" {
		roleKind = "peer"
		if peerViaHiddenGrant != bio.PeerAccessReadWrite {
			writable = false
		}
	}
	index := len(s.entries)
	s.entries = append(s.entries, binding{
		BoundEntity: BoundEntity{Handle: handle, RootPath: absolute, EntityID: cfg.EntityID, EntityKind: cfg.EntityKind, Name: cfg.DisplayName, Tenant: cfg.Tenant,
			RoleKind: roleKind, SchemaVer: cfg.SchemaVersion, FSType: caps.FSType, LockMode: caps.LockMode(), Online: true,
			Writable: writable,
			Hidden:   visibleHidden},
		dev: caps.Dev, ino: caps.RootIno, stableInode: caps.StableInode,
	})
	s.handles[handle] = index
	return index, nil
}

func (s *Session) mountPeersFor(callerIdx int) {
	if callerIdx < 0 || callerIdx >= len(s.entries) {
		return
	}
	caller := s.entries[callerIdx]
	if !caller.Online || caller.RootPath == "" {
		return
	}
	h, err := store.OpenHome(caller.RootPath, false, s.opts.UserHome)
	if err != nil {
		return
	}
	callerCfg, err := bio.OpenConfig(h)
	h.Close()
	if err != nil || (len(callerCfg.Peers) == 0 && len(callerCfg.UnapprovedPeers) == 0) {
		return
	}
	for _, p := range callerCfg.UnapprovedPeers {
		s.deniedPeers = append(s.deniedPeers, deniedPeer{
			Alias:    p.Alias,
			EntityID: p.EntityID,
			Status:   "unapproved",
			Error:    "E_TRUST_UNAPPROVED: peer not approved in trust.json",
		})
	}
	for _, p := range callerCfg.Peers {
		if p.OutboundAccess == bio.PeerAccessNone {
			continue
		}
		insp := bio.InspectPeer(callerCfg, p, s.opts.UserHome)
		if insp.EffectiveAccess == bio.PeerAccessNone {
			s.deniedPeers = append(s.deniedPeers, deniedPeer{
				Alias:    p.Alias,
				EntityID: p.EntityID,
				Status:   insp.Status,
				Error:    insp.Error,
			})
			continue
		}
		if err := s.capturePeer(p, callerCfg.EntityID, caller.RootPath, insp.EffectiveAccess, insp.EffectiveScope); err != nil {
			s.deniedPeers = append(s.deniedPeers, deniedPeer{
				Alias:    p.Alias,
				EntityID: p.EntityID,
				Status:   "unreachable",
				Error:    err.Error(),
			})
		}
	}
}

func (s *Session) capturePeer(p bio.Peer, callerEntityID, callerPath, effective string, scope *bio.PeerScope) error {
	absolute, err := filepath.Abs(p.Path)
	if err != nil {
		return err
	}
	h, err := store.OpenHome(absolute, false, s.opts.UserHome)
	if err != nil {
		return err
	}
	defer h.Close()
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return err
	}
	if !s.opts.DeferHydrate {
		_ = bio.HydrateConfigChecked(h, &cfg)
	}
	if cfg.EntityID != p.EntityID {
		return routeError("E_ENTITY_CHANGED", "peer entity_id changed")
	}
	if err := bio.VerifyPeerHomePermissions(h, cfg); err != nil {
		return err
	}
	handle := p.Alias
	if handle == "" {
		handle = "@id:" + cfg.EntityID
	}
	caps := h.Caps()
	for i := range s.entries {
		e := &s.entries[i]
		sameInode := e.stableInode && caps.StableInode && e.dev != 0 && caps.Dev != 0 && e.ino != 0 && caps.RootIno != 0 && e.dev == caps.Dev && e.ino == caps.RootIno
		if e.EntityID == cfg.EntityID && (sameInode || store.SamePath(e.RootPath, absolute)) {
			if handle != "" && handle != e.Handle && !slices.Contains(e.Aliases, handle) {
				if _, exists := s.handles[handle]; !exists {
					e.Aliases = append(e.Aliases, handle)
					s.handles[handle] = i
				}
			}
			// Preserve live peer metadata if an earlier registry entry matched the same path.
			if !e.isPeer && e.Handle != "@here" && e.Handle != "@host" {
				e.isPeer = true
				e.IsPeer = true
				e.RoleKind = "peer"
				e.CrossEntity = true
				e.peerCallerID = callerEntityID
				e.peerCallerPath = callerPath
				e.CallerID = callerEntityID
				e.CallerPath = callerPath
				e.peerOutbound = p.OutboundAccess
				e.peerEffective = effective
				e.PeerScope = scope
			}
			return nil
		}
	}
	if _, exists := s.handles[handle]; exists {
		// Never clobber an existing handle (such as @here, @host, or a registered alias).
		handle = "@id:" + cfg.EntityID
	}
	writable := effective == bio.PeerAccessReadWrite &&
		s.opts.Profile != Readonly &&
		cfg.FormatAccess.CanWrite() &&
		cfg.SchemaVersion == bio.CurrentSchema &&
		cfg.RoleKind != "backup_readonly" &&
		h.PotentiallyWritable()
	index := len(s.entries)
	s.entries = append(s.entries, binding{
		BoundEntity: BoundEntity{
			Handle:      handle,
			RootPath:    absolute,
			EntityID:    cfg.EntityID,
			EntityKind:  cfg.EntityKind,
			Name:        cfg.DisplayName,
			Tenant:      cfg.Tenant,
			RoleKind:    "peer",
			SchemaVer:   cfg.SchemaVersion,
			FSType:      caps.FSType,
			LockMode:    caps.LockMode(),
			Online:      true,
			Writable:    writable,
			PeerScope:   scope,
			CrossEntity: true,
			IsPeer:      true,
			CallerID:    callerEntityID,
			CallerPath:  callerPath,
		},
		dev:            caps.Dev,
		ino:            caps.RootIno,
		stableInode:    caps.StableInode,
		isPeer:         true,
		peerCallerID:   callerEntityID,
		peerCallerPath: callerPath,
		peerOutbound:   p.OutboundAccess,
		peerEffective:  effective,
	})
	s.handles[handle] = index
	return nil
}

func (s *Session) WorkspaceLinkPath() string { return s.workspaceLinkPath }
func (s *Session) WorkspaceLinkError() error { return s.workspaceLinkErr }

// ResolveWorkspaceLedger resolves workspace (walking up to 5 ancestors bounded
// by userHome, filesystem root, and mount boundary) to its ledger path and config.
func ResolveWorkspaceLedger(workspace, userHome string) (ledgerPath string, cfg bio.ConfigV3, ok bool) {
	absWS, err := filepath.Abs(workspace)
	if err != nil {
		return "", bio.ConfigV3{}, false
	}
	base, err := os.Stat(absWS)
	if err != nil || !base.IsDir() {
		return "", bio.ConfigV3{}, false
	}
	if userHome == "" {
		userHome, _ = os.UserHomeDir()
	}
	device, hasDev := store.FileDev(base)
	cur := absWS
	for depth := 0; depth < 5; depth++ {
		if (userHome != "" && store.SamePath(cur, userHome)) || cur == filepath.Dir(cur) {
			break
		}
		st, err := os.Stat(cur)
		if err != nil {
			break
		}
		if d, ok := store.FileDev(st); hasDev && ok && d != device {
			break
		}
		homePath := filepath.Join(cur, ".sula-bio")
		if h, err := store.OpenHome(homePath, false, userHome); err == nil {
			c, cfgErr := bio.OpenConfig(h)
			if cfgErr == nil && c.LocalAttachment {
				bio.HydrateConfig(h, &c)
				h.Close()
				return homePath, c, true
			}
			h.Close()
		}
		cur = filepath.Dir(cur)
	}
	if linkDir, _, found := FindWorkspaceLink(absWS, userHome); found {
		if link, _, err := VerifyWorkspaceLink(linkDir, userHome); err == nil {
			if h, err := store.OpenHome(link.Home, false, userHome); err == nil {
				c, cfgErr := bio.OpenConfig(h)
				if cfgErr == nil {
					bio.HydrateConfig(h, &c)
					h.Close()
					return link.Home, c, true
				}
				h.Close()
			}
		}
	}
	return "", bio.ConfigV3{}, false
}

// HasWorkspaceLedger reports whether workspace (or an ancestor within 5 levels,
// bounded by userHome, filesystem root, and mount boundary) contains either a
// valid embedded .sula-bio/ ledger or a valid .sula-bio-link workspace pointer.
func HasWorkspaceLedger(workspace, userHome string) bool {
	_, _, ok := ResolveWorkspaceLedger(workspace, userHome)
	return ok
}

func (s *Session) ListEntities() []BoundEntity {
	all := make([]BoundEntity, 0, len(s.entries))
	for _, bound := range s.entries {
		if s.opts.Profile == Guard {
			bound.RootPath = ""
		}
		all = append(all, bound.BoundEntity)
	}
	return all
}

func (s *Session) DefaultRead() string     { return s.defaultRead }
func (s *Session) Explicit() string        { return s.explicit }
func (s *Session) Options() SessionOptions { return s.opts }

func (s *Session) CliWriteTarget(requested string) (string, error) {
	if requested != "" {
		if IsPathSelector(requested) {
			return requested, nil
		}
		if s.explicit != "" {
			explicit, err := s.resolve(s.explicit)
			if err != nil {
				return "", err
			}
			chosen, err := s.resolve(requested)
			if err != nil {
				return "", err
			}
			if explicit != chosen {
				// Allow targeting a verified peer mounted by the explicit --home/--here ledger.
				if !(s.entries[chosen].isPeer && s.entries[chosen].peerCallerID == s.entries[explicit].EntityID) {
					return "", routeError("E_ENTITY_REQUIRED", "explicit selectors target different entities")
				}
			}
		}
		return requested, nil
	}
	if s.explicit != "" {
		return s.explicit, nil
	}
	if len(s.entries) == 1 {
		return s.entries[0].Handle, nil
	}
	candidates := []string{}
	for _, e := range s.entries {
		candidates = append(candidates, e.Handle)
	}
	return "", routeError("E_ENTITY_REQUIRED", "select an entity: "+strings.Join(candidates, ", "))
}

func (s *Session) resolve(handle string) (int, error) {
	if handle == "" {
		handle = s.defaultRead
	}
	if !ValidHandle(handle) {
		return 0, routeError("E_ENTITY_NOT_FOUND", "invalid or unavailable entity handle")
	}
	if prefix, ok := strings.CutPrefix(handle, "@id:"); ok {
		index := -1
		for i, e := range s.entries {
			if strings.HasPrefix(e.EntityID, prefix) {
				if index >= 0 {
					return 0, routeError("E_ENTITY_AMBIGUOUS", "entity prefix matches multiple directories")
				}
				index = i
			}
		}
		if index >= 0 {
			return index, nil
		}
		for _, dp := range s.deniedPeers {
			if strings.HasPrefix(dp.EntityID, prefix) {
				return 0, routeError("E_PEER_UNAUTHORIZED", fmt.Sprintf("peer %s is not authorized (%s)", handle, dp.Status))
			}
		}
	} else if index, ok := s.handles[handle]; ok {
		return index, nil
	} else {
		for _, dp := range s.deniedPeers {
			if dp.Alias != "" && dp.Alias == handle {
				return 0, routeError("E_PEER_UNAUTHORIZED", fmt.Sprintf("peer %q is not authorized (%s)", handle, dp.Status))
			}
		}
	}
	return 0, routeError("E_ENTITY_NOT_FOUND", "entity is outside this session")
}

// ResolveReadTarget resolves handle (or path:<dir>) to BoundEntity metadata
// without opening the ledger or loading any catalog. Callers MUST pass the
// returned BoundEntity through BindVerified / BindVerifiedHydrated.
func (s *Session) ResolveReadTarget(handle string) (BoundEntity, error) {
	if IsPathSelector(handle) {
		lp, err := ResolvePathLedger(handle, s.opts.WorkspaceCWD, s.opts.UserHome)
		if err != nil {
			return BoundEntity{}, err
		}
		return BoundEntity{
			Handle:      handle,
			RootPath:    lp,
			Online:      true,
			CrossEntity: true,
		}, nil
	}
	idx, err := s.resolve(handle)
	if err != nil {
		return BoundEntity{}, err
	}
	return s.entries[idx].BoundEntity, nil
}

func (s *Session) BindRead(handle string) (*store.Home, BoundEntity, error) {
	return s.BindReadCtx(context.Background(), handle)
}

func (s *Session) BindReadCtx(ctx context.Context, handle string) (*store.Home, BoundEntity, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if IsPathSelector(handle) {
		h, b, _, err := s.bindPathCore(ctx, handle, false, false)
		return h, b, err
	}
	return s.bind(ctx, handle, false)
}

// BindReadLedger binds handle for reading and returns the single LoadedLedger
// snapshot produced during config hydration (never writing to disk).
// INV-1.1a: any error path returns a nil *bio.LoadedLedger.
func (s *Session) BindReadLedger(ctx context.Context, handle string) (*store.Home, BoundEntity, *bio.LoadedLedger, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if IsPathSelector(handle) {
		return s.bindPathLedger(ctx, handle)
	}
	return s.bindLedger(ctx, handle)
}

func (s *Session) BindWrite(handle string) (*store.Home, BoundEntity, error) {
	return s.BindWriteCtx(context.Background(), handle)
}

func (s *Session) BindWriteCtx(ctx context.Context, handle string) (*store.Home, BoundEntity, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s.opts.Profile == Readonly {
		return nil, BoundEntity{}, routeError("E_PROFILE_FORBIDDEN", "profile is read-only")
	}
	if handle == "" {
		return nil, BoundEntity{}, routeError("E_ENTITY_REQUIRED", "entity is required")
	}
	if IsPathSelector(handle) {
		h, b, _, err := s.bindPathCore(ctx, handle, true, false)
		return h, b, err
	}
	if id, ok := strings.CutPrefix(handle, "@id:"); ok && !bio.IsEntityID(id) {
		return nil, BoundEntity{}, routeError("E_ENTITY_REQUIRED", "writes require the complete entity ID")
	}
	return s.bind(ctx, handle, true)
}

func (s *Session) bindPathLedger(ctx context.Context, raw string) (*store.Home, BoundEntity, *bio.LoadedLedger, error) {
	return s.bindPathCore(ctx, raw, false, true)
}

func (s *Session) bindPathCore(ctx context.Context, raw string, write, needLedger bool) (*store.Home, BoundEntity, *bio.LoadedLedger, error) {
	ledgerPath, err := ResolvePathLedger(raw, s.opts.WorkspaceCWD, s.opts.UserHome)
	if err != nil {
		return nil, BoundEntity{}, nil, err
	}
	h, err := store.OpenHome(ledgerPath, false, s.opts.UserHome)
	if err != nil {
		return nil, BoundEntity{}, nil, routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
	}
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		h.Close()
		if strings.HasPrefix(bio.ErrorPayload(err).Code, "E_FORMAT_") {
			return nil, BoundEntity{}, nil, err
		}
		return nil, BoundEntity{}, nil, routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
	}
	isSelf := s.isWorkspaceInsideLedger(ledgerPath, cfg)
	isHereTarget := s.isHereTarget(cfg.EntityID, ledgerPath)
	var led *bio.LoadedLedger
	var hErr error
	if needLedger {
		led, hErr = bio.HydrateConfigLoaded(ctx, h, &cfg)
		if hErr != nil {
			h.Close()
			return nil, BoundEntity{}, nil, hErr
		}
		hErr = led.AccessError()
	} else {
		hErr = bio.HydrateConfigCheckedCtx(ctx, h, &cfg)
	}

	// If the path resolves to our own @here (including sibling git worktree) or
	// @host when cwd is UserHome, delegate cleanly to the bound handle.
	// P1-3: if ledgerPath differs from @here's RootPath (e.g. sibling worktree),
	// close h and delegate to bindLedger(ctx, "@here") so we preserve inode checks
	// and never substitute a sibling branch's ledger or config for @here.
	if isSelf {
		if hereIdx, ok := s.handles["@here"]; ok && s.entries[hereIdx].EntityID == cfg.EntityID {
			if needLedger {
				here := s.entries[hereIdx]
				if !store.SamePath(here.RootPath, ledgerPath) {
					h.Close()
					return s.bindLedger(ctx, "@here")
				}
				caps := h.Caps()
				if here.stableInode && caps.StableInode && caps.Dev == here.dev && caps.RootIno != here.ino {
					h.Close()
					return nil, BoundEntity{}, nil, routeError("E_ENTITY_CHANGED", "entity directory or identity changed")
				}
				b := here.BoundEntity
				b.Tenant = cfg.Tenant
				b.Name = cfg.DisplayName
				b.FSType = caps.FSType
				b.LockMode = caps.LockMode()
				return h, b, led, nil
			}
			h.Close()
			bh, bb, bErr := s.bind(ctx, "@here", write)
			return bh, bb, nil, bErr
		}
		if hostIdx, ok := s.handles["@host"]; ok && s.entries[hostIdx].EntityID == cfg.EntityID {
			h.Close()
			if needLedger {
				return s.bindLedger(ctx, "@host")
			}
			bh, bb, bErr := s.bind(ctx, "@host", write)
			return bh, bb, nil, bErr
		}
	}

	// P1-2 / P0-1 / N1: Enforce tenant isolation whenever target is NOT strictly @here
	// (requiring BOTH EntityID AND same path/git-common-dir; blocks nested outer ledgers
	// and copied-ID ledgers at unrelated paths). Fail closed on any hydration failure.
	if !isHereTarget {
		callerTenant, tErr := s.hereTenantChecked(ctx)
		if tErr != nil {
			h.Close()
			if errors.Is(tErr, context.Canceled) || errors.Is(tErr, context.DeadlineExceeded) {
				return nil, BoundEntity{}, nil, tErr
			}
			return nil, BoundEntity{}, nil, routeError(bio.ErrEntityChanged, "caller entity configuration could not be verified")
		}
		if hErr != nil && callerTenant != "" {
			h.Close()
			return nil, BoundEntity{}, nil, routeError(bio.ErrEntityChanged, "entity configuration could not be verified")
		}
		if callerTenant != "" && cfg.Tenant != "" && cfg.Tenant != callerTenant {
			h.Close()
			return nil, BoundEntity{}, nil, &bio.Error{
				Code:    bio.ErrTenantIsolation,
				Message: fmt.Sprintf("cross-tenant access from %q to %q is forbidden", callerTenant, cfg.Tenant),
				Detail:  map[string]any{"caller_tenant": callerTenant, "target_tenant": cfg.Tenant},
			}
		}
	}

	// Check if this external target is already mounted as an active peer of the caller.
	var matchedPeer *binding
	for i := range s.entries {
		e := &s.entries[i]
		if e.isPeer && e.Online && e.EntityID == cfg.EntityID &&
			(store.SamePath(e.RootPath, ledgerPath) || store.SameGitCommonDir(e.RootPath, ledgerPath)) {
			matchedPeer = e
			break
		}
	}

	// Sovereign hide check & live bilateral peer scope evaluation:
	// hidden entities reject external cross-directory access uniformly with
	// E_ENTITY_NOT_FOUND unless the hidden entity explicitly grants inbound peer
	// access to the caller. If a bilateral or inbound peer scope exists, attach it
	// so path:<dir> can never bypass Scoped Peer constraints.
	var liveScope *bio.PeerScope
	livePeerEff, bilateralScope, hasBilateral := s.liveBilateralPeerForTarget(h, cfg)
	if hasBilateral {
		liveScope = bilateralScope
	}
	if cfg.Hidden {
		if !hasBilateral || livePeerEff == bio.PeerAccessNone {
			grant, callerID := s.targetGrantsPeer(h, cfg)
			if grant == bio.PeerAccessNone {
				h.Close()
				return nil, BoundEntity{}, nil, routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
			}
			if tp, ok := bio.FindPeerEntry(cfg, callerID); ok {
				sc := tp.NormalizedScope()
				liveScope = &sc
			}
		}
	} else if liveScope == nil {
		// Even on visible ledgers, if target explicitly configured an inbound peer
		// scope for caller, enforce it on path:<dir> too.
		if _, callerID := s.targetGrantsPeer(h, cfg); callerID != "" {
			if tp, ok := bio.FindPeerEntry(cfg, callerID); ok {
				sc := tp.NormalizedScope()
				if sc.Restricted {
					liveScope = &sc
				}
			}
		}
	}

	// Cross-directory writes are strictly forbidden unless backed by an active
	// bilateral readwrite peer authorization.
	if write {
		h.Close()
		if matchedPeer != nil && livePeerEff == bio.PeerAccessReadWrite {
			bh, bb, bErr := s.bind(ctx, matchedPeer.Handle, true)
			return bh, bb, nil, bErr
		}
		return nil, BoundEntity{}, nil, routeError(bio.ErrReadOnlyCrossEntity, "cross-directory path access is read-only; switch into the target directory or configure an explicit readwrite peer link to write")
	}

	caps := h.Caps()
	displayHandle := "path:" + filepath.Clean(ledgerPath)
	if filepath.Base(filepath.Clean(ledgerPath)) == ".sula-bio" {
		displayHandle = "path:" + filepath.Dir(filepath.Clean(ledgerPath))
	}
	return h, BoundEntity{
		Handle:      displayHandle,
		RootPath:    ledgerPath,
		EntityID:    cfg.EntityID,
		EntityKind:  cfg.EntityKind,
		Name:        cfg.DisplayName,
		Tenant:      cfg.Tenant,
		RoleKind:    "peer",
		SchemaVer:   cfg.SchemaVersion,
		FSType:      caps.FSType,
		LockMode:    caps.LockMode(),
		Online:      true,
		Writable:    false,
		PeerScope:   liveScope,
		CrossEntity: true,
	}, led, nil
}

// callerEntries returns candidate caller ledgers (explicit/@here, falling back to @host)
// for live outbound peer verification.
func (s *Session) callerEntries() []binding {
	var out []binding
	seen := map[string]bool{}
	add := func(handle string) {
		if handle == "" {
			return
		}
		if idx, ok := s.handles[handle]; ok {
			b := s.entries[idx]
			if b.Online && b.RootPath != "" && !seen[b.EntityID] {
				seen[b.EntityID] = true
				out = append(out, b)
			}
		}
	}
	add(s.explicit)
	add("@here")
	if len(out) == 0 {
		add(s.defaultRead)
		add("@host")
	}
	return out
}

// livePeerCheck verifies live permissions, live caller outbound grant in peers.json,
// live target inbound grant in targetCfg, and bilateral PeerScope intersection.
func (s *Session) livePeerCheck(callerPath, callerID string, targetHome *store.Home, targetCfg bio.ConfigV3) (string, *bio.PeerScope, error) {
	if err := bio.VerifyPeerHomePermissions(targetHome, targetCfg); err != nil {
		return bio.PeerAccessNone, nil, routeError(bio.ErrPeerUnauthorized, "peer ledger permissions invalid: "+err.Error())
	}
	if callerPath == "" {
		for _, c := range s.callerEntries() {
			if callerID == "" || c.EntityID == callerID {
				callerPath = c.RootPath
				if callerID == "" {
					callerID = c.EntityID
				}
				break
			}
		}
	}
	if callerPath == "" {
		return bio.PeerAccessNone, nil, routeError(bio.ErrPeerUnauthorized, "peer caller ledger unavailable for live outbound check")
	}
	ch, err := store.OpenHome(callerPath, false, s.opts.UserHome)
	if err != nil {
		return bio.PeerAccessNone, nil, routeError(bio.ErrPeerUnauthorized, "peer caller ledger offline")
	}
	callerCfg, err := bio.OpenConfig(ch)
	ch.Close()
	if err != nil {
		return bio.PeerAccessNone, nil, routeError(bio.ErrPeerUnauthorized, "peer caller config unreadable")
	}
	if callerID != "" && callerCfg.EntityID != callerID {
		return bio.PeerAccessNone, nil, routeError(bio.ErrEntityChanged, "peer caller identity changed")
	}
	callerPeer, hasCaller := bio.FindPeerEntry(callerCfg, targetCfg.EntityID)
	if !hasCaller || callerPeer.OutboundAccess == bio.PeerAccessNone {
		return bio.PeerAccessNone, nil, routeError(bio.ErrPeerUnauthorized, "peer outbound access is not authorized by caller")
	}
	targetPeer, hasTarget := bio.FindPeerEntry(targetCfg, callerCfg.EntityID)
	if !hasTarget || targetPeer.InboundGrant == bio.PeerAccessNone {
		return bio.PeerAccessNone, nil, routeError(bio.ErrPeerUnauthorized, "peer access is not authorized by target ledger")
	}
	eff := bio.EffectivePeerAccess(callerPeer.OutboundAccess, targetPeer.InboundGrant)
	if eff == bio.PeerAccessNone {
		return bio.PeerAccessNone, nil, routeError(bio.ErrPeerUnauthorized, "peer access is not authorized")
	}
	effScope := bio.IntersectPeerScopes(callerPeer.NormalizedScope(), targetPeer.NormalizedScope())
	return eff, &effScope, nil
}

// liveBilateralPeerForTarget checks whether any active caller ledger has a live
// bilateral peer authorization to targetHome/targetCfg.
func (s *Session) liveBilateralPeerForTarget(targetHome *store.Home, targetCfg bio.ConfigV3) (string, *bio.PeerScope, bool) {
	for _, c := range s.callerEntries() {
		if c.EntityID == targetCfg.EntityID {
			continue
		}
		if eff, scope, err := s.livePeerCheck(c.RootPath, c.EntityID, targetHome, targetCfg); err == nil && eff != bio.PeerAccessNone {
			return eff, scope, true
		}
	}
	return bio.PeerAccessNone, nil, false
}

// isSelfBinding reports whether bound represents the caller's own workspace
// ledger (@here, sibling worktree, or @host) rather than an external/peer ledger.
func (s *Session) isSelfBinding(bound BoundEntity, cfg bio.ConfigV3) bool {
	if bound.Handle == "@here" || slices.Contains(bound.Aliases, "@here") {
		return true
	}
	if bound.Handle == "@host" || slices.Contains(bound.Aliases, "@host") {
		return true
	}
	if bound.RootPath != "" && s.isWorkspaceInsideLedger(bound.RootPath, cfg) {
		return true
	}
	return false
}

// BindVerified is the single read-verification chokepoint for multi-entity
// aggregators (@peers and *). It opens bound.RootPath directly (never resolving
// by short alias), asserts on-disk cfg.EntityID == bound.EntityID, enforces
// live bilateral InspectPeer (both outbound and inbound) and live fail-closed
// bio.IsHidden checks, and populates live effective PeerScope.
func (s *Session) BindVerified(bound BoundEntity) (*store.Home, BoundEntity, error) {
	h, out, _, err := s.bindVerified(context.Background(), bound, false)
	return h, out, err
}

// BindVerifiedCtx performs BindVerified while honoring ctx cancellation/timeouts
// and reusing any pre-verified caller tenant attached via WithVerifiedCallerTenant.
func (s *Session) BindVerifiedCtx(ctx context.Context, bound BoundEntity) (*store.Home, BoundEntity, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	h, out, _, err := s.bindVerified(ctx, bound, false)
	return h, out, err
}

// BindVerifiedLedger performs the exact same live verification chokepoint as
// BindVerified while returning the single LoadedLedger snapshot built during
// config hydration (never writing to disk). INV-1.1a: any rejection returns nil ledger.
func (s *Session) BindVerifiedLedger(ctx context.Context, bound BoundEntity) (*store.Home, BoundEntity, *bio.LoadedLedger, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return s.bindVerified(ctx, bound, true)
}

// BindVerifiedHydrated performs the exact same live security chokepoint as
// BindVerified while delegating config hydration to hy (e.g. SkeletonHydrator
// for O(1) SBWS01 ConfigRef preads with transparent cold LoadLedger fallback).
// INV-1.1a: any rejection returns nil Hydration and closes Home cleanly.
func (s *Session) BindVerifiedHydrated(ctx context.Context, bound BoundEntity, hy bio.ConfigHydrator) (*store.Home, BoundEntity, *bio.Hydration, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if hy == nil {
		hy = bio.LedgerHydrator{}
	}
	if err := ctx.Err(); err != nil {
		return nil, bound, nil, err
	}
	bio.BindVerifiedRuns.Add(1)
	if strings.TrimSpace(bound.RootPath) == "" || !bound.Online {
		return nil, bound, nil, routeError(bio.ErrEntityOffline, "authorized entity is offline")
	}
	if hp := testBindVerifiedOpenHook.Load(); hp != nil && *hp != nil {
		(*hp)(ctx, bound)
		if err := ctx.Err(); err != nil {
			return nil, bound, nil, err
		}
	}
	h, err := store.OpenHome(bound.RootPath, false, s.opts.UserHome)
	if err != nil {
		return nil, bound, nil, routeError(bio.ErrEntityOffline, "authorized entity is offline")
	}
	if err := ctx.Err(); err != nil {
		h.Close()
		return nil, bound, nil, err
	}
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		// P1-11: Never leak existence/format errors of hidden ledgers on external access.
		if !bound.IsPeer && bio.IsHidden(h) {
			h.Close()
			return nil, bound, nil, routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
		}
		h.Close()
		if strings.HasPrefix(bio.ErrorPayload(err).Code, "E_FORMAT_") {
			return nil, bound, nil, err
		}
		return nil, bound, nil, routeError(bio.ErrEntityChanged, "entity directory or identity changed")
	}
	if bound.EntityID != "" && cfg.EntityID != bound.EntityID {
		h.Close()
		return nil, bound, nil, routeError(bio.ErrEntityChanged, "entity directory or identity changed")
	}
	if err := ctx.Err(); err != nil {
		h.Close()
		return nil, bound, nil, err
	}
	isSelf := s.isSelfBinding(bound, cfg)
	isHereTarget := s.isHereTarget(cfg.EntityID, bound.RootPath)

	// P1-11: Decide visibility & peer authorization BEFORE config hydration, before
	// exposing cfg.EntityID in faults, and BEFORE cross-tenant checks so a hidden
	// ledger in another tenant returns generic E_ENTITY_NOT_FOUND (zero oracle leak).
	var precheckedPeerScope *bio.PeerScope
	if bound.IsPeer {
		liveEff, liveScope, pErr := s.livePeerCheck(bound.CallerPath, bound.CallerID, h, cfg)
		if pErr != nil || liveEff == bio.PeerAccessNone {
			h.Close()
			outErr := bound
			outErr.EntityID = cfg.EntityID // for internal reader-side skeleton purge only
			return nil, outErr, nil, routeError(bio.ErrPeerUnauthorized, "peer access is no longer authorized")
		}
		precheckedPeerScope = liveScope
	} else if !isSelf {
		liveEff, liveScope, hasBilateral := s.liveBilateralPeerForTarget(h, cfg)
		if hasBilateral && liveEff != bio.PeerAccessNone {
			precheckedPeerScope = liveScope
		} else if bio.IsHidden(h) {
			h.Close()
			outErr := bound
			outErr.EntityID = cfg.EntityID // for internal reader-side skeleton purge only; caller emits generic E_ENTITY_NOT_FOUND
			return nil, outErr, nil, routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
		}
	}

	out := bound
	out.EntityID = cfg.EntityID
	hyd, hErr := hy.Hydrate(ctx, h, &cfg)
	if hErr != nil {
		h.Close()
		return nil, out, nil, hErr
	}
	if err := ctx.Err(); err != nil {
		h.Close()
		return nil, out, nil, err
	}
	if !isHereTarget {
		callerTenant, tErr := s.hereTenantChecked(ctx)
		if tErr != nil {
			h.Close()
			if errors.Is(tErr, context.Canceled) || errors.Is(tErr, context.DeadlineExceeded) {
				return nil, out, nil, tErr
			}
			return nil, out, nil, routeError(bio.ErrEntityChanged, "caller entity configuration could not be verified")
		}
		if callerTenant != "" && cfg.Tenant != "" && cfg.Tenant != callerTenant {
			h.Close()
			return nil, out, nil, &bio.Error{
				Code:    bio.ErrTenantIsolation,
				Message: fmt.Sprintf("cross-tenant access from %q to %q is forbidden", callerTenant, cfg.Tenant),
				Detail:  map[string]any{"caller_tenant": callerTenant, "target_tenant": cfg.Tenant},
			}
		}
	}

	out.Name = cfg.DisplayName
	out.Tenant = cfg.Tenant
	out.FSType = h.Caps().FSType
	out.LockMode = h.Caps().LockMode()

	if out.IsPeer {
		out.PeerScope = precheckedPeerScope
		out.RoleKind = "peer"
		out.CrossEntity = true
		out.Writable = false
		return h, out, hyd, nil
	}

	if !isSelf {
		if precheckedPeerScope != nil {
			out.PeerScope = precheckedPeerScope
		}
		out.CrossEntity = true
		out.Writable = false
	}
	return h, out, hyd, nil
}

func (s *Session) bindVerified(ctx context.Context, bound BoundEntity, needLedger bool) (*store.Home, BoundEntity, *bio.LoadedLedger, error) {
	if err := ctx.Err(); err != nil {
		return nil, bound, nil, err
	}
	bio.BindVerifiedRuns.Add(1)
	if strings.TrimSpace(bound.RootPath) == "" || !bound.Online {
		return nil, bound, nil, routeError(bio.ErrEntityOffline, "authorized entity is offline")
	}
	h, err := store.OpenHome(bound.RootPath, false, s.opts.UserHome)
	if err != nil {
		return nil, bound, nil, routeError(bio.ErrEntityOffline, "authorized entity is offline")
	}
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		h.Close()
		if strings.HasPrefix(bio.ErrorPayload(err).Code, "E_FORMAT_") {
			return nil, bound, nil, err
		}
		return nil, bound, nil, routeError(bio.ErrEntityChanged, "entity directory or identity changed")
	}
	isSelf := s.isSelfBinding(bound, cfg)
	isHereTarget := s.isHereTarget(cfg.EntityID, bound.RootPath)
	var led *bio.LoadedLedger
	var hErr error
	if needLedger {
		led, hErr = bio.HydrateConfigLoaded(ctx, h, &cfg)
		if hErr != nil {
			h.Close()
			return nil, bound, nil, hErr
		}
		hErr = led.AccessError()
	} else {
		hErr = bio.HydrateConfigCheckedCtx(ctx, h, &cfg)
	}
	if bound.EntityID != "" && cfg.EntityID != bound.EntityID {
		h.Close()
		return nil, bound, nil, routeError(bio.ErrEntityChanged, "entity directory or identity changed")
	}
	// P1-2 / P0-1 / N1: Skip tenant isolation ONLY when target strictly matches @here
	// (both EntityID AND path/git-common-dir). Fail closed on any hydration error.
	if !isHereTarget {
		callerTenant, tErr := s.hereTenantChecked(ctx)
		if tErr != nil {
			h.Close()
			if errors.Is(tErr, context.Canceled) || errors.Is(tErr, context.DeadlineExceeded) {
				return nil, bound, nil, tErr
			}
			return nil, bound, nil, routeError(bio.ErrEntityChanged, "caller entity configuration could not be verified")
		}
		if hErr != nil && callerTenant != "" {
			h.Close()
			return nil, bound, nil, routeError(bio.ErrEntityChanged, "entity configuration could not be verified")
		}
		if callerTenant != "" && cfg.Tenant != "" && cfg.Tenant != callerTenant {
			h.Close()
			return nil, bound, nil, &bio.Error{
				Code:    bio.ErrTenantIsolation,
				Message: fmt.Sprintf("cross-tenant access from %q to %q is forbidden", callerTenant, cfg.Tenant),
				Detail:  map[string]any{"caller_tenant": callerTenant, "target_tenant": cfg.Tenant},
			}
		}
	}

	out := bound
	out.EntityID = cfg.EntityID
	out.Name = cfg.DisplayName
	out.Tenant = cfg.Tenant
	out.FSType = h.Caps().FSType
	out.LockMode = h.Caps().LockMode()

	if out.IsPeer {
		liveEff, liveScope, pErr := s.livePeerCheck(out.CallerPath, out.CallerID, h, cfg)
		if pErr != nil || liveEff == bio.PeerAccessNone {
			h.Close()
			return nil, out, nil, routeError(bio.ErrPeerUnauthorized, "peer access is no longer authorized")
		}
		out.PeerScope = liveScope
		out.RoleKind = "peer"
		out.CrossEntity = true
		out.Writable = false
		return h, out, led, nil
	}

	if !isSelf {
		liveEff, liveScope, hasBilateral := s.liveBilateralPeerForTarget(h, cfg)
		if hasBilateral && liveEff != bio.PeerAccessNone {
			out.PeerScope = liveScope
		} else if bio.IsHidden(h) {
			h.Close()
			return nil, out, nil, routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
		}
		out.CrossEntity = true
		out.Writable = false
	}
	return h, out, led, nil
}

func (s *Session) bindLedger(ctx context.Context, handle string) (*store.Home, BoundEntity, *bio.LoadedLedger, error) {
	if err := ctx.Err(); err != nil {
		return nil, BoundEntity{}, nil, err
	}
	index, err := s.resolve(handle)
	if err != nil {
		return nil, BoundEntity{}, nil, err
	}
	bound := s.entries[index]
	h, err := store.OpenHome(bound.RootPath, false, s.opts.UserHome)
	if err != nil || !bound.Online {
		if h != nil {
			h.Close()
		}
		return nil, bound.BoundEntity, nil, routeError("E_ENTITY_OFFLINE", "authorized entity is offline")
	}
	cfg, err := bio.OpenConfig(h)
	caps := h.Caps()
	if err != nil {
		h.Close()
		if strings.HasPrefix(bio.ErrorPayload(err).Code, "E_FORMAT_") {
			return nil, bound.BoundEntity, nil, err
		}
		return nil, bound.BoundEntity, nil, routeError("E_ENTITY_CHANGED", "entity directory or identity changed")
	}
	if cfg.EntityID != bound.EntityID {
		h.Close()
		return nil, bound.BoundEntity, nil, routeError("E_ENTITY_CHANGED", "entity directory or identity changed")
	}
	if bound.stableInode && caps.StableInode && caps.Dev == bound.dev && caps.RootIno != bound.ino {
		h.Close()
		return nil, bound.BoundEntity, nil, routeError("E_ENTITY_CHANGED", "entity directory or identity changed")
	}
	led, hErr := bio.HydrateConfigLoaded(ctx, h, &cfg)
	if hErr != nil {
		h.Close()
		return nil, bound.BoundEntity, nil, hErr
	}
	isSelf := s.isSelfBinding(bound.BoundEntity, cfg)
	if !s.isHereTarget(cfg.EntityID, bound.RootPath) {
		callerTenant, tErr := s.hereTenantChecked(ctx)
		if tErr != nil {
			h.Close()
			if errors.Is(tErr, context.Canceled) || errors.Is(tErr, context.DeadlineExceeded) {
				return nil, bound.BoundEntity, nil, tErr
			}
			return nil, bound.BoundEntity, nil, routeError(bio.ErrEntityChanged, "caller entity configuration could not be verified")
		}
		if aErr := led.AccessError(); aErr != nil && callerTenant != "" {
			h.Close()
			return nil, bound.BoundEntity, nil, routeError(bio.ErrEntityChanged, "entity configuration could not be verified")
		}
		if callerTenant != "" && cfg.Tenant != "" && cfg.Tenant != callerTenant {
			h.Close()
			return nil, bound.BoundEntity, nil, &bio.Error{
				Code:    bio.ErrTenantIsolation,
				Message: fmt.Sprintf("cross-tenant access from %q to %q is forbidden", callerTenant, cfg.Tenant),
				Detail:  map[string]any{"caller_tenant": callerTenant, "target_tenant": cfg.Tenant},
			}
		}
	}
	if bound.isPeer {
		liveEff, liveScope, pErr := s.livePeerCheck(bound.peerCallerPath, bound.peerCallerID, h, cfg)
		if pErr != nil || liveEff == bio.PeerAccessNone {
			h.Close()
			return nil, bound.BoundEntity, nil, routeError(bio.ErrPeerUnauthorized, "peer access is not authorized")
		}
		bound.PeerScope = liveScope
	} else if !isSelf {
		liveEff, liveScope, hasBilateral := s.liveBilateralPeerForTarget(h, cfg)
		if hasBilateral && liveEff != bio.PeerAccessNone {
			bound.PeerScope = liveScope
		} else if bio.IsHidden(h) {
			if grant, callerID := s.targetGrantsPeer(h, cfg); grant != bio.PeerAccessNone {
				if tp, ok := bio.FindPeerEntry(cfg, callerID); ok {
					sc := tp.NormalizedScope()
					bound.PeerScope = &sc
				}
			} else {
				h.Close()
				return nil, bound.BoundEntity, nil, routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
			}
		}
	}
	bound.Name = cfg.DisplayName
	bound.Tenant = cfg.Tenant
	bound.FSType = caps.FSType
	bound.LockMode = caps.LockMode()
	return h, bound.BoundEntity, led, nil
}

func (s *Session) bind(ctx context.Context, handle string, write bool) (*store.Home, BoundEntity, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, BoundEntity{}, err
	}
	index, err := s.resolve(handle)
	if err != nil {
		return nil, BoundEntity{}, err
	}
	bound := s.entries[index]
	h, err := store.OpenHome(bound.RootPath, false, s.opts.UserHome)
	if err != nil || !bound.Online {
		if h != nil {
			h.Close()
		}
		return nil, bound.BoundEntity, routeError("E_ENTITY_OFFLINE", "authorized entity is offline")
	}
	validate := func(home *store.Home) (bio.ConfigV3, error) {
		cfg, err := bio.OpenConfig(home)
		caps := home.Caps()
		if err != nil {
			if strings.HasPrefix(bio.ErrorPayload(err).Code, "E_FORMAT_") {
				return cfg, err
			}
			return cfg, routeError("E_ENTITY_CHANGED", "entity directory or identity changed")
		}
		hErr := bio.HydrateConfigCheckedCtx(ctx, home, &cfg)
		if cfg.EntityID != bound.EntityID {
			return cfg, routeError("E_ENTITY_CHANGED", "entity directory or identity changed")
		}
		if !s.isHereTarget(cfg.EntityID, bound.RootPath) {
			callerTenant, tErr := s.hereTenantChecked(ctx)
			if tErr != nil {
				if errors.Is(tErr, context.Canceled) || errors.Is(tErr, context.DeadlineExceeded) {
					return cfg, tErr
				}
				return cfg, routeError("E_ENTITY_CHANGED", "caller entity configuration could not be verified")
			}
			if hErr != nil && callerTenant != "" {
				return cfg, routeError("E_ENTITY_CHANGED", "entity configuration could not be verified")
			}
			if callerTenant != "" && cfg.Tenant != "" && cfg.Tenant != callerTenant {
				return cfg, &bio.Error{
					Code:    bio.ErrTenantIsolation,
					Message: fmt.Sprintf("cross-tenant access from %q to %q is forbidden", callerTenant, cfg.Tenant),
					Detail:  map[string]any{"caller_tenant": callerTenant, "target_tenant": cfg.Tenant},
				}
			}
		}
		// On authoritative stable-inode POSIX filesystems, a directory swap on
		// the same mount changes RootIno. On overlayfs/btrfs-remount/FAT/FUSE/SMB,
		// anchor identity on OpenDirPinned + 128-bit entity_id so copy-up or
		// remount does not falsely kill long-lived MCP sessions.
		if bound.stableInode && caps.StableInode && caps.Dev == bound.dev && caps.RootIno != bound.ino {
			return cfg, routeError("E_ENTITY_CHANGED", "entity directory or identity changed")
		}
		return cfg, nil
	}
	cfg, err := validate(h)
	if err != nil {
		h.Close()
		return nil, bound.BoundEntity, err
	}
	isSelf := s.isSelfBinding(bound.BoundEntity, cfg)
	if bound.isPeer {
		liveEff, liveScope, pErr := s.livePeerCheck(bound.peerCallerPath, bound.peerCallerID, h, cfg)
		if pErr != nil || liveEff == bio.PeerAccessNone {
			h.Close()
			return nil, bound.BoundEntity, routeError(bio.ErrPeerUnauthorized, "peer access is not authorized")
		}
		bound.PeerScope = liveScope
		if write && (liveEff != bio.PeerAccessReadWrite || bound.peerEffective != bio.PeerAccessReadWrite) {
			h.Close()
			return nil, bound.BoundEntity, routeError("E_PEER_READONLY", "peer is mounted read-only")
		}
	} else if !isSelf {
		liveEff, liveScope, hasBilateral := s.liveBilateralPeerForTarget(h, cfg)
		if hasBilateral && liveEff != bio.PeerAccessNone {
			bound.PeerScope = liveScope
		} else if bio.IsHidden(h) {
			// Check whether target grants unilateral inbound peer access (e.g. --home on hidden peer).
			if grant, callerID := s.targetGrantsPeer(h, cfg); grant != bio.PeerAccessNone {
				if tp, ok := bio.FindPeerEntry(cfg, callerID); ok {
					sc := tp.NormalizedScope()
					bound.PeerScope = &sc
				}
			} else {
				h.Close()
				return nil, bound.BoundEntity, routeError(bio.ErrEntityNotFound, "entity not found or unavailable")
			}
		}
	}
	if write {
		h.Close()
		if bound.Conflict != "" {
			return nil, bound.BoundEntity, routeError("E_ENTITY_DUPLICATE_PRIMARY", "duplicate primary entity")
		}
		if cfg.SchemaVersion != bio.CurrentSchema {
			return nil, bound.BoundEntity, routeError("E_SCHEMA_MIGRATION_REQUIRED", "migrate the old ledger")
		}
		if cfg.RoleKind == "backup_readonly" {
			return nil, bound.BoundEntity, routeError("E_ENTITY_READONLY_ROLE", "backup is read-only")
		}
		if err := bio.CheckFormatWrite(cfg.FormatAccess); err != nil {
			return nil, bound.BoundEntity, err
		}
		h, err = store.OpenHome(bound.RootPath, true, s.opts.UserHome)
		if err != nil {
			return nil, bound.BoundEntity, err
		}
		cfgAfter, err := validate(h)
		if err != nil {
			h.Close()
			return nil, bound.BoundEntity, err
		}
		if err := bio.CheckFormatWrite(cfgAfter.FormatAccess); err != nil {
			h.Close()
			return nil, bound.BoundEntity, err
		}
		if bound.isPeer {
			liveEff, liveScope, pErr := s.livePeerCheck(bound.peerCallerPath, bound.peerCallerID, h, cfgAfter)
			if pErr != nil || liveEff == bio.PeerAccessNone {
				h.Close()
				return nil, bound.BoundEntity, routeError(bio.ErrPeerUnauthorized, "peer access is not authorized")
			}
			bound.PeerScope = liveScope
			if liveEff != bio.PeerAccessReadWrite {
				h.Close()
				return nil, bound.BoundEntity, routeError("E_PEER_READONLY", "peer is mounted read-only")
			}
		}
	}
	bound.FSType = h.Caps().FSType
	bound.LockMode = h.Caps().LockMode()
	return h, bound.BoundEntity, nil
}

// AssociateFederationTarget represents one visible vault selected for federated bio_associate (P2.7).
type AssociateFederationTarget struct {
	Handle string
	Quota  int // percentage share (e.g. 75, 25, or 100)
}

// AssociateFederationPlan holds the pre-resolved, zero-oracle visibility plan for federated bio_associate (P2.7).
type AssociateFederationPlan struct {
	Targets            []AssociateFederationTarget
	VisibleNotSearched []string // strictly visible, non-hidden entities not in Targets
}

var safeFedNameRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)

// FormatNotSearchedFederation renders the constant P2.7/C6 federation disclosure line.
// The trailing sentence is constant on every federated response so hidden vaults never leak.
func FormatNotSearchedFederation(visibleUnsearched []string) string {
	if len(visibleUnsearched) == 0 {
		return "NOT SEARCHED: none listed; unlisted vaults are never reported."
	}
	clean := make([]string, 0, len(visibleUnsearched))
	for _, name := range visibleUnsearched {
		if safeFedNameRe.MatchString(name) {
			clean = append(clean, name)
		} else {
			clean = append(clean, strconv.QuoteToASCII(name))
		}
	}
	slices.Sort(clean)
	clean = slices.Compact(clean)
	return "NOT SEARCHED: " + strings.Join(clean, ", ") + "; unlisted vaults are never reported."
}

// isEntryHiddenForImplicit checks visibility BEFORE opening any index, allocating quota,
// or computing statistics (P2.7). Sensitive vaults and unreadable visibility files are
// treated as hidden unless explicitly named. When callerTenant is non-empty, vaults
// belonging to a different tenant are also excluded from implicit inclusion and disclosure.
func (s *Session) isEntryHiddenForImplicit(ent binding, callerTenant string) bool {
	if ent.Hidden || ent.RootPath == "" {
		return true
	}
	h, err := store.OpenHome(ent.RootPath, false, s.opts.UserHome)
	if err != nil {
		return true
	}
	defer h.Close()
	if bio.IsHidden(h) {
		return true
	}
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return true
	}
	if cfg.Hidden {
		return true
	}
	if callerTenant != "" {
		// Fail closed: an unverifiable tenant must not be disclosed or joined implicitly.
		if err := bio.HydrateConfigChecked(h, &cfg); err != nil || (cfg.Tenant != "" && cfg.Tenant != callerTenant) {
			return true
		}
	}
	return false
}

// ResolveAssociateFederation resolves visibility and budget quotas for federated bio_associate
// BEFORE opening any index, allocating quota, or computing statistics (P2.7).
func (s *Session) ResolveAssociateFederation(ctx context.Context, entity string) (AssociateFederationPlan, error) {
	return s.ResolveAssociateFederationWithTenant(ctx, entity, "")
}

// ResolveAssociateFederationWithTenant enforces callerTenant isolation on implicit @host
// inclusion and NOT SEARCHED disclosure in addition to hidden-vault visibility rules.
func (s *Session) ResolveAssociateFederationWithTenant(ctx context.Context, entity, callerTenant string) (AssociateFederationPlan, error) {
	plan := AssociateFederationPlan{}
	sel := strings.TrimSpace(entity)

	searchedRoots := map[string]bool{}
	searchedEIDs := map[string]bool{}
	searchedHandles := map[string]bool{}

	markSearched := func(ent binding) {
		if ent.RootPath != "" {
			searchedRoots[store.CanonicalPath(ent.RootPath)] = true
		}
		if ent.EntityID != "" {
			searchedEIDs[ent.EntityID] = true
		}
		searchedHandles[ent.Handle] = true
	}

	if sel == "" && s.explicit != "" {
		sel = s.explicit
	}
	if sel == "" {
		// Default scope: @here + visible non-identical @host (75% / 25%).
		hereIdx, hasHere := s.handles["@here"]
		hostIdx, hasHost := s.handles["@host"]

		var hereEnt, hostEnt binding
		if hasHere {
			hereEnt = s.entries[hereIdx]
		}
		hostVisible := false
		if hasHost {
			hostEnt = s.entries[hostIdx]
			sameAsHere := hasHere && ((hereEnt.EntityID != "" && hereEnt.EntityID == hostEnt.EntityID) ||
				(hereEnt.RootPath != "" && hostEnt.RootPath != "" && store.SamePath(hereEnt.RootPath, hostEnt.RootPath)))
			// Implicit @host inclusion does NOT count as naming it: check hidden/unreadable/cross-tenant first.
			if !sameAsHere && !s.isEntryHiddenForImplicit(hostEnt, callerTenant) {
				hostVisible = true
			}
		}

		if hasHere && hostVisible {
			plan.Targets = []AssociateFederationTarget{
				{Handle: "@here", Quota: 75},
				{Handle: "@host", Quota: 25},
			}
			markSearched(hereEnt)
			markSearched(hostEnt)
		} else if hasHere {
			plan.Targets = []AssociateFederationTarget{
				{Handle: "@here", Quota: 100},
			}
			markSearched(hereEnt)
		} else if hostVisible {
			plan.Targets = []AssociateFederationTarget{
				{Handle: "@host", Quota: 100},
			}
			markSearched(hostEnt)
		} else {
			return plan, routeError(bio.ErrEntityNotFound, "no visible entity bound for default associate scope")
		}
	} else if sel == "@peers" {
		peers, _, err := s.ResolvePeersGroupCtx(ctx, s.opts.DeferHydrate)
		if err != nil {
			return plan, err
		}
		if len(peers) == 0 {
			return plan, routeError(bio.ErrEntityNotFound, "no authorized peers available")
		}
		share := max(1, 100/len(peers))
		for i, p := range peers {
			q := share
			if i == 0 {
				q = 100 - share*(len(peers)-1)
			}
			plan.Targets = append(plan.Targets, AssociateFederationTarget{Handle: p.Handle, Quota: q})
			searchedHandles[p.Handle] = true
			if p.RootPath != "" {
				searchedRoots[store.CanonicalPath(p.RootPath)] = true
			}
			if p.EntityID != "" {
				searchedEIDs[p.EntityID] = true
			}
		}
	} else {
		// Comma-separated explicit entity list (e.g. "@here,alpha").
		parts := strings.Split(sel, ",")
		var handles []string
		for _, p := range parts {
			h := strings.TrimSpace(p)
			if h != "" && !slices.Contains(handles, h) {
				handles = append(handles, h)
			}
		}
		if len(handles) == 0 {
			return plan, routeError(bio.ErrEntityNotFound, "no entities specified")
		}
		share := max(1, 100/len(handles))
		for i, hName := range handles {
			q := share
			if i == 0 {
				q = 100 - share*(len(handles)-1)
			}
			plan.Targets = append(plan.Targets, AssociateFederationTarget{Handle: hName, Quota: q})
			searchedHandles[hName] = true
			if idx, ok := s.handles[hName]; ok {
				markSearched(s.entries[idx])
			}
		}
	}

	// Collect strictly visible, non-hidden unsearched entities in session for NOT SEARCHED line.
	// Hidden vaults (including hidden @host) are NEVER listed or counted (P2.7 / C6).
	for _, ent := range s.entries {
		if searchedHandles[ent.Handle] {
			continue
		}
		if ent.EntityID != "" && searchedEIDs[ent.EntityID] {
			continue
		}
		if ent.RootPath != "" && searchedRoots[store.CanonicalPath(ent.RootPath)] {
			continue
		}
		if s.isEntryHiddenForImplicit(ent, callerTenant) {
			continue
		}
		plan.VisibleNotSearched = append(plan.VisibleNotSearched, ent.Handle)
	}
	slices.Sort(plan.VisibleNotSearched)
	plan.VisibleNotSearched = slices.Compact(plan.VisibleNotSearched)
	return plan, nil
}
