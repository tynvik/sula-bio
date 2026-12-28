package capture

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

// AttributionThreshold is the minimum score θ required for attrib@1 projection.
const AttributionThreshold = 50

// CandidateEntity represents a discovered Sula Bio entity eligible for attribution.
type CandidateEntity struct {
	EntityID     string
	DisplayName  string
	EntityKind   string
	LedgerPath   string // <entity_root>/.sula-bio
	EntityRoot   string // canonicalized <entity_root>
	GitCommonDir string // canonicalized <git-common-dir>, if inside a Git repo
	Tenant       string // active entity.tenant state value (may be "")
	IsHost       bool
	Writable     bool
	Hidden       bool
	PrivatePath  string
}

// AttributionMatch captures one candidate entity's score and evidence for a turn.
type AttributionMatch struct {
	Entity      CandidateEntity
	Score       int
	Signals     []string
	LinkRefs    []string
	SpatialHit  bool
	EnvRejected bool
}

// AttributionDecision is the deterministic per-turn outcome of sula-bio/attrib@1.
type AttributionDecision struct {
	Rule             string
	Matched          []AttributionMatch
	NearMiss         []AttributionMatch
	Status           string // projected | ownerless | unowned | unresolved | unattributed_tenant_conflict
	Ambiguous        bool
	ExplicitNullLink bool
	PresumedNullLink bool
	UnownedGitHash   string
	TenantConflict   bool
	ConflictTenants  []string
	RejectedEnvEID   string
	Evidence         map[string]any
}

// DiscoverOptions controls how attrib@1 discovers candidate entities.
type DiscoverOptions struct {
	UserHome       string
	UserConfig     string
	HostConfigDir  string
	HostDataDir    string
	ExtraLedgers   []string // explicit ledger dirs (.sula-bio) from active session/CLI
	ExtraWorkspace []string // explicit workspace dirs to inspect
	// LazyRegistry defers opening/hydrating registry.json and links.json target
	// ledgers until a turn's spatial paths, host-link anchor/hash, env_entity,
	// witness proof, or redacted workspace actually references them (used by
	// read-only near-field probing to avoid loading dozens of unrelated ledgers
	// on every describe call).
	LazyRegistry bool
}

type lazyRegEntry struct {
	ledgerPath     string
	entityRoot     string
	anchorPath     string
	anchorHash     string
	entityID       string
	verifyTargetID string
	isHostTarget   bool
	loaded         bool
}

type cachedCandidateLoad struct {
	cand CandidateEntity
	ok   bool
}

type discoverResult struct {
	linkedEID string
	linkPath  string
	linkDir   string
}

// EntityCatalog holds discovered entities indexed for fast per-turn attribution.
type EntityCatalog struct {
	ByID            map[string]CandidateEntity
	List            []CandidateEntity
	HostEntity      *CandidateEntity
	HostLinks       []route.HostLink
	HostLinksDigest string
	WitnessIdx      *WitnessIndex
	Fingerprint     string
	opts            DiscoverOptions
	discoverCache   map[string]discoverResult
	loadedByPath    map[string]cachedCandidateLoad
	lazyRegistry    []lazyRegEntry
	lazyCanonByRoot map[string]string
	lazyGitByRoot   map[string]string
}

// resolveLazyCanonRoot returns the cached canonical path for a deferred ledger's
// entityRoot, deduplicating CanonicalPath syscalls across multiple host links
// targeting the same ledger.
func (c *EntityCatalog) resolveLazyCanonRoot(entityRoot string) string {
	if entityRoot == "" {
		return ""
	}
	if c.lazyCanonByRoot == nil {
		c.lazyCanonByRoot = make(map[string]string, 16)
	}
	if canon, ok := c.lazyCanonByRoot[entityRoot]; ok {
		return canon
	}
	canon := store.CanonicalPath(entityRoot)
	c.lazyCanonByRoot[entityRoot] = canon
	return canon
}

// resolveLazyGitHash returns the cached canonical git common dir hash for a
// deferred ledger's entityRoot (pure filesystem, no ledger open), deduplicated
// per root and only invoked when the turn itself references a Git repository.
func (c *EntityCatalog) resolveLazyGitHash(entityRoot string) string {
	if entityRoot == "" {
		return ""
	}
	if c.lazyGitByRoot == nil {
		c.lazyGitByRoot = make(map[string]string, 16)
	}
	if gh, ok := c.lazyGitByRoot[entityRoot]; ok {
		return gh
	}
	gh := ""
	if gs := store.InspectGitWorktreeState(entityRoot); gs.IsGit && gs.GitCommonDir != "" {
		gh = pathMatchHash(store.CanonicalPath(gs.GitCommonDir))
	}
	c.lazyGitByRoot[entityRoot] = gh
	return gh
}

// DiscoverEntities builds an EntityCatalog from registry.json, host links.json,
// witness.idx.json/witness.jsonl (read-only), active workspaces, explicit session
// ledgers, and @host without mutating any ledger or file.
func DiscoverEntities(opts DiscoverOptions) *EntityCatalog {
	explicitIsolation := opts.HostConfigDir != "" || opts.UserHome != ""
	if opts.UserHome == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			opts.UserHome = uh
		}
	}
	if opts.HostConfigDir == "" {
		opts.HostConfigDir = store.DefaultConfigDir(opts.UserHome)
	}
	if opts.UserConfig == "" && !explicitIsolation {
		if uc, err := os.UserConfigDir(); err == nil {
			opts.UserConfig = uc
		}
	}

	cat := &EntityCatalog{
		ByID: make(map[string]CandidateEntity),
		opts: opts,
	}

	// 1. Explicit ledger paths (e.g., from CLI/session).
	for _, lp := range opts.ExtraLedgers {
		cat.addLedgerPath(lp, false)
	}

	// 2. Explicit workspace roots (discover embedded .sula-bio or .sula-bio-link).
	for _, ws := range opts.ExtraWorkspace {
		cat.discoverFromPath(ws)
	}

	// 3. Registered entities from registry.json (both HostConfigDir and UserConfig/sula-bio).
	regDirCandidates := []string{opts.HostConfigDir}
	if opts.UserConfig != "" {
		regDirCandidates = append(regDirCandidates, filepath.Join(opts.UserConfig, "sula-bio"))
	}
	regDirs := dedupeStrings(regDirCandidates)
	for _, dir := range regDirs {
		if dir == "" {
			continue
		}
		raw, err := store.ReadRegular(filepath.Join(dir, "registry.json"))
		if err != nil {
			continue
		}
		var regs map[string]route.Registration
		if json.Unmarshal(raw, &regs) != nil {
			continue
		}
		for _, r := range regs {
			if r.Path != "" {
				if opts.LazyRegistry {
					cat.lazyRegistry = append(cat.lazyRegistry, lazyRegEntry{
						ledgerPath: r.Path,
						entityRoot: store.LexicalPath(filepath.Dir(r.Path)),
						entityID:   r.EntityID,
					})
				} else {
					cat.addLedgerPath(r.Path, false)
				}
			}
		}
	}

	// 4. Host ledger (~/.sula-bio), tracked separately as HostEntity so $HOME
	// does not accidentally swallow project subdirectories.
	if opts.UserHome != "" {
		hostLedger := filepath.Join(opts.UserHome, ".sula-bio")
		if cand, ok := cat.loadCandidateCached(hostLedger, true); ok {
			cp := cand
			cat.HostEntity = &cp
			if _, exists := cat.ByID[cand.EntityID]; !exists {
				cat.ByID[cand.EntityID] = cand
			}
		}
	}

	// 5. Host links ($SULA_BIO_CONFIG/links.json, strictly read-only with in-memory presumed defaults).
	if hlStore, hlDigest, err := route.ReadHostLinks(opts.HostConfigDir, opts.UserHome); err == nil {
		cat.HostLinks = hlStore.Links
		cat.HostLinksDigest = hlDigest
		for _, hl := range hlStore.Links {
			if hl.To == nil || hl.Home == "" {
				continue
			}
			isHostTarget := *hl.To == "@host"
			if opts.LazyRegistry {
				targetID := ""
				if !isHostTarget {
					targetID = *hl.To
				}
				cat.lazyRegistry = append(cat.lazyRegistry, lazyRegEntry{
					ledgerPath:     hl.Home,
					entityRoot:     store.LexicalPath(filepath.Dir(hl.Home)),
					anchorPath:     store.LexicalPath(hl.At),
					anchorHash:     hl.Hash,
					entityID:       targetID,
					verifyTargetID: *hl.To,
					isHostTarget:   isHostTarget,
				})
				continue
			}
			if cand, ok := cat.loadCandidateCached(hl.Home, isHostTarget); ok {
				if isHostTarget || cand.EntityID == *hl.To {
					cat.addCandidate(cand)
				}
			}
		}
	}

	// 6. Temporal Witness index (strictly read-only overlay of witness.idx.json + witness.jsonl).
	if sp, err := ResolveSpoolPaths(opts.HostDataDir, opts.UserHome); err == nil {
		cat.WitnessIdx = LoadWitnessIndexReadOnly(sp, time.Now().UTC())
	}

	cat.rebuildListAndFingerprint()
	return cat
}

func (c *EntityCatalog) addCandidate(cand CandidateEntity) (CandidateEntity, bool) {
	if existing, exists := c.ByID[cand.EntityID]; exists {
		// Prefer non-worktree / primary path if one has an empty GitCommonDir.
		if existing.GitCommonDir == "" && cand.GitCommonDir != "" {
			c.ByID[cand.EntityID] = cand
		}
		return c.ByID[cand.EntityID], true
	}
	c.ByID[cand.EntityID] = cand
	return cand, true
}

func (c *EntityCatalog) addLedgerPath(ledgerPath string, isHost bool) (CandidateEntity, bool) {
	cand, ok := c.loadCandidateCached(ledgerPath, isHost)
	if !ok {
		return CandidateEntity{}, false
	}
	return c.addCandidate(cand)
}

func (c *EntityCatalog) loadCandidateCached(ledgerPath string, isHostHint bool) (CandidateEntity, bool) {
	trimmed := strings.TrimSpace(ledgerPath)
	if trimmed == "" {
		return CandidateEntity{}, false
	}
	absLedger, err := filepath.Abs(trimmed)
	if err != nil {
		return CandidateEntity{}, false
	}
	cleanKey := filepath.Clean(absLedger)
	if isHostHint {
		cleanKey = "host|" + cleanKey
	}
	if c.loadedByPath != nil {
		if hit, exists := c.loadedByPath[cleanKey]; exists {
			return hit.cand, hit.ok
		}
	}
	cand, ok := c.loadCandidate(absLedger, isHostHint)
	if c.loadedByPath == nil {
		c.loadedByPath = make(map[string]cachedCandidateLoad, 16)
	}
	c.loadedByPath[cleanKey] = cachedCandidateLoad{cand: cand, ok: ok}
	return cand, ok
}

func (c *EntityCatalog) loadCandidate(ledgerPath string, isHostHint bool) (CandidateEntity, bool) {
	if strings.TrimSpace(ledgerPath) == "" {
		return CandidateEntity{}, false
	}
	absLedger, err := filepath.Abs(ledgerPath)
	if err != nil {
		return CandidateEntity{}, false
	}
	absLedger = filepath.Clean(absLedger)
	h, err := store.OpenHomeWithOptions(absLedger, store.OpenHomeOptions{
		ForWrite:      false,
		UserHome:      c.opts.UserHome,
		HostConfigDir: c.opts.HostConfigDir,
		HostDataDir:   c.opts.HostDataDir,
	})
	if err != nil {
		return CandidateEntity{}, false
	}
	defer h.Close()

	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return CandidateEntity{}, false
	}
	// Hydrate mutable entity.* state attributes (including entity.tenant for
	// SPEC-1.0 §7.4 cross-tenant isolation) strictly read-only, reusing the
	// in-process hydration cache populated by bind/describe when available.
	bio.HydrateConfig(h, &cfg)

	entityRoot := h.EntityRoot()
	canonRoot := store.CanonicalPath(entityRoot)
	isHost := isHostHint || cfg.EntityKind == "machine" || cfg.EntityKind == "server" || cfg.AttachedTo.Type == "proxy"
	if c.opts.UserHome != "" && store.SamePath(canonRoot, store.CanonicalPath(c.opts.UserHome)) {
		isHost = true
	}

	gs := h.GitState()
	gcd := ""
	if gs.IsGit && gs.GitCommonDir != "" {
		gcd = store.CanonicalPath(gs.GitCommonDir)
	}

	return CandidateEntity{
		EntityID:     cfg.EntityID,
		DisplayName:  cfg.DisplayName,
		EntityKind:   cfg.EntityKind,
		LedgerPath:   h.Path(),
		EntityRoot:   canonRoot,
		GitCommonDir: gcd,
		Tenant:       strings.TrimSpace(cfg.Tenant),
		IsHost:       isHost,
		Writable:     cfg.FormatAccess.CanWrite() && cfg.RoleKind != "backup_readonly" && !cfg.IdentityCopied && !h.Caps().ReadOnly,
		Hidden:       cfg.Hidden,
		PrivatePath:  h.PrivatePath(),
	}, true
}

// isExplicitlyAllowedForFS reports purely lexically (zero syscalls) whether
// lexPath falls under an explicitly registered/configured non-host entity root
// (registry.json, --home, --root, @here, or ExtraLedgers/ExtraWorkspace).
// Unmapped macOS TCC subtrees and /Volumes/* external mounts return false so
// background attribution never triggers blocking kernel __open syscalls on them.
func (c *EntityCatalog) isExplicitlyAllowedForFS(lexPath string) bool {
	if c == nil || lexPath == "" {
		return false
	}
	for _, ent := range c.List {
		if ent.IsHost || ent.EntityRoot == "" {
			continue
		}
		if store.LexicalPathHasPrefix(ent.EntityRoot, lexPath) {
			return true
		}
	}
	for _, entry := range c.lazyRegistry {
		if entry.isHostTarget {
			continue
		}
		if entry.entityRoot != "" && store.LexicalPathHasPrefix(entry.entityRoot, lexPath) {
			return true
		}
		if entry.anchorPath != "" && store.LexicalPathHasPrefix(entry.anchorPath, lexPath) {
			return true
		}
	}
	for _, ws := range c.opts.ExtraWorkspace {
		if ws != "" && store.LexicalPathHasPrefix(ws, lexPath) {
			return true
		}
	}
	return false
}

func (c *EntityCatalog) canProbeFSPath(lexPath string) bool {
	if lexPath == "" {
		return false
	}
	if store.IsDarwinRestrictedOrExternalPath(lexPath, c.opts.UserHome) {
		return c.isExplicitlyAllowedForFS(lexPath)
	}
	return true
}

// discoverFromPath dynamically discovers an entity attached to p (walking up to
// the deepest existing ancestor directory when p or intermediate dirs were deleted,
// stopping at $HOME, /, or mount boundary) via embedded .sula-bio/, .sula-bio-link,
// or Git common-dir main repo.
func (c *EntityCatalog) discoverFromPath(p string) (linkedEID string, linkPath string, linkDir string) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", "", ""
	}
	if !c.canProbeFSPath(p) {
		return "", "", ""
	}
	cleanP := filepath.Clean(p)
	if c.discoverCache != nil {
		if res, ok := c.discoverCache[cleanP]; ok {
			return res.linkedEID, res.linkPath, res.linkDir
		}
	}
	defer func() {
		if c.discoverCache == nil {
			c.discoverCache = make(map[string]discoverResult, 32)
		}
		c.discoverCache[cleanP] = discoverResult{linkedEID: linkedEID, linkPath: linkPath, linkDir: linkDir}
	}()

	dir, _ := store.DeepestExistingDir(p, c.opts.UserHome)
	if dir == "" {
		return "", "", ""
	}

	canonHome := ""
	if c.opts.UserHome != "" {
		canonHome = store.CanonicalPath(c.opts.UserHome)
	}
	var baseDev uint64
	hasBaseDev := false
	if st, err := os.Stat(dir); err == nil {
		baseDev, hasBaseDev = store.FileDev(st)
	}

	// 1. Walk up looking for embedded .sula-bio/ (stopping at $HOME / mount boundary).
	cur := filepath.Clean(dir)
	for depth := 0; depth < 12; depth++ {
		if canonHome != "" && store.SamePath(store.CanonicalPath(cur), canonHome) {
			break
		}
		if st, err := os.Stat(cur); err == nil {
			if d, ok := store.FileDev(st); hasBaseDev && ok && d != baseDev {
				break
			}
		}
		candidateLedger := filepath.Join(cur, ".sula-bio")
		if st, err := os.Lstat(candidateLedger); err == nil && st.IsDir() {
			if _, ok := c.addLedgerPath(candidateLedger, false); ok {
				c.rebuildListAndFingerprint()
				break
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}

	// 2. Check .sula-bio-link binding for this path.
	if ld, lp, found := route.FindWorkspaceLink(dir, c.opts.UserHome); found {
		if link, _, err := route.VerifyWorkspaceLink(ld, c.opts.UserHome); err == nil {
			if _, ok := c.addLedgerPath(link.Home, false); ok {
				c.rebuildListAndFingerprint()
			}
			linkedEID = link.EntityID
			linkPath = lp
			linkDir = store.CanonicalPath(ld)
		}
	}

	// 3. Check Git worktree common-dir -> main repo checkout (.sula-bio in parent of .git).
	gs := store.InspectGitWorktreeState(dir)
	if gs.IsGit && gs.GitCommonDir != "" {
		canonCommon := store.CanonicalPath(gs.GitCommonDir)
		if filepath.Base(canonCommon) == ".git" {
			mainRepo := filepath.Dir(canonCommon)
			mainLedger := filepath.Join(mainRepo, ".sula-bio")
			if st, err := os.Lstat(mainLedger); err == nil && st.IsDir() {
				if _, ok := c.addLedgerPath(mainLedger, false); ok {
					c.rebuildListAndFingerprint()
				}
			}
		}
	}
	return linkedEID, linkPath, linkDir
}

func (c *EntityCatalog) rebuildListAndFingerprint() {
	list := make([]CandidateEntity, 0, len(c.ByID))
	for _, e := range c.ByID {
		list = append(list, e)
	}
	slices.SortFunc(list, func(a, b CandidateEntity) int {
		return strings.Compare(a.EntityID, b.EntityID)
	})
	c.List = list

	h := sha256.New()
	_, _ = h.Write([]byte(AttribRuleVersion + "\n"))
	for _, e := range list {
		_, _ = fmt.Fprintf(h, "%s|%s|%s|%s|%t\n", e.EntityID, e.EntityRoot, e.GitCommonDir, e.Tenant, e.IsHost)
	}
	c.Fingerprint = hex.EncodeToString(h.Sum(nil))[:24]
}

// materializeLazyRegistryForTurn loads only the deferred registry.json and
// links.json target ledgers whose root prefix, link anchor/hash, linked entity
// ID, or env_entity can participate in scoring this turn (or all remaining
// entries when needAll is true for redacted/deleted/witness paths). Ledgers that
// share a git common dir with any turn path (sibling worktree or repo subdirectory)
// are matched through turnGitHashes; missing one would hide a tenant conflict.
func (c *EntityCatalog) materializeLazyRegistryForTurn(
	resolvedCWD string,
	resolvedWS, resolvedTouched []string,
	linkedByEID map[string][]string,
	ambiguousEIDs map[string]bool,
	cwdAncHashes, wsAncHashes, ptAncHashes []string,
	turnGitHashes map[string]bool,
	envEntity string,
	needAll bool,
) {
	if len(c.lazyRegistry) == 0 {
		return
	}
	var ancSet map[string]bool
	if !needAll && (len(cwdAncHashes) > 0 || len(wsAncHashes) > 0 || len(ptAncHashes) > 0) {
		ancSet = make(map[string]bool, len(cwdAncHashes)+len(wsAncHashes)+len(ptAncHashes))
		for _, h := range cwdAncHashes {
			ancSet[h] = true
		}
		for _, h := range wsAncHashes {
			ancSet[h] = true
		}
		for _, h := range ptAncHashes {
			ancSet[h] = true
		}
	}
	matchesPath := func(root string) bool {
		if root == "" {
			return false
		}
		if resolvedCWD != "" && (store.LexicalPathHasPrefix(root, resolvedCWD) || store.LexicalPathHasPrefix(resolvedCWD, root)) {
			return true
		}
		for _, wp := range resolvedWS {
			if store.LexicalPathHasPrefix(root, wp) || store.LexicalPathHasPrefix(wp, root) {
				return true
			}
		}
		for _, tp := range resolvedTouched {
			if store.LexicalPathHasPrefix(root, tp) || store.LexicalPathHasPrefix(tp, root) {
				return true
			}
		}
		return false
	}

	added := false
	remaining := 0
	for i := range c.lazyRegistry {
		entry := &c.lazyRegistry[i]
		if entry.loaded {
			continue
		}
		match := needAll
		if !match && entry.entityID != "" {
			if len(linkedByEID[entry.entityID]) > 0 || ambiguousEIDs[entry.entityID] || (envEntity != "" && entry.entityID == envEntity) {
				match = true
			}
		}
		if !match && entry.anchorHash != "" && ancSet[entry.anchorHash] {
			match = true
		}
		if !match && (matchesPath(entry.anchorPath) || matchesPath(entry.entityRoot)) {
			match = true
		}
		if !match && !entry.isHostTarget && entry.entityRoot != "" {
			if len(turnGitHashes) > 0 {
				if gh := c.resolveLazyGitHash(entry.entityRoot); gh != "" && turnGitHashes[gh] {
					match = true
				}
			}
			if !match && matchesPath(c.resolveLazyCanonRoot(entry.entityRoot)) {
				match = true
			}
		}
		if match {
			entry.loaded = true
			if entry.verifyTargetID != "" {
				if cand, ok := c.loadCandidateCached(entry.ledgerPath, entry.isHostTarget); ok {
					if entry.isHostTarget || cand.EntityID == entry.verifyTargetID {
						c.addCandidate(cand)
						added = true
					}
				}
			} else if _, ok := c.addLedgerPath(entry.ledgerPath, false); ok {
				added = true
			}
		} else {
			remaining++
		}
	}
	if remaining == 0 {
		c.lazyRegistry = nil
	}
	if added {
		c.rebuildListAndFingerprint()
	}
}

// ScoreTurn evaluates a single TurnV1 against all discovered entities per
// SPEC-1.0 §7.4 (sula-bio/attrib@1) with v1.1.4 P1–P3 temporal witness & links.
func (c *EntityCatalog) ScoreTurn(t TurnV1) AttributionDecision {
	return c.ScoreTurnWithProof(t, nil)
}

// ScoreTurnWithProof evaluates a single TurnV1 using both sanitized turn paths
// and optional non-reversible SpoolPathProof hashes computed from raw paths
// before S0-2 per-segment redaction.
func (c *EntityCatalog) ScoreTurnWithProof(t TurnV1, proof *SpoolPathProof) AttributionDecision {
	return c.ScoreTurnWithContext(t, proof, time.Time{}, time.Now().UTC())
}

func extractTurnBranch(t TurnV1) string {
	if len(t.Extra) == 0 {
		return ""
	}
	for _, k := range []string{"gitBranch", "git_branch", "branch"} {
		if s, ok := t.Extra[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func parseTurnUnix(t TurnV1, spooledAt time.Time) int64 {
	if ts := strings.TrimSpace(t.TS); ts != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			return parsed.UTC().Unix()
		}
		if parsed, err := time.Parse(time.RFC3339, ts); err == nil {
			return parsed.UTC().Unix()
		}
	}
	if !spooledAt.IsZero() {
		return spooledAt.UTC().Unix()
	}
	return 0
}

type linkMatchOutcome struct {
	TargetEID    string // entity_id (resolved for @host too); "" for ∅
	LinkRef      string
	IsNull       bool
	ExplicitNull bool
	PresumedNull bool
	Ambiguous    bool
	ConflictEIDs []string
}

func (c *EntityCatalog) resolveBestLink(ancHashes []string, inTreeEID, inTreePath, inTreeDir string) (linkMatchOutcome, bool) {
	const infDepth = 1 << 20
	inTreeDepth := infDepth
	if inTreeEID != "" {
		inTreeDepth = 0
		if inTreeDir != "" {
			dirHash := pathMatchHash(inTreeDir)
			if idx := slices.Index(ancHashes, dirHash); idx >= 0 {
				inTreeDepth = idx
			}
		}
	}

	hostDepth := infDepth
	var bestHost *route.HostLink
	if len(ancHashes) > 0 && len(c.HostLinks) > 0 {
		for i := range c.HostLinks {
			hl := &c.HostLinks[i]
			if hl.Hash == "" {
				continue
			}
			d := infDepth
			if hl.Scope == route.LinkScopeExact {
				if ancHashes[0] == hl.Hash {
					d = 0
				}
			} else {
				if idx := slices.Index(ancHashes, hl.Hash); idx >= 0 {
					d = idx
				}
			}
			if d < hostDepth || (d == hostDepth && bestHost != nil && hl.Scope == route.LinkScopeExact && bestHost.Scope != route.LinkScopeExact) {
				hostDepth = d
				bestHost = hl
			}
		}
	}

	if inTreeDepth == infDepth && bestHost == nil {
		return linkMatchOutcome{}, false
	}

	hostTargetEID := func(hl *route.HostLink) string {
		if hl == nil || hl.To == nil {
			return ""
		}
		if *hl.To == "@host" {
			if c.HostEntity != nil {
				return c.HostEntity.EntityID
			}
			return ""
		}
		return *hl.To
	}

	// Same-anchor conflict between in-tree .sula-bio-link and host links.json.
	if inTreeDepth == hostDepth && bestHost != nil {
		ht := hostTargetEID(bestHost)
		if ht != inTreeEID {
			var conflicts []string
			if inTreeEID != "" {
				conflicts = append(conflicts, inTreeEID)
			}
			if ht != "" {
				conflicts = append(conflicts, ht)
			}
			return linkMatchOutcome{
				Ambiguous:    true,
				ConflictEIDs: dedupeStrings(conflicts),
			}, true
		}
	}

	if inTreeDepth < hostDepth {
		return linkMatchOutcome{
			TargetEID: inTreeEID,
			LinkRef:   inTreePath,
		}, true
	}

	// Host link wins (or agrees with in-tree at same depth).
	if bestHost.To == nil {
		return linkMatchOutcome{
			IsNull:       true,
			ExplicitNull: !bestHost.Presumed,
			PresumedNull: bestHost.Presumed,
			LinkRef:      "host-link:" + bestHost.At,
		}, true
	}
	return linkMatchOutcome{
		TargetEID: hostTargetEID(bestHost),
		LinkRef:   "host-link:" + bestHost.At,
	}, true
}

// ScoreTurnWithContext evaluates a single TurnV1 using sanitized turn paths,
// non-reversible SpoolPathProof hashes, temporal Witness intervals, and unified
// Link routing (.sula-bio-link + $SULA_BIO_CONFIG/links.json).
func (c *EntityCatalog) ScoreTurnWithContext(t TurnV1, proof *SpoolPathProof, spooledAt, now time.Time) AttributionDecision {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUnix := now.Unix()
	turnTS := parseTurnUnix(t, spooledAt)
	turnBranch := extractTurnBranch(t)

	// Resolve all spatial evidence paths from the turn, guarding macOS TCC and
	// unmounted /Volumes/* paths purely lexically BEFORE any syscall (EvalSymlinks/Stat/Open).
	resolveTurnPath := func(raw string) (resolved string, allowFS bool) {
		lex := resolveWorkspacePathLexical(raw)
		if lex == "" {
			return "", false
		}
		if !c.canProbeFSPath(lex) {
			return lex, false
		}
		return store.CanonicalPath(lex), true
	}
	ancHashesFor := func(p string, allowFS bool) []string {
		if p == "" {
			return nil
		}
		if !allowFS {
			return store.LexicalAncestorPathHashes(p, c.opts.UserHome)
		}
		return store.AncestorPathHashes(p, c.opts.UserHome)
	}

	var resolvedWS []string
	wsAllowFS := make(map[string]bool)
	for _, rawURI := range t.WorkspaceURIs {
		if p, ok := resolveTurnPath(rawURI); p != "" {
			resolvedWS = append(resolvedWS, p)
			wsAllowFS[p] = wsAllowFS[p] || ok
		}
	}
	resolvedWS = dedupeStrings(resolvedWS)

	resolvedCWD := ""
	cwdAllowFS := false
	if strings.TrimSpace(t.CWD) != "" {
		resolvedCWD, cwdAllowFS = resolveTurnPath(t.CWD)
	}

	var resolvedTouched []string
	touchedAllowFS := make(map[string]bool)
	for _, pt := range t.PathsTouched {
		pt = strings.TrimSpace(pt)
		if pt == "" {
			continue
		}
		var lex string
		if strings.HasPrefix(strings.ToLower(pt), "file://") {
			lex = resolveWorkspacePathLexical(pt)
		} else if filepath.IsAbs(pt) || store.HasWindowsDrivePrefix(pt) {
			lex = store.LexicalPath(pt)
		} else if resolvedCWD != "" {
			lex = store.LexicalPath(filepath.Join(resolvedCWD, filepath.FromSlash(pt)))
		}
		if lex == "" {
			continue
		}
		allowFS := c.canProbeFSPath(lex)
		p := lex
		if allowFS {
			p = store.CanonicalPath(lex)
		}
		if p != "" {
			resolvedTouched = append(resolvedTouched, p)
			touchedAllowFS[p] = touchedAllowFS[p] || allowFS
		}
	}
	resolvedTouched = dedupeStrings(resolvedTouched)

	// Helper to get ordered ancestor hashes for a path (preferring pre-redaction proof when available).
	cwdAncHashes := []string(nil)
	if proof != nil && len(proof.CWDHashes) > 0 {
		cwdAncHashes = proof.CWDHashes
	} else if resolvedCWD != "" {
		cwdAncHashes = ancHashesFor(resolvedCWD, cwdAllowFS)
	}

	// Dynamically discover entities, sibling worktrees, and unified link bindings
	// across ALL cwd, workspace_uris, and paths_touched!
	linkedByEID := make(map[string][]string)
	ambiguousEIDs := make(map[string]bool)
	explicitNullLink := false
	presumedNullLink := false
	linkAmbiguous := false

	applyLinkOutcome := func(out linkMatchOutcome, ok bool) {
		if !ok {
			return
		}
		if out.Ambiguous {
			linkAmbiguous = true
			for _, eid := range out.ConflictEIDs {
				ambiguousEIDs[eid] = true
			}
			return
		}
		if out.IsNull {
			if out.ExplicitNull {
				explicitNullLink = true
			} else if out.PresumedNull {
				presumedNullLink = true
			}
			return
		}
		if out.TargetEID != "" {
			linkedByEID[out.TargetEID] = dedupeStrings(append(linkedByEID[out.TargetEID], out.LinkRef))
		}
	}

	if resolvedCWD != "" {
		var eid, lp, ld string
		if cwdAllowFS {
			eid, lp, ld = c.discoverFromPath(resolvedCWD)
		}
		applyLinkOutcome(c.resolveBestLink(cwdAncHashes, eid, lp, ld))
	} else if len(cwdAncHashes) > 0 {
		applyLinkOutcome(c.resolveBestLink(cwdAncHashes, "", "", ""))
	}

	for _, wp := range resolvedWS {
		var eid, lp, ld string
		if wsAllowFS[wp] {
			eid, lp, ld = c.discoverFromPath(wp)
		}
		anc := ancHashesFor(wp, wsAllowFS[wp])
		applyLinkOutcome(c.resolveBestLink(anc, eid, lp, ld))
	}
	if len(resolvedWS) == 0 && proof != nil && len(proof.WorkspaceHashes) > 0 {
		applyLinkOutcome(c.resolveBestLink(proof.WorkspaceHashes, "", "", ""))
	}

	for _, tp := range resolvedTouched {
		var eid, lp, ld string
		if touchedAllowFS[tp] {
			eid, lp, ld = c.discoverFromPath(tp)
		}
		anc := ancHashesFor(tp, touchedAllowFS[tp])
		applyLinkOutcome(c.resolveBestLink(anc, eid, lp, ld))
	}
	if len(resolvedTouched) == 0 && proof != nil && len(proof.PathsTouchedHashes) > 0 {
		applyLinkOutcome(c.resolveBestLink(proof.PathsTouchedHashes, "", "", ""))
	}

	// Precompute GitCommonDir for each resolved path (pure filesystem, zero subprocesses),
	// distinguishing live path existence from surviving-ancestor-only inference (P1 safety guard)
	// and never issuing syscalls on macOS TCC / unmounted volume paths.
	type gitDirProbe struct {
		gcd                   string
		gitHash               string
		fromSurvivingAncestor bool
	}
	pathCommonDir := make(map[string]gitDirProbe)
	getCommonDir := func(p string) gitDirProbe {
		if p == "" {
			return gitDirProbe{}
		}
		if v, ok := pathCommonDir[p]; ok {
			return v
		}
		if !c.canProbeFSPath(p) {
			pathCommonDir[p] = gitDirProbe{}
			return gitDirProbe{}
		}
		existDir, exists := store.DeepestExistingDir(p, c.opts.UserHome)
		if existDir == "" {
			pathCommonDir[p] = gitDirProbe{}
			return gitDirProbe{}
		}
		gs := store.InspectGitWorktreeState(existDir)
		var res gitDirProbe
		if gs.IsGit && gs.GitCommonDir != "" {
			res.gcd = store.CanonicalPath(gs.GitCommonDir)
			res.gitHash = pathMatchHash(res.gcd)
			res.fromSurvivingAncestor = !exists
		}
		pathCommonDir[p] = res
		return res
	}

	// Precompute Witness proofs across CWD, WorkspaceURIs, and PathsTouched.
	liveCWDProbe := getCommonDir(resolvedCWD)
	liveCWDGitHash := ""
	if !liveCWDProbe.fromSurvivingAncestor && liveCWDProbe.gitHash != "" {
		liveCWDGitHash = liveCWDProbe.gitHash
	} else if proof != nil && proof.CWDGitCommonHash != "" {
		liveCWDGitHash = proof.CWDGitCommonHash
	}
	cwdWitness := WitnessProofResult{}
	if c.WitnessIdx != nil {
		cwdWitness = c.WitnessIdx.Prove(cwdAncHashes, turnTS, turnBranch, t.Client, t.ConversationID, liveCWDGitHash, nowUnix)
	}
	if cwdWitness.Contradicted {
		liveCWDGitHash = ""
	}

	wsAncHashes := []string(nil)
	if proof != nil && len(proof.WorkspaceHashes) > 0 {
		wsAncHashes = proof.WorkspaceHashes
	} else {
		for _, wp := range resolvedWS {
			wsAncHashes = append(wsAncHashes, ancHashesFor(wp, wsAllowFS[wp])...)
		}
		wsAncHashes = dedupeStrings(wsAncHashes)
	}
	wsWitness := WitnessProofResult{}
	if c.WitnessIdx != nil && len(wsAncHashes) > 0 {
		wsWitness = c.WitnessIdx.Prove(wsAncHashes, turnTS, turnBranch, t.Client, t.ConversationID, "", nowUnix)
	}

	ptAncHashes := []string(nil)
	if proof != nil && len(proof.PathsTouchedHashes) > 0 {
		ptAncHashes = proof.PathsTouchedHashes
	} else {
		for _, tp := range resolvedTouched {
			ptAncHashes = append(ptAncHashes, ancHashesFor(tp, touchedAllowFS[tp])...)
		}
		ptAncHashes = dedupeStrings(ptAncHashes)
	}
	ptWitness := WitnessProofResult{}
	if c.WitnessIdx != nil && len(ptAncHashes) > 0 {
		ptWitness = c.WitnessIdx.Prove(ptAncHashes, turnTS, turnBranch, t.Client, t.ConversationID, "", nowUnix)
	}

	witnessAmbiguous := cwdWitness.Ambiguous || wsWitness.Ambiguous || ptWitness.Ambiguous
	ambiguousGitHashes := make(map[string]bool)
	for _, gh := range cwdWitness.AmbiguousHashes {
		ambiguousGitHashes[gh] = true
	}
	for _, gh := range wsWitness.AmbiguousHashes {
		ambiguousGitHashes[gh] = true
	}
	for _, gh := range ptWitness.AmbiguousHashes {
		ambiguousGitHashes[gh] = true
	}

	hasRedactedWorkspace := strings.Contains(t.CWD, "[REDACTED:")
	if !hasRedactedWorkspace {
		for _, u := range t.WorkspaceURIs {
			if strings.Contains(u, "[REDACTED:") {
				hasRedactedWorkspace = true
				break
			}
		}
	}

	if len(c.lazyRegistry) > 0 {
		needAll := hasRedactedWorkspace ||
			liveCWDProbe.fromSurvivingAncestor ||
			cwdWitness.ProvenGitHash != "" ||
			wsWitness.ProvenGitHash != "" ||
			ptWitness.ProvenGitHash != "" ||
			(proof != nil && ((len(proof.CWDHashes) > 0 && resolvedCWD == "") ||
				(len(proof.WorkspaceHashes) > 0 && len(resolvedWS) == 0) ||
				(len(proof.PathsTouchedHashes) > 0 && len(resolvedTouched) == 0)))
		turnGitHashes := make(map[string]bool, 4)
		addGitHash := func(gh string) {
			if gh != "" {
				turnGitHashes[gh] = true
			}
		}
		addGitHash(liveCWDProbe.gitHash)
		for _, wp := range resolvedWS {
			addGitHash(getCommonDir(wp).gitHash)
		}
		for _, tp := range resolvedTouched {
			addGitHash(getCommonDir(tp).gitHash)
		}
		if proof != nil {
			addGitHash(proof.CWDGitCommonHash)
			for _, gh := range proof.WorkspaceGitCommonHashes {
				addGitHash(gh)
			}
			for _, gh := range proof.PathsTouchedGitCommonHashes {
				addGitHash(gh)
			}
		}
		for gh := range ambiguousGitHashes {
			addGitHash(gh)
		}
		c.materializeLazyRegistryForTurn(
			resolvedCWD, resolvedWS, resolvedTouched,
			linkedByEID, ambiguousEIDs,
			cwdAncHashes, wsAncHashes, ptAncHashes,
			turnGitHashes, t.EnvEntity, needAll,
		)
	}

	// Track known entity git hashes so we can detect UNOWNED{g}.
	knownGitHashes := make(map[string]bool, len(c.List))
	for _, ent := range c.List {
		if !ent.IsHost && ent.GitCommonDir != "" {
			if gh := pathMatchHash(ent.GitCommonDir); gh != "" {
				knownGitHashes[gh] = true
			}
		}
	}

	// Score each candidate entity independently.
	var matches []AttributionMatch
	var nearMisses []AttributionMatch
	rejectedEnvEID := ""

	liveLinksPresent := len(linkedByEID) > 0
	for _, ent := range c.List {
		entRootHash := pathMatchHash(ent.EntityRoot)
		entGitHash := ""
		if ent.GitCommonDir != "" {
			entGitHash = pathMatchHash(ent.GitCommonDir)
		}
		proofHasLink := !ent.IsHost && !liveLinksPresent && hasRedactedWorkspace && proof != nil && slices.Contains(proof.LinkedEntityIDs, ent.EntityID)

		// Never match @host by generic $HOME prefix (would swallow every project under $HOME).
		if ent.IsHost {
			links := linkedByEID[ent.EntityID]
			if len(links) > 0 || proofHasLink {
				m := AttributionMatch{
					Entity:     ent,
					Score:      65,
					Signals:    []string{"workspace_link"},
					LinkRefs:   links,
					SpatialHit: true,
				}
				if t.EnvEntity != "" && t.EnvEntity == ent.EntityID {
					m.Score += 20
					m.Signals = append(m.Signals, "env_entity_corroborated")
				}
				matches = append(matches, m)
			} else if ambiguousEIDs[ent.EntityID] {
				nearMisses = append(nearMisses, AttributionMatch{
					Entity:  ent,
					Score:   40,
					Signals: []string{"link_ambiguous"},
				})
			} else if t.EnvEntity != "" && t.EnvEntity == ent.EntityID {
				rejectedEnvEID = ent.EntityID
			}
			continue
		}

		score := 0
		var signals []string
		spatialHit := false
		ancestorNearMiss := false

		// 1. Evaluate CWD.
		cwdDirect := (resolvedCWD != "" && store.IsSameOrDescendant(ent.EntityRoot, resolvedCWD)) ||
			(proof != nil && entRootHash != "" && slices.Contains(proof.CWDHashes, entRootHash))
		cwdWitnessMatch := !cwdDirect && entGitHash != "" && cwdWitness.ProvenGitHash != "" && cwdWitness.ProvenGitHash == entGitHash
		cwdLiveWorktree := !cwdDirect && !cwdWitnessMatch && !cwdWitness.Ambiguous && entGitHash != "" && liveCWDGitHash != "" && liveCWDGitHash == entGitHash
		if cwdDirect {
			score += 70
			signals = append(signals, "cwd")
			spatialHit = true
		} else if cwdWitnessMatch {
			score += 70
			signals = append(signals, "cwd_witness_"+cwdWitness.Method)
			spatialHit = true
		} else if cwdLiveWorktree {
			score += 70
			signals = append(signals, "cwd_worktree")
			spatialHit = true
		} else if !cwdDirect && liveCWDProbe.fromSurvivingAncestor && entGitHash != "" && liveCWDProbe.gitHash == entGitHash {
			ancestorNearMiss = true
		}

		// 2. Evaluate ALL workspace_uris (roots out Anomaly B uris[0] truncation!).
		wsDirect := false
		wsWorktree := false
		wsWitnessMatch := entGitHash != "" && wsWitness.ProvenGitHash != "" && wsWitness.ProvenGitHash == entGitHash
		for _, wp := range resolvedWS {
			if store.IsSameOrDescendant(ent.EntityRoot, wp) {
				wsDirect = true
			} else if entGitHash != "" {
				pr := getCommonDir(wp)
				if pr.gitHash == entGitHash {
					if pr.fromSurvivingAncestor {
						ancestorNearMiss = true
					} else if !wsWitness.Ambiguous {
						wsWorktree = true
					}
				}
			}
		}
		if proof != nil {
			if entRootHash != "" && slices.Contains(proof.WorkspaceHashes, entRootHash) {
				wsDirect = true
			}
			if !wsWitness.Ambiguous && entGitHash != "" && slices.Contains(proof.WorkspaceGitCommonHashes, entGitHash) {
				wsWorktree = true
			}
		}
		if wsDirect {
			score += 60
			signals = append(signals, "workspace_uri")
			spatialHit = true
		} else if wsWitnessMatch {
			score += 60
			signals = append(signals, "workspace_uri_witness_"+wsWitness.Method)
			spatialHit = true
		} else if wsWorktree {
			score += 60
			signals = append(signals, "workspace_uri_worktree")
			spatialHit = true
		}

		// 3. Evaluate paths_touched.
		ptDirect := false
		ptWorktree := false
		ptWitnessMatch := entGitHash != "" && ptWitness.ProvenGitHash != "" && ptWitness.ProvenGitHash == entGitHash
		for _, tp := range resolvedTouched {
			if store.IsSameOrDescendant(ent.EntityRoot, tp) {
				ptDirect = true
			} else if entGitHash != "" {
				pr := getCommonDir(tp)
				if pr.gitHash == entGitHash {
					if pr.fromSurvivingAncestor {
						ancestorNearMiss = true
					} else if !ptWitness.Ambiguous {
						ptWorktree = true
					}
				}
			}
		}
		if proof != nil {
			if entRootHash != "" && slices.Contains(proof.PathsTouchedHashes, entRootHash) {
				ptDirect = true
			}
			if !ptWitness.Ambiguous && entGitHash != "" && slices.Contains(proof.PathsTouchedGitCommonHashes, entGitHash) {
				ptWorktree = true
			}
		}
		if ptDirect {
			score += 55
			signals = append(signals, "paths_touched")
			spatialHit = true
		} else if ptWitnessMatch {
			score += 55
			signals = append(signals, "paths_touched_witness_"+ptWitness.Method)
			spatialHit = true
		} else if ptWorktree {
			score += 55
			signals = append(signals, "paths_touched_worktree")
			spatialHit = true
		}

		// 4. Evaluate active unified Link bindings (.sula-bio-link + links.json).
		links := linkedByEID[ent.EntityID]
		if len(links) > 0 || proofHasLink {
			score += 65
			signals = append(signals, "workspace_link")
			spatialHit = true
		}

		// 5. Bounded-Evidence Rule for SULA_BIO_ENTITY (SPEC-1.0 §7.3):
		// Strictly corroborating evidence ONLY when spatialHit is already true.
		envRejected := false
		if t.EnvEntity != "" && t.EnvEntity == ent.EntityID {
			if spatialHit {
				score += 20
				signals = append(signals, "env_entity_corroborated")
			} else {
				envRejected = true
				rejectedEnvEID = ent.EntityID
			}
		}

		if score >= AttributionThreshold {
			matches = append(matches, AttributionMatch{
				Entity:      ent,
				Score:       score,
				Signals:     dedupeStrings(signals),
				LinkRefs:    links,
				SpatialHit:  spatialHit,
				EnvRejected: envRejected,
			})
		} else if ancestorNearMiss {
			nearMisses = append(nearMisses, AttributionMatch{
				Entity:  ent,
				Score:   40,
				Signals: []string{"ancestor_git_near_miss"},
			})
		} else if ambiguousEIDs[ent.EntityID] {
			nearMisses = append(nearMisses, AttributionMatch{
				Entity:  ent,
				Score:   40,
				Signals: []string{"link_ambiguous"},
			})
		} else if entGitHash != "" && ambiguousGitHashes[entGitHash] {
			nearMisses = append(nearMisses, AttributionMatch{
				Entity:  ent,
				Score:   40,
				Signals: []string{"witness_ambiguous"},
			})
		}
	}

	sortMatches := func(list []AttributionMatch) {
		slices.SortFunc(list, func(a, b AttributionMatch) int {
			if a.Score != b.Score {
				if a.Score > b.Score {
					return -1
				}
				return 1
			}
			return strings.Compare(a.Entity.EntityID, b.Entity.EntityID)
		})
	}
	sortMatches(matches)
	sortMatches(nearMisses)

	// Cross-Tenant Hard Block (SPEC-1.0 §7.4, E_TENANT_ISOLATION).
	tenantSet := make(map[string]bool)
	for _, m := range matches {
		if m.Entity.Tenant != "" {
			tenantSet[m.Entity.Tenant] = true
		}
	}
	var distinctTenants []string
	for ten := range tenantSet {
		distinctTenants = append(distinctTenants, ten)
	}
	slices.Sort(distinctTenants)
	tenantConflict := len(distinctTenants) >= 2

	// Determine unowned_git_hash if any proven or live git repo matches NO known entity.
	unownedGitHash := ""
	checkUnownedGit := func(gh string) {
		if unownedGitHash == "" && gh != "" && !knownGitHashes[gh] {
			unownedGitHash = gh
		}
	}
	checkUnownedGit(cwdWitness.ProvenGitHash)
	checkUnownedGit(liveCWDGitHash)
	checkUnownedGit(wsWitness.ProvenGitHash)
	checkUnownedGit(ptWitness.ProvenGitHash)
	if unownedGitHash == "" {
		for _, wp := range resolvedWS {
			if pr := getCommonDir(wp); !pr.fromSurvivingAncestor {
				checkUnownedGit(pr.gitHash)
			}
		}
	}

	// Deterministic Residue Classifier (v1.1.4 P3 §3.3):
	//   Gate 0: Cross-tenant conflict -> CONFLICT
	//   Matches >= 50 -> PROJECTED
	//   Otherwise:
	//     1. Explicit L = ∅ (presumed == false) -> OWNERLESS
	//     2. Any sub-threshold candidates C or Ambiguous -> UNRESOLVED{C}
	//     3. Presumed L = ∅ (presumed == true) AND no repo signal -> OWNERLESS
	//     4. Unowned Git repo (unowned_git_hash != "") -> UNOWNED{g}
	//     5. Otherwise -> UNRESOLVED{}
	status := SpoolStatusUnresolved
	switch {
	case tenantConflict:
		status = SpoolStatusUnattributedTenantConflict
	case len(matches) >= 1:
		status = SpoolStatusProjected
	case explicitNullLink:
		status = SpoolStatusOwnerless
	case len(nearMisses) > 0 || witnessAmbiguous || linkAmbiguous:
		status = SpoolStatusUnresolved
	case presumedNullLink && unownedGitHash == "":
		status = SpoolStatusOwnerless
	case unownedGitHash != "":
		status = SpoolStatusUnowned
	default:
		status = SpoolStatusUnresolved
	}

	var allLinks []string
	for _, ls := range linkedByEID {
		allLinks = append(allLinks, ls...)
	}
	evidence := map[string]any{
		"rule": AttribRuleVersion,
	}
	if t.CWD != "" {
		evidence["cwd"] = t.CWD
	}
	if len(t.WorkspaceURIs) > 0 {
		evidence["workspace_uris"] = toAnyStrSlice(t.WorkspaceURIs)
	}
	if len(t.PathsTouched) > 0 {
		evidence["paths_touched"] = toAnyStrSlice(t.PathsTouched)
	}
	if t.EnvEntity != "" {
		evidence["env_entity"] = t.EnvEntity
	}
	if len(allLinks) > 0 {
		evidence["link_refs"] = toAnyStrSlice(dedupeStrings(allLinks))
	}
	if rejectedEnvEID != "" {
		evidence["env_entity_rejected"] = rejectedEnvEID
	}
	if proof != nil {
		if rawProof, mErr := json.Marshal(proof); mErr == nil {
			var pm map[string]any
			if json.Unmarshal(rawProof, &pm) == nil && len(pm) > 0 {
				evidence["path_proof"] = pm
			}
		}
	}

	return AttributionDecision{
		Rule:             AttribRuleVersion,
		Matched:          matches,
		NearMiss:         nearMisses,
		Status:           status,
		Ambiguous:        witnessAmbiguous || linkAmbiguous,
		ExplicitNullLink: explicitNullLink,
		PresumedNullLink: presumedNullLink,
		UnownedGitHash:   unownedGitHash,
		TenantConflict:   tenantConflict,
		ConflictTenants:  distinctTenants,
		RejectedEnvEID:   rejectedEnvEID,
		Evidence:         evidence,
	}
}

// resolveWorkspacePathLexical parses file:// URIs and absolute paths purely
// lexically with zero filesystem syscalls.
func resolveWorkspacePathLexical(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(raw), "file://") {
		p, err := store.FileURIToPath(raw)
		if err != nil {
			return ""
		}
		return store.LexicalPath(p)
	}
	if filepath.IsAbs(raw) || store.HasWindowsDrivePrefix(raw) {
		return store.LexicalPath(raw)
	}
	return ""
}

func resolveWorkspacePath(raw string) string {
	lex := resolveWorkspacePathLexical(raw)
	if lex == "" {
		return ""
	}
	return store.CanonicalPath(lex)
}

// AttributionReport summarizes spool projection results.
type AttributionReport struct {
	RecordsEvaluated    int      `json:"records_evaluated"`
	ProjectedTurns      int      `json:"projected_turns"`
	ReplayedTurns       int      `json:"replayed_turns"`
	ConflictingReplays  int      `json:"conflicting_replays,omitempty"`
	Unattributed        int      `json:"unattributed"`
	Ownerless           int      `json:"ownerless,omitempty"`
	Unowned             int      `json:"unowned,omitempty"`
	Unresolved          int      `json:"unresolved,omitempty"`
	TenantConflicts     int      `json:"tenant_conflicts"`
	ProjectionErrors    int      `json:"projection_errors,omitempty"`
	LastProjectionError string   `json:"last_projection_error,omitempty"`
	Sessions            []string `json:"sessions,omitempty"`
	EntityIDs           []string `json:"entity_ids,omitempty"`
}

func computeAttribEpoch(sp SpoolPaths, initialCatFP, hostLinksDigest, dirProbeFP string) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "v114|%s|%s|%s|%s|%s\n",
		AttribRuleVersion, initialCatFP, hostLinksDigest, WitnessStateFingerprint(sp), dirProbeFP)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func (r *AttributionReport) tallyNonProjectedStatus(status string) {
	r.Unattributed++
	switch status {
	case SpoolStatusOwnerless:
		r.Ownerless++
	case SpoolStatusUnowned:
		r.Unowned++
	case SpoolStatusUnattributedTenantConflict:
		r.TenantConflicts++
	default:
		r.Unresolved++
	}
}

// AttributeSpool scores all pending or invalidated unattributed records in host
// spool using sula-bio/attrib@1, multi-projecting turns into each matched
// entity's PrivateRoot(eid)/sessions/ with an independent fresh salt_i per entity.
func AttributeSpool(ctx context.Context, svc *bio.Service, sp SpoolPaths, cat *EntityCatalog, now time.Time, dryRun bool) (AttributionReport, error) {
	idx, err := loadOrBuildSpoolIndex(sp, false)
	if err != nil {
		return AttributionReport{}, err
	}
	rep, _, err := attributeSpoolWithOptions(ctx, svc, sp, cat, now, dryRun, false, idx)
	if err == nil && !dryRun {
		_ = saveSpoolIndex(sp, idx)
		RefreshHealthResidueFromIndex(sp, idx)
	}
	return rep, err
}

func attributeSpoolWithOptions(ctx context.Context, svc *bio.Service, sp SpoolPaths, cat *EntityCatalog, now time.Time, dryRun, dueOnly bool, idx *spoolIndex) (AttributionReport, bool, error) {
	return attributeSpoolWithScope(ctx, svc, sp, cat, now, dryRun, dueOnly, idx, "")
}

func attributeSpoolWithScope(ctx context.Context, svc *bio.Service, sp SpoolPaths, cat *EntityCatalog, now time.Time, dryRun, dueOnly bool, idx *spoolIndex, scopeEntityID string) (AttributionReport, bool, error) {
	var rep AttributionReport
	if svc == nil {
		svc = &bio.Service{}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	initialCatFP := ""
	linksDigest := ""
	if cat != nil {
		initialCatFP = cat.Fingerprint
		linksDigest = cat.HostLinksDigest
	}
	if !dryRun && !dueOnly && scopeEntityID == "" && cat != nil {
		// Cold reconciliation harvest automatically replays any durable pending
		// reattribute purges left behind by an interrupted reattribute run.
		_, _, _ = replayPendingReattributePurges(ctx, svc, sp, cat, nil)
	}
	if idx == nil {
		var lErr error
		idx, lErr = loadOrBuildSpoolIndex(sp, false)
		if lErr != nil {
			return rep, false, lErr
		}
	}

	// Incremental --due fast path (P4 Epoch-gated re-resolution):
	// When Epoch (rule + entity catalog + links.json + witness state + dirProbeFP)
	// is unchanged, skip re-opening historical non-projected records entirely —
	// evaluate ONLY newly spooled pending records (O(new), <50ms).
	dirProbeFP := computeUnattributedDirProbeFP(idx)
	curEpoch := computeAttribEpoch(sp, initialCatFP, linksDigest, dirProbeFP)
	skipHistoricalUnattrib := dueOnly &&
		idx.LastEpoch != "" &&
		idx.LastEpoch == curEpoch

	var toLoad []string
	for ref, ie := range idx.Entries {
		if ie.Status == SpoolStatusProjected {
			continue
		}
		if skipHistoricalUnattrib && ie.Status != SpoolStatusPending && ie.Status != SpoolStatusUnattributed {
			rep.tallyNonProjectedStatus(ie.Status)
			continue
		}
		toLoad = append(toLoad, ref)
	}
	if len(toLoad) == 0 {
		changed := false
		if idx.LastAttribRule != AttribRuleVersion || idx.LastAttribFP != initialCatFP || idx.LastUnattribDirProbeFP != dirProbeFP || idx.LastEpoch != curEpoch {
			idx.LastAttribRule = AttribRuleVersion
			idx.LastAttribFP = initialCatFP
			idx.LastUnattribDirProbeFP = dirProbeFP
			idx.LastEpoch = curEpoch
			changed = true
		}
		return rep, changed, nil
	}

	const attribLoadBatchSize = 256
	slices.SortFunc(toLoad, func(a, b string) int {
		ea := idx.Entries[a]
		eb := idx.Entries[b]
		if n := strings.Compare(ea.SpooledAt, eb.SpooledAt); n != 0 {
			return n
		}
		return strings.Compare(a, b)
	})

	idxChanged := false
	defer func() {
		if !dryRun && idxChanged {
			_ = saveSpoolIndex(sp, idx)
		}
	}()
	sessionSet := make(map[string]bool)
	entitySet := make(map[string]bool)
	touchedEntities := make(map[string]CandidateEntity)
	projectedSinceCheckpoint := 0
	defer func() {
		if dryRun || len(touchedEntities) == 0 {
			return
		}
		if ctx != nil && ctx.Err() != nil {
			return
		}
		ids := make([]string, 0, len(touchedEntities))
		for id := range touchedEntities {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		for _, id := range ids {
			if ctx != nil && ctx.Err() != nil {
				return
			}
			ent := touchedEntities[id]
			h, oErr := store.OpenHomeWithOptions(ent.LedgerPath, store.OpenHomeOptions{
				ForWrite:      true,
				UserHome:      cat.opts.UserHome,
				HostConfigDir: cat.opts.HostConfigDir,
				HostDataDir:   cat.opts.HostDataDir,
			})
			if oErr != nil {
				continue
			}
			if cfg, cErr := bio.OpenConfig(h); cErr == nil && cfg.EntityID == ent.EntityID {
				_ = svc.CompactOrRefreshIndex(ctx, h, cfg)
				if ctx == nil || ctx.Err() == nil {
					_, _ = svc.EnsureTurnIndexFresh(ctx, h, cfg)
				}
				if ctx == nil || ctx.Err() == nil {
					_, _ = svc.EnsureRecallIndexFresh(ctx, h, cfg)
				}
				// v1.1.1: O(Δ new turns) incremental ore prospecting + Portrait v2 cache refresh.
				if ctx == nil || ctx.Err() == nil {
					ents, _ := bio.LoadEntriesCataloged(h, cfg, true)
					lws, _ := bio.ReadLawsTolerant(h, cfg)
					_, _, _ = svc.UpdateOreIncrementalFromDisk(h, cfg, ents, lws, true, 0)
				}
				if ctx == nil || ctx.Err() == nil {
					svc.PrecomputePortraitBestEffort(h, cfg)
				}
			}
			h.Close()
		}
	}()
	projCtx := bio.WithDeferredIndexRefresh(ctx)

	for batchStart := 0; batchStart < len(toLoad); {
		if ctx != nil && ctx.Err() != nil {
			return rep, idxChanged, ctx.Err()
		}
		batchEnd := min(len(toLoad), batchStart+attribLoadBatchSize)
		if batchEnd < len(toLoad) {
			boundaryTS := idx.Entries[toLoad[batchEnd-1]].SpooledAt
			for batchEnd < len(toLoad) && idx.Entries[toLoad[batchEnd]].SpooledAt == boundaryTS {
				batchEnd++
			}
		}
		recs, err := loadSpoolRecordsByRefs(sp, toLoad[batchStart:batchEnd])
		if err != nil {
			return rep, idxChanged, err
		}
		batchStart = batchEnd

		for _, rec := range recs {
		if ctx != nil && ctx.Err() != nil {
			return rep, idxChanged, ctx.Err()
		}
		if rec.Status == SpoolStatusProjected {
			continue
		}
		spooledAt, _ := time.Parse(time.RFC3339, rec.SpooledAt)
		dec := cat.ScoreTurnWithContext(rec.Turn, rec.PathProof, spooledAt, now)
		rep.RecordsEvaluated++

		prevStatus := rec.Status
		prevCandidates := rec.CandidateEntities
		prevUnowned := rec.UnownedGitHash
		rec.LastAttribRule = AttribRuleVersion
		rec.LastAttribFingerprint = cat.Fingerprint

		preservedCandidates := []string(nil)
		if rec.Status == SpoolStatusUnattributedTenantConflict && !dec.TenantConflict && len(rec.CandidateEntities) > 0 {
			missingCandidate := false
			for _, ceid := range rec.CandidateEntities {
				if _, ok := cat.ByID[ceid]; !ok {
					missingCandidate = true
					break
				}
			}
			if missingCandidate {
				dec.TenantConflict = true
				dec.ConflictTenants = rec.ConflictTenants
				preservedCandidates = rec.CandidateEntities
			}
		}

		if dec.TenantConflict {
			rep.tallyNonProjectedStatus(SpoolStatusUnattributedTenantConflict)
			rec.Status = SpoolStatusUnattributedTenantConflict
			rec.ConflictCode = bio.ErrTenantIsolation
			rec.ConflictTenants = dec.ConflictTenants
			rec.UnownedGitHash = ""
			if len(preservedCandidates) > 0 {
				rec.CandidateEntities = preservedCandidates
			} else {
				rec.CandidateEntities = matchedEntityIDs(dec.Matched)
			}
			changedRec := prevStatus != rec.Status || !slices.Equal(prevCandidates, rec.CandidateEntities)
			if !dryRun && scopeEntityID == "" && changedRec {
				adopted, _ := saveSpoolRecordNonRegressing(sp, &rec)
				if adopted {
					removeHostUnattributedInbox(cat, rec.SpoolRef)
				} else {
					writeHostUnattributedInbox(cat, rec)
				}
				idx.putRecord(rec)
				idxChanged = true
			}
			continue
		}

		if len(dec.Matched) == 0 {
			nextStatus := dec.Status
			if nextStatus == "" || nextStatus == SpoolStatusProjected {
				nextStatus = SpoolStatusUnresolved
			}
			// Preserve explicit manual dismiss unless a real projection match appears.
			if rec.Status == SpoolStatusOwnerless && rec.DismissedAt != "" {
				nextStatus = SpoolStatusOwnerless
			}
			rep.tallyNonProjectedStatus(nextStatus)
			rec.Status = nextStatus
			rec.ConflictCode = ""
			rec.ConflictTenants = nil
			if nextStatus == SpoolStatusUnresolved {
				rec.CandidateEntities = matchedEntityIDs(dec.NearMiss)
				rec.UnownedGitHash = ""
			} else if nextStatus == SpoolStatusUnowned {
				rec.CandidateEntities = nil
				rec.UnownedGitHash = dec.UnownedGitHash
			} else {
				rec.CandidateEntities = nil
				rec.UnownedGitHash = ""
			}
			if nextStatus == SpoolStatusOwnerless && rec.DismissedAt == "" {
				rec.DismissedAt = now.UTC().Format(time.RFC3339)
			}
			changedRec := prevStatus != rec.Status || !slices.Equal(prevCandidates, rec.CandidateEntities) || prevUnowned != rec.UnownedGitHash
			if !dryRun && scopeEntityID == "" && changedRec {
				adopted, _ := saveSpoolRecordNonRegressing(sp, &rec)
				if !adopted && isUndecidedSpoolStatus(rec.Status) {
					writeHostUnattributedInbox(cat, rec)
				} else {
					removeHostUnattributedInbox(cat, rec.SpoolRef)
				}
				idx.putRecord(rec)
				idxChanged = true
				projectedSinceCheckpoint++
				if projectedSinceCheckpoint >= 500 {
					_ = saveSpoolIndex(sp, idx)
					projectedSinceCheckpoint = 0
				}
			}
			continue
		}

		// Multi-project into each matched entity with independent CSPRNG salt_i.
		if rec.ProjectedEntities == nil {
			rec.ProjectedEntities = make(map[string]string)
		}
		projectedAny := false
		erasedAny := false
		skippedOtherWritable := false
		for _, m := range dec.Matched {
			if !m.Entity.Writable {
				continue
			}
			if scopeEntityID != "" && m.Entity.EntityID != scopeEntityID {
				if _, already := rec.ProjectedEntities[m.Entity.EntityID]; !already {
					skippedOtherWritable = true
				}
				continue
			}
			sid := DeriveSessionID(rec.Turn.Client, rec.Turn.ConversationID)
			evCopy := cloneAnyMap(dec.Evidence)
			evCopy["score"] = int64(m.Score)
			evCopy["matched_signals"] = toAnyStrSlice(m.Signals)
			if len(m.LinkRefs) > 0 {
				evCopy["entity_link_refs"] = toAnyStrSlice(m.LinkRefs)
			}

			if dryRun {
				rep.ProjectedTurns++
				sessionSet[sid] = true
				entitySet[m.Entity.EntityID] = true
				projectedAny = true
				continue
			}

			receipt, pErr := projectTurnToEntity(projCtx, svc, m.Entity, rec.Turn, rec.SpoolRef, sid, evCopy, cat.opts)
			if pErr != nil {
				if (ctx != nil && ctx.Err() != nil) || errors.Is(pErr, context.Canceled) || errors.Is(pErr, context.DeadlineExceeded) {
					if idxChanged {
						_ = saveSpoolIndex(sp, idx)
					}
					return rep, idxChanged, pErr
				}
				var be *bio.Error
				if errors.As(pErr, &be) {
					// P1-10: Erased turns return E_ERASED; immediately scrub spool plaintext
					// so erased text never sticks in SpoolStatusPending.
					if be.Code == bio.ErrErased {
						erasedAny = true
						continue
					}
					// Historical pruned-spool replay tolerance (v1.1.3): older (>7d) turns already
					// committed under the same deterministic IdempotencyKey from truncated or
					// pre-v1.1.2 transcripts are recorded as conflicting replays rather than aborting harvest.
					if be.Code == bio.ErrIdempotencyConflict {
						rep.ReplayedTurns++
						rep.ConflictingReplays++
						tid := "replayed"
						if be.Detail != nil {
							if s, ok := be.Detail["turn_id"].(string); ok && strings.TrimSpace(s) != "" {
								tid = s
							}
						}
						rec.ProjectedEntities[m.Entity.EntityID] = tid
						sessionSet[sid] = true
						entitySet[m.Entity.EntityID] = true
						projectedAny = true
						continue
					}
					// Poison-pill fault isolation (v1.1.3): never let a single bad turn validation
					// error abort projection of remaining healthy turns.
					if isPoisonPillProjectionErr(be.Code) {
						rep.ProjectionErrors++
						rep.LastProjectionError = fmt.Sprintf("spool_ref=%s entity=%s: %s", rec.SpoolRef, m.Entity.EntityID, be.Error())
						continue
					}
				}
				if idxChanged {
					_ = saveSpoolIndex(sp, idx)
				}
				return rep, idxChanged, pErr
			}
			if receipt.Replayed {
				rep.ReplayedTurns++
			} else {
				rep.ProjectedTurns++
				touchedEntities[m.Entity.EntityID] = m.Entity
			}
			rec.ProjectedEntities[m.Entity.EntityID] = receipt.TurnID
			sessionSet[sid] = true
			entitySet[m.Entity.EntityID] = true
			projectedAny = true
		}

		if erasedAny && !projectedAny && !dryRun {
			_ = os.Remove(filepath.Join(sp.Records, rec.SpoolRef+".json"))
			_ = os.Remove(filepath.Join(sp.Unattributed, rec.SpoolRef+".json"))
			removeHostUnattributedInbox(cat, rec.SpoolRef)
			idx.deleteRef(rec.SpoolRef)
			idxChanged = true
			projectedSinceCheckpoint++
			if projectedSinceCheckpoint >= 500 {
				_ = saveSpoolIndex(sp, idx)
				projectedSinceCheckpoint = 0
			}
			continue
		}

		if projectedAny && !dryRun {
			if !skippedOtherWritable {
				rec.Status = SpoolStatusProjected
				rec.ProjectedAt = now.UTC().Format(time.RFC3339)
				rec.ConflictCode = ""
				rec.ConflictTenants = nil
				rec.CandidateEntities = nil
				rec.UnownedGitHash = ""
				rec.DismissedAt = ""
				removeHostUnattributedInbox(cat, rec.SpoolRef)
				if err := saveSpoolRecordLocked(sp, rec); err != nil {
					if idxChanged {
						_ = saveSpoolIndex(sp, idx)
					}
					return rep, idxChanged, err
				}
			} else {
				if _, err := saveSpoolRecordNonRegressing(sp, &rec); err != nil {
					if idxChanged {
						_ = saveSpoolIndex(sp, idx)
					}
					return rep, idxChanged, err
				}
			}
			idx.putRecord(rec)
			idxChanged = true
			projectedSinceCheckpoint++
			if projectedSinceCheckpoint >= 500 {
				_ = saveSpoolIndex(sp, idx)
				projectedSinceCheckpoint = 0
			}
		}
		}
	}

	postProbeFP := computeUnattributedDirProbeFP(idx)
	postEpoch := computeAttribEpoch(sp, initialCatFP, linksDigest, postProbeFP)
	if idx.LastAttribRule != AttribRuleVersion || idx.LastAttribFP != initialCatFP || idx.LastUnattribDirProbeFP != postProbeFP || idx.LastEpoch != postEpoch {
		idx.LastAttribRule = AttribRuleVersion
		idx.LastAttribFP = initialCatFP
		idx.LastUnattribDirProbeFP = postProbeFP
		idx.LastEpoch = postEpoch
		idxChanged = true
	}

	for s := range sessionSet {
		rep.Sessions = append(rep.Sessions, s)
	}
	slices.Sort(rep.Sessions)
	for eid := range entitySet {
		rep.EntityIDs = append(rep.EntityIDs, eid)
	}
	slices.Sort(rep.EntityIDs)
	return rep, idxChanged, nil
}

const (
	maxDynamicJCSDepth       = 24
	maxHarvestContentBytes   = 512 << 10 // 512 KiB
	maxHarvestToolCallsBytes = 256 << 10 // 256 KiB
	maxHarvestTotalWireBytes = 850 << 10 // safely below bio.MaxSessionLineBytes (1 MiB)
	harvestTruncSuffix       = "\n...[truncated]"
)

func isPoisonPillProjectionErr(code string) bool {
	return strings.HasPrefix(code, "E_CANON_") ||
		code == bio.ErrInvalidRequest ||
		code == bio.ErrBudget ||
		code == bio.ErrProvenance
}

func truncateUTF8Bytes(s string, maxBytes int) (string, bool) {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if maxBytes <= 0 {
		return "", len(s) > 0
	}
	if len(s) <= maxBytes {
		return s, false
	}
	if maxBytes <= len(harvestTruncSuffix) {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		return s[:cut], true
	}
	cut := maxBytes - len(harvestTruncSuffix)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + harvestTruncSuffix, true
}

// normalizeDynamicForJCS recursively converts untrusted dynamic JSON values
// (ToolCalls, ContentParts, AttribEvidence) into strictly Restricted-JCS-safe
// Go types (whole safe floats/json.Number -> int64, fractional/out-of-range
// floats -> canonical string, invalid UTF-8 bytes -> U+FFFD, depth >= 24 ->
// compact valid-UTF8 JSON string) while leaving L1 bio.MarshalJCS 100% strict.
func normalizeDynamicForJCS(v any, depth int) any {
	if v == nil {
		return nil
	}
	if depth >= maxDynamicJCSDepth {
		if raw, err := json.Marshal(v); err == nil {
			return strings.ToValidUTF8(string(raw), "\uFFFD")
		}
		return strings.ToValidUTF8(fmt.Sprint(v), "\uFFFD")
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.ToValidUTF8(x, "\uFFFD")
	case int:
		n := int64(x)
		if n >= bio.MinSafeInt && n <= bio.MaxSafeInt {
			return n
		}
		return strconv.FormatInt(n, 10)
	case int8:
		return int64(x)
	case int16:
		return int64(x)
	case int32:
		return int64(x)
	case int64:
		if x >= bio.MinSafeInt && x <= bio.MaxSafeInt {
			return x
		}
		return strconv.FormatInt(x, 10)
	case uint:
		u := uint64(x)
		if u <= uint64(bio.MaxSafeInt) {
			return int64(u)
		}
		return strconv.FormatUint(u, 10)
	case uint8:
		return int64(x)
	case uint16:
		return int64(x)
	case uint32:
		return int64(x)
	case uint64:
		if x <= uint64(bio.MaxSafeInt) {
			return int64(x)
		}
		return strconv.FormatUint(x, 10)
	case float64:
		if !math.IsNaN(x) && !math.IsInf(x, 0) && math.Trunc(x) == x && x >= -9007199254740991 && x <= 9007199254740991 {
			return int64(x)
		}
		return strconv.FormatFloat(x, 'g', -1, 64)
	case float32:
		f := float64(x)
		if !math.IsNaN(f) && !math.IsInf(f, 0) && math.Trunc(f) == f && f >= -9007199254740991 && f <= 9007199254740991 {
			return int64(f)
		}
		return strconv.FormatFloat(f, 'g', -1, 32)
	case json.Number:
		s := strings.TrimSpace(x.String())
		if s != "" && s != "-0" && !strings.ContainsAny(s, ".eE") {
			if n, err := strconv.ParseInt(s, 10, 64); err == nil && n >= bio.MinSafeInt && n <= bio.MaxSafeInt {
				return n
			}
		}
		return strings.ToValidUTF8(s, "\uFFFD")
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			ck := strings.ToValidUTF8(k, "\uFFFD")
			out[ck] = normalizeDynamicForJCS(val, depth+1)
		}
		return out
	case []map[string]any:
		out := make([]any, 0, len(x))
		for _, elem := range x {
			out = append(out, normalizeDynamicForJCS(elem, depth+1))
		}
		return out
	case []any:
		out := make([]any, 0, len(x))
		for _, elem := range x {
			out = append(out, normalizeDynamicForJCS(elem, depth+1))
		}
		return out
	case []string:
		out := make([]any, 0, len(x))
		for _, elem := range x {
			out = append(out, strings.ToValidUTF8(elem, "\uFFFD"))
		}
		return out
	default:
		return strings.ToValidUTF8(fmt.Sprint(v), "\uFFFD")
	}
}

func capDynamicStrings(v any, maxStrBytes int) (any, bool) {
	switch x := v.(type) {
	case string:
		return truncateUTF8Bytes(x, maxStrBytes)
	case map[string]any:
		truncated := false
		out := make(map[string]any, len(x))
		for k, val := range x {
			nv, tr := capDynamicStrings(val, maxStrBytes)
			if tr {
				truncated = true
			}
			out[k] = nv
		}
		return out, truncated
	case []any:
		truncated := false
		out := make([]any, 0, len(x))
		for _, elem := range x {
			nv, tr := capDynamicStrings(elem, maxStrBytes)
			if tr {
				truncated = true
			}
			out = append(out, nv)
		}
		return out, truncated
	default:
		return v, false
	}
}

func capToolCallsForBudget(toolCalls []any, maxBytes int) ([]any, bool) {
	if len(toolCalls) == 0 {
		return nil, false
	}
	truncated := false
	cur := toolCalls
	if raw, err := json.Marshal(cur); err == nil && len(raw) <= maxBytes {
		return cur, false
	}
	for _, strCap := range []int{32 << 10, 8 << 10, 2 << 10, 512, 128} {
		v, tr := capDynamicStrings(cur, strCap)
		if tr {
			truncated = true
		}
		if sl, ok := v.([]any); ok {
			cur = sl
		}
		if raw, err := json.Marshal(cur); err == nil && len(raw) <= maxBytes {
			return cur, truncated
		}
	}
	// Still over budget (e.g., hundreds of tool calls): collapse to compact name summaries.
	truncated = true
	summary := make([]any, 0, min(len(cur), 64))
	for i, elem := range cur {
		if i >= 64 {
			summary = append(summary, map[string]any{"name": "...truncated", "omitted": int64(len(cur) - 64)})
			break
		}
		name := "tool_call"
		if m, ok := elem.(map[string]any); ok {
			for _, key := range []string{"name", "tool", "function", "type"} {
				if s, ok := m[key].(string); ok && strings.TrimSpace(s) != "" {
					name, _ = truncateUTF8Bytes(strings.TrimSpace(s), 128)
					break
				}
			}
		}
		summary = append(summary, map[string]any{"name": name, "truncated": true})
	}
	if raw, err := json.Marshal(summary); err == nil && len(raw) <= maxBytes {
		return summary, true
	}
	return []any{map[string]any{"name": "tool_calls", "count": int64(len(cur)), "truncated": true}}, true
}

func cleanUTF8Slice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToValidUTF8(s, "\uFFFD")
	}
	return out
}

func projectTurnToEntity(ctx context.Context, svc *bio.Service, ent CandidateEntity, t TurnV1, spoolRef, sid string, attribEvidence map[string]any, opts DiscoverOptions) (bio.SessionAppendReceipt, error) {
	h, err := store.OpenHomeWithOptions(ent.LedgerPath, store.OpenHomeOptions{
		ForWrite:      true,
		UserHome:      opts.UserHome,
		HostConfigDir: opts.HostConfigDir,
		HostDataDir:   opts.HostDataDir,
	})
	if err != nil {
		return bio.SessionAppendReceipt{}, err
	}
	defer h.Close()

	truncated := false
	completeness := strings.ToValidUTF8(t.Completeness, "\uFFFD")

	var toolCallsAny []any
	if len(t.ToolCalls) > 0 {
		if norm, ok := normalizeDynamicForJCS(t.ToolCalls, 0).([]any); ok {
			toolCallsAny = norm
		}
	}
	toolCallsAny, tcTrunc := capToolCallsForBudget(toolCallsAny, maxHarvestToolCallsBytes)
	if tcTrunc {
		truncated = true
	}

	content := strings.ToValidUTF8(t.PlainText(), "\uFFFD")
	if strings.TrimSpace(content) == "" && len(toolCallsAny) > 0 {
		rawTC, _ := json.Marshal(toolCallsAny)
		content = "[tool_calls] " + string(rawTC)
	}
	var cTrunc bool
	content, cTrunc = truncateUTF8Bytes(content, maxHarvestContentBytes)
	if cTrunc {
		truncated = true
	}

	var contentPartsAny []any
	for _, cp := range t.ContentParts {
		pm := map[string]any{
			"type": strings.ToValidUTF8(cp.Type, "\uFFFD"),
			"text": strings.ToValidUTF8(cp.Text, "\uFFFD"),
		}
		for k, v := range cp.Extra {
			pm[strings.ToValidUTF8(k, "\uFFFD")] = normalizeDynamicForJCS(v, 1)
		}
		contentPartsAny = append(contentPartsAny, pm)
	}
	if len(contentPartsAny) > 0 {
		if v, tr := capDynamicStrings(contentPartsAny, maxHarvestContentBytes); tr {
			truncated = true
			if sl, ok := v.([]any); ok {
				contentPartsAny = sl
			}
		}
		if rawCP, err := json.Marshal(contentPartsAny); err != nil || len(rawCP) > maxHarvestContentBytes {
			truncated = true
			contentPartsAny = []any{map[string]any{"type": "text", "text": content}}
		}
	}

	var normAttrib map[string]any
	if attribEvidence != nil {
		if m, ok := normalizeDynamicForJCS(attribEvidence, 0).(map[string]any); ok {
			normAttrib = m
		}
	}

	// Final wire-budget safety check: keep marshaled content_parts + tool_calls + attrib_evidence
	// well under bio.MaxSessionLineBytes (1 MiB) even after JSON escaping & envelope overhead.
	wireSize := func() int {
		b1, _ := json.Marshal(contentPartsAny)
		b2, _ := json.Marshal(toolCallsAny)
		b3, _ := json.Marshal(normAttrib)
		return len(b1) + len(b2) + len(b3) + len(content)
	}
	if wireSize() > maxHarvestTotalWireBytes {
		truncated = true
		toolCallsAny, _ = capToolCallsForBudget(toolCallsAny, 32<<10)
		if wireSize() > maxHarvestTotalWireBytes {
			content, _ = truncateUTF8Bytes(content, 256<<10)
			contentPartsAny = []any{map[string]any{"type": "text", "text": content}}
		}
		if wireSize() > maxHarvestTotalWireBytes {
			toolCallsAny = nil
		}
	}
	if truncated {
		completeness = "partial"
	}

	idemKey := t.IdempotencyKey
	if idemKey == "" {
		idemKey = fmt.Sprintf("attrib1:%s:%s:%d", sanitizeKeySegment(t.Client), sanitizeKeySegment(sid), t.TurnIndex)
	} else {
		idemKey = sanitizeKeySegment(idemKey)
		if len(idemKey) < 4 {
			idemKey = fmt.Sprintf("attrib1:%s:%d", idemKey, t.TurnIndex)
		}
	}
	if len(idemKey) > 250 {
		sum := sha256.Sum256([]byte(idemKey))
		idemKey = "attrib1:" + hex.EncodeToString(sum[:16])
	}

	title, _ := truncateUTF8Bytes(t.Title, 4096)
	summary, _ := truncateUTF8Bytes(t.Summary, 4096)

	in := bio.SessionAppendInput{
		SessionID:      sid,
		Role:           strings.ToValidUTF8(t.Role, "\uFFFD"),
		Content:        content,
		ContentParts:   contentPartsAny,
		IdempotencyKey: idemKey,
		Timestamp:      strings.ToValidUTF8(t.TS, "\uFFFD"),
		Client:         strings.ToValidUTF8(t.Client, "\uFFFD"),
		TurnIndex:      t.TurnIndex,
		Completeness:   completeness,
		Provenance:     "told:agent",
		SpoolRef:       spoolRef,
		AttribEvidence: normAttrib,
		ToolCalls:      toolCallsAny,
		Actor:          strings.ToValidUTF8(t.Actor, "\uFFFD"),
		Agent:          strings.ToValidUTF8(t.Client, "\uFFFD"),
		Title:          title,
		Topic:          strings.ToValidUTF8(t.Topic, "\uFFFD"),
		Tags:           cleanUTF8Slice(t.Tags),
		Summary:        summary,
		EvidenceRefs:   cleanUTF8Slice(t.EvidenceRefs),
		ActorRole:      strings.ToValidUTF8(t.ActorRole, "\uFFFD"),
		Model:          strings.ToValidUTF8(t.Model, "\uFFFD"),
		Harness:        strings.ToValidUTF8(firstNonEmptyStr(t.Harness, t.Client), "\uFFFD"),
		Scope:          strings.ToValidUTF8(InferTurnScopeAgainstEntityRoot(t, ent.EntityRoot, opts.UserHome), "\uFFFD"),
		Channel:        "harvest",
	}
	return svc.SessionAppend(ctx, h, ent.EntityID, in)
}

// ReattributeReport summarizes `sula-bio reattribute` execution.
type ReattributeReport struct {
	TurnsEvaluated    int      `json:"turns_evaluated"`
	ProjectedTurns    int      `json:"projected_turns"`
	ReplayedTurns     int      `json:"replayed_turns"`
	PurgedProjections int      `json:"purged_projections"`
	TenantConflicts   int      `json:"tenant_conflicts"`
	Unattributed      int      `json:"unattributed"`
	AffectedEntityIDs []string `json:"affected_entity_ids,omitempty"`
	Warnings          []string `json:"warnings,omitempty"`
}

// ReattributeOptions configures `sula-bio reattribute`.
type ReattributeOptions struct {
	DryRun      bool
	ResetManual bool
}

const pendingReattributePurgesFile = "pending_reattribute_purges.json"

type pendingReattributePurgeState struct {
	Format  string              `json:"format"`
	Pending map[string][]string `json:"pending"` // entity_id -> deduplicated turn_ids
}

func pendingReattributePurgesPath(sp SpoolPaths) string {
	if sp.Root == "" {
		return ""
	}
	return filepath.Join(sp.Root, pendingReattributePurgesFile)
}

func loadPendingReattributePurges(sp SpoolPaths) map[string][]string {
	out := make(map[string][]string)
	p := pendingReattributePurgesPath(sp)
	if p == "" {
		return out
	}
	raw, err := store.ReadRegular(p)
	if err != nil {
		return out
	}
	var st pendingReattributePurgeState
	if json.Unmarshal(raw, &st) != nil {
		return out
	}
	for eid, tids := range st.Pending {
		clean := dedupeStrings(tids)
		if eid != "" && len(clean) > 0 {
			out[eid] = clean
		}
	}
	return out
}

func savePendingReattributePurges(sp SpoolPaths, pending map[string][]string) error {
	p := pendingReattributePurgesPath(sp)
	if p == "" {
		return nil
	}
	clean := make(map[string][]string)
	for eid, tids := range pending {
		d := dedupeStrings(tids)
		if eid != "" && len(d) > 0 {
			clean[eid] = d
		}
	}
	if len(clean) == 0 {
		err := os.Remove(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(sp.Root, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(pendingReattributePurgeState{
		Format:  "sula-bio/pending-reattribute-purges@1",
		Pending: clean,
	}, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteFileAtomic(p, append(raw, '\n'), 0o600)
}

func hasHumanAssignEvidence(ev map[string]any) bool {
	if ev == nil {
		return false
	}
	if raw, ok := ev["matched_signals"].([]any); ok {
		for _, item := range raw {
			if s, ok := item.(string); ok && s == "human_assign" {
				return true
			}
		}
	}
	if raw, ok := ev["matched_signals"].([]string); ok {
		if slices.Contains(raw, "human_assign") {
			return true
		}
	}
	return false
}

// replayPendingReattributePurges executes any durable pending reattribute purges
// recorded in pending_reattribute_purges.json and clears each entity ONLY after
// Purge succeeds, ensuring idempotent crash/timeout resumption with zero orphans.
func replayPendingReattributePurges(ctx context.Context, svc *bio.Service, sp SpoolPaths, cat *EntityCatalog, extra map[string][]string) (purged int, warnings []string, err error) {
	if svc == nil {
		svc = &bio.Service{}
	}
	pending := loadPendingReattributePurges(sp)
	for eid, tids := range extra {
		if eid != "" && len(tids) > 0 {
			pending[eid] = dedupeStrings(append(pending[eid], tids...))
		}
	}
	if len(pending) == 0 {
		return 0, nil, nil
	}
	if sErr := savePendingReattributePurges(sp, pending); sErr != nil {
		return 0, nil, sErr
	}
	eids := make([]string, 0, len(pending))
	for eid := range pending {
		eids = append(eids, eid)
	}
	slices.Sort(eids)
	completed := make(map[string]bool)
	for _, eid := range eids {
		turnIDs := dedupeStrings(pending[eid])
		if len(turnIDs) == 0 {
			delete(pending, eid)
			completed[eid] = true
			continue
		}
		if cat == nil {
			continue
		}
		ent, ok := cat.ByID[eid]
		if !ok || !ent.Writable {
			continue
		}
		h, oErr := store.OpenHomeWithOptions(ent.LedgerPath, store.OpenHomeOptions{
			ForWrite:      true,
			UserHome:      cat.opts.UserHome,
			HostConfigDir: cat.opts.HostConfigDir,
			HostDataDir:   cat.opts.HostDataDir,
		})
		if oErr != nil {
			_ = savePendingReattributePurges(sp, pending)
			return purged, warnings, oErr
		}
		pRes, pErr := svc.Purge(ctx, h, eid, bio.PurgeInput{
			TurnIDs:        turnIDs,
			ReasonClass:    "reattribution",
			By:             "actor:reattribute",
			SpoolDir:       sp.Root,
			SkipSpoolScrub: true,
		})
		if pErr == nil {
			if srcCfg, cErr := bio.OpenConfig(h); cErr == nil && srcCfg.EntityID == eid {
				if rErr := svc.CompactOrRefreshIndex(ctx, h, srcCfg); rErr != nil {
					warnings = append(warnings, fmt.Sprintf("entity %s post-purge index refresh failed: %v", eid, rErr))
				}
			}
		}
		h.Close()
		if pErr != nil {
			_ = savePendingReattributePurges(sp, pending)
			return purged, warnings, pErr
		}
		purged += len(pRes.PurgedTurns)
		delete(pending, eid)
		completed[eid] = true
		if sErr := savePendingReattributePurges(sp, pending); sErr != nil {
			return purged, warnings, sErr
		}
	}
	// Clear completed entity IDs from spool records' PendingPurgeEntities ONLY AFTER purge succeeded.
	if len(completed) > 0 {
		if recs, lErr := ListSpoolRecords(sp); lErr == nil {
			for _, rec := range recs {
				if len(rec.PendingPurgeEntities) == 0 {
					continue
				}
				changed := false
				for eid := range completed {
					if _, has := rec.PendingPurgeEntities[eid]; has {
						delete(rec.PendingPurgeEntities, eid)
						changed = true
					}
				}
				if changed {
					if len(rec.PendingPurgeEntities) == 0 {
						rec.PendingPurgeEntities = nil
					}
					_ = SaveSpoolRecord(sp, rec)
				}
			}
		}
	}
	return purged, warnings, nil
}

// Reattribute re-scores both host spool turns AND existing projected session-turn@2
// records (using their stored content_obj.attrib_evidence), projecting to newly
// matched entities and purging obsolete projections via WP3 Purge with
// reason_class="reattribution" (SPEC-1.0 §7.4).
func Reattribute(ctx context.Context, svc *bio.Service, sp SpoolPaths, cat *EntityCatalog, now time.Time, dryRun bool) (ReattributeReport, error) {
	return ReattributeWithOptions(ctx, svc, sp, cat, now, ReattributeOptions{DryRun: dryRun})
}

// ReattributeWithOptions executes crash/timeout-resumable reattribution with
// optional ResetManual override for manually assigned spool turns.
func ReattributeWithOptions(ctx context.Context, svc *bio.Service, sp SpoolPaths, cat *EntityCatalog, now time.Time, opts ReattributeOptions) (ReattributeReport, error) {
	dryRun := opts.DryRun
	var rep ReattributeReport
	if svc == nil {
		svc = &bio.Service{}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	initialCatFP := ""
	if cat != nil {
		initialCatFP = cat.Fingerprint
	}

	affected := make(map[string]bool)
	purgePlan := make(map[string][]string) // eid -> []turn_id to purge

	// Step 0: Seed purgePlan with any durable pending reattribute purges from
	// a previously interrupted/timed-out run so zero orphans ever survive.
	for eid, tids := range loadPendingReattributePurges(sp) {
		purgePlan[eid] = append(purgePlan[eid], tids...)
		affected[eid] = true
	}

	// Phase 1: Re-score existing projected session-turn@2 records across all discovered
	// entities using stored content_obj.attrib_evidence (works even after spool expiry!).
	for _, ent := range cat.List {
		if ent.IsHost || !ent.Writable {
			continue
		}
		h, err := store.OpenHomeWithOptions(ent.LedgerPath, store.OpenHomeOptions{
			ForWrite:      false,
			UserHome:      cat.opts.UserHome,
			HostConfigDir: cat.opts.HostConfigDir,
			HostDataDir:   cat.opts.HostDataDir,
		})
		if err != nil {
			continue
		}
		cfg, cfgErr := bio.OpenConfig(h)
		if cfgErr != nil {
			h.Close()
			continue
		}
		if pErr := bio.CheckSourcePurgeReadyForReattribute(h, cfg.EntityID); pErr != nil {
			h.Close()
			return rep, fmt.Errorf("reattribute source %s blocked by pending purge: %w", ent.EntityID, pErr)
		}
		sessions, sErr := bio.LoadAllSessions(h, cfg)
		h.Close()
		if sErr != nil {
			continue
		}
		for _, ps := range sessions {
			for _, turn := range ps.Turns {
				if turn.Erased || turn.ContentObj == nil {
					continue
				}
				ev, ok := turn.ContentObj["attrib_evidence"].(map[string]any)
				if !ok || len(ev) == 0 {
					continue
				}
				// Preserve manually assigned turns unless --reset-manual is explicitly set.
				if !opts.ResetManual && hasHumanAssignEvidence(ev) {
					continue
				}
				// Skip turns without spatial evidence (e.g. direct manual session append).
				t := turnV1FromSessionTurn(turn, ev)
				var evProof *SpoolPathProof
				if rawPM, ok := ev["path_proof"]; ok && rawPM != nil {
					if b, mErr := json.Marshal(rawPM); mErr == nil {
						var p SpoolPathProof
						if json.Unmarshal(b, &p) == nil {
							evProof = &p
						}
					}
				}
				if t.CWD == "" && len(t.WorkspaceURIs) == 0 && len(t.PathsTouched) == 0 && t.EnvEntity == "" && evProof == nil {
					continue
				}
				rep.TurnsEvaluated++
				dec := cat.ScoreTurnWithProof(t, evProof)

				stillMatchesCurrent := false
				projFailed := false
				destReceipts := 0
				hasUnwritableDest := false
				var firstProjErr error
				if !dec.TenantConflict {
					for _, m := range dec.Matched {
						if m.Entity.EntityID == ent.EntityID {
							stillMatchesCurrent = true
						} else if !m.Entity.Writable {
							hasUnwritableDest = true
						} else {
							// Project to newly matched entity FIRST before purging obsolete entity!
							sid := DeriveSessionID(t.Client, t.ConversationID)
							evCopy := cloneAnyMap(dec.Evidence)
							evCopy["score"] = int64(m.Score)
							evCopy["matched_signals"] = toAnyStrSlice(m.Signals)
							if dryRun {
								rep.ProjectedTurns++
								destReceipts++
								affected[m.Entity.EntityID] = true
							} else {
								receipt, pErr := projectTurnToEntity(ctx, svc, m.Entity, t, turn.SpoolRef, sid, evCopy, cat.opts)
								if pErr != nil {
									// Never purge the source projection when destination write failed!
									projFailed = true
									if firstProjErr == nil {
										firstProjErr = pErr
									}
									continue
								}
								if receipt.Replayed {
									rep.ReplayedTurns++
								} else {
									rep.ProjectedTurns++
								}
								destReceipts++
								affected[m.Entity.EntityID] = true
							}
						}
					}
				} else {
					rep.TenantConflicts++
				}

				if projFailed {
					return rep, fmt.Errorf("reattribute destination projection failed (source %s preserved): %w", ent.EntityID, firstProjErr)
				}
				// Never purge the sole remaining source projection when matched targets were
				// read-only / unwritable and zero durable destination receipts were obtained!
				if !stillMatchesCurrent {
					if len(dec.Matched) > 0 && !dec.TenantConflict && (destReceipts == 0 || hasUnwritableDest) {
						rep.Warnings = append(rep.Warnings, fmt.Sprintf("source %s turn %s preserved: destination entity is read-only/unwritable", ent.EntityID, turn.TurnID))
					} else {
						purgePlan[ent.EntityID] = append(purgePlan[ent.EntityID], turn.TurnID)
						affected[ent.EntityID] = true
					}
				}
			}
		}
	}

	// Phase 2: Re-evaluate all host spool records (including previously projected ones).
	spoolRecs, spErr := ListSpoolRecords(sp)
	if spErr != nil {
		return rep, fmt.Errorf("reattribute read host spool: %w", spErr)
	}
	for _, rec := range spoolRecs {
		// Re-seed any per-record pending purges left over from a prior interrupted run.
		for pendEID, pendTID := range rec.PendingPurgeEntities {
			if pendEID != "" && pendTID != "" {
				purgePlan[pendEID] = append(purgePlan[pendEID], pendTID)
				affected[pendEID] = true
			}
		}
		// Preserve manual `spool assign` records unless --reset-manual is passed.
		if !opts.ResetManual && rec.AssignedBy == "manual" {
			continue
		}
		if ctx != nil && ctx.Err() != nil {
			if !dryRun && len(purgePlan) > 0 {
				_ = savePendingReattributePurges(sp, purgePlan)
			}
			return rep, ctx.Err()
		}
		rep.TurnsEvaluated++
		spooledAt, _ := time.Parse(time.RFC3339, rec.SpooledAt)
		dec := cat.ScoreTurnWithContext(rec.Turn, rec.PathProof, spooledAt, now)
		rec.LastAttribRule = AttribRuleVersion
		rec.LastAttribFingerprint = cat.Fingerprint

		matchedSet := make(map[string]AttributionMatch)
		if !dec.TenantConflict {
			for _, m := range dec.Matched {
				matchedSet[m.Entity.EntityID] = m
			}
		}

		// Record obsolete projections locally; only queue into purgePlan AFTER
		// destination projection or explicit isolation succeeds (never purge source on destination error!).
		var obsoleteOld []struct {
			eid    string
			turnID string
		}
		for oldEID, oldTurnID := range rec.ProjectedEntities {
			if _, ok := matchedSet[oldEID]; !ok && oldTurnID != "" {
				obsoleteOld = append(obsoleteOld, struct {
					eid    string
					turnID string
				}{eid: oldEID, turnID: oldTurnID})
			}
		}
		for _, ob := range obsoleteOld {
			obEnt, ok := cat.ByID[ob.eid]
			if !ok || !obEnt.Writable {
				continue
			}
			oh, oErr := store.OpenHomeWithOptions(obEnt.LedgerPath, store.OpenHomeOptions{
				ForWrite:      false,
				UserHome:      cat.opts.UserHome,
				HostConfigDir: cat.opts.HostConfigDir,
				HostDataDir:   cat.opts.HostDataDir,
			})
			if oErr != nil {
				return rep, fmt.Errorf("reattribute inspect source %s before purge: %w", ob.eid, oErr)
			}
			pErr := bio.CheckSourcePurgeReadyForReattribute(oh, ob.eid)
			oh.Close()
			if pErr != nil {
				return rep, fmt.Errorf("reattribute source %s blocked by pending purge: %w", ob.eid, pErr)
			}
		}

		// Helper: durably stage obsolete turns into pending_reattribute_purges.json AND
		// rec.PendingPurgeEntities BEFORE removing them from rec.ProjectedEntities!
		stageObsoleteForPurge := func() error {
			if len(obsoleteOld) == 0 {
				return nil
			}
			if rec.PendingPurgeEntities == nil {
				rec.PendingPurgeEntities = make(map[string]string)
			}
			for _, ob := range obsoleteOld {
				purgePlan[ob.eid] = append(purgePlan[ob.eid], ob.turnID)
				affected[ob.eid] = true
				rec.PendingPurgeEntities[ob.eid] = ob.turnID
			}
			if !dryRun {
				if err := savePendingReattributePurges(sp, purgePlan); err != nil {
					return err
				}
			}
			for _, ob := range obsoleteOld {
				delete(rec.ProjectedEntities, ob.eid)
			}
			return nil
		}

		preservedCandidates := []string(nil)
		if rec.Status == SpoolStatusUnattributedTenantConflict && !dec.TenantConflict && len(rec.CandidateEntities) > 0 {
			missingCandidate := false
			for _, ceid := range rec.CandidateEntities {
				if _, ok := cat.ByID[ceid]; !ok {
					missingCandidate = true
					break
				}
			}
			if missingCandidate {
				dec.TenantConflict = true
				dec.ConflictTenants = rec.ConflictTenants
				preservedCandidates = rec.CandidateEntities
			}
		}

		if dec.TenantConflict {
			rep.TenantConflicts++
			rep.Unattributed++
			rec.Status = SpoolStatusUnattributedTenantConflict
			rec.ConflictCode = bio.ErrTenantIsolation
			rec.ConflictTenants = dec.ConflictTenants
			if len(preservedCandidates) > 0 {
				rec.CandidateEntities = preservedCandidates
			} else {
				rec.CandidateEntities = matchedEntityIDs(dec.Matched)
			}
			if err := stageObsoleteForPurge(); err != nil {
				return rep, err
			}
			if !dryRun {
				if sErr := SaveSpoolRecord(sp, rec); sErr != nil {
					return rep, fmt.Errorf("save isolated conflict spool record %s: %w", rec.SpoolRef, sErr)
				}
				writeHostUnattributedInbox(cat, rec)
			}
			continue
		}

		if len(dec.Matched) == 0 {
			rep.Unattributed++
			nextStatus := dec.Status
			if nextStatus == "" || nextStatus == SpoolStatusProjected {
				nextStatus = SpoolStatusUnresolved
			}
			rec.Status = nextStatus
			rec.ConflictCode = ""
			rec.ConflictTenants = nil
			if nextStatus == SpoolStatusUnresolved {
				rec.CandidateEntities = matchedEntityIDs(dec.NearMiss)
				rec.UnownedGitHash = ""
			} else if nextStatus == SpoolStatusUnowned {
				rec.CandidateEntities = nil
				rec.UnownedGitHash = dec.UnownedGitHash
			} else {
				rec.CandidateEntities = nil
				rec.UnownedGitHash = ""
			}
			if nextStatus == SpoolStatusOwnerless && rec.DismissedAt == "" {
				rec.DismissedAt = now.UTC().Format(time.RFC3339)
			}
			if err := stageObsoleteForPurge(); err != nil {
				return rep, err
			}
			if !dryRun {
				if sErr := SaveSpoolRecord(sp, rec); sErr != nil {
					return rep, fmt.Errorf("save unattributed spool record %s: %w", rec.SpoolRef, sErr)
				}
				if isUndecidedSpoolStatus(rec.Status) {
					writeHostUnattributedInbox(cat, rec)
				} else {
					removeHostUnattributedInbox(cat, rec.SpoolRef)
				}
			}
			continue
		}

		if rec.ProjectedEntities == nil {
			rec.ProjectedEntities = make(map[string]string)
		}
		destSuccess := 0
		unwritableOrErased := 0
		for _, m := range dec.Matched {
			if !m.Entity.Writable {
				unwritableOrErased++
				continue
			}
			sid := DeriveSessionID(rec.Turn.Client, rec.Turn.ConversationID)
			evCopy := cloneAnyMap(dec.Evidence)
			evCopy["score"] = int64(m.Score)
			evCopy["matched_signals"] = toAnyStrSlice(m.Signals)
			if dryRun {
				rep.ProjectedTurns++
				destSuccess++
				affected[m.Entity.EntityID] = true
				continue
			}
			receipt, pErr := projectTurnToEntity(ctx, svc, m.Entity, rec.Turn, rec.SpoolRef, sid, evCopy, cat.opts)
			if pErr != nil {
				var be *bio.Error
				if errors.As(pErr, &be) && be.Code == bio.ErrErased {
					unwritableOrErased++
					continue
				}
				return rep, pErr
			}
			if receipt.Replayed {
				rep.ReplayedTurns++
			} else {
				rep.ProjectedTurns++
			}
			destSuccess++
			rec.ProjectedEntities[m.Entity.EntityID] = receipt.TurnID
			affected[m.Entity.EntityID] = true
		}
		// Never purge obsolete projections or mark spool projected when NO writable
		// destination produced a durable receipt (e.g. all targets read-only or erased).
		if destSuccess == 0 || unwritableOrErased > 0 {
			if destSuccess == 0 {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("spool %s preserved obsolete projection(s): no writable non-erased destination receipt", rec.SpoolRef))
				continue
			}
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("spool %s skipped %d read-only/erased destination(s); obsolete projections preserved", rec.SpoolRef, unwritableOrErased))
		} else {
			if err := stageObsoleteForPurge(); err != nil {
				return rep, err
			}
		}
		if !dryRun && destSuccess > 0 {
			rec.Status = SpoolStatusProjected
			rec.ProjectedAt = now.UTC().Format(time.RFC3339)
			rec.ConflictCode = ""
			rec.ConflictTenants = nil
			rec.CandidateEntities = nil
			rec.UnownedGitHash = ""
			rec.DismissedAt = ""
			if opts.ResetManual {
				rec.AssignedBy = ""
				rec.ManualEntityID = ""
			}
			if sErr := SaveSpoolRecord(sp, rec); sErr != nil {
				return rep, fmt.Errorf("save projected spool record %s: %w", rec.SpoolRef, sErr)
			}
			removeHostUnattributedInbox(cat, rec.SpoolRef)
		}
	}

	// Phase 3: Execute durable WP3 cryptographic Purge with reason_class="reattribution"
	// on obsolete projections; pending_reattribute_purges.json & PendingPurgeEntities
	// are cleared ONLY AFTER each entity's Purge succeeds.
	if dryRun {
		for _, turnIDs := range purgePlan {
			rep.PurgedProjections += len(dedupeStrings(turnIDs))
		}
	} else if len(purgePlan) > 0 {
		purged, pWarns, pErr := replayPendingReattributePurges(ctx, svc, sp, cat, purgePlan)
		rep.PurgedProjections += purged
		rep.Warnings = append(rep.Warnings, pWarns...)
		if pErr != nil {
			return rep, pErr
		}
	}

	if !dryRun {
		if idx, iErr := loadOrBuildSpoolIndex(sp, false); iErr == nil && idx != nil {
			postProbe := computeUnattributedDirProbeFP(idx)
			linksDigest := ""
			if cat != nil {
				linksDigest = cat.HostLinksDigest
			}
			idx.LastAttribRule = AttribRuleVersion
			idx.LastAttribFP = initialCatFP
			idx.LastUnattribDirProbeFP = postProbe
			idx.LastEpoch = computeAttribEpoch(sp, initialCatFP, linksDigest, postProbe)
			_ = saveSpoolIndex(sp, idx)
			RefreshHealthResidueFromIndex(sp, idx)
		}
	}

	for eid := range affected {
		rep.AffectedEntityIDs = append(rep.AffectedEntityIDs, eid)
	}
	slices.Sort(rep.AffectedEntityIDs)
	return rep, nil
}

func turnV1FromSessionTurn(st bio.SessionTurn, ev map[string]any) TurnV1 {
	var parts []ContentPart
	if rawParts, ok := st.ContentObj["content_parts"].([]any); ok {
		for _, item := range rawParts {
			if m, ok := item.(map[string]any); ok {
				typ, _ := m["type"].(string)
				txt, _ := m["text"].(string)
				if typ == "" {
					typ = "text"
				}
				parts = append(parts, ContentPart{Type: typ, Text: txt})
			}
		}
	}
	if len(parts) == 0 && st.Content != "" {
		parts = []ContentPart{{Type: "text", Text: st.Content}}
	}
	var toolCalls []map[string]any
	if rawTC, ok := st.ContentObj["tool_calls"].([]any); ok {
		for _, item := range rawTC {
			if m, ok := item.(map[string]any); ok {
				toolCalls = append(toolCalls, m)
			}
		}
	}
	return TurnV1{
		Format:         TurnV1Format,
		Client:         st.Client,
		ConversationID: st.ConversationID,
		TurnIndex:      st.TurnIndex,
		Role:           st.Role,
		TS:             st.Timestamp,
		Completeness:   st.Completeness,
		ContentParts:   parts,
		Model:          st.Model,
		CWD:            mapStr(ev, "cwd"),
		WorkspaceURIs:  mapStringSlice(ev, "workspace_uris"),
		PathsTouched:   mapStringSlice(ev, "paths_touched"),
		ToolCalls:      toolCalls,
		EnvEntity:      mapStr(ev, "env_entity"),
		Title:          st.Title,
		Topic:          st.Topic,
		Summary:        st.Summary,
		Actor:          st.Actor,
		ActorRole:      st.ActorRole,
		Harness:        st.Harness,
		Scope:          st.Scope,
		Tags:           st.Tags,
		EvidenceRefs:   st.EvidenceRefs,
	}
}

func writeHostUnattributedInbox(cat *EntityCatalog, rec SpoolRecord) {
	if cat == nil || cat.HostEntity == nil || cat.HostEntity.PrivatePath == "" {
		return
	}
	inboxDir := filepath.Join(cat.HostEntity.PrivatePath, "unattributed_inbox")
	if err := os.MkdirAll(inboxDir, 0o700); err != nil {
		return
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return
	}
	_ = store.WriteFileAtomic(filepath.Join(inboxDir, rec.SpoolRef+".json"), append(raw, '\n'), 0o600)
}

func removeHostUnattributedInbox(cat *EntityCatalog, spoolRef string) {
	if cat == nil || cat.HostEntity == nil || cat.HostEntity.PrivatePath == "" || spoolRef == "" {
		return
	}
	_ = os.Remove(filepath.Join(cat.HostEntity.PrivatePath, "unattributed_inbox", spoolRef+".json"))
}

// DeriveSessionID produces a deterministic cross-filesystem-safe session ID
// (4..96 chars matching bio.IsSessionID) from (client, conversationID).
func DeriveSessionID(client, convID string) string {
	c := sanitizeSessionSeg(client)
	id := sanitizeSessionSeg(convID)
	if c == "" {
		c = "sess"
	}
	var candidate string
	if id == "" {
		candidate = c + "-session"
	} else if strings.HasPrefix(strings.ToLower(id), strings.ToLower(c)+"-") {
		candidate = id
	} else {
		candidate = c + "-" + id
	}
	if len(candidate) > 96 {
		sum := sha256.Sum256([]byte(client + "\x00" + convID))
		h := hex.EncodeToString(sum[:8])
		prefixLen := 96 - 1 - len(h)
		if prefixLen < 4 {
			prefixLen = 4
		}
		candidate = strings.TrimRight(candidate[:prefixLen], ".-_") + "-" + h
	}
	if !bio.IsSessionID(candidate) {
		sum := sha256.Sum256([]byte(client + "\x00" + convID))
		candidate = "s-" + hex.EncodeToString(sum[:12])
	}
	return candidate
}

func sanitizeSessionSeg(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), ".-_")
	for strings.Contains(out, "..") {
		out = strings.ReplaceAll(out, "..", "-")
	}
	return out
}

func sanitizeKeySegment(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == ':' || r == '/' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func matchedEntityIDs(matches []AttributionMatch) []string {
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, m.Entity.EntityID)
	}
	return out
}

func toAnyStrSlice(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range in {
		out = append(out, s)
	}
	return out
}

func cloneAnyMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in)+4)
	for k, v := range in {
		out[k] = v
	}
	return out
}
