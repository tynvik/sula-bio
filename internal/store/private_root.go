package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"runtime"
	"strings"
)

// PrivateRootMode identifies which of the three deterministic placement modes
// resolved PrivateRoot(eid) per SPEC-1.0 §3.1.
type PrivateRootMode string

const (
	// PrivateModeGitCommon is Mode (i): <git-common-dir>/sula-bio/e/<eid>/.
	PrivateModeGitCommon PrivateRootMode = "git-common-dir"
	// PrivateModeColocated is Mode (ii): <entity_root>/.sula-bio/private/.
	PrivateModeColocated PrivateRootMode = "colocated"
	// PrivateModeExternal is Mode (iii): host placement.json override under $SULA_BIO_DATA/e/<eid>/ (or explicit private_root).
	PrivateModeExternal PrivateRootMode = "external"
)

// Shared Plane scaffolding hygiene files (SPEC-1.0 §3.2).
const (
	SharedGitignore = "# Sula Bio private, rebuildable, transient, and OS parasite files (never commit)\n" +
		"private/\nviews/\nlocal/\nlocks/\nsessions/\nprobe-cache.json\n" +
		"*.tmp\n*.corrupt-*\n._*\n.DS_Store\nThumbs.db\n.nfs*\n.smbdelete*\n*.sync-conflict-*\n"

	SharedGitattributes = "# Sula Bio ledger files are SHA-256 hash-sealed with canonical LF line endings.\n" +
		"# Fold PR diffs and prevent Git core.autocrlf from rewriting bytes on checkout.\n" +
		".sula-bio/** linguist-generated=true\n" +
		"* -text\n"

	SharedIgnore = "# Exclude Sula Bio ledger shards from standard code search tools (rg, fd)\n" +
		"entries/\nlaws/\nsignals/\nerasures/\nproposals/\n"
)

// PlacementRule defines one host-local sandbox placement override in placement.json.
type PlacementRule struct {
	EntityID    string `json:"entity_id,omitempty"`
	EID         string `json:"eid,omitempty"`
	PathPrefix  string `json:"path_prefix,omitempty"`
	EntityRoot  string `json:"entity_root,omitempty"`
	Mode        string `json:"mode"`
	PrivateRoot string `json:"private_root,omitempty"`
}

// PlacementConfig is the schema of $SULA_BIO_CONFIG/placement.json.
type PlacementConfig struct {
	Format   string          `json:"format,omitempty"`
	Rules    []PlacementRule `json:"rules,omitempty"`
	Entities []PlacementRule `json:"entities,omitempty"`
	Entries  []PlacementRule `json:"entries,omitempty"`
}

// PrivateRootResolution records the resolved PrivateRoot(eid) path and metadata.
type PrivateRootResolution struct {
	Path         string          `json:"path"`
	Mode         PrivateRootMode `json:"mode"`
	GitRepoRoot  string          `json:"git_repo_root,omitempty"`
	GitDir       string          `json:"git_dir,omitempty"`
	GitCommonDir string          `json:"git_common_dir,omitempty"`
	IsWorktree   bool            `json:"is_worktree,omitempty"`
	MatchedRule  string          `json:"matched_rule,omitempty"`
}

// PrivateRootOptions configures pure-filesystem PrivateRoot(eid) resolution.
type PrivateRootOptions struct {
	EntityRoot    string
	LedgerDir     string
	EntityID      string
	HostConfigDir string
	HostDataDir   string
	UserHome      string
	CeilingDir    string // Optional upward walk boundary for tests or sandboxes.
}

// GitWorktreeState captures pure-file Git repository and per-worktree state
// with zero subprocess invocations (SPEC-1.0 §3.1 & §3.4).
type GitWorktreeState struct {
	IsGit        bool   `json:"is_git"`
	RepoRoot     string `json:"repo_root,omitempty"`
	GitDir       string `json:"git_dir,omitempty"`
	GitCommonDir string `json:"git_common_dir,omitempty"`
	IsWorktree   bool   `json:"is_worktree,omitempty"`
	Detached     bool   `json:"detached"`
	Branch       string `json:"branch,omitempty"`
	HeadSHA      string `json:"head_sha,omitempty"`
	ShortSHA     string `json:"short_sha,omitempty"`
	InProgressOp string `json:"in_progress_op,omitempty"` // "", "rebase", "merge", "bisect"
}

// BlocksSharedWrite reports whether Shared-Plane working tree writes must be
// staged as pending in PrivateRoot/journal/ instead of dirtying the working tree.
func (g GitWorktreeState) BlocksSharedWrite() bool {
	return g.IsGit && (g.Detached || g.InProgressOp != "")
}

// Banner returns the SPEC-1.0 §3.4 diagnostic header for detached HEAD or
// in-progress Git history operations, or "" on a clean attached branch.
func (g GitWorktreeState) Banner() string {
	if !g.BlocksSharedWrite() {
		return ""
	}
	sha := g.ShortSHA
	if sha == "" {
		sha = "HEAD"
	}
	if g.Detached {
		return fmt.Sprintf("detached @ %s: historical memory view", sha)
	}
	return fmt.Sprintf("detached @ %s (%s in progress): historical memory view", sha, g.InProgressOp)
}

// DefaultConfigDir resolves $SULA_BIO_CONFIG per SPEC-1.0 §3.1:
//   - $SULA_BIO_CONFIG if set
//   - $XDG_CONFIG_HOME/sula-bio on Unix when set (and userHome is empty)
//   - %APPDATA%\sula-bio on Windows
//   - ~/Library/Application Support/sula-bio on macOS
//   - ~/.config/sula-bio on Linux/*BSD
func DefaultConfigDir(userHome string) string {
	if env := strings.TrimSpace(os.Getenv("SULA_BIO_CONFIG")); env != "" && userHome == "" {
		return filepath.Clean(env)
	}
	if userHome == "" {
		if runtime.GOOS != "windows" {
			if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" && filepath.IsAbs(xdg) {
				return filepath.Join(xdg, "sula-bio")
			}
		} else {
			if appdata := strings.TrimSpace(os.Getenv("APPDATA")); appdata != "" {
				return filepath.Join(appdata, "sula-bio")
			}
		}
		if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
			userHome = h
		}
	}
	if userHome == "" {
		return ""
	}
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(userHome, "AppData", "Roaming", "sula-bio")
	case "darwin":
		return filepath.Join(userHome, "Library", "Application Support", "sula-bio")
	default:
		return filepath.Join(userHome, ".config", "sula-bio")
	}
}

// DefaultDataDir resolves $SULA_BIO_DATA per SPEC-1.0 §3.1:
//   - $SULA_BIO_DATA if set
//   - $XDG_DATA_HOME/sula-bio on Unix when set (and userHome is empty)
//   - %LOCALAPPDATA%\sula-bio on Windows
//   - ~/Library/Application Support/sula-bio/data on macOS
//   - ~/.local/share/sula-bio on Linux/*BSD
func DefaultDataDir(userHome string) string {
	if env := strings.TrimSpace(os.Getenv("SULA_BIO_DATA")); env != "" && userHome == "" {
		return filepath.Clean(env)
	}
	if userHome == "" {
		if runtime.GOOS != "windows" {
			if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" && filepath.IsAbs(xdg) {
				return filepath.Join(xdg, "sula-bio")
			}
		} else {
			if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
				return filepath.Join(local, "sula-bio")
			}
		}
		if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
			userHome = h
		}
	}
	if userHome == "" {
		return ""
	}
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(userHome, "AppData", "Local", "sula-bio")
	case "darwin":
		return filepath.Join(userHome, "Library", "Application Support", "sula-bio", "data")
	default:
		return filepath.Join(userHome, ".local", "share", "sula-bio")
	}
}

// ResolvePrivateRoot resolves PrivateRoot(eid) purely via filesystem inspection
// (ZERO subprocesses) in strict SPEC-1.0 §3.1 precedence order:
//  1. Mode (iii) Host Sandbox Override ($SULA_BIO_CONFIG/placement.json)
//  2. Mode (i)   Git Common-Dir Placement (<git_common_dir>/sula-bio/e/<eid>/)
//  3. Mode (ii)  Colocated Placement (<entity_root>/.sula-bio/private/)
func ResolvePrivateRoot(entityDir, eid, hostConfigDir, hostDataDir string) (PrivateRootResolution, error) {
	return ResolvePrivateRootWithOptions(PrivateRootOptions{
		EntityRoot:    entityDir,
		EntityID:      eid,
		HostConfigDir: hostConfigDir,
		HostDataDir:   hostDataDir,
	})
}

// ResolvePrivateRootForLedger resolves PrivateRoot(eid) given a ledger directory
// (either <entity_root>/.sula-bio or a standalone ledger directory).
func ResolvePrivateRootForLedger(ledgerDir, eid, hostConfigDir, hostDataDir, userHome string) (PrivateRootResolution, error) {
	absLedger, err := filepath.Abs(ledgerDir)
	if err != nil {
		return PrivateRootResolution{}, err
	}
	absLedger = filepath.Clean(absLedger)
	entityRoot := absLedger
	if filepath.Base(absLedger) == ".sula-bio" {
		entityRoot = filepath.Dir(absLedger)
	}
	return ResolvePrivateRootWithOptions(PrivateRootOptions{
		EntityRoot:    entityRoot,
		LedgerDir:     absLedger,
		EntityID:      eid,
		HostConfigDir: hostConfigDir,
		HostDataDir:   hostDataDir,
		UserHome:      userHome,
	})
}

// ResolvePrivateRootWithOptions resolves PrivateRoot(eid) with explicit options.
func ResolvePrivateRootWithOptions(opts PrivateRootOptions) (PrivateRootResolution, error) {
	if strings.TrimSpace(opts.EntityRoot) == "" {
		return PrivateRootResolution{}, &Error{Code: "E_INVALID_REQUEST", Message: "entity root required to resolve PrivateRoot"}
	}
	absEntity, err := filepath.Abs(opts.EntityRoot)
	if err != nil {
		return PrivateRootResolution{}, err
	}
	absEntity = CanonicalPath(absEntity)

	if opts.EntityID != "" && !isSafeSinglePathSegment(opts.EntityID) {
		return PrivateRootResolution{}, &Error{Code: "E_FS_UNSAFE", Message: "unsafe entity_id segment in PrivateRoot resolution"}
	}

	cfgDir := strings.TrimSpace(opts.HostConfigDir)
	if cfgDir == "" {
		cfgDir = DefaultConfigDir(opts.UserHome)
	}
	dataDir := strings.TrimSpace(opts.HostDataDir)
	if dataDir == "" {
		dataDir = DefaultDataDir(opts.UserHome)
	}

	// Inspect Git common-dir metadata once (pure filesystem, zero subprocesses)
	// so sibling-worktree callers get GitCommonDir metadata even under Mode (iii).
	gitInfo := findGitDirPure(absEntity, opts.CeilingDir)

	// 1. Mode (iii) — Host Sandbox Override ($SULA_BIO_CONFIG/placement.json).
	// Hard Security Rule: tracked repository files MUST NEVER override PrivateRoot.
	if cfgDir != "" {
		if rule, matchedBy, ok := matchHostPlacement(cfgDir, absEntity, opts.EntityID); ok {
			privPath := strings.TrimSpace(rule.PrivateRoot)
			if privPath != "" {
				if !filepath.IsAbs(privPath) {
					return PrivateRootResolution{}, &Error{Code: "E_FS_UNSAFE", Message: "placement.json private_root must be absolute"}
				}
				privPath = filepath.Clean(privPath)
			} else {
				if dataDir == "" {
					return PrivateRootResolution{}, &Error{Code: "E_INVALID_REQUEST", Message: "cannot resolve SULA_BIO_DATA for external placement"}
				}
				if opts.EntityID == "" {
					return PrivateRootResolution{}, &Error{Code: "E_INVALID_REQUEST", Message: "entity_id required for external placement without explicit private_root"}
				}
				privPath = filepath.Join(filepath.Clean(dataDir), "e", opts.EntityID)
			}
			return PrivateRootResolution{
				Path:         privPath,
				Mode:         PrivateModeExternal,
				GitRepoRoot:  gitInfo.repoRoot,
				GitDir:       gitInfo.gitDir,
				GitCommonDir: gitInfo.gitCommonDir,
				IsWorktree:   gitInfo.isWorktree,
				MatchedRule:  matchedBy,
			}, nil
		}
	}

	// 2. Mode (i) — Git Common-Dir Placement: <git_common_dir>/sula-bio/e/<eid>/.
	if gitInfo.found && opts.EntityID != "" {
		return PrivateRootResolution{
			Path:         filepath.Join(gitInfo.gitCommonDir, "sula-bio", "e", opts.EntityID),
			Mode:         PrivateModeGitCommon,
			GitRepoRoot:  gitInfo.repoRoot,
			GitDir:       gitInfo.gitDir,
			GitCommonDir: gitInfo.gitCommonDir,
			IsWorktree:   gitInfo.isWorktree,
		}, nil
	}

	// 3. Mode (ii) — Colocated Placement: <entity_root>/.sula-bio/private/.
	colocated := filepath.Join(absEntity, ".sula-bio", "private")
	if strings.TrimSpace(opts.LedgerDir) != "" {
		colocated = filepath.Join(filepath.Clean(opts.LedgerDir), "private")
	}
	return PrivateRootResolution{
		Path:         colocated,
		Mode:         PrivateModeColocated,
		GitRepoRoot:  gitInfo.repoRoot,
		GitDir:       gitInfo.gitDir,
		GitCommonDir: gitInfo.gitCommonDir,
		IsWorktree:   gitInfo.isWorktree,
	}, nil
}

func isSafeSinglePathSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." || containsControlOrNul(seg) {
		return false
	}
	return !strings.ContainsAny(seg, `/\`) && !HasWindowsDrivePrefix(seg)
}

// ResolvePrivateRootStrictForPurge resolves PrivateRoot(eid) for cryptographic
// purge inbox discovery with strict fail-closed guarantees (Phase 10 S0-B):
//   1. Single-handle pinned read + validation + matching of $SULA_BIO_CONFIG/placement.json
//      (rejecting symlinks, non-regular/oversized files, null, trailing tokens, or corrupt JSON).
//   2. If no higher-priority explicit placement rule matched, walks upward from
//      EntityRoot to CeilingDir checking each directory and .git entry strictly:
//      distinguishes clean os.ErrNotExist (no Git) from a found/unreadable/symlinked
//      .git or broken/empty/symlinked gitdir/commondir, failing closed immediately
//      instead of walking past or falling back to colocated placement.
func ResolvePrivateRootStrictForPurge(opts PrivateRootOptions) (PrivateRootResolution, error) {
	if strings.TrimSpace(opts.EntityRoot) == "" {
		return PrivateRootResolution{}, &Error{Code: "E_INVALID_REQUEST", Message: "entity root required to resolve PrivateRoot"}
	}
	absEntityRaw, err := filepath.Abs(opts.EntityRoot)
	if err != nil {
		return PrivateRootResolution{}, err
	}
	absEntityRaw = filepath.Clean(absEntityRaw)
	if st, lErr := os.Lstat(absEntityRaw); lErr != nil {
		return PrivateRootResolution{}, lErr
	} else if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return PrivateRootResolution{}, &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("entity root %q must be a real directory", absEntityRaw)}
	}
	absEntity := CanonicalPath(absEntityRaw)

	if strings.TrimSpace(opts.EntityID) == "" || !isSafeSinglePathSegment(opts.EntityID) {
		return PrivateRootResolution{}, &Error{Code: "E_FS_UNSAFE", Message: "valid entity_id required in strict PrivateRoot resolution"}
	}

	cfgDir := strings.TrimSpace(opts.HostConfigDir)
	if cfgDir == "" {
		cfgDir = DefaultConfigDir(opts.UserHome)
	}
	dataDir := strings.TrimSpace(opts.HostDataDir)
	if dataDir == "" {
		dataDir = DefaultDataDir(opts.UserHome)
	}

	// 1. Mode (iii) — Host Sandbox Override ($SULA_BIO_CONFIG/placement.json) via single pinned fd.
	if cfgDir != "" {
		rule, matchedBy, ok, pErr := matchHostPlacementStrict(cfgDir, absEntity, opts.EntityID)
		if pErr != nil {
			return PrivateRootResolution{}, pErr
		}
		if ok {
			privPath := strings.TrimSpace(rule.PrivateRoot)
			if privPath != "" {
				if !filepath.IsAbs(privPath) {
					return PrivateRootResolution{}, &Error{Code: "E_FS_UNSAFE", Message: "placement.json private_root must be absolute"}
				}
				privPath = filepath.Clean(privPath)
			} else {
				if dataDir == "" {
					return PrivateRootResolution{}, &Error{Code: "E_INVALID_REQUEST", Message: "cannot resolve SULA_BIO_DATA for external placement"}
				}
				privPath = filepath.Join(filepath.Clean(dataDir), "e", opts.EntityID)
			}
			return PrivateRootResolution{
				Path:        privPath,
				Mode:        PrivateModeExternal,
				MatchedRule: matchedBy,
			}, nil
		}
	}

	// 2. Mode (i) — Strict Git Common-Dir Placement: distinguish "no .git" from "corrupt/unreadable .git/commondir".
	gitInfo, gErr := findGitDirPureStrict(absEntity, opts.CeilingDir)
	if gErr != nil {
		return PrivateRootResolution{}, gErr
	}
	if gitInfo.found {
		return PrivateRootResolution{
			Path:         filepath.Join(gitInfo.gitCommonDir, "sula-bio", "e", opts.EntityID),
			Mode:         PrivateModeGitCommon,
			GitRepoRoot:  gitInfo.repoRoot,
			GitDir:       gitInfo.gitDir,
			GitCommonDir: gitInfo.gitCommonDir,
			IsWorktree:   gitInfo.isWorktree,
		}, nil
	}

	// 3. Mode (ii) — Colocated Placement: only reached when no external rule matched AND no .git exists up to ceiling.
	colocated := filepath.Join(absEntity, ".sula-bio", "private")
	if strings.TrimSpace(opts.LedgerDir) != "" {
		colocated = filepath.Join(filepath.Clean(opts.LedgerDir), "private")
	}
	return PrivateRootResolution{
		Path: colocated,
		Mode: PrivateModeColocated,
	}, nil
}

// matchHostPlacementStrict opens $SULA_BIO_CONFIG/placement.json ONCE via a
// pinned O_NOFOLLOW handle, strictly validates JSON syntax (no null/trailing
// tokens/oversize/symlinks), and performs rule matching in memory on that single read.
func matchHostPlacementStrict(hostConfigDir, canonicalEntityRoot, eid string) (PlacementRule, string, bool, error) {
	absCfg, err := filepath.Abs(strings.TrimSpace(hostConfigDir))
	if err != nil {
		return PlacementRule{}, "", false, err
	}
	absCfg = filepath.Clean(absCfg)
	stCfg, err := os.Lstat(absCfg)
	if errors.Is(err, os.ErrNotExist) {
		return PlacementRule{}, "", false, nil
	}
	if err != nil {
		return PlacementRule{}, "", false, err
	}
	if stCfg.Mode()&os.ModeSymlink != 0 || !stCfg.IsDir() {
		return PlacementRule{}, "", false, &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("host config dir %q must be a real directory", absCfg)}
	}
	root, err := OpenDirPinned(absCfg)
	if err != nil {
		return PlacementRule{}, "", false, err
	}
	defer root.Close()
	raw, err := ReadRegularBounded(root, "placement.json", 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return PlacementRule{}, "", false, nil
	}
	if err != nil {
		return PlacementRule{}, "", false, err
	}
	rules, err := parsePlacementRulesStrict(raw)
	if err != nil {
		return PlacementRule{}, "", false, err
	}
	rule, matchedBy, ok := matchPlacementRules(rules, canonicalEntityRoot, eid)
	return rule, matchedBy, ok, nil
}

func parsePlacementRulesStrict(raw []byte) ([]PlacementRule, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, &Error{Code: "E_CORRUPT_CONFIG", Message: "corrupt placement.json: empty file"}
	}
	switch trimmed[0] {
	case '{':
		var cfg PlacementConfig
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		if err := dec.Decode(&cfg); err != nil {
			return nil, &Error{Code: "E_CORRUPT_CONFIG", Message: "corrupt placement.json: " + err.Error()}
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			return nil, &Error{Code: "E_CORRUPT_CONFIG", Message: "corrupt placement.json: trailing tokens"}
		}
		out := make([]PlacementRule, 0, len(cfg.Rules)+len(cfg.Entities)+len(cfg.Entries))
		out = append(out, cfg.Rules...)
		out = append(out, cfg.Entities...)
		out = append(out, cfg.Entries...)
		return out, nil
	case '[':
		var list []PlacementRule
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		if err := dec.Decode(&list); err != nil {
			return nil, &Error{Code: "E_CORRUPT_CONFIG", Message: "corrupt placement.json: " + err.Error()}
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			return nil, &Error{Code: "E_CORRUPT_CONFIG", Message: "corrupt placement.json: trailing tokens"}
		}
		return list, nil
	default:
		return nil, &Error{Code: "E_CORRUPT_CONFIG", Message: "corrupt placement.json: expected JSON object or array"}
	}
}

func matchPlacementRules(rules []PlacementRule, canonicalEntityRoot, eid string) (PlacementRule, string, bool) {
	if len(rules) == 0 {
		return PlacementRule{}, "", false
	}
	// Exact EID match takes priority over path prefix match.
	if eid != "" {
		for _, r := range rules {
			if !strings.EqualFold(strings.TrimSpace(r.Mode), "external") {
				continue
			}
			ruleEID := strings.TrimSpace(r.EntityID)
			if ruleEID == "" {
				ruleEID = strings.TrimSpace(r.EID)
			}
			if ruleEID != "" && ruleEID == eid {
				return r, "eid:" + eid, true
			}
		}
	}
	// Longest canonical path-prefix match.
	var best PlacementRule
	bestLen := -1
	bestPrefix := ""
	for _, r := range rules {
		if !strings.EqualFold(strings.TrimSpace(r.Mode), "external") {
			continue
		}
		prefix := strings.TrimSpace(r.PathPrefix)
		if prefix == "" {
			prefix = strings.TrimSpace(r.EntityRoot)
		}
		if prefix == "" {
			continue
		}
		canonPrefix := CanonicalPath(prefix)
		if IsSameOrDescendant(canonPrefix, canonicalEntityRoot) && len(canonPrefix) > bestLen {
			best = r
			bestLen = len(canonPrefix)
			bestPrefix = canonPrefix
		}
	}
	if bestLen >= 0 {
		return best, "path_prefix:" + bestPrefix, true
	}
	return PlacementRule{}, "", false
}

func findGitDirPureStrict(startDir, ceilingDir string) (pureGitInfo, error) {
	absStart, err := filepath.Abs(startDir)
	if err != nil {
		return pureGitInfo{}, err
	}
	cur := filepath.Clean(absStart)
	var canonCeiling string
	if strings.TrimSpace(ceilingDir) != "" {
		canonCeiling = CanonicalPath(ceilingDir)
	}
	startSt, err := os.Lstat(cur)
	if err != nil {
		return pureGitInfo{}, err
	}
	if startSt.Mode()&os.ModeSymlink != 0 || !startSt.IsDir() {
		return pureGitInfo{}, &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("git discovery start dir %q must be a real directory", cur)}
	}
	startDev, hasStartDev := FileDev(startSt)

	for depth := 0; depth < 256; depth++ {
		stCur, cErr := os.Lstat(cur)
		if cErr != nil {
			return pureGitInfo{}, cErr
		}
		if stCur.Mode()&os.ModeSymlink != 0 || !stCur.IsDir() {
			return pureGitInfo{}, &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("git discovery ancestor %q must be a real directory", cur)}
		}
		if hasStartDev {
			if curDev, ok := FileDev(stCur); ok && curDev != startDev {
				break
			}
		}
		dotGit := filepath.Join(cur, ".git")
		st, gErr := os.Lstat(dotGit)
		if gErr == nil {
			if st.Mode()&os.ModeSymlink != 0 {
				return pureGitInfo{}, &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("symbolic link rejected at %q", dotGit)}
			}
			if st.IsDir() {
				canonGit := CanonicalPath(dotGit)
				return pureGitInfo{
					found:        true,
					repoRoot:     CanonicalPath(cur),
					gitDir:       canonGit,
					gitCommonDir: canonGit,
					isWorktree:   false,
				}, nil
			}
			if st.Mode().IsRegular() {
				gd, gcd, pErr := parseGitFileAndCommonDirStrict(cur, dotGit)
				if pErr != nil {
					return pureGitInfo{}, pErr
				}
				return pureGitInfo{
					found:        true,
					repoRoot:     CanonicalPath(cur),
					gitDir:       gd,
					gitCommonDir: gcd,
					isWorktree:   !SamePath(gd, gcd),
				}, nil
			}
			return pureGitInfo{}, &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("unsupported non-regular .git entry at %q", dotGit)}
		}
		if !errors.Is(gErr, os.ErrNotExist) {
			return pureGitInfo{}, fmt.Errorf("inspect %q: %w", dotGit, gErr)
		}
		if canonCeiling != "" && SamePath(cur, canonCeiling) {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return pureGitInfo{}, nil
}

func readSmallRegularPinned(dirPath, name string, maxBytes int64) ([]byte, error) {
	root, err := OpenDirPinned(dirPath)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return ReadRegularBounded(root, name, maxBytes)
}

func parseGitFileAndCommonDirStrict(repoRoot, dotGitFile string) (gitDir, gitCommonDir string, err error) {
	raw, err := readSmallRegularPinned(repoRoot, ".git", 8192)
	if err != nil {
		return "", "", fmt.Errorf("read %q: %w", dotGitFile, err)
	}
	line := strings.TrimSpace(string(raw))
	if idx := strings.IndexAny(line, "\r\n"); idx >= 0 {
		line = line[:idx]
	}
	if !strings.HasPrefix(line, "gitdir:") {
		return "", "", &Error{Code: "E_CORRUPT_CONFIG", Message: fmt.Sprintf("malformed .git file %q: missing gitdir prefix", dotGitFile)}
	}
	target := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
	if target == "" || containsControlOrNul(target) {
		return "", "", &Error{Code: "E_CORRUPT_CONFIG", Message: fmt.Sprintf("malformed .git file %q: empty or unsafe gitdir target", dotGitFile)}
	}
	gdRaw := target
	if !filepath.IsAbs(gdRaw) {
		gdRaw = filepath.Join(repoRoot, gdRaw)
	}
	gdRaw = filepath.Clean(gdRaw)
	st, err := os.Lstat(gdRaw)
	if err != nil {
		return "", "", fmt.Errorf("stat gitdir %q: %w", gdRaw, err)
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return "", "", &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("gitdir %q must be a real non-symlink directory", gdRaw)}
	}
	gd := CanonicalPath(gdRaw)
	if _, err := readSmallRegularPinned(gdRaw, "HEAD", 4096); err != nil {
		return "", "", fmt.Errorf("verify gitdir HEAD in %q: %w", gdRaw, err)
	}

	// Case A: Linked Git worktree (<commondir>/worktrees/<name>).
	wtParentRaw := filepath.Dir(gdRaw)
	wtParentSt, wtErr := os.Lstat(wtParentRaw)
	if wtErr != nil {
		return "", "", fmt.Errorf("stat gitdir parent %q: %w", wtParentRaw, wtErr)
	}
	if wtParentSt.Mode()&os.ModeSymlink != 0 {
		return "", "", &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("gitdir parent %q must not be a symlink", wtParentRaw)}
	}
	if wtParentSt.IsDir() && filepath.Base(wtParentRaw) == "worktrees" {
		craw, err := readSmallRegularPinned(gdRaw, "commondir", 8192)
		if err != nil {
			return "", "", fmt.Errorf("read worktree commondir in %q: %w", gdRaw, err)
		}
		ctarget := strings.Trim(string(craw), " \t\r\n")
		if ctarget == "" || containsControlOrNul(ctarget) {
			return "", "", &Error{Code: "E_CORRUPT_CONFIG", Message: fmt.Sprintf("empty or unsafe worktree commondir in %q", gdRaw)}
		}
		if !filepath.IsAbs(ctarget) {
			ctarget = filepath.Join(gdRaw, ctarget)
		}
		ctarget = filepath.Clean(ctarget)
		cst, cErr := os.Lstat(ctarget)
		if cErr != nil {
			return "", "", fmt.Errorf("stat worktree commondir target %q: %w", ctarget, cErr)
		}
		if cst.Mode()&os.ModeSymlink != 0 || !cst.IsDir() {
			return "", "", &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("worktree commondir target %q must be a real directory", ctarget)}
		}
		gcd := CanonicalPath(ctarget)
		expectedCommon := CanonicalPath(filepath.Dir(wtParentRaw))
		if !SamePath(gcd, expectedCommon) {
			return "", "", &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("worktree commondir %q escapes expected parent %q", gcd, expectedCommon)}
		}
		if _, err := readSmallRegularPinned(ctarget, "HEAD", 4096); err != nil {
			return "", "", fmt.Errorf("verify commondir HEAD in %q: %w", ctarget, err)
		}
		backFile := filepath.Join(gdRaw, "gitdir")
		if backSt, bErr := os.Lstat(backFile); bErr == nil {
			if backSt.Mode()&os.ModeSymlink != 0 || !backSt.Mode().IsRegular() {
				return "", "", &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("worktree back-reference %q must be a regular file", backFile)}
			}
			braw, bErr := readSmallRegularPinned(gdRaw, "gitdir", 8192)
			if bErr != nil {
				return "", "", fmt.Errorf("read worktree back-reference %q: %w", backFile, bErr)
			}
			bline := strings.Trim(string(braw), " \t\r\n")
			if bline == "" || containsControlOrNul(bline) {
				return "", "", &Error{Code: "E_CORRUPT_CONFIG", Message: fmt.Sprintf("invalid worktree back-reference %q", backFile)}
			}
			bp := bline
			if !filepath.IsAbs(bp) {
				bp = filepath.Join(gdRaw, bp)
			}
			bp = CanonicalPath(filepath.Clean(bp))
			if !SamePath(bp, CanonicalPath(dotGitFile)) {
				return "", "", &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("worktree back-reference %q does not match %q", bp, dotGitFile)}
			}
		} else if !errors.Is(bErr, os.ErrNotExist) {
			return "", "", fmt.Errorf("stat worktree back-reference %q: %w", backFile, bErr)
		}
		return gd, gcd, nil
	}

	// Case B: Legitimate Git submodule (<superproject>/.git/modules/<name>) with no commondir override.
	if _, cErr := os.Lstat(filepath.Join(gdRaw, "commondir")); !errors.Is(cErr, os.ErrNotExist) {
		return "", "", &Error{Code: "E_CORRUPT_CONFIG", Message: fmt.Sprintf("unexpected commondir in non-worktree gitdir %q", gdRaw)}
	}
	slashed := filepath.ToSlash(gd)
	if idx := strings.Index(slashed, "/.git/modules/"); idx > 0 {
		superRoot := CanonicalPath(filepath.FromSlash(slashed[:idx]))
		if IsSameOrDescendant(superRoot, CanonicalPath(repoRoot)) {
			return gd, gd, nil
		}
	}
	return "", "", &Error{Code: "E_CORRUPT_CONFIG", Message: fmt.Sprintf("unrecognized gitdir layout %q referenced by %q", gd, dotGitFile)}
}

func matchHostPlacement(hostConfigDir, canonicalEntityRoot, eid string) (PlacementRule, string, bool) {
	p := filepath.Join(filepath.Clean(hostConfigDir), "placement.json")
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return PlacementRule{}, "", false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return PlacementRule{}, "", false
	}
	rules := parsePlacementRules(raw)
	if len(rules) == 0 {
		return PlacementRule{}, "", false
	}
	// Exact EID match takes priority over path prefix match.
	if eid != "" {
		for _, r := range rules {
			if !strings.EqualFold(strings.TrimSpace(r.Mode), "external") {
				continue
			}
			ruleEID := strings.TrimSpace(r.EntityID)
			if ruleEID == "" {
				ruleEID = strings.TrimSpace(r.EID)
			}
			if ruleEID != "" && ruleEID == eid {
				return r, "eid:" + eid, true
			}
		}
	}
	// Longest canonical path-prefix match.
	var best PlacementRule
	bestLen := -1
	bestPrefix := ""
	for _, r := range rules {
		if !strings.EqualFold(strings.TrimSpace(r.Mode), "external") {
			continue
		}
		prefix := strings.TrimSpace(r.PathPrefix)
		if prefix == "" {
			prefix = strings.TrimSpace(r.EntityRoot)
		}
		if prefix == "" {
			continue
		}
		canonPrefix := CanonicalPath(prefix)
		if IsSameOrDescendant(canonPrefix, canonicalEntityRoot) && len(canonPrefix) > bestLen {
			best = r
			bestLen = len(canonPrefix)
			bestPrefix = canonPrefix
		}
	}
	if bestLen >= 0 {
		return best, "path_prefix:" + bestPrefix, true
	}
	return PlacementRule{}, "", false
}

func parsePlacementRules(raw []byte) []PlacementRule {
	var cfg PlacementConfig
	if err := json.Unmarshal(raw, &cfg); err == nil {
		out := make([]PlacementRule, 0, len(cfg.Rules)+len(cfg.Entities)+len(cfg.Entries))
		out = append(out, cfg.Rules...)
		out = append(out, cfg.Entities...)
		out = append(out, cfg.Entries...)
		if len(out) > 0 {
			return out
		}
	}
	var list []PlacementRule
	if err := json.Unmarshal(raw, &list); err == nil && len(list) > 0 {
		return list
	}
	return nil
}

type pureGitInfo struct {
	found        bool
	repoRoot     string
	gitDir       string
	gitCommonDir string
	isWorktree   bool
}

func findGitDirPure(startDir, ceilingDir string) pureGitInfo {
	absStart, err := filepath.Abs(startDir)
	if err != nil {
		return pureGitInfo{}
	}
	cur := filepath.Clean(absStart)
	var canonCeiling string
	if strings.TrimSpace(ceilingDir) != "" {
		canonCeiling = CanonicalPath(ceilingDir)
	}
	var startDev uint64
	var hasStartDev bool
	if st, err := os.Stat(cur); err == nil {
		startDev, hasStartDev = FileDev(st)
	}

	for depth := 0; depth < 256; depth++ {
		if hasStartDev {
			if st, err := os.Stat(cur); err == nil {
				if curDev, ok := FileDev(st); ok && curDev != startDev {
					break
				}
			}
		}
		dotGit := filepath.Join(cur, ".git")
		if st, err := os.Lstat(dotGit); err == nil {
			if st.IsDir() {
				canonGit := CanonicalPath(dotGit)
				return pureGitInfo{
					found:        true,
					repoRoot:     CanonicalPath(cur),
					gitDir:       canonGit,
					gitCommonDir: canonGit,
					isWorktree:   false,
				}
			}
			if st.Mode().IsRegular() {
				if gd, gcd, ok := parseGitFileAndCommonDir(cur, dotGit); ok {
					return pureGitInfo{
						found:        true,
						repoRoot:     CanonicalPath(cur),
						gitDir:       gd,
						gitCommonDir: gcd,
						isWorktree:   !SamePath(gd, gcd),
					}
				}
			}
		}
		if canonCeiling != "" && SamePath(cur, canonCeiling) {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return pureGitInfo{}
}

func readSmallRegularFile(path string, maxBytes int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxBytes {
		return nil, errors.New("not a small regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, errors.New("file read exceeds limit")
	}
	return data, nil
}

func parseGitFileAndCommonDir(repoRoot, dotGitFile string) (gitDir, gitCommonDir string, ok bool) {
	raw, err := readSmallRegularFile(dotGitFile, 8192)
	if err != nil {
		return "", "", false
	}
	line := strings.TrimSpace(string(raw))
	if idx := strings.IndexAny(line, "\r\n"); idx >= 0 {
		line = line[:idx]
	}
	if !strings.HasPrefix(line, "gitdir:") {
		return "", "", false
	}
	target := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
	if target == "" || containsControlOrNul(target) {
		return "", "", false
	}
	gdRaw := target
	if !filepath.IsAbs(gdRaw) {
		gdRaw = filepath.Join(repoRoot, gdRaw)
	}
	gdRaw = filepath.Clean(gdRaw)
	// Reject symlinks on the target gitdir itself (never follow untrusted .git pointers via os.Stat).
	st, err := os.Lstat(gdRaw)
	if err != nil || !st.IsDir() {
		return "", "", false
	}
	gd := CanonicalPath(gdRaw)
	// Every valid gitdir must contain a regular HEAD file.
	if _, err := readSmallRegularFile(filepath.Join(gd, "HEAD"), 4096); err != nil {
		return "", "", false
	}

	// Case A: Linked Git worktree (<commondir>/worktrees/<name>).
	wtParentRaw := filepath.Dir(gdRaw)
	wtParentSt, wtErr := os.Lstat(wtParentRaw)
	if wtErr == nil && wtParentSt.IsDir() && filepath.Base(wtParentRaw) == "worktrees" {
		commonFile := filepath.Join(gd, "commondir")
		craw, err := readSmallRegularFile(commonFile, 8192)
		if err != nil {
			return "", "", false
		}
		ctarget := strings.Trim(string(craw), " \t\r\n")
		if ctarget == "" || containsControlOrNul(ctarget) {
			return "", "", false
		}
		if !filepath.IsAbs(ctarget) {
			ctarget = filepath.Join(gdRaw, ctarget)
		}
		ctarget = filepath.Clean(ctarget)
		cst, cErr := os.Lstat(ctarget)
		if cErr != nil || !cst.IsDir() {
			return "", "", false
		}
		gcd := CanonicalPath(ctarget)
		// Structural invariant: commondir MUST resolve strictly to the parent of worktrees/
		// (i.e., <gcd>/worktrees/<name> == <gd>), blocking arbitrary commondir traversal escapes.
		expectedCommon := CanonicalPath(filepath.Dir(wtParentRaw))
		if !SamePath(gcd, expectedCommon) {
			return "", "", false
		}
		// Common dir must itself be a real git directory containing a regular HEAD file.
		if _, err := readSmallRegularFile(filepath.Join(gcd, "HEAD"), 4096); err != nil {
			return "", "", false
		}
		// Bidirectional back-reference check: when <gitdir>/gitdir exists (standard Git always writes it),
		// it MUST point back to this worktree's .git file so a malicious repo cannot hijack another worktree's gitdir.
		backFile := filepath.Join(gd, "gitdir")
		if backSt, bErr := os.Lstat(backFile); bErr == nil {
			if !backSt.Mode().IsRegular() {
				return "", "", false
			}
			braw, bErr := readSmallRegularFile(backFile, 8192)
			if bErr != nil {
				return "", "", false
			}
			bline := strings.Trim(string(braw), " \t\r\n")
			if bline == "" || containsControlOrNul(bline) {
				return "", "", false
			}
			bp := bline
			if !filepath.IsAbs(bp) {
				bp = filepath.Join(gdRaw, bp)
			}
			bp = CanonicalPath(filepath.Clean(bp))
			if !SamePath(bp, CanonicalPath(dotGitFile)) {
				return "", "", false
			}
		} else if !errors.Is(bErr, os.ErrNotExist) {
			return "", "", false
		}
		return gd, gcd, true
	}

	// Case B: Legitimate Git submodule (<superproject>/.git/modules/<name>) with no commondir override.
	if _, cErr := os.Lstat(filepath.Join(gd, "commondir")); !errors.Is(cErr, os.ErrNotExist) {
		return "", "", false
	}
	slashed := filepath.ToSlash(gd)
	if idx := strings.Index(slashed, "/.git/modules/"); idx > 0 {
		superRoot := CanonicalPath(filepath.FromSlash(slashed[:idx]))
		if IsSameOrDescendant(superRoot, CanonicalPath(repoRoot)) {
			return gd, gd, true
		}
	}
	return "", "", false
}

// InspectGitWorktreeState performs zero-subprocess pure-file inspection of the
// per-worktree <git_dir> (HEAD, rebase-merge/, rebase-apply/, MERGE_HEAD,
// BISECT_LOG) as required by SPEC-1.0 §3.4.
func InspectGitWorktreeState(entityRoot string) GitWorktreeState {
	return InspectGitWorktreeStateWithCeiling(entityRoot, "")
}

// InspectGitWorktreeStateWithCeiling inspects Git worktree state up to ceilingDir.
func InspectGitWorktreeStateWithCeiling(entityRoot, ceilingDir string) GitWorktreeState {
	info := findGitDirPure(entityRoot, ceilingDir)
	if !info.found {
		return GitWorktreeState{}
	}
	state := GitWorktreeState{
		IsGit:        true,
		RepoRoot:     info.repoRoot,
		GitDir:       info.gitDir,
		GitCommonDir: info.gitCommonDir,
		IsWorktree:   info.isWorktree,
	}

	// Per-worktree HEAD lives in <git_dir>/HEAD (never <git_common_dir>/HEAD).
	if headRaw, err := readSmallRegularFile(filepath.Join(info.gitDir, "HEAD"), 4096); err == nil {
		head := strings.TrimSpace(string(headRaw))
		if idx := strings.IndexAny(head, "\r\n"); idx >= 0 {
			head = strings.TrimSpace(head[:idx])
		}
		if strings.HasPrefix(head, "ref:") {
			ref := strings.TrimSpace(strings.TrimPrefix(head, "ref:"))
			state.Detached = false
			state.Branch = strings.TrimPrefix(ref, "refs/heads/")
			if sha := resolveGitRefPure(info.gitDir, info.gitCommonDir, ref); sha != "" {
				state.HeadSHA = sha
				state.ShortSHA = shortGitSHA(sha)
			}
		} else if head != "" {
			state.Detached = true
			state.HeadSHA = head
			state.ShortSHA = shortGitSHA(head)
		}
	}

	// Per-worktree in-progress history operations live in <git_dir>/.
	switch {
	case dirExists(filepath.Join(info.gitDir, "rebase-merge")) || dirExists(filepath.Join(info.gitDir, "rebase-apply")):
		state.InProgressOp = "rebase"
	case regularFileExists(filepath.Join(info.gitDir, "MERGE_HEAD")):
		state.InProgressOp = "merge"
	case regularFileExists(filepath.Join(info.gitDir, "BISECT_LOG")):
		state.InProgressOp = "bisect"
	}
	return state
}

func shortGitSHA(sha string) string {
	if len(sha) >= 7 {
		return sha[:7]
	}
	return sha
}

func resolveGitRefPure(gitDir, commonDir, ref string) string {
	if ref == "" || strings.Contains(ref, "..") || strings.HasPrefix(ref, "/") || strings.ContainsRune(ref, '\\') {
		return ""
	}
	for _, base := range []string{gitDir, commonDir} {
		p := filepath.Join(base, filepath.FromSlash(ref))
		if raw, err := readSmallRegularFile(p, 256); err == nil {
			val := strings.TrimSpace(string(raw))
			if len(val) == 40 || len(val) == 64 {
				return val
			}
		}
	}
	// Check packed-refs in commonDir.
	if raw, err := readSmallRegularFile(filepath.Join(commonDir, "packed-refs"), 4<<20); err == nil {
		for line := range strings.SplitSeq(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "^") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[1] == ref {
				return fields[0]
			}
		}
	}
	return ""
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func regularFileExists(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode().IsRegular()
}

// SameGitCommonDir reports whether two ledger or entity directories belong to
// sibling Git worktrees sharing the exact same git_common_dir.
func SameGitCommonDir(dirA, dirB string) bool {
	a := findGitDirPure(normalizeEntityDir(dirA), "")
	b := findGitDirPure(normalizeEntityDir(dirB), "")
	if !a.found || !b.found {
		return false
	}
	return SamePath(a.gitCommonDir, b.gitCommonDir)
}

// InspectGitInstanceBirth reads ONLY the unix timestamp integer from the first
// line of <gitDir>/logs/HEAD (zero subprocesses, NEVER parses or stores author
// name/email). If logs/HEAD is absent or unparseable, returns 0 (-inf) for main
// checkouts (!isWorktree) or nowUnix for linked worktrees (isWorktree).
func InspectGitInstanceBirth(gitDir string, isWorktree bool, nowUnix int64) int64 {
	fallback := int64(0)
	if isWorktree {
		fallback = nowUnix
	}
	gitDir = strings.TrimSpace(gitDir)
	if gitDir == "" {
		return fallback
	}
	f, err := os.Open(filepath.Join(gitDir, "logs", "HEAD"))
	if err != nil {
		return fallback
	}
	defer f.Close()
	if st, sErr := f.Stat(); sErr != nil || !st.Mode().IsRegular() {
		return fallback
	}
	buf := make([]byte, 4096)
	n, _ := f.Read(buf)
	if n <= 0 {
		return fallback
	}
	line := string(buf[:n])
	if nl := strings.IndexByte(line, '\n'); nl >= 0 {
		line = line[:nl]
	}
	line = strings.TrimRight(line, "\r")
	if tab := strings.IndexByte(line, '\t'); tab >= 0 {
		line = line[:tab]
	}
	gt := strings.LastIndexByte(line, '>')
	if gt < 0 || gt+1 >= len(line) {
		return fallback
	}
	fields := strings.Fields(line[gt+1:])
	if len(fields) == 0 {
		return fallback
	}
	var ts int64
	if _, err := fmt.Sscanf(fields[0], "%d", &ts); err != nil || ts <= 0 {
		return fallback
	}
	return ts
}

// ListGitSiblingWorktrees performs a fast pure-file scan of
// <gitCommonDir>/worktrees/*/gitdir (zero subprocesses, <0.2ms) and returns
// surviving linked worktrees with canonical RepoRoot, GitDir, GitCommonDir,
// and Branch metadata.
func ListGitSiblingWorktrees(gitCommonDir string) []GitWorktreeState {
	gitCommonDir = strings.TrimSpace(gitCommonDir)
	if gitCommonDir == "" {
		return nil
	}
	canonCommon := CanonicalPath(gitCommonDir)
	wtBase := filepath.Join(canonCommon, "worktrees")
	entries, err := os.ReadDir(wtBase)
	if err != nil || len(entries) == 0 {
		return nil
	}
	var out []GitWorktreeState
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		wtGitDir := filepath.Join(wtBase, e.Name())
		raw, rErr := readSmallRegularFile(filepath.Join(wtGitDir, "gitdir"), 4096)
		if rErr != nil {
			continue
		}
		target := strings.TrimSpace(string(raw))
		if idx := strings.IndexAny(target, "\r\n"); idx >= 0 {
			target = strings.TrimSpace(target[:idx])
		}
		if target == "" || containsControlOrNul(target) {
			continue
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(wtGitDir, target)
		}
		dotGitPath := filepath.Clean(target)
		wtRoot := filepath.Dir(dotGitPath)
		st, sErr := os.Stat(wtRoot)
		if sErr != nil || !st.IsDir() {
			continue
		}
		state := GitWorktreeState{
			IsGit:        true,
			RepoRoot:     CanonicalPath(wtRoot),
			GitDir:       CanonicalPath(wtGitDir),
			GitCommonDir: canonCommon,
			IsWorktree:   true,
		}
		if headRaw, hErr := readSmallRegularFile(filepath.Join(wtGitDir, "HEAD"), 4096); hErr == nil {
			head := strings.TrimSpace(string(headRaw))
			if idx := strings.IndexAny(head, "\r\n"); idx >= 0 {
				head = strings.TrimSpace(head[:idx])
			}
			if strings.HasPrefix(head, "ref:") {
				ref := strings.TrimSpace(strings.TrimPrefix(head, "ref:"))
				state.Branch = strings.TrimPrefix(ref, "refs/heads/")
			} else if head != "" {
				state.Detached = true
				state.HeadSHA = head
				state.ShortSHA = shortGitSHA(head)
			}
		}
		out = append(out, state)
	}
	return out
}

func normalizeEntityDir(dir string) string {
	clean := filepath.Clean(dir)
	if filepath.Base(clean) == ".sula-bio" {
		return filepath.Dir(clean)
	}
	return clean
}

// SeedSharedPlaneHygiene writes .gitignore, .gitattributes, and .ignore into
// a Shared Plane directory if absent (SPEC-1.0 §3.2), strictly confined via os.Root.
func SeedSharedPlaneHygiene(sharedDir string, perm os.FileMode) error {
	abs, err := filepath.Abs(sharedDir)
	if err != nil {
		return err
	}
	root, err := OpenDirPinned(abs)
	if err != nil {
		return err
	}
	defer root.Close()
	gid, err := groupForParent(abs, perm.Perm() == 0o660)
	if err != nil {
		return err
	}
	caps, err := InspectCaps(root)
	if err != nil {
		return err
	}
	files := []struct {
		name string
		data string
	}{
		{".gitignore", SharedGitignore},
		{".gitattributes", SharedGitattributes},
		{".ignore", SharedIgnore},
	}
	for _, f := range files {
		if _, err := root.Lstat(f.name); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := writeFileAtomicInRoot(root, f.name, []byte(f.data), perm, gid, &caps); err != nil {
			return err
		}
	}
	return nil
}

// HostColocatedTrustPath returns the canonical host-controlled trust file path
// ($SULA_BIO_DATA/trust/<eid>.json) used for Mode (ii) colocated ledgers so
// trust approvals are never read from or stored inside <ledger_dir>/private/.
func HostColocatedTrustPath(eid, hostDataDir, userHome string) string {
	eid = strings.TrimSpace(eid)
	if !isSafeSinglePathSegment(eid) {
		return ""
	}
	dataDir := strings.TrimSpace(hostDataDir)
	if dataDir == "" {
		if env := strings.TrimSpace(os.Getenv("SULA_BIO_DATA")); env != "" {
			dataDir = filepath.Clean(env)
		} else {
			dataDir = DefaultDataDir(userHome)
		}
	}
	if dataDir == "" {
		return ""
	}
	return filepath.Join(filepath.Clean(dataDir), "trust", eid+".json")
}

// OrphanedColocatedPrivateRoot describes a Mode (ii) colocated <ledger_dir>/private
// directory containing substantive private data that became orphaned after the
// enclosing directory became a Git repository (Mode (i) git-common-dir).
type OrphanedColocatedPrivateRoot struct {
	ColocatedPath     string   `json:"colocated_path"`
	TargetPath        string   `json:"target_path"`
	SubstantiveItems  []string `json:"substantive_items"`
	HasColocatedTrust bool     `json:"has_colocated_trust,omitempty"`
}

var (
	substantivePrivateFiles = []string{"peers.json", "visibility.json", "local_config.json"}
	substantivePrivateDirs  = []string{"sessions", "journal", "identity", "erasures", "unattributed_inbox"}
)

// DetectOrphanedColocatedPrivateRoot reports whether opts resolves to Mode (i)
// PrivateModeGitCommon while a Mode (ii) colocated <ledger_dir>/private directory
// still exists with substantive private data. It is strictly read-only.
func DetectOrphanedColocatedPrivateRoot(opts PrivateRootOptions) (*OrphanedColocatedPrivateRoot, error) {
	res, err := ResolvePrivateRootWithOptions(opts)
	if err != nil {
		return nil, err
	}
	if res.Mode != PrivateModeGitCommon {
		return nil, nil
	}
	ledgerDir := strings.TrimSpace(opts.LedgerDir)
	if ledgerDir == "" {
		absEntity, aErr := filepath.Abs(opts.EntityRoot)
		if aErr != nil {
			return nil, aErr
		}
		ledgerDir = filepath.Join(filepath.Clean(absEntity), ".sula-bio")
	} else {
		absLedger, aErr := filepath.Abs(ledgerDir)
		if aErr != nil {
			return nil, aErr
		}
		ledgerDir = filepath.Clean(absLedger)
	}
	colocated := filepath.Join(ledgerDir, "private")
	if SamePath(colocated, res.Path) {
		return nil, nil
	}
	st, err := os.Lstat(colocated)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("symbolic link rejected at colocated private root %q", colocated)}
	}
	if !st.IsDir() {
		return nil, nil
	}

	root, err := OpenDirPinned(colocated)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	var items []string
	for _, name := range substantivePrivateFiles {
		fst, lErr := root.Lstat(name)
		if errors.Is(lErr, os.ErrNotExist) {
			continue
		}
		if lErr != nil {
			return nil, lErr
		}
		if fst.Mode()&os.ModeSymlink != 0 {
			return nil, &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("symbolic link rejected at colocated private/%s", name)}
		}
		if fst.Mode().IsRegular() {
			items = append(items, name)
		}
	}
	for _, dir := range substantivePrivateDirs {
		hasFiles, hErr := dirHasSubstantiveFileInRoot(root, dir, 6)
		if hErr != nil {
			return nil, hErr
		}
		if hasFiles {
			items = append(items, dir+"/")
		}
	}
	if len(items) == 0 {
		return nil, nil
	}

	hasColocTrust := false
	if _, tErr := root.Lstat("trust.json"); tErr == nil {
		hasColocTrust = true
	}

	return &OrphanedColocatedPrivateRoot{
		ColocatedPath:     colocated,
		TargetPath:        res.Path,
		SubstantiveItems:  items,
		HasColocatedTrust: hasColocTrust,
	}, nil
}

func dirHasSubstantiveFileInRoot(root *os.Root, rel string, maxDepth int) (bool, error) {
	st, err := root.Lstat(rel)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return false, &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("symbolic link rejected at colocated private/%s", rel)}
	}
	if !st.IsDir() {
		return false, nil
	}
	f, err := root.Open(rel)
	if err != nil {
		return false, err
	}
	entries, rErr := f.ReadDir(-1)
	_ = f.Close()
	if rErr != nil {
		return false, rErr
	}
	for _, e := range entries {
		name := e.Name()
		if ClassifyEntryName(name) != EntryNormal {
			continue
		}
		childRel := rel + "/" + name
		cst, cErr := root.Lstat(childRel)
		if cErr != nil {
			if errors.Is(cErr, os.ErrNotExist) {
				continue
			}
			return false, cErr
		}
		if cst.Mode()&os.ModeSymlink != 0 {
			return false, &Error{Code: "E_FS_UNSAFE", Message: fmt.Sprintf("symbolic link rejected at colocated private/%s", childRel)}
		}
		if cst.Mode().IsRegular() {
			return true, nil
		}
		if cst.IsDir() && maxDepth > 0 {
			found, subErr := dirHasSubstantiveFileInRoot(root, childRel, maxDepth-1)
			if subErr != nil {
				return false, subErr
			}
			if found {
				return true, nil
			}
		}
	}
	return false, nil
}

// PrivateRootCandidates lists the directories that may hold PrivateRoot(eid)
// for a ledger, most likely first. It only inspects paths and creates nothing.
func PrivateRootCandidates(opts PrivateRootOptions) []string {
	var out []string
	if res, err := ResolvePrivateRootWithOptions(opts); err == nil {
		out = append(out, res.Path)
	}
	if colocated := filepath.Join(filepath.Clean(opts.LedgerDir), "private"); opts.LedgerDir != "" && !slices.Contains(out, colocated) {
		out = append(out, colocated)
	}
	return out
}
