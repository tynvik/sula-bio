package store

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/safeexec"
)

const (
	ModePersonal = "personal"
	ModeSystem   = "system"
)

// DefaultSystemRoot returns the configured or platform-standard system ledger
// directory (never hardcoded to legacy Linux-specific paths).
func DefaultSystemRoot() string {
	if env := strings.TrimSpace(os.Getenv("SULA_BIO_SYSTEM_ROOT")); env != "" {
		return filepath.Clean(env)
	}
	switch runtime.GOOS {
	case "windows":
		if pd := strings.TrimSpace(os.Getenv("ProgramData")); pd != "" {
			return filepath.Join(pd, "sula-bio")
		}
	case "darwin":
		return filepath.Join("/Library", "Application Support", "sula-bio")
	}
	return ""
}

// DefaultSystemGroup returns the configured shared group name for --system mode
// from $SULA_BIO_SYSTEM_GROUP (empty means inherit parent directory group or
// require explicit --group).
func DefaultSystemGroup() string {
	return strings.TrimSpace(os.Getenv("SULA_BIO_SYSTEM_GROUP"))
}

// ResolveOptions allows deterministic root resolution in CLI and tests.
type ResolveOptions struct {
	Here, Discover bool
	CWD            string
	FlagHome       string
	EnvHome        string
	SystemRoot     string
	UserHome       string
}

// Resolution describes the selected BIO_HOME root and mode.
type Resolution struct {
	Root   string `json:"root"`
	Mode   string `json:"mode"`
	Source string `json:"source"`
}

// Perms defines filesystem permissions for a store mode.
type Perms struct {
	Dir       os.FileMode
	File      os.FileMode
	LocalDir  os.FileMode
	LocalFile os.FileMode
}

// PermsForMode returns strict permissions for personal or system shared mode.
func PermsForMode(mode string) Perms {
	if mode == ModeSystem {
		return Perms{
			Dir:       sharedDirPerm,
			File:      0o660,
			LocalDir:  0o700,
			LocalFile: 0o600,
		}
	}
	return Perms{
		Dir:       0o700,
		File:      0o600,
		LocalDir:  0o700,
		LocalFile: 0o600,
	}
}

// ResolveRoot resolves BIO_HOME in strict precedence:
// --home > --here > SULA_BIO_HOME > local-auto > readable system root > ~/.sula-bio/
func ResolveRoot(opts ResolveOptions) (Resolution, error) {
	systemRoot := opts.SystemRoot
	if systemRoot == "" {
		systemRoot = DefaultSystemRoot()
	}
	envHome := opts.EnvHome
	if envHome == "" {
		envHome = os.Getenv("SULA_BIO_HOME")
	}
	userHome := opts.UserHome
	if userHome == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			userHome = uh
		}
	}

	if opts.FlagHome != "" {
		root := filepath.Clean(opts.FlagHome)
		mode := inferMode(root, systemRoot)
		return Resolution{Root: root, Mode: mode, Source: "flag:--home"}, nil
	}
	cwd := opts.CWD
	if (opts.Here || opts.Discover) && cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			return Resolution{}, err
		}
	}
	if opts.Here {
		return Resolution{Root: filepath.Join(cwd, ".sula-bio"), Mode: ModePersonal, Source: "flag:--here"}, nil
	}
	if envHome != "" {
		root := filepath.Clean(envHome)
		mode := inferMode(root, systemRoot)
		return Resolution{Root: root, Mode: mode, Source: "env:SULA_BIO_HOME"}, nil
	}

	if opts.Discover {
		for dir := filepath.Clean(cwd); (userHome == "" || !SamePath(dir, userHome)) && dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
			root := filepath.Join(dir, ".sula-bio")
			st, err := os.Lstat(root)
			if err != nil || !st.IsDir() {
				continue
			}
			data, err := ReadRegular(filepath.Join(root, "bio.json"))
			var marker struct {
				Local  bool   `json:"local_attachment"`
				Format string `json:"format"`
			}
			if err == nil && json.Unmarshal(data, &marker) == nil && (marker.Local || marker.Format == "sula-bio/entity@1") {
				return Resolution{Root: root, Mode: ModePersonal, Source: "local-auto"}, nil
			}
		}
	}
	if systemRoot != "" {
		sysBio := filepath.Join(systemRoot, "bio.json")
		if isReadableFile(sysBio) {
			return Resolution{Root: filepath.Clean(systemRoot), Mode: ModeSystem, Source: "system-auto"}, nil
		}
	}

	if userHome == "" {
		return Resolution{}, errors.New("resolve user home: $HOME is not defined")
	}
	personalRoot := filepath.Join(userHome, ".sula-bio")
	return Resolution{Root: filepath.Clean(personalRoot), Mode: ModePersonal, Source: "default-personal"}, nil
}

func inferMode(root, systemRoot string) string {
	bioPath := filepath.Join(root, "bio.json")
	if data, err := ReadRegular(bioPath); err == nil {
		var cfg struct{ Mode string }
		if json.Unmarshal(data, &cfg) == nil && (cfg.Mode == ModeSystem || cfg.Mode == ModePersonal) {
			return cfg.Mode
		}
	}
	if systemRoot != "" && filepath.Clean(root) == filepath.Clean(systemRoot) {
		return ModeSystem
	}
	return ModePersonal
}

func isReadableFile(path string) bool {
	_, err := ReadRegular(path)
	return err == nil
}

// EnsureDir creates dir with exact mode (applying chmod after mkdir so umask cannot weaken setgid/0775).
func EnsureDir(path string, perm os.FileMode) error {
	gid, err := groupForParent(filepath.Dir(path), perm.Perm() == 0o775)
	if err != nil {
		return err
	}
	return EnsureDirGroup(path, perm, gid)
}

func EnsureDirGroup(path string, perm os.FileMode, gid int) error {
	if err := os.MkdirAll(path, perm.Perm()); err != nil {
		return err
	}
	dir, err := os.OpenFile(path, os.O_RDONLY|openDirNoFollowFlags(), 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	st, err := dir.Stat()
	if err != nil {
		return err
	}
	m := fileStatMeta(st)
	caps, err := inspectMountOS(dir, m.dev)
	if err != nil {
		return configurePermissions(dir, perm, gid)
	}
	return configurePermissionsForCaps(dir, perm, gid, &caps)
}

// WithWriteLock acquires the universal hybrid lock on <root>/locks while running fn.
func WithWriteLock(root, mode string, fn func() error) error {
	perms := PermsForMode(mode)
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	gid, err := groupForParent(absRoot, mode == ModeSystem)
	if err != nil {
		return err
	}
	rootPinned, err := OpenDirPinned(absRoot)
	if err != nil {
		return err
	}
	defer rootPinned.Close()
	rootCaps, err := InspectCaps(rootPinned)
	if err != nil {
		return err
	}
	if rootCaps.ReadOnly {
		return readOnlyFS(rootCaps)
	}
	r, err := ensureDirHierarchyInRoot(nil, rootPinned, "locks", perms.Dir, gid, &rootCaps, false)
	if err != nil {
		return fmt.Errorf("create locks dir: %w", err)
	}
	defer r.Close()
	caps, err := InspectCaps(r)
	if err != nil {
		return err
	}
	if caps.ReadOnly {
		return readOnlyFS(caps)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dl, acquired, err := AcquireDirLock(ctx, r, &caps, perms.File, gid, false)
	if err != nil {
		return err
	}
	if !acquired {
		return &Error{Code: "E_LOCKED", Message: "write lock busy"}
	}
	defer dl.Release()
	return fn()
}

func openDirectory(dir string) (*os.Root, error) {
	before, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() {
		return nil, fmt.Errorf("invalid directory %s", dir)
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	after, err := r.Stat(".")
	if err != nil || !sameDirIdentity(before, after) {
		r.Close()
		return nil, errors.New("directory changed")
	}
	return r, nil
}

// WriteFileAtomic writes data via a temp file in the same directory, syncs,
// applies permissions when the filesystem supports POSIX perms, closes before
// renaming, and syncs the directory when supported.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	recordWrite()
	dir := filepath.Dir(path)
	gid, err := groupForParent(dir, perm.Perm() == 0o660)
	if err != nil {
		return err
	}
	return writeFileAtomicWithCaps(path, data, perm, gid, nil)
}

func writeFileAtomicWithCaps(path string, data []byte, perm os.FileMode, gid int, caps *FSCaps) error {
	dir := filepath.Dir(path)
	r, err := openDirectory(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	return writeFileAtomicInRoot(r, filepath.Base(path), data, perm, gid, caps)
}

func writeFileAtomicInRoot(r *os.Root, base string, data []byte, perm os.FileMode, gid int, caps *FSCaps) error {
	return writeFileAtomicInRootFenced(r, base, data, perm, gid, caps, nil)
}

func writeFileAtomicInRootFenced(r *os.Root, base string, data []byte, perm os.FileMode, gid int, caps *FSCaps, preRenameFence func() error) error {
	if r == nil {
		return &Error{Code: "E_ENTITY_OFFLINE", Message: "pinned directory handle is closed"}
	}
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, `/\`) {
		return &Error{Code: "E_FS_UNSAFE", Message: "invalid atomic write filename: " + base}
	}
	var localCaps FSCaps
	if caps == nil {
		if c, cErr := InspectCaps(r); cErr == nil {
			localCaps = c
			caps = &localCaps
		}
	}
	if caps != nil && caps.ReadOnly {
		return readOnlyFS(*caps)
	}
	if st, err := r.Lstat(base); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return &Error{Code: "E_FS_UNSAFE", Message: "symbolic link rejected as atomic write target"}
		}
		if !st.Mode().IsRegular() {
			return errors.New("invalid atomic write target")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmpPath := ".sula-tmp-" + rand.Text()
	tmp, err := r.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY|openNoFollowFlags(), 0o600)
	if err != nil {
		if isReadOnlyErr(err) && caps != nil {
			caps.ReadOnly = true
			caps.Writable = false
			return readOnlyFS(*caps)
		}
		return fmt.Errorf("create temp file: %w", err)
	}

	closed := false
	cleanup := true
	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		if cleanup {
			_ = r.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := configurePermissionsForCaps(tmp, perm, gid, caps); err != nil {
		return err
	}
	if err := SyncFile(tmp, caps); err != nil {
		return fmt.Errorf("sync temp file: %w", err)
	}
	closed = true
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if preRenameFence != nil {
		if err := preRenameFence(); err != nil {
			return err
		}
	}
	if err := renameAtomicFenced(r, tmpPath, base, preRenameFence); err != nil {
		return fmt.Errorf("atomic rename: %w", err)
	}
	cleanup = false
	return SyncDir(r, caps)
}

// LocalCacheDir returns the private non-Git local cache directory:
// Personal mode uses <root>/local (0700); System shared mode uses ~/.cache/sula-bio (0700).
func LocalCacheDir(root, mode, userHome string) (string, error) {
	if mode == ModeSystem {
		if userHome == "" {
			var err error
			userHome, err = os.UserHomeDir()
			if err != nil {
				return "", fmt.Errorf("resolve user home for cache: %w", err)
			}
		}
		return filepath.Join(userHome, ".cache", "sula-bio"), nil
	}
	return filepath.Join(root, "local"), nil
}

// AppendLineLocked appends a single line to path, fsyncs, and enforces perm when supported. Caller must hold WithWriteLock.
func AppendLineLocked(path string, line []byte, perm os.FileMode) error {
	if len(line) == 0 || line[len(line)-1] != '\n' {
		line = append(append([]byte(nil), line...), '\n')
	}
	f, err := openAppendPathSyncable(path, perm)
	if err != nil {
		return fmt.Errorf("open append file: %w", err)
	}
	defer f.Close()

	var caps *FSCaps
	if c, cErr := InspectDirCaps(filepath.Dir(path)); cErr == nil {
		caps = &c
	}
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("append line: %w", err)
	}
	if err := SyncFile(f, caps); err != nil {
		return fmt.Errorf("sync append file: %w", err)
	}
	if caps == nil || caps.POSIXPerms {
		if st, statErr := f.Stat(); statErr == nil && st.Mode().Perm() != perm.Perm() {
			if chmodErr := f.Chmod(perm); chmodErr != nil && !isChmodIgnorableErr(chmodErr) {
				return fmt.Errorf("chmod append file: %w", chmodErr)
			}
		}
	}
	return nil
}

// GitInfo captures local-only git repository status for BIO_HOME.
type GitInfo struct {
	Initialized bool     `json:"initialized"`
	ManagedBy   string   `json:"managed_by,omitempty"`
	Branch      string   `json:"branch,omitempty"`
	Dirty       bool     `json:"dirty"`
	DirtyFiles  []string `json:"dirty_files,omitempty"`
	Remotes     []string `json:"remotes,omitempty"`
	LastCommit  string   `json:"last_commit,omitempty"`
	Unpushed    int      `json:"unpushed"`
	HasUpstream bool     `json:"has_upstream"`
}

// InspectGit inspects local git state without performing any network calls.
func InspectGit(root string) GitInfo {
	return InspectGitLedger(root, false, false)
}

// InspectGitLedger inspects local git state for a ledger. When the ledger does
// not own a nested .git directory and localAttachment is true, it detects an
// enclosing parent Git repository (pure-Go metadata when untrusted, bounded
// safeexec status scoped to the ledger subpath when trustedParent is true).
func InspectGitLedger(root string, localAttachment, trustedParent bool) GitInfo {
	info := GitInfo{}
	gitDir := filepath.Join(root, ".git")
	if _, err := os.Lstat(gitDir); err == nil {
		if _, err := safeexec.LookPath("git"); err != nil {
			return info
		}
		info.Initialized = true
		info.ManagedBy = "ledger"
		fillGitInfo(&info, root, safeexec.OpGitStatusPorcelain, nil)
		return info
	}
	if !localAttachment {
		return info
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return info
	}
	repoRoot, ok := safeexec.FindParentGitRoot(filepath.Dir(absRoot))
	if !ok {
		return info
	}
	info.Initialized = true
	info.ManagedBy = "parent"
	if branch, _, err := safeexec.ReadHead(repoRoot); err == nil && branch != "" {
		info.Branch = branch
	}
	if !trustedParent {
		return info
	}
	if _, err := safeexec.LookPath("git"); err != nil {
		return info
	}
	rel, err := filepath.Rel(repoRoot, absRoot)
	if err != nil || !filepath.IsLocal(rel) {
		return info
	}
	fillGitInfo(&info, repoRoot, safeexec.OpGitStatusSubpath, []string{filepath.ToSlash(rel)})
	return info
}

// InspectGitLedgerFast inspects only the git fields required by status
// persistence (initialized, managed_by, dirty_files scoped to the ledger
// subpath, has_upstream, unpushed) using 2 concurrent git calls instead of 5.
func InspectGitLedgerFast(root string, localAttachment, trustedParent bool) GitInfo {
	info := GitInfo{}
	gitDir := filepath.Join(root, ".git")
	if _, err := os.Lstat(gitDir); err == nil {
		if _, err := safeexec.LookPath("git"); err != nil {
			return info
		}
		info.Initialized = true
		info.ManagedBy = "ledger"
		fillGitStatusFast(&info, root, safeexec.OpGitStatusPorcelain, nil)
		return info
	}
	if !localAttachment {
		return info
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return info
	}
	repoRoot, ok := safeexec.FindParentGitRoot(filepath.Dir(absRoot))
	if !ok {
		return info
	}
	info.Initialized = true
	info.ManagedBy = "parent"
	if !trustedParent {
		return info
	}
	if _, err := safeexec.LookPath("git"); err != nil {
		return info
	}
	rel, err := filepath.Rel(repoRoot, absRoot)
	if err != nil || !filepath.IsLocal(rel) {
		return info
	}
	fillGitStatusFast(&info, repoRoot, safeexec.OpGitStatusSubpath, []string{filepath.ToSlash(rel)})
	return info
}

func fillGitStatusFast(info *GitInfo, dir string, statusOp safeexec.Op, statusArgs []string) {
	var wg sync.WaitGroup
	var statusOut string
	var statusErr error
	var unpushedOut string
	var unpushedErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		statusOut, statusErr = runGitArgs(dir, statusOp, statusArgs)
	}()
	go func() {
		defer wg.Done()
		unpushedOut, unpushedErr = runGit(dir, safeexec.OpGitRevListCountUpstream)
	}()
	wg.Wait()
	if statusErr == nil {
		lines := splitNonEmpty(statusOut)
		if len(lines) > 0 {
			info.Dirty = true
			info.DirtyFiles = lines
		}
	}
	if unpushedErr == nil {
		info.HasUpstream = true
		var n int
		_, _ = fmt.Sscanf(strings.TrimSpace(unpushedOut), "%d", &n)
		info.Unpushed = n
	}
}

func fillGitInfo(info *GitInfo, dir string, statusOp safeexec.Op, statusArgs []string) {
	if out, err := runGit(dir, safeexec.OpGitRevParseHead); err == nil {
		info.Branch = strings.TrimSpace(out)
	}
	if out, err := runGitArgs(dir, statusOp, statusArgs); err == nil {
		lines := splitNonEmpty(out)
		if len(lines) > 0 {
			info.Dirty = true
			info.DirtyFiles = lines
		}
	}
	if out, err := runGit(dir, safeexec.OpGitRemotes); err == nil {
		seen := make(map[string]bool)
		for _, line := range splitNonEmpty(out) {
			fields := strings.Fields(line)
			if len(fields) >= 2 && !seen[fields[0]] {
				seen[fields[0]] = true
				info.Remotes = append(info.Remotes, fields[0]+" -> "+fields[1])
			}
		}
	}
	if out, err := runGit(dir, safeexec.OpGitLastCommit); err == nil {
		info.LastCommit = strings.TrimSpace(out)
	}
	if out, err := runGit(dir, safeexec.OpGitRevListCountUpstream); err == nil {
		info.HasUpstream = true
		var n int
		_, _ = fmt.Sscanf(strings.TrimSpace(out), "%d", &n)
		info.Unpushed = n
	}
}

// InitGit initializes a local git repository on main branch if git is available and .git does not exist.
func InitGit(root string) error {
	if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
		return nil
	}
	if _, err := safeexec.LookPath("git"); err != nil {
		return errors.New("git binary not found")
	}
	_, err := runGit(root, safeexec.OpGitInitMain)
	return err
}

func runGit(dir string, op safeexec.Op) (string, error) {
	return runGitArgs(dir, op, nil)
}

func runGitArgs(dir string, op safeexec.Op, args []string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	out, err := (safeexec.SystemRunner{}).Run(context.Background(), safeexec.Request{Op: op, WorkDir: abs, Args: args})
	return redact.Redact(string(out.Stdout)).Text, err
}

func splitNonEmpty(s string) []string {
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// ReadRegular rejects linked and special files before reading store text.
func ReadRegular(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|openNoFollowReadFlags(), 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	if err := checkPlatformFileSafety(st, f); err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}
