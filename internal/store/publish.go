package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

var ErrAlreadyExists = errors.New("store record already exists")

type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

type CommitUnknownError struct {
	EntityID string `json:"entity_id"`
	OpKey    string `json:"op_key"`
	Path     string `json:"path"`
	Cause    error  `json:"-"`
}

func (e *CommitUnknownError) Error() string {
	return "E_COMMIT_UNKNOWN: publication visible; retry with the same operation key"
}
func (e *CommitUnknownError) Unwrap() error { return e.Cause }

// OpenHomeOptions configures two-plane Store opening.
type OpenHomeOptions struct {
	ForWrite      bool
	UserHome      string
	HostConfigDir string
	HostDataDir   string
	CeilingDir    string
}

type Home struct {
	root            *os.Root // SharedRoot (<entity_root>/.sula-bio)
	privateMu       sync.Mutex
	privateRoot     *os.Root // PrivateRoot(eid)
	capsMu          sync.RWMutex
	path            string
	entityRoot      string
	privatePath     string
	privateMode     PrivateRootMode
	privateCaps     FSCaps
	gitState        GitWorktreeState
	mode            string
	entityID        string
	userHome        string
	cachePath       string
	hostConfigDir   string
	hostDataDir     string
	ceilingDir      string
	gid             int
	caps            FSCaps
	writable        bool
	localAttachment bool
	fault           func(string) error
}

type Tx struct {
	home        *Home
	lock        *DirLock
	active      bool
	sharedCaps  FSCaps
	privateCaps FSCaps
}

func OpenHome(path string, forWrite bool, userHome string) (*Home, error) {
	return OpenHomeWithOptions(path, OpenHomeOptions{
		ForWrite: forWrite,
		UserHome: userHome,
	})
}

func OpenHomeWithOptions(ledgerPath string, opts OpenHomeOptions) (*Home, error) {
	abs, err := filepath.Abs(ledgerPath)
	if err != nil {
		return nil, err
	}
	abs = filepath.Clean(abs)
	root, err := OpenDirPinned(abs)
	if err != nil {
		return nil, err
	}
	entityRoot := abs
	if filepath.Base(abs) == ".sula-bio" {
		entityRoot = filepath.Dir(abs)
	}
	home := &Home{
		root:          root,
		path:          abs,
		entityRoot:    entityRoot,
		mode:          ModePersonal,
		gid:           -1,
		userHome:      opts.UserHome,
		hostConfigDir: opts.HostConfigDir,
		hostDataDir:   opts.HostDataDir,
		ceilingDir:    opts.CeilingDir,
		writable:      opts.ForWrite,
	}
	if err := home.configure(); err != nil {
		root.Close()
		return nil, err
	}
	home.resolvePrivateTopology()
	if err := home.getCaps(opts.ForWrite); err != nil {
		home.Close()
		return nil, err
	}
	return home, nil
}

func (h *Home) resolvePrivateTopology() {
	res, err := ResolvePrivateRootWithOptions(PrivateRootOptions{
		EntityRoot:    h.entityRoot,
		LedgerDir:     h.path,
		EntityID:      h.entityID,
		HostConfigDir: h.hostConfigDir,
		HostDataDir:   h.hostDataDir,
		UserHome:      h.userHome,
		CeilingDir:    h.ceilingDir,
	})
	if err == nil {
		h.privatePath = res.Path
		h.privateMode = res.Mode
	} else {
		h.privatePath = filepath.Join(h.path, "private")
		h.privateMode = PrivateModeColocated
	}
	h.gitState = InspectGitWorktreeStateWithCeiling(h.entityRoot, h.ceilingDir)
	// Read-purity: if PrivateRoot already exists on disk, open pinned read-only without creating anything.
	if h.privateMode == PrivateModeColocated && h.root != nil {
		if pr, oErr := openChild(h.root, "private"); oErr == nil {
			h.privateRoot = pr
			if pc, cErr := InspectCaps(pr); cErr == nil {
				h.setPrivateCaps(pc)
			}
		}
	} else if h.privatePath != "" {
		if st, err := os.Lstat(h.privatePath); err == nil && st.IsDir() {
			if pr, oErr := OpenDirPinned(h.privatePath); oErr == nil {
				h.privateRoot = pr
				if pc, cErr := InspectCaps(pr); cErr == nil {
					h.setPrivateCaps(pc)
				}
			}
		}
	}
}

// EnsurePrivateRoot creates (if missing) and returns the pinned PrivateRoot handle.
func (h *Home) EnsurePrivateRoot() (*os.Root, error) {
	h.privateMu.Lock()
	defer h.privateMu.Unlock()
	if h.privateRoot != nil {
		return h.privateRoot, nil
	}
	if h.privatePath == "" {
		h.resolvePrivateTopologyLocked()
		if h.privateRoot != nil {
			return h.privateRoot, nil
		}
	}
	dirPerm := os.FileMode(0o700)
	gid := -1
	if h.mode == ModeSystem && h.privateMode == PrivateModeColocated {
		dirPerm = PermsForMode(ModeSystem).Dir
		gid = h.gid
	}
	if h.privateMode == PrivateModeColocated {
		return h.ensureColocatedPrivateRootLocked(dirPerm, gid)
	}
	if st, err := os.Lstat(h.privatePath); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return nil, &Error{Code: "E_FS_UNSAFE", Message: "symbolic link rejected for private root"}
	}
	if err := EnsureDirGroup(h.privatePath, dirPerm, gid); err != nil {
		return nil, err
	}
	pr, err := OpenDirPinned(h.privatePath)
	if err != nil {
		return nil, err
	}
	caps, err := InspectCaps(pr)
	if err != nil {
		pr.Close()
		return nil, err
	}
	h.privateRoot = pr
	h.setPrivateCaps(caps)
	return pr, nil
}

func (h *Home) ensureColocatedPrivateRootLocked(dirPerm os.FileMode, gid int) (*os.Root, error) {
	if h.root == nil {
		return nil, &Error{Code: "E_ENTITY_OFFLINE", Message: "shared root handle is closed"}
	}
	if curCaps := h.Caps(); curCaps.ReadOnly {
		return nil, readOnlyFS(curCaps)
	}
	created := false
	st, err := h.root.Lstat("private")
	if errors.Is(err, os.ErrNotExist) {
		if mkErr := h.root.Mkdir("private", 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			if isReadOnlyErr(mkErr) {
				return nil, readOnlyFS(h.markReadOnly())
			}
			return nil, mkErr
		}
		created = true
	} else if err != nil {
		return nil, err
	} else {
		if st.Mode()&os.ModeSymlink != 0 {
			return nil, &Error{Code: "E_FS_UNSAFE", Message: "symbolic link rejected for colocated private root"}
		}
		if !st.IsDir() {
			return nil, &Error{Code: "E_FS_UNSAFE", Message: "colocated private root is not a directory"}
		}
	}
	pr, err := openChild(h.root, "private")
	if err != nil {
		return nil, err
	}
	caps, err := InspectCaps(pr)
	if err != nil {
		pr.Close()
		return nil, err
	}
	if created {
		fd, oErr := pr.Open(".")
		if oErr != nil {
			pr.Close()
			return nil, oErr
		}
		cfgErr := configurePermissionsForCaps(fd, dirPerm, gid, &caps)
		_ = fd.Close()
		if cfgErr != nil {
			pr.Close()
			return nil, cfgErr
		}
		if err := SyncDir(pr, &caps); err != nil {
			pr.Close()
			return nil, err
		}
		rootCaps := h.Caps()
		if err := SyncDir(h.root, &rootCaps); err != nil {
			pr.Close()
			return nil, err
		}
		h.mergeCaps(rootCaps)
	}
	h.privateRoot = pr
	h.setPrivateCaps(caps)
	return pr, nil
}

func (h *Home) resolvePrivateTopologyLocked() {
	res, err := ResolvePrivateRootWithOptions(PrivateRootOptions{
		EntityRoot:    h.entityRoot,
		LedgerDir:     h.path,
		EntityID:      h.entityID,
		HostConfigDir: h.hostConfigDir,
		HostDataDir:   h.hostDataDir,
		UserHome:      h.userHome,
		CeilingDir:    h.ceilingDir,
	})
	if err == nil {
		h.privatePath = res.Path
		h.privateMode = res.Mode
	} else {
		h.privatePath = filepath.Join(h.path, "private")
		h.privateMode = PrivateModeColocated
	}
	h.gitState = InspectGitWorktreeStateWithCeiling(h.entityRoot, h.ceilingDir)
	if h.privateMode == PrivateModeColocated && h.root != nil {
		if pr, oErr := openChild(h.root, "private"); oErr == nil {
			h.privateRoot = pr
			if pc, cErr := InspectCaps(pr); cErr == nil {
				h.setPrivateCaps(pc)
			}
		}
	} else if h.privatePath != "" {
		if st, err := os.Lstat(h.privatePath); err == nil && st.IsDir() {
			if pr, oErr := OpenDirPinned(h.privatePath); oErr == nil {
				h.privateRoot = pr
				if pc, cErr := InspectCaps(pr); cErr == nil {
					h.setPrivateCaps(pc)
				}
			}
		}
	}
}

func (h *Home) configure() error {
	raw, err := ReadRegularBounded(h.root, "bio.json", 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var config struct {
		Format          string `json:"format"`
		Mode            string `json:"mode"`
		EntityID        string `json:"entity_id"`
		Group           string `json:"group"`
		LocalAttachment bool   `json:"local_attachment"`
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		return err
	}
	// Standard 1.0 entity@1 bio.json omits "mode" (defaults to personal).
	if config.Format == "sula-bio/entity@1" && config.Mode == "" {
		h.mode = ModePersonal
		h.entityID = config.EntityID
		h.localAttachment = filepath.Base(h.path) == ".sula-bio"
		return nil
	}
	if config.Mode != "" && config.Mode != ModePersonal && config.Mode != ModeSystem {
		return errors.New("invalid storage mode")
	}
	if config.Mode == "" {
		config.Mode = ModePersonal
	}
	h.mode, h.entityID, h.localAttachment = config.Mode, config.EntityID, config.LocalAttachment
	if h.mode == ModePersonal {
		return nil
	}
	if config.Group == "" {
		st, err := h.root.Stat(".")
		if err != nil {
			return err
		}
		m := fileStatMeta(st)
		if m.ok {
			h.gid = m.gid
		}
		return nil
	}
	g, err := user.LookupGroup(config.Group)
	if err != nil {
		return err
	}
	h.gid, err = strconv.Atoi(g.Gid)
	return err
}

func (h *Home) Close() error {
	var err1, err2 error
	h.privateMu.Lock()
	if h.privateRoot != nil {
		err1 = h.privateRoot.Close()
		h.privateRoot = nil
	}
	h.privateMu.Unlock()
	if h.root != nil {
		err2 = h.root.Close()
	}
	if err2 != nil {
		return err2
	}
	return err1
}

func (h *Home) Caps() FSCaps {
	h.capsMu.RLock()
	defer h.capsMu.RUnlock()
	return h.caps
}

func (h *Home) PrivateCaps() FSCaps {
	h.capsMu.RLock()
	defer h.capsMu.RUnlock()
	return h.privateCaps
}

func (h *Home) setPrivateCaps(c FSCaps) {
	h.capsMu.Lock()
	h.privateCaps = c
	h.capsMu.Unlock()
}

func (h *Home) markReadOnly() FSCaps {
	h.capsMu.Lock()
	h.caps.ReadOnly = true
	h.caps.Writable = false
	out := h.caps
	h.capsMu.Unlock()
	return out
}

func (h *Home) mergeCaps(src FSCaps) {
	h.capsMu.Lock()
	mergeObservedCaps(&h.caps, src)
	h.capsMu.Unlock()
}

func (h *Home) mergePrivateCaps(src FSCaps) {
	h.capsMu.Lock()
	mergeObservedCaps(&h.privateCaps, src)
	h.capsMu.Unlock()
}

func (h *Home) Root() *os.Root        { return h.root }
func (h *Home) SharedRoot() *os.Root  { return h.root }
func (h *Home) PrivateRoot() *os.Root {
	h.privateMu.Lock()
	defer h.privateMu.Unlock()
	if h.privateRoot == nil {
		if h.privateMode == PrivateModeColocated && h.root != nil {
			if pr, oErr := openChild(h.root, "private"); oErr == nil {
				h.privateRoot = pr
				if pc, cErr := InspectCaps(pr); cErr == nil {
					h.setPrivateCaps(pc)
				}
			}
		} else if h.privatePath != "" {
			if st, err := os.Lstat(h.privatePath); err == nil && st.IsDir() {
				if pr, oErr := OpenDirPinned(h.privatePath); oErr == nil {
					h.privateRoot = pr
					if pc, cErr := InspectCaps(pr); cErr == nil {
						h.setPrivateCaps(pc)
					}
				}
			}
		}
	}
	return h.privateRoot
}
func (h *Home) PrivatePath() string          { return h.privatePath }
func (h *Home) PrivateMode() PrivateRootMode { return h.privateMode }
func (h *Home) Path() string                 { return h.path }
func (h *Home) EntityRoot() string           { return h.entityRoot }
func (h *Home) EntityID() string             { return h.entityID }
func (h *Home) GitState() GitWorktreeState   { return InspectGitWorktreeStateWithCeiling(h.entityRoot, h.ceilingDir) }
func (h *Home) CachePath() string            { return h.cachePath }
func (h *Home) Mode() string                 { return h.mode }
func (h *Home) GID() int                     { return h.gid }
func (h *Home) LocalAttachment() bool        { return h.localAttachment }
func (h *Home) UserHome() string             { return h.userHome }
func (h *Home) HostConfigDir() string        { return h.hostConfigDir }
func (h *Home) HostDataDir() string          { return h.hostDataDir }
func (h *Home) CeilingDir() string           { return h.ceilingDir }

// SessionsRoot returns PrivateRoot when sessions/ resides there (or when no
// legacy SharedRoot/sessions/ exists), falling back to SharedRoot for read
// compatibility with pre-WP2 fixtures that placed sessions/ under .sula-bio/.
func (h *Home) SessionsRoot() *os.Root {
	pr := h.PrivateRoot()
	if pr != nil {
		if _, err := pr.Lstat("sessions"); err == nil {
			return pr
		}
	}
	if h.root != nil {
		if _, err := h.root.Lstat("sessions"); err == nil {
			return h.root
		}
	}
	if pr != nil {
		return pr
	}
	return h.root
}

func (h *Home) Update(ctx context.Context, fn func(*Tx) error) error {
	recordWrite()
	_, err := h.update(ctx, false, fn)
	return err
}

func (h *Home) TryUpdate(ctx context.Context, fn func(*Tx) error) (bool, error) {
	recordWrite()
	return h.update(ctx, true, fn)
}

// ensureDirHierarchyInRoot traverses and creates dirRel strictly inside
// baseRoot via os.Root handles, rejecting any intermediate symlink or
// non-directory component with E_FS_UNSAFE.
func ensureDirHierarchyInRoot(h *Home, baseRoot *os.Root, dirRel string, dirPerm os.FileMode, gid int, caps *FSCaps, checkSameDev bool) (*os.Root, error) {
	if baseRoot == nil {
		return nil, &Error{Code: "E_ENTITY_OFFLINE", Message: "pinned root handle is closed"}
	}
	cur, err := baseRoot.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	if dirRel == "" || dirRel == "." {
		return cur, nil
	}
	for _, seg := range strings.Split(dirRel, "/") {
		if seg == "" || seg == "." {
			continue
		}
		created := false
		st, err := cur.Lstat(seg)
		if errors.Is(err, os.ErrNotExist) {
			if mkErr := cur.Mkdir(seg, 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				cur.Close()
				if isReadOnlyErr(mkErr) && caps != nil {
					caps.ReadOnly = true
					caps.Writable = false
					return nil, readOnlyFS(*caps)
				}
				return nil, mkErr
			}
			created = true
		} else if err != nil {
			cur.Close()
			return nil, err
		} else {
			if st.Mode()&os.ModeSymlink != 0 {
				cur.Close()
				return nil, &Error{Code: "E_FS_UNSAFE", Message: "symbolic link rejected under pinned root"}
			}
			if !st.IsDir() {
				cur.Close()
				return nil, &Error{Code: "E_FS_UNSAFE", Message: "non-directory intermediate component under pinned root"}
			}
		}
		next, err := openChild(cur, seg)
		if err != nil {
			cur.Close()
			return nil, err
		}
		if checkSameDev && h != nil {
			if err := h.sameDeviceRoot(next); err != nil {
				next.Close()
				cur.Close()
				return nil, err
			}
		}
		if created {
			fd, oErr := next.Open(".")
			if oErr != nil {
				next.Close()
				cur.Close()
				return nil, oErr
			}
			cfgErr := configurePermissionsForCaps(fd, dirPerm, gid, caps)
			_ = fd.Close()
			if cfgErr != nil {
				next.Close()
				cur.Close()
				return nil, cfgErr
			}
			if err := SyncDir(next, caps); err != nil {
				next.Close()
				cur.Close()
				return nil, err
			}
			if err := SyncDir(cur, caps); err != nil {
				next.Close()
				cur.Close()
				return nil, err
			}
		}
		cur.Close()
		cur = next
	}
	return cur, nil
}

// WriteCacheFile atomically writes a derived cache file under h.CachePath(),
// strictly confined through os.Root (PrivateRoot/local in personal mode, or a
// pinned external cache root in system/read-only mode), respecting mount capabilities.
func (h *Home) WriteCacheFile(rel string, data []byte) error {
	return h.writeCacheFileFenced(rel, data, nil)
}

func (h *Home) writeCacheFileFenced(rel string, data []byte, fence func() error) error {
	recordWrite()
	if fence != nil {
		if err := fence(); err != nil {
			return err
		}
	}
	curCaps := h.Caps()
	if h.cachePath == "" {
		return readOnlyFS(curCaps)
	}
	if !cleanRelative(rel) {
		return &Error{Code: "E_FS_UNSAFE", Message: "invalid cache path: " + rel}
	}
	if h.mode == ModePersonal && !curCaps.ReadOnly {
		pr, err := h.EnsurePrivateRoot()
		if err != nil {
			return err
		}
		cacheRel := path.Join("local", rel)
		privCaps := h.PrivateCaps()
		parent, err := ensureDirHierarchyInRoot(h, pr, path.Dir(cacheRel), 0o700, -1, &privCaps, false)
		if err != nil {
			return err
		}
		defer parent.Close()
		// Derived caches under PrivateRoot/local are disposable (SPEC-1.0 §9.3) and
		// reconstructed from fsynced truth on crash; skip per-file F_FULLFSYNC while
		// keeping O_EXCL+O_NOFOLLOW temp write, tx.CheckFence(), and atomic rename.
		cacheCaps := privCaps
		cacheCaps.FileSync = false
		cacheCaps.DirSync = false
		err = writeFileAtomicInRootFenced(parent, path.Base(cacheRel), data, 0o600, -1, &cacheCaps, fence)
		h.mergePrivateCaps(privCaps)
		return err
	}
	if st, err := os.Lstat(h.cachePath); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return &Error{Code: "E_FS_UNSAFE", Message: "symbolic link rejected for external cache root"}
	}
	if err := EnsureDirGroup(h.cachePath, 0o700, -1); err != nil {
		return err
	}
	cacheRoot, err := OpenDirPinned(h.cachePath)
	if err != nil {
		return err
	}
	defer cacheRoot.Close()
	cacheCaps, err := InspectCaps(cacheRoot)
	if err != nil {
		return err
	}
	parent, err := ensureDirHierarchyInRoot(h, cacheRoot, path.Dir(rel), 0o700, -1, &cacheCaps, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	cacheCaps.FileSync = false
	cacheCaps.DirSync = false
	return writeFileAtomicInRootFenced(parent, path.Base(rel), data, 0o600, -1, &cacheCaps, fence)
}

// WriteCacheFile writes a derived cache file under the active transaction's lease fence,
// re-checking tx.CheckFence() both before write and immediately before the atomic rename.
func (tx *Tx) WriteCacheFile(rel string, data []byte) error {
	if tx == nil || !tx.active {
		return errors.New("inactive storage transaction")
	}
	return tx.home.writeCacheFileFenced(rel, data, tx.CheckFence)
}

// RemoveCacheFile removes a derived cache file under the active transaction's lease fence.
// Only single-segment basenames (no path separators) are permitted (B2).
func (tx *Tx) RemoveCacheFile(rel string) error {
	if tx == nil || !tx.active {
		return errors.New("inactive storage transaction")
	}
	if err := tx.CheckFence(); err != nil {
		return err
	}
	if rel == "" || strings.ContainsAny(rel, `/\`) || !cleanRelative(rel) {
		return &Error{Code: "E_FS_UNSAFE", Message: "invalid cache filename: " + rel}
	}
	if tx.home.cachePath == "" {
		return nil
	}
	return tx.RemoveCacheFileInDir(tx.home.cachePath, rel)
}

// RemoveCacheFileInDir removes a single verified basename inside dir under tx.CheckFence().
func (tx *Tx) RemoveCacheFileInDir(dir, name string) error {
	if tx == nil || !tx.active {
		return errors.New("inactive storage transaction")
	}
	if err := tx.CheckFence(); err != nil {
		return err
	}
	if dir == "" || name == "" || strings.ContainsAny(name, `/\`) || !cleanRelative(name) {
		return &Error{Code: "E_FS_UNSAFE", Message: "invalid cache path: " + name}
	}
	root, err := OpenDirPinned(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer root.Close()
	if err := tx.CheckFence(); err != nil {
		return err
	}
	err = root.Remove(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// WriteDerivedFile atomically writes a derived ledger file (such as views/*)
// strictly confined inside h.root using the ledger's mode, group, and capabilities.
func (h *Home) WriteDerivedFile(rel string, data []byte) error {
	return h.writeDerivedFileFenced(rel, data, nil)
}

// WriteDerivedFile writes a derived ledger file (such as views/*) under the
// active transaction's lease fence, checking tx.CheckFence() before write and
// immediately before atomic rename (B1).
func (tx *Tx) WriteDerivedFile(rel string, data []byte) error {
	if tx == nil || !tx.active {
		return errors.New("inactive storage transaction")
	}
	return tx.home.writeDerivedFileFenced(rel, data, tx.CheckFence)
}

func (h *Home) writeDerivedFileFenced(rel string, data []byte, fence func() error) error {
	recordWrite()
	if fence != nil {
		if err := fence(); err != nil {
			return err
		}
	}
	if !cleanRelative(rel) {
		return &Error{Code: "E_FS_UNSAFE", Message: "invalid derived path: " + rel}
	}
	caps := h.Caps()
	if caps.ReadOnly {
		return readOnlyFS(caps)
	}
	perms := PermsForMode(h.mode)
	parent, err := ensureDirHierarchyInRoot(h, h.root, path.Dir(rel), perms.Dir, h.gid, &caps, true)
	if err != nil {
		return err
	}
	defer parent.Close()
	err = writeFileAtomicInRootFenced(parent, path.Base(rel), data, perms.File, h.gid, &caps, fence)
	h.mergeCaps(caps)
	return err
}

func (tx *Tx) CheckFence() error {
	if tx == nil || tx.lock == nil {
		return nil
	}
	return tx.lock.CheckFence()
}

func (tx *Tx) EnsureShardDir(parentRel, shard string) error {
	if !cleanRelative(parentRel) || shard == "" || strings.ContainsAny(shard, `/\`) || !cleanRelative(shard) {
		return errors.New("invalid shard path")
	}
	if err := tx.EnsureDir(parentRel); err != nil {
		return err
	}
	return tx.EnsureDir(path.Join(parentRel, shard))
}

func isPrivateRel(rel string) bool {
	return rel == "locks" || strings.HasPrefix(rel, "locks/") ||
		rel == "local" || strings.HasPrefix(rel, "local/") ||
		rel == "views" || strings.HasPrefix(rel, "views/") ||
		rel == "sessions" || strings.HasPrefix(rel, "sessions/") ||
		rel == "cursors" || strings.HasPrefix(rel, "cursors/") ||
		rel == "journal" || strings.HasPrefix(rel, "journal/") ||
		rel == "private" || strings.HasPrefix(rel, "private/") ||
		rel == "peers.json" || rel == "trust.json"
}

// isPrivatePlaneRel identifies paths that belong exclusively to PrivateRoot(eid)
// per SPEC-1.0 §3.1 (views/ stays gitignored under SharedRoot).
func isPrivatePlaneRel(rel string) bool {
	return rel == "locks" || strings.HasPrefix(rel, "locks/") ||
		rel == "local" || strings.HasPrefix(rel, "local/") ||
		rel == "sessions" || strings.HasPrefix(rel, "sessions/") ||
		rel == "cursors" || strings.HasPrefix(rel, "cursors/") ||
		rel == "journal" || strings.HasPrefix(rel, "journal/") ||
		rel == "peers.json" || rel == "trust.json"
}

func isSharedTruthDir(rel string) bool {
	return rel == "entries" || strings.HasPrefix(rel, "entries/") ||
		rel == "laws" || strings.HasPrefix(rel, "laws/") ||
		rel == "erasures" || strings.HasPrefix(rel, "erasures/") ||
		rel == "controllers" || strings.HasPrefix(rel, "controllers/") ||
		rel == "proposals" || strings.HasPrefix(rel, "proposals/") ||
		rel == "signals" || strings.HasPrefix(rel, "signals/")
}

func (tx *Tx) targetForRel(rel string) (*os.Root, *FSCaps, bool, error) {
	if isPrivatePlaneRel(rel) {
		pr, err := tx.home.EnsurePrivateRoot()
		if err != nil {
			return nil, nil, true, err
		}
		return pr, &tx.privateCaps, true, nil
	}
	return tx.home.root, &tx.sharedCaps, false, nil
}

func (tx *Tx) EnsureDir(rel string) error {
	if !tx.active {
		return errors.New("inactive storage transaction")
	}
	if !cleanRelative(rel) {
		return &Error{Code: "E_FS_UNSAFE", Message: "invalid directory path: " + rel}
	}
	if err := tx.lock.CheckFence(); err != nil {
		return err
	}
	// Do not dirty a detached/rebasing Git working tree with empty shared directories.
	if isSharedTruthDir(rel) && tx.home.GitState().BlocksSharedWrite() {
		return nil
	}
	targetRoot, targetCaps, isPriv, err := tx.targetForRel(rel)
	if err != nil {
		return err
	}
	parent, base, err := openParent(targetRoot, rel)
	if err != nil {
		return err
	}
	defer parent.Close()
	if isPriv {
		dirPerm := os.FileMode(0o700)
		gid := -1
		if tx.home.mode == ModeSystem && tx.home.privateMode == PrivateModeColocated {
			dirPerm = PermsForMode(ModeSystem).Dir
			gid = tx.home.gid
		}
		return tx.home.ensureDirOn(parent, base, dirPerm, gid, targetCaps, false, false)
	}
	perms := PermsForMode(tx.home.mode)
	return tx.home.ensureDirOn(parent, base, perms.Dir, tx.home.gid, &tx.sharedCaps, !isPrivateRel(rel), true)
}

func (tx *Tx) ensureParentDirs(root *os.Root, rel string, allowProjectTruth bool) error {
	dir := path.Dir(rel)
	if dir == "." || dir == "" {
		return nil
	}
	perms := PermsForMode(tx.home.mode)
	parts := strings.Split(dir, "/")
	cur := ""
	for _, p := range parts {
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		parent, base, err := openParent(root, cur)
		if err != nil {
			return err
		}
		err = tx.home.ensureDirOn(parent, base, perms.Dir, tx.home.gid, &tx.sharedCaps, allowProjectTruth, true)
		parent.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (h *Home) ensureDir(parent *os.Root, base string, allowProjectTruth bool) error {
	perms := PermsForMode(h.mode)
	caps := h.Caps()
	err := h.ensureDirOn(parent, base, perms.Dir, h.gid, &caps, allowProjectTruth, true)
	h.mergeCaps(caps)
	return err
}

func (h *Home) ensureDirOn(parent *os.Root, base string, dirPerm os.FileMode, gid int, caps *FSCaps, allowProjectTruth bool, checkSameDev bool) error {
	created := false
	if _, err := parent.Lstat(base); errors.Is(err, os.ErrNotExist) {
		err := parent.Mkdir(base, 0o700)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		created = err == nil
	} else if err != nil {
		return err
	}
	child, err := openChild(parent, base)
	if err != nil {
		return err
	}
	defer child.Close()
	fd, err := child.Open(".")
	if err != nil {
		return err
	}
	fdClosed := false
	defer func() {
		if !fdClosed {
			_ = fd.Close()
		}
	}()
	st, err := fd.Stat()
	if err != nil {
		return err
	}
	if checkSameDev {
		if err := h.sameDeviceFile(fd, st); err != nil {
			return err
		}
	}
	if !created {
		if allowProjectTruth && h.localAttachment && h.mode == ModePersonal {
			return VerifyProjectTruthPermissionsForCaps(st, *caps)
		}
		return VerifyPermissionsForCaps(st, dirPerm, gid, *caps)
	}
	if err := configurePermissionsForCaps(fd, dirPerm, gid, caps); err != nil {
		return err
	}
	fdClosed = true
	if err := fd.Close(); err != nil {
		return err
	}
	if err := SyncDir(child, caps); err != nil {
		return err
	}
	return SyncDir(parent, caps)
}

// sameDevice verifies a directory resides on the same mount as the ledger root.
func (h *Home) sameDevice(dirStat os.FileInfo) error {
	if !dirStat.IsDir() {
		return nil
	}
	caps := h.Caps()
	m := fileStatMeta(dirStat)
	if !m.ok || m.dev == 0 {
		if caps.StableInode && caps.Dev != 0 {
			return &Error{Code: "E_FS_UNSAFE", Message: "unable to prove directory volume identity on stable-inode volume"}
		}
		return nil
	}
	baseDev := caps.Dev
	if baseDev != 0 && m.dev != baseDev {
		return &Error{Code: "E_ENTITY_CHANGED", Message: "ledger subdirectory crosses filesystem mount boundary"}
	}
	return nil
}

// sameDeviceFile verifies an open directory descriptor resides on the same volume as the ledger root,
// using handle-level identity queries on Windows where FileInfo.Sys lacks volume serials.
func (h *Home) sameDeviceFile(fd *os.File, dirStat os.FileInfo) error {
	if dirStat != nil && !dirStat.IsDir() {
		return nil
	}
	caps := h.Caps()
	dev, _, _, ok, err := fileHandleIdentity(fd)
	if err != nil {
		// S1-3: Never silently treat handle identity query failure as same-device!
		return &Error{Code: "E_FS_UNSAFE", Message: "failed to verify handle volume identity: " + err.Error()}
	}
	if ok && dev != 0 {
		baseDev := caps.Dev
		if baseDev != 0 && dev != baseDev {
			return &Error{Code: "E_ENTITY_CHANGED", Message: "ledger subdirectory crosses filesystem mount boundary"}
		}
		return nil
	}
	if dirStat != nil {
		return h.sameDevice(dirStat)
	}
	if caps.StableInode && caps.Dev != 0 {
		return &Error{Code: "E_FS_UNSAFE", Message: "unable to prove handle volume identity on stable-inode volume"}
	}
	return nil
}

// sameDeviceRoot verifies a pinned directory root resides on the same volume as
// the ledger root by opening a real directory handle (required on Windows NTFS
// where FileInfo.Sys lacks volume serial numbers and only GetFileInformationByHandle
// proves volume identity).
func (h *Home) sameDeviceRoot(dir *os.Root) error {
	if dir == nil {
		return &Error{Code: "E_FS_UNSAFE", Message: "nil directory root for volume identity check"}
	}
	fd, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer fd.Close()
	st, err := fd.Stat()
	if err != nil {
		return err
	}
	return h.sameDeviceFile(fd, st)
}

func (tx *Tx) PublishNew(rel string, data []byte, opKey string) error {
	return tx.write(rel, data, opKey, true, PermsForMode(tx.home.mode).File, tx.home.gid)
}

func (tx *Tx) Replace(rel string, data []byte, opKey string) error {
	return tx.write(rel, data, opKey, false, PermsForMode(tx.home.mode).File, tx.home.gid)
}

func (tx *Tx) PublishPrivate(rel string, data []byte, opKey string) error {
	return tx.write(rel, data, opKey, true, 0o600, -1)
}

// EnsurePrivateDir creates a directory hierarchy strictly inside PrivateRoot(eid).
func (tx *Tx) EnsurePrivateDir(rel string) error {
	if !tx.active {
		return errors.New("inactive storage transaction")
	}
	if !cleanRelative(rel) {
		return &Error{Code: "E_FS_UNSAFE", Message: "invalid private directory path: " + rel}
	}
	if err := tx.lock.CheckFence(); err != nil {
		return err
	}
	pr, err := tx.home.EnsurePrivateRoot()
	if err != nil {
		return err
	}
	parts := strings.Split(rel, "/")
	cur := ""
	for _, p := range parts {
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		parent, base, err := openParent(pr, cur)
		if err != nil {
			return err
		}
		err = tx.home.ensureDirOn(parent, base, 0o700, -1, &tx.privateCaps, false, false)
		parent.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// WritePrivatePlane atomically writes a file strictly inside PrivateRoot(eid),
// bypassing SharedRoot path routing (used for PrivateRoot/erasures/ tombstones, etc.).
func (tx *Tx) WritePrivatePlane(rel string, data []byte, opKey string, newOnly bool) error {
	if !tx.active {
		return errors.New("inactive storage transaction")
	}
	if !cleanRelative(rel) {
		return &Error{Code: "E_FS_UNSAFE", Message: "invalid private path: " + rel}
	}
	if err := tx.lock.CheckFence(); err != nil {
		return err
	}
	pr, err := tx.home.EnsurePrivateRoot()
	if err != nil {
		return err
	}
	if dir := path.Dir(rel); dir != "." && dir != "" {
		if err := tx.EnsurePrivateDir(dir); err != nil {
			return err
		}
	}
	parent, base, err := openParent(pr, rel)
	if err != nil {
		return err
	}
	defer parent.Close()
	err = publish(parent, base, data, 0o600, -1, newOnly, &tx.privateCaps, tx.lock, tx.home.fault)
	var unknown *CommitUnknownError
	if errors.As(err, &unknown) {
		unknown.EntityID, unknown.OpKey, unknown.Path = tx.home.entityID, opKey, rel
	}
	return err
}

// RemovePrivatePlane removes a regular file strictly inside PrivateRoot(eid)
// with pre-removal lease fencing and directory sync (used to clear durable
// purge_in_progress recovery markers once all targets and cleanups succeed).
func (tx *Tx) RemovePrivatePlane(rel string) error {
	if !tx.active {
		return errors.New("inactive storage transaction")
	}
	if !cleanRelative(rel) {
		return &Error{Code: "E_FS_UNSAFE", Message: "invalid private path: " + rel}
	}
	if err := tx.lock.CheckFence(); err != nil {
		return err
	}
	pr := tx.home.PrivateRoot()
	if pr == nil {
		return nil
	}
	parent, base, err := openParent(pr, rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer parent.Close()
	if err := parent.Remove(base); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return SyncDir(parent, &tx.privateCaps)
}

// ReplaceSharedNoJournal atomically overwrites a shared-plane file in place without
// appending raw plaintext to the WAL (used exclusively by cryptographic purge).
func (tx *Tx) ReplaceSharedNoJournal(rel string, data []byte, opKey string) error {
	if !tx.active {
		return errors.New("inactive storage transaction")
	}
	if !cleanRelative(rel) {
		return &Error{Code: "E_FS_UNSAFE", Message: "invalid store path: " + rel}
	}
	if err := tx.lock.CheckFence(); err != nil {
		return err
	}
	return tx.writeSharedDirect(rel, data, opKey, false)
}

// BulkFile describes one file to atomically publish during a bulk import transaction.
type BulkFile struct {
	Rel     string
	Data    []byte
	NewOnly bool
	OpKey   string
}

// PublishBulk writes and atomically links/renames many files inside one locked
// transaction, deferring directory fsyncs to once per touched parent directory
// at the end of the batch. Intended for idempotent bulk imports.
func (tx *Tx) PublishBulk(files []BulkFile) error {
	if !tx.active {
		return errors.New("inactive storage transaction")
	}
	if len(files) == 0 {
		return nil
	}
	gs := tx.home.GitState()
	mode := PermsForMode(tx.home.mode).File
	gid := tx.home.gid
	parents := map[string]*os.Root{}
	defer func() {
		for _, p := range parents {
			_ = p.Close()
		}
	}()
	getParent := func(root *os.Root, checkSameDev bool, rel string) (*os.Root, string, error) {
		dirRel := path.Dir(rel)
		base := path.Base(rel)
		if dirRel == "." {
			dirRel = ""
		}
		key := "s:" + dirRel
		if !checkSameDev {
			key = "p:" + dirRel
		}
		if p, ok := parents[key]; ok {
			return p, base, nil
		}
		p, b, err := openParent(root, rel)
		if err != nil {
			return nil, "", err
		}
		if checkSameDev {
			if err := tx.home.sameDeviceRoot(p); err != nil {
				p.Close()
				return nil, "", err
			}
		}
		parents[key] = p
		return p, b, nil
	}
	var journaled []BulkFile
	for _, bf := range files {
		if err := tx.lock.CheckFence(); err != nil {
			return err
		}
		if !cleanRelative(bf.Rel) {
			return &Error{Code: "E_FS_UNSAFE", Message: "invalid bulk path: " + bf.Rel}
		}
		if isJournaledSharedRel(bf.Rel) {
			if gs.BlocksSharedWrite() {
				jErr := tx.stagePendingJournal(bf.Rel, bf.Data, gs)
				return jErr
			}
			if err := tx.recordStagedJournal(bf.Rel, bf.Data, gs); err != nil {
				return err
			}
			journaled = append(journaled, bf)
		}
		targetRoot, targetCaps, isPriv, err := tx.targetForRel(bf.Rel)
		if err != nil {
			return err
		}
		fMode, fGID := mode, gid
		if isPriv && !(tx.home.mode == ModeSystem && tx.home.privateMode == PrivateModeColocated) {
			fMode, fGID = 0o600, -1
		}
		parent, base, err := getParent(targetRoot, !isPriv, bf.Rel)
		if err != nil {
			return err
		}
		if err := publishNoSync(parent, base, bf.Data, fMode, fGID, bf.NewOnly, targetCaps, tx.lock, tx.home.fault); err != nil {
			return err
		}
	}
	for k, p := range parents {
		caps := &tx.sharedCaps
		if strings.HasPrefix(k, "p:") {
			caps = &tx.privateCaps
		}
		if err := SyncDir(p, caps); err != nil {
			return &CommitUnknownError{EntityID: tx.home.entityID, Cause: err}
		}
	}
	for _, bf := range journaled {
		if err := tx.recordCommittedJournal(bf.Rel, bf.Data, gs); err != nil {
			return err
		}
	}
	return nil
}

func publishNoSync(parent *os.Root, base string, data []byte, mode os.FileMode, gid int, newOnly bool, caps *FSCaps, lock *DirLock, fault func(string) error) error {
	if st, err := parent.Lstat(base); err == nil {
		if newOnly {
			return ErrAlreadyExists
		}
		if !st.Mode().IsRegular() {
			return errors.New("invalid replacement target")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	step := func(name string) error {
		if fault != nil {
			return fault(name)
		}
		return nil
	}
	name, err := randomName(".tmp-")
	if err != nil {
		return err
	}
	f, err := parent.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollowFlags(), 0o600)
	if err != nil {
		return err
	}
	closed := false
	cleanup := true
	defer func() {
		if !closed {
			_ = f.Close()
		}
		if cleanup {
			_ = parent.Remove(name)
		}
	}()
	if n, err := f.Write(data); err != nil {
		return err
	} else if n != len(data) {
		return io.ErrShortWrite
	}
	if err := configurePermissionsForCaps(f, mode, gid, caps); err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() != int64(len(data)) {
		return io.ErrShortWrite
	}
	if err := step("fileSync"); err != nil {
		return err
	}
	if err := SyncFile(f, caps); err != nil {
		return err
	}
	if err := step("close"); err != nil {
		return err
	}
	closed = true
	if err := f.Close(); err != nil {
		return err
	}
	// Pre-Publish Fencing immediately before Link/Rename: guard against
	// mid-batch lease loss, suspend, or split-brain concurrent writes.
	if err := lock.CheckFence(); err != nil {
		return err
	}
	if newOnly {
		if caps == nil || caps.HardLink {
			linkErr := parent.Link(name, base)
			if linkErr == nil {
				_ = parent.Remove(name)
				cleanup = false
				return nil
			}
			if errors.Is(linkErr, os.ErrExist) {
				return ErrAlreadyExists
			}
			if !isUnsupportedLinkErr(linkErr) {
				return linkErr
			}
			if caps != nil {
				caps.HardLink = false
			}
		}
		if err := renameNewOnlyAtomicFenced(parent, name, base, lock.CheckFence); err != nil {
			return err
		}
		cleanup = false
		return nil
	}
	if err := renameAtomicFenced(parent, name, base, lock.CheckFence); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (tx *Tx) stagePendingJournal(rel string, data []byte, gs GitWorktreeState) error {
	pr, err := tx.home.EnsurePrivateRoot()
	if err != nil {
		return err
	}
	seal := ExtractEmbeddedSeal(data)
	if seal == "" {
		seal = ComputeRawSeal(data)
	}
	rec := JournalRecord{
		EID:       tx.home.entityID,
		Format:    JournalRecordFormat,
		GitBranch: gs.Branch,
		GitDir:    gs.GitDir,
		GitHead:   gs.HeadSHA,
		Published: false,
		RawB64:    base64.StdEncoding.EncodeToString(data),
		RelPath:   rel,
		Seal:      seal,
		Status:    JournalStatusPending,
		TS:        time.Now().UTC().Format(time.RFC3339),
		Worktree:  CanonicalPath(tx.home.EntityRoot()),
	}
	jFile, err := AppendJournalRecord(pr, &tx.privateCaps, rec)
	if err != nil {
		return err
	}
	return &DetachedHeadError{
		Status:       "journaled",
		Reason:       "E_DETACHED_HEAD",
		RelPath:      rel,
		Seal:         seal,
		JournalFile:  jFile,
		ShortSHA:     gs.ShortSHA,
		InProgressOp: gs.InProgressOp,
	}
}

func (tx *Tx) recordStagedJournal(rel string, data []byte, gs GitWorktreeState) error {
	pr, err := tx.home.EnsurePrivateRoot()
	if err != nil {
		return err
	}
	seal := ExtractEmbeddedSeal(data)
	if seal == "" {
		seal = ComputeRawSeal(data)
	}
	rec := JournalRecord{
		EID:       tx.home.entityID,
		Format:    JournalRecordFormat,
		GitBranch: gs.Branch,
		GitDir:    gs.GitDir,
		GitHead:   gs.HeadSHA,
		Published: false,
		RawB64:    base64.StdEncoding.EncodeToString(data),
		RelPath:   rel,
		Seal:      seal,
		Status:    JournalStatusStaged,
		TS:        time.Now().UTC().Format(time.RFC3339),
		Worktree:  CanonicalPath(tx.home.EntityRoot()),
	}
	_, err = AppendJournalRecord(pr, &tx.privateCaps, rec)
	return err
}

func (tx *Tx) recordCommittedJournal(rel string, data []byte, gs GitWorktreeState) error {
	pr, err := tx.home.EnsurePrivateRoot()
	if err != nil {
		return err
	}
	seal := ExtractEmbeddedSeal(data)
	if seal == "" {
		seal = ComputeRawSeal(data)
	}
	rec := JournalRecord{
		EID:       tx.home.entityID,
		Format:    JournalRecordFormat,
		GitBranch: gs.Branch,
		GitDir:    gs.GitDir,
		GitHead:   gs.HeadSHA,
		Published: true,
		RawB64:    base64.StdEncoding.EncodeToString(data),
		RelPath:   rel,
		Seal:      seal,
		Status:    JournalStatusCommitted,
		TS:        time.Now().UTC().Format(time.RFC3339),
		Worktree:  CanonicalPath(tx.home.EntityRoot()),
	}
	_, err = AppendJournalRecord(pr, &tx.privateCaps, rec)
	return err
}

func (tx *Tx) writeSharedDirect(rel string, data []byte, opKey string, newOnly bool) error {
	if !tx.active {
		return errors.New("inactive storage transaction")
	}
	parent, base, err := openParent(tx.home.root, rel)
	if err != nil {
		return err
	}
	defer parent.Close()
	if err := tx.home.sameDeviceRoot(parent); err != nil {
		return err
	}
	err = publish(parent, base, data, PermsForMode(tx.home.mode).File, tx.home.gid, newOnly, &tx.sharedCaps, tx.lock, tx.home.fault)
	var unknown *CommitUnknownError
	if errors.As(err, &unknown) {
		unknown.EntityID, unknown.OpKey, unknown.Path = tx.home.entityID, opKey, rel
	}
	return err
}

func (tx *Tx) write(rel string, data []byte, opKey string, newOnly bool, mode os.FileMode, gid int) error {
	if !tx.active {
		return errors.New("inactive storage transaction")
	}
	if !cleanRelative(rel) {
		return &Error{Code: "E_FS_UNSAFE", Message: "invalid store path: " + rel}
	}
	// Shared-plane truth writes go through WAL journal + detached HEAD gate.
	journaledShared := isJournaledSharedRel(rel)
	var writeGS GitWorktreeState
	if journaledShared {
		writeGS = tx.home.GitState()
		if writeGS.BlocksSharedWrite() {
			return tx.stagePendingJournal(rel, data, writeGS)
		}
		if err := tx.recordStagedJournal(rel, data, writeGS); err != nil {
			return err
		}
	}
	targetRoot, targetCaps, isPriv, err := tx.targetForRel(rel)
	if err != nil {
		return err
	}
	if isPriv && !(tx.home.mode == ModeSystem && tx.home.privateMode == PrivateModeColocated) {
		mode, gid = 0o600, -1
	}
	parent, base, err := openParent(targetRoot, rel)
	if err != nil {
		return err
	}
	defer parent.Close()
	if !isPriv {
		if err := tx.home.sameDeviceRoot(parent); err != nil {
			return err
		}
	}
	err = publish(parent, base, data, mode, gid, newOnly, targetCaps, tx.lock, tx.home.fault)
	var unknown *CommitUnknownError
	if errors.As(err, &unknown) {
		unknown.EntityID, unknown.OpKey, unknown.Path = tx.home.entityID, opKey, rel
	}
	if err == nil && journaledShared {
		if jErr := tx.recordCommittedJournal(rel, data, writeGS); jErr != nil {
			return jErr
		}
	}
	return err
}

func (tx *Tx) SyncExisting(rel string) error {
	if !tx.active {
		return errors.New("inactive storage transaction")
	}
	targetRoot, targetCaps, isPriv, err := tx.targetForRel(rel)
	if err != nil {
		return err
	}
	parent, base, err := openParent(targetRoot, rel)
	if err != nil {
		return err
	}
	defer parent.Close()
	if !isPriv {
		if err := tx.home.sameDeviceRoot(parent); err != nil {
			return err
		}
	}
	f, err := parent.OpenFile(base, openExistingForSyncFlags()|openNoFollowReadFlags(), 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if err := checkPlatformFileSafety(st, f); err != nil {
		return err
	}
	if err := SyncFile(f, targetCaps); err != nil {
		return err
	}
	return SyncDir(parent, targetCaps)
}

func randomName(prefix string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

func syncDirectory(root *os.Root) error {
	fd, err := root.Open(".")
	if err != nil {
		return err
	}
	defer fd.Close()
	return fd.Sync()
}

func publish(parent *os.Root, base string, data []byte, mode os.FileMode, gid int, newOnly bool, caps *FSCaps, lock *DirLock, fault func(string) error) error {
	if st, err := parent.Lstat(base); err == nil {
		if newOnly {
			return ErrAlreadyExists
		}
		if !st.Mode().IsRegular() {
			return errors.New("invalid replacement target")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	step := func(name string) error {
		if fault != nil {
			return fault(name)
		}
		return nil
	}
	name, err := randomName(".tmp-")
	if err != nil {
		return err
	}
	if err := step("create"); err != nil {
		return err
	}
	f, err := parent.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollowFlags(), 0o600)
	if err != nil {
		return err
	}
	closed := false
	cleanup := true
	defer func() {
		if !closed {
			_ = f.Close()
		}
		if cleanup {
			_ = parent.Remove(name)
		}
	}()
	if err := step("write"); err != nil {
		return err
	}
	if n, err := f.Write(data); err != nil {
		return err
	} else if n != len(data) {
		return io.ErrShortWrite
	}
	if err := step("chmod"); err != nil {
		return err
	}
	if err := configurePermissionsForCaps(f, mode, gid, caps); err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() != int64(len(data)) {
		return io.ErrShortWrite
	}
	if err := step("fileSync"); err != nil {
		return err
	}
	if err := SyncFile(f, caps); err != nil {
		return err
	}
	if err := step("close"); err != nil {
		return err
	}
	closed = true
	if err := f.Close(); err != nil {
		return err
	}

	// Pre-Publish Fencing: guard against split-brain after laptop sleep / VM suspend.
	if err := lock.CheckFence(); err != nil {
		return err
	}

	if newOnly {
		usedLink := false
		if caps == nil || caps.HardLink {
			if err := step("link"); err != nil {
				return err
			}
			linkErr := parent.Link(name, base)
			if linkErr == nil {
				_ = parent.Remove(name)
				cleanup = false
				usedLink = true
			} else if errors.Is(linkErr, os.ErrExist) {
				return ErrAlreadyExists
			} else if isUnsupportedLinkErr(linkErr) {
				if caps != nil {
					caps.HardLink = false
				}
			} else {
				return linkErr
			}
		}
		if !usedLink {
			if err := step("rename"); err != nil {
				return err
			}
			if err := renameNewOnlyAtomicFenced(parent, name, base, lock.CheckFence); err != nil {
				return err
			}
			cleanup = false
		}
	} else {
		if err := step("rename"); err != nil {
			return err
		}
		if err := renameAtomicFenced(parent, name, base, lock.CheckFence); err != nil {
			return err
		}
		cleanup = false
	}

	if err := step("dirSync"); err != nil {
		return &CommitUnknownError{Cause: err}
	}
	if err := SyncDir(parent, caps); err != nil {
		return &CommitUnknownError{Cause: err}
	}
	return nil
}

// PotentiallyWritable reports whether the underlying mount is not read-only.
func (h *Home) PotentiallyWritable() bool {
	caps, err := InspectCaps(h.root)
	if err != nil {
		return false
	}
	return !caps.ReadOnly
}
