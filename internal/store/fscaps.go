package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// PermClass classifies a mount's kernel permission enforcement regime.
type PermClass uint8

const (
	// PermAuthoritativePOSIX denotes a local kernel POSIX filesystem whose
	// permission checks must never be downgraded by on-disk cache files.
	PermAuthoritativePOSIX PermClass = iota
	// PermAuthoritativeNonPOSIX denotes a mount whose kernel/options do not
	// enforce per-file POSIX mode bits (FAT32, exFAT, MNT_IGNORE_OWNERSHIP,
	// or Linux fmask/dmask/umask/file_mode/noperm mounts).
	PermAuthoritativeNonPOSIX
	// PermDynamicVFS denotes a FUSE, 9p/drvfs, SMB/CIFS, NFS, or unknown VFS
	// whose permission persistence depends on server/mount behavior and is
	// converged inline during the first real write without pre-write probe storms.
	PermDynamicVFS
)

func (p PermClass) String() string {
	switch p {
	case PermAuthoritativePOSIX:
		return "posix"
	case PermAuthoritativeNonPOSIX:
		return "non-posix"
	case PermDynamicVFS:
		return "dynamic-vfs"
	default:
		return "unknown"
	}
}

const fscapsCacheFormat = "sula-bio/fscaps@2"

// FSCaps describes observed and reactively adapted filesystem capabilities.
// FSType is strictly diagnostic and never gates write eligibility.
type FSCaps struct {
	Format         string    `json:"format,omitempty"`
	FSType         string    `json:"fstype"`
	PermClass      PermClass `json:"perm_class"`
	Dev            uint64    `json:"dev"`
	RootIno        uint64    `json:"root_ino"`
	ReadOnly       bool      `json:"read_only"`
	Writable       bool      `json:"writable"`
	POSIXPerms     bool      `json:"posix_perms"`
	HardLink       bool      `json:"hard_link"`
	Flock          bool      `json:"flock"`
	FileSync       bool      `json:"file_sync"`
	DirSync        bool      `json:"dir_sync"`
	StableInode    bool      `json:"stable_inode"`
	IsOverlay      bool      `json:"is_overlay,omitempty"`
	LocalTimeMtime bool      `json:"local_time_mtime,omitempty"`
	CaseSensitive  *bool     `json:"case_sensitive,omitempty"`
	Probed         bool      `json:"probed"`
}

// LockMode reports the active concurrency locking strategy for this mount.
func (c FSCaps) LockMode() string {
	if c.Flock {
		return "flock+lease"
	}
	return "lease"
}

// Summary formats a compact factual capability profile for doctor and CLI output.
func (c FSCaps) Summary() string {
	if c.ReadOnly {
		return fmt.Sprintf("fs=%s (read-only)", c.FSType)
	}
	parts := []string{"rw"}
	switch {
	case c.PermClass == PermAuthoritativePOSIX:
		parts = append(parts, "posix")
	case c.PermClass == PermAuthoritativeNonPOSIX:
		parts = append(parts, "non-posix")
	case c.Probed && c.POSIXPerms:
		parts = append(parts, "dynamic-vfs:posix")
	case c.Probed && !c.POSIXPerms:
		parts = append(parts, "dynamic-vfs:non-posix")
	default:
		parts = append(parts, "dynamic-vfs:unprobed")
	}
	parts = append(parts, c.LockMode())
	if c.HardLink {
		parts = append(parts, "hardlink")
	} else {
		parts = append(parts, "rename-only")
	}
	if c.DirSync {
		parts = append(parts, "dirsync")
	} else {
		parts = append(parts, "no-dirsync")
	}
	return fmt.Sprintf("fs=%s (%s)", c.FSType, strings.Join(parts, ", "))
}

type capsMemoKey struct {
	path   string
	fstype string
	dev    uint64
}

var capsMemo sync.Map // map[capsMemoKey]FSCaps

// InspectCaps performs a strictly read-only, zero-write kernel inspection of root.
func InspectCaps(root *os.Root) (FSCaps, error) {
	fd, err := root.Open(".")
	if err != nil {
		return FSCaps{}, err
	}
	defer fd.Close()
	st, err := fd.Stat()
	if err != nil {
		return FSCaps{}, err
	}
	m := fileStatMeta(st)
	caps, err := inspectMountOS(fd, m.dev)
	if err != nil {
		return FSCaps{}, err
	}
	if caps.RootIno == 0 {
		caps.RootIno = m.ino
	}
	return caps, nil
}

// InspectDirCaps opens dir pinned (read-only, zero writes) and inspects its mount capabilities.
func InspectDirCaps(dir string) (FSCaps, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return FSCaps{}, err
	}
	root, err := OpenDirPinned(abs)
	if err != nil {
		return FSCaps{}, err
	}
	defer root.Close()
	return InspectCaps(root)
}

func readOnlyFS(caps FSCaps) error {
	name := caps.FSType
	if name == "" {
		name = "filesystem"
	}
	return &Error{
		Code:    "E_FS_READONLY",
		Message: fmt.Sprintf("%s is read-only; attach via local_proxy if writes are needed (sula-bio --home <local-home> init --role-kind local_proxy --subject <path>)", name),
	}
}

func noPOSIXPermsFS(caps FSCaps) error {
	return &Error{
		Code:    "E_FS_NO_POSIX_PERMS",
		Message: fmt.Sprintf("%s does not support POSIX permissions/ownership required for --system shared group mode; use personal mode instead", caps.FSType),
	}
}

// externalCacheDir resolves a private external cache directory for system mode
// or read-only mounts. It never fails open on missing $HOME; it returns "" so
// callers degrade gracefully to in-memory indexing.
func externalCacheDir(userHome, entityID, ledgerPath string, readOnly bool) string {
	base := ""
	if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" && filepath.IsAbs(xdg) && userHome == "" {
		base = xdg
	}
	if base == "" {
		if userHome == "" {
			if cdir, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cdir) != "" {
				base = cdir
			} else if uh, err := os.UserHomeDir(); err == nil && strings.TrimSpace(uh) != "" {
				base = filepath.Join(uh, ".cache")
			} else {
				return ""
			}
		} else {
			base = filepath.Join(userHome, ".cache")
		}
	}
	sum := sha256.Sum256([]byte(CanonicalPath(ledgerPath)))
	key := entityID
	if key == "" {
		key = "anon"
	}
	key = fmt.Sprintf("%s_%s", key, hex.EncodeToString(sum[:6]))
	uidSeg := currentUserCacheSegment()
	if readOnly {
		return filepath.Join(base, "sula-bio", "ro", uidSeg, key)
	}
	return filepath.Join(base, "sula-bio", uidSeg, key)
}

func (h *Home) getCaps(forWrite bool) error {
	caps, err := InspectCaps(h.root)
	if err != nil {
		return err
	}
	// Merge in-process memoized reactive observations (never downgrading AuthoritativePOSIX).
	memoKey := capsMemoKey{path: h.path, fstype: caps.FSType, dev: caps.Dev}
	if v, ok := capsMemo.Load(memoKey); ok {
		prev := v.(FSCaps)
		mergeObservedCaps(&caps, prev)
	}

	// Resolve cache path without failing on missing $HOME in minimal containers.
	if h.mode == ModePersonal && !caps.ReadOnly {
		if h.privatePath != "" {
			h.cachePath = filepath.Join(h.privatePath, "local")
		} else {
			h.cachePath = filepath.Join(h.path, "local")
		}
	} else {
		h.cachePath = externalCacheDir(h.userHome, h.entityID, h.path, caps.ReadOnly)
	}

	// Read diagnostic/cached fscaps.json strictly read-only.
	// Security invariant: on-disk cache can NEVER downgrade AuthoritativePOSIX.
	if h.cachePath != "" {
		if cache, err := OpenDirPinned(h.cachePath); err == nil {
			if data, readErr := ReadRegularBounded(cache, "fscaps.json", 4096); readErr == nil {
				var cached FSCaps
				if json.Unmarshal(data, &cached) == nil && cached.Format == fscapsCacheFormat && cached.FSType == caps.FSType {
					mergeObservedCaps(&caps, cached)
				}
			}
			cache.Close()
		}
	}

	h.caps = caps

	if forWrite {
		if caps.ReadOnly {
			return readOnlyFS(caps)
		}
		if h.mode == ModeSystem && caps.PermClass == PermAuthoritativeNonPOSIX {
			return noPOSIXPermsFS(caps)
		}
		if h.mode == ModeSystem && caps.PermClass == PermDynamicVFS && caps.Probed && !caps.POSIXPerms {
			return noPOSIXPermsFS(caps)
		}
	}
	return nil
}

func isKnownFileSyncCapableFS(fsType string) bool {
	switch strings.ToLower(strings.TrimSpace(fsType)) {
	case "apfs", "hfs", "hfs+", "ext4", "ext3", "xfs", "btrfs", "zfs", "ntfs", "refs", "fat", "fat32", "exfat", "tmpfs":
		return true
	default:
		return false
	}
}

// mergeObservedCaps applies previously discovered reactive flags from src into dst
// while strictly protecting PermAuthoritativePOSIX against any downgrade and
// refusing to carry over historically poisoned FileSync=false on standard writable FSs.
func mergeObservedCaps(dst *FSCaps, src FSCaps) {
	if !src.HardLink {
		dst.HardLink = false
	}
	if !src.Flock {
		dst.Flock = false
	}
	if !src.FileSync && !isKnownFileSyncCapableFS(dst.FSType) {
		dst.FileSync = false
	}
	if !src.DirSync {
		dst.DirSync = false
	}
	if dst.CaseSensitive == nil && src.CaseSensitive != nil {
		v := *src.CaseSensitive
		dst.CaseSensitive = &v
	}
	// Only DynamicVFS adopts probed POSIXPerms from memo/cache.
	if dst.PermClass == PermDynamicVFS && src.Probed {
		dst.POSIXPerms = src.POSIXPerms
		dst.Probed = true
	}
}

func (h *Home) rememberCaps() {
	if h == nil {
		return
	}
	h.capsMu.Lock()
	if h.caps.PermClass == PermAuthoritativePOSIX {
		h.caps.POSIXPerms = true
	}
	c := h.caps
	h.capsMu.Unlock()
	capsMemo.Store(capsMemoKey{path: h.path, fstype: c.FSType, dev: c.Dev}, c)
}

func (h *Home) persistCapsBestEffort() {
	if h == nil || h.cachePath == "" {
		return
	}
	c := h.Caps()
	if c.ReadOnly {
		return
	}
	h.rememberCaps()
	out := h.Caps()
	out.Format = fscapsCacheFormat
	data, err := json.Marshal(out)
	if err != nil {
		return
	}
	_ = h.WriteCacheFile("fscaps.json", data)
}

// probePOSIXPermsOnFile converges POSIXPerms inline on an already-created real
// temporary/lease file without creating any extra probe files.
func probePOSIXPermsOnFile(f *os.File) bool {
	if err := f.Chmod(0o640); err != nil {
		return false
	}
	st1, err := f.Stat()
	if err != nil || st1.Mode().Perm() != 0o640 {
		_ = f.Chmod(0o600)
		return false
	}
	if err := f.Chmod(0o600); err != nil {
		return false
	}
	st2, err := f.Stat()
	return err == nil && st2.Mode().Perm() == 0o600
}

// convergeDynamicPOSIX probes POSIX permission persistence on f once for a
// DynamicVFS home and memoizes the result.
func (h *Home) convergeDynamicPOSIX(f *os.File) {
	if h == nil {
		return
	}
	cur := h.Caps()
	if cur.PermClass != PermDynamicVFS || cur.Probed {
		return
	}
	probed := probePOSIXPermsOnFile(f)
	h.capsMu.Lock()
	if h.caps.PermClass == PermDynamicVFS && !h.caps.Probed {
		h.caps.POSIXPerms = probed
		h.caps.Probed = true
	}
	h.capsMu.Unlock()
	h.rememberCaps()
}

// SyncFile fsyncs f, adapting reactively when the underlying filesystem does
// not support fsync while always propagating genuine I/O errors.
func SyncFile(f *os.File, caps *FSCaps) error {
	if caps != nil && !caps.FileSync {
		return nil
	}
	err := f.Sync()
	if err == nil {
		return nil
	}
	if isRealIOErr(err) {
		return err
	}
	nonPOSIX := caps != nil && !caps.POSIXPerms
	if isUnsupportedFileSyncErr(err, nonPOSIX) {
		if caps != nil {
			caps.FileSync = false
		}
		return nil
	}
	return err
}

// SyncDir fsyncs a pinned directory, adapting reactively when the underlying
// filesystem does not support directory fsync while always propagating real I/O errors.
func SyncDir(root *os.Root, caps *FSCaps) error {
	if caps != nil && !caps.DirSync {
		return nil
	}
	err := syncDirectory(root)
	if err == nil {
		return nil
	}
	if isRealIOErr(err) {
		return err
	}
	nonPOSIX := caps != nil && !caps.POSIXPerms
	if isUnsupportedDirSyncErr(err, nonPOSIX) {
		if caps != nil {
			caps.DirSync = false
		}
		return nil
	}
	return err
}

// SyncDirPath best-effort fsyncs dirPath using capability-aware error classification.
func SyncDirPath(dirPath string) error {
	root, err := OpenDirPinned(dirPath)
	if err != nil {
		return err
	}
	defer root.Close()
	caps, _ := InspectCaps(root)
	return SyncDir(root, &caps)
}
