package bio

import (
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

var selfHealMu sync.Mutex

// canSelfHealDerivedCache checks all safety gates before attempting an atomic
// disposable cache write under PrivateRoot/local/ during a read path.
// Truth-layer files (entries/, laws/, bio.json, FORMAT, erasures/, journal/,
// sessions/) are NEVER touched by derived-cache self-healing.
func canSelfHealDerivedCache(h *store.Home, cfg ConfigV3, allowWriteCache bool) bool {
	if !allowWriteCache || h == nil || h.CachePath() == "" {
		return false
	}
	if os.Getenv("SULA_BIO_READONLY_CACHE") == "1" {
		return false
	}
	if !cfg.FormatAccess.CanWrite() || cfg.RoleKind == "backup_readonly" || cfg.IdentityCopied {
		return false
	}
	if !h.PotentiallyWritable() || h.Caps().ReadOnly || h.PrivateCaps().ReadOnly {
		return false
	}
	if hasPurgeInProgressMarker(h) {
		return false
	}
	if st, err := os.Stat(h.Path()); err == nil && st.Mode().Perm()&0o200 == 0 {
		return false
	}
	if pp := h.PrivatePath(); pp != "" {
		if st, err := os.Stat(pp); err == nil && st.Mode().Perm()&0o200 == 0 {
			return false
		}
	}
	if cp := h.CachePath(); cp != "" {
		if st, err := os.Stat(cp); err == nil && st.Mode().Perm()&0o200 == 0 {
			return false
		}
	}
	return true
}

// trySelfHealDerivedCache atomically persists disposable derived cache files
// under PrivateRoot/local/ with a non-blocking lock file to avoid torn
// multi-file writes across concurrent readers. Any lock contention or
// read-only/permission error degrades silently to in-memory computation.
func trySelfHealDerivedCache(h *store.Home, cfg ConfigV3, allowWriteCache bool, fn func(writeFn func(string, []byte) error) error) {
	if !canSelfHealDerivedCache(h, cfg, allowWriteCache) {
		return
	}
	selfHealMu.Lock()
	defer selfHealMu.Unlock()

	if !canSelfHealDerivedCache(h, cfg, allowWriteCache) {
		return
	}
	if h.Mode() == store.ModePersonal {
		if _, err := h.EnsurePrivateRoot(); err != nil {
			return
		}
	}
	cacheDir := h.CachePath()
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return
	}
	lockPath := filepath.Join(cacheDir, ".cache-heal.lock")
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if st, sErr := os.Stat(lockPath); sErr == nil && st.ModTime().Before(time.Now().Add(-60*time.Second)) {
			_ = os.Remove(lockPath)
			lf, err = os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		}
		if err != nil {
			return
		}
	}
	_ = lf.Close()
	defer func() { _ = os.Remove(lockPath) }()

	if hasPurgeInProgressMarker(h) {
		return
	}
	_ = fn(h.WriteCacheFile)
}
