package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestTriStateCannotDowngradeAuthoritativePOSIX verifies that a tampered or stale
// local/fscaps.json claiming posix_perms=false can NEVER weaken strict POSIX
// permission checks on a PermAuthoritativePOSIX mount.
func TestTriStateCannotDowngradeAuthoritativePOSIX(t *testing.T) {
	dir := t.TempDir()
	localDir := filepath.Join(dir, "local")
	if err := os.MkdirAll(localDir, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := OpenDirPinned(dir)
	if err != nil {
		t.Fatal(err)
	}
	baseCaps, err := InspectCaps(root)
	root.Close()
	if err != nil {
		t.Fatal(err)
	}
	if baseCaps.PermClass != PermAuthoritativePOSIX {
		t.Skipf("temp dir is not PermAuthoritativePOSIX (got %v)", baseCaps.PermClass)
	}

	// Plant a forged v2 local/fscaps.json attempting to disable POSIX permission enforcement.
	forged := FSCaps{
		Format:     fscapsCacheFormat,
		FSType:     baseCaps.FSType,
		PermClass:  PermAuthoritativeNonPOSIX,
		POSIXPerms: false,
		Probed:     true,
		HardLink:   true,
		Flock:      true,
		FileSync:   true,
		DirSync:    true,
	}
	raw, _ := json.Marshal(forged)
	if err := os.WriteFile(filepath.Join(localDir, "fscaps.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	h, err := OpenHome(dir, true, "")
	if err != nil {
		t.Fatalf("OpenHome: %v", err)
	}
	defer h.Close()
	got := h.Caps()
	if got.PermClass != PermAuthoritativePOSIX || !got.POSIXPerms {
		t.Fatalf("forged fscaps.json downgraded AuthoritativePOSIX: %+v", got)
	}

	// Verify legacy v1.1.2 fscaps.json (without format="sula-bio/fscaps@2") never zeroes out HardLink/Flock/DirSync.
	legacyDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(legacyDir, "local"), 0o700); err != nil {
		t.Fatal(err)
	}
	legacyJSON := fmt.Sprintf(`{"tier":"A","fstype":%q,"dev":1,"root_ino":2}`, baseCaps.FSType)
	if err := os.WriteFile(filepath.Join(legacyDir, "local", "fscaps.json"), []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	lh, err := OpenHome(legacyDir, false, "")
	if err != nil {
		t.Fatalf("OpenHome legacy fscaps: %v", err)
	}
	defer lh.Close()
	lc := lh.Caps()
	if !lc.HardLink || !lc.Flock || !lc.FileSync || !lc.DirSync {
		t.Fatalf("legacy v1.1.2 fscaps.json zeroed out capabilities: %+v", lc)
	}

	// Verify 0o755 personal directory is STILL rejected by VerifyPermissionsForCaps.
	badDir := filepath.Join(dir, "badperm")
	if err := os.Mkdir(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(badDir, 0o755)
	st, err := os.Stat(badDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPermissionsForCaps(st, 0o700, -1, got); err == nil {
		t.Fatalf("expected VerifyPermissionsForCaps to reject 0755 on AuthoritativePOSIX")
	}
}

// TestDynamicVFSUnprobedAndInlineConvergence verifies read-only safety checks
// on unprobed DynamicVFS and inline POSIX permission convergence on first write.
func TestDynamicVFSUnprobedAndInlineConvergence(t *testing.T) {
	dir := t.TempDir()
	fPath := filepath.Join(dir, "sample.md")
	if err := os.WriteFile(fPath, []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(fPath)
	if err != nil {
		t.Fatal(err)
	}
	dynUnprobed := FSCaps{PermClass: PermDynamicVFS, Probed: false, POSIXPerms: false}
	if err := VerifyPermissionsForCaps(st, 0o600, -1, dynUnprobed); err != nil {
		t.Fatalf("unprobed DynamicVFS should accept owned regular file: %v", err)
	}

	// Symlink must still be rejected on unprobed DynamicVFS.
	linkPath := filepath.Join(dir, "sym.md")
	if err := os.Symlink(fPath, linkPath); err != nil {
		t.Fatal(err)
	}
	symSt, err := os.Lstat(linkPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPermissionsForCaps(symSt, 0o600, -1, dynUnprobed); err == nil {
		t.Fatalf("unprobed DynamicVFS must reject symlinks")
	}

	// Inline convergence on a real temp file (no pre-write probe storm).
	f, err := os.OpenFile(filepath.Join(dir, "real-first-write.tmp"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	caps := FSCaps{PermClass: PermDynamicVFS, Probed: false, POSIXPerms: false}
	if err := configurePermissionsForCaps(f, 0o600, -1, &caps); err != nil {
		t.Fatalf("configurePermissionsForCaps: %v", err)
	}
	if !caps.Probed {
		t.Fatalf("expected Probed=true after inline first-write probe")
	}
	if runtime.GOOS == "windows" {
		if caps.POSIXPerms {
			t.Fatalf("expected POSIXPerms=false on Windows non-POSIX temp dir, got true")
		}
	} else if !caps.POSIXPerms {
		t.Fatalf("expected POSIXPerms=true on local POSIX temp dir, got false")
	}
}

func withFastLockTimings(t *testing.T) {
	t.Helper()
	oldTTL := leaseTTL
	oldHB := leaseHeartbeatInterval
	oldStale := leaseStaleThreshold
	oldGrace := leaseInitGrace
	oldFence := leaseFenceWindow
	oldObs := leaseMonotonicObserveWindow

	leaseTTL = 400 * time.Millisecond
	leaseHeartbeatInterval = 80 * time.Millisecond
	leaseStaleThreshold = 250 * time.Millisecond
	leaseInitGrace = 80 * time.Millisecond
	leaseFenceWindow = 100 * time.Millisecond
	leaseMonotonicObserveWindow = 150 * time.Millisecond

	t.Cleanup(func() {
		leaseTTL = oldTTL
		leaseHeartbeatInterval = oldHB
		leaseStaleThreshold = oldStale
		leaseInitGrace = oldGrace
		leaseFenceWindow = oldFence
		leaseMonotonicObserveWindow = oldObs
	})
}

// TestHybridLockV2_NoFlockNoHardLinkStress stress-tests 16 concurrent goroutines
// when both flock and hardlink are disabled (pure lease + rename mode).
func TestHybridLockV2_NoFlockNoHardLinkStress(t *testing.T) {
	dir := t.TempDir()
	h, err := OpenHome(dir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Force pure lease + rename-only mode on BOTH shared caps and privateCaps
	// (since locks reside under PrivateRoot, PrivateCaps controls AcquireDirLock).
	h.capsMu.Lock()
	h.caps.Flock = false
	h.caps.HardLink = false
	h.privateCaps.Flock = false
	h.privateCaps.HardLink = false
	h.capsMu.Unlock()
	if mode := h.Caps().LockMode(); mode != "lease" {
		t.Fatalf("expected lease lock mode on caps, got %q", mode)
	}
	if mode := h.PrivateCaps().LockMode(); mode != "lease" {
		t.Fatalf("expected lease lock mode on privateCaps, got %q", mode)
	}

	var counter atomic.Int64
	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 3; i++ {
				opCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				err := h.Update(opCtx, func(tx *Tx) error {
					n := counter.Add(1)
					if err := tx.EnsureDir("entries"); err != nil {
						return err
					}
					rel := fmt.Sprintf("entries/w-%02d-%02d.md", id, i)
					if err := tx.PublishNew(rel, []byte(fmt.Sprintf("n=%d\n", n)), rel); err != nil {
						return err
					}
					return tx.Replace("counter.txt", []byte(fmt.Sprintf("%d\n", n)), "cnt")
				})
				cancel()
				if err != nil {
					errCh <- err
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent lease-only write failed: %v", err)
	}
	if counter.Load() != 48 {
		t.Fatalf("expected 48 commits, got %d", counter.Load())
	}
}

// TestHybridLockV2_SameHostDeadPIDInstantReclaim verifies that a stale lease from
// a dead PID on the same host is reclaimed immediately without waiting for TTL.
func TestHybridLockV2_SameHostDeadPIDInstantReclaim(t *testing.T) {
	dir := t.TempDir()
	locksPath := filepath.Join(dir, "locks")
	if err := os.MkdirAll(locksPath, 0o700); err != nil {
		t.Fatal(err)
	}
	// Seed a dead same-host lease with fresh timestamp.
	dead := LeaseRecord{
		Format:       leaseFormat,
		Token:        "dead-same-host-token",
		Seq:          1,
		PID:          999999, // dead PID
		HostID:       localHostID(),
		AcquiredUTC:  time.Now().UTC().Format(time.RFC3339Nano),
		HeartbeatUTC: time.Now().UTC().Format(time.RFC3339Nano),
		TTLSec:       60,
	}
	raw, _ := json.Marshal(dead)
	if err := os.WriteFile(filepath.Join(locksPath, leaseFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	locksRoot, err := OpenDirPinned(locksPath)
	if err != nil {
		t.Fatal(err)
	}
	defer locksRoot.Close()

	caps := FSCaps{Writable: true, Flock: false, HardLink: false, FileSync: true, DirSync: true}
	start := time.Now()
	lk, ok, err := AcquireDirLock(context.Background(), locksRoot, &caps, 0o600, -1, false)
	if err != nil || !ok {
		t.Fatalf("AcquireDirLock failed to reclaim dead same-host lease: ok=%v err=%v", ok, err)
	}
	defer lk.Release()
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("expected instant same-host dead-PID reclaim, took %v", elapsed)
	}
}

// TestHybridLockV2_FAT32FutureMtimeCrossTimezoneReclaim verifies that a foreign-host
// stale lease whose mtime is +9 hours in the future (e.g. FAT32 local-time disk moved
// across UTC+9 -> UTC-5) is reclaimed via monotonic static observation without hanging.
func TestHybridLockV2_FAT32FutureMtimeCrossTimezoneReclaim(t *testing.T) {
	withFastLockTimings(t)
	dir := t.TempDir()
	locksPath := filepath.Join(dir, "locks")
	if err := os.MkdirAll(locksPath, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := LeaseRecord{
		Format:       leaseFormat,
		Token:        "foreign-tokyo-crashed-token",
		Seq:          7,
		PID:          4242,
		HostID:       "remote-host-tokyo-dead",
		AcquiredUTC:  time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339Nano),
		HeartbeatUTC: time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339Nano),
		TTLSec:       1,
	}
	raw, _ := json.Marshal(stale)
	leasePath := filepath.Join(locksPath, leaseFileName)
	if err := os.WriteFile(leasePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Shift mtime +9 hours into the future to simulate FAT32 cross-timezone timestamp jump!
	future := time.Now().Add(9 * time.Hour)
	if err := os.Chtimes(leasePath, future, future); err != nil {
		t.Fatal(err)
	}

	locksRoot, err := OpenDirPinned(locksPath)
	if err != nil {
		t.Fatal(err)
	}
	defer locksRoot.Close()

	caps := FSCaps{Writable: true, Flock: false, HardLink: false, LocalTimeMtime: true, FileSync: true, DirSync: true}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	lk, ok, err := AcquireDirLock(ctx, locksRoot, &caps, 0o600, -1, false)
	if err != nil || !ok {
		t.Fatalf("failed to reclaim +9h future-mtime FAT32 stale lease: ok=%v err=%v", ok, err)
	}
	defer lk.Release()
}

// TestHybridLockV2_PrePublishFencingAfterSuspend verifies that if our lease is stolen
// while paused/suspended beyond leaseFenceWindow, CheckFence() and Tx.PublishNew abort
// with E_LOCK_LOST and leave neither the target file nor temp residue on disk.
func TestHybridLockV2_PrePublishFencingAfterSuspend(t *testing.T) {
	withFastLockTimings(t)
	dir := t.TempDir()
	h, err := OpenHome(dir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.caps.Flock = false
	h.caps.HardLink = false

	err = h.Update(context.Background(), func(tx *Tx) error {
		// Simulate laptop sleep/suspend: push lastConfirmedMono past leaseFenceWindow
		// and overwrite write.lease with another host's winning token.
		tx.lock.mu.Lock()
		tx.lock.lastConfirmedMono = time.Now().Add(-10 * leaseFenceWindow)
		tx.lock.mu.Unlock()

		thief := LeaseRecord{
			Format:       leaseFormat,
			Token:        "other-host-winning-token",
			Seq:          99,
			PID:          1111,
			HostID:       "other-host-winner",
			AcquiredUTC:  time.Now().UTC().Format(time.RFC3339Nano),
			HeartbeatUTC: time.Now().UTC().Format(time.RFC3339Nano),
			TTLSec:       60,
		}
		raw, _ := json.Marshal(thief)
		if err := os.WriteFile(filepath.Join(h.PrivatePath(), "locks", leaseFileName), raw, 0o600); err != nil {
			return err
		}
		return tx.PublishNew("should-not-exist.md", []byte("split-brain\n"), "op-fenced")
	})
	var se *Error
	if !errors.As(err, &se) || se.Code != "E_LOCK_LOST" {
		t.Fatalf("expected E_LOCK_LOST after lease theft, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "should-not-exist.md")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("fenced write must not publish target file, statErr=%v", statErr)
	}
	entries, _ := os.ReadDir(dir)
	for _, de := range entries {
		if len(de.Name()) >= 5 && de.Name()[:5] == ".tmp-" {
			t.Fatalf("fenced write left temp residue: %s", de.Name())
		}
	}
}

// TestHybridLockV2_ConcurrentStaleReclaimNoWinnerDeletion verifies that when 8
// contenders simultaneously race to reclaim a single expired lease, none of them
// deletes another contender's newly acquired lease.
func TestHybridLockV2_ConcurrentStaleReclaimNoWinnerDeletion(t *testing.T) {
	withFastLockTimings(t)
	acquireTimeout := 5 * time.Second
	if raceDetectorEnabled {
		// Under heavy 2-core Windows -race NTFS contention, widen lease TTL and
		// acquire budget so scheduler pauses do not cause spurious E_LOCK_LOST
		// while preserving strict mutual exclusion and stale-reclaim checks.
		leaseTTL = 5 * time.Second
		leaseHeartbeatInterval = 250 * time.Millisecond
		leaseStaleThreshold = 1 * time.Second
		acquireTimeout = 15 * time.Second
	}
	dir := t.TempDir()
	locksPath := filepath.Join(dir, "locks")
	if err := os.MkdirAll(locksPath, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := LeaseRecord{
		Format:       leaseFormat,
		Token:        "expired-contended-token",
		Seq:          1,
		PID:          999998,
		HostID:       "dead-remote-host",
		AcquiredUTC:  time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339Nano),
		HeartbeatUTC: time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339Nano),
		TTLSec:       1,
	}
	raw, _ := json.Marshal(stale)
	leasePath := filepath.Join(locksPath, leaseFileName)
	if err := os.WriteFile(leasePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-10 * time.Minute)
	_ = os.Chtimes(leasePath, oldTime, oldTime)

	locksRoot, err := OpenDirPinned(locksPath)
	if err != nil {
		t.Fatal(err)
	}
	defer locksRoot.Close()

	var active atomic.Int32
	var maxConcurrent atomic.Int32
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			caps := FSCaps{Writable: true, Flock: false, HardLink: false, FileSync: true, DirSync: true}
			ctx, cancel := context.WithTimeout(context.Background(), acquireTimeout)
			defer cancel()
			lk, ok, err := AcquireDirLock(ctx, locksRoot, &caps, 0o600, -1, false)
			if err != nil || !ok {
				errCh <- fmt.Errorf("acquire ok=%v err=%w", ok, err)
				return
			}
			cur := active.Add(1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			// Verify our lease is still intact right before release (not deleted by a late reclaimer).
			if err := lk.CheckFence(); err != nil {
				active.Add(-1)
				lk.Release()
				errCh <- fmt.Errorf("lease broken during critical section: %w", err)
				return
			}
			active.Add(-1)
			lk.Release()
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent stale reclaim race failed: %v", err)
	}
	if maxConcurrent.Load() != 1 {
		t.Fatalf("mutual exclusion violated: maxConcurrent=%d", maxConcurrent.Load())
	}
}

// TestSyncErrorsRealIOvsUnsupported verifies that genuine storage/hardware/quota
// errors (EIO, ENOSPC, EDQUOT, EROFS, ESTALE, ETIMEDOUT) and regular-file
// permission/bad-fd errors (EACCES, EPERM, EBADF) are NEVER swallowed as
// unsupported file sync capabilities, while directory sync handles separate semantics.
func TestSyncErrorsRealIOvsUnsupported(t *testing.T) {
	realErrs := []error{
		syscall.EIO, syscall.ENOSPC, syscall.EDQUOT,
		syscall.EROFS, syscall.ESTALE, syscall.ETIMEDOUT,
	}
	for _, err := range realErrs {
		if !isRealIOErr(err) {
			t.Fatalf("expected isRealIOErr(%v) == true", err)
		}
		if isUnsupportedFileSyncErr(err, false) || isUnsupportedFileSyncErr(err, true) {
			t.Fatalf("real IO error %v must NEVER be classified as unsupported file sync", err)
		}
		if isUnsupportedDirSyncErr(err, false) || isUnsupportedDirSyncErr(err, true) {
			t.Fatalf("real IO error %v must NEVER be classified as unsupported dir sync", err)
		}
	}
	// Regular files must NEVER treat EACCES, EPERM, EBADF, or wrapped errno 5 as unsupported.
	neverUnsupportedFile := []error{
		syscall.EACCES, syscall.EPERM, syscall.EBADF,
		fmt.Errorf("wrapped access denied: %w", syscall.Errno(5)),
		fmt.Errorf("wrapped ebadf: %w", syscall.EBADF),
	}
	for _, err := range neverUnsupportedFile {
		if isUnsupportedFileSyncErr(err, false) || isUnsupportedFileSyncErr(err, true) {
			t.Fatalf("regular file error %v must NEVER downgrade FileSync", err)
		}
	}
	// Genuine unsupported file sync errors.
	unsupportedFile := []error{
		syscall.ENOTSUP, syscall.EOPNOTSUPP, syscall.ENOSYS,
	}
	for _, err := range unsupportedFile {
		if isRealIOErr(err) {
			t.Fatalf("expected isRealIOErr(%v) == false", err)
		}
		if !isUnsupportedFileSyncErr(err, false) {
			t.Fatalf("expected isUnsupportedFileSyncErr(%v) == true", err)
		}
	}
	// Directory sync additionally tolerates EINVAL/EBADF on filesystems without dir fsync.
	for _, err := range []error{syscall.EINVAL, syscall.EBADF, syscall.ENOTSUP, syscall.EOPNOTSUPP, syscall.ENOSYS} {
		if !isUnsupportedDirSyncErr(err, false) {
			t.Fatalf("expected isUnsupportedDirSyncErr(%v) == true", err)
		}
	}
	// Verify mergeObservedCaps refuses to carry over a poisoned FileSync=false on known writable FSs.
	dst := FSCaps{FSType: "ntfs", FileSync: true, DirSync: false}
	mergeObservedCaps(&dst, FSCaps{FSType: "ntfs", FileSync: false, DirSync: false})
	if !dst.FileSync {
		t.Fatalf("mergeObservedCaps must NOT adopt poisoned FileSync=false on ntfs")
	}
}

// TestReadOnlyContainerCopyOnReadAndMissingHome verifies that in a pure --read-only
// container (read-only TMPDIR, unset HOME, read-only ledger), OpenHome(false) and
// CopyOnRead succeed cleanly with zero writes.
func TestReadOnlyContainerCopyOnReadAndMissingHome(t *testing.T) {
	base := t.TempDir()
	ledgerDir := filepath.Join(base, "ledger")
	if err := os.MkdirAll(ledgerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ledgerDir, "bio.json"), []byte(`{"mode":"personal","entity_id":"ro-test"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ledgerDir, "data.txt"), []byte("immutable-payload\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	roTmp := filepath.Join(base, "ro-tmp")
	if err := os.MkdirAll(roTmp, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roTmp, 0o700) })

	t.Setenv("TMPDIR", roTmp)
	t.Setenv("TEMP", roTmp)
	t.Setenv("TMP", roTmp)
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	t.Setenv("APPDATA", "")
	t.Setenv("LOCALAPPDATA", "")
	t.Setenv("XDG_CACHE_HOME", "")

	h, err := OpenHome(ledgerDir, false, "")
	if err != nil {
		t.Fatalf("OpenHome(forWrite=false) with empty HOME failed: %v", err)
	}
	defer h.Close()

	// CopyOnRead must seamlessly fall back to bounded in-memory double-verified read when TMPDIR is 0555.
	got, err := CopyOnRead(h.Root(), "data.txt", 1024)
	if err != nil {
		t.Fatalf("CopyOnRead fallback in read-only TMPDIR failed: %v", err)
	}
	if string(got) != "immutable-payload\n" {
		t.Fatalf("unexpected CopyOnRead payload: %q", string(got))
	}

	// externalCacheDir with empty HOME must return "" without error.
	if ext := externalCacheDir("", "ro-test", ledgerDir, true); ext != "" {
		t.Fatalf("expected empty externalCacheDir when HOME/XDG unset, got %q", ext)
	}
}

// TestPathNormCaseAndUnicodeNFDNFC verifies cross-FS path canonicalization,
// SamePath, and IsSameOrDescendant (including macOS case-insensitivity and NFD/NFC).
func TestPathNormCaseAndUnicodeNFDNFC(t *testing.T) {
	dir := t.TempDir()
	// Create a real directory with accented Unicode name (NFC).
	nfcDir := filepath.Join(dir, "caf\u00e9", "SubDir")
	if err := os.MkdirAll(nfcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	nfdDir := filepath.Join(dir, "cafe\u0301", "SubDir")

	if runtime.GOOS == "darwin" {
		// On macOS APFS/HFS+, NFD and NFC refer to the exact same directory and
		// CanonicalPath (via F_GETPATH) must unify them!
		if !SamePath(nfcDir, nfdDir) {
			t.Fatalf("expected SamePath(%q, %q) == true on darwin (canon: %q vs %q)",
				nfcDir, nfdDir, CanonicalPath(nfcDir), CanonicalPath(nfdDir))
		}
		// Case-insensitive APFS default: SubDir vs subdir.
		lowerDir := filepath.Join(dir, "caf\u00e9", "subdir")
		if st1, err1 := os.Stat(nfcDir); err1 == nil {
			if st2, err2 := os.Stat(lowerDir); err2 == nil && os.SameFile(st1, st2) {
				if !SamePath(nfcDir, lowerDir) {
					t.Fatalf("expected SamePath for case variant on case-insensitive volume")
				}
				child := filepath.Join(lowerDir, "deep", "file.go")
				if !IsSameOrDescendant(nfcDir, child) {
					t.Fatalf("expected IsSameOrDescendant for case-variant child")
				}
			}
		}
	}

	child := filepath.Join(nfcDir, "child")
	if !IsSameOrDescendant(nfcDir, child) {
		t.Fatalf("expected IsSameOrDescendant(parent, child) == true")
	}
	sibling := nfcDir + "-other"
	if IsSameOrDescendant(nfcDir, sibling) {
		t.Fatalf("sibling prefix must not match IsSameOrDescendant")
	}
}

// TestNTFSNoDirSyncWritableAndAliasPathNorm regresses two Windows/cross-platform
// root causes:
//  1. Writable non-POSIX filesystems with DirSync=false (such as native Windows NTFS)
//     must create PrivateRoot, locks/, and publish entries cleanly without calling
//     SyncFile on directory handles or misclassifying directory fsync as E_FS_READONLY.
//  2. Directory aliases (e.g. symlinked ancestors or Windows 8.3 short paths) must
//     canonicalize consistently for SamePath and IsSameOrDescendant.
func TestNTFSNoDirSyncWritableAndAliasPathNorm(t *testing.T) {
	dir := t.TempDir()
	h, err := OpenHome(dir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Simulate native Windows NTFS capability profile (rw, non-posix, FileSync=true, DirSync=false)
	// while keeping the actual mounted FSType so Home.Update's anti-remount FSType guard passes on POSIX hosts.
	h.capsMu.Lock()
	h.caps.PermClass = PermAuthoritativeNonPOSIX
	h.caps.POSIXPerms = false
	h.caps.ReadOnly = false
	h.caps.Writable = true
	h.caps.FileSync = true
	h.caps.DirSync = false
	h.capsMu.Unlock()

	ntfsCaps := FSCaps{
		FSType:     "ntfs",
		PermClass:  PermAuthoritativeNonPOSIX,
		POSIXPerms: false,
		ReadOnly:   false,
		Writable:   true,
		FileSync:   true,
		DirSync:    false,
	}
	if err := SyncDir(h.Root(), &ntfsCaps); err != nil {
		t.Fatalf("SyncDir on writable ntfs/no-dirsync must succeed as no-op, got: %v", err)
	}

	if err := h.Update(context.Background(), func(tx *Tx) error {
		if err := tx.EnsureDir("entries"); err != nil {
			return err
		}
		if err := tx.EnsureShardDir("entries", "aa"); err != nil {
			return err
		}
		if err := tx.PublishNew("entries/aa/sample.md", []byte("ntfs-ok\n"), "ntfs-op-1"); err != nil {
			return err
		}
		if err := tx.SyncExisting("entries/aa/sample.md"); err != nil {
			return err
		}
		if err := tx.Replace("entries/aa/sample.md", []byte("ntfs-replaced\n"), "ntfs-op-2"); err != nil {
			return err
		}
		if err := tx.WriteDerivedFile("views/test.md", []byte("derived-ok\n")); err != nil {
			return err
		}
		return tx.PublishBulk([]BulkFile{{Rel: "entries/aa/bulk.md", Data: []byte("bulk-ok\n"), NewOnly: true}})
	}); err != nil {
		t.Fatalf("writable ntfs/no-dirsync Home.Update failed: %v", err)
	}
	// Verify sameDeviceRoot fails closed when volume device ID does not match!
	if h.Caps().StableInode && h.Caps().Dev != 0 {
		origDev := h.Caps().Dev
		h.capsMu.Lock()
		h.caps.Dev = origDev ^ 0x12345
		h.capsMu.Unlock()
		if err := h.sameDeviceRoot(h.Root()); err == nil {
			t.Fatalf("expected sameDeviceRoot to fail closed on mismatched volume Dev")
		}
		h.capsMu.Lock()
		h.caps.Dev = origDev
		h.capsMu.Unlock()
	}
	if h.Caps().ReadOnly {
		t.Fatalf("writable ntfs Home was mistakenly downgraded to ReadOnly")
	}
	if err := h.WriteCacheFile("probe.json", []byte(`{"ok":true}`+"\n")); err != nil {
		t.Fatalf("WriteCacheFile on ntfs/no-dirsync failed: %v", err)
	}

	// Alias path normalization (symlinked root or case-variant descendant).
	realRoot := filepath.Join(dir, "RealRoot", "Sub")
	if err := os.MkdirAll(realRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		aliasRoot := filepath.Join(dir, "alias-root")
		if err := os.Symlink(filepath.Join(dir, "RealRoot"), aliasRoot); err != nil {
			t.Fatal(err)
		}
		nestedViaAlias := filepath.Join(aliasRoot, "Sub", "future", "transcript.jsonl")
		if !IsSameOrDescendant(realRoot, nestedViaAlias) {
			t.Fatalf("expected IsSameOrDescendant(%q, %q) == true across symlinked ancestor", realRoot, nestedViaAlias)
		}
		if !SamePath(filepath.Join(dir, "RealRoot"), aliasRoot) {
			t.Fatalf("expected SamePath(%q, %q) == true", filepath.Join(dir, "RealRoot"), aliasRoot)
		}
	}
}

// TestWindowsPathValidationAndUNCGuard verifies S1-4 cross-platform Windows path
// guards: rejecting drive-relative paths, Win32 device namespaces, ADS colons,
// reserved DOS device names, and traversal while accepting valid drive & UNC paths.
func TestWindowsPathValidationAndUNCGuard(t *testing.T) {
	valid := []string{
		`C:\Users\alice\proj\ok.jsonl`,
		`C:/Users/alice/proj/ok.jsonl`,
		`\\fileserver\share\dir\ok.jsonl`,
		`//fileserver/share/dir/ok.jsonl`,
	}
	for _, p := range valid {
		if !IsWindowsAbsolutePath(p) {
			t.Fatalf("expected IsWindowsAbsolutePath(%q) == true", p)
		}
		if err := ValidateWindowsPathSegments(p); err != nil {
			t.Fatalf("expected ValidateWindowsPathSegments(%q) == nil, got %v", p, err)
		}
	}
	invalidAbs := []string{
		"",
		`C:relative\file.txt`,
		`\\?\C:\Users\alice\file.txt`,
		`\\.\PhysicalDrive0`,
		`//?/C:/Users/alice/file.txt`,
		`\\server\C:\escape`,
	}
	for _, p := range invalidAbs {
		if IsWindowsAbsolutePath(p) {
			t.Fatalf("expected IsWindowsAbsolutePath(%q) == false", p)
		}
	}
	invalidSegs := []string{
		`C:\Users\alice\file.txt:stream`,
		`C:\Users\alice\CON.txt`,
		`C:\Users\alice\nul`,
		`C:\Users\alice\COM1`,
		`C:\Users\alice\trail.\file.txt`,
		`C:\Users\alice\..\escape.txt`,
		`\\fileserver\share\file.txt:ads`,
		`\\fileserver\share\AUX.json`,
	}
	for _, p := range invalidSegs {
		if err := ValidateWindowsPathSegments(p); err == nil {
			t.Fatalf("expected ValidateWindowsPathSegments(%q) to reject unsafe path", p)
		}
	}
	for _, badURI := range []string{
		"file:///C:/Users/alice/file.txt:ads",
		"file:///C:/Users/alice/CON.txt",
		"file://fileserver/share/AUX.json",
		"file://fileserver/C:/Users/alice/ok.jsonl",
	} {
		if got, err := ParseFileURIForOS(badURI, "windows"); err == nil {
			t.Fatalf("expected ParseFileURIForOS(%q, windows) to fail, got %q", badURI, got)
		}
	}
}
