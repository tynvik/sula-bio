package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// TestHP1_CheckFenceRejectsExpiredLeasePostSuspend verifies S1-02(a):
// After a 75s laptop suspend, even if our own (token, seq) is still on disk in
// write.lease, CheckFence() MUST reject the expired lease with E_LOCK_LOST
// rather than resurrecting it.
func TestHP1_CheckFenceRejectsExpiredLeasePostSuspend(t *testing.T) {
	dir := t.TempDir()
	locksPath := filepath.Join(dir, "locks")
	if err := os.MkdirAll(locksPath, 0o700); err != nil {
		t.Fatal(err)
	}
	locksRoot, err := OpenDirPinned(locksPath)
	if err != nil {
		t.Fatal(err)
	}
	defer locksRoot.Close()

	caps := FSCaps{Writable: true, Flock: false, HardLink: false, FileSync: true, DirSync: true}
	lk, ok, err := AcquireDirLock(context.Background(), locksRoot, &caps, 0o600, -1, false)
	if err != nil || !ok {
		t.Fatalf("AcquireDirLock: ok=%v err=%v", ok, err)
	}
	defer lk.Release()

	// Stop background heartbeat deterministically before simulating 75s suspend.
	close(lk.stopCh)
	<-lk.doneCh
	lk.stopCh = nil

	// Overwrite write.lease with our own token & seq, but heartbeat_utc 75s ago (TTL 60s => expired!).
	curSeq := lk.seq.Load()
	expired := LeaseRecord{
		Format:       leaseFormat,
		Token:        lk.token,
		Seq:          curSeq,
		PID:          lk.pid,
		HostID:       lk.hostID,
		AcquiredUTC:  lk.acqUTC,
		HeartbeatUTC: time.Now().UTC().Add(-75 * time.Second).Format(time.RFC3339Nano),
		TTLSec:       60,
	}
	raw, _ := json.Marshal(expired)
	if err := os.WriteFile(filepath.Join(locksPath, leaseFileName), append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	// Simulate wall-clock jump after suspend (monotonic did not advance as much as wall clock).
	lk.mu.Lock()
	lk.lastConfirmedWall = time.Now().UTC().Add(-75 * time.Second)
	lk.mu.Unlock()

	err = lk.CheckFence()
	var se *Error
	if !errors.As(err, &se) || se.Code != "E_LOCK_LOST" {
		t.Fatalf("expected E_LOCK_LOST for post-suspend expired lease, got %v", err)
	}

	// Also verify remaining TTL < 20s (e.g. 45s elapsed out of 60s TTL => 15s remaining) fails closed with E_LOCK_LOST.
	lowTTL := expired
	lowTTL.HeartbeatUTC = time.Now().UTC().Add(-45 * time.Second).Format(time.RFC3339Nano)
	rawLow, _ := json.Marshal(lowTTL)
	if err := os.WriteFile(filepath.Join(locksPath, leaseFileName), append(rawLow, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	err = lk.CheckFence()
	if !errors.As(err, &se) || se.Code != "E_LOCK_LOST" {
		t.Fatalf("expected E_LOCK_LOST for remaining TTL < 20s, got %v", err)
	}

	// Verify healthy lease past 20s fence window (25s elapsed, 35s remaining >= 20s) actively renews on disk and increments seq!
	healthy := expired
	healthy.HeartbeatUTC = time.Now().UTC().Add(-25 * time.Second).Format(time.RFC3339Nano)
	rawHealthy, _ := json.Marshal(healthy)
	if err := os.WriteFile(filepath.Join(locksPath, leaseFileName), append(rawHealthy, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	lk.mu.Lock()
	lk.lastConfirmedWall = time.Now().UTC().Add(-25 * time.Second)
	lk.mu.Unlock()

	if err := lk.CheckFence(); err != nil {
		t.Fatalf("expected CheckFence to actively renew healthy lease, got %v", err)
	}
	if lk.seq.Load() != curSeq+1 {
		t.Fatalf("expected in-memory seq %d after renewal, got %d", curSeq+1, lk.seq.Load())
	}
	onDisk, _, err := readLeaseFile(locksRoot, leaseFileName)
	if err != nil {
		t.Fatalf("readLeaseFile after renewal: %v", err)
	}
	if onDisk.Seq != curSeq+1 {
		t.Fatalf("expected on-disk seq %d after renewal, got %d", curSeq+1, onDisk.Seq)
	}
}

// TestHP1_CheckFenceRejectsBumpedSeq verifies S1-02(b):
// A lease file whose Seq was bumped out-of-band (even with matching Token) is
// rejected by CheckFence() with E_LOCK_LOST.
func TestHP1_CheckFenceRejectsBumpedSeq(t *testing.T) {
	dir := t.TempDir()
	locksPath := filepath.Join(dir, "locks")
	if err := os.MkdirAll(locksPath, 0o700); err != nil {
		t.Fatal(err)
	}
	locksRoot, err := OpenDirPinned(locksPath)
	if err != nil {
		t.Fatal(err)
	}
	defer locksRoot.Close()

	caps := FSCaps{Writable: true, Flock: false, HardLink: false, FileSync: true, DirSync: true}
	lk, ok, err := AcquireDirLock(context.Background(), locksRoot, &caps, 0o600, -1, false)
	if err != nil || !ok {
		t.Fatalf("AcquireDirLock: ok=%v err=%v", ok, err)
	}
	defer lk.Release()

	close(lk.stopCh)
	<-lk.doneCh
	lk.stopCh = nil

	curSeq := lk.seq.Load()
	bumped := LeaseRecord{
		Format:       leaseFormat,
		Token:        lk.token, // same token, bumped seq!
		Seq:          curSeq + 5,
		PID:          lk.pid,
		HostID:       lk.hostID,
		AcquiredUTC:  lk.acqUTC,
		HeartbeatUTC: time.Now().UTC().Format(time.RFC3339Nano),
		TTLSec:       60,
	}
	raw, _ := json.Marshal(bumped)
	if err := os.WriteFile(filepath.Join(locksPath, leaseFileName), append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	lk.mu.Lock()
	lk.lastConfirmedMono = time.Now().Add(-2 * leaseFenceWindow)
	lk.mu.Unlock()

	err = lk.CheckFence()
	var se *Error
	if !errors.As(err, &se) || se.Code != "E_LOCK_LOST" {
		t.Fatalf("expected E_LOCK_LOST for bumped seq, got %v", err)
	}
}

// TestHP1_ReclaimStaleLeaseIncrementsSeq verifies S1-02(c):
// Reclaiming a stale lease with Seq=41 MUST initialize the new lease with Seq=42
// (monotonic fencing sequence across stale reclaims).
func TestHP1_ReclaimStaleLeaseIncrementsSeq(t *testing.T) {
	dir := t.TempDir()
	locksPath := filepath.Join(dir, "locks")
	if err := os.MkdirAll(locksPath, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := LeaseRecord{
		Format:       leaseFormat,
		Token:        "dead-holder-token",
		Seq:          41,
		PID:          999997,
		HostID:       localHostID(),
		AcquiredUTC:  time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339Nano),
		HeartbeatUTC: time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339Nano),
		TTLSec:       60,
	}
	raw, _ := json.Marshal(stale)
	if err := os.WriteFile(filepath.Join(locksPath, leaseFileName), append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	locksRoot, err := OpenDirPinned(locksPath)
	if err != nil {
		t.Fatal(err)
	}
	defer locksRoot.Close()

	caps := FSCaps{Writable: true, Flock: false, HardLink: false, FileSync: true, DirSync: true}
	lk, ok, err := AcquireDirLock(context.Background(), locksRoot, &caps, 0o600, -1, false)
	if err != nil || !ok {
		t.Fatalf("AcquireDirLock after stale lease: ok=%v err=%v", ok, err)
	}
	defer lk.Release()

	if got := lk.seq.Load(); got < 42 {
		t.Fatalf("expected reclaimed lease seq >= 42 (prev.Seq+1), got %d", got)
	}
	onDisk, _, err := readLeaseFile(locksRoot, leaseFileName)
	if err != nil {
		t.Fatalf("readLeaseFile: %v", err)
	}
	if onDisk.Seq < 42 {
		t.Fatalf("expected on-disk reclaimed lease seq >= 42, got %d", onDisk.Seq)
	}
}

// TestHP1_PublishBulkAbortsOnMidBatchLeaseLoss verifies S1-02(d):
// When lease ownership is lost mid-batch (after staging temp file 2, right
// before Link/Rename), publishNoSync checks CheckFence() and aborts with
// E_LOCK_LOST without publishing file 2 or leaving temp files behind.
func TestHP1_PublishBulkAbortsOnMidBatchLeaseLoss(t *testing.T) {
	withFastLockTimings(t)
	dir := t.TempDir()
	h, err := OpenHome(dir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.caps.Flock = false
	h.caps.HardLink = false

	var closeCount atomic.Int32
	err = h.Update(context.Background(), func(tx *Tx) error {
		if err := tx.EnsureDir("entries"); err != nil {
			return err
		}
		h.fault = func(step string) error {
			if step == "close" && closeCount.Add(1) == 2 {
				// Simulate mid-batch suspend + lease theft right after closing temp file 2,
				// immediately before publishNoSync's CheckFence() + Rename.
				// Hold renewMu while overwriting write.lease and backdating lastConfirmedMono
				// so the background heartbeat cannot race in between and refresh the lease.
				tx.lock.renewMu.Lock()
				thief := LeaseRecord{
					Format:       leaseFormat,
					Token:        "mid-batch-thief",
					Seq:          999,
					PID:          2222,
					HostID:       "other-host",
					AcquiredUTC:  time.Now().UTC().Format(time.RFC3339Nano),
					HeartbeatUTC: time.Now().UTC().Format(time.RFC3339Nano),
					TTLSec:       60,
				}
				raw, _ := json.Marshal(thief)
				_ = os.WriteFile(filepath.Join(h.PrivatePath(), "locks", leaseFileName), append(raw, '\n'), 0o600)
				tx.lock.mu.Lock()
				tx.lock.lastConfirmedMono = time.Now().Add(-10 * leaseFenceWindow)
				tx.lock.mu.Unlock()
				tx.lock.renewMu.Unlock()
			}
			return nil
		}
		defer func() { h.fault = nil }()
		return tx.PublishBulk([]BulkFile{
			{Rel: "entries/f1.md", Data: []byte("one\n"), NewOnly: true, OpKey: "op1"},
			{Rel: "entries/f2.md", Data: []byte("two\n"), NewOnly: true, OpKey: "op2"},
			{Rel: "entries/f3.md", Data: []byte("three\n"), NewOnly: true, OpKey: "op3"},
		})
	})

	var se *Error
	if !errors.As(err, &se) || se.Code != "E_LOCK_LOST" {
		t.Fatalf("expected E_LOCK_LOST mid-batch, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "entries", "f1.md")); err != nil {
		t.Fatalf("expected file 1 to be published before mid-batch theft: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "entries", "f2.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file 2 MUST NOT be published after mid-batch lease loss: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "entries", "f3.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file 3 MUST NOT be published after mid-batch lease loss: err=%v", err)
	}
	items, _ := os.ReadDir(filepath.Join(dir, "entries"))
	for _, it := range items {
		if len(it.Name()) >= 5 && it.Name()[:5] == ".tmp-" {
			t.Fatalf("leftover temp file after mid-batch E_LOCK_LOST: %s", it.Name())
		}
	}
}

// TestHP1_HeartbeatRetriesTransientError verifies S1-02 heartbeat resilience:
// A transient write error during heartbeat records heartbeatErr without
// permanently killing the heartbeat goroutine, so subsequent ticks recover.
func TestHP1_HeartbeatRetriesTransientError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod 0500 read-only dir simulation is POSIX-only")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses chmod 0500")
	}
	withFastLockTimings(t)
	dir := t.TempDir()
	locksPath := filepath.Join(dir, "locks")
	if err := os.MkdirAll(locksPath, 0o700); err != nil {
		t.Fatal(err)
	}
	locksRoot, err := OpenDirPinned(locksPath)
	if err != nil {
		t.Fatal(err)
	}
	defer locksRoot.Close()

	caps := FSCaps{Writable: true, Flock: false, HardLink: false, FileSync: true, DirSync: true}
	lk, ok, err := AcquireDirLock(context.Background(), locksRoot, &caps, 0o600, -1, false)
	if err != nil || !ok {
		t.Fatalf("AcquireDirLock: ok=%v err=%v", ok, err)
	}
	defer func() {
		_ = os.Chmod(locksPath, 0o700)
		lk.Release()
	}()

	// Induce a transient write failure on locks dir (read succeeds, temp file creation fails with EACCES).
	if err := os.Chmod(locksPath, 0o500); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	sawErr := false
	for time.Now().Before(deadline) {
		lk.mu.Lock()
		hasErr := lk.heartbeatErr != nil
		lk.mu.Unlock()
		if hasErr {
			sawErr = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !sawErr {
		t.Fatalf("expected heartbeat goroutine to record transient error")
	}
	// Restore write permission; heartbeat goroutine MUST still be alive and recover!
	seqBefore := lk.seq.Load()
	if err := os.Chmod(locksPath, 0o700); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	recovered := false
	for time.Now().Before(deadline) {
		lk.mu.Lock()
		hbErr := lk.heartbeatErr
		lk.mu.Unlock()
		if hbErr == nil && lk.seq.Load() > seqBefore {
			recovered = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !recovered {
		t.Fatalf("heartbeat goroutine exited permanently on transient I/O hiccup instead of retrying")
	}
}

// TestHP1_SymlinkEscapeBlockedInWriteDerivedAndCacheAndPrivateRoot verifies S1-06:
// Intermediate symlinks under SharedRoot (views -> outside, private -> outside)
// and PrivateRoot (local -> outside) MUST be blocked with E_FS_UNSAFE.
func TestHP1_SymlinkEscapeBlockedInWriteDerivedAndCacheAndPrivateRoot(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. WriteDerivedFile: .sula-bio/views -> outside MUST fail closed with E_FS_UNSAFE.
	t.Run("WriteDerivedFileViewsSymlink", func(t *testing.T) {
		ledgerDir := filepath.Join(base, "proj1", ".sula-bio")
		if err := os.MkdirAll(ledgerDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(ledgerDir, "views")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		h, err := OpenHomeWithOptions(ledgerDir, OpenHomeOptions{ForWrite: true, CeilingDir: base})
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()

		err = h.WriteDerivedFile("views/sub/laws.md", []byte("escaped\n"))
		var se *Error
		if !errors.As(err, &se) || se.Code != "E_FS_UNSAFE" {
			t.Fatalf("expected E_FS_UNSAFE for views symlink escape, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(outside, "sub", "laws.md")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("WriteDerivedFile escaped via views symlink into outside dir!")
		}
	})

	// 2. EnsurePrivateRoot & WriteCacheFile: colocated .sula-bio/private -> outside MUST fail closed with E_FS_UNSAFE.
	t.Run("ColocatedPrivateRootSymlink", func(t *testing.T) {
		ledgerDir := filepath.Join(base, "proj2", ".sula-bio")
		if err := os.MkdirAll(ledgerDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(ledgerDir, "private")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		h, err := OpenHomeWithOptions(ledgerDir, OpenHomeOptions{ForWrite: true, CeilingDir: base})
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()

		if _, err := h.EnsurePrivateRoot(); err == nil {
			t.Fatalf("EnsurePrivateRoot MUST reject symlinked colocated private dir")
		} else {
			var se *Error
			if !errors.As(err, &se) || se.Code != "E_FS_UNSAFE" {
				t.Fatalf("expected E_FS_UNSAFE for colocated private symlink, got %v", err)
			}
		}

		err = h.WriteCacheFile("world_index.json", []byte(`{"evil":true}`))
		var se *Error
		if !errors.As(err, &se) || se.Code != "E_FS_UNSAFE" {
			t.Fatalf("expected E_FS_UNSAFE for WriteCacheFile through symlinked private dir, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(outside, "local", "world_index.json")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("WriteCacheFile escaped via private symlink!")
		}
	})

	// 3. WriteCacheFile: PrivateRoot/local -> outside MUST fail closed with E_FS_UNSAFE.
	t.Run("PrivateRootLocalSymlink", func(t *testing.T) {
		ledgerDir := filepath.Join(base, "proj3", ".sula-bio")
		if err := os.MkdirAll(filepath.Join(ledgerDir, "private"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(ledgerDir, "private", "local")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		h, err := OpenHomeWithOptions(ledgerDir, OpenHomeOptions{ForWrite: true, CeilingDir: base})
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()

		err = h.WriteCacheFile("sub/world_index.json", []byte(`{"evil":true}`))
		var se *Error
		if !errors.As(err, &se) || se.Code != "E_FS_UNSAFE" {
			t.Fatalf("expected E_FS_UNSAFE for PrivateRoot/local symlink escape, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(outside, "sub", "world_index.json")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("WriteCacheFile escaped via PrivateRoot/local symlink!")
		}
	})
}

// TestHP1_WindowsDeviceNamespaceAndNormalizeRelAnchorHardening verifies S1-06(2,3).
func TestHP1_WindowsDeviceNamespaceAndNormalizeRelAnchorHardening(t *testing.T) {
	badWinURIs := []string{
		"file://./pipe/x",
		"file://./pipe/evil",
		"file://?/GLOBALROOT/Device/Harddisk0",
		"file://%3f/GLOBALROOT/x",
		"file://../share/x",
		"file://bad:host/share/x",
		"file://a..b/share/x",
		"file://-bad/share/x",
		"file://bad-/share/x",
		"file://bad_host/share/x",
	}
	for _, u := range badWinURIs {
		got, err := ParseFileURIForOS(u, "windows")
		if err == nil {
			t.Errorf("ParseFileURIForOS(%q, windows) = %q, want E_INVALID_URI", u, got)
			continue
		}
		var se *Error
		if !errors.As(err, &se) || se.Code != "E_INVALID_URI" {
			t.Errorf("ParseFileURIForOS(%q, windows) got %v, want E_INVALID_URI", u, err)
		}
	}

	goodWinURIs := []struct {
		uri  string
		want string
	}{
		{"file://fileserver/share/repo", `\\fileserver\share\repo`},
		{"file://nas-01.corp.local/share/repo", `\\nas-01.corp.local\share\repo`},
		{"file://10.0.0.5/share/repo", `\\10.0.0.5\share\repo`},
		{"file://[::1]/share/repo", `\\[::1]\share\repo`},
		{"file:///C:/Users/alice/repo", `C:\Users\alice\repo`},
	}
	for _, tc := range goodWinURIs {
		got, err := ParseFileURIForOS(tc.uri, "windows")
		if err != nil || got != tc.want {
			t.Errorf("ParseFileURIForOS(%q, windows) = (%q, %v), want (%q, nil)", tc.uri, got, err, tc.want)
		}
	}

	badRelPaths := []string{
		"entries/aa/x.md:$DATA",
		"./C:/Windows/System32",
		"foo:bar/baz.md",
		"NUL.md",
		"entries/aa/nul",
		"CON",
		"prn.txt",
		"AUX.tar.gz",
		"com1",
		"COM9.json",
		"lpt1.md",
		"LPT9",
		"entries/aa/file.",
		"entries/aa/file..",
		"entries/aa/file ",
		"entries/aa/dir./file.md",
		"entries/aa/a\x01b.md",
		"entries/aa/a\x7fb.md",
	}
	for _, p := range badRelPaths {
		for _, canonical := range []bool{false, true} {
			got, err := NormalizeRelAnchor(p, canonical)
			if err == nil {
				t.Errorf("NormalizeRelAnchor(%q, canonical=%v) = %q, want E_FS_UNSAFE", p, canonical, got)
				continue
			}
			var se *Error
			if !errors.As(err, &se) || se.Code != "E_FS_UNSAFE" {
				t.Errorf("NormalizeRelAnchor(%q, canonical=%v) got %v, want E_FS_UNSAFE", p, canonical, err)
			}
		}
	}

	goodRelPaths := []struct {
		in   string
		want string
	}{
		{".gitignore", ".gitignore"},
		{"entries/aa/k-1234.md", "entries/aa/k-1234.md"},
		{"./src//pkg/./a.go", "src/pkg/a.go"},
		{"console.md", "console.md"},
		{"com10.txt", "com10.txt"},
		{"nullify/file.go", "nullify/file.go"},
	}
	for _, tc := range goodRelPaths {
		got, err := NormalizeRelAnchor(tc.in, false)
		if err != nil || got != tc.want {
			t.Errorf("NormalizeRelAnchor(%q, false) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}
