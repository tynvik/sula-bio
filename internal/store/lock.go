package store

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const (
	leaseFormat         = "sula-bio/lock-lease@1"
	leaseFileName       = "write.lease"
	flockFileName       = "write.lock"
	reclaimLockFileName = ".reclaim.lock"
)

var (
	errLeaseNotRegular     = errors.New("lease is not a regular file")
	errInvalidLeasePayload = errors.New("invalid lease payload")
)

// Tunable lock timing parameters (production defaults; tests may shorten them).
var (
	leaseTTL                    = 60 * time.Second
	leaseHeartbeatInterval      = 10 * time.Second
	leaseStaleThreshold         = 65 * time.Second
	leaseInitGrace              = 3 * time.Second
	leaseFenceWindow            = 20 * time.Second
	leaseMonotonicObserveWindow = 25 * time.Second
	leaseClockSlack             = 5 * time.Second
)

// LeaseRecord is stored in locks/write.lease via sequential write + atomic rename/link.
type LeaseRecord struct {
	Format       string `json:"format"`
	Token        string `json:"token"`
	Seq          uint64 `json:"seq"`
	PID          int    `json:"pid"`
	HostID       string `json:"host_id"`
	AcquiredUTC  string `json:"acquired_utc"`
	HeartbeatUTC string `json:"heartbeat_utc"`
	TTLSec       int    `json:"ttl_sec"`
}

// DirLock represents an acquired hybrid lock (optional kernel advisory lock + authoritative lease file).
type DirLock struct {
	locks     *os.Root
	caps      *FSCaps
	permsFile os.FileMode
	gid       int
	flockFile *os.File

	token   string
	hostID  string
	pid     int
	acqUTC  string
	ttlSec  int
	seq     atomic.Uint64
	renewMu sync.Mutex

	mu                sync.Mutex
	lastConfirmedMono time.Time
	lastConfirmedWall time.Time
	heartbeatErr      error

	stopCh chan struct{}
	doneCh chan struct{}
	closed bool
}

// LockFile acquires an OS-level advisory exclusive file lock (flock on Unix,
// LockFileEx on Windows) on lockPath, creating its parent directory if needed.
// When try is true, it returns (nil, false, nil) immediately if another holder
// currently holds the lock. The kernel automatically releases the lock if the
// holding process exits or crashes.
func LockFile(ctx context.Context, lockPath string, perm os.FileMode, try bool) (func(), bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleaned := filepath.Clean(lockPath)
	dir := filepath.Dir(cleaned)
	name := filepath.Base(cleaned)
	if dir == "" || name == "" || name == "." || name == ".." {
		return nil, false, errors.New("invalid lock path")
	}
	if perm == 0 {
		perm = 0o600
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	root, err := OpenDirPinned(dir)
	if err != nil {
		return nil, false, err
	}
	f, acquired, err := acquireNamedFlockLayer(ctx, root, name, nil, perm, -1, try)
	_ = root.Close()
	if err != nil || !acquired {
		return nil, false, err
	}
	var once sync.Once
	unlock := func() {
		once.Do(func() {
			releaseAdvisoryLock(f)
		})
	}
	return unlock, true, nil
}

// Release stops heartbeats, verifies ownership, removes write.lease (zero open fd),
// and unlocks/closes write.lock.
func (l *DirLock) Release() {
	if l == nil || l.closed {
		return
	}
	l.closed = true
	if l.stopCh != nil {
		close(l.stopCh)
		<-l.doneCh
	}
	// Close-before-mutate: read and close before Remove.
	if rec, _, err := readLeaseFile(l.locks, leaseFileName); err == nil && rec.Token == l.token && rec.Seq == l.seq.Load() {
		_ = l.locks.Remove(leaseFileName)
	}
	if l.flockFile != nil {
		releaseAdvisoryLock(l.flockFile)
		l.flockFile = nil
	}
}

func isDefinitiveLockLost(err error) bool {
	var se *Error
	return errors.As(err, &se) && se.Code == "E_LOCK_LOST"
}

// CheckFence verifies the lease is still held before any truth-layer Link/Rename.
// Short transactions (< leaseFenceWindow with healthy heartbeat and remaining
// TTL >= leaseFenceWindow) perform 0 syscalls. After system suspend/resume,
// wall-vs-monotonic clock divergence, or heartbeat errors, it forces a
// synchronous renewOnce() that verifies (token, seq) + remaining TTL and
// durably advances seq+1 on disk, failing closed with E_LOCK_LOST otherwise.
func (l *DirLock) CheckFence() error {
	if l == nil {
		return nil
	}
	nowMono := time.Now()
	nowWall := nowMono.UTC()
	l.mu.Lock()
	hbErr := l.heartbeatErr
	monoElapsed := nowMono.Sub(l.lastConfirmedMono)
	wallElapsed := nowWall.Sub(l.lastConfirmedWall)
	ttl := time.Duration(l.ttlSec) * time.Second
	l.mu.Unlock()

	absWall := absDur(wallElapsed)
	clockDrift := absDur(wallElapsed - monoElapsed)
	maxElapsed := monoElapsed
	if absWall > maxElapsed {
		maxElapsed = absWall
	}
	remainingEst := ttl - maxElapsed

	if hbErr == nil &&
		monoElapsed >= 0 &&
		monoElapsed < leaseFenceWindow &&
		absWall < leaseFenceWindow &&
		clockDrift < leaseFenceWindow &&
		remainingEst >= leaseFenceWindow {
		return nil
	}
	if err := l.renewOnce(); err != nil {
		if isDefinitiveLockLost(err) {
			return err
		}
		return &Error{Code: "E_LOCK_LOST", Message: "write lock lease lost (renewal failed: " + err.Error() + ")"}
	}
	return nil
}

func (l *DirLock) startHeartbeat() {
	l.stopCh = make(chan struct{})
	l.doneCh = make(chan struct{})
	interval := leaseHeartbeatInterval
	if interval <= 0 {
		interval = 10 * time.Second
	}
	go func() {
		defer close(l.doneCh)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-l.stopCh:
				return
			case <-ticker.C:
				if err := l.renewOnce(); err != nil {
					l.mu.Lock()
					l.heartbeatErr = err
					l.mu.Unlock()
					if isDefinitiveLockLost(err) {
						return
					}
				}
			}
		}
	}()
}

// renewOnce verifies (token, seq) and remaining TTL >= leaseFenceWindow, writes
// a new sequential .hb-<rand> file with seq+1 and fresh heartbeat_utc, syncs
// and closes it, and atomically renames over write.lease (busting NFS attribute
// caches with zero O_RDWR / zero pwrite). In-memory seq and confirmation clocks
// advance only upon durable rename success.
func (l *DirLock) renewOnce() error {
	l.renewMu.Lock()
	defer l.renewMu.Unlock()

	expectedSeq := l.seq.Load()
	cur, _, err := readLeaseFile(l.locks, leaseFileName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, errLeaseNotRegular) || errors.Is(err, errInvalidLeasePayload) {
			return &Error{Code: "E_LOCK_LOST", Message: "write lock lease lost during renewal"}
		}
		return err
	}
	if cur.Token != l.token || cur.Seq != expectedSeq {
		return &Error{Code: "E_LOCK_LOST", Message: "write lock lease ownership or fencing sequence changed"}
	}
	hbUTC, pErr := time.Parse(time.RFC3339Nano, cur.HeartbeatUTC)
	if pErr != nil || cur.TTLSec <= 0 {
		return &Error{Code: "E_LOCK_LOST", Message: "write lock lease has invalid heartbeat or TTL"}
	}
	nowUTC := time.Now().UTC()
	remaining := hbUTC.Add(time.Duration(cur.TTLSec) * time.Second).Sub(nowUTC)
	if remaining <= 0 || remaining < leaseFenceWindow {
		return &Error{Code: "E_LOCK_LOST", Message: "write lock lease expired or below minimum remaining TTL"}
	}

	nextSeq := expectedSeq + 1
	rec := LeaseRecord{
		Format:       leaseFormat,
		Token:        l.token,
		Seq:          nextSeq,
		PID:          l.pid,
		HostID:       l.hostID,
		AcquiredUTC:  l.acqUTC,
		HeartbeatUTC: nowUTC.Format(time.RFC3339Nano),
		TTLSec:       l.ttlSec,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmpName, err := randomName(".hb-")
	if err != nil {
		return err
	}
	f, err := l.locks.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollowFlags(), l.permsFile)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = l.locks.Remove(tmpName)
		return err
	}
	if err := configurePermissionsForCaps(f, l.permsFile, l.gid, l.caps); err != nil {
		_ = f.Close()
		_ = l.locks.Remove(tmpName)
		return err
	}
	if err := SyncFile(f, l.caps); err != nil {
		_ = f.Close()
		_ = l.locks.Remove(tmpName)
		return err
	}
	if err := f.Close(); err != nil {
		_ = l.locks.Remove(tmpName)
		return err
	}
	if err := renameAtomic(l.locks, tmpName, leaseFileName); err != nil {
		_ = l.locks.Remove(tmpName)
		return err
	}
	l.seq.Store(nextSeq)
	l.mu.Lock()
	l.lastConfirmedMono = time.Now()
	l.lastConfirmedWall = nowUTC
	l.heartbeatErr = nil
	l.mu.Unlock()
	return nil
}

// AcquireDirLock acquires the hybrid lock inside a pinned locks directory.
// Caller owns closing locks root AFTER calling lock.Release().
func AcquireDirLock(ctx context.Context, locks *os.Root, caps *FSCaps, permsFile os.FileMode, gid int, try bool) (*DirLock, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if caps != nil && caps.ReadOnly {
		return nil, false, readOnlyFS(*caps)
	}

	// Layer 1: Optional kernel advisory lock accelerator (flock on Unix, LockFileEx on Windows).
	var flockFile *os.File
	if caps == nil || caps.Flock {
		f, acquired, err := acquireFlockLayer(ctx, locks, caps, permsFile, gid, try)
		if err != nil {
			return nil, false, err
		}
		if !acquired && f == nil && (caps == nil || caps.Flock) {
			return nil, false, nil
		}
		flockFile = f
	}

	cleanupFlock := func() {
		if flockFile != nil {
			releaseAdvisoryLock(flockFile)
			flockFile = nil
		}
	}

	// Layer 2: Authoritative cross-host / universal sequential write.lease.
	token, err := randomName("")
	if err != nil {
		cleanupFlock()
		return nil, false, err
	}
	hostID := localHostID()
	pid := os.Getpid()
	ttlSec := int(leaseTTL.Seconds())
	if ttlSec < 1 {
		ttlSec = 1
	}

	var obs leaseObservation
	wait := 5 * time.Millisecond
	var initialSeq uint64 = 1
	transientRetries := 0

	for {
		if err := ctx.Err(); err != nil {
			cleanupFlock()
			return nil, false, &Error{"E_LOCKED", err.Error()}
		}
		nowUTC := time.Now().UTC()
		rec := LeaseRecord{
			Format:       leaseFormat,
			Token:        token,
			Seq:          initialSeq,
			PID:          pid,
			HostID:       hostID,
			AcquiredUTC:  nowUTC.Format(time.RFC3339Nano),
			HeartbeatUTC: nowUTC.Format(time.RFC3339Nano),
			TTLSec:       ttlSec,
		}
		created, err := tryCreateLease(locks, caps, permsFile, gid, rec)
		if err != nil {
			if isReadOnlyErr(err) && caps != nil {
				cleanupFlock()
				caps.ReadOnly = true
				caps.Writable = false
				return nil, false, readOnlyFS(*caps)
			}
			if isTransientLockErr(err) && !try && transientRetries < 32 {
				transientRetries++
				jitter := wait / 2
				if jitter < time.Millisecond {
					jitter = time.Millisecond
				}
				timer := time.NewTimer(wait/2 + time.Duration(rand.Int64N(int64(jitter))))
				select {
				case <-ctx.Done():
					timer.Stop()
					cleanupFlock()
					return nil, false, &Error{"E_LOCKED", ctx.Err().Error()}
				case <-timer.C:
				}
				wait = min(50*time.Millisecond, 2*wait)
				continue
			}
			cleanupFlock()
			return nil, false, err
		}
		transientRetries = 0
		if created {
			// Mandatory Close-to-Open O_RDONLY read-back verification.
			verify, _, vErr := readLeaseFile(locks, leaseFileName)
			if vErr == nil && verify.Token == token && verify.Seq == initialSeq {
				dl := &DirLock{
					locks:             locks,
					caps:              caps,
					permsFile:         permsFile,
					gid:               gid,
					flockFile:         flockFile,
					token:             token,
					hostID:            hostID,
					pid:               pid,
					acqUTC:            rec.AcquiredUTC,
					ttlSec:            ttlSec,
					lastConfirmedMono: time.Now(),
					lastConfirmedWall: nowUTC,
				}
				dl.seq.Store(initialSeq)
				dl.startHeartbeat()
				return dl, true, nil
			}
		} else {
			// Lease exists; evaluate 3-tier stale recovery.
			cur, st, readErr := readLeaseFile(locks, leaseFileName)
			if errors.Is(readErr, os.ErrNotExist) {
				continue
			}
			stale := false
			expectedToken := ""
			if readErr != nil {
				if st != nil {
					if fsNow, ok := probeFSNow(locks); ok {
						if fsNow.Sub(st.ModTime()) > leaseInitGrace {
							stale = true
						}
					} else if time.Since(st.ModTime()) > leaseInitGrace {
						stale = true
					}
				}
			} else {
				expectedToken = cur.Token
				stale = isLeaseStale(locks, cur, st, flockFile != nil, hostID, &obs)
			}
			if stale {
				if readErr == nil && cur.Seq+1 > initialSeq {
					initialSeq = cur.Seq + 1
				}
				if reclaimed, prevSeq := reclaimStaleLease(locks, expectedToken); reclaimed {
					if prevSeq+1 > initialSeq {
						initialSeq = prevSeq + 1
					}
					obs = leaseObservation{}
					continue
				}
			}
			if try {
				cleanupFlock()
				return nil, false, nil
			}
		}

		jitter := wait / 2
		if jitter < time.Millisecond {
			jitter = time.Millisecond
		}
		sleep := wait/2 + time.Duration(rand.Int64N(int64(jitter)))
		timer := time.NewTimer(sleep)
		select {
		case <-ctx.Done():
			timer.Stop()
			cleanupFlock()
			return nil, false, &Error{"E_LOCKED", ctx.Err().Error()}
		case <-timer.C:
		}
		wait = min(50*time.Millisecond, 2*wait)
	}
}

// tryCreateLease writes a lease sequentially (zero O_RDWR, close-before-mutate).
func tryCreateLease(locks *os.Root, caps *FSCaps, permsFile os.FileMode, gid int, rec LeaseRecord) (bool, error) {
	raw, err := json.Marshal(rec)
	if err != nil {
		return false, err
	}
	raw = append(raw, '\n')

	if caps == nil || caps.HardLink {
		tmpName, err := randomName(".lease-")
		if err != nil {
			return false, err
		}
		f, err := locks.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollowFlags(), permsFile)
		if err != nil {
			return false, err
		}
		if caps != nil && caps.PermClass == PermDynamicVFS && !caps.Probed {
			caps.POSIXPerms = probePOSIXPermsOnFile(f)
			caps.Probed = true
		}
		if _, err := f.Write(raw); err != nil {
			_ = f.Close()
			_ = locks.Remove(tmpName)
			return false, err
		}
		if err := configurePermissionsForCaps(f, permsFile, gid, caps); err != nil {
			_ = f.Close()
			_ = locks.Remove(tmpName)
			return false, err
		}
		if err := SyncFile(f, caps); err != nil {
			_ = f.Close()
			_ = locks.Remove(tmpName)
			return false, err
		}
		if err := f.Close(); err != nil {
			_ = locks.Remove(tmpName)
			return false, err
		}
		linkErr := locks.Link(tmpName, leaseFileName)
		_ = locks.Remove(tmpName)
		if linkErr == nil {
			return true, nil
		}
		if errors.Is(linkErr, os.ErrExist) {
			return false, nil
		}
		if isUnsupportedLinkErr(linkErr) {
			if caps != nil {
				caps.HardLink = false
			}
		} else {
			return false, linkErr
		}
	}

	// Non-hardlink path (FAT32, exFAT, SMB, streaming FUSE): pure sequential O_WRONLY|O_CREAT|O_EXCL.
	f, err := locks.OpenFile(leaseFileName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollowFlags(), permsFile)
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if caps != nil && caps.PermClass == PermDynamicVFS && !caps.Probed {
		caps.POSIXPerms = probePOSIXPermsOnFile(f)
		caps.Probed = true
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = locks.Remove(leaseFileName)
		return false, err
	}
	if err := configurePermissionsForCaps(f, permsFile, gid, caps); err != nil {
		_ = f.Close()
		_ = locks.Remove(leaseFileName)
		return false, err
	}
	if err := SyncFile(f, caps); err != nil {
		_ = f.Close()
		_ = locks.Remove(leaseFileName)
		return false, err
	}
	if err := f.Close(); err != nil {
		_ = locks.Remove(leaseFileName)
		return false, err
	}
	return true, nil
}

func readLeaseFile(locks *os.Root, name string) (LeaseRecord, os.FileInfo, error) {
	st, err := locks.Lstat(name)
	if err != nil {
		return LeaseRecord{}, nil, err
	}
	if !st.Mode().IsRegular() {
		return LeaseRecord{}, st, errLeaseNotRegular
	}
	raw, err := ReadRegularBounded(locks, name, 4096)
	if err != nil {
		return LeaseRecord{}, st, err
	}
	var rec LeaseRecord
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Format != leaseFormat || rec.Token == "" {
		return LeaseRecord{}, st, errInvalidLeasePayload
	}
	return rec, st, nil
}

// probeFSNow creates and removes a 0-byte temp file inside locks to read the
// exact filesystem/server clock with zero host-to-host clock skew.
func probeFSNow(locks *os.Root) (time.Time, bool) {
	name, err := randomName(".clk-")
	if err != nil {
		return time.Time{}, false
	}
	f, err := locks.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollowFlags(), 0o600)
	if err != nil {
		return time.Time{}, false
	}
	st, sErr := f.Stat()
	_ = f.Close()
	_ = locks.Remove(name)
	if sErr != nil {
		return time.Time{}, false
	}
	return st.ModTime(), true
}

type leaseObservation struct {
	token     string
	seq       uint64
	firstMono time.Time
}

func isLeaseStale(
	locks *os.Root,
	cur LeaseRecord,
	st os.FileInfo,
	holdingFlock bool,
	myHostID string,
	obs *leaseObservation,
) bool {
	// Tier 1: Same-host instant recovery (<1ms).
	if cur.HostID == myHostID {
		if holdingFlock {
			return true
		}
		if !isLocalProcessAlive(cur.PID) {
			return true
		}
		return false
	}

	hbUTC, hbErr := time.Parse(time.RFC3339Nano, cur.HeartbeatUTC)
	nowUTC := time.Now().UTC()
	staleThreshold := leaseStaleThreshold
	if cur.TTLSec > 0 {
		candidate := time.Duration(cur.TTLSec)*time.Second + 5*time.Second
		if candidate < staleThreshold {
			staleThreshold = candidate
		}
	}
	hbAge := nowUTC.Sub(hbUTC)
	futureHB := hbErr == nil && hbAge < -leaseClockSlack

	// Tier 2: Normal cross-host clock (same-FS clock probe cancels host skew).
	fsNow, hasFSNow := probeFSNow(locks)
	if hasFSNow && st != nil {
		mtimeAge := fsNow.Sub(st.ModTime())
		futureMtime := mtimeAge < -leaseClockSlack
		if !futureMtime && !futureHB && hbErr == nil && mtimeAge > staleThreshold && hbAge > staleThreshold {
			return true
		}
		// Tier 3: the timestamps cannot be compared (FAT32 cross-timezone mtime,
		// a holder or this host with a wrong clock, severe divergence). A live
		// holder advances seq every heartbeat, so a (token, seq) that stays put
		// for the whole monotonic window is dead no matter what any clock says.
		if futureMtime || futureHB || hbErr != nil || absDur(mtimeAge-hbAge) > 5*time.Minute {
			return observeUnchangedLease(cur, obs)
		}
	} else if futureHB || hbErr != nil || hbAge > staleThreshold {
		return observeUnchangedLease(cur, obs)
	}
	return false
}

func observeUnchangedLease(cur LeaseRecord, obs *leaseObservation) bool {
	if obs.token != cur.Token || obs.seq != cur.Seq {
		obs.token = cur.Token
		obs.seq = cur.Seq
		obs.firstMono = time.Now()
		return false
	}
	return time.Since(obs.firstMono) >= leaseMonotonicObserveWindow
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// reclaimStaleLease serializes stale-lease reclamation through a short-lived
// O_CREAT|O_EXCL sentinel (.reclaim.lock) so concurrent contenders can never
// displace or delete a newly acquired live winner's write.lease.
// On success it returns (true, prevSeq) so the reclaimer initializes its new
// lease with monotonic fencing sequence max(prevSeq+1, 1).
func reclaimStaleLease(locks *os.Root, expectedToken string) (bool, uint64) {
	rf, err := locks.OpenFile(reclaimLockFileName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollowFlags(), 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			if st, sErr := locks.Lstat(reclaimLockFileName); sErr == nil {
				if fsNow, ok := probeFSNow(locks); ok {
					if fsNow.Sub(st.ModTime()) > leaseInitGrace {
						_ = locks.Remove(reclaimLockFileName)
					}
				} else if time.Since(st.ModTime()) > leaseInitGrace {
					_ = locks.Remove(reclaimLockFileName)
				}
			}
		}
		return false, 0
	}
	_ = rf.Close()
	defer func() { _ = locks.Remove(reclaimLockFileName) }()

	cur, st, rErr := readLeaseFile(locks, leaseFileName)
	if errors.Is(rErr, os.ErrNotExist) {
		return false, 0
	}
	var prevSeq uint64
	if expectedToken != "" {
		if rErr != nil || cur.Token != expectedToken {
			return false, 0
		}
		prevSeq = cur.Seq
	} else if rErr == nil {
		return false, 0
	} else if st != nil {
		if fsNow, ok := probeFSNow(locks); ok {
			if fsNow.Sub(st.ModTime()) <= leaseInitGrace {
				return false, 0
			}
		} else if time.Since(st.ModTime()) <= leaseInitGrace {
			return false, 0
		}
	}
	if locks.Remove(leaseFileName) != nil {
		return false, 0
	}
	return true, prevSeq
}

// InspectLease inspects locks/write.lease strictly read-only for doctor diagnostics.
func InspectLease(root *os.Root) (LeaseRecord, bool, bool, error) {
	if root == nil {
		return LeaseRecord{}, false, false, nil
	}
	locks, err := openChild(root, "locks")
	if errors.Is(err, os.ErrNotExist) {
		return LeaseRecord{}, false, false, nil
	}
	if err != nil {
		return LeaseRecord{}, false, false, err
	}
	defer locks.Close()
	rec, st, err := readLeaseFile(locks, leaseFileName)
	if errors.Is(err, os.ErrNotExist) {
		return LeaseRecord{}, false, false, nil
	}
	if err != nil {
		dead := st != nil && time.Since(st.ModTime()) > leaseInitGrace
		return LeaseRecord{}, true, dead, err
	}
	dead := false
	if rec.HostID == localHostID() && !isLocalProcessAlive(rec.PID) {
		dead = true
	} else if hb, pErr := time.Parse(time.RFC3339Nano, rec.HeartbeatUTC); pErr == nil {
		if age := time.Now().UTC().Sub(hb); age > leaseStaleThreshold || age < -leaseClockSlack {
			dead = true
		}
	}
	return rec, true, dead, nil
}

// InspectHomeLease inspects PrivateRoot/locks/write.lease (falling back to
// SharedRoot/locks/write.lease for pre-WP2 ledgers).
func InspectHomeLease(h *Home) (LeaseRecord, bool, bool, error) {
	if h == nil {
		return LeaseRecord{}, false, false, nil
	}
	if h.privateRoot != nil {
		rec, exists, dead, err := InspectLease(h.privateRoot)
		if exists || err != nil {
			return rec, exists, dead, err
		}
	}
	return InspectLease(h.root)
}

// CleanDeadLease removes a provably dead orphan write.lease (used by doctor --fix).
func CleanDeadLease(root *os.Root) (bool, error) {
	if root == nil {
		return false, nil
	}
	locks, err := openChild(root, "locks")
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer locks.Close()
	rec, st, err := readLeaseFile(locks, leaseFileName)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		if st != nil && time.Since(st.ModTime()) > leaseInitGrace {
			ok, _ := reclaimStaleLease(locks, "")
			return ok, nil
		}
		return false, nil
	}
	if rec.HostID == localHostID() {
		if isLocalProcessAlive(rec.PID) {
			return false, nil
		}
		ok, _ := reclaimStaleLease(locks, rec.Token)
		return ok, nil
	}
	hb, pErr := time.Parse(time.RFC3339Nano, rec.HeartbeatUTC)
	age := time.Now().UTC().Sub(hb)
	if pErr == nil && age > leaseStaleThreshold {
		ok, _ := reclaimStaleLease(locks, rec.Token)
		return ok, nil
	}
	if pErr == nil && age >= -leaseClockSlack {
		return false, nil
	}
	// Future-dated or unparsable heartbeat: watch it for one full window instead
	// of trusting either clock.
	time.Sleep(leaseMonotonicObserveWindow)
	again, _, err := readLeaseFile(locks, leaseFileName)
	if err != nil || again.Token != rec.Token || again.Seq != rec.Seq {
		return false, nil
	}
	ok, _ := reclaimStaleLease(locks, rec.Token)
	return ok, nil
}

// CleanHomeDeadLease cleans any provably dead write.lease in PrivateRoot/locks
// (and legacy SharedRoot/locks if present).
func CleanHomeDeadLease(h *Home) (bool, error) {
	if h == nil {
		return false, nil
	}
	cleaned := false
	if h.privateRoot != nil {
		ok, err := CleanDeadLease(h.privateRoot)
		if err != nil {
			return false, err
		}
		if ok {
			cleaned = true
		}
	}
	ok, err := CleanDeadLease(h.root)
	if err != nil {
		return cleaned, err
	}
	return cleaned || ok, nil
}

func (h *Home) update(ctx context.Context, try bool, fn func(*Tx) error) (bool, error) {
	curCaps := h.Caps()
	if !h.writable || curCaps.ReadOnly {
		return false, readOnlyFS(curCaps)
	}
	if h.mode == ModeSystem && curCaps.PermClass == PermAuthoritativeNonPOSIX {
		return false, noPOSIXPermsFS(curCaps)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if _, set := ctx.Deadline(); !set {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	if err := h.checkIdentity(); err != nil {
		return false, err
	}
	lockBase, lockCaps, lockFilePerm, lockGID, err := h.ensureLockBase(ctx, try)
	if err != nil {
		if isReadOnlyErr(err) {
			if h.privateMode == PrivateModeColocated {
				return false, readOnlyFS(h.markReadOnly())
			}
			pc := h.PrivateCaps()
			pc.ReadOnly = true
			pc.Writable = false
			h.setPrivateCaps(pc)
			return false, readOnlyFS(pc)
		}
		return false, err
	}
	locks, err := openChild(lockBase, "locks")
	if err != nil {
		return false, err
	}
	defer locks.Close()
	if lockBase == h.root {
		lf, oErr := locks.Open(".")
		if oErr != nil {
			return false, oErr
		}
		st, err := lf.Stat()
		if err != nil {
			_ = lf.Close()
			return false, err
		}
		devErr := h.sameDeviceFile(lf, st)
		_ = lf.Close()
		if devErr != nil {
			return false, devErr
		}
	}
	beforeCaps := lockCaps
	dl, acquired, err := AcquireDirLock(ctx, locks, &lockCaps, lockFilePerm, lockGID, try)
	if err != nil || !acquired {
		return false, err
	}
	// Merge immediate lock-acquisition probes into snapshots before ModeSystem check.
	if lockCaps != beforeCaps {
		h.mergePrivateCaps(lockCaps)
		if lockBase == h.root || h.privateMode == PrivateModeColocated {
			h.mergeCaps(lockCaps)
		}
	}
	sharedSnap := h.Caps()
	privateSnap := h.PrivateCaps()
	tx := &Tx{
		home:        h,
		lock:        dl,
		active:      true,
		sharedCaps:  sharedSnap,
		privateCaps: privateSnap,
	}
	defer func() {
		tx.active = false
		dl.Release()
		changed := false
		if lockCaps != beforeCaps {
			h.mergePrivateCaps(lockCaps)
			if lockBase == h.root || h.privateMode == PrivateModeColocated {
				h.mergeCaps(lockCaps)
			}
			changed = true
		}
		if tx.sharedCaps != sharedSnap {
			h.mergeCaps(tx.sharedCaps)
			changed = true
		}
		if tx.privateCaps != privateSnap {
			h.mergePrivateCaps(tx.privateCaps)
			changed = true
		}
		if changed {
			h.persistCapsBestEffort()
		}
	}()

	postCaps := tx.sharedCaps
	if h.mode == ModeSystem && postCaps.PermClass == PermDynamicVFS && postCaps.Probed && !postCaps.POSIXPerms {
		return false, noPOSIXPermsFS(postCaps)
	}
	if err := h.checkIdentity(); err != nil {
		return false, err
	}
	return true, fn(tx)
}

func (h *Home) ensureLockBase(ctx context.Context, try bool) (*os.Root, FSCaps, os.FileMode, int, error) {
	privRoot, err := h.EnsurePrivateRoot()
	if err != nil {
		return nil, FSCaps{}, 0, -1, err
	}
	perms := PermsForMode(h.mode)
	lockDirPerm := os.FileMode(0o700)
	lockFilePerm := os.FileMode(0o600)
	lockGID := -1
	if h.mode == ModeSystem && h.privateMode == PrivateModeColocated {
		lockDirPerm = perms.Dir
		lockFilePerm = perms.File
		lockGID = h.gid
	}
	transientRetries := 0
	wait := 5 * time.Millisecond
	for {
		privCaps := h.PrivateCaps()
		err := h.ensureDirOn(privRoot, "locks", lockDirPerm, lockGID, &privCaps, false, false)
		if err == nil {
			h.mergePrivateCaps(privCaps)
			return privRoot, privCaps, lockFilePerm, lockGID, nil
		}
		if isTransientLockErr(err) && !try && transientRetries < 8 {
			transientRetries++
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, FSCaps{}, 0, -1, &Error{"E_LOCKED", ctx.Err().Error()}
			case <-timer.C:
			}
			wait = min(50*time.Millisecond, 2*wait)
			continue
		}
		var pathErr *os.PathError
		if try || errors.As(err, &pathErr) {
			return nil, FSCaps{}, 0, -1, err
		}
		st, statErr := privRoot.Lstat("locks")
		if statErr != nil || !st.IsDir() || st.Mode().Perm() != 0o700 || h.mode != ModeSystem {
			return nil, FSCaps{}, 0, -1, err
		}
		timer := time.NewTimer(5 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, FSCaps{}, 0, -1, &Error{"E_LOCKED", ctx.Err().Error()}
		case <-timer.C:
		}
	}
}

func (h *Home) checkIdentity() error {
	root, err := OpenDirPinned(h.path)
	if err != nil {
		return &Error{"E_ENTITY_OFFLINE", "storage root unavailable"}
	}
	defer root.Close()
	caps, err := InspectCaps(root)
	if err != nil {
		return &Error{"E_ENTITY_CHANGED", "storage root identity changed"}
	}
	if caps.ReadOnly {
		return readOnlyFS(caps)
	}
	baseCaps := h.Caps()
	if caps.FSType != baseCaps.FSType {
		return &Error{"E_ENTITY_CHANGED", "storage root filesystem changed"}
	}
	// S1-3: Require StableInode and non-zero Dev + RootIno for fast inode equality.
	sameIno := baseCaps.StableInode && caps.StableInode &&
		caps.Dev != 0 && baseCaps.Dev != 0 &&
		caps.RootIno != 0 && baseCaps.RootIno != 0 &&
		caps.Dev == baseCaps.Dev && caps.RootIno == baseCaps.RootIno
	if sameIno {
		return nil
	}
	if caps.RootIno == 0 || baseCaps.RootIno == 0 || !baseCaps.StableInode {
		if stCur, err1 := root.Stat("."); err1 == nil {
			if stOrig, err2 := h.root.Stat("."); err2 == nil && os.SameFile(stOrig, stCur) {
				return nil
			}
		}
	}
	// On StableInode filesystems, ANY volume/inode identity mismatch MUST fail closed
	// rather than falling back to entity_id comparison (S1-3).
	if baseCaps.StableInode && (caps.Dev != baseCaps.Dev || caps.RootIno != baseCaps.RootIno) {
		return &Error{"E_ENTITY_CHANGED", "storage root identity changed"}
	}
	if h.entityID != "" {
		raw, rErr := ReadRegularBounded(root, "bio.json", 1<<20)
		if rErr != nil {
			return &Error{"E_ENTITY_CHANGED", "storage root identity changed"}
		}
		var cfg struct {
			EntityID string `json:"entity_id"`
		}
		if json.Unmarshal(raw, &cfg) != nil || cfg.EntityID != h.entityID {
			return &Error{"E_ENTITY_CHANGED", "storage root entity_id changed"}
		}
		h.capsMu.Lock()
		h.caps.Dev = caps.Dev
		h.caps.RootIno = caps.RootIno
		h.capsMu.Unlock()
		return nil
	}
	return &Error{"E_ENTITY_CHANGED", "storage root identity changed"}
}

// ResolveHostID exposes the local host fingerprint for tests and diagnostics.
func ResolveHostID() string { return localHostID() }
