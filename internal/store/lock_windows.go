//go:build windows

package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	winLockfileExclusiveLock   = 0x00000002
	winLockfileFailImmediately = 0x00000001
	winProcessQueryLimitedInfo = 0x1000
	winStillActive             = 259
)

var (
	procLockFileEx         = modKernel32Win.NewProc("LockFileEx")
	procUnlockFileEx       = modKernel32Win.NewProc("UnlockFileEx")
	procOpenProcess        = modKernel32Win.NewProc("OpenProcess")
	procGetExitCodeProcess = modKernel32Win.NewProc("GetExitCodeProcess")
)

var (
	hostIDOnce sync.Once
	cachedHost string
)

func localHostID() string {
	hostIDOnce.Do(func() {
		name, _ := os.Hostname()
		extra := strings.TrimSpace(os.Getenv("COMPUTERNAME"))
		sum := sha256.Sum256([]byte("sula-bio/host-id@1\n" + name + "\n" + extra))
		cachedHost = hex.EncodeToString(sum[:16])
	})
	return cachedHost
}

func isLocalProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, _, _ := procOpenProcess.Call(uintptr(winProcessQueryLimitedInfo), 0, uintptr(uint32(pid)))
	if h == 0 {
		return false
	}
	defer syscall.CloseHandle(syscall.Handle(h))
	var code uint32
	r1, _, _ := procGetExitCodeProcess.Call(h, uintptr(unsafe.Pointer(&code)))
	if r1 == 0 {
		return false
	}
	return code == winStillActive
}

// isTransientLockErr identifies transient Windows NTFS sharing/delete-pending
// contention errors during concurrent lock/lease operations (never read-only errors).
func isTransientLockErr(err error) bool {
	if err == nil || isReadOnlyErr(err) {
		return false
	}
	return errors.Is(err, winErrSharingViol) ||
		errors.Is(err, winErrLockViol) ||
		errors.Is(err, winErrAccessDenied)
}

func releaseAdvisoryLock(f *os.File) {
	if f == nil {
		return
	}
	var ov syscall.Overlapped
	_, _, _ = procUnlockFileEx.Call(
		uintptr(f.Fd()),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ov)),
	)
	_ = f.Close()
}

func acquireFlockLayer(ctx context.Context, locks *os.Root, caps *FSCaps, permsFile os.FileMode, gid int, try bool) (*os.File, bool, error) {
	return acquireNamedFlockLayer(ctx, locks, flockFileName, caps, permsFile, gid, try)
}

func acquireNamedFlockLayer(ctx context.Context, locks *os.Root, lockName string, caps *FSCaps, permsFile os.FileMode, gid int, try bool) (*os.File, bool, error) {
	var (
		f   *os.File
		err error
	)
	openWait := 5 * time.Millisecond
	for attempt := 0; attempt < 32; attempt++ {
		f, err = locks.OpenFile(lockName, os.O_RDWR|os.O_CREATE|os.O_EXCL, permsFile)
		if err == nil {
			break
		}
		if errors.Is(err, os.ErrExist) {
			f, err = locks.OpenFile(lockName, os.O_RDWR, 0)
			if err == nil {
				break
			}
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
		}
		if isTransientLockErr(err) && !try && attempt < 31 {
			jitter := openWait / 2
			if jitter < time.Millisecond {
				jitter = time.Millisecond
			}
			timer := time.NewTimer(openWait/2 + time.Duration(rand.Int64N(int64(jitter))))
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, false, &Error{"E_LOCKED", ctx.Err().Error()}
			case <-timer.C:
			}
			openWait = min(50*time.Millisecond, 2*openWait)
			continue
		}
		break
	}
	if err != nil {
		if isReadOnlyErr(err) && caps != nil {
			caps.ReadOnly = true
			caps.Writable = false
			return nil, false, readOnlyFS(*caps)
		}
		if isUnsupportedFlockErr(err) {
			if caps != nil {
				caps.Flock = false
			}
			return nil, true, nil
		}
		return nil, false, err
	}

	wait := 5 * time.Millisecond
	for {
		if err := ctx.Err(); err != nil {
			_ = f.Close()
			return nil, false, &Error{"E_LOCKED", err.Error()}
		}
		var ov syscall.Overlapped
		r1, _, callErr := procLockFileEx.Call(
			uintptr(f.Fd()),
			uintptr(winLockfileExclusiveLock|winLockfileFailImmediately),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&ov)),
		)
		if r1 != 0 {
			return f, true, nil
		}
		if isUnsupportedFlockErr(callErr) {
			_ = f.Close()
			if caps != nil {
				caps.Flock = false
			}
			return nil, true, nil
		}
		if !errors.Is(callErr, winErrLockViol) && !errors.Is(callErr, winErrSharingViol) {
			_ = f.Close()
			return nil, false, callErr
		}
		if try {
			_ = f.Close()
			return nil, false, nil
		}
		timer := time.NewTimer(wait/2 + time.Duration(rand.Int64N(int64(wait/2))))
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = f.Close()
			return nil, false, &Error{"E_LOCKED", ctx.Err().Error()}
		case <-timer.C:
		}
		wait = min(50*time.Millisecond, 2*wait)
	}
}
