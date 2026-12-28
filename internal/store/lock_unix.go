//go:build unix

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
)

var (
	hostIDOnce sync.Once
	cachedHost string
)

func localHostID() string {
	hostIDOnce.Do(func() {
		name, _ := os.Hostname()
		var extra string
		for _, p := range []string{"/proc/sys/kernel/random/boot_id", "/etc/machine-id"} {
			if raw, err := os.ReadFile(p); err == nil && len(raw) > 0 {
				extra = strings.TrimSpace(string(raw))
				break
			}
		}
		sum := sha256.Sum256([]byte("sula-bio/host-id@1\n" + name + "\n" + extra))
		cachedHost = hex.EncodeToString(sum[:16])
	})
	return cachedHost
}

func isLocalProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func isTransientLockErr(_ error) bool { return false }

func releaseAdvisoryLock(f *os.File) {
	if f == nil {
		return
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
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
	// Avoid concurrent O_CREAT|O_NOFOLLOW race on macOS XNU/APFS by trying
	// O_CREAT|O_EXCL first, then opening the existing file on EEXIST.
	for attempt := 0; attempt < 4; attempt++ {
		f, err = locks.OpenFile(lockName, os.O_RDWR|os.O_CREATE|os.O_EXCL|openLockFileFlags(), permsFile)
		if err == nil {
			break
		}
		if errors.Is(err, os.ErrExist) {
			f, err = locks.OpenFile(lockName, os.O_RDWR|openLockFileFlags(), 0)
			if err == nil {
				break
			}
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
		}
		break
	}
	if err != nil {
		if isReadOnlyErr(err) && caps != nil {
			caps.ReadOnly = true
			caps.Writable = false
			return nil, false, readOnlyFS(*caps)
		}
		// Streaming FUSE (e.g. rclone/s3fs) may reject O_RDWR on lockName;
		// degrade cleanly to Layer 2 pure sequential lease lock.
		if isUnsupportedFlockErr(err) || isIOErr(err) {
			if caps != nil {
				caps.Flock = false
			}
			return nil, true, nil
		}
		return nil, false, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, false, err
	}
	current, err := locks.Lstat(lockName)
	if err != nil {
		_ = f.Close()
		return nil, false, err
	}
	if !st.Mode().IsRegular() || !sameRegularIdentity(st, current) {
		_ = f.Close()
		return nil, false, errors.New("invalid write lock")
	}
	if caps != nil {
		if err := configurePermissionsForCaps(f, permsFile, gid, caps); err != nil {
			if st2, sErr := f.Stat(); sErr == nil {
				if vErr := VerifyPermissionsForCaps(st2, permsFile, gid, *caps); vErr != nil {
					_ = f.Close()
					return nil, false, vErr
				}
			} else {
				_ = f.Close()
				return nil, false, err
			}
		}
	}

	wait := 5 * time.Millisecond
	for {
		if err := ctx.Err(); err != nil {
			_ = f.Close()
			return nil, false, &Error{"E_LOCKED", err.Error()}
		}
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if isUnsupportedFlockErr(err) {
			_ = f.Close()
			if caps != nil {
				caps.Flock = false
			}
			return nil, true, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			_ = f.Close()
			return nil, false, err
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
	return f, true, nil
}
