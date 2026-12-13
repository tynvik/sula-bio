//go:build windows

package upgrade

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
)

const (
	winErrAccessDenied = syscall.Errno(5)
	winErrSharingViol  = syscall.Errno(32)
	winErrLockViol     = syscall.Errno(33)
)

func openExclusiveExecutable(tmpPath string) (*os.File, error) {
	return os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
}

func isIgnorableDirSyncErr(_ error) bool {
	return true
}

func renameWithRetry(src, dst string) error {
	delays := []time.Duration{
		25 * time.Millisecond,
		50 * time.Millisecond,
		100 * time.Millisecond,
		150 * time.Millisecond,
		175 * time.Millisecond,
	}
	var lastErr error
	for i := 0; i < len(delays); i++ {
		err := os.Rename(src, dst)
		if err == nil {
			return nil
		}
		lastErr = err
		if !errors.Is(err, winErrSharingViol) && !errors.Is(err, winErrLockViol) && !errors.Is(err, winErrAccessDenied) {
			return err
		}
		if i < len(delays)-1 {
			time.Sleep(delays[i])
		}
	}
	return lastErr
}

// installBinaryAtomic implements SPEC-1.0 §9.5 Windows atomic self-upgrade:
// Windows locks executing .exe files against overwrite/unlink, but allows
// renaming the running executable to <exe>.old before moving the verified
// binary into place. Leaves <exe>.old for next-startup CleanupOldBinary.
func installBinaryAtomic(tmpPath, targetPath string) error {
	oldPath := targetPath + ".old"
	_ = os.Remove(oldPath)

	movedOld := false
	if _, err := os.Stat(targetPath); err == nil {
		if err := renameWithRetry(targetPath, oldPath); err != nil {
			return upgradeError(bio.ErrUpgradeInstall, fmt.Sprintf("rename running binary to %s failed: %v", oldPath, err))
		}
		movedOld = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return upgradeError(bio.ErrUpgradeInstall, fmt.Sprintf("stat target binary %s failed: %v", targetPath, err))
	}

	if err := renameWithRetry(tmpPath, targetPath); err != nil {
		if movedOld {
			if rbErr := renameWithRetry(oldPath, targetPath); rbErr != nil {
				return upgradeError(bio.ErrUpgradeInstall, fmt.Sprintf("install verified binary %s failed: %v (rollback from %s also failed: %v)", targetPath, err, oldPath, rbErr))
			}
		}
		return upgradeError(bio.ErrUpgradeInstall, fmt.Sprintf("install verified binary %s failed: %v", targetPath, err))
	}
	return nil
}

// CleanupOldBinary removes stale <exe>.old left by a previous Windows self-upgrade.
func CleanupOldBinary(exePath string) {
	if exePath == "" {
		p, err := os.Executable()
		if err != nil {
			return
		}
		exePath = p
	}
	_ = os.Remove(exePath + ".old")
}
