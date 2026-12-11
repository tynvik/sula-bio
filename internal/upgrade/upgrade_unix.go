//go:build unix

package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/tynvik/sula-bio/internal/bio"
)

func openExclusiveExecutable(tmpPath string) (*os.File, error) {
	return os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o755)
}

func isIgnorableDirSyncErr(err error) bool {
	return errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.EBADF)
}

func installBinaryAtomic(tmpPath, targetPath string) error {
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return upgradeError(bio.ErrUpgradeInstall, fmt.Sprintf("atomic replace %s failed: %v", targetPath, err))
	}
	if err := syncDir(filepath.Dir(targetPath)); err != nil {
		return upgradeError(bio.ErrUpgradeInstall, fmt.Sprintf("fsync parent directory failed: %v", err))
	}
	return nil
}

// CleanupOldBinary removes a stale <exe>.old file if present.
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
