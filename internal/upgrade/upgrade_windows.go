//go:build windows

package upgrade

import (
	"errors"
	"fmt"
	"os"

	"github.com/tynvik/sula-bio/internal/bio"
)

func openExclusiveExecutable(tmpPath string) (*os.File, error) {
	return os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
}

func isIgnorableDirSyncErr(_ error) bool {
	return true
}

// installBinaryAtomic implements SPEC-1.0 §9.5 Windows atomic self-upgrade:
// Windows locks executing .exe files against overwrite/unlink, but allows
// renaming the running executable to <exe>.old before moving the verified
// binary into place.
func installBinaryAtomic(tmpPath, targetPath string) error {
	oldPath := targetPath + ".old"
	_ = os.Remove(oldPath)

	movedOld := false
	if _, err := os.Stat(targetPath); err == nil {
		if err := os.Rename(targetPath, oldPath); err != nil {
			return upgradeError(bio.ErrUpgradeInstall, fmt.Sprintf("rename running binary to %s failed: %v", oldPath, err))
		}
		movedOld = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return upgradeError(bio.ErrUpgradeInstall, fmt.Sprintf("stat target binary %s failed: %v", targetPath, err))
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		if movedOld {
			_ = os.Rename(oldPath, targetPath)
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
