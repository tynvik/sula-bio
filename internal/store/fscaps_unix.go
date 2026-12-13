//go:build unix

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func openNoFollowFlags() int {
	return syscall.O_NOFOLLOW
}

func openNoFollowReadFlags() int {
	return syscall.O_NOFOLLOW | syscall.O_NONBLOCK
}

func openDirNoFollowFlags() int {
	return syscall.O_DIRECTORY | syscall.O_NOFOLLOW
}

func openLockFileFlags() int {
	return syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
}

func openExistingForSyncFlags() int {
	return os.O_RDONLY
}

func isChmodIgnorableErr(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOTSUP)
}

func isReadOnlyErr(err error) bool {
	return errors.Is(err, syscall.EROFS) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || errors.Is(err, os.ErrPermission)
}

func isTempDirUnavailableErr(err error) bool {
	return isReadOnlyErr(err)
}

func openAppendSyncable(parent *os.Root, name string, perm os.FileMode) (*os.File, error) {
	return parent.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_APPEND|openNoFollowFlags(), perm)
}

func openAppendPathSyncable(p string, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND|openNoFollowReadFlags(), perm)
}

func isUnsupportedFlockErr(err error) bool {
	return errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.ENOLCK) ||
		errors.Is(err, syscall.EINVAL)
}

func isUnsupportedLinkErr(err error) bool {
	return errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EXDEV) ||
		errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.EMLINK)
}

// isUnsupportedFileSyncErr classifies fsync errors on regular files.
// Never swallows EACCES, EPERM, or EBADF for regular files.
func isUnsupportedFileSyncErr(err error, nonPOSIX bool) bool {
	if errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOSYS) {
		return true
	}
	if nonPOSIX && errors.Is(err, syscall.EINVAL) {
		return true
	}
	return false
}

// isUnsupportedDirSyncErr classifies fsync errors on directory descriptors.
func isUnsupportedDirSyncErr(err error, nonPOSIX bool) bool {
	if errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.EBADF) {
		return true
	}
	if nonPOSIX && errors.Is(err, syscall.EPERM) {
		return true
	}
	return false
}

// isRealIOErr identifies genuine hardware/storage/quota errors that must never
// be swallowed as unsupported capabilities.
func isRealIOErr(err error) bool {
	return errors.Is(err, syscall.EIO) ||
		errors.Is(err, syscall.ENOSPC) ||
		errors.Is(err, syscall.EDQUOT) ||
		errors.Is(err, syscall.EROFS) ||
		errors.Is(err, syscall.ESTALE) ||
		errors.Is(err, syscall.ETIMEDOUT)
}

func isIOErr(err error) bool {
	return errors.Is(err, syscall.EIO)
}

func currentUserCacheSegment() string {
	return fmt.Sprint(os.Geteuid())
}

func renameAtomic(parent *os.Root, oldName, newName string) error {
	return parent.Rename(oldName, newName)
}

func renameAtomicFenced(parent *os.Root, oldName, newName string, fence func() error) error {
	if fence != nil {
		if err := fence(); err != nil {
			return err
		}
	}
	return parent.Rename(oldName, newName)
}

func renameNewOnlyAtomic(parent *os.Root, oldName, newName string) error {
	if _, err := parent.Lstat(newName); err == nil {
		return ErrAlreadyExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return parent.Rename(oldName, newName)
}

func renameNewOnlyAtomicFenced(parent *os.Root, oldName, newName string, fence func() error) error {
	if fence != nil {
		if err := fence(); err != nil {
			return err
		}
	}
	return renameNewOnlyAtomic(parent, oldName, newName)
}

func openDirPinnedOS(path string) (*os.Root, error) {
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	p := platformRootPath(filepath.Clean(path))
	if p == "/" {
		return root, nil
	}
	for _, name := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if name == "" {
			continue
		}
		child, err := openChild(root, name)
		root.Close()
		if err != nil {
			return nil, err
		}
		root = child
	}
	return root, nil
}
