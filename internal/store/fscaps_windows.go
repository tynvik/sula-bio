//go:build windows

package store

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	winFileReadOnlyVolume = 0x00080000 // FILE_READ_ONLY_VOLUME
	winErrWriteProtect    = syscall.Errno(19)
	winErrSharingViol     = syscall.Errno(32)
	winErrLockViol        = syscall.Errno(33)
	winErrDiskFull        = syscall.Errno(112)
	winErrDiskQuota       = syscall.Errno(1295) // ERROR_DISK_QUOTA_EXCEEDED
	winErrInvalidFunc     = syscall.Errno(1)
	winErrNotSupported    = syscall.Errno(50)
)

var (
	modKernel32Win            = syscall.NewLazyDLL("kernel32.dll")
	procGetVolumeInformationW = modKernel32Win.NewProc("GetVolumeInformationW")
)

func platformRootPath(path string) string { return path }

func openNoFollowFlags() int     { return 0 }
func openNoFollowReadFlags() int { return 0 }
func openDirNoFollowFlags() int  { return 0 }
func openLockFileFlags() int     { return 0 }

func isChmodIgnorableErr(err error) bool {
	if err == nil || isRealIOErr(err) || errors.Is(err, syscall.EBADF) {
		return false
	}
	return errors.Is(err, winErrInvalidFunc) ||
		errors.Is(err, winErrNotSupported) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.EWINDOWS)
}

func isReadOnlyErr(err error) bool {
	return errors.Is(err, syscall.EROFS) ||
		errors.Is(err, winErrWriteProtect)
}

func isTempDirUnavailableErr(err error) bool {
	return isReadOnlyErr(err) ||
		errors.Is(err, os.ErrPermission) ||
		errors.Is(err, syscall.EACCES) ||
		errors.Is(err, winErrAccessDenied)
}

func isUnsupportedFlockErr(err error) bool {
	return errors.Is(err, winErrInvalidFunc) ||
		errors.Is(err, winErrNotSupported) ||
		errors.Is(err, syscall.EINVAL)
}

func isUnsupportedLinkErr(err error) bool {
	return errors.Is(err, winErrInvalidFunc) ||
		errors.Is(err, winErrNotSupported) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EXDEV) ||
		errors.Is(err, syscall.EINVAL)
}

// isUnsupportedFileSyncErr classifies sync errors for regular files on Windows.
// NEVER swallows ERROR_ACCESS_DENIED (5), EACCES, EBADF, or EINVAL.
func isUnsupportedFileSyncErr(err error, _ bool) bool {
	return errors.Is(err, winErrInvalidFunc) ||
		errors.Is(err, winErrNotSupported) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOSYS)
}

// isUnsupportedDirSyncErr classifies sync errors for directory handles on Windows
// (FlushFileBuffers rejects directory handles with ERROR_ACCESS_DENIED without backup privs).
func isUnsupportedDirSyncErr(err error, _ bool) bool {
	return isUnsupportedFileSyncErr(err, false) ||
		errors.Is(err, winErrAccessDenied) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.EBADF)
}

func openExistingForSyncFlags() int {
	return os.O_RDWR
}

// openAppendSyncable opens an append log with O_RDWR (preserving FILE_WRITE_DATA for
// FlushFileBuffers on Windows without truncating) and seeks to end.
func openAppendSyncable(parent *os.Root, name string, perm os.FileMode) (*os.File, error) {
	f, err := parent.OpenFile(name, os.O_CREATE|os.O_RDWR|openNoFollowFlags(), perm)
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func openAppendPathSyncable(p string, perm os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR|openNoFollowReadFlags(), perm)
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func isRealIOErr(err error) bool {
	return errors.Is(err, syscall.EIO) ||
		errors.Is(err, syscall.ENOSPC) ||
		errors.Is(err, syscall.EDQUOT) ||
		errors.Is(err, syscall.EROFS) ||
		errors.Is(err, syscall.ESTALE) ||
		errors.Is(err, syscall.ETIMEDOUT) ||
		errors.Is(err, winErrDiskFull) ||
		errors.Is(err, winErrDiskQuota) ||
		errors.Is(err, winErrWriteProtect)
}

func isIOErr(err error) bool {
	return errors.Is(err, syscall.EIO)
}

func currentUserCacheSegment() string {
	if u := strings.TrimSpace(os.Getenv("USERNAME")); u != "" {
		return u
	}
	return "user"
}

func openDirPinnedOS(p string) (*os.Root, error) {
	clean := filepath.Clean(p)
	vol := filepath.VolumeName(clean)
	if vol == "" {
		return nil, &Error{Code: "E_FS_UNSAFE", Message: "Windows absolute path requires volume name"}
	}
	anchor := vol + `\`
	root, err := os.OpenRoot(anchor)
	if err != nil {
		return nil, err
	}
	rest := strings.TrimPrefix(clean, vol)
	rest = strings.TrimPrefix(rest, `\`)
	rest = strings.TrimPrefix(rest, `/`)
	if rest == "" {
		return root, nil
	}
	for _, name := range strings.Split(filepath.ToSlash(rest), "/") {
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

func inspectMountOS(fd *os.File, dev uint64) (FSCaps, error) {
	volName := ""
	if fd != nil && fd.Name() != "" {
		v := filepath.VolumeName(filepath.Clean(fd.Name()))
		if v != "" {
			volName = v + `\`
		}
	}
	fsType := "unknown"
	var flags uint32
	var rootIno uint64
	if fd != nil {
		var bh syscall.ByHandleFileInformation
		if err := syscall.GetFileInformationByHandle(syscall.Handle(fd.Fd()), &bh); err == nil {
			if bh.VolumeSerialNumber != 0 {
				dev = uint64(bh.VolumeSerialNumber)
			}
			rootIno = (uint64(bh.FileIndexHigh) << 32) | uint64(bh.FileIndexLow)
		}
	}
	if volName != "" {
		if ptr, err := syscall.UTF16PtrFromString(volName); err == nil {
			var fsBuf [64]uint16
			var volSerial, maxComp, fsFlags uint32
			r1, _, _ := procGetVolumeInformationW.Call(
				uintptr(unsafe.Pointer(ptr)),
				0, 0,
				uintptr(unsafe.Pointer(&volSerial)),
				uintptr(unsafe.Pointer(&maxComp)),
				uintptr(unsafe.Pointer(&fsFlags)),
				uintptr(unsafe.Pointer(&fsBuf[0])),
				uintptr(len(fsBuf)),
			)
			if r1 != 0 {
				flags = fsFlags
				if dev == 0 && volSerial != 0 {
					dev = uint64(volSerial)
				}
				if s := strings.ToLower(strings.TrimSpace(syscall.UTF16ToString(fsBuf[:]))); s != "" {
					fsType = s
				}
			}
		}
	}
	readOnly := flags&winFileReadOnlyVolume != 0
	caseSens := false
	caps := FSCaps{
		FSType:        fsType,
		Dev:           dev,
		RootIno:       rootIno,
		ReadOnly:      readOnly,
		Writable:      !readOnly,
		HardLink:      fsType == "ntfs" || fsType == "refs",
		Flock:         true,
		FileSync:      true,
		DirSync:       false, // Windows FlushFileBuffers does not support directory handles without backup privileges.
		CaseSensitive: &caseSens,
	}
	switch fsType {
	case "fat", "fat32", "exfat", "cdfs", "udf":
		caps.PermClass = PermAuthoritativeNonPOSIX
		caps.POSIXPerms = false
		caps.StableInode = false
		caps.HardLink = false
		if fsType == "fat" || fsType == "fat32" || fsType == "exfat" {
			caps.LocalTimeMtime = true
		}
	case "ntfs":
		// Windows NTFS uses DACLs rather than POSIX mode bits; 64-bit FileIndex is stable when non-zero.
		caps.PermClass = PermAuthoritativeNonPOSIX
		caps.POSIXPerms = false
		caps.StableInode = dev != 0 && rootIno != 0
	case "refs":
		// ReFS uses 128-bit file IDs; 64-bit BY_HANDLE_FILE_INFORMATION FileIndex is not guaranteed unique.
		caps.PermClass = PermAuthoritativeNonPOSIX
		caps.POSIXPerms = false
		caps.StableInode = false
	default:
		caps.PermClass = PermDynamicVFS
		caps.POSIXPerms = false
		caps.StableInode = false
	}
	return caps, nil
}
