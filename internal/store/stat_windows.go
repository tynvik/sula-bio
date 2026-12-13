//go:build windows

package store

import (
	"os"
	"syscall"
)

const winFileAttrReparsePoint = 0x0400 // FILE_ATTRIBUTE_REPARSE_POINT

type statMeta struct {
	dev   uint64
	ino   uint64
	uid   int
	gid   int
	nlink uint64
	ok    bool
}

func fileStatMeta(info os.FileInfo) statMeta {
	if info == nil {
		return statMeta{}
	}
	return statMeta{
		uid:   -1,
		gid:   -1,
		nlink: 1,
		ok:    false,
	}
}

// FileDev returns the volume serial / device ID when available.
func FileDev(info os.FileInfo) (uint64, bool) {
	m := fileStatMeta(info)
	return m.dev, m.ok
}

// FileIno returns the file index / inode when available.
func FileIno(info os.FileInfo) (uint64, bool) {
	m := fileStatMeta(info)
	return m.ino, m.ok
}

// FileNlink returns the link count for info when available.
func FileNlink(info os.FileInfo) (uint64, bool) {
	m := fileStatMeta(info)
	return m.nlink, m.ok
}

// FileUID returns the owner UID (not applicable on Windows).
func FileUID(info os.FileInfo) (int, bool) {
	return -1, false
}

func sameChangeTime(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return false
	}
	return a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size()
}

// fileHandleIdentity queries VolumeSerialNumber, FileIndex, and NumberOfLinks
// atomically from the same open file handle without faking POSIX uid/gid.
func fileHandleIdentity(f *os.File) (dev uint64, ino uint64, nlink uint64, ok bool, err error) {
	if f == nil {
		return 0, 0, 0, false, nil
	}
	var bh syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &bh); err != nil {
		return 0, 0, 0, false, err
	}
	dev = uint64(bh.VolumeSerialNumber)
	ino = (uint64(bh.FileIndexHigh) << 32) | uint64(bh.FileIndexLow)
	nlink = uint64(bh.NumberOfLinks)
	return dev, ino, nlink, dev != 0 && ino != 0, nil
}

// checkPlatformFileSafety inspects Windows reparse points (symlinks/junctions)
// and hardlink counts (NumberOfLinks > 1) via GetFileInformationByHandle.
func checkPlatformFileSafety(st os.FileInfo, f *os.File) error {
	if st != nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return &Error{Code: "E_FS_UNSAFE", Message: "symbolic link rejected under pinned root"}
		}
		if raw, ok := st.Sys().(*syscall.Win32FileAttributeData); ok && raw != nil {
			if raw.FileAttributes&winFileAttrReparsePoint != 0 {
				return &Error{Code: "E_FS_UNSAFE", Message: "reparse point rejected under pinned root"}
			}
		}
	}
	if f != nil {
		var bh syscall.ByHandleFileInformation
		if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &bh); err != nil {
			return &Error{Code: "E_FS_UNSAFE", Message: "failed to verify Windows handle file safety: " + err.Error()}
		}
		if bh.FileAttributes&winFileAttrReparsePoint != 0 {
			return &Error{Code: "E_FS_UNSAFE", Message: "reparse point rejected under pinned root"}
		}
		if (st == nil || !st.IsDir()) && bh.NumberOfLinks > 1 {
			return &Error{Code: "E_FS_UNSAFE", Message: "hard-linked file (NumberOfLinks > 1) rejected under pinned root"}
		}
	}
	return nil
}
