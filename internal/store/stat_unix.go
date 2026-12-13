//go:build unix

package store

import (
	"os"
	"syscall"
)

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
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return statMeta{}
	}
	return statMeta{
		dev:   uint64(st.Dev),
		ino:   uint64(st.Ino),
		uid:   int(st.Uid),
		gid:   int(st.Gid),
		nlink: uint64(st.Nlink),
		ok:    true,
	}
}

// FileDev returns the POSIX device ID for info when available.
func FileDev(info os.FileInfo) (uint64, bool) {
	m := fileStatMeta(info)
	return m.dev, m.ok
}

// FileIno returns the POSIX inode number for info when available.
func FileIno(info os.FileInfo) (uint64, bool) {
	m := fileStatMeta(info)
	return m.ino, m.ok
}

// FileNlink returns the link count for info when available.
func FileNlink(info os.FileInfo) (uint64, bool) {
	m := fileStatMeta(info)
	return m.nlink, m.ok
}

// FileUID returns the owner UID for info when available.
func FileUID(info os.FileInfo) (int, bool) {
	m := fileStatMeta(info)
	return m.uid, m.ok
}

func fileHandleIdentity(f *os.File) (dev uint64, ino uint64, nlink uint64, ok bool, err error) {
	if f == nil {
		return 0, 0, 0, false, nil
	}
	st, err := f.Stat()
	if err != nil {
		return 0, 0, 0, false, err
	}
	m := fileStatMeta(st)
	return m.dev, m.ino, m.nlink, m.ok && m.dev != 0 && m.ino != 0, nil
}
