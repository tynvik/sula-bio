//go:build freebsd

package store

import (
	"os"
	"syscall"
)

const freebsdMntReadOnly = 0x00000001 // MNT_RDONLY

func inspectMountOS(fd *os.File, dev uint64) (FSCaps, error) {
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(int(fd.Fd()), &st); err != nil {
		return FSCaps{}, err
	}
	name := cStringInt8BSD(st.Fstypename[:])
	readOnly := st.Flags&freebsdMntReadOnly != 0
	return classifyBSDMount(name, readOnly, dev), nil
}

func sameChangeTime(a, b os.FileInfo) bool {
	ca, cb := changeTimeFreeBSD(a), changeTimeFreeBSD(b)
	if ca == cb {
		return true
	}
	return (ca.Sec == 0 && ca.Nsec == 0) || (cb.Sec == 0 && cb.Nsec == 0)
}

func changeTimeFreeBSD(st os.FileInfo) syscall.Timespec {
	if s, ok := st.Sys().(*syscall.Stat_t); ok && s != nil {
		return s.Ctimespec
	}
	return syscall.Timespec{}
}
