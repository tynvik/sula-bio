//go:build netbsd

package store

import (
	"os"
	"syscall"
)

func inspectMountOS(fd *os.File, dev uint64) (FSCaps, error) {
	// Go's stdlib syscall package on NetBSD does not expose statvfs.
	// Classify as DynamicVFS so permissions converge inline without pre-write probe storms,
	// and check W_OK read-only status via syscall.Access on fd.Name() when available.
	readOnly := false
	if name := fd.Name(); name != "" {
		if err := syscall.Access(name, 2); err != nil && isReadOnlyErr(err) {
			readOnly = true
		}
	}
	return classifyBSDMount("netbsd-vfs", readOnly, dev), nil
}

func sameChangeTime(a, b os.FileInfo) bool {
	ca, cb := changeTimeNetBSD(a), changeTimeNetBSD(b)
	if ca == cb {
		return true
	}
	return (ca.Sec == 0 && ca.Nsec == 0) || (cb.Sec == 0 && cb.Nsec == 0)
}

func changeTimeNetBSD(st os.FileInfo) syscall.Timespec {
	if s, ok := st.Sys().(*syscall.Stat_t); ok && s != nil {
		return s.Ctimespec
	}
	return syscall.Timespec{}
}
