//go:build darwin

package store

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// canonicalOSPath queries XNU via fcntl(F_GETPATH) to obtain the kernel's
// canonical on-disk casing and Unicode normalization for an existing path.
func canonicalOSPath(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return p
	}
	defer f.Close()
	var buf [4096]byte
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_GETPATH, uintptr(unsafe.Pointer(&buf[0])))
	if errno != 0 {
		return p
	}
	if n := bytes.IndexByte(buf[:], 0); n > 0 {
		return filepath.Clean(string(buf[:n]))
	}
	return p
}
