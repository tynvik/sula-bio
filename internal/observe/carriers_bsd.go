//go:build freebsd

package observe

import (
	"os"
	"syscall"
)

func volumeSpace(dir *os.File, _ string) (total, avail uint64, degraded bool, err error) {
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(dir.Fd()), &fs); err != nil {
		return 0, 0, false, err
	}
	var bavail uint64
	if fs.Bavail > 0 {
		bavail = uint64(fs.Bavail)
	}
	return fs.Blocks * uint64(fs.Bsize), bavail * uint64(fs.Bsize), false, nil
}
