//go:build openbsd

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
	if fs.F_bavail > 0 {
		bavail = uint64(fs.F_bavail)
	}
	return fs.F_blocks * uint64(fs.F_bsize), bavail * uint64(fs.F_bsize), false, nil
}
