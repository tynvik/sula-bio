//go:build openbsd

package safeexec

import "syscall"

func isPathReadOnly(path string) (bool, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		return false, err
	}
	return fs.F_flags&1 != 0, nil
}
