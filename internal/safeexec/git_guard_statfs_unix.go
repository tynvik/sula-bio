//go:build darwin || linux || freebsd

package safeexec

import "syscall"

func isPathReadOnly(path string) (bool, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		return false, err
	}
	return fs.Flags&1 != 0, nil
}
