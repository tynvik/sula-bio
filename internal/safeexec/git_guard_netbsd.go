//go:build netbsd

package safeexec

import (
	"errors"
	"os"
	"syscall"
)

func isPathReadOnly(path string) (bool, error) {
	if _, err := os.Stat(path); err != nil {
		return false, err
	}
	if err := syscall.Access(path, 2); err != nil {
		if errors.Is(err, syscall.EROFS) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}
