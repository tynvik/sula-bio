//go:build windows

package bio

import (
	"errors"
	"syscall"
)

const winErrDiskFull = syscall.Errno(112)

func isNoSpaceErr(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, winErrDiskFull)
}
