//go:build unix

package bio

import (
	"errors"
	"syscall"
)

func isNoSpaceErr(err error) bool {
	return errors.Is(err, syscall.ENOSPC)
}
