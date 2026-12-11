//go:build unix

package safeexec

import "syscall"

func gitReadOnlyFlags() int {
	return syscall.O_NOFOLLOW | syscall.O_NONBLOCK
}
