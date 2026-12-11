//go:build unix

package store

import "syscall"

func makeTestFIFO(path string, mode uint32) error {
	return syscall.Mkfifo(path, mode)
}

func setTestUmask(mask int) int {
	return syscall.Umask(mask)
}
