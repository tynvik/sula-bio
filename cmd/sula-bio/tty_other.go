//go:build !darwin && !freebsd && !openbsd && !netbsd && !linux && !windows

package main

import "os"

func fileIsTTY(f *os.File) bool {
	if f == nil || f.Name() == os.DevNull {
		return false
	}
	fi, err := f.Stat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}
