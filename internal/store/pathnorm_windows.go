//go:build windows

package store

import (
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var procGetLongPathNameW = modKernel32Win.NewProc("GetLongPathNameW")

// canonicalOSPath expands Windows 8.3 short paths (e.g. RUNNER~1 -> runneradmin)
// and normalizes the ASCII drive prefix to uppercase so canonical path comparisons
// stay consistent across short/long aliases and drive-letter casing.
func canonicalOSPath(p string) string {
	clean := filepath.Clean(p)
	if ptr, err := syscall.UTF16PtrFromString(clean); err == nil {
		buf := make([]uint16, max(len(clean)+64, 260))
		n, _, _ := procGetLongPathNameW.Call(
			uintptr(unsafe.Pointer(ptr)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
		)
		if n > uintptr(len(buf)) && n < 32768 {
			buf = make([]uint16, int(n))
			n, _, _ = procGetLongPathNameW.Call(
				uintptr(unsafe.Pointer(ptr)),
				uintptr(unsafe.Pointer(&buf[0])),
				uintptr(len(buf)),
			)
		}
		if n > 0 && n <= uintptr(len(buf)) {
			if resolved := syscall.UTF16ToString(buf[:int(n)]); resolved != "" {
				clean = filepath.Clean(resolved)
			}
		}
	}
	if len(clean) >= 2 && clean[1] == ':' && clean[0] >= 'a' && clean[0] <= 'z' {
		clean = strings.ToUpper(clean[:1]) + clean[1:]
	}
	return clean
}
