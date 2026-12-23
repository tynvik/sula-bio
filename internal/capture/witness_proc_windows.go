//go:build windows

package capture

import (
	"syscall"
	"unsafe"
)

const (
	winProcessQueryLimitedInfo = 0x1000
	winStillActive             = 259
)

var (
	modKernel32Witness       = syscall.NewLazyDLL("kernel32.dll")
	procGetExitCodeProc      = modKernel32Witness.NewProc("GetExitCodeProcess")
)

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := syscall.OpenProcess(winProcessQueryLimitedInfo, false, uint32(pid))
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)
	var code uint32
	r1, _, _ := procGetExitCodeProc.Call(uintptr(h), uintptr(unsafe.Pointer(&code)))
	return r1 != 0 && code == winStillActive
}
