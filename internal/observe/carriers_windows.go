//go:build windows

package observe

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	modKernel32Obs          = syscall.NewLazyDLL("kernel32.dll")
	procGetDiskFreeSpaceExW = modKernel32Obs.NewProc("GetDiskFreeSpaceExW")
)

func volumeSpace(_ *os.File, subjectDir string) (total, avail uint64, degraded bool, err error) {
	ptr, err := syscall.UTF16PtrFromString(subjectDir)
	if err != nil {
		return 0, 0, true, nil
	}
	var freeAvail, totalBytes, totalFree uint64
	r1, _, _ := procGetDiskFreeSpaceExW.Call(
		uintptr(unsafe.Pointer(ptr)),
		uintptr(unsafe.Pointer(&freeAvail)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFree)),
	)
	if r1 == 0 {
		return 0, 0, true, nil
	}
	return totalBytes, freeAvail, false, nil
}
