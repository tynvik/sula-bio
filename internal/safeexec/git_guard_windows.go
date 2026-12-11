//go:build windows

package safeexec

import (
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const winFileReadOnlyVol = 0x00080000

var (
	modKernel32Safe        = syscall.NewLazyDLL("kernel32.dll")
	procGetVolumeInfoWSafe = modKernel32Safe.NewProc("GetVolumeInformationW")
)

func gitReadOnlyFlags() int {
	return 0
}

func isPathReadOnly(p string) (bool, error) {
	if _, err := os.Stat(p); err != nil {
		return false, err
	}
	vol := filepath.VolumeName(filepath.Clean(p))
	if vol == "" {
		return false, nil
	}
	ptr, err := syscall.UTF16PtrFromString(vol + `\`)
	if err != nil {
		return false, err
	}
	var fsFlags uint32
	r1, _, _ := procGetVolumeInfoWSafe.Call(
		uintptr(unsafe.Pointer(ptr)),
		0, 0, 0, 0,
		uintptr(unsafe.Pointer(&fsFlags)),
		0, 0,
	)
	if r1 == 0 {
		return false, nil
	}
	return fsFlags&winFileReadOnlyVol != 0, nil
}
