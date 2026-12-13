//go:build windows

package probe

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	winDriveRemovable = 2
	winDriveFixed     = 3
	maxProbeDriveConc = 4
	perDriveTimeout   = 800 * time.Millisecond
)

var (
	modKernel32Probe            = syscall.NewLazyDLL("kernel32.dll")
	procGetLogicalDriveStringsW = modKernel32Probe.NewProc("GetLogicalDriveStringsW")
	procGetDriveTypeW           = modKernel32Probe.NewProc("GetDriveTypeW")
	procGetDiskFreeSpaceExW     = modKernel32Probe.NewProc("GetDiskFreeSpaceExW")
	procGetVolumeInformationW   = modKernel32Probe.NewProc("GetVolumeInformationW")
)

func probeIdentity(ctx context.Context) (IdentityInfo, string) {
	h, _ := os.Hostname()
	return IdentityInfo{
		Hostname: h,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		CPUCount: runtime.NumCPU(),
	}, ""
}

func probeNetwork(ctx context.Context) (NetworkInfo, string) {
	return NetworkInfo{
		Note:       "Dynamic addresses; live probe is authoritative.",
		Interfaces: probeInterfaces(),
	}, ""
}

func probeStorage(ctx context.Context) ([]StorageMount, string) {
	if err := ctx.Err(); err != nil {
		return nil, "storage probe cancelled: " + err.Error()
	}
	buf := make([]uint16, 256)
	n, _, _ := procGetLogicalDriveStringsW.Call(uintptr(len(buf)-1), uintptr(unsafe.Pointer(&buf[0])))
	if n == 0 || int(n) >= len(buf) {
		return nil, "GetLogicalDriveStringsW unavailable"
	}

	var drives []string
	start := 0
	for i := 0; i < int(n); i++ {
		if buf[i] != 0 {
			continue
		}
		if i > start {
			drives = append(drives, syscall.UTF16ToString(buf[start:i]))
		}
		start = i + 1
	}

	type driveRes struct {
		mount StorageMount
		ok    bool
		warn  string
	}
	ch := make(chan driveRes, len(drives))
	sem := make(chan struct{}, maxProbeDriveConc)
	var wg sync.WaitGroup

	for _, drv := range drives {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(root string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				ch <- driveRes{warn: root + ": budget exceeded"}
				return
			}
			done := make(chan driveRes, 1)
			go func() {
				m, ok, w := inspectWindowsDrive(root)
				done <- driveRes{mount: m, ok: ok, warn: w}
			}()
			timer := time.NewTimer(perDriveTimeout)
			defer timer.Stop()
			select {
			case res := <-done:
				ch <- res
			case <-timer.C:
				ch <- driveRes{warn: root + ": drive probe timed out"}
			case <-ctx.Done():
				ch <- driveRes{warn: root + ": budget exceeded"}
			}
		}(drv)
	}

	doneAll := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneAll)
	}()

	select {
	case <-doneAll:
	case <-ctx.Done():
	}

	// Drain only already-buffered immutable results without mutating across goroutines.
	var mounts []StorageMount
	var warns []string
	for {
		select {
		case r := <-ch:
			if r.ok {
				mounts = append(mounts, r.mount)
			}
			if r.warn != "" {
				warns = append(warns, r.warn)
			}
		default:
			goto drained
		}
	}
drained:
	slices.SortFunc(mounts, func(a, b StorageMount) int {
		return strings.Compare(a.Mountpoint, b.Mountpoint)
	})
	if len(mounts) == 0 && len(warns) == 0 {
		return nil, "no local fixed storage volumes detected"
	}
	return mounts, strings.Join(warns, "; ")
}

func inspectWindowsDrive(root string) (StorageMount, bool, string) {
	ptr, err := syscall.UTF16PtrFromString(root)
	if err != nil {
		return StorageMount{}, false, ""
	}
	driveType, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(ptr)))
	if driveType != winDriveFixed && driveType != winDriveRemovable {
		return StorageMount{}, false, ""
	}

	var avail, total, free uint64
	r1, _, _ := procGetDiskFreeSpaceExW.Call(
		uintptr(unsafe.Pointer(ptr)),
		uintptr(unsafe.Pointer(&avail)),
		uintptr(unsafe.Pointer(&total)),
		uintptr(unsafe.Pointer(&free)),
	)
	if r1 == 0 || total == 0 {
		return StorageMount{}, false, root + ": volume not ready"
	}

	// Never guess "ntfs" when GetVolumeInformationW fails (S2-1).
	fsName := "unknown"
	var fsBuf [64]uint16
	v1, _, _ := procGetVolumeInformationW.Call(
		uintptr(unsafe.Pointer(ptr)),
		0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&fsBuf[0])),
		uintptr(len(fsBuf)),
	)
	if v1 != 0 {
		if s := strings.ToLower(strings.TrimSpace(syscall.UTF16ToString(fsBuf[:]))); s != "" {
			fsName = s
		}
	}

	used := total - avail
	usedPct := fmt.Sprintf("%d%%", (used*100)/total)
	return StorageMount{
		Filesystem: fsName,
		Mountpoint: root,
		TotalBytes: total,
		AvailBytes: avail,
		UsedPct:    usedPct,
	}, true, ""
}

func probeServices(ctx context.Context) (ServiceInfo, string) {
	return ServiceInfo{}, ""
}
