//go:build !darwin && !linux && !windows

package probe

import (
	"context"
	"os"
	"runtime"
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
	return nil, "storage probe unsupported on this OS"
}

func probeServices(ctx context.Context) (ServiceInfo, string) {
	return ServiceInfo{}, ""
}
