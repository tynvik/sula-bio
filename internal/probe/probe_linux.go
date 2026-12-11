//go:build linux

package probe

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/tynvik/sula-bio/internal/safeexec"
)

func probeIdentity(ctx context.Context) (IdentityInfo, string) {
	id := IdentityInfo{
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		CPUCount: runtime.NumCPU(),
	}
	if h, err := os.Hostname(); err == nil {
		id.Hostname = h
	}
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				val := strings.TrimPrefix(line, "PRETTY_NAME=")
				id.OSVersion = strings.Trim(val, `"'`)
				break
			}
		}
	}
	var u syscall.Utsname
	if err := syscall.Uname(&u); err == nil {
		id.Kernel = int8ToString(u.Release[:])
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
						id.MemoryBytes = kb * 1024
					}
				}
				break
			}
		}
	}
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 1 {
			if f, err := strconv.ParseFloat(fields[0], 64); err == nil {
				id.UptimeSeconds = int64(f)
			}
		}
	}
	return id, ""
}

func probeNetwork(ctx context.Context) (NetworkInfo, string) {
	return NetworkInfo{
		Note:       "Dynamic addresses; live probe is authoritative.",
		Interfaces: probeInterfaces(),
		Tailscale:  probeTailscale(ctx),
	}, ""
}

func probeStorage(ctx context.Context) ([]StorageMount, string) {
	out, err := runCmd(ctx, safeexec.OpDF)
	if err == nil {
		// df -kPT has Type as col 2; normalize to POSIX format for ParseDfPOSIX.
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if len(lines) >= 2 {
			var norm []string
			norm = append(norm, "Filesystem 1024-blocks Used Available Capacity Mounted on")
			for _, line := range lines[1:] {
				fields := strings.Fields(line)
				if len(fields) < 7 {
					continue
				}
				fsType := fields[1]
				if isVirtualOrNetFS(fsType) {
					continue
				}
				norm = append(norm, fields[0]+" "+fields[2]+" "+fields[3]+" "+fields[4]+" "+fields[5]+" "+strings.Join(fields[6:], " "))
			}
			mounts := ParseDfPOSIX(strings.Join(norm, "\n"), nil)
			if len(mounts) > 0 {
				return mounts, ""
			}
		}
	}

	var st syscall.Statfs_t
	if statErr := syscall.Statfs("/", &st); statErr == nil {
		total := st.Blocks * uint64(st.Bsize)
		avail := st.Bavail * uint64(st.Bsize)
		usedPct := "0%"
		if total > 0 {
			usedPct = strconv.FormatUint((total-avail)*100/total, 10) + "%"
		}
		return []StorageMount{{
			Filesystem: "root",
			Mountpoint: "/",
			TotalBytes: total,
			AvailBytes: avail,
			UsedPct:    usedPct,
		}}, ""
	}
	return nil, "storage probe failed"
}

func probeServices(ctx context.Context) (ServiceInfo, string) {
	var svc ServiceInfo
	if out, err := runCmd(ctx, safeexec.OpSSListeners); err == nil {
		svc.Listeners = parseSSListeners(out)
	} else if out, err := runCmd(ctx, safeexec.OpNetstatListeners); err == nil {
		svc.Listeners = parseSSListeners(out)
	}

	if out, err := runCmd(ctx, safeexec.OpSystemctlServices); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			svc.Managed = append(svc.Managed, strings.TrimSuffix(fields[0], ".service"))
			if len(svc.Managed) >= 25 {
				break
			}
		}
	}
	return svc, ""
}

func parseSSListeners(out string) []Listener {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 2 {
		return nil
	}
	seen := make(map[string]bool)
	var listeners []Listener
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		addr := fields[3]
		if seen[addr] {
			continue
		}
		seen[addr] = true
		listeners = append(listeners, Listener{Address: addr})
		if len(listeners) >= 20 {
			break
		}
	}
	return listeners
}

func isVirtualOrNetFS(fsType string) bool {
	switch fsType {
	case "tmpfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2", "overlay", "squashfs",
		"nfs", "nfs4", "cifs", "smbfs", "sshfs", "fuse.sshfs", "autofs", "debugfs", "tracefs":
		return true
	}
	return false
}

func int8ToString[T ~int8 | ~uint8](bs []T) string {
	b := make([]byte, 0, len(bs))
	for _, v := range bs {
		if v == 0 {
			break
		}
		b = append(b, byte(v))
	}
	return string(b)
}
