//go:build darwin

package probe

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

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
	if name, err := runCmd(ctx, safeexec.OpSwVers, "-productName"); err == nil {
		ver, _ := runCmd(ctx, safeexec.OpSwVers, "-productVersion")
		id.OSVersion = strings.TrimSpace(strings.TrimSpace(name) + " " + strings.TrimSpace(ver))
	}
	if k, err := runCmd(ctx, safeexec.OpUname); err == nil {
		id.Kernel = strings.TrimSpace(k)
	}
	if memStr, err := runCmd(ctx, safeexec.OpSysctl, "-n", "hw.memsize"); err == nil {
		if m, err := strconv.ParseUint(strings.TrimSpace(memStr), 10, 64); err == nil {
			id.MemoryBytes = m
		}
	}
	if bootStr, err := runCmd(ctx, safeexec.OpSysctl, "-n", "kern.boottime"); err == nil {
		// Format: { sec = 1732400000, usec = 0 } ...
		if idx := strings.Index(bootStr, "sec = "); idx >= 0 {
			rest := bootStr[idx+6:]
			if comma := strings.IndexAny(rest, ", }"); comma > 0 {
				if sec, err := strconv.ParseInt(strings.TrimSpace(rest[:comma]), 10, 64); err == nil {
					id.UptimeSeconds = time.Now().Unix() - sec
				}
			}
		}
	}
	return id, ""
}

func probeNetwork(ctx context.Context) (NetworkInfo, string) {
	info := NetworkInfo{
		Note:       "Dynamic addresses; live probe is authoritative.",
		Interfaces: probeInterfaces(),
		Tailscale:  probeTailscale(ctx),
	}
	return info, ""
}

func probeStorage(ctx context.Context) ([]StorageMount, string) {
	out, err := runCmd(ctx, safeexec.OpDF)
	if err == nil {
		mounts := ParseDfPOSIX(out, func(fs, mount string) bool {
			if !strings.HasPrefix(fs, "/dev/") {
				return true
			}
			// Keep root and user-visible local volumes; skip macOS system/recovery/simulator sub-mounts.
			if strings.HasPrefix(mount, "/System/Volumes/") && mount != "/System/Volumes/Data" {
				return true
			}
			if mount == "/Volumes/Recovery" ||
				strings.HasPrefix(mount, "/private/var/vm") ||
				strings.HasPrefix(mount, "/private/var/run/") ||
				strings.HasPrefix(mount, "/Library/Developer/CoreSimulator") {
				return true
			}
			return false
		})
		if len(mounts) > 0 {
			return mounts, ""
		}
	}

	// Fallback to statfs("/") only.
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
	if out, err := runCmd(ctx, safeexec.OpLsofListeners); err == nil {
		svc.Listeners = parseLsofListeners(out)
	}

	// Non-recursive depth-1 ReadDir ONLY on LaunchAgents / LaunchDaemons.
	var managed []string
	if home, err := os.UserHomeDir(); err == nil {
		managed = append(managed, listPlistNames(filepath.Join(home, "Library", "LaunchAgents"), "agent:")...)
	}
	managed = append(managed, listPlistNames("/Library/LaunchDaemons", "daemon:")...)
	sort.Strings(managed)
	if len(managed) > 25 {
		managed = managed[:25]
	}
	svc.Managed = managed
	return svc, ""
}

func parseLsofListeners(out string) []Listener {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 2 {
		return nil
	}
	seen := make(map[string]bool)
	var listeners []Listener
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		proc := fields[0]
		// lsof NAME is usually field 8 (e.g. *:8080 or 127.0.0.1:5432) followed by (LISTEN)
		addr := fields[8]
		if addr == "(LISTEN)" && len(fields) >= 10 {
			addr = fields[9]
		}
		key := proc + "|" + addr
		if seen[key] {
			continue
		}
		seen[key] = true
		listeners = append(listeners, Listener{Process: proc, Address: addr})
		if len(listeners) >= 20 {
			break
		}
	}
	return listeners
}

func listPlistNames(dir, prefix string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".plist") {
			continue
		}
		out = append(out, prefix+strings.TrimSuffix(e.Name(), ".plist"))
	}
	return out
}
