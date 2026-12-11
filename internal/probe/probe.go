package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/safeexec"
)

const (
	PerProbeTimeout = 1500 * time.Millisecond
	TotalTimeout    = 3000 * time.Millisecond
	MaxCompactBytes = 1024
)

// IdentityInfo captures static/live machine hardware and OS basics.
type IdentityInfo struct {
	Hostname      string `json:"hostname"`
	OS            string `json:"os"`
	OSVersion     string `json:"os_version,omitempty"`
	Kernel        string `json:"kernel,omitempty"`
	Arch          string `json:"arch"`
	CPUCount      int    `json:"cpu_count"`
	MemoryBytes   uint64 `json:"memory_bytes,omitempty"`
	UptimeSeconds int64  `json:"uptime_seconds,omitempty"`
}

// TailscaleInfo holds live tailnet state if available.
type TailscaleInfo struct {
	Installed bool     `json:"installed"`
	Running   bool     `json:"running"`
	NodeName  string   `json:"node_name,omitempty"`
	DNSName   string   `json:"dns_name,omitempty"`
	IPs       []string `json:"ips,omitempty"`
	Backend   string   `json:"backend,omitempty"`
}

// NetInterface describes a live non-loopback interface.
type NetInterface struct {
	Name  string   `json:"name"`
	Addrs []string `json:"addrs"`
}

// NetworkInfo summarizes live network state (explicitly marked dynamic).
type NetworkInfo struct {
	Note       string         `json:"note"`
	Tailscale  *TailscaleInfo `json:"tailscale,omitempty"`
	Interfaces []NetInterface `json:"interfaces,omitempty"`
}

// StorageMount describes a mounted filesystem's capacity via statfs/df.
type StorageMount struct {
	Filesystem string `json:"filesystem"`
	Mountpoint string `json:"mountpoint"`
	TotalBytes uint64 `json:"total_bytes"`
	AvailBytes uint64 `json:"avail_bytes"`
	UsedPct    string `json:"used_pct"`
}

// Listener describes a TCP listening socket.
type Listener struct {
	Process string `json:"process,omitempty"`
	Address string `json:"address"`
}

// ServiceInfo captures listening ports and managed background services.
type ServiceInfo struct {
	Listeners []Listener `json:"listeners,omitempty"`
	Managed   []string   `json:"managed,omitempty"`
}

// Report is the full Live Probe output.
type Report struct {
	ProbedAt   string         `json:"probed_at"`
	DurationMS int64          `json:"duration_ms"`
	Identity   IdentityInfo   `json:"identity"`
	Network    NetworkInfo    `json:"network"`
	Storage    []StorageMount `json:"storage,omitempty"`
	Services   ServiceInfo    `json:"services"`
	Toolchain  []string       `json:"toolchain,omitempty"`
	Harnesses  []string       `json:"harnesses,omitempty"`
	Warnings   []string       `json:"warnings,omitempty"`
}

// Run executes all live read-only probes concurrently under strict timeouts.
func Run(ctx context.Context) Report {
	start := time.Now()
	totalCtx, cancel := context.WithTimeout(ctx, TotalTimeout)
	defer cancel()

	rep := Report{
		ProbedAt: start.UTC().Format(time.RFC3339),
		Identity: IdentityInfo{
			OS:       runtime.GOOS,
			Arch:     runtime.GOARCH,
			CPUCount: runtime.NumCPU(),
		},
		Network: NetworkInfo{
			Note: "Dynamic addresses; live probe is authoritative.",
		},
	}

	var mu sync.Mutex
	addWarn := func(w string) {
		if w == "" {
			return
		}
		mu.Lock()
		rep.Warnings = append(rep.Warnings, w)
		mu.Unlock()
	}

	var wg sync.WaitGroup
	wg.Add(5)

	go func() {
		defer wg.Done()
		pCtx, pCancel := context.WithTimeout(totalCtx, PerProbeTimeout)
		defer pCancel()
		id, warn := probeIdentity(pCtx)
		mu.Lock()
		rep.Identity = id
		mu.Unlock()
		addWarn(warn)
	}()

	go func() {
		defer wg.Done()
		pCtx, pCancel := context.WithTimeout(totalCtx, PerProbeTimeout)
		defer pCancel()
		netInfo, warn := probeNetwork(pCtx)
		mu.Lock()
		rep.Network = netInfo
		mu.Unlock()
		addWarn(warn)
	}()

	go func() {
		defer wg.Done()
		pCtx, pCancel := context.WithTimeout(totalCtx, PerProbeTimeout)
		defer pCancel()
		mounts, warn := probeStorage(pCtx)
		mu.Lock()
		rep.Storage = mounts
		mu.Unlock()
		addWarn(warn)
	}()

	go func() {
		defer wg.Done()
		pCtx, pCancel := context.WithTimeout(totalCtx, PerProbeTimeout)
		defer pCancel()
		svc, warn := probeServices(pCtx)
		mu.Lock()
		rep.Services = svc
		mu.Unlock()
		addWarn(warn)
	}()

	go func() {
		defer wg.Done()
		tools, harnesses := probeToolchainAndHarnesses()
		mu.Lock()
		rep.Toolchain = tools
		rep.Harnesses = harnesses
		mu.Unlock()
	}()

	wg.Wait()
	rep.DurationMS = time.Since(start).Milliseconds()
	return rep
}

func runCmd(ctx context.Context, op safeexec.Op, args ...string) (string, error) {
	out, err := (safeexec.SystemRunner{}).Run(ctx, safeexec.Request{Op: op, Args: args})
	return string(out.Stdout), err
}

func probeInterfaces() []NetInterface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []NetInterface
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var ips []string
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() || ipNet.IP.IsLinkLocalMulticast() {
				continue
			}
			ips = append(ips, ipNet.IP.String())
		}
		if len(ips) > 0 {
			out = append(out, NetInterface{Name: iface.Name, Addrs: ips})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func probeTailscale(ctx context.Context) *TailscaleInfo {
	if _, err := safeexec.LookPath("tailscale"); err != nil {
		return nil
	}

	info := &TailscaleInfo{Installed: true}
	out, err := runCmd(ctx, safeexec.OpTailscaleStatus)
	if err != nil || strings.TrimSpace(out) == "" {
		return info
	}

	var parsed struct {
		BackendState string `json:"BackendState"`
		Self         struct {
			HostName     string   `json:"HostName"`
			DNSName      string   `json:"DNSName"`
			TailscaleIPs []string `json:"TailscaleIPs"`
		} `json:"Self"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		return info
	}
	info.Backend = parsed.BackendState
	info.Running = strings.EqualFold(parsed.BackendState, "Running")
	info.NodeName = parsed.Self.HostName
	info.DNSName = strings.TrimSuffix(parsed.Self.DNSName, ".")
	info.IPs = parsed.Self.TailscaleIPs
	return info
}

func probeToolchainAndHarnesses() ([]string, []string) {
	toolBins := []string{"git", "go", "python3", "node", "docker", "tailscale"}
	var tools []string
	for _, b := range toolBins {
		if _, err := safeexec.LookPath(b); err == nil {
			tools = append(tools, b)
		}
	}

	home, _ := os.UserHomeDir()
	checkDir := func(rel string) bool {
		if home == "" {
			return false
		}
		_, err := os.Stat(filepath.Join(home, rel))
		return err == nil
	}
	hasBin := func(name string) bool {
		_, err := safeexec.LookPath(name)
		return err == nil
	}

	var harnesses []string
	if checkDir(".gemini/config") || hasBin("agy") {
		harnesses = append(harnesses, "agy")
	}
	if checkDir(".claude") || hasBin("claude") {
		harnesses = append(harnesses, "claude")
	}
	if checkDir(".codex") || hasBin("codex") {
		harnesses = append(harnesses, "codex")
	}
	if checkDir(".hermes") || hasBin("hermes") {
		harnesses = append(harnesses, "hermes")
	}
	return tools, harnesses
}

// ParseDfPOSIX parses `df -kP` output safely without touching directories.
func ParseDfPOSIX(out string, skipFS func(fs, mount string) bool) []StorageMount {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 2 {
		return nil
	}
	var mounts []StorageMount
	seenMount := make(map[string]bool)
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		fs := fields[0]
		totalKB, err1 := strconv.ParseUint(fields[1], 10, 64)
		availKB, err2 := strconv.ParseUint(fields[3], 10, 64)
		usedPct := fields[4]
		mount := strings.Join(fields[5:], " ")
		if err1 != nil || err2 != nil {
			continue
		}
		if skipFS != nil && skipFS(fs, mount) {
			continue
		}
		if seenMount[mount] {
			continue
		}
		seenMount[mount] = true
		mounts = append(mounts, StorageMount{
			Filesystem: fs,
			Mountpoint: mount,
			TotalBytes: totalKB * 1024,
			AvailBytes: availKB * 1024,
			UsedPct:    usedPct,
		})
	}
	return mounts
}

// FormatTable renders a concise terminal view of the Live Probe report.
func FormatTable(r Report) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "HOST       %s (%s/%s, %d CPU, %s RAM, up %s)\n",
		r.Identity.Hostname, r.Identity.OS, r.Identity.Arch,
		r.Identity.CPUCount, formatBytes(r.Identity.MemoryBytes), formatDuration(r.Identity.UptimeSeconds))
	if r.Identity.OSVersion != "" || r.Identity.Kernel != "" {
		fmt.Fprintf(&sb, "OS         %s (kernel %s)\n", strings.TrimSpace(r.Identity.OSVersion), r.Identity.Kernel)
	}
	if r.Network.Tailscale != nil && r.Network.Tailscale.Installed {
		ts := r.Network.Tailscale
		fmt.Fprintf(&sb, "TAILSCALE  running=%v node=%s ips=%s\n", ts.Running, ts.NodeName, strings.Join(ts.IPs, ","))
	}
	for _, iface := range r.Network.Interfaces {
		fmt.Fprintf(&sb, "NET %-6s %s (dynamic)\n", iface.Name, strings.Join(iface.Addrs, ", "))
	}
	for _, m := range r.Storage {
		fmt.Fprintf(&sb, "DISK       %-24s %s free / %s total (%s used)\n",
			m.Mountpoint, formatBytes(m.AvailBytes), formatBytes(m.TotalBytes), m.UsedPct)
	}
	if len(r.Services.Listeners) > 0 {
		var parts []string
		for _, l := range r.Services.Listeners {
			if l.Process != "" {
				parts = append(parts, l.Process+"@"+l.Address)
			} else {
				parts = append(parts, l.Address)
			}
		}
		fmt.Fprintf(&sb, "LISTEN     %s\n", strings.Join(parts, ", "))
	}
	if len(r.Services.Managed) > 0 {
		fmt.Fprintf(&sb, "SERVICES   %d detected (%s)\n", len(r.Services.Managed), strings.Join(limitSlice(r.Services.Managed, 8), ", "))
	}
	if len(r.Toolchain) > 0 {
		fmt.Fprintf(&sb, "TOOLCHAIN  %s\n", strings.Join(r.Toolchain, ", "))
	}
	if len(r.Harnesses) > 0 {
		fmt.Fprintf(&sb, "HARNESSES  %s\n", strings.Join(r.Harnesses, ", "))
	}
	fmt.Fprintf(&sb, "PROBED     %s (%dms)\n", r.ProbedAt, r.DurationMS)
	return sb.String()
}

// FormatCompact renders an LLM-friendly <= 1KB summary of live probe state.
func FormatCompact(r Report) string {
	var lines []string
	lines = append(lines, fmt.Sprintf("host: %s | %s/%s | %dcpu | %s ram | up %s",
		r.Identity.Hostname, r.Identity.OS, r.Identity.Arch, r.Identity.CPUCount,
		formatBytes(r.Identity.MemoryBytes), formatDuration(r.Identity.UptimeSeconds)))
	if r.Identity.OSVersion != "" {
		lines = append(lines, "os: "+r.Identity.OSVersion+" (kernel "+r.Identity.Kernel+")")
	}
	if r.Network.Tailscale != nil && r.Network.Tailscale.Installed {
		ts := r.Network.Tailscale
		lines = append(lines, fmt.Sprintf("tailscale: running=%v node=%s ips=%s", ts.Running, ts.NodeName, strings.Join(ts.IPs, ",")))
	}
	if len(r.Network.Interfaces) > 0 {
		var ifs []string
		for _, iface := range limitSlice(r.Network.Interfaces, 3) {
			ifs = append(ifs, iface.Name+":"+strings.Join(iface.Addrs, ","))
		}
		lines = append(lines, "net(dynamic): "+strings.Join(ifs, " "))
	}
	if len(r.Storage) > 0 {
		var disks []string
		for _, m := range limitSlice(r.Storage, 4) {
			disks = append(disks, fmt.Sprintf("%s=%s/%s(%s)", m.Mountpoint, formatBytes(m.AvailBytes), formatBytes(m.TotalBytes), m.UsedPct))
		}
		lines = append(lines, "disk(free/total): "+strings.Join(disks, " "))
	}
	if len(r.Services.Listeners) > 0 {
		var ls []string
		for _, l := range limitSlice(r.Services.Listeners, 6) {
			if l.Process != "" {
				ls = append(ls, l.Process+"@"+l.Address)
			} else {
				ls = append(ls, l.Address)
			}
		}
		lines = append(lines, "listen: "+strings.Join(ls, ", "))
	}
	if len(r.Toolchain) > 0 || len(r.Harnesses) > 0 {
		lines = append(lines, fmt.Sprintf("tools: [%s] | harnesses: [%s]", strings.Join(r.Toolchain, ","), strings.Join(r.Harnesses, ",")))
	}

	out := strings.Join(lines, "\n")
	return TruncateUTF8(out, MaxCompactBytes, "\n...")
}

// TruncateUTF8 truncates s to at most maxBytes bytes (including suffix) without splitting multi-byte UTF-8 runes.
func TruncateUTF8(s string, maxBytes int, suffix string) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	if len(suffix) >= maxBytes {
		if len(suffix) == maxBytes {
			return suffix
		}
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(suffix[cut]) {
			cut--
		}
		return suffix[:cut]
	}
	limit := maxBytes - len(suffix)
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + suffix
}

func formatBytes(b uint64) string {
	if b == 0 {
		return "0B"
	}
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%dB", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func formatDuration(sec int64) string {
	if sec <= 0 {
		return "0m"
	}
	d := time.Duration(sec) * time.Second
	days := d / (24 * time.Hour)
	d -= days * 24 * time.Hour
	hours := d / time.Hour
	d -= hours * time.Hour
	mins := d / time.Minute
	if days > 0 {
		return fmt.Sprintf("%dd%dh", days, hours)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh%dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}

func limitSlice[T any](s []T, n int) []T {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
