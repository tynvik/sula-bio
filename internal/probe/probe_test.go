package probe

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestRunProbeAndCompactBudget(t *testing.T) {
	start := time.Now()
	rep := Run(context.Background())
	elapsed := time.Since(start)

	if elapsed > TotalTimeout+500*time.Millisecond {
		t.Fatalf("probe exceeded timeout budget: %v", elapsed)
	}
	if rep.Identity.Hostname == "" {
		t.Errorf("expected non-empty hostname")
	}
	if rep.Identity.CPUCount <= 0 {
		t.Errorf("expected CPUCount > 0, got %d", rep.Identity.CPUCount)
	}
	if len(rep.Storage) == 0 {
		t.Errorf("expected at least 1 storage mount")
	}

	compact := FormatCompact(rep)
	if len(compact) > MaxCompactBytes {
		t.Fatalf("compact output exceeded %d bytes: got %d", MaxCompactBytes, len(compact))
	}
	if !strings.Contains(compact, rep.Identity.Hostname) {
		t.Errorf("compact output missing hostname: %s", compact)
	}
}

func TestParseDfPOSIX(t *testing.T) {
	sample := `Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/disk3s1s1 971350180 12345678 500000000 50% /
devfs 400 400 0 100% /dev
/dev/disk3s5 971350180 400000000 500000000 45% /System/Volumes/Data
`
	mounts := ParseDfPOSIX(sample, func(fs, mount string) bool {
		return fs == "devfs"
	})
	if len(mounts) != 2 {
		t.Fatalf("expected 2 mounts, got %d (%+v)", len(mounts), mounts)
	}
	if mounts[0].Mountpoint != "/" || mounts[1].Mountpoint != "/System/Volumes/Data" {
		t.Fatalf("unexpected mounts: %+v", mounts)
	}
}

func TestTruncateUTF8MultiByte(t *testing.T) {
	src := "身份与分工：严禁递归扫描用户媒体目录或网络挂载点 — Live Probe 只读硬超时"
	for limit := 1; limit <= len(src)+5; limit++ {
		got := TruncateUTF8(src, limit, "...")
		if len(got) > limit {
			t.Fatalf("limit=%d: got len=%d (%q)", limit, len(got), got)
		}
		if !utf8.ValidString(got) {
			t.Fatalf("limit=%d produced invalid UTF-8: %q", limit, got)
		}
	}
}
