package observe

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestObserveUniversalFS_NullCursorsNoPanicAndParasiteFiltering verifies:
// 1. local/cursors.json containing literal "null" (power-loss / corruption) does NOT panic with nil map assignment.
// 2. treeObserver ignores AppleDouble (._*) and .DS_Store parasites when sampling a directory carrier.
func TestObserveUniversalFS_NullCursorsNoPanicAndParasiteFiltering(t *testing.T) {
	base := t.TempDir()
	proj := filepath.Join(base, "proj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Plant OS parasites in the observed project tree.
	adMagic := append([]byte{0x00, 0x05, 0x16, 0x07}, make([]byte, 24)...)
	_ = os.WriteFile(filepath.Join(proj, "._main.go"), adMagic, 0o600)
	_ = os.WriteFile(filepath.Join(proj, ".DS_Store"), adMagic, 0o600)

	ledgerPath := filepath.Join(proj, ".sula-bio")
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	ctx := context.Background()
	cfg, err := svc.InitializeV3(ctx, ledgerPath, bio.ConfigV3{
		DisplayName:     "obs-proj",
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerPath, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Write literal "null" to local/cursors.json to test nil-map safety.
	if err := os.MkdirAll(h.CachePath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.CachePath(), "cursors.json"), []byte("null\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// RunArchaeology must not panic on "null" cursors.json.
	if _, err := RunArchaeology(ctx, svc, h, cfg, true, false, 10); err != nil {
		t.Fatalf("RunArchaeology after null cursors.json failed: %v", err)
	}

	// Verify treeObserver skips ._main.go and .DS_Store.
	sample, err := SampleSubjectAt(ctx, cfg, h.Path())
	if err != nil {
		t.Fatalf("SampleCarrier: %v", err)
	}
	summary := SummarizeSample(sample)
	if containsAny(summary, "._main.go", ".DS_Store") {
		t.Fatalf("SampleCarrier leaked OS parasites into sample: %s", summary)
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if len(sub) > 0 && indexString(s, sub) >= 0 {
			return true
		}
	}
	return false
}

func indexString(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
