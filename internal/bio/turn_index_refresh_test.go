package bio

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

func TestEnsureTurnIndexFreshRebuildsWhenMissingOrStale(t *testing.T) {
	base := t.TempDir()
	ledgerDir := filepath.Join(base, ".sula-bio")
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	ctx := context.Background()

	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, ConfigV3{
		DisplayName: "turn-index-refresh-test",
		EntityKind:  "project",
		AttachedTo:  Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatalf("InitializeV3WithOptions: %v", err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatalf("OpenHome: %v", err)
	}
	defer h.Close()

	_, err = svc.SessionImportBulk(ctx, h, cfg.EntityID, []SessionBulkGroup{{
		SessionID: "sess-refresh-1",
		Turns: []SessionAppendInput{{
			SessionID:      "sess-refresh-1",
			Role:           "user",
			Content:        "Verify harvest refreshes turn_index.bin automatically.",
			IdempotencyKey: "refresh-1",
			Timestamp:      now.Format(time.RFC3339),
			Client:         "test",
			Channel:        "cli",
		}},
	}})
	if err != nil {
		t.Fatalf("SessionImportBulk: %v", err)
	}

	idxPath := filepath.Join(h.CachePath(), turnIndexBinFileName)
	_ = os.Remove(idxPath)

	// 1) Missing turn_index.bin (and stale session_meta.json) -> rebuilds.
	rebuilt, err := svc.EnsureTurnIndexFresh(ctx, h, cfg)
	if err != nil {
		t.Fatalf("EnsureTurnIndexFresh (missing): %v", err)
	}
	if !rebuilt {
		t.Fatalf("expected EnsureTurnIndexFresh to rebuild missing turn_index.bin")
	}
	if _, err := os.Stat(idxPath); err != nil {
		t.Fatalf("expected turn_index.bin on disk: %v", err)
	}

	// 2) Already fresh -> O(1) no-op.
	rebuilt2, err := svc.EnsureTurnIndexFresh(ctx, h, cfg)
	if err != nil {
		t.Fatalf("EnsureTurnIndexFresh (fresh): %v", err)
	}
	if rebuilt2 {
		t.Fatalf("expected EnsureTurnIndexFresh to skip rebuild when already fresh")
	}

	// 3) Remove ONLY turn_index.bin while session_meta.json stays fresh -> rebuilds directly.
	if err := os.Remove(idxPath); err != nil {
		t.Fatalf("Remove turn_index.bin: %v", err)
	}
	rebuilt3, err := svc.EnsureTurnIndexFresh(ctx, h, cfg)
	if err != nil {
		t.Fatalf("EnsureTurnIndexFresh (meta fresh, bin missing): %v", err)
	}
	if !rebuilt3 {
		t.Fatalf("expected EnsureTurnIndexFresh to rebuild turn_index.bin when missing")
	}
	if _, err := os.Stat(idxPath); err != nil {
		t.Fatalf("expected turn_index.bin restored on disk: %v", err)
	}
}
