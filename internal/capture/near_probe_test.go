package capture

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
)

func setupNearProbeFixture(t *testing.T) (homeDir, projectDir, cfgDir, dataDir, entityID string) {
	t.Helper()
	base := t.TempDir()
	homeDir = filepath.Join(base, "home")
	projectDir = filepath.Join(base, "proj")
	cfgDir = filepath.Join(base, "cfg")
	dataDir = filepath.Join(base, "data")
	for _, d := range []string{homeDir, projectDir, cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	svc := &bio.Service{}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), filepath.Join(projectDir, ".sula-bio"), bio.ConfigV3{
		EntityKind:  "project",
		DisplayName: "probe-test",
		AttachedTo:  bio.Attachment{Type: "path", Path: ".."},
		Policy:      bio.DefaultPolicy(),
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	return homeDir, projectDir, cfgDir, dataDir, cfg.EntityID
}

func writeClaudeJSONL(t *testing.T, path, sid, cwd, msg string, ts time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	rec := map[string]any{
		"type":      "user",
		"sessionId": sid,
		"timestamp": ts.Format(time.RFC3339),
		"cwd":       cwd,
		"message":   map[string]any{"role": "user", "content": msg},
	}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(path, ts, ts)
}

func findStreamWatermark(wms []bio.NearWatermark, stream string) (bio.NearWatermark, bool) {
	for _, wm := range wms {
		if wm.Stream == stream {
			return wm, true
		}
	}
	return bio.NearWatermark{}, false
}

func TestA5NearProbeTruncatedFileResetAndSyncedWatermark(t *testing.T) {
	homeDir, projectDir, cfgDir, dataDir, entityID := setupNearProbeFixture(t)
	now := time.Now().UTC()

	convFile := filepath.Join(homeDir, ".claude", "projects", "p1", "rewritten.jsonl")
	writeClaudeJSONL(t, convFile, "rewritten-1", projectDir, "Checking rewritten session tail recovery", now.Add(-3*time.Minute))

	// Seed a stale cursor whose Offset is larger than the rewritten file's current size.
	sp, err := ResolveSpoolPaths(dataDir, homeDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sp.Cursors, 0o700); err != nil {
		t.Fatal(err)
	}
	cs := AdapterCursorStore{
		Adapter: "claude-jsonl",
		Files: map[string]AdapterFileCursor{
			filepath.Clean(convFile): {
				Size:   99999,
				Offset: 99999,
			},
		},
	}
	cb, _ := json.Marshal(cs)
	if err := os.WriteFile(filepath.Join(sp.Cursors, "claude-jsonl.json"), cb, 0o600); err != nil {
		t.Fatal(err)
	}

	snap := ProbeNearFieldReadOnly(context.Background(), NearProbeOptions{
		EntityID:      entityID,
		EntityRoot:    projectDir,
		LedgerDir:     filepath.Join(projectDir, ".sula-bio"),
		UserHome:      homeDir,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		Now:           now,
	})

	if len(snap.Sessions) != 1 || !strings.Contains(snap.Sessions[0].LastHumanQuote, "rewritten session tail recovery") {
		t.Fatalf("expected truncated file to reset to offset 0 and extract session, got %+v", snap.Sessions)
	}
	wm, ok := findStreamWatermark(snap.Watermarks, "claude-jsonl")
	if !ok || wm.State != "synced" {
		t.Fatalf("fully read in-memory stream must report synced watermark, got %+v (ok=%v)", wm, ok)
	}
}

func TestA5NearProbeLagOnFileCapByteBudgetAndTimeout(t *testing.T) {
	now := time.Now().UTC()

	// 1. >12 unharvested files triggers truncation -> lag watermark
	t.Run("file_cap_truncation", func(t *testing.T) {
		homeDir, projectDir, cfgDir, dataDir, entityID := setupNearProbeFixture(t)
		for i := 0; i < 14; i++ {
			fp := filepath.Join(homeDir, ".claude", "projects", "p1", fmt.Sprintf("sess-%02d.jsonl", i))
			writeClaudeJSONL(t, fp, fmt.Sprintf("sess-%02d", i), projectDir, fmt.Sprintf("Turn %d backlog check", i), now.Add(-time.Duration(i+2)*time.Minute))
		}
		snap := ProbeNearFieldReadOnly(context.Background(), NearProbeOptions{
			EntityID:      entityID,
			EntityRoot:    projectDir,
			LedgerDir:     filepath.Join(projectDir, ".sula-bio"),
			UserHome:      homeDir,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			Now:           now,
		})
		wm, ok := findStreamWatermark(snap.Watermarks, "claude-jsonl")
		if !ok || wm.State != "lag" {
			t.Fatalf("expected lag watermark when >12 unharvested files truncated, got %+v (ok=%v)", wm, ok)
		}
	})

	// 2. Exceeding total byte budget -> lag watermark
	t.Run("byte_budget_exceeded", func(t *testing.T) {
		homeDir, projectDir, cfgDir, dataDir, entityID := setupNearProbeFixture(t)
		fp := filepath.Join(homeDir, ".claude", "projects", "p1", "big.jsonl")
		writeClaudeJSONL(t, fp, "big-1", projectDir, strings.Repeat("alpha ", 200), now.Add(-5*time.Minute))

		snap := ProbeNearFieldReadOnly(context.Background(), NearProbeOptions{
			EntityID:      entityID,
			EntityRoot:    projectDir,
			LedgerDir:     filepath.Join(projectDir, ".sula-bio"),
			UserHome:      homeDir,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			Now:           now,
			MaxTotalBytes: 64,
		})
		wm, ok := findStreamWatermark(snap.Watermarks, "claude-jsonl")
		if !ok || wm.State != "lag" {
			t.Fatalf("expected lag watermark when byte budget exceeded, got %+v (ok=%v)", wm, ok)
		}
	})

	// 3. Expired context / timeout -> lag watermark
	t.Run("timeout_budget", func(t *testing.T) {
		homeDir, projectDir, cfgDir, dataDir, entityID := setupNearProbeFixture(t)
		fp := filepath.Join(homeDir, ".claude", "projects", "p1", "slow.jsonl")
		writeClaudeJSONL(t, fp, "slow-1", projectDir, "Timeout boundary check", now.Add(-3*time.Minute))

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		snap := ProbeNearFieldReadOnly(ctx, NearProbeOptions{
			EntityID:      entityID,
			EntityRoot:    projectDir,
			LedgerDir:     filepath.Join(projectDir, ".sula-bio"),
			UserHome:      homeDir,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			Now:           now,
		})
		wm, ok := findStreamWatermark(snap.Watermarks, "claude-jsonl")
		if !ok || wm.State != "lag" {
			t.Fatalf("expected lag watermark on context timeout/cancel, got %+v (ok=%v)", wm, ok)
		}
	})
}
