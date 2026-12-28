package capture

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

type slowCancelableRunner struct {
	delay time.Duration
}

func (r slowCancelableRunner) Run(ctx context.Context, _ safeexec.Request) (safeexec.Output, error) {
	select {
	case <-ctx.Done():
		return safeexec.Output{}, ctx.Err()
	case <-time.After(r.delay):
		return safeexec.Output{}, errors.New("synthetic runner unavailable")
	}
}

func initSyntheticLedgerForGov(t *testing.T, svc *bio.Service, wsDir, homeDir, cfgDir, dataDir, name string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(wsDir, ".git"), 0o700); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatalf("write .git/HEAD: %v", err)
	}
	ledgerDir := filepath.Join(wsDir, ".sula-bio")
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, bio.ConfigV3{
		DisplayName: name,
		EntityKind:  "project",
		AttachedTo:  bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatalf("InitializeV3WithOptions(%s): %v", name, err)
	}
	h, err := store.OpenHomeWithOptions(ledgerDir, store.OpenHomeOptions{
		ForWrite:      true,
		UserHome:      homeDir,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		t.Fatalf("OpenHomeWithOptions(%s): %v", name, err)
	}
	h.Close()
	return cfg.EntityID
}

// TestHarvestDueSingleInstanceNonBlockingSkip verifies that overlapping
// `harvest --due` invocations detect `.harvest_due.lock` immediately via
// non-blocking OS flock and return Status="skipped_locked" without blocking or
// reporting an error, then succeed cleanly once the active holder releases.
func TestHarvestDueSingleInstanceNonBlockingSkip(t *testing.T) {
	base := t.TempDir()
	homeDir := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	wsDir := filepath.Join(base, "synth-gov-proj")
	for _, d := range []string{homeDir, cfgDir, dataDir, wsDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	svc := &bio.Service{}
	initSyntheticLedgerForGov(t, svc, wsDir, homeDir, cfgDir, dataDir, "synth-gov-proj")

	claudeDir := filepath.Join(homeDir, ".claude", "projects", "synth-gov")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	transcriptPath := filepath.Join(claudeDir, "s1.jsonl")
	line := fmt.Sprintf(
		`{"type":"user","sessionId":"gov-lock-1","uuid":"u1","timestamp":"2026-12-28T01:00:00Z","cwd":%q,"message":{"role":"user","content":"Verify single-instance harvest due lock."}}`+"\n",
		wsDir,
	)
	if err := os.WriteFile(transcriptPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	sp, err := ResolveSpoolPaths(dataDir, homeDir)
	if err != nil {
		t.Fatalf("ResolveSpoolPaths: %v", err)
	}
	unlock, acquired, err := store.LockFile(context.Background(), filepath.Join(sp.Root, harvestDueLockFileName), 0o600, true)
	if err != nil || !acquired {
		t.Fatalf("expected initial due lock acquisition, acquired=%t err=%v", acquired, err)
	}
	held := true
	defer func() {
		if held {
			unlock()
		}
	}()

	opts := HarvestOptions{
		UserHome:       homeDir,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		Source:         "claude-jsonl",
		DueOnly:        true,
		ExtraLedgers:   []string{filepath.Join(wsDir, ".sula-bio")},
		ExtraWorkspace: []string{wsDir},
	}

	// Launch 5 concurrent `harvest --due` contenders while `.harvest_due.lock` is held.
	const contenders = 5
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, contenders)
	wg.Add(contenders)
	for i := 0; i < contenders; i++ {
		go func() {
			defer wg.Done()
			rep, hErr := Harvest(context.Background(), &bio.Service{}, opts)
			if hErr != nil {
				errs <- fmt.Errorf("unexpected error when locked: %w", hErr)
				return
			}
			if rep.Status != "skipped_locked" || !rep.SkippedLocked {
				errs <- fmt.Errorf("expected skipped_locked report, got status=%q skipped=%t", rep.Status, rep.SkippedLocked)
				return
			}
			if rep.TurnsAppended != 0 || rep.FilesScanned != 0 {
				errs <- fmt.Errorf("expected 0 work when locked, got appended=%d scanned=%d", rep.TurnsAppended, rep.FilesScanned)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("expected non-blocking skip in <2s, took %s", elapsed)
	}

	// Release lock -> subsequent `harvest --due` acquires and projects normally.
	unlock()
	held = false

	repAfter, err := Harvest(context.Background(), svc, opts)
	if err != nil {
		t.Fatalf("Harvest after unlock: %v", err)
	}
	if repAfter.Status != "ok" || repAfter.SkippedLocked || repAfter.TurnsAppended != 1 {
		t.Fatalf("expected projected turn after unlock, got status=%q skipped=%t appended=%d",
			repAfter.Status, repAfter.SkippedLocked, repAfter.TurnsAppended)
	}
}

// TestHarvestAndStdinPromptTimeoutCancellation verifies that `--timeout` /
// context cancellation aborts `Harvest` and `IngestStream` promptly without
// running deferred full index/portrait rebuilds after deadline expiry.
func TestHarvestAndStdinPromptTimeoutCancellation(t *testing.T) {
	base := t.TempDir()
	homeDir := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	wsDir := filepath.Join(base, "synth-timeout-proj")
	for _, d := range []string{homeDir, cfgDir, dataDir, wsDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	svc := &bio.Service{}
	initSyntheticLedgerForGov(t, svc, wsDir, homeDir, cfgDir, dataDir, "synth-timeout-proj")

	// Seed an Agy brain layout with a synthetic SQLite file so hydrateAgyMetadataBatch
	// invokes Runner, allowing deterministic cancellation verification.
	appDir := filepath.Join(homeDir, ".gemini", "antigravity")
	brainConvDir := filepath.Join(appDir, "brain", "11111111-2222-3333-4444-555555555555", ".system_generated", "logs")
	if err := os.MkdirAll(brainConvDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "conversation_summaries.db"), []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brainConvDir, "transcript.jsonl"), []byte(
		`{"type":"USER_INPUT","content":"Check timeout cancellation path"}`+"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	_, err := Harvest(ctx, svc, HarvestOptions{
		UserHome:       homeDir,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		Source:         "agy-jsonl",
		DueOnly:        true,
		ExtraLedgers:   []string{filepath.Join(wsDir, ".sula-bio")},
		ExtraWorkspace: []string{wsDir},
		LookPath:       func(string) (string, error) { return "/usr/bin/sqlite3", nil },
		Runner:         slowCancelableRunner{delay: 5 * time.Second},
	})
	elapsed := time.Since(t0)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from timed-out Harvest, got %v", err)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("expected timed-out Harvest to exit promptly (<1.5s), took %s", elapsed)
	}

	// Also verify attribution-stage cancellation skips deferred index rebuilds and returns immediately.
	var streamBuf bytes.Buffer
	for i := 0; i < 64; i++ {
		fmt.Fprintf(&streamBuf, `{"format":"sula-bio/turn@1","client":"synth-pipe","conversation_id":"conv-%03d","turn_index":1,"role":"user","ts":"2026-12-28T01:05:00Z","completeness":"complete","cwd":%q,"content_parts":[{"type":"text","text":"Stream cancellation item %d"}]}`+"\n", i, wsDir, i)
	}
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	t1 := time.Now()
	_, sErr := IngestStream(canceledCtx, svc, strings.NewReader(streamBuf.String()), HarvestOptions{
		UserHome:       homeDir,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{filepath.Join(wsDir, ".sula-bio")},
		ExtraWorkspace: []string{wsDir},
	})
	if !errors.Is(sErr, context.Canceled) {
		t.Fatalf("expected context.Canceled from canceled IngestStream, got %v", sErr)
	}
	if d := time.Since(t1); d > 500*time.Millisecond {
		t.Fatalf("expected canceled IngestStream to abort in <500ms, took %s", d)
	}
}
