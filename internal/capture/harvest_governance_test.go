package capture

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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

// TestEnsureRecallIndexFreshSkipsUnchangedAndRebuildsOnDelta verifies that
// EnsureRecallIndexFresh avoids redundant full recall-v1 rebuilds when sessions
// are unchanged (even inside the racy-mtime window) and rebuilds once on delta.
func TestEnsureRecallIndexFreshSkipsUnchangedAndRebuildsOnDelta(t *testing.T) {
	base := t.TempDir()
	homeDir := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	wsDir := filepath.Join(base, "synth-recall-fresh")
	for _, d := range []string{homeDir, cfgDir, dataDir, wsDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	svc := &bio.Service{}
	initSyntheticLedgerForGov(t, svc, wsDir, homeDir, cfgDir, dataDir, "synth-recall-fresh")
	ledgerDir := filepath.Join(wsDir, ".sula-bio")

	h, err := store.OpenHomeWithOptions(ledgerDir, store.OpenHomeOptions{
		ForWrite:      true,
		UserHome:      homeDir,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}

	// Empty 0-session ledger: EnsureRecallIndexFresh is a no-op (rebuilt=false).
	rebuilt0, err := svc.EnsureRecallIndexFresh(context.Background(), h, cfg)
	if err != nil || rebuilt0 {
		t.Fatalf("expected no-op on 0-session ledger, got rebuilt=%t err=%v", rebuilt0, err)
	}

	// Project 1 turn via IngestStream -> builds initial recall-v1 generation.
	in1 := fmt.Sprintf(`{"format":"sula-bio/turn@1","client":"synth","conversation_id":"rf-1","turn_index":1,"role":"user","ts":"2026-12-28T03:00:00Z","completeness":"complete","cwd":%q,"content_parts":[{"type":"text","text":"Initial needle AlphaRecallFreshToken."}]}`+"\n", wsDir)
	rep1, err := IngestStream(context.Background(), svc, strings.NewReader(in1), HarvestOptions{
		UserHome:       homeDir,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{ledgerDir},
		ExtraWorkspace: []string{wsDir},
	})
	if err != nil || rep1.TurnsAppended != 1 {
		t.Fatalf("IngestStream 1: rep=%+v err=%v", rep1, err)
	}

	curPath := filepath.Join(bio.RecallV1Dir(h), bio.RecallCurrentFile)
	gen1Bytes, err := os.ReadFile(curPath)
	if err != nil {
		t.Fatalf("read CURRENT after first ingest: %v", err)
	}
	gen1 := strings.TrimSpace(string(gen1Bytes))

	// Immediate second EnsureRecallIndexFresh (within 3s racy-mtime window!) MUST skip rebuild.
	rebuiltSame, err := svc.EnsureRecallIndexFresh(context.Background(), h, cfg)
	if err != nil || rebuiltSame {
		t.Fatalf("expected EnsureRecallIndexFresh to skip unchanged ledger, got rebuilt=%t err=%v", rebuiltSame, err)
	}
	genAfterNoop, _ := os.ReadFile(curPath)
	if strings.TrimSpace(string(genAfterNoop)) != gen1 {
		t.Fatalf("CURRENT changed on unchanged sessions: before=%q after=%q", gen1, strings.TrimSpace(string(genAfterNoop)))
	}

	// Subsequent `harvest --due` with 0 new files MUST also preserve CURRENT without rebuilding.
	dueRep, err := Harvest(context.Background(), svc, HarvestOptions{
		UserHome:       homeDir,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		Source:         "claude-jsonl",
		DueOnly:        true,
		ExtraLedgers:   []string{ledgerDir},
		ExtraWorkspace: []string{wsDir},
	})
	if err != nil || dueRep.TurnsAppended != 0 {
		t.Fatalf("idle Harvest --due: rep=%+v err=%v", dueRep, err)
	}
	genAfterIdleDue, _ := os.ReadFile(curPath)
	if strings.TrimSpace(string(genAfterIdleDue)) != gen1 {
		t.Fatalf("idle Harvest --due needlessly rebuilt recall-v1: before=%q after=%q", gen1, strings.TrimSpace(string(genAfterIdleDue)))
	}

	// Appending a second turn MUST advance CURRENT cleanly.
	in2 := fmt.Sprintf(`{"format":"sula-bio/turn@1","client":"synth","conversation_id":"rf-1","turn_index":2,"role":"user","ts":"2026-12-28T03:01:00Z","completeness":"complete","cwd":%q,"content_parts":[{"type":"text","text":"Second needle BetaRecallFreshToken."}]}`+"\n", wsDir)
	rep2, err := IngestStream(context.Background(), svc, strings.NewReader(in2), HarvestOptions{
		UserHome:       homeDir,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{ledgerDir},
		ExtraWorkspace: []string{wsDir},
	})
	if err != nil || rep2.TurnsAppended != 1 {
		t.Fatalf("IngestStream 2: rep=%+v err=%v", rep2, err)
	}
	gen2Bytes, _ := os.ReadFile(curPath)
	if strings.TrimSpace(string(gen2Bytes)) == gen1 {
		t.Fatalf("expected CURRENT generation to advance after new turn, stayed at %q", gen1)
	}
}

// TestHarvestStdinIncrementalAndScopedSkipsHistoricalSpoolAndSiblingLedger verifies
// that `harvest --stdin` (IngestStream) evaluates only newly spooled pending records
// instead of re-loading historical unattributed spool records, and leaves untouched
// large sibling ledgers completely un-rebuilt.
func TestHarvestStdinIncrementalAndScopedSkipsHistoricalSpoolAndSiblingLedger(t *testing.T) {
	base := t.TempDir()
	homeDir := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	largeWS := filepath.Join(base, "large-sibling")
	archiveWS := filepath.Join(base, "small-archive")
	orphanWS := filepath.Join(base, "orphan-unmapped")
	for _, d := range []string{homeDir, cfgDir, dataDir, largeWS, archiveWS, filepath.Join(orphanWS, ".git")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(orphanWS, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	svc := &bio.Service{}
	initSyntheticLedgerForGov(t, svc, largeWS, homeDir, cfgDir, dataDir, "large-sibling")
	archiveEID := initSyntheticLedgerForGov(t, svc, archiveWS, homeDir, cfgDir, dataDir, "small-archive")
	largeLedger := filepath.Join(largeWS, ".sula-bio")
	archiveLedger := filepath.Join(archiveWS, ".sula-bio")

	// Seed largeSibling with 1 session + 100 historical unattributed orphan turns, then settle epoch.
	var seedBuf bytes.Buffer
	fmt.Fprintf(&seedBuf, `{"format":"sula-bio/turn@1","client":"synth","conversation_id":"large-1","turn_index":1,"role":"user","ts":"2026-12-28T03:10:00Z","completeness":"complete","cwd":%q,"content_parts":[{"type":"text","text":"Large sibling baseline session."}]}`+"\n", largeWS)
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&seedBuf, `{"format":"sula-bio/turn@1","client":"synth","conversation_id":"orph-%03d","turn_index":1,"role":"user","ts":"2026-12-28T03:11:00Z","completeness":"complete","cwd":%q,"content_parts":[{"type":"text","text":"Historical unattributed orphan %d"}]}`+"\n", i, orphanWS, i)
	}
	if _, err := IngestStream(context.Background(), svc, &seedBuf, HarvestOptions{
		UserHome:       homeDir,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{largeLedger, archiveLedger},
		ExtraWorkspace: []string{largeWS, archiveWS},
	}); err != nil {
		t.Fatalf("seed IngestStream: %v", err)
	}

	hLarge, err := store.OpenHomeWithOptions(largeLedger, store.OpenHomeOptions{
		ForWrite:      false,
		UserHome:      homeDir,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	largeCurPath := filepath.Join(bio.RecallV1Dir(hLarge), bio.RecallCurrentFile)
	largeGenBefore, err := os.ReadFile(largeCurPath)
	hLarge.Close()
	if err != nil {
		t.Fatalf("read large sibling CURRENT: %v", err)
	}

	// Now ingest 1 turn targeting small-archive (plus 1 turn mentioning largeWS while ScopeEntityID=archiveEID!):
	//  - Must evaluate ONLY the 2 newly arrived pending records (skipping all 100 historical unattributed records!).
	//  - Must project ONLY into small-archive and leave large-sibling's recall-v1 generation untouched!
	var stdinBuf bytes.Buffer
	fmt.Fprintf(&stdinBuf, `{"format":"sula-bio/turn@1","client":"synth","conversation_id":"arch-1","turn_index":1,"role":"user","ts":"2026-12-28T03:15:00Z","completeness":"complete","cwd":%q,"content_parts":[{"type":"text","text":"Archive note ArchiveScopedNeedle."}]}`+"\n", archiveWS)
	fmt.Fprintf(&stdinBuf, `{"format":"sula-bio/turn@1","client":"synth","conversation_id":"large-deferred","turn_index":1,"role":"user","ts":"2026-12-28T03:15:01Z","completeness":"complete","cwd":%q,"content_parts":[{"type":"text","text":"Should stay pending for large sibling under archive scope."}]}`+"\n", largeWS)

	repScoped, err := IngestStream(context.Background(), svc, &stdinBuf, HarvestOptions{
		UserHome:       homeDir,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{largeLedger, archiveLedger},
		ExtraWorkspace: []string{largeWS, archiveWS},
		ScopeEntityID:  archiveEID,
	})
	if err != nil {
		t.Fatalf("scoped IngestStream: %v", err)
	}
	if repScoped.Attribution.RecordsEvaluated != 2 {
		t.Fatalf("expected O(new)=2 evaluated records (skipping 100 historical unattributed), got %d", repScoped.Attribution.RecordsEvaluated)
	}
	if repScoped.TurnsAppended != 1 {
		t.Fatalf("expected exactly 1 turn projected into small-archive, got %d", repScoped.TurnsAppended)
	}
	largeGenAfter, _ := os.ReadFile(largeCurPath)
	if strings.TrimSpace(string(largeGenAfter)) != strings.TrimSpace(string(largeGenBefore)) {
		t.Fatalf("scoped harvest --stdin mutated unrelated large sibling ledger generation!")
	}
}

// TestTurnIndexStreamingBoundedHeapAndOwnerLossless verifies that streaming
// buildTurnIndexFromDisk indexes 100% of owner tokens while capping noisy
// tool/paste token explosions and releasing raw turn buffers without string pinning.
func TestTurnIndexStreamingBoundedHeapAndOwnerLossless(t *testing.T) {
	base := t.TempDir()
	homeDir := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	wsDir := filepath.Join(base, "synth-mem-bound")
	for _, d := range []string{homeDir, cfgDir, dataDir, wsDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	svc := &bio.Service{}
	initSyntheticLedgerForGov(t, svc, wsDir, homeDir, cfgDir, dataDir, "synth-mem-bound")
	ledgerDir := filepath.Join(wsDir, ".sula-bio")

	// Generate 16 sessions where each session has an owner turn with 601 unique tokens
	// (exceeding assistant/paste caps to prove owner tokens stay 100% lossless) plus a
	// multi-line tool/paste turn with 1,000 noisy tokens (~50 KiB per turn).
	var stream bytes.Buffer
	for s := 0; s < 16; s++ {
		var ownerWords strings.Builder
		for w := 0; w < 600; w++ {
			fmt.Fprintf(&ownerWords, "owntok_%02d_%04d", s, w)
			if w%16 == 15 {
				ownerWords.WriteByte('\n')
			} else {
				ownerWords.WriteByte(' ')
			}
		}
		fmt.Fprintf(&ownerWords, "OwnerTailNeedle_%02d", s)
		fmt.Fprintf(&stream, `{"format":"sula-bio/turn@1","client":"synth","conversation_id":"mem-%03d","turn_index":1,"role":"user","ts":"2026-12-28T03:20:00Z","completeness":"complete","cwd":%q,"content_parts":[{"type":"text","text":%q}]}`+"\n",
			s, wsDir, ownerWords.String())

		var pasteNoise strings.Builder
		pasteNoise.WriteString("```text\n")
		for w := 0; w < 1000; w++ {
			fmt.Fprintf(&pasteNoise, "pastenoise_%02d_%04d_xxxxxxxxxxxxxxxx", s, w)
			if w%16 == 15 {
				pasteNoise.WriteByte('\n')
			} else {
				pasteNoise.WriteByte(' ')
			}
		}
		pasteNoise.WriteString("\n```")
		fmt.Fprintf(&stream, `{"format":"sula-bio/turn@1","client":"synth","conversation_id":"mem-%03d","turn_index":2,"role":"tool","ts":"2026-12-28T03:20:01Z","completeness":"complete","cwd":%q,"content_parts":[{"type":"text","text":%q}]}`+"\n",
			s, wsDir, pasteNoise.String())
	}

	rep, err := IngestStream(context.Background(), svc, &stream, HarvestOptions{
		UserHome:       homeDir,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{ledgerDir},
		ExtraWorkspace: []string{wsDir},
	})
	if err != nil || rep.TurnsAppended != 32 {
		t.Fatalf("IngestStream 32 turns: rep=%+v err=%v", rep, err)
	}
	stream.Reset()

	h, err := store.OpenHomeWithOptions(ledgerDir, store.OpenHomeOptions{
		ForWrite:      true,
		UserHome:      homeDir,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}

	// Force a fresh turn_index.bin rebuild from disk and check post-GC live heap.
	_ = os.Remove(filepath.Join(h.CachePath(), "turn_index.bin"))
	rebuilt, err := svc.EnsureTurnIndexFresh(context.Background(), h, cfg)
	if err != nil || !rebuilt {
		t.Fatalf("EnsureTurnIndexFresh rebuild: rebuilt=%t err=%v", rebuilt, err)
	}
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if ms.HeapAlloc > 64<<20 {
		t.Fatalf("post-build live HeapAlloc=%d MiB exceeds 64 MiB bound", ms.HeapAlloc>>20)
	}

	// Verify 601st owner token (past assistant/paste caps!) is 100% lossless in session search.
	page, err := svc.SessionSearchCached(h, cfg, bio.SessionSearchOptions{
		Query: "OwnerTailNeedle_15",
		Limit: 5,
	}, false)
	if err != nil {
		t.Fatalf("SearchSessionTurns: %v", err)
	}
	if len(page.Hits) == 0 || !strings.Contains(page.Hits[0].SessionID, "mem-015") {
		t.Fatalf("expected lossless owner token OwnerTailNeedle_15 in mem-015, got hits=%+v", page.Hits)
	}
}

