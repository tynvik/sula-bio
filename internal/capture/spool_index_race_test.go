package capture

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

func setupIsolatedSpoolRaceEnv(t *testing.T, now time.Time) (SpoolPaths, *bio.Service, *EntityCatalog, CandidateEntity, HarvestOptions) {
	t.Helper()
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "config")
	dataDir := filepath.Join(base, "data")
	projDir := filepath.Join(base, "proj")
	for _, d := range []string{userHome, cfgDir, dataDir, projDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	svc := &bio.Service{
		BlocklistPath: filepath.Join(base, "absent-bl"),
		Clock:         func() time.Time { return now },
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, bio.ConfigV3{
		DisplayName: "spool-race-proj",
		EntityKind:  "project",
		AttachedTo:  bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	h.Close()

	sp, err := ResolveSpoolPaths(dataDir, userHome)
	if err != nil {
		t.Fatal(err)
	}
	cat := DiscoverEntities(DiscoverOptions{
		UserHome:      userHome,
		UserConfig:    cfgDir,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{ledgerDir},
	})
	target, ok := cat.ByID[cfg.EntityID]
	if !ok || !target.Writable {
		t.Fatalf("expected writable target entity %s in catalog", cfg.EntityID)
	}
	hOpts := HarvestOptions{
		UserHome:      userHome,
		UserConfig:    cfgDir,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{ledgerDir},
		Now:           func() time.Time { return now },
	}
	return sp, svc, cat, target, hOpts
}

// TestSpoolIndexStaleHandleDoesNotClobberAssignOrDismiss proves deterministically
// that an in-flight harvest holding an older spoolIndex snapshot cannot overwrite
// concurrent `spool assign` or `spool dismiss` transitions back to unresolved.
func TestSpoolIndexStaleHandleDoesNotClobberAssignOrDismiss(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	sp, svc, cat, target, _ := setupIsolatedSpoolRaceEnv(t, now)
	ctx := context.Background()

	// Enqueue 3 unowned-git turns (so they appear in BuildSpoolTriage until assigned/dismissed).
	unmappedDir := filepath.Join(t.TempDir(), "unmapped-scratch")
	_ = os.MkdirAll(filepath.Join(unmappedDir, ".git"), 0o700)
	_ = os.WriteFile(filepath.Join(unmappedDir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
	var turns []TurnV1
	for i := 1; i <= 3; i++ {
		turns = append(turns, TurnV1{
			Format:         TurnV1Format,
			Client:         "codex",
			ConversationID: "conv-stale-race",
			TurnIndex:      i,
			Role:           "user",
			TS:             now.Add(time.Duration(i) * time.Second).Format(time.RFC3339),
			Completeness:   "complete",
			CWD:            unmappedDir,
			ContentParts:   []ContentPart{{Type: "text", Text: fmt.Sprintf("Unmapped turn #%d", i)}},
		})
	}
	added, _, _, err := EnqueueTurnsWithHome(sp, turns, "tier-c", "codex", "src.jsonl", cat.opts.UserHome, redact.Policy{}, now, false)
	if err != nil || len(added) != 3 {
		t.Fatalf("EnqueueTurnsWithHome: added=%d err=%v", len(added), err)
	}
	// Mark all 3 unresolved via initial attribution pass.
	if _, err := AttributeSpool(ctx, svc, sp, cat, now, false); err != nil {
		t.Fatal(err)
	}

	// Simulate an in-flight background harvest loading spool_index.json BEFORE assign/dismiss.
	staleHarvestIdx, err := loadOrBuildSpoolIndex(sp, false)
	if err != nil {
		t.Fatal(err)
	}
	if staleHarvestIdx.Entries[added[0].SpoolRef].Status == SpoolStatusProjected {
		t.Fatalf("expected initial status != projected")
	}

	// Concurrent operator runs `spool assign` on turn 1 and `spool dismiss` on turn 2.
	assignRes, err := AssignSpoolTarget(ctx, svc, sp, cat, added[0].SpoolRef, target, now.Add(time.Minute), false)
	if err != nil || assignRes.Projected != 1 {
		t.Fatalf("AssignSpoolTarget failed: %+v err=%v", assignRes, err)
	}
	dismissRes, err := DismissSpoolTargets(sp, cat, []string{added[1].SpoolRef}, now.Add(time.Minute))
	if err != nil || dismissRes.Dismissed != 1 {
		t.Fatalf("DismissSpoolTargets failed: %+v err=%v", dismissRes, err)
	}

	// Even if background harvest tries a non-regressing status write on turn 1 AND saves staleHarvestIdx:
	staleCopy := added[0]
	staleCopy.Status = SpoolStatusUnresolved
	adopted, err := saveSpoolRecordNonRegressing(sp, &staleCopy)
	if err != nil {
		t.Fatal(err)
	}
	if !adopted || staleCopy.Status != SpoolStatusProjected {
		t.Fatalf("expected saveSpoolRecordNonRegressing to adopt projected status, got adopted=%v status=%s", adopted, staleCopy.Status)
	}
	// Mutate turn 3 on staleHarvestIdx and call saveSpoolIndex.
	t3 := added[2]
	t3.Status = SpoolStatusUnresolved
	staleHarvestIdx.putRecord(t3)
	if err := saveSpoolIndex(sp, staleHarvestIdx); err != nil {
		t.Fatal(err)
	}

	// Triage MUST ONLY contain turn 3 (never re-surfacing assigned turn 1 or dismissed turn 2!).
	triage, err := BuildSpoolTriage(sp, cat, "", "", now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	triageTurns := 0
	for _, cl := range triage.Clusters {
		triageTurns += cl.TurnCount
		for _, sampleRef := range cl.SpoolRefs {
			if sampleRef == added[0].SpoolRef || sampleRef == added[1].SpoolRef {
				t.Fatalf("assigned/dismissed ref %s reappeared in triage cluster %+v", sampleRef, cl)
			}
		}
	}
	if triageTurns != 1 {
		t.Fatalf("expected exactly 1 undecided turn remaining in triage, got %d (clusters=%+v)", triageTurns, triage.Clusters)
	}
	st, err := ComputeSpoolStatus(sp, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if st.Projected.Count != 1 || st.Ownerless.Count != 1 || (st.Unowned.Count+st.Unresolved.Count) != 1 {
		t.Fatalf("unexpected spool status counts after stale harvest save: %+v", st)
	}
}

// TestSpoolIndexConcurrentHarvestAndAssignRace runs background Harvest loops,
// AssignSpoolTarget, DismissSpoolTargets, and EnqueueTurnsWithHome concurrently
// under -race and verifies zero assigned/dismissed turns ever regress in triage.
func TestSpoolIndexConcurrentHarvestAndAssignRace(t *testing.T) {
	now := time.Date(2026, 12, 28, 11, 0, 0, 0, time.UTC)
	sp, svc, cat, target, hOpts := setupIsolatedSpoolRaceEnv(t, now)
	ctx := context.Background()

	unmappedDir := filepath.Join(t.TempDir(), "unmapped-concurrent")
	_ = os.MkdirAll(filepath.Join(unmappedDir, ".git"), 0o700)
	_ = os.WriteFile(filepath.Join(unmappedDir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)

	const initialCount = 24
	initTurns := make([]TurnV1, 0, initialCount)
	for i := 1; i <= initialCount; i++ {
		initTurns = append(initTurns, TurnV1{
			Format:         TurnV1Format,
			Client:         "claude",
			ConversationID: fmt.Sprintf("race-conv-%02d", i),
			TurnIndex:      1,
			Role:           "user",
			TS:             now.Add(time.Duration(i) * time.Second).Format(time.RFC3339),
			Completeness:   "complete",
			CWD:            unmappedDir,
			ContentParts:   []ContentPart{{Type: "text", Text: fmt.Sprintf("Concurrent triage turn #%d", i)}},
		})
	}
	added, _, _, err := EnqueueTurnsWithHome(sp, initTurns, "tier-c", "claude", "init.jsonl", cat.opts.UserHome, redact.Policy{}, now, false)
	if err != nil || len(added) != initialCount {
		t.Fatalf("initial enqueue failed: len=%d err=%v", len(added), err)
	}

	assignRefs := make([]string, 0, 16)
	dismissRefs := make([]string, 0, 6)
	keepUnresolvedRefs := make([]string, 0, 2)
	for i, rec := range added {
		switch {
		case i < 16:
			assignRefs = append(assignRefs, rec.SpoolRef)
		case i < 22:
			dismissRefs = append(dismissRefs, rec.SpoolRef)
		default:
			keepUnresolvedRefs = append(keepUnresolvedRefs, rec.SpoolRef)
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 32)

	// Worker 1: Repeated Harvest passes (mix of full and DueOnly).
	wg.Add(1)
	go func() {
		defer wg.Done()
		localSvc := &bio.Service{
			BlocklistPath: svc.BlocklistPath,
			Clock:         svc.Clock,
		}
		for iter := 0; iter < 6; iter++ {
			opts := hOpts
			opts.Source = "nonexistent-adapter"
			opts.DueOnly = iter%2 == 1
			if _, hErr := Harvest(ctx, localSvc, opts); hErr != nil {
				errCh <- fmt.Errorf("harvest iter %d: %w", iter, hErr)
				return
			}
		}
	}()

	// Worker 2: Concurrent `spool assign` on 16 records.
	wg.Add(1)
	go func() {
		defer wg.Done()
		localSvc := &bio.Service{
			BlocklistPath: svc.BlocklistPath,
			Clock:         svc.Clock,
		}
		for _, ref := range assignRefs {
			if _, aErr := AssignSpoolTarget(ctx, localSvc, sp, cat, ref, target, now.Add(time.Minute), false); aErr != nil {
				errCh <- fmt.Errorf("assign %s: %w", ref, aErr)
				return
			}
		}
	}()

	// Worker 3: Concurrent `spool dismiss` on 6 records.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for _, ref := range dismissRefs {
			if _, dErr := DismissSpoolTargets(sp, cat, []string{ref}, now.Add(time.Minute)); dErr != nil {
				errCh <- fmt.Errorf("dismiss %s: %w", ref, dErr)
				return
			}
		}
	}()

	// Worker 4: Concurrent live turn enqueueing.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for k := 1; k <= 6; k++ {
			t1 := TurnV1{
				Format:         TurnV1Format,
				Client:         "codex",
				ConversationID: fmt.Sprintf("live-enq-%02d", k),
				TurnIndex:      1,
				Role:           "user",
				TS:             now.Add(time.Duration(100+k) * time.Second).Format(time.RFC3339),
				Completeness:   "complete",
				CWD:            target.EntityRoot,
				ContentParts:   []ContentPart{{Type: "text", Text: fmt.Sprintf("Live project turn #%d", k)}},
			}
			if _, _, _, eErr := EnqueueTurnsWithHome(sp, []TurnV1{t1}, "tier-b", "codex", "hook.jsonl", cat.opts.UserHome, redact.Policy{}, now, false); eErr != nil {
				errCh <- fmt.Errorf("enqueue %d: %w", k, eErr)
				return
			}
		}
	}()

	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	// Run one final incremental harvest --due to settle any newly enqueued live turns.
	finalOpts := hOpts
	finalOpts.Source = "nonexistent-adapter"
	finalOpts.DueOnly = true
	if _, err := Harvest(ctx, svc, finalOpts); err != nil {
		t.Fatalf("final harvest --due: %v", err)
	}

	// Verify spool_index.json matches disk truth 100%:
	// - All 16 assigned refs are SpoolStatusProjected;
	// - All 6 dismissed refs are SpoolStatusOwnerless;
	// - All 6 live project turns projected cleanly (not dropped by stale LastEpoch!);
	// - Triage contains ONLY the 2 keepUnresolvedRefs (0 assigned/dismissed regressions!).
	idx, err := loadOrBuildSpoolIndex(sp, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range assignRefs {
		if got := idx.Entries[ref].Status; got != SpoolStatusProjected {
			t.Fatalf("assigned ref %s regressed in spool_index.json: status=%q, want %q", ref, got, SpoolStatusProjected)
		}
	}
	for _, ref := range dismissRefs {
		if got := idx.Entries[ref].Status; got != SpoolStatusOwnerless {
			t.Fatalf("dismissed ref %s regressed in spool_index.json: status=%q, want %q", ref, got, SpoolStatusOwnerless)
		}
	}
	triage, err := BuildSpoolTriage(sp, cat, "", "", now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	triageTotal := 0
	for _, cl := range triage.Clusters {
		triageTotal += cl.TurnCount
	}
	if triageTotal != len(keepUnresolvedRefs) {
		t.Fatalf("expected exactly %d unresolved turns in triage, got %d (clusters=%+v)",
			len(keepUnresolvedRefs), triageTotal, triage.Clusters)
	}
	st, err := ComputeSpoolStatus(sp, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if st.Projected.Count != 16+6 || st.Ownerless.Count != 6 || st.Unowned.Count != 2 {
		t.Fatalf("unexpected final spool counts (want projected=22 ownerless=6 unowned=2): %+v", st)
	}
}
