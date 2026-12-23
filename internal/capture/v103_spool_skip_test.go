package capture

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/redact"
)

// TestV103HarvestDueSkipsHistoricalUnattributedSpool verifies the supplemental
// hot-path optimization:
//  1. After initial evaluation watermarks spool_index.json, subsequent incremental
//     `Harvest(DueOnly: true)` skips ALL historical unattributed spool records
//     (RecordsEvaluated == 0, O(new turns)).
//  2. Appending 1 new pending turn evaluates ONLY that 1 record (RecordsEvaluated == 1).
//  3. When a previously unattributed directory gains a .sula-bio ledger, `Harvest(DueOnly: true)`
//     detects the topology change and projects historical turns cleanly.
//  4. Explicit `Reattribute` always re-evaluates all unattributed records cleanly.
func TestV103HarvestDueSkipsHistoricalUnattributedSpool(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	hostCfg := filepath.Join(userHome, ".config", "sula-bio")
	hostData := filepath.Join(userHome, ".local", "share", "sula-bio")
	orphanDirA := filepath.Join(base, "orphan-a")
	orphanDirB := filepath.Join(base, "orphan-b")
	for _, d := range []string{userHome, hostCfg, hostData, orphanDirA, orphanDirB} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Date(2026, 12, 12, 13, 0, 0, 0, time.UTC)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	sp, err := ResolveSpoolPaths(hostData, userHome)
	if err != nil {
		t.Fatal(err)
	}

	// Seed 250 historical unattributed spool turns across orphanDirA and orphanDirB.
	const seedCount = 250
	seedTurns := make([]TurnV1, 0, seedCount)
	for i := 0; i < seedCount; i++ {
		dir := orphanDirA
		if i < 5 {
			dir = orphanDirB
		}
		seedTurns = append(seedTurns, TurnV1{
			Format:         TurnV1Format,
			Client:         "claude-code",
			ConversationID: fmt.Sprintf("hist-sess-%03d", i/5),
			TurnIndex:      i % 5,
			Role:           "user",
			CWD:            dir,
			Completeness:   "complete",
			ContentParts:   []ContentPart{{Type: "text", Text: fmt.Sprintf("Historical orphan turn %d", i)}},
			TS:             now.Add(-time.Duration(seedCount-i) * time.Minute).Format(time.RFC3339),
			IdempotencyKey: fmt.Sprintf("hist-key-%04d", i),
		})
	}
	if _, _, _, err := EnqueueTurns(sp, seedTurns, "tier-c", "claude-code", "", redact.Policy{}, now, false); err != nil {
		t.Fatalf("seed spool turns: %v", err)
	}

	opts := HarvestOptions{
		UserHome:      userHome,
		UserConfig:    filepath.Join(userHome, ".config"),
		HostConfigDir: hostCfg,
		HostDataDir:   hostData,
		Source:        "all",
		DueOnly:       true,
		Now:           func() time.Time { return now },
	}

	// Pass 1: Initial Harvest(DueOnly: true) evaluates all 250 pending turns -> marks them unattributed & watermarks spool_index.json.
	rep1, err := Harvest(ctx, svc, opts)
	if err != nil {
		t.Fatalf("harvest pass 1: %v", err)
	}
	if rep1.Attribution.RecordsEvaluated != seedCount {
		t.Fatalf("pass 1: RecordsEvaluated=%d want %d", rep1.Attribution.RecordsEvaluated, seedCount)
	}
	if rep1.Attribution.Unattributed != seedCount {
		t.Fatalf("pass 1: Unattributed=%d want %d", rep1.Attribution.Unattributed, seedCount)
	}
	if _, err := os.Stat(spoolIndexPath(sp)); err != nil {
		t.Fatalf("expected spool_index.json to exist after pass 1: %v", err)
	}

	// Pass 2: Immediate second Harvest(DueOnly: true) MUST skip ALL 250 historical unattributed records (O(0)).
	rep2, err := Harvest(ctx, svc, opts)
	if err != nil {
		t.Fatalf("harvest pass 2: %v", err)
	}
	if rep2.Attribution.RecordsEvaluated != 0 {
		t.Fatalf("pass 2: expected 0 historical unattributed records re-evaluated, got %d", rep2.Attribution.RecordsEvaluated)
	}
	if rep2.Attribution.Unattributed != seedCount {
		t.Fatalf("pass 2: Unattributed=%d want %d", rep2.Attribution.Unattributed, seedCount)
	}

	// Pass 3: Add 1 new pending turn in orphanDirA -> Harvest(DueOnly: true) MUST evaluate ONLY that 1 record!
	newTurn := TurnV1{
		Format:         TurnV1Format,
		Client:         "claude-code",
		ConversationID: "fresh-sess-1",
		TurnIndex:      0,
		Role:           "user",
		CWD:            orphanDirA,
		Completeness:   "complete",
		ContentParts:   []ContentPart{{Type: "text", Text: "Single fresh orphan turn."}},
		TS:             now.Add(1 * time.Minute).Format(time.RFC3339),
		IdempotencyKey: "fresh-key-0001",
	}
	if _, _, _, err := EnqueueTurns(sp, []TurnV1{newTurn}, "tier-c", "claude-code", "", redact.Policy{}, now.Add(1*time.Minute), false); err != nil {
		t.Fatalf("append fresh turn: %v", err)
	}
	rep3, err := Harvest(ctx, svc, opts)
	if err != nil {
		t.Fatalf("harvest pass 3: %v", err)
	}
	if rep3.Attribution.RecordsEvaluated != 1 {
		t.Fatalf("pass 3: expected only 1 newly pending turn evaluated, got %d", rep3.Attribution.RecordsEvaluated)
	}
	if rep3.Attribution.Unattributed != seedCount+1 {
		t.Fatalf("pass 3: Unattributed=%d want %d", rep3.Attribution.Unattributed, seedCount+1)
	}

	// Pass 4: Initialize a .sula-bio ledger in orphanDirB and expose it to entity discovery
	// -> Harvest(DueOnly: true) MUST detect topology fingerprint change & project the 5 orphanDirB turns!
	orphanBLedger := filepath.Join(orphanDirB, ".sula-bio")
	if _, err := svc.InitializeV3(ctx, orphanBLedger, bio.ConfigV3{
		DisplayName: "newly-tracked-b",
		EntityKind:  "project",
		AttachedTo:  bio.Attachment{Type: "path", Path: ".."},
		Policy:      bio.DefaultPolicy(),
	}, true); err != nil {
		t.Fatalf("init orphanDirB ledger: %v", err)
	}
	opts.ExtraLedgers = []string{orphanBLedger}
	rep4, err := Harvest(ctx, svc, opts)
	if err != nil {
		t.Fatalf("harvest pass 4: %v", err)
	}
	if rep4.Attribution.ProjectedTurns != 5 {
		t.Fatalf("pass 4: expected 5 newly-tracked turns projected after directory gained ledger, got %d", rep4.Attribution.ProjectedTurns)
	}

	// Pass 5: After projecting those 5 turns, next Harvest(DueOnly: true) is back to O(0)!
	rep5, err := Harvest(ctx, svc, opts)
	if err != nil {
		t.Fatalf("harvest pass 5: %v", err)
	}
	if rep5.Attribution.RecordsEvaluated != 0 {
		t.Fatalf("pass 5: expected 0 re-evaluated after re-watermark, got %d", rep5.Attribution.RecordsEvaluated)
	}

	// Pass 6: Explicit Reattribute MUST still evaluate all remaining unattributed turns.
	cat := DiscoverEntities(DiscoverOptions{
		UserHome:      userHome,
		UserConfig:    filepath.Join(userHome, ".config"),
		HostConfigDir: hostCfg,
		HostDataDir:   hostData,
	})
	reRep, err := Reattribute(ctx, svc, sp, cat, now.Add(2*time.Minute), false)
	if err != nil {
		t.Fatalf("reattribute: %v", err)
	}
	if reRep.TurnsEvaluated < seedCount-5 {
		t.Fatalf("explicit Reattribute evaluated only %d turns, want >= %d", reRep.TurnsEvaluated, seedCount-5)
	}
}
