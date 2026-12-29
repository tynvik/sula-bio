package bio

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/tynvik/sula-bio/internal/store"
)

// TestLoadOreStateAndUpdateOreIncrementalConcurrentRaceFree verifies that
// concurrent LoadOreState + UpdateOreIncrementalFromDisk callers against the
// same ledger never share or mutate cached OreState maps/slices concurrently.
func TestLoadOreStateAndUpdateOreIncrementalConcurrentRaceFree(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	proj := filepath.Join(base, "proj")
	ledger := filepath.Join(proj, ".sula-bio")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := svc.InitializeV3WithOptions(ctx, ledger, ConfigV3{
		EntityKind:  "project",
		DisplayName: "ore-race-check",
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledger, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Seed initial session + ore.json so oreStateMem gets populated on cache hit.
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "sess-ore-race-1",
		Role:           "user",
		Content:        "Always keep go.mod zero dependency and remember to run race tests.",
		IdempotencyKey: "ore-race-t1",
		Channel:        "cli",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.UpdateOreIncrementalFromDisk(h, cfg, nil, LawLedger{}, true, 0); err != nil {
		t.Fatal(err)
	}
	// Prime oreStateMem cache.
	if _, ok := LoadOreState(h, cfg.EntityID); !ok {
		t.Fatalf("expected ore.json cached after initial update")
	}

	// Append a second session so concurrent callers both see pending new bytes on the same cached OreState.
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "sess-ore-race-2",
		Role:           "user",
		Content:        "Wrong, do not share mutable maps from oreStateMem across goroutines.",
		IdempotencyKey: "ore-race-t2",
		Channel:        "cli",
	}); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			localSvc := &Service{BlocklistPath: svc.BlocklistPath}
			for iter := 0; iter < 5; iter++ {
				lh, oErr := store.OpenHome(ledger, true, "")
				if oErr != nil {
					errCh <- fmt.Errorf("goroutine %d open: %w", id, oErr)
					return
				}
				_, _, uErr := localSvc.UpdateOreIncrementalFromDisk(lh, cfg, nil, LawLedger{}, id%2 == 0, 0)
				lh.Close()
				if uErr != nil {
					errCh <- fmt.Errorf("goroutine %d update: %w", id, uErr)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
