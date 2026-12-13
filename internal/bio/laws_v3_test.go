package bio

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

func TestLawCAS50(t *testing.T) {
	base := t.TempDir()
	service := Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := service.InitializeV3(context.Background(), filepath.Join(base, "bio"), ConfigV3{DisplayName: "CAS"}, true)
	if err != nil {
		t.Fatal(err)
	}
	home, err := store.OpenHome(filepath.Join(base, "bio"), true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close()

	// Seed one law (add requires no CAS in Standard 1.0).
	added, err := service.ApplyLaw(context.Background(), home, cfg.EntityID, LawOp{
		Action: "add",
		Scope:  "security",
		Text:   "Keep original history",
		Why:    "Acceptance",
	})
	if err != nil {
		t.Fatal(err)
	}
	ledger0, err := ReadLawLedger(home, cfg)
	if err != nil {
		t.Fatal(err)
	}
	lawState := ledger0.Laws[added.ID]

	// 50 concurrent edits using the same per-law expect_rev: exactly 1 succeeds, 49 fail with E_EXPECT_REV.
	type result struct {
		receipt Receipt
		op      LawOp
		err     error
	}
	results := make(chan result, 50)
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			op := LawOp{
				Action:    "edit",
				LawID:     added.ID,
				ExpectRev: lawState.ExpectRev,
				OpID:      fmt.Sprintf("law-op-%03d", i),
				Scope:     "security",
				Text:      fmt.Sprintf("Keep original history rev %03d", i),
				Why:       "Acceptance",
			}
			var receipt Receipt
			var err error
			for attempt := 0; attempt < 5; attempt++ {
				ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
				receipt, err = service.ApplyLaw(ctx, home, cfg.EntityID, op)
				cancel()
				if err == nil || ErrorPayload(err).Code != ErrLocked {
					break
				}
				time.Sleep(time.Duration(20*(attempt+1)) * time.Millisecond)
			}
			results <- result{receipt, op, err}
		})
	}
	wg.Wait()
	close(results)
	success, conflicts := 0, 0
	for item := range results {
		if item.err == nil {
			success++
			continue
		}
		if ErrorPayload(item.err).Code != ErrExpectRev {
			t.Fatal(item.err)
		}
		conflicts++
	}
	if success != 1 || conflicts != 49 {
		t.Fatalf("success %d conflicts %d", success, conflicts)
	}
	ledger, err := ReadLawLedger(home, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(ledger.Rules) != 1 || ledger.Laws[added.ID].Status != "active" {
		t.Fatalf("unexpected law state after CAS race: %+v", ledger.Laws[added.ID])
	}
	// Derived views/laws.md is regenerated cleanly.
	if _, err := os.Stat(filepath.Join(home.Path(), "views", "laws.md")); err != nil {
		t.Fatalf("expected derived views/laws.md: %v", err)
	}
	t.Logf("%d edit publication, %d E_EXPECT_REV conflicts", success, conflicts)
}
