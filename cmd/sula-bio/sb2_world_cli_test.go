package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestCLIWorldMultiViewAndMutualExclusion(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	config := filepath.Join(base, "config")
	repo := filepath.Join(base, "repo")
	ledgerDir := filepath.Join(repo, ".sula-bio")
	_ = os.MkdirAll(home, 0o700)
	_ = os.MkdirAll(config, 0o700)
	_ = os.MkdirAll(repo, 0o700)

	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent-bl")}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, bio.Config{
		EntityKind:  "project",
		DisplayName: "cli-mv-test",
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, home)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", TemporalLaw: "state", Topic: "infra",
		SubjectKey: "progress.release", Title: "Release v1.2", Body: "Shipping.",
		ReviewAt: "2026-03-11", SourceType: "told:human", IdempotencyKey: "cli-mv-1",
	}); err != nil {
		t.Fatal(err)
	}
	_ = h.Close()

	// 1. Multi-view --view + --as-of succeeds and returns WorldMultiViewSnapshot JSON.
	code, out, errOut := runCLIInDir(t, repo, home, config, "--json", "world",
		"--as-of", "2026-03-10T00:00:00+05:30",
		"--view", "attention:due+contested,within=7",
		"--view", "progress:active,prefix=progress.",
	)
	if code != 0 {
		t.Fatalf("cli multi-view world failed: code=%d out=%q err=%q", code, out, errOut)
	}
	var snap bio.WorldMultiViewSnapshot
	if err := json.Unmarshal([]byte(out), &snap); err != nil {
		t.Fatalf("decode WorldMultiViewSnapshot: %v\n%s", err, out)
	}
	if snap.AsOf != "2026-03-10T00:00:00+05:30" || snap.FoldRev != bio.FoldRev || !snap.Coverage.Complete {
		t.Fatalf("unexpected CLI multi-view snapshot: %+v", snap)
	}
	if len(snap.Entities) != 1 || len(snap.Entities[0].Views) != 2 {
		t.Fatalf("expected 1 entity with 2 views, got %+v", snap.Entities)
	}
	if len(snap.Entities[0].Views[0].DueReviews) != 1 || len(snap.Entities[0].Views[1].Topics) != 1 {
		t.Fatalf("expected due & progress matches, got %+v", snap.Entities[0].Views)
	}

	// 2. Mixing --view with legacy --due-only or --topic MUST fail with E_INVALID_REQUEST.
	badCode, _, badErr := runCLIInDir(t, repo, home, config, "world", "--due-only", "--view", "att:due")
	if badCode == 0 || !strings.Contains(badErr, bio.ErrInvalidRequest) {
		t.Fatalf("expected --view + --due-only rejected with %s, got code=%d err=%q", bio.ErrInvalidRequest, badCode, badErr)
	}
	badCode2, _, badErr2 := runCLIInDir(t, repo, home, config, "world", "--topic", "infra", "--view", "att:due")
	if badCode2 == 0 || !strings.Contains(badErr2, bio.ErrInvalidRequest) {
		t.Fatalf("expected --view + --topic rejected with %s, got code=%d err=%q", bio.ErrInvalidRequest, badCode2, badErr2)
	}

	// 3. peer export-legacy works read-only.
	legCode, legOut, legErr := runCLIInDir(t, repo, home, config, "--json", "peer", "export-legacy")
	if legCode != 0 || !strings.Contains(legOut, `"exported":0`) {
		t.Fatalf("peer export-legacy failed: code=%d out=%q err=%q", legCode, legOut, legErr)
	}
}
