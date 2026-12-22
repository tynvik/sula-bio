package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestColdCLISingleCatalogLoad(t *testing.T) {
	// Reads global bio.EntryCatalogLoads and resets runtime caches — MUST NOT use t.Parallel().
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	userCfg := filepath.Join(base, "config")
	_ = os.MkdirAll(userHome, 0o700)
	_ = os.MkdirAll(userCfg, 0o700)

	projDir := filepath.Join(base, "proj")
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	_ = os.MkdirAll(projDir, 0o700)

	t.Setenv("HOME", userHome)
	t.Setenv("XDG_CONFIG_HOME", userCfg)
	t.Setenv("SULA_BIO_SYSTEM_ROOT", filepath.Join(base, "no-sys"))

	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent-blocklist")}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, bio.Config{
		EntityKind:  "project",
		DisplayName: "cold-cli-single-load",
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		rec, raw, err := bio.BuildEntryV4(bio.BuildEntryV4Input{
			EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("cold-%02d", i),
			Kind: "impression", TemporalLaw: "grain", Topic: "journal",
			Title: fmt.Sprintf("Cold grain %d", i), Body: "Body.",
			EventTime: bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
			SourceType: "told", Provenance: "told:human", Confidence: "reported",
		})
		if err != nil {
			t.Fatal(err)
		}
		full := filepath.Join(ledgerDir, filepath.FromSlash(rec.RelPath))
		_ = os.MkdirAll(filepath.Dir(full), 0o700)
		if err := os.WriteFile(full, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dueDate := time.Now().UTC().AddDate(0, 0, 1).Format("2006-01-02")
	recDue, rawDue, err := bio.BuildEntryV4(bio.BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "cold-due",
		Kind: "decision", TemporalLaw: "state", Topic: "operations", SubjectKey: "ops.check",
		Title: "Cold CLI due check", Body: "Verify.",
		EventTime: bio.EventTime{Time: "2026-02-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-01T00:00:00Z",
		ReviewAt: dueDate, SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	if err != nil {
		t.Fatal(err)
	}
	fullDue := filepath.Join(ledgerDir, filepath.FromSlash(recDue.RelPath))
	_ = os.MkdirAll(filepath.Dir(fullDue), 0o700)
	if err := os.WriteFile(fullDue, rawDue, 0o600); err != nil {
		t.Fatal(err)
	}

	origWD, _ := os.Getwd()
	if err := os.Chdir(projDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// 1. Cold catalog (no entry_catalog.bin yet): MUST do exactly 1 catalog load AND persist catalog!
	bio.ResetRuntimeCaches()
	beforeCold := bio.EntryCatalogLoads.Load()
	var stdout, stderr bytes.Buffer
	code := run([]string{"--here", "world", "--due-only", "--json"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("cold CLI world --due-only failed rc=%d stderr=%s", code, stderr.String())
	}
	coldLoads := bio.EntryCatalogLoads.Load() - beforeCold
	if coldLoads != 1 {
		t.Fatalf("cold CLI world --due-only (cold catalog) expected EntryCatalogLoads==1, got %d", coldLoads)
	}
	var snap bio.WorldSnapshot
	if err := json.Unmarshal(stdout.Bytes(), &snap); err != nil {
		t.Fatalf("unmarshal CLI JSON: %v\n%s", err, stdout.String())
	}
	if len(snap.DueReviews) != 1 || snap.DueReviews[0].ID != recDue.ID {
		t.Fatalf("unexpected DueReviews: %+v", snap.DueReviews)
	}
	// Verify H2 fixed: cold CLI persisted entry_catalog.bin so scan work wasn't discarded!
	hCheck, err := store.OpenHome(ledgerDir, false, userHome)
	if err != nil {
		t.Fatal(err)
	}
	catFile := filepath.Join(hCheck.CachePath(), bio.EntryCatalogFileName)
	hCheck.Close()
	if _, err := os.Stat(catFile); err != nil {
		t.Fatalf("expected cold CLI to persist entry_catalog.bin at %s: %v", catFile, err)
	}

	// 2. Warm catalog (cold process caches cleared): MUST ALSO do exactly 1 catalog load!
	bio.ResetRuntimeCaches()
	beforeWarm := bio.EntryCatalogLoads.Load()
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--here", "world", "--due-only", "--json"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("warm CLI world --due-only failed rc=%d stderr=%s", code, stderr.String())
	}
	warmLoads := bio.EntryCatalogLoads.Load() - beforeWarm
	if warmLoads != 1 {
		t.Fatalf("cold CLI world --due-only (warm catalog) expected EntryCatalogLoads==1, got %d", warmLoads)
	}
}
