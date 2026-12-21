package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
)

func TestCLIV115FederatedWorldFlagsAndPagination(t *testing.T) {
	base := isolate(t)
	home := os.Getenv("HOME")
	config := os.Getenv("XDG_CONFIG_HOME")
	hubDir := filepath.Join(base, "hub")
	projA := filepath.Join(base, "proj-a")
	projB := filepath.Join(base, "proj-b")
	plainDir := filepath.Join(base, "plain-dir")
	for _, d := range []string{hubDir, projA, projB, plainDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Init hub, projA, projB.
	for _, tc := range []struct{ dir, name string }{
		{hubDir, "hub-cli"},
		{projA, "proj-a"},
		{projB, "proj-b"},
	} {
		if _, out, errOut := runCLIInDir(t, tc.dir, home, config, "--here", "init", "--name", tc.name, "--no-git"); errOut != "" && !strings.Contains(out, "initialized") {
			t.Fatalf("init %s: out=%q err=%q", tc.name, out, errOut)
		}
	}

	// Seed entries with subject_key + review_at (overdue).
	if code, _, errOut := runCLIInDir(t, hubDir, home, config, "--entity", "@here", "tell",
		"--source", "agent", "--kind", "fact", "--topic", "ops", "--subject-key", "state.alpha",
		"--title", "Hub alpha overdue", "--text", "Needs immediate check.", "--review-at", "2020-01-01",
		"--idempotency-key", "cli-v115-hub-1"); code != 0 {
		t.Fatalf("tell hub: %s", errOut)
	}
	if code, _, errOut := runCLIInDir(t, projA, home, config, "--entity", "@here", "tell",
		"--source", "agent", "--kind", "fact", "--topic", "ops", "--subject-key", "state.alpha.sub",
		"--title", "ProjA alpha overdue", "--text", "ProjA review item.", "--review-at", "2020-01-02",
		"--idempotency-key", "cli-v115-a-1"); code != 0 {
		t.Fatalf("tell projA: %s", errOut)
	}
	if code, _, errOut := runCLIInDir(t, projB, home, config, "--entity", "@here", "tell",
		"--source", "agent", "--kind", "fact", "--topic", "ops", "--subject-key", "state.beta",
		"--title", "ProjB beta item", "--text", "Should be filtered out by state.alpha prefix.", "--review-at", "2020-01-03",
		"--idempotency-key", "cli-v115-b-1"); code != 0 {
		t.Fatalf("tell projB: %s", errOut)
	}

	// 1. CLI multi-entity world --entity '*' with repeated --root (including @here dup & plain dir),
	//    --subject-prefix state.alpha, --due-within 0, --due-only, --json.
	code, out, errOut := runCLIInDir(t, hubDir, home, config,
		"--root", hubDir, "--root", projA, "--root", projB, "--root", plainDir,
		"--entity", "*", "--json", "world",
		"--subject-prefix", "state.alpha", "--due-within", "0", "--due-only")
	if code != 0 {
		t.Fatalf("cli world *: code=%d out=%q err=%q", code, out, errOut)
	}
	var multi bio.WorldMultiSnapshot
	if err := json.Unmarshal([]byte(out), &multi); err != nil {
		t.Fatalf("unmarshal multi world: %v\nout=%s", err, out)
	}
	if multi.ScannedEntities < 3 || multi.MatchedEntities != 2 || multi.ReturnedEntities != 2 || multi.DueTotal != 2 {
		t.Fatalf("unexpected multi stats: scanned=%d matched=%d returned=%d due=%d",
			multi.ScannedEntities, multi.MatchedEntities, multi.ReturnedEntities, multi.DueTotal)
	}

	// 2. CLI text output includes summary header and no errors.
	code, txtOut, errOut := runCLIInDir(t, hubDir, home, config,
		"--root", projA, "--root", projB,
		"--entity", "*", "world", "--subject-prefix", "state.alpha", "--due-before", "2025-12-31")
	if code != 0 || !strings.Contains(txtOut, "# World (*):") || !strings.Contains(txtOut, "ProjA alpha overdue") {
		t.Fatalf("cli text world failed: code=%d out=%q err=%q", code, txtOut, errOut)
	}

	// 3. Invalid --due-within -1 and --due-before bad-date -> exit 2 & E_INVALID_INPUT.
	code, _, errOut = runCLIInDir(t, hubDir, home, config, "--entity", "@here", "world", "--due-within", "-1")
	if code != 2 || !strings.Contains(errOut, bio.ErrInvalidInput) {
		t.Fatalf("expected exit 2 + E_INVALID_INPUT for --due-within -1, got code=%d err=%q", code, errOut)
	}
	code, _, errOut = runCLIInDir(t, hubDir, home, config, "--entity", "@here", "world", "--due-before", "not-a-date")
	if code != 2 || !strings.Contains(errOut, bio.ErrInvalidInput) {
		t.Fatalf("expected exit 2 + E_INVALID_INPUT for --due-before not-a-date, got code=%d err=%q", code, errOut)
	}

	// 4. Small --budget triggers truncated=true + next_cursor, and --cursor retrieves remaining entity.
	code, page1Raw, errOut := runCLIInDir(t, hubDir, home, config,
		"--root", projA, "--entity", "*", "--json", "world",
		"--subject-prefix", "state.alpha", "--budget", "900")
	if code != 0 {
		t.Fatalf("cli paged world page1: code=%d err=%q", code, errOut)
	}
	var p1 bio.WorldMultiSnapshot
	if err := json.Unmarshal([]byte(page1Raw), &p1); err != nil {
		t.Fatal(err)
	}
	if !p1.Truncated || !p1.Incomplete || p1.NextCursor == "" || p1.ReturnedEntities != 1 {
		t.Fatalf("expected truncated page1 with next_cursor: %+v", p1)
	}
	code, page2Raw, errOut := runCLIInDir(t, hubDir, home, config,
		"--root", projA, "--entity", "*", "--json", "world",
		"--subject-prefix", "state.alpha", "--budget", "900", "--cursor", p1.NextCursor)
	if code != 0 {
		t.Fatalf("cli paged world page2: code=%d err=%q", code, errOut)
	}
	var p2 bio.WorldMultiSnapshot
	if err := json.Unmarshal([]byte(page2Raw), &p2); err != nil {
		t.Fatal(err)
	}
	if p2.Truncated || p2.ReturnedEntities != 1 || p2.Entities[0].EntityID == p1.Entities[0].EntityID {
		t.Fatalf("unexpected page2: %+v", p2)
	}
}
