package capture

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
)

// runNearHarvestParity asserts that one cross-tenant turn stays invisible in both
// near-fields, exactly as Harvest refuses to project it, when both ledgers are
// known only through registry.json.
func runNearHarvestParity(t *testing.T, name string, build func(t *testing.T, base string, svc *bio.Service) (aEID, aL, gEID, gL, aRoot, gRoot, cwd string, touched []string)) {
	t.Run(name, func(t *testing.T) {
		ctx := context.Background()
		now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
		svc := &bio.Service{Clock: func() time.Time { return now }}
		base := t.TempDir()
		home, cfg, data := filepath.Join(base, "home"), filepath.Join(base, "config"), filepath.Join(base, "data")
		for _, d := range []string{home, cfg, data} {
			os.MkdirAll(d, 0o700)
		}
		aEID, aL, gEID, gL, aRoot, gRoot, cwd, touched := build(t, base, svc)
		regs := map[string]route.Registration{"acme": {EntityID: aEID, Path: aL}, "globex": {EntityID: gEID, Path: gL}}
		raw, _ := json.Marshal(regs)
		os.WriteFile(filepath.Join(cfg, "registry.json"), raw, 0o600)
		writeClaudeTranscript(t, filepath.Join(home, ".claude", "projects", "p", "s1.jsonl"), now.Add(-3*time.Minute), []map[string]any{{
			"type": "user", "sessionId": "s1", "uuid": "u1", "timestamp": now.Add(-3 * time.Minute).Format(time.RFC3339),
			"cwd": cwd, "paths_touched": touched, "title": "Secret Title",
			"message": map[string]any{"role": "user", "content": "Compare ACME_KEY with GLOBEX_PRICE"},
		}})
		for _, e := range [][3]string{{"acme", aEID, aL}, {"globex", gEID, gL}} {
			root := aRoot
			if e[0] == "globex" {
				root = gRoot
			}
			s := ProbeNearFieldReadOnly(ctx, NearProbeOptions{EntityID: e[1], EntityRoot: root, LedgerDir: e[2], UserHome: home, HostConfigDir: cfg, HostDataDir: data, Now: now})
			if len(s.Sessions) != 0 {
				t.Errorf("LEAK to %s: %q", e[0], s.Sessions[0].LastHumanQuote)
			}
		}
		rep, err := Harvest(ctx, svc, HarvestOptions{UserHome: home, HostConfigDir: cfg, HostDataDir: data, Source: "claude-jsonl", Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		if rep.TurnsAppended != 0 || rep.Attribution.TenantConflicts != 1 {
			t.Fatalf("harvest appended=%d conflicts=%d, want 0/1", rep.TurnsAppended, rep.Attribution.TenantConflicts)
		}
	})
}

func initCommittedRepo(t *testing.T, dir string) {
	os.MkdirAll(dir, 0o700)
	runGitHelper(t, dir, "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(dir, "README.md"), []byte("x\n"), 0o600)
	runGitHelper(t, dir, "add", "README.md")
	runGitHelper(t, dir, "commit", "-q", "-m", "i")
}

// A ledger may live in a sibling worktree or a repo subdirectory, so its root is
// not a path prefix of the turn's cwd and only the git common dir links them.
func TestV13NearProbeLazyRegistryMatchesSharedGitCommonDir(t *testing.T) {
	runNearHarvestParity(t, "main_repo_ledger_control", func(t *testing.T, base string, svc *bio.Service) (string, string, string, string, string, string, string, []string) {
		r := filepath.Join(base, "repo")
		initCommittedRepo(t, r)
		wt := filepath.Join(base, "wtB")
		runGitHelper(t, r, "worktree", "add", "-q", "-b", "b", wt)
		g := filepath.Join(base, "globex")
		aE, aL := initTestEntity(t, svc, r, "acme", "acme", false)
		gE, gL := initTestEntity(t, svc, g, "globex", "globex", true)
		return aE, aL, gE, gL, r, g, wt, []string{filepath.Join(g, "p.md")}
	})
	runNearHarvestParity(t, "ledger_in_sibling_worktree", func(t *testing.T, base string, svc *bio.Service) (string, string, string, string, string, string, string, []string) {
		r := filepath.Join(base, "repo")
		initCommittedRepo(t, r)
		wa, wb := filepath.Join(base, "wtA"), filepath.Join(base, "wtB")
		runGitHelper(t, r, "worktree", "add", "-q", "-b", "a", wa)
		runGitHelper(t, r, "worktree", "add", "-q", "-b", "b", wb)
		g := filepath.Join(base, "globex")
		aE, aL := initTestEntity(t, svc, wa, "acme", "acme", false)
		gE, gL := initTestEntity(t, svc, g, "globex", "globex", true)
		return aE, aL, gE, gL, wa, g, wb, []string{filepath.Join(g, "p.md")}
	})
	runNearHarvestParity(t, "ledger_in_repo_subdir", func(t *testing.T, base string, svc *bio.Service) (string, string, string, string, string, string, string, []string) {
		r := filepath.Join(base, "repo")
		initCommittedRepo(t, r)
		wb := filepath.Join(base, "wtB")
		runGitHelper(t, r, "worktree", "add", "-q", "-b", "b", wb)
		g := filepath.Join(base, "globex")
		sub := filepath.Join(r, "packages", "acme")
		aE, aL := initTestEntity(t, svc, sub, "acme", "acme", false)
		gE, gL := initTestEntity(t, svc, g, "globex", "globex", true)
		return aE, aL, gE, gL, sub, g, wb, []string{filepath.Join(g, "p.md")}
	})
}

// Project directories under "**" are user-named, so harvest must find
// conversations even when a project is called "tasks" or "media".
func TestV13DiscoveryKeepsProjectsNamedLikeBulkDirs(t *testing.T) {
	loaded, err := LoadAdapters(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	names := []string{"tasks", "media", "knowledge", "vendor", "browser", "plugins", "cache", "artifacts", "extensions"}
	want := map[string][]string{}
	for _, n := range names {
		for adapter, rel := range map[string]string{
			"claude-jsonl": ".claude/projects/" + n + "/s1.jsonl",
			"codex-jsonl":  ".codex/sessions/" + n + "/rollout-1.jsonl",
			"gemini-json":  ".gemini/tmp/" + n + "/chats/session-1.json",
		} {
			f := filepath.Join(home, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			want[adapter] = append(want[adapter], f)
		}
	}
	checked := 0
	for _, d := range loaded.Descriptors {
		if len(want[d.Name]) == 0 {
			continue
		}
		checked++
		got := DiscoverAdapterFiles(d, home)
		for _, f := range want[d.Name] {
			if !slices.Contains(got, f) {
				t.Errorf("%s skipped %s", d.Name, f)
			}
		}
	}
	if checked != len(want) {
		t.Fatalf("checked %d adapters, want %d", checked, len(want))
	}
}
