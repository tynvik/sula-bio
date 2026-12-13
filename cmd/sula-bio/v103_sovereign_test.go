package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/observe"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/safeexec"
)

func runGitCLI(t *testing.T, dir string, args ...string) {
	t.Helper()
	gitPath, err := safeexec.LookPath("git")
	if err != nil {
		t.Skip("git unavailable")
	}
	devnull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	defer devnull.Close()
	env := append(os.Environ(),
		"GIT_AUTHOR_NAME=tester", "GIT_AUTHOR_EMAIL=tester@example.invalid",
		"GIT_COMMITTER_NAME=tester", "GIT_COMMITTER_EMAIL=tester@example.invalid",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
	)
	p, err := os.StartProcess(gitPath, append([]string{"git"}, args...), &os.ProcAttr{
		Dir: dir, Env: env, Files: []*os.File{devnull, devnull, devnull},
	})
	if err != nil {
		t.Fatalf("start git %v: %v", args, err)
	}
	st, err := p.Wait()
	if err != nil || !st.Success() {
		t.Fatalf("git %v failed: st=%v err=%v", args, st, err)
	}
}

// TestV103CLIHideUnhideAndCrossDirSecurityMatrix verifies CLI hide/unhide,
// self-sovereign visibility, external blocking (path, --home, alias, @id, *),
// sibling Git worktree inheritance, and on-demand cross-directory read-only queries.
func TestV103CLIHideUnhideAndCrossDirSecurityMatrix(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	config := filepath.Join(home, "Library", "Application Support")
	if err := os.MkdirAll(config, 0o700); err != nil {
		t.Fatal(err)
	}
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}

	// Create visible projA, visible projB, and Git-backed vault + sibling worktree.
	projA := filepath.Join(base, "proj-a")
	projB := filepath.Join(base, "proj-b")
	vaultRepo := filepath.Join(base, "vault-repo")
	vaultSub := filepath.Join(vaultRepo, "sub", "deep")
	outsideDir := filepath.Join(base, "outside-tmp")
	for _, d := range []string{projA, projB, vaultRepo, vaultSub, outsideDir} {
		_ = os.MkdirAll(d, 0o700)
	}

	_ = initTestLedger(t, svc, filepath.Join(projA, ".sula-bio"), "cli-alpha", true)
	cfgB := initTestLedger(t, svc, filepath.Join(projB, ".sula-bio"), "cli-beta", true)
	_ = seedLedgerEntry(t, svc, filepath.Join(projB, ".sula-bio"), cfgB.EntityID, "BetaSpec", "Cross-dir readable spec.", "cli-b-1")

	runGitCLI(t, vaultRepo, "init", "-b", "main")
	cfgVault := initTestLedger(t, svc, filepath.Join(vaultRepo, ".sula-bio"), "cli-vault", true)
	_ = seedLedgerEntry(t, svc, filepath.Join(vaultRepo, ".sula-bio"), cfgVault.EntityID, "HiddenSecret777", "Must stay hidden outside.", "cli-v-1")
	runGitCLI(t, vaultRepo, "add", ".sula-bio")
	runGitCLI(t, vaultRepo, "commit", "-m", "init vault")
	vaultWT := filepath.Join(base, "vault-wt")
	runGitCLI(t, vaultRepo, "worktree", "add", "-b", "wt-branch", vaultWT)

	// Register vault in registry to test alias & @id:<eid> blocking from outside.
	regDir := filepath.Join(config, "sula-bio")
	_ = os.MkdirAll(regDir, 0o700)
	regMap := map[string]route.Registration{
		"v-alias": {Path: filepath.Join(vaultRepo, ".sula-bio"), EntityID: cfgVault.EntityID},
	}
	regRaw, _ := json.MarshalIndent(regMap, "", "  ")
	if err := os.WriteFile(filepath.Join(regDir, "registry.json"), regRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. On-demand cross-dir read-only from projA -> projB without prior registration.
	projBHashBefore := dirTreeHash(t, projB)
	code, out, errOut := runCLIInDir(t, projA, home, config, "--entity", projB, "describe")
	if code != 0 || !strings.Contains(out, "cli-beta") {
		t.Fatalf("cross-dir CLI describe failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runCLIInDir(t, projA, home, config, "--entity", "path:"+projB, "recall", "--query", "BetaSpec")
	if code != 0 || !strings.Contains(out, "BetaSpec") {
		t.Fatalf("cross-dir CLI recall failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if dirTreeHash(t, projB) != projBHashBefore {
		t.Fatalf("cross-dir CLI read mutated projB!")
	}
	// Cross-dir write MUST be hard-blocked with exit code 2 / E_READONLY_CROSS_ENTITY.
	code, _, errOut = runCLIInDir(t, projA, home, config, "--entity", projB, "tell", "--kind", "fact", "--title", "bad", "--text", "nope", "--idempotency-key", "cb-w-1")
	if code != 2 || !strings.Contains(errOut, bio.ErrReadOnlyCrossEntity) {
		t.Fatalf("cross-dir CLI tell should fail with code=2/%s, got code=%d err=%q", bio.ErrReadOnlyCrossEntity, code, errOut)
	}

	// 2. Hide vault from inside vaultRepo (with --json), verify idempotency & bio.json immutability.
	bioBefore, _ := os.ReadFile(filepath.Join(vaultRepo, ".sula-bio", "bio.json"))
	code, out, errOut = runCLIInDir(t, vaultRepo, home, config, "hide", "--json")
	if code != 0 {
		t.Fatalf("sula-bio hide --json failed: code=%d err=%q", code, errOut)
	}
	var hidePayload map[string]any
	if err := json.Unmarshal([]byte(out), &hidePayload); err != nil {
		t.Fatalf("unmarshal hide json: %v (%s)", err, out)
	}
	if hidePayload["hidden"] != true || hidePayload["changed"] != true {
		t.Fatalf("unexpected hide payload: %+v", hidePayload)
	}
	// Idempotent second hide.
	code, out, _ = runCLIInDir(t, vaultRepo, home, config, "hide", "--json")
	if code != 0 {
		t.Fatalf("second hide failed")
	}
	_ = json.Unmarshal([]byte(out), &hidePayload)
	if hidePayload["hidden"] != true || hidePayload["changed"] != false {
		t.Fatalf("expected changed=false on idempotent hide, got %+v", hidePayload)
	}
	bioAfter, _ := os.ReadFile(filepath.Join(vaultRepo, ".sula-bio", "bio.json"))
	if string(bioBefore) != string(bioAfter) {
		t.Fatalf("sula-bio hide mutated immutable bio.json!")
	}

	// 3. Self access inside vaultRepo, subdir, and sibling worktree all work and show hidden status.
	for _, wd := range []string{vaultRepo, vaultSub, vaultWT} {
		code, out, errOut = runCLIInDir(t, wd, home, config, "status")
		if code != 0 || !strings.Contains(out, "(hidden)") {
			t.Fatalf("self status(%s) should show (hidden): code=%d out=%q err=%q", wd, code, out, errOut)
		}
		code, out, errOut = runCLIInDir(t, wd, home, config, "describe")
		if code != 0 || !strings.Contains(out, "cli-vault") || !strings.Contains(out, "hidden") {
			t.Fatalf("self describe(%s) failed: code=%d out=%q err=%q", wd, code, out, errOut)
		}
	}

	// 4. External access from outsideDir MUST block every vector (path, --home, alias, @id, hide/unhide).
	externalBlockedCmds := [][]string{
		{"--entity", vaultRepo, "describe"},
		{"--entity", "path:" + vaultRepo, "recall", "--query", "HiddenSecret777"},
		{"--home", filepath.Join(vaultRepo, ".sula-bio"), "describe"},
		{"--entity", "v-alias", "describe"},
		{"--entity", "@id:" + cfgVault.EntityID, "describe"},
		{"--home", filepath.Join(vaultRepo, ".sula-bio"), "unhide"},
		{"--entity", vaultRepo, "unhide"},
	}
	for _, args := range externalBlockedCmds {
		code, out, errOut = runCLIInDir(t, outsideDir, home, config, args...)
		if code == 0 {
			t.Fatalf("external CLI %v MUST be blocked, got code=0 out=%q", args, out)
		}
		if strings.Contains(out+errOut, "HiddenSecret777") || strings.Contains(out+errOut, "cli-vault") {
			t.Fatalf("external CLI %v leaked hidden entity info: out=%q err=%q", args, out, errOut)
		}
	}
	// Wildcard from outsideDir silently excludes hidden vault.
	code, out, errOut = runCLIInDir(t, outsideDir, home, config, "--entity", "*", "recall", "--query", "HiddenSecret777")
	if strings.Contains(out+errOut, "HiddenSecret777") || strings.Contains(out+errOut, "cli-vault") {
		t.Fatalf("external wildcard recall leaked hidden vault: out=%q err=%q", out, errOut)
	}

	// 5. Unhide from inside sibling worktree restores external cross-dir readability.
	code, out, errOut = runCLIInDir(t, vaultWT, home, config, "unhide", "--json")
	var unhidePayload map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &unhidePayload) != nil || unhidePayload["hidden"] != false || unhidePayload["changed"] != true {
		t.Fatalf("unhide from worktree failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runCLIInDir(t, outsideDir, home, config, "--entity", vaultRepo, "describe")
	if code != 0 || !strings.Contains(out, "cli-vault") {
		t.Fatalf("after unhide, cross-dir describe should succeed: code=%d out=%q err=%q", code, out, errOut)
	}
}

// TestV103BatchTimeoutsAndTimerInstall verifies batch commands default to 5m
// while interactive commands stay at 5s, and setup --timer prints 5m timeouts
// across macOS, Linux, and Windows.
func TestV103BatchTimeoutsAndTimerInstall(t *testing.T) {
	batchCmds := []string{"harvest", "ingest", "reattribute", "index", "doctor", "purge", "bundle", "upgrade", "recover", "archaeology", "views", "migrate"}
	for _, cmd := range batchCmds {
		if got := defaultTimeoutForCommand(cmd); got != 5*time.Minute {
			t.Fatalf("defaultTimeoutForCommand(%q)=%v want 5m", cmd, got)
		}
	}
	for _, cmd := range []string{"describe", "associate", "recall", "tell", "status", "laws", "trace", "hide", "unhide"} {
		if got := defaultTimeoutForCommand(cmd); got != 5*time.Second {
			t.Fatalf("defaultTimeoutForCommand(%q)=%v want 5s", cmd, got)
		}
	}

	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfg := filepath.Join(home, ".config")
	_ = os.MkdirAll(cfg, 0o700)

	cases := []struct {
		goos      string
		mustMatch []string
	}{
		{"darwin", []string{"--timeout", "5m", "<key>TimeOut</key>", "<integer>300</integer>"}},
		{"linux", []string{"--timeout 5m", "TimeoutStartSec=5min"}},
		{"windows", []string{"--timeout 5m", "<ExecutionTimeLimit>PT5M</ExecutionTimeLimit>"}},
	}
	for _, tc := range cases {
		code, out, errOut := runCLIInDir(t, base, home, cfg, "setup", "--timer", "--print", "--os", tc.goos)
		if code != 0 {
			t.Fatalf("setup --timer --print --os %s failed: code=%d err=%q", tc.goos, code, errOut)
		}
		for _, want := range tc.mustMatch {
			if !strings.Contains(out, want) {
				t.Fatalf("timer template for %s missing %q:\n%s", tc.goos, want, out)
			}
		}
	}
}

// TestV103ObserveCompactFiltersEphemeralPorts verifies SummarizeSampleCompact
// drops noisy ephemeral listen ports (>= 32768) while preserving stable service ports.
func TestV103ObserveCompactFiltersEphemeralPorts(t *testing.T) {
	s := observe.Sample{
		Adapter: "host",
		Groups: map[string]observe.Group{
			"system": {
				Complete: true,
				Values: map[string]string{
					"os":           "darwin/arm64",
					"cpu.cores":    "12",
					"host.mount.0": "/Volumes/data",
					"git.head":     "abcdef0123456789abcdef0123456789abcdef01",
				},
			},
		},
		Transient: map[string]string{
			"host.listen.8080":  "nginx",
			"host.listen.54321": "ephemeral-agent",
			"host.listen.61234": "random-worker",
			"host.uptime":       "12d",
		},
	}
	out := observe.SummarizeSampleCompact(s)
	if !strings.Contains(out, "host.listen.8080=nginx") {
		t.Fatalf("expected stable port 8080 preserved, got: %s", out)
	}
	if strings.Contains(out, "54321") || strings.Contains(out, "61234") {
		t.Fatalf("expected ephemeral high ports (>=32768) filtered out, got: %s", out)
	}
	if strings.Contains(out, "host.uptime") || strings.Contains(out, "host.mount.0") {
		t.Fatalf("expected noisy uptime/mount keys filtered from compact live summary, got: %s", out)
	}
	if !strings.Contains(out, "git.head=abcdef012345") || strings.Contains(out, "abcdef0123456789") {
		t.Fatalf("expected git.head shortened to 12 chars, got: %s", out)
	}
}
