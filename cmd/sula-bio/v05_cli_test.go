package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
)

func TestCLIV05HarvestWorldAssociateAndIndex(t *testing.T) {
	base := isolate(t)
	home := os.Getenv("HOME")
	proj := filepath.Join(base, "proj-v05")
	otherProj := filepath.Join(base, "proj-other")
	os.MkdirAll(proj, 0o700)
	os.MkdirAll(otherProj, 0o700)
	t.Chdir(proj)

	// Help outputs for new v0.5 commands exit 0 cleanly.
	for _, args := range [][]string{
		{"harvest", "--help"},
		{"help", "harvest"},
		{"world", "--help"},
		{"help", "world"},
		{"associate", "--help"},
		{"help", "associate"},
		{"index", "--help"},
		{"help", "index"},
	} {
		out, errText, code := cliRun(t, "", args...)
		if code != 0 || strings.TrimSpace(out) == "" || errText != "" {
			t.Fatalf("help %v: code=%d out=%q err=%q", args, code, out, errText)
		}
	}

	if _, e, c := cliRun(t, "", "--here", "init", "--name", "v05-demo", "--no-git"); c != 0 {
		t.Fatalf("here init: %s", e)
	}

	// Seed Claude + Codex sessions for proj and otherProj in fake HOME.
	cdir := filepath.Join(home, ".claude", "projects", "demo")
	os.MkdirAll(cdir, 0o700)
	os.WriteFile(filepath.Join(cdir, "proj.jsonl"), []byte(
		fmt.Sprintf(`{"type":"user","sessionId":"cli-c1","uuid":"u1","timestamp":"2026-12-03T17:00:00Z","cwd":%q,"message":{"role":"user","content":"Check internal/store/fscaps_linux.go for E_FS_UNSAFE"}}`+"\n", proj),
	), 0o600)
	os.WriteFile(filepath.Join(cdir, "other.jsonl"), []byte(
		fmt.Sprintf(`{"type":"user","sessionId":"cli-other","uuid":"u2","timestamp":"2026-12-03T17:00:00Z","cwd":%q,"message":{"role":"user","content":"OTHER_PROJ_PRIVATE_LINE"}}`+"\n", otherProj),
	), 0o600)

	// 1. CLI harvest dry-run + apply + idempotent replay after wiping local/ & spool/.
	dryOut, e, c := cliRun(t, "", "harvest", "--dry-run")
	if c != 0 || !strings.Contains(dryOut, "dry-run") || !strings.Contains(dryOut, "1 appended") {
		t.Fatalf("harvest --dry-run: code=%d out=%q err=%q", c, dryOut, e)
	}
	hOut, e, c := cliRun(t, "", "harvest")
	if c != 0 || !strings.Contains(hOut, "1 appended") {
		t.Fatalf("harvest: code=%d out=%q err=%q", c, hOut, e)
	}
	os.RemoveAll(filepath.Join(proj, ".sula-bio", "private", "local"))
	os.RemoveAll(filepath.Join(proj, ".sula-bio", "local"))
	os.RemoveAll(filepath.Join(base, "sula-data", "spool"))
	hAgain, e, c := cliRun(t, "", "harvest", "--backfill")
	if c != 0 || !strings.Contains(hAgain, "0 appended, 1 replayed") {
		t.Fatalf("harvest --backfill after wiping local/ & spool/: code=%d out=%q err=%q", c, hAgain, e)
	}

	// 2. CLI harvest --stdin (turn@1 / generic JSONL).
	jsonlIn := fmt.Sprintf(`{"format":"sula-bio/turn@1","client":"pipe","conversation_id":"pipe-s1","turn_index":1,"id":"p1","role":"assistant","cwd":%q,"ts":"2026-12-03T17:05:00Z","completeness":"complete","content_parts":[{"type":"text","text":"ProbeCaps enforces Tier A write safety."}]}`+"\n", proj)
	stdinOut, e, c := cliRun(t, jsonlIn, "harvest", "--stdin")
	if c != 0 || !strings.Contains(stdinOut, "1 appended") {
		t.Fatalf("harvest --stdin: code=%d out=%q err=%q", c, stdinOut, e)
	}

	// 3. Record decision + correction to test world folding, plus a standing law.
	d1Raw, e, c := cliRun(t, "", "--entity", "@here", "--json", "tell", "--source", "human", "--kind", "decision",
		"--topic", "architecture", "--subject-key", "storage:fscaps", "--title", "FS policy v1", "--text", "Draft policy for internal/store/fscaps_linux.go.",
		"--idempotency-key", "cli-v05-dec-1")
	if c != 0 {
		t.Fatalf("tell v1: %s", e)
	}
	var d1 struct {
		ID string `json:"id"`
	}
	json.Unmarshal([]byte(d1Raw), &d1)

	d2Raw, e, c := cliRun(t, "", "--entity", "@here", "--json", "correct", "--supersedes", d1.ID, "--source", "human",
		"--topic", "architecture", "--subject-key", "storage:fscaps", "--title", "FS policy v2: reject Tier B with E_FS_UNSAFE",
		"--text", "ProbeCaps in internal/store/fscaps_linux.go rejects Tier B mounts with E_FS_UNSAFE.",
		"--evidence", "session:claude-cli-c1#turn:1", "--idempotency-key", "cli-v05-dec-2")
	if c != 0 {
		t.Fatalf("correct v2: %s", e)
	}
	var d2 struct {
		ID string `json:"id"`
	}
	json.Unmarshal([]byte(d2Raw), &d2)

	// 4. `sula-bio index rebuild` + `sula-bio status` shows index version & anchor stats.
	idxOut, e, c := cliRun(t, "", "--entity", "@here", "index", "rebuild")
	if c != 0 || !strings.Contains(idxOut, bio.WorldIndexVersion) {
		t.Fatalf("index rebuild: code=%d out=%q err=%q", c, idxOut, e)
	}
	stOut, e, c := cliRun(t, "", "--entity", "@here", "status")
	if c != 0 || !strings.Contains(stOut, "index: "+bio.WorldIndexVersion+" (fresh") {
		t.Fatalf("status missing index info: code=%d out=%q err=%q", c, stOut, e)
	}

	// 5. `sula-bio world` folds v1 into revisions: 2 and supports --topic / --subject.
	wOut, e, c := cliRun(t, "", "--entity", "@here", "world", "--topic", "architecture")
	if c != 0 || (!strings.Contains(wOut, "(rev:2)") && !strings.Contains(wOut, "(revisions: 2)")) || strings.Contains(wOut, "FS policy v1") {
		t.Fatalf("world folding failed: code=%d out=%q err=%q", c, wOut, e)
	}

	// 6. `sula-bio associate` hits on exact file path / error code, and stays quiet on noise!
	aOut, e, c := cliRun(t, "", "--entity", "@here", "associate", "--cue", "internal/store/fscaps_linux.go", "E_FS_UNSAFE")
	if c != 0 || !strings.Contains(aOut, d2.ID[:12]) || !strings.Contains(aOut, "session:claude-cli-c1#turn:1") {
		t.Fatalf("associate hit failed: code=%d out=%q err=%q", c, aOut, e)
	}
	qOut, e, c := cliRun(t, "", "--entity", "@here", "associate", "foo/bar_unrelated_xyz.go")
	if c != 0 || strings.TrimSpace(qOut) != "no strong associations (quiet)" {
		t.Fatalf("associate quiet gate failed: code=%d out=%q err=%q", c, qOut, e)
	}

	// 7. Doctor remains 100% healthy.
	docOut, docErr, c := cliRun(t, "", "--entity", "@here", "doctor")
	if c != 0 {
		t.Fatalf("doctor failed: code=%d out=%q err=%q", c, docOut, docErr)
	}
}

// TestCLIHereAssociateDoesNotFederateHost verifies that explicit `sula-bio --here associate`
// queries ONLY @here (matching `--entity @here` single-entity execution) without opening or
// federating @host, whereas bare `sula-bio associate` without target flags still federates
// @here + @host per v1.4 P2.7.
func TestCLIHereAssociateDoesNotFederateHost(t *testing.T) {
	base := isolate(t)
	proj := filepath.Join(base, "proj-here-only")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(proj)

	// Initialize both @host and @here with distinct markers.
	if _, e, c := cliRun(t, "", "init", "--kind", "machine", "--name", "synth-host", "--no-archaeology", "--no-git"); c != 0 {
		t.Fatalf("host init: %s", e)
	}
	if _, e, c := cliRun(t, "", "--entity", "@host", "tell", "--kind", "fact", "--topic", "ops", "--source", "human",
		"--title", "HostBackupAnchorToken policy", "--text", "HostBackupAnchorToken lives only in host ledger."); c != 0 {
		t.Fatalf("host tell: %s", e)
	}
	if _, e, c := cliRun(t, "", "--here", "init", "--name", "synth-here", "--no-git"); c != 0 {
		t.Fatalf("here init: %s", e)
	}
	if _, e, c := cliRun(t, "", "--here", "tell", "--kind", "fact", "--topic", "ops", "--source", "human",
		"--title", "HereLocalAnchorToken policy", "--text", "HereLocalAnchorToken lives in here ledger."); c != 0 {
		t.Fatalf("here tell: %s", e)
	}

	// Bare `associate` (no --here/--home/--entity) federates @here + @host and surfaces the @host entry.
	fedOut, fedErr, fedCode := cliRun(t, "", "associate", "HostBackupAnchorToken")
	if fedCode != 0 || !strings.Contains(fedOut, "=== @host ===") || !strings.Contains(fedOut, "entry:k-") {
		t.Fatalf("bare associate should include @host: code=%d out=%q err=%q", fedCode, fedOut, fedErr)
	}

	// Explicit `--here associate` targets ONLY @here (zero @host section, quiet on host-only token, hits on here token).
	hereHostOut, hereHostErr, hereHostCode := cliRun(t, "", "--here", "associate", "HostBackupAnchorToken")
	if hereHostCode != 0 || strings.Contains(hereHostOut, "=== @host ===") || strings.Contains(hereHostOut, "entry:k-") || !strings.Contains(hereHostOut, "quiet") {
		t.Fatalf("--here associate leaked @host result: code=%d out=%q err=%q", hereHostCode, hereHostOut, hereHostErr)
	}
	hereLocalOut, hereLocalErr, hereLocalCode := cliRun(t, "", "--here", "associate", "HereLocalAnchorToken")
	if hereLocalCode != 0 || !strings.Contains(hereLocalOut, "HereLocalAnchorToken") {
		t.Fatalf("--here associate missed @here result: code=%d out=%q err=%q", hereLocalCode, hereLocalOut, hereLocalErr)
	}
}
