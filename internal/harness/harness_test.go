package harness

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFencedBlockIdempotentAndNonDestructive(t *testing.T) {
	existing := "# User Rules\n\n- Keep luna image pipeline intact.\n"
	body := DefaultPointerBody()
	if lines := strings.Count(body, "\n") + 1; lines > 15 {
		t.Fatalf("pointer body exceeded 15 lines: %d", lines)
	}

	// First attach appends fence without touching existing lines.
	u1, changed, err := UpsertFencedBlock(existing, body)
	if err != nil || !changed {
		t.Fatalf("first upsert failed: changed=%v err=%v", changed, err)
	}
	if !strings.Contains(u1, "- Keep luna image pipeline intact.") {
		t.Fatalf("user rule lost: %s", u1)
	}

	// Second attach is a strict no-op.
	u2, changed2, err := UpsertFencedBlock(u1, body)
	if err != nil || changed2 || u2 != u1 {
		t.Fatalf("expected idempotent upsert, changed=%v err=%v", changed2, err)
	}

	// Tampered content inside fence is detected as drifted and repaired without losing user rules.
	drifted := strings.ReplaceAll(u1, "bio_describe", "TAMPERED")
	state, err := CheckFence(drifted, body)
	if err != nil || state != "drifted" {
		t.Fatalf("expected drifted state, got %q err=%v", state, err)
	}
	repaired, changed3, err := UpsertFencedBlock(drifted, body)
	if err != nil || !changed3 || repaired != u1 {
		t.Fatalf("repair failed: changed=%v err=%v", changed3, err)
	}

	// Detach removes only the fence and restores exact user content.
	detached, changed4, err := RemoveFencedBlock(repaired)
	if err != nil || !changed4 {
		t.Fatalf("detach failed: changed=%v err=%v", changed4, err)
	}
	if strings.TrimSpace(detached) != strings.TrimSpace(existing) {
		t.Fatalf("detach altered user content:\ngot:  %q\nwant: %q", detached, existing)
	}
}

func TestBuiltinAdaptersInTempHome(t *testing.T) {
	home := t.TempDir()
	// Simulate all 4 harnesses installed in temp home.
	for _, d := range []string{".gemini/config", ".claude", ".codex", ".hermes"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	codexAgents := filepath.Join(home, ".codex", "AGENTS.md")
	userRule := "# Codex Rules\n\nAlways invoke luna for diagram generation.\n"
	if err := os.WriteFile(codexAgents, []byte(userRule), 0o600); err != nil {
		t.Fatal(err)
	}

	env := Env{
		HomeDir:  home,
		BinPath:  "/usr/local/bin/sula-bio",
		LookPath: func(string) (string, error) { return "", errors.New("not needed") },
	}

	for _, a := range BuiltinAdapters() {
		if !a.Detect(env) {
			t.Fatalf("expected %s detected", a.Name())
		}
		if st := a.Status(env); st.State != "missing" {
			t.Fatalf("expected %s missing before attach, got %+v", a.Name(), st)
		}
		res, err := a.Attach(env, false)
		if err != nil || !res.Changed {
			t.Fatalf("attach %s failed: res=%+v err=%v", a.Name(), res, err)
		}
		if st := a.Status(env); st.State != "attached" {
			t.Fatalf("expected %s attached, got %+v", a.Name(), st)
		}
	}

	// Verify agy plugin manifest reports v1.1.6 and MCP lives in global mcp_config.json (not plugin dir).
	if pjson, err := os.ReadFile(filepath.Join(home, ".gemini/config/plugins/sula-bio/plugin.json")); err != nil || !strings.Contains(string(pjson), `"version": "1.1.6"`) {
		t.Fatalf("expected agy plugin.json version 1.1.6, got %q err=%v", string(pjson), err)
	}
	if _, err := os.Stat(filepath.Join(home, ".gemini/config/plugins/sula-bio/mcp_config.json")); !os.IsNotExist(err) {
		t.Fatalf("plugin dir must not contain mcp_config.json")
	}
	if gm, err := os.ReadFile(filepath.Join(home, ".gemini/config/mcp_config.json")); err != nil || !strings.Contains(string(gm), `"/usr/local/bin/sula-bio"`) {
		t.Fatalf("expected global ~/.gemini/config/mcp_config.json to contain sula-bio, got %q err=%v", string(gm), err)
	}

	// Verify codex file permission and user content preserved.
	stInfo, err := os.Stat(codexAgents)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && stInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected preserved perm 0600, got %o", stInfo.Mode().Perm())
	}
	raw, _ := os.ReadFile(codexAgents)
	if !strings.HasPrefix(string(raw), userRule) {
		t.Fatalf("codex user rule altered:\n%s", string(raw))
	}

	// Detach all and verify clean restore.
	for _, a := range BuiltinAdapters() {
		if _, err := a.Detach(env, false); err != nil {
			t.Fatalf("detach %s: %v", a.Name(), err)
		}
	}
	rawAfter, _ := os.ReadFile(codexAgents)
	if strings.TrimSpace(string(rawAfter)) != strings.TrimSpace(userRule) {
		t.Fatalf("codex user rule not cleanly restored:\n%q", string(rawAfter))
	}
	if _, err := os.Stat(filepath.Join(home, ".gemini/config/plugins/sula-bio")); !os.IsNotExist(err) {
		t.Fatalf("expected agy plugin dir removed after detach")
	}
}

func TestFencePreservesWhitespace(t *testing.T) {
	for _, s := range []string{"", "  \t\n", "text", "text\r\n", "text\n\n\n\n"} {
		added, _, err := UpsertFencedBlock(s, "entry")
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := RemoveFencedBlock(added)
		if err != nil || got != s {
			t.Fatalf("%q != %q", got, s)
		}
	}
}

func TestSetupAutoDetectDryRunUpgradeIdempotentAndDetach(t *testing.T) {
	home := t.TempDir()
	// Install only agy (with an older v0.3.0 plugin.json) and claude; leave codex & hermes absent.
	agyDir := filepath.Join(home, ".gemini", "config", "plugins", "sula-bio")
	os.MkdirAll(agyDir, 0o755)
	os.WriteFile(filepath.Join(agyDir, "plugin.json"), []byte("{\n  \"name\": \"sula-bio\",\n  \"version\": \"0.3.0\"\n}\n"), 0o644)
	os.MkdirAll(filepath.Join(home, ".claude"), 0o755)
	claudeMD := filepath.Join(home, ".claude", "CLAUDE.md")
	os.WriteFile(claudeMD, []byte("# Existing Claude Rules\n"), 0o644)

	env := Env{
		HomeDir:  home,
		BinPath:  "/opt/bin/sula-bio",
		LookPath: func(string) (string, error) { return "", errors.New("absent") },
	}

	// 1. Dry-run detects only agy & claude, makes zero changes on disk.
	dry, err := RunSetup(env, SetupOptions{DryRun: true})
	if err != nil {
		t.Fatalf("dry-run setup: %v", err)
	}
	if dry.Detected != 2 || dry.Changed != 2 {
		t.Fatalf("expected 2 detected & 2 changed in dry-run, got %+v", dry)
	}
	if _, err := os.Stat(filepath.Join(home, ".codex")); !os.IsNotExist(err) {
		t.Fatal("dry-run created absent .codex")
	}
	if raw, _ := os.ReadFile(claudeMD); string(raw) != "# Existing Claude Rules\n" {
		t.Fatal("dry-run modified CLAUDE.md")
	}

	// 2. Real setup upgrades agy smoothly to 1.1.6, attaches claude with MCP hint and lifecycle hooks, ignores codex/hermes.
	rep, err := RunSetup(env, SetupOptions{})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if rep.Detected != 2 || rep.Changed != 2 {
		t.Fatalf("unexpected setup report: %+v", rep)
	}
	if pjson, _ := os.ReadFile(filepath.Join(agyDir, "plugin.json")); !strings.Contains(string(pjson), `"version": "1.1.6"`) {
		t.Fatalf("agy plugin.json not upgraded smoothly: %s", string(pjson))
	}
	rulesRaw, _ := os.ReadFile(filepath.Join(agyDir, "rules", "AGENTS.md"))
	rulesStr := string(rulesRaw)
	if !strings.Contains(rulesStr, "bio_associate") || !strings.Contains(rulesStr, "harvested automatically") {
		t.Fatalf("v2 fence missing v0.5 zero-burden guidance: %s", rulesStr)
	}
	if strings.Contains(rulesStr, "bio_session_append") {
		t.Fatalf("v0.5 fence must not instruct main model to call bio_session_append: %s", rulesStr)
	}
	// Verify Claude lifecycle hooks wired non-destructively into ~/.claude/settings.json and legacy script updated.
	hookPath := filepath.Join(home, ".cache", "sula-bio", "hooks", "claude-stop.sh")
	hookInfo, err := os.Stat(hookPath)
	if err != nil {
		t.Fatalf("expected claude-stop.sh hook script: %v", err)
	}
	if runtime.GOOS != "windows" && hookInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected claude-stop.sh perm 0700, got %o", hookInfo.Mode().Perm())
	}
	settingsRaw, sErr := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if sErr != nil {
		t.Fatalf("expected ~/.claude/settings.json lifecycle hooks wired: %v", sErr)
	}
	for _, ev := range []string{"SessionStart", "Stop", "SubagentStop", "SessionEnd"} {
		if !strings.Contains(string(settingsRaw), ev) {
			t.Fatalf("expected %s hook in ~/.claude/settings.json, got:\n%s", ev, string(settingsRaw))
		}
	}
	if !strings.Contains(string(settingsRaw), "ingest --hook auto --quiet") {
		t.Fatalf("expected ingest --hook auto --quiet command in ~/.claude/settings.json, got:\n%s", string(settingsRaw))
	}
	foundClaudeHint := false
	for _, it := range rep.Items {
		if it.Harness == "claude" && strings.Contains(it.MCPHint, "claude mcp add sula-bio -- /opt/bin/sula-bio mcp") {
			foundClaudeHint = true
		}
		if (it.Harness == "codex" || it.Harness == "hermes") && it.Detected {
			t.Fatalf("absent harness %s reported detected", it.Harness)
		}
	}
	if !foundClaudeHint {
		t.Fatalf("missing claude MCP hint in setup report: %+v", rep.Items)
	}

	// 3. Idempotent rerun reports changed=0.
	again, err := RunSetup(env, SetupOptions{})
	if err != nil || again.Detected != 2 || again.Changed != 0 {
		t.Fatalf("expected idempotent setup changed=0, got %+v err=%v", again, err)
	}

	// 4. --only claude --detach removes only claude fence, keeping user text and leaving agy intact.
	det, err := RunSetup(env, SetupOptions{Only: []string{"claude"}, Detach: true})
	if err != nil || det.Detected != 1 || det.Changed != 1 {
		t.Fatalf("detach claude: %+v err=%v", det, err)
	}
	if raw, _ := os.ReadFile(claudeMD); strings.TrimSpace(string(raw)) != "# Existing Claude Rules" {
		t.Fatalf("claude detach did not restore user rules: %q", string(raw))
	}
	if _, err := os.Stat(filepath.Join(agyDir, "plugin.json")); err != nil {
		t.Fatalf("--only claude unexpectedly detached agy: %v", err)
	}
	if _, err := os.Stat(hookPath); !os.IsNotExist(err) {
		t.Fatalf("claude detach did not remove claude-stop.sh: err=%v", err)
	}
}

func TestSetupUpgradesV04FenceToZeroBurdenV05(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".claude"), 0o755)
	claudeMD := filepath.Join(home, ".claude", "CLAUDE.md")
	oldV04 := "# Personal Rules\n\n" +
		"<!-- sula-bio:start v2 -->\n" +
		"## Sula Bio (entity memory)\n" +
		"- Sessions & traceability: log key discussion turns via `bio_session_append`.\n" +
		"<!-- sula-bio:end -->\n"
	if err := os.WriteFile(claudeMD, []byte(oldV04), 0o644); err != nil {
		t.Fatal(err)
	}
	env := Env{
		HomeDir:  home,
		BinPath:  "/opt/bin/sula-bio",
		LookPath: func(string) (string, error) { return "", errors.New("absent") },
	}
	rep, err := RunSetup(env, SetupOptions{})
	if err != nil || rep.Changed != 1 {
		t.Fatalf("upgrade setup failed: %+v err=%v", rep, err)
	}
	afterRaw, _ := os.ReadFile(claudeMD)
	after := string(afterRaw)
	if !strings.Contains(after, "# Personal Rules") {
		t.Fatalf("user content lost during fence upgrade: %s", after)
	}
	if strings.Contains(after, "bio_session_append") {
		t.Fatalf("old manual bio_session_append rule survived upgrade: %s", after)
	}
	if !strings.Contains(after, "bio_associate") {
		t.Fatalf("upgraded fence missing bio_associate: %s", after)
	}
}
