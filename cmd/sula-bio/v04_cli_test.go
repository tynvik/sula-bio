package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIV04SessionsTraceImportAndSetup(t *testing.T) {
	base := isolate(t)
	home := os.Getenv("HOME")
	proj := filepath.Join(base, "proj")
	os.MkdirAll(proj, 0o700)
	t.Chdir(proj)

	// Help commands for all new v0.4 subcommands exit 0 cleanly.
	for _, args := range [][]string{
		{"session", "--help"},
		{"help", "session"},
		{"trace", "--help"},
		{"help", "trace"},
		{"setup", "--help"},
		{"help", "setup"},
	} {
		out, errText, code := cliRun(t, "", args...)
		if code != 0 || strings.TrimSpace(out) == "" || errText != "" {
			t.Fatalf("help %v: code=%d out=%q err=%q", args, code, out, errText)
		}
	}

	// 1. Test `sula-bio setup` in isolated HOME=<mktemp> with only agy + claude present.
	os.MkdirAll(filepath.Join(home, ".gemini", "config"), 0o755)
	os.MkdirAll(filepath.Join(home, ".claude"), 0o755)
	os.WriteFile(filepath.Join(home, ".claude", "CLAUDE.md"), []byte("# Local Claude Policy\n"), 0o644)

	dryOut, dryErr, code := cliRun(t, "", "setup", "--dry-run", "--init-host")
	if code != 0 || !strings.Contains(dryOut, "dry-run") || !strings.Contains(dryOut, "would initialize @host") {
		t.Fatalf("setup --dry-run: code=%d out=%q err=%q", code, dryOut, dryErr)
	}
	if _, err := os.Stat(filepath.Join(home, ".sula-bio")); !os.IsNotExist(err) {
		t.Fatal("setup --dry-run initialized @host")
	}

	setupOut, setupErr, code := cliRun(t, "", "--json", "setup", "--init-host")
	if code != 0 {
		t.Fatalf("setup --init-host: code=%d out=%q err=%q", code, setupOut, setupErr)
	}
	if !strings.Contains(setupOut, `"detected":2`) || !strings.Contains(setupOut, `"created":true`) || !strings.Contains(setupOut, "claude mcp add sula-bio") {
		t.Fatalf("unexpected setup json: %s", setupOut)
	}
	if _, err := os.Stat(filepath.Join(home, ".codex")); !os.IsNotExist(err) {
		t.Fatal("setup created absent .codex directory")
	}
	// Idempotent second run reports changed=0 and host existed=true.
	setupAgain, _, code := cliRun(t, "", "--json", "setup", "--init-host")
	if code != 0 || !strings.Contains(setupAgain, `"changed":0`) || !strings.Contains(setupAgain, `"existed":true`) {
		t.Fatalf("setup rerun not idempotent: %s", setupAgain)
	}

	// 2. Initialize project ledger and exercise session append/list/show/search + recall + trace.
	if _, e, c := cliRun(t, "", "--here", "init", "--name", "v04-demo", "--no-git"); c != 0 {
		t.Fatalf("here init: %s", e)
	}
	// Multi-entity write without --entity must fail with E_ENTITY_REQUIRED.
	if _, e, c := cliRun(t, "", "session", "append", "--session-id", "demo-sess-01", "--role", "user", "--text", "hi"); c != 2 || !strings.Contains(e, "E_ENTITY_REQUIRED") {
		t.Fatalf("session append without --entity: code=%d err=%s", c, e)
	}

	// Append 2 turns via CLI (with redaction + idempotency).
	out1, e1, c1 := cliRun(t, "", "--entity", "@here", "session", "append",
		"--session-id", "demo-sess-01", "--role", "user", "--title", "部署网关选型", "--topic", "architecture",
		"--idempotency-key", "cli-sess-turn-1", "--text", "我们讨论下 Caddy 反向代理和证书自动续期，测试 sk-proj-1234567890abcdef1234567890abcdef。")
	if c1 != 0 || !strings.Contains(out1, "appended session:demo-sess-01#turn:1") || !strings.Contains(out1, "redactions: 1") {
		t.Fatalf("session append 1: code=%d out=%q err=%q", c1, out1, e1)
	}
	out2, e2, c2 := cliRun(t, "", "--entity", "@here", "session", "append",
		"--session-id", "demo-sess-01", "--role", "assistant",
		"--idempotency-key", "cli-sess-turn-2", "--text", "选定 Caddy 作为默认边缘反向代理，启用 ACME 自动续期。")
	if c2 != 0 || !strings.Contains(out2, "appended session:demo-sess-01#turn:2") {
		t.Fatalf("session append 2: code=%d out=%q err=%q", c2, out2, e2)
	}

	// Record decision citing session:demo-sess-01#turn:2.
	recOut, e, c := cliRun(t, "", "--entity", "@here", "--json", "tell", "--source", "human", "--kind", "decision",
		"--topic", "architecture", "--title", "选定 Caddy 作为边缘网关", "--text", "启用 ACME 自动续期。",
		"--evidence", "session:demo-sess-01#turn:2", "--idempotency-key", "cli-dec-caddy-1")
	if c != 0 {
		t.Fatalf("tell: %s", e)
	}
	var rec struct {
		ID string `json:"id"`
	}
	json.Unmarshal([]byte(recOut), &rec)

	// Describe includes ## Sessions; session list/show/search work; recall default hints + --include-sessions works.
	descOut, _, c := cliRun(t, "", "--entity", "@here", "describe")
	if c != 0 || !strings.Contains(descOut, "## Sessions") || !strings.Contains(descOut, "demo-sess-01") {
		t.Fatalf("describe missing sessions: %s", descOut)
	}
	listOut, _, c := cliRun(t, "", "--entity", "@here", "session", "list")
	if c != 0 || !strings.Contains(listOut, "demo-sess-01") {
		t.Fatalf("session list: %s", listOut)
	}
	showOut, _, c := cliRun(t, "", "--entity", "@here", "session", "show", "demo-sess-01")
	if c != 0 || !strings.Contains(showOut, "ACME 自动续期") || strings.Contains(showOut, "1234567890abcdef") {
		t.Fatalf("session show: %s", showOut)
	}
	searchOut, _, c := cliRun(t, "", "--entity", "@here", "session", "search", "Caddy 反向代理")
	if c != 0 || !strings.Contains(searchOut, "session:demo-sess-01#turn:1") {
		t.Fatalf("session search: %s", searchOut)
	}
	recHintOut, _, c := cliRun(t, "", "--entity", "@here", "recall", "--query", "证书自动续期")
	if c != 0 || !strings.Contains(recHintOut, "--include-sessions") || !strings.Contains(recHintOut, "session:demo-sess-01#turn:1") {
		t.Fatalf("recall default missing session hint: %s", recHintOut)
	}
	recIncOut, _, c := cliRun(t, "", "--entity", "@here", "recall", "--query", "证书自动续期", "--include-sessions")
	if c != 0 || !strings.Contains(recIncOut, "## Session hits") || !strings.Contains(recIncOut, "session:demo-sess-01#turn:1") {
		t.Fatalf("recall --include-sessions: %s", recIncOut)
	}

	// Bidirectional trace via CLI.
	trEntryOut, e, c := cliRun(t, "", "--entity", "@here", "trace", rec.ID[:14])
	if c != 0 || !strings.Contains(trEntryOut, "## Session Evidence") || !strings.Contains(trEntryOut, "选定 Caddy 作为默认边缘反向代理") {
		t.Fatalf("trace entry: code=%d out=%q err=%q", c, trEntryOut, e)
	}
	trSessOut, e, c := cliRun(t, "", "--entity", "@here", "trace", "session:demo-sess-01#turn:2")
	if c != 0 || !strings.Contains(trSessOut, "## Derived Entries") || !strings.Contains(trSessOut, rec.ID) {
		t.Fatalf("trace session: code=%d out=%q err=%q", c, trSessOut, e)
	}

	// Status reports sessions & grounded entries.
	stOut, _, c := cliRun(t, "", "--entity", "@here", "status")
	if c != 0 || !strings.Contains(stOut, "1 sessions (2 turns)") || !strings.Contains(stOut, "1 grounded") {
		t.Fatalf("status output missing session/grounded metrics: %s", stOut)
	}

	// 3. Doctor must be 100% healthy on the ledger.
	docOut, docErr, c := cliRun(t, "", "--entity", "@here", "doctor")
	if c != 0 {
		t.Fatalf("doctor failed: code=%d out=%q err=%q", c, docOut, docErr)
	}

	// 5. Detach via setup --detach cleanly restores claude rules and removes agy plugin.
	detOut, detErr, c := cliRun(t, "", "setup", "--detach")
	if c != 0 || !strings.Contains(detOut, "detach") {
		t.Fatalf("setup --detach: code=%d out=%q err=%q", c, detOut, detErr)
	}
	if raw, _ := os.ReadFile(filepath.Join(home, ".claude", "CLAUDE.md")); strings.TrimSpace(string(raw)) != "# Local Claude Policy" {
		t.Fatalf("CLAUDE.md not restored after setup --detach: %q", string(raw))
	}
}
