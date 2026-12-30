package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCLIDistillDismissCursorAndHygiene(t *testing.T) {
	base := isolate(t)
	proj := filepath.Join(base, "proj-distill")
	outside := filepath.Join(base, "outside-distill")
	for _, d := range []string{proj, outside} {
		_ = os.MkdirAll(d, 0o700)
	}
	t.Chdir(proj)
	if _, e, c := cliRun(t, "", "--here", "init", "--no-git", "--no-archaeology"); c != 0 {
		t.Fatalf("init: %s", e)
	}

	// Append 2 sessions to produce a VisitorTrap + OrphanDirective.
	for _, sid := range []string{"cli-s1", "cli-s2"} {
		if _, e, c := cliRun(t, "", "--entity", "@here", "session", "append",
			"--session-id", sid, "--role", "assistant", "--text", "Running deploy.sh directly on prod.",
			"--idempotency-key", sid+"-a1"); c != 0 {
			t.Fatalf("append assistant: %s", e)
		}
		if _, e, c := cliRun(t, "", "--entity", "@here", "session", "append",
			"--session-id", sid, "--role", "user", "--text", "Wrong, never run deploy.sh directly on prod! Always use release pipeline.",
			"--idempotency-key", sid+"-u1"); c != 0 {
			t.Fatalf("append user: %s", e)
		}
	}

	// 1. distill --ore top --json -> returns visitor-trap with next_cursor.
	out, e, c := cliRun(t, "", "--entity", "@here", "--json", "distill", "--ore", "top")
	if c != 0 {
		t.Fatalf("distill top failed (%d): %s", c, e)
	}
	var pkt1 struct {
		TargetID      string `json:"target_id"`
		Kind          string `json:"kind"`
		NextCursor    string `json:"next_cursor"`
		EstimatedToks int    `json:"estimated_tokens"`
		Text          string `json:"text"`
	}
	if err := json.Unmarshal([]byte(out), &pkt1); err != nil {
		t.Fatalf("unmarshal distill top: %v (%s)", err, out)
	}
	if pkt1.Kind != "visitor-trap" || !strings.HasPrefix(pkt1.TargetID, "T-") || pkt1.NextCursor == "" || pkt1.EstimatedToks > 600 {
		t.Fatalf("unexpected distill top packet: %+v", pkt1)
	}

	// 2. distill --ore top --cursor <next_cursor> -> advances to next candidate.
	out2, e, c := cliRun(t, "", "--entity", "@here", "--json", "distill", "--ore", "top", "--cursor", pkt1.NextCursor)
	if c != 0 {
		t.Fatalf("distill cursor failed (%d): %s", c, e)
	}
	var pkt2 struct {
		TargetID string `json:"target_id"`
		Kind     string `json:"kind"`
	}
	if err := json.Unmarshal([]byte(out2), &pkt2); err != nil {
		t.Fatalf("unmarshal distill page 2: %v (%s)", err, out2)
	}
	if pkt2.TargetID == pkt1.TargetID || pkt2.Kind == "empty" {
		t.Fatalf("expected distinct second candidate, got %+v", pkt2)
	}

	// 3. distill --dismiss <T-...> --route guard --json and --undismiss.
	disOut, e, c := cliRun(t, "", "--entity", "@here", "--json", "distill", "--dismiss", pkt1.TargetID, "--route", "guard")
	if c != 0 {
		t.Fatalf("distill --dismiss failed (%d): %s", c, e)
	}
	if !strings.Contains(disOut, `"action":"dismiss"`) || !strings.Contains(disOut, `"route":"guard"`) {
		t.Fatalf("unexpected dismiss json: %s", disOut)
	}
	// Verify dismissed trap is now skipped by --ore traps.
	trOut, e, c := cliRun(t, "", "--entity", "@here", "--json", "distill", "--ore", "traps")
	if c != 0 || !strings.Contains(trOut, `"kind":"empty"`) {
		t.Fatalf("expected empty traps after dismiss, got code=%d out=%s err=%s", c, trOut, e)
	}
	// Undismiss restores it.
	if uOut, e, c := cliRun(t, "", "--entity", "@here", "--json", "distill", "--undismiss", pkt1.TargetID); c != 0 || !strings.Contains(uOut, `"action":"undismiss"`) {
		t.Fatalf("undismiss failed: code=%d out=%s err=%s", c, uOut, e)
	}
	// Invalid route rejected.
	if _, _, c := cliRun(t, "", "--entity", "@here", "distill", "--dismiss", pkt1.TargetID, "--route", "bogus"); c == 0 {
		t.Fatalf("expected invalid --route to fail")
	}

	// 4. Hygiene + --carrier + --ack-hygiene + symlink escape rejection.
	docPath := filepath.Join(proj, "policy.md")
	if err := os.WriteFile(docPath, []byte("# Policy\nRef missing L-zzzzzzzzzz\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hygOut, e, c := cliRun(t, "", "--entity", "@here", "--json", "distill", "--ore", "hygiene", "--carrier", "policy.md")
	if c != 0 || !strings.Contains(hygOut, "L-zzzzzzzzzz") || !strings.Contains(hygOut, `"actionable":1`) || strings.Contains(hygOut, `"clean":true`) {
		t.Fatalf("expected stale citation in hygiene output: code=%d out=%s err=%s", c, hygOut, e)
	}
	// Fix carrier, ack hygiene, then verify clean short-circuit.
	if err := os.WriteFile(docPath, []byte("# Policy\nAll clean.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ackOut, e, c := cliRun(t, "", "--entity", "@here", "--json", "distill", "--ack-hygiene", "--carrier", "policy.md"); c != 0 || !strings.Contains(ackOut, `"actionable":0`) {
		t.Fatalf("ack-hygiene failed: code=%d out=%s err=%s", c, ackOut, e)
	}
	cleanOut, e, c := cliRun(t, "", "--entity", "@here", "--json", "distill", "--ore", "hygiene", "--carrier", "policy.md")
	if c != 0 || !strings.Contains(cleanOut, `"clean":true`) || !strings.Contains(cleanOut, `"actionable":0`) {
		t.Fatalf("expected clean short-circuit after ack-hygiene: code=%d out=%s err=%s", c, cleanOut, e)
	}
	if runtime.GOOS != "windows" {
		secret := filepath.Join(outside, "secret.md")
		_ = os.WriteFile(secret, []byte("secret"), 0o600)
		_ = os.Symlink(secret, filepath.Join(proj, "badlink.md"))
		if _, errText, c := cliRun(t, "", "--entity", "@here", "distill", "--ore", "hygiene", "--carrier", "badlink.md"); c == 0 || !strings.Contains(errText, "E_FS_UNSAFE") {
			t.Fatalf("expected E_FS_UNSAFE on symlink carrier, got code=%d stderr=%q", c, errText)
		}
	}
}

func TestCLIDistillPeerScopeAndCrossEntityDenied(t *testing.T) {
	base := isolate(t)
	projA := filepath.Join(base, "proj-a")
	projB := filepath.Join(base, "proj-b")
	projC := filepath.Join(base, "proj-c")
	for _, d := range []string{projA, projB, projC} {
		_ = os.MkdirAll(d, 0o700)
	}

	// Initialize A, B, and C.
	t.Chdir(projB)
	if _, e, c := cliRun(t, "", "--here", "init", "--name", "peer-restricted", "--no-git", "--no-archaeology"); c != 0 {
		t.Fatalf("init B: %s", e)
	}
	_ = os.WriteFile(filepath.Join(projB, "peerdoc.md"), []byte("# Peer Doc\nL-zzzzzzzzzz\n"), 0o600)

	t.Chdir(projC)
	if _, e, c := cliRun(t, "", "--here", "init", "--name", "peer-full", "--no-git", "--no-archaeology"); c != 0 {
		t.Fatalf("init C: %s", e)
	}
	_ = os.WriteFile(filepath.Join(projC, "peerdoc.md"), []byte("# Peer Doc\nL-zzzzzzzzzz\n"), 0o600)

	t.Chdir(projA)
	if _, e, c := cliRun(t, "", "--here", "init", "--name", "caller-a", "--no-git", "--no-archaeology"); c != 0 {
		t.Fatalf("init A: %s", e)
	}

	ledgerA := filepath.Join(projA, ".sula-bio")
	ledgerB := filepath.Join(projB, ".sula-bio")
	ledgerC := filepath.Join(projC, ".sula-bio")

	// Link B as restricted readwrite peer (state-only, sessions forbidden) and C as unrestricted readwrite peer (full + allow-sessions).
	if _, e, c := cliRun(t, "", "peer", "link", "--from", ledgerA, "--as", "scopedb", "--to", ledgerB, "--access", "readwrite", "--scope", "state-only"); c != 0 {
		t.Fatalf("peer link scopedb: %s", e)
	}
	if _, e, c := cliRun(t, "", "peer", "link", "--from", ledgerA, "--as", "fullc", "--to", ledgerC, "--access", "readwrite", "--scope", "full", "--allow-sessions"); c != 0 {
		t.Fatalf("peer link fullc: %s", e)
	}

	// 1. Restricted peer: distill --ore top and --ore hygiene MUST fail with E_PEER_SCOPE_DENIED.
	for _, args := range [][]string{
		{"--entity", "scopedb", "distill", "--ore", "top"},
		{"--entity", "scopedb", "distill", "--ore", "hygiene"},
		{"--entity", "scopedb", "distill", "--ore", "hygiene", "--carrier", "peerdoc.md"},
		{"--entity", "scopedb", "distill", "--dismiss", "T-abc123", "--route", "guard"},
		{"--entity", "scopedb", "distill", "--undismiss", "T-abc123"},
		{"--entity", "scopedb", "distill", "--ack-hygiene"},
	} {
		out, errText, c := cliRun(t, "", args...)
		if c == 0 || !strings.Contains(errText, "E_PEER_SCOPE_DENIED") {
			t.Fatalf("%v expected E_PEER_SCOPE_DENIED, got code=%d out=%q err=%q", args, c, out, errText)
		}
	}

	// 2. Even an unrestricted peer MUST be denied cross-entity --carrier and local ore.json mutations (--dismiss/--undismiss/--ack-hygiene).
	for _, args := range [][]string{
		{"--entity", "fullc", "distill", "--ore", "hygiene", "--carrier", "peerdoc.md"},
		{"--entity", "fullc", "distill", "--dismiss", "T-abc123", "--route", "guard"},
		{"--entity", "fullc", "distill", "--undismiss", "T-abc123"},
		{"--entity", "fullc", "distill", "--ack-hygiene"},
	} {
		out, errText, c := cliRun(t, "", args...)
		if c == 0 || !strings.Contains(errText, "E_PEER_SCOPE_DENIED") {
			t.Fatalf("fullc %v expected E_PEER_SCOPE_DENIED, got code=%d out=%q err=%q", args, c, out, errText)
		}
	}
}
