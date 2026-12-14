package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/capture"
	"github.com/tynvik/sula-bio/internal/route"
)

func TestWP4CLIRunIngestReattributeTimerAndContextHealth(t *testing.T) {
	base := isolate(t)
	proj := filepath.Join(base, "proj-wp4")
	proj2 := filepath.Join(base, "proj-wp4-b")
	os.MkdirAll(proj, 0o700)
	os.MkdirAll(proj2, 0o700)
	t.Chdir(proj)

	initOut, errOut, code := cliRun(t, "", "--here", "--json", "init", "--name", "wp4-cli", "--no-git")
	if code != 0 {
		t.Fatalf("init proj: code=%d err=%s", code, errOut)
	}
	var initCfg struct {
		EntityID string `json:"entity_id"`
	}
	if err := json.Unmarshal([]byte(initOut), &initCfg); err != nil || !bio.IsEID2(initCfg.EntityID) {
		t.Fatalf("parse init entity_id: err=%v out=%s", err, initOut)
	}

	// 1. `sula-bio run --entity @here -- <cmd>` injects SULA_BIO_ENTITY, SULA_BIO_CWD, OTEL_RESOURCE_ATTRIBUTES!
	if runtime.GOOS != "windows" {
		t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "service.name=my-tool")
		runOut, runErr, runCode := cliRun(t, "", "run", "--entity", "@here", "--", "/bin/sh", "-c", `printf "%s|%s|%s\n" "$SULA_BIO_ENTITY" "$SULA_BIO_CWD" "$OTEL_RESOURCE_ATTRIBUTES"`)
		if runCode != 0 {
			t.Fatalf("sula-bio run failed: code=%d out=%q err=%q", runCode, runOut, runErr)
		}
		parts := strings.Split(strings.TrimSpace(runOut), "|")
		if len(parts) != 3 {
			t.Fatalf("unexpected run output: %q", runOut)
		}
		if parts[0] != initCfg.EntityID {
			t.Fatalf("SULA_BIO_ENTITY = %q, want %q", parts[0], initCfg.EntityID)
		}
		if !strings.HasSuffix(parts[1], "proj-wp4") {
			t.Fatalf("SULA_BIO_CWD = %q, want suffix proj-wp4", parts[1])
		}
		if !strings.Contains(parts[2], "service.name=my-tool") || !strings.Contains(parts[2], "sula_bio.entity="+initCfg.EntityID) {
			t.Fatalf("OTEL_RESOURCE_ATTRIBUTES = %q, missing preserved service.name or sula_bio.entity", parts[2])
		}
		// Verify child exit code propagation (and that flags after `--` are NOT eaten by extractGlobals).
		_, _, exit42 := cliRun(t, "", "run", "--entity", "@here", "--", "/bin/sh", "-c", "exit 42")
		if exit42 != 42 {
			t.Fatalf("expected child exit code 42, got %d", exit42)
		}
	}

	// 2. `sula-bio ingest --hook claude-jsonl` (Tier B).
	transcript := filepath.Join(os.Getenv("HOME"), ".claude", "projects", "cli-hook-1", "hook-transcript.jsonl")
	os.MkdirAll(filepath.Dir(transcript), 0o700)
	os.WriteFile(transcript, []byte(fmt.Sprintf(`{"type":"user","sessionId":"cli-hook-1","uuid":"h1","timestamp":"2026-12-09T12:00:00Z","cwd":%q,"message":{"role":"user","content":"Ingested via Tier B hook"}}`+"\n", proj)), 0o600)
	hookIn := fmt.Sprintf(`{"transcript_path":%q,"cwd":%q,"session_id":"cli-hook-1"}`, transcript, proj)
	ingOut, ingErr, ingCode := cliRun(t, hookIn, "ingest", "--hook", "claude-jsonl")
	if ingCode != 0 || !strings.Contains(ingOut, "1 appended") {
		t.Fatalf("ingest --hook claude-jsonl: code=%d out=%q err=%q", ingCode, ingOut, ingErr)
	}

	// 3. `sula-bio reattribute` CLI command.
	if _, e2, c2 := cliRun(t, "", "--home", filepath.Join(proj2, ".sula-bio"), "init", "--name", "wp4-cli-b", "--no-git"); c2 != 0 {
		t.Fatalf("init proj2: %s", e2)
	}
	linkedDir := filepath.Join(base, "linked-cli")
	os.MkdirAll(linkedDir, 0o700)
	if _, _, err := route.WriteWorkspaceLink(linkedDir, filepath.Join(proj, ".sula-bio"), os.Getenv("HOME")); err != nil {
		t.Fatal(err)
	}
	turnLine := fmt.Sprintf(`{"format":"sula-bio/turn@1","client":"cli-t","conversation_id":"re-1","turn_index":1,"role":"user","ts":"2026-12-09T12:01:00Z","completeness":"complete","cwd":%q,"content_parts":[{"type":"text","text":"Reattribute CLI proof"}]}`+"\n", linkedDir)
	if out, e, c := cliRun(t, turnLine, "ingest"); c != 0 || !strings.Contains(out, "1 appended") {
		t.Fatalf("ingest direct turn@1: code=%d out=%q err=%q", c, out, e)
	}
	if _, _, err := route.WriteWorkspaceLink(linkedDir, filepath.Join(proj2, ".sula-bio"), os.Getenv("HOME")); err != nil {
		t.Fatal(err)
	}
	reOut, reErr, reCode := cliRun(t, "", "--root", filepath.Join(proj2, ".sula-bio"), "reattribute")
	if reCode != 0 || !strings.Contains(reOut, "purged=1") || !strings.Contains(reOut, "projected=1") {
		t.Fatalf("reattribute CLI: code=%d out=%q err=%q", reCode, reOut, reErr)
	}

	// 4. `sula-bio setup --timer --print --os darwin|linux|windows` (zero live OS installs).
	for _, osName := range []string{"darwin", "linux", "windows"} {
		tOut, tErr, tCode := cliRun(t, "", "setup", "--timer", "--print", "--os", osName)
		if tCode != 0 || !strings.Contains(tOut, "harvest --due") {
			t.Fatalf("setup --timer --print --os %s: code=%d out=%q err=%q", osName, tCode, tOut, tErr)
		}
	}

	// 5. `sula-bio context` Trigger 2' (v1.1.4): stays silent on plain ownerless turns,
	//    and surfaces W_CAPTURE_HEALTH on line 1 for genuine cross-tenant conflicts.
	sp, err := capture.ResolveSpoolPaths(os.Getenv("SULA_BIO_DATA"), os.Getenv("HOME"))
	if err != nil {
		t.Fatal(err)
	}
	if err := capture.SaveSpoolRecord(sp, capture.SpoolRecord{
		Format:    capture.SpoolRecordFormat,
		SpoolRef:  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		SpooledAt: time.Now().UTC().Add(-96 * time.Hour).Format(time.RFC3339),
		Status:    capture.SpoolStatusOwnerless,
		Turn:      capture.TurnV1{Client: "cli", ConversationID: "ownerless", TurnIndex: 1},
	}); err != nil {
		t.Fatal(err)
	}
	ctxQuiet, ctxQErr, ctxQCode := cliRun(t, "", "context")
	if ctxQCode != 0 {
		t.Fatalf("context (quiet) failed: code=%d err=%q", ctxQCode, ctxQErr)
	}
	if strings.Contains(ctxQuiet, bio.WarnCaptureHealth) {
		t.Fatalf("expected silent context for plain ownerless turns, got %q", ctxQuiet)
	}
	if err := capture.SaveSpoolRecord(sp, capture.SpoolRecord{
		Format:          capture.SpoolRecordFormat,
		SpoolRef:        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		SpooledAt:       time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339),
		Status:          capture.SpoolStatusUnattributedTenantConflict,
		ConflictCode:    bio.ErrTenantIsolation,
		ConflictTenants: []string{"tenant-a", "tenant-b"},
		Turn:            capture.TurnV1{Client: "cli", ConversationID: "conflict", TurnIndex: 1},
	}); err != nil {
		t.Fatal(err)
	}
	ctxOut, ctxErr, ctxCode := cliRun(t, "", "context")
	if ctxCode != 0 {
		t.Fatalf("context failed: code=%d err=%q", ctxCode, ctxErr)
	}
	line1, _, _ := strings.Cut(ctxOut, "\n")
	if !strings.Contains(line1, bio.WarnCaptureHealth) || !strings.Contains(line1, "spool triage") {
		t.Fatalf("expected W_CAPTURE_HEALTH on line 1 of `sula-bio context` for conflict, got %q", line1)
	}
}

// TestWP4CLIExternalAdapterTrustApproveAndHarvest proves the full CLI workflow
// for zero-code external adapter takeover: dropping an external descriptor in
// $SULA_BIO_CONFIG/adapters/, approving it via `sula-bio trust approve --host`,
// and running `sula-bio harvest` & `sula-bio ingest --hook` on a sharded path
// with spaces, path-derived conversation_id, and tool-path attribution.
func TestWP4CLIExternalAdapterTrustApproveAndHarvest(t *testing.T) {
	base := isolate(t)
	proj := filepath.Join(base, "my project")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(proj)

	if _, errOut, code := cliRun(t, "", "--here", "--json", "init", "--name", "ext-cli-proj", "--no-git"); code != 0 {
		t.Fatalf("init proj: code=%d err=%s", code, errOut)
	}
	targetFile := filepath.Join(proj, "app.go")
	if err := os.WriteFile(targetFile, []byte("package app\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	shardedRoot := filepath.Join(base, "Client Data")
	t.Setenv("SULA_TEST_CLI_SHARD_ROOT", shardedRoot)
	transcript := filepath.Join(shardedRoot, "shard-01", "sessions", "cli-conv-42", ".logs", "transcript.jsonl")
	if err := os.MkdirAll(filepath.Dir(transcript), 0o700); err != nil {
		t.Fatal(err)
	}
	line := fmt.Sprintf(`{"role":"assistant","ts":"2026-12-10T14:00:00Z","content":"Edited target file.","tool_calls":[{"name":"edit","arguments":%q}]}`+"\n", fmt.Sprintf(`{"path":%q}`, targetFile))
	if err := os.WriteFile(transcript, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgDir := os.Getenv("SULA_BIO_CONFIG")
	extDir := filepath.Join(cfgDir, "adapters")
	if err := os.MkdirAll(extDir, 0o700); err != nil {
		t.Fatal(err)
	}
	extFile := filepath.Join(extDir, "cli-sharded.json")
	extDesc := `{
  "format": "sula-bio/adapter@1",
  "name": "cli-sharded",
  "client": "cli-sharded",
  "file_format": "jsonl",
  "paths": [
    "${SULA_TEST_CLI_SHARD_ROOT}/*/sessions/{conversation_id}/.logs/transcript.jsonl"
  ],
  "retention_days": 30,
  "requires": [],
  "fields": {
    "role": ["/role"],
    "content": ["/content"],
    "ts": ["/ts"],
    "paths_touched_from": ["/tool_calls/**/path"],
    "tool_calls_from": ["/tool_calls/*"]
  }
}`
	if err := os.WriteFile(extFile, []byte(extDesc), 0o600); err != nil {
		t.Fatal(err)
	}

	// Before approval: harvest reports E_TRUST_UNAPPROVED notice and 0 appended turns.
	hPre, hPreErr, hPreCode := cliRun(t, "", "harvest", "--source", "cli-sharded")
	if hPreCode != 0 || !strings.Contains(hPre, "E_TRUST_UNAPPROVED") || !strings.Contains(hPre, "0 appended") {
		t.Fatalf("expected unapproved notice before trust approve: code=%d out=%q err=%q", hPreCode, hPre, hPreErr)
	}

	// Approve via `sula-bio trust approve --host`.
	if aOut, aErr, aCode := cliRun(t, "", "trust", "approve", "--host", "--kind", "adapter", "--name", "cli-sharded", "--file", extFile); aCode != 0 || !strings.Contains(aOut, "approved adapter cli-sharded") {
		t.Fatalf("trust approve --host failed: code=%d out=%q err=%q", aCode, aOut, aErr)
	}

	// Harvest discovers, extracts path-derived conversation_id, and attributes via nested tool arg!
	hOut, hErr, hCode := cliRun(t, "", "harvest", "--source", "cli-sharded")
	if hCode != 0 || !strings.Contains(hOut, "1 appended") || !strings.Contains(hOut, "cli-sharded-cli-conv-42") {
		t.Fatalf("harvest after trust approve failed: code=%d out=%q err=%q", hCode, hOut, hErr)
	}

	// Also verify `sula-bio ingest --hook cli-sharded` on a nested sub-path inside the adapter's root,
	// while rejecting arbitrary paths outside any allowed adapter root (E_FS_UNSAFE).
	hookFile := filepath.Join(shardedRoot, "Arbitrary Dir", "other-conv", ".logs", "transcript.jsonl")
	if err := os.MkdirAll(filepath.Dir(hookFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hookFile, []byte(`{"role":"user","ts":"2026-12-10T14:01:00Z","content":"CLI hook on external adapter"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hookJSON := fmt.Sprintf(`{"transcript_path":%q,"cwd":%q,"conversation_id":"cli-hook-99"}`, hookFile, proj)
	iOut, iErr, iCode := cliRun(t, hookJSON, "ingest", "--hook", "cli-sharded")
	if iCode != 0 || !strings.Contains(iOut, "1 appended") || !strings.Contains(iOut, "cli-sharded-cli-hook-99") {
		t.Fatalf("ingest --hook cli-sharded failed: code=%d out=%q err=%q", iCode, iOut, iErr)
	}
	outsideFile := filepath.Join(base, "outside-secret.jsonl")
	if err := os.WriteFile(outsideFile, []byte(`{"role":"user","ts":"2026-12-10T14:02:00Z","content":"Should not be read"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badHookJSON := fmt.Sprintf(`{"transcript_path":%q,"cwd":%q,"conversation_id":"evil-hook"}`, outsideFile, proj)
	if _, badErr, badCode := cliRun(t, badHookJSON, "ingest", "--hook", "cli-sharded"); badCode == 0 || !strings.Contains(badErr, bio.ErrFSUnsafe) {
		t.Fatalf("expected E_FS_UNSAFE for hook transcript outside allowed roots, got code=%d err=%q", badCode, badErr)
	}
}
