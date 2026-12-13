package capture

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestFoundationDecouplingShardedDriftZeroCodeChange is the foundational decoupling
// litmus proof: when an arbitrary client relocates its transcripts to an unknown
// multi-level sharded directory with spaces and omits conversation_id/workspace_uris
// from JSONL lines, Sula Bio absorbs the drift with ZERO source changes via:
//  1. Tier A push-based spool/inbox/ (turn@1 & OTLP-JSON),
//  2. Tier B `ingest --hook <adapter>` on arbitrary sharded paths with spaces,
//  3. Tier C purely external `$SULA_BIO_CONFIG/adapters/<custom>.json` + trust.json
//     (env-expanded multi-segment */** globs, path-derived conversation_id, recursive
//     JSON pointer + JSON-string tool arg descent + embedded file:// URI attribution),
//  4. Host-approved override/disable of stale built-in descriptors clearing capture_health.
func TestFoundationDecouplingShardedDriftZeroCodeChange(t *testing.T) {
	// Use a short isolated temp root so the test fixture path itself never collides
	// with high-entropy secret detection on Windows backslash-delimited paths (S0-2).
	base, err := os.MkdirTemp("", "sb-fd-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	fakeHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "config")
	dataDir := filepath.Join(base, "data")
	extAdaptersDir := filepath.Join(cfgDir, "adapters")
	for _, d := range []string{fakeHome, cfgDir, dataDir, extAdaptersDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	svc := &bio.Service{}
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)

	// Target project directory WITH a space in its path to verify URI & path handling.
	repoDir := filepath.Join(base, "work space", "my repo")
	targetEID, targetLedger := initTestEntity(t, svc, repoDir, "decoupled-repo", "", true)
	if err := os.MkdirAll(filepath.Join(repoDir, "cmd"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "internal"), 0o700); err != nil {
		t.Fatal(err)
	}
	mainGo := filepath.Join(repoDir, "cmd", "main.go")
	coreGo := filepath.Join(repoDir, "internal", "core.go")
	readmeMD := filepath.Join(repoDir, "README.md")
	for _, f := range []string{mainGo, coreGo, readmeMD} {
		if err := os.WriteFile(f, []byte("// fixture\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// -------------------------------------------------------------------------
	// 1. Tier A: Push-based spool/inbox/ has zero client filesystem coupling.
	// -------------------------------------------------------------------------
	sp, err := ResolveSpoolPaths(dataDir, fakeHome)
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.ensureDirs(); err != nil {
		t.Fatal(err)
	}
	inboxLine := fmt.Sprintf(
		`{"format":"sula-bio/turn@1","client":"push-client","conversation_id":"tier-a-1","turn_index":1,"role":"user","ts":"2026-12-10T13:50:00Z","completeness":"complete","cwd":%q,"content_parts":[{"type":"text","text":"Tier A push turn with zero client path knowledge"}]}`+"\n",
		repoDir,
	)
	if err := os.WriteFile(filepath.Join(sp.Inbox, "push-turn.jsonl"), []byte(inboxLine), 0o600); err != nil {
		t.Fatal(err)
	}
	repA, err := Harvest(ctx, svc, HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{targetLedger},
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Tier A Harvest failed: %v", err)
	}
	if repA.Inbox.TurnsSpooled != 1 || repA.TurnsAppended != 1 {
		t.Fatalf("Tier A expected 1 spooled & 1 projected turn, got %+v", repA)
	}

	// -------------------------------------------------------------------------
	// 2. Tier B: `IngestHook` accepts ANY unknown sharded path with spaces and
	//    propagates hook cwd / workspace_uris / conversation_id when JSONL lines omit them.
	// -------------------------------------------------------------------------
	hookShardFile := filepath.Join(base, "App Support", "Unknown Wrapper", "shard-9f3a", "sub", "conv-hook-42", ".logs", "transcript.jsonl")
	if err := os.MkdirAll(filepath.Dir(hookShardFile), 0o700); err != nil {
		t.Fatal(err)
	}
	// JSONL lines intentionally omit conversation_id, cwd, and workspace_uris!
	hookLines := strings.Join([]string{
		`{"role":"user","ts":"2026-12-10T13:51:00Z","content":"Hook user turn without inline metadata"}`,
		`{"role":"assistant","ts":"2026-12-10T13:52:00Z","content":"Hook assistant turn inheriting payload context"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(hookShardFile, []byte(hookLines), 0o600); err != nil {
		t.Fatal(err)
	}
	hookPayload := fmt.Sprintf(
		`{"transcript_path":%q,"cwd":%q,"workspace_uris":[%q],"conversation_id":"conv-hook-42"}`,
		hookShardFile, repoDir, store.PathToFileURI(repoDir),
	)
	repB, err := IngestHook(ctx, svc, "agy-jsonl", strings.NewReader(hookPayload), HarvestOptions{
		UserHome:         fakeHome,
		HostConfigDir:    cfgDir,
		HostDataDir:      dataDir,
		ExtraLedgers:     []string{targetLedger},
		ExtraHarvestDirs: []string{filepath.Join(base, "App Support")},
		LookPath:         func(string) (string, error) { return "", os.ErrNotExist },
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Tier B IngestHook failed: %v", err)
	}
	if repB.TurnsSpooled != 2 || repB.TurnsAppended != 2 {
		t.Fatalf("Tier B expected 2 spooled & 2 appended turns, got %+v", repB)
	}
	if !slices.Contains(repB.Sessions, "agy-conv-hook-42") {
		t.Fatalf("Tier B expected session agy-conv-hook-42 from hook conversation_id, got %v", repB.Sessions)
	}

	// -------------------------------------------------------------------------
	// 3. Tier C: Purely external `$SULA_BIO_CONFIG/adapters/ext-sharded.json` +
	//    trust.json approval — ZERO source code changes:
	//    (a) $HOME + ${SULA_TEST_CLIENT_DIR} env expansion, spaces, multi-segment */**,
	//        fail-closed on unset env vars, and zero symlink traversal;
	//    (b) Path-derived conversation_id via BOTH `{conversation_id}` path template
	//        AND `conversation_id_from_path: "parent:2"`;
	//    (c) Nested / recursive path attribution when workspace_uris & cwd are absent:
	//        embedded file:// URIs in content + stringified JSON tool args + nested tool args.
	// -------------------------------------------------------------------------
	envClientRoot := filepath.Join(base, "External Client Data")
	t.Setenv("SULA_TEST_CLIENT_DIR", envClientRoot)
	t.Setenv("SULA_TEST_UNSET_ENV_VAR_XYZ", "")

	// File 1: under $HOME/Library/Application Support/SomeWrapper/*/brain/{conversation_id}/.system_generated/logs/transcript.jsonl
	shardedTemplateFile := filepath.Join(fakeHome, "Library", "Application Support", "SomeWrapper", "shard-alpha", "brain", "conv-template-77", ".system_generated", "logs", "transcript.jsonl")
	if err := os.MkdirAll(filepath.Dir(shardedTemplateFile), 0o700); err != nil {
		t.Fatal(err)
	}
	// JSONL lines have NO conversation_id, NO cwd, NO workspace_uris!
	// Turn 1: embedded file:// URI inside markdown text in content.
	// Turn 2: JSON-encoded string tool arguments with nested path.
	// Turn 3: deeply nested array object tool arguments with target_path.
	templateTurns := strings.Join([]string{
		fmt.Sprintf(`{"role":"user","ts":"2026-12-10T13:53:00Z","content":"Please review [main.go](%s) for safety."}`, store.PathToFileURI(mainGo)),
		fmt.Sprintf(`{"role":"assistant","ts":"2026-12-10T13:54:00Z","content":"Inspecting core implementation.","tool_calls":[{"name":"read_file","arguments":%q}]}`, fmt.Sprintf(`{"nested":{"path":%q}}`, coreGo)),
		fmt.Sprintf(`{"role":"assistant","ts":"2026-12-10T13:55:00Z","content":"Updating documentation.","tool_calls":[{"name":"patch_files","input":{"files":[{"target_path":%q}]}}]}`, readmeMD),
	}, "\n") + "\n"
	if err := os.WriteFile(shardedTemplateFile, []byte(templateTurns), 0o600); err != nil {
		t.Fatal(err)
	}

	// File 2: under ${SULA_TEST_CLIENT_DIR}/*/sessions/*/.logs/transcript.jsonl (parent:2 -> conv-parent-88)
	// Includes a context header line with an embedded file:// URI + a follow-up turn with no inline path!
	shardedParentFile := filepath.Join(envClientRoot, "shard-beta", "sessions", "conv-parent-88", ".logs", "transcript.jsonl")
	if err := os.MkdirAll(filepath.Dir(shardedParentFile), 0o700); err != nil {
		t.Fatal(err)
	}
	parentTurns := strings.Join([]string{
		fmt.Sprintf(`{"type":"session_context","summary":"Active repo root: %s"}`, store.PathToFileURI(repoDir)),
		`{"role":"user","ts":"2026-12-10T13:56:00Z","content":"Run tests on this repository."}`,
	}, "\n") + "\n"
	if err := os.WriteFile(shardedParentFile, []byte(parentTurns), 0o600); err != nil {
		t.Fatal(err)
	}

	// Plant a symlinked directory inside the wildcard tree to prove zero symlink traversal.
	if runtime.GOOS != "windows" {
		outsideDir := filepath.Join(base, "outside-secret", "sessions", "conv-evil", ".logs")
		if err := os.MkdirAll(outsideDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outsideDir, "transcript.jsonl"), []byte(parentTurns), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Symlink(filepath.Join(base, "outside-secret"), filepath.Join(envClientRoot, "shard-symlink"))
	}

	extAdapterRaw := []byte(`{
  "format": "sula-bio/adapter@1",
  "name": "ext-sharded",
  "client": "sharded-client",
  "description": "External zero-code descriptor for multi-level sharded client directories.",
  "file_format": "jsonl",
  "paths": [
    "$HOME/Library/Application Support/SomeWrapper/*/brain/{conversation_id}/.system_generated/logs/transcript.jsonl",
    "${SULA_TEST_CLIENT_DIR}/*/sessions/*/.logs/transcript.jsonl",
    "${SULA_TEST_UNSET_ENV_VAR_XYZ}/*/sessions/*/.logs/transcript.jsonl"
  ],
  "conversation_id_from_path": "parent:2",
  "retention_days": 30,
  "requires": [],
  "context_selectors": [
    {
      "field_equals": {"/type": "session_context"},
      "file_uris_from": ["/summary"]
    }
  ],
  "fields": {
    "role": ["/role"],
    "content": ["/content"],
    "ts": ["/ts"],
    "paths_touched_from": [
      "/tool_calls/**/path",
      "/tool_calls/**/target_path"
    ],
    "file_uris_from": ["/content"],
    "tool_calls_from": ["/tool_calls/*"]
  }
}`)
	extAdapterPath := filepath.Join(extAdaptersDir, "ext-sharded.json")
	if err := os.WriteFile(extAdapterPath, extAdapterRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Before trust approval: must be skipped with E_TRUST_UNAPPROVED.
	loadedUnapproved, err := LoadAdapters(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadedUnapproved.FindAdapter("ext-sharded"); err == nil || bio.ErrorPayload(err).Code != bio.ErrTrustUnapproved {
		t.Fatalf("expected E_TRUST_UNAPPROVED before approval, got %v", err)
	}

	// Approve external adapter in $SULA_BIO_CONFIG/trust.json.
	if _, err := ApproveTrustItem(filepath.Join(cfgDir, "trust.json"), "adapter", "ext-sharded", extAdapterRaw, now); err != nil {
		t.Fatalf("ApproveTrustItem(ext-sharded): %v", err)
	}

	// Verify discovery matches ONLY the two regular files (skips symlinked dir & unset env var).
	loadedApproved, err := LoadAdapters(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	extDesc, err := loadedApproved.FindAdapter("ext-sharded")
	if err != nil {
		t.Fatalf("FindAdapter(ext-sharded) after approval: %v", err)
	}
	discovered := DiscoverAdapterFiles(extDesc, fakeHome)
	if len(discovered) != 2 {
		t.Fatalf("expected 2 discovered files (skipping symlink & unset env), got %d: %v", len(discovered), discovered)
	}

	repC, err := Harvest(ctx, svc, HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{targetLedger},
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Tier C Harvest failed: %v", err)
	}
	// 3 turns from File 1 ({conversation_id}) + 1 turn from File 2 (parent:2 + context_selector file_uris_from) = 4 projected turns!
	if repC.TurnsSpooled != 4 || repC.TurnsAppended != 4 {
		t.Fatalf("Tier C expected 4 spooled & 4 projected turns, got %+v", repC)
	}
	if !slices.Contains(repC.Sessions, "sharded-client-conv-template-77") {
		t.Fatalf("expected path-template session sharded-client-conv-template-77, got %v", repC.Sessions)
	}
	if !slices.Contains(repC.Sessions, "sharded-client-conv-parent-88") {
		t.Fatalf("expected parent:2 session sharded-client-conv-parent-88, got %v", repC.Sessions)
	}

	// Verify Tier B hook ALSO works with an approved external adapter!
	extHookFile := filepath.Join(base, "Another Sharded Root", "s-99", "conv-ext-hook", ".logs", "transcript.jsonl")
	if err := os.MkdirAll(filepath.Dir(extHookFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extHookFile, []byte(`{"role":"user","ts":"2026-12-10T13:57:00Z","content":"Tier B hook using external adapter"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	extHookPayload := fmt.Sprintf(`{"transcript_path":%q,"cwd":%q}`, extHookFile, repoDir)
	repBExt, err := IngestHook(ctx, svc, "ext-sharded", strings.NewReader(extHookPayload), HarvestOptions{
		UserHome:         fakeHome,
		HostConfigDir:    cfgDir,
		HostDataDir:      dataDir,
		ExtraLedgers:     []string{targetLedger},
		ExtraHarvestDirs: []string{filepath.Join(base, "Another Sharded Root")},
		Now:              func() time.Time { return now },
	})
	if err != nil || repBExt.TurnsAppended != 1 || !slices.Contains(repBExt.Sessions, "sharded-client-conv-ext-hook") {
		t.Fatalf("Tier B IngestHook(ext-sharded) failed: rep=%+v err=%v", repBExt, err)
	}

	// Verify all sessions landed in targetEntity's PrivateRoot(eid)/sessions/ and pass sbverify.py!
	h, err := store.OpenHomeWithOptions(targetLedger, store.OpenHomeOptions{
		ForWrite:      false,
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		h.Close()
		t.Fatal(err)
	}
	sessions, err := bio.LoadAllSessions(h, cfg)
	h.Close()
	if err != nil {
		t.Fatal(err)
	}
	totalTurns := 0
	for _, s := range sessions {
		for _, turn := range s.Turns {
			if turn.EntityID != targetEID {
				t.Fatalf("turn entity_id = %s, want %s", turn.EntityID, targetEID)
			}
			totalTurns++
		}
	}
	// 1 (Tier A) + 2 (Tier B builtin) + 3 (Tier C template) + 1 (Tier C parent:2) + 1 (Tier B ext) = 8 turns
	if totalTurns != 8 {
		t.Fatalf("expected 8 total projected turns in PrivateRoot(eid)/sessions/, got %d across %d sessions", totalTurns, len(sessions))
	}
	crossVerifyLedgerWithPython(t, targetLedger)

	// -------------------------------------------------------------------------
	// 4. Builtin Adapter Override & Disable:
	//    Host override in `$SULA_BIO_CONFIG/adapters/agy-jsonl.json` (approved in
	//    trust.json) cleanly disables stale builtin paths and clears W_CAPTURE_HEALTH
	//    + stale DegradedAdapters, OR redirects discovery to a new sharded directory!
	// -------------------------------------------------------------------------
	staleBuiltinFile := filepath.Join(fakeHome, ".gemini", "antigravity", "conversations", "stale-old.jsonl")
	if err := os.MkdirAll(filepath.Dir(staleBuiltinFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staleBuiltinFile, []byte(`{"role":"user","content":"stale uncaptured file"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := now.Add(-48 * time.Hour)
	if err := os.Chtimes(staleBuiltinFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	// Record stale degraded telemetry in health.json as if agy-jsonl previously lacked sqlite3.
	hs := LoadHealthState(sp)
	hs.Adapters["agy-jsonl"] = AdapterHealthState{
		Adapter:        "agy-jsonl",
		LastCaptureAt:  now.Add(-96 * time.Hour).Format(time.RFC3339),
		RetentionDays:  30,
		Degraded:       true,
		DegradedReason: "optional dependency unavailable (sqlite3)",
	}
	if err := SaveHealthState(sp, hs); err != nil {
		t.Fatal(err)
	}

	// Before override: EvaluateCaptureHealth MUST alarm on stale agy-jsonl!
	healthBefore := EvaluateCaptureHealth(cfgDir, dataDir, fakeHome, now)
	if healthBefore.Healthy || !slices.Contains(healthBefore.LaggingSources, "agy-jsonl") || !slices.Contains(healthBefore.DegradedAdapters, "agy-jsonl") {
		t.Fatalf("expected W_CAPTURE_HEALTH & degraded agy-jsonl before override, got %+v", healthBefore)
	}

	// Disable builtin agy-jsonl via trust-approved host override!
	disableOverride := []byte(`{
  "format": "sula-bio/adapter@1",
  "name": "agy-jsonl",
  "disabled": true
}`)
	overridePath := filepath.Join(extAdaptersDir, "agy-jsonl.json")
	if err := os.WriteFile(overridePath, disableOverride, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ApproveTrustItem(filepath.Join(cfgDir, "trust.json"), "adapter", "agy-jsonl", disableOverride, now); err != nil {
		t.Fatal(err)
	}

	healthAfterDisable := EvaluateCaptureHealth(cfgDir, dataDir, fakeHome, now)
	if !healthAfterDisable.Healthy || len(healthAfterDisable.LaggingSources) != 0 || slices.Contains(healthAfterDisable.DegradedAdapters, "agy-jsonl") {
		t.Fatalf("expected healthy & cleared degraded status after disabling builtin agy-jsonl, got %+v", healthAfterDisable)
	}

	// Harvest must skip disabled agy-jsonl and prune its stale health entry.
	repDisabled, err := Harvest(ctx, svc, HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		Source:        "agy-jsonl",
		ExtraLedgers:  []string{targetLedger},
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Harvest after disable failed: %v", err)
	}
	if _, ran := repDisabled.Adapters["agy-jsonl"]; ran {
		t.Fatalf("disabled agy-jsonl must not run during Harvest, got %+v", repDisabled.Adapters)
	}

	// Now replace the override to REDIRECT agy-jsonl to a brand-new sharded directory!
	redirectRoot := filepath.Join(base, "Migrated Store")
	t.Setenv("SULA_TEST_REDIRECT_DIR", redirectRoot)
	redirectFile := filepath.Join(redirectRoot, "sandbox-01", "conv-migrated-55", ".logs", "transcript.jsonl")
	if err := os.MkdirAll(filepath.Dir(redirectFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(redirectFile, []byte(fmt.Sprintf(`{"role":"user","ts":"2026-12-10T13:58:00Z","content":"Redirected builtin adapter capture for %s"}`+"\n", store.PathToFileURI(readmeMD))), 0o600); err != nil {
		t.Fatal(err)
	}
	redirectOverride := []byte(`{
  "format": "sula-bio/adapter@1",
  "name": "agy-jsonl",
  "client": "agy",
  "file_format": "jsonl",
  "paths": [
    "${SULA_TEST_REDIRECT_DIR}/*/{conversation_id}/.logs/transcript.jsonl"
  ],
  "retention_days": 30,
  "requires": [],
  "fields": {
    "role": ["/role"],
    "content": ["/content"],
    "ts": ["/ts"],
    "file_uris_from": ["/content"]
  }
}`)
	if err := os.WriteFile(overridePath, redirectOverride, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ApproveTrustItem(filepath.Join(cfgDir, "trust.json"), "adapter", "agy-jsonl", redirectOverride, now); err != nil {
		t.Fatal(err)
	}

	repRedirect, err := Harvest(ctx, svc, HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		Source:        "agy-jsonl",
		ExtraLedgers:  []string{targetLedger},
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Harvest redirected agy-jsonl failed: %v", err)
	}
	if repRedirect.TurnsAppended != 1 || !slices.Contains(repRedirect.Sessions, "agy-conv-migrated-55") {
		t.Fatalf("expected 1 appended turn for redirected session agy-conv-migrated-55, got %+v", repRedirect)
	}
	// Stale old file must NOT be scanned or trigger health warnings after redirect!
	healthAfterRedirect := EvaluateCaptureHealth(cfgDir, dataDir, fakeHome, now)
	if !healthAfterRedirect.Healthy {
		t.Fatalf("expected healthy capture_health after redirecting agy-jsonl away from stale dir, got %+v", healthAfterRedirect)
	}
}

// TestCaptureNoHighEntropySecretLeakInSpoolCursorOrSession verifies S0-2 end-to-end:
// an unknown-prefix high-entropy sentinel embedded in standalone text, raw/JSON Windows
// paths, tool args, or transcript filenames is 100% absent from spool, cursors, and
// persisted session files while legitimate project attribution succeeds.
func TestCaptureNoHighEntropySecretLeakInSpoolCursorOrSession(t *testing.T) {
	base, err := os.MkdirTemp("", "sb-s02-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })

	fakeHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	projDir := filepath.Join(base, "proj-alpha")
	for _, d := range []string{fakeHome, cfgDir, dataDir, projDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	svc := &bio.Service{}
	ctx := context.Background()
	now := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)

	ledger := filepath.Join(projDir, ".sula-bio")
	if _, err := svc.InitializeV3(ctx, ledger, bio.ConfigV3{
		DisplayName: "proj-alpha",
		EntityKind:  "project",
		AttachedTo:  bio.Attachment{Type: "directory", Path: ".."},
	}, true); err != nil {
		t.Fatal(err)
	}

	sentinel := "a9K7mP2qR8vX4zB1nC6wF3yH5jL0tD9sE2uG4kN8pQ"
	claudeDir := filepath.Join(fakeHome, ".claude", "projects", "p-"+sentinel)
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	transcript := filepath.Join(claudeDir, "s1.jsonl")
	line := map[string]any{
		"type":      "user",
		"sessionId": "conv-s02-test",
		"cwd":       projDir,
		"timestamp": now.Format(time.RFC3339),
		"message": map[string]any{
			"role":    "user",
			"content": `Check C:\Users\alice\` + sentinel + `\secret.txt and raw ` + sentinel,
		},
	}
	rawLine, _ := json.Marshal(line)
	if err := os.WriteFile(transcript, append(rawLine, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := Harvest(ctx, svc, HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		Source:        "claude-jsonl",
		ExtraLedgers:  []string{ledger},
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Harvest failed: %v", err)
	}
	if rep.TurnsAppended != 1 {
		t.Fatalf("legitimate project attribution failed: expected 1 turn appended, got %+v", rep)
	}

	// Scan EVERY persisted file under dataDir (spool + cursors + health) and ledger (sessions + local)
	// and assert the raw high-entropy sentinel NEVER appears anywhere on disk!
	for _, root := range []string{dataDir, ledger} {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			b, rErr := os.ReadFile(p)
			if rErr != nil {
				return nil
			}
			if strings.Contains(string(b), sentinel) {
				t.Fatalf("S0-2 LEAK: raw high-entropy sentinel persisted in %s", p)
			}
			return nil
		})
	}
}
