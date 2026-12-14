package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/capture"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestWP4ReadPathZeroWriteAndCaptureHealthDeadMansSwitch proves:
//  1. Every MCP read tool (bio_context, bio_describe, bio_world, bio_associate,
//     bio_recall, bio_laws, bio_status, bio_session_show, bio_session_search,
//     bio_trace) executes ZERO ledger writes (store.WriteCount delta == 0,
//     tree hash identical, AND succeeds on chmod 0500 read-only ledger) even
//     while pending unharvested files sit in spool/inbox/ and ~/.claude/projects/.
//  2. bio_checkpoint (Tier D) appends a structured checkpoint turn.
//  3. capture_health Operational Dead-Man's Switch surfaces single-line
//     W_CAPTURE_HEALTH on line 1 of bio_context for all 3 triggers (>24h mtime lag,
//     >72h / >=45d unattributed spool backlog, <7d vendor retention remaining),
//     and stays completely silent when healthy.
func TestWP4ReadPathZeroWriteAndCaptureHealthDeadMansSwitch(t *testing.T) {
	e := setup(t)
	cfgDir := filepath.Join(e.config, "sula-bio")
	dataDir := filepath.Join(e.base, "sula-data")
	os.MkdirAll(cfgDir, 0o700)
	os.MkdirAll(dataDir, 0o700)

	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	e.svc.Clock = func() time.Time { return now }

	// Seed one entry and one Tier D bio_checkpoint turn first (via write tools).
	eng := e.engine(t, route.Full)
	eng.HostConfigDir = cfgDir
	eng.HostDataDir = dataDir

	recRes, err := eng.Call(context.Background(), "bio_record", json.RawMessage(`{
		"entity":"@here","kind":"decision","topic":"architecture","source_type":"told:agent",
		"title":"Read purity invariant","body":"MCP reads never write to ledger files.",
		"idempotency_key":"wp4-read-purity-1"
	}`))
	if err != nil {
		t.Fatalf("bio_record: %v", err)
	}
	recID := recRes.(bio.Receipt).ID

	cpRes, err := eng.Call(context.Background(), "bio_checkpoint", json.RawMessage(`{
		"entity":"@here","session_id":"wp4-cp-sess","summary":"Checkpoint before read-purity lock",
		"idempotency_key":"wp4-cp-1"
	}`))
	if err != nil {
		t.Fatalf("bio_checkpoint: %v", err)
	}
	if cpRes.(bio.SessionAppendReceipt).TurnSeq != 1 {
		t.Fatalf("unexpected bio_checkpoint receipt: %+v", cpRes)
	}

	// Place pending unharvested files in BOTH spool/inbox/ and ~/.claude/projects/!
	sp, err := capture.ResolveSpoolPaths(dataDir, e.home)
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(sp.Inbox, 0o700)
	pendingInbox := fmt.Sprintf(`{"format":"sula-bio/turn@1","client":"inbox-test","conversation_id":"pending-1","turn_index":1,"role":"user","ts":"2026-12-09T11:55:00Z","completeness":"complete","cwd":%q,"content_parts":[{"type":"text","text":"Pending inbox turn must NOT be harvested on read"}]}`+"\n", e.project)
	os.WriteFile(filepath.Join(sp.Inbox, "pending.jsonl"), []byte(pendingInbox), 0o600)

	claudeDir := filepath.Join(e.home, ".claude", "projects", "demo")
	os.MkdirAll(claudeDir, 0o700)
	claudeFile := filepath.Join(claudeDir, "active.jsonl")
	os.WriteFile(claudeFile, []byte(fmt.Sprintf(`{"type":"user","sessionId":"unread-1","uuid":"u1","timestamp":"2026-12-09T11:55:00Z","cwd":%q,"message":{"role":"user","content":"Unharvested transcript must NOT be scraped on read"}}`+"\n", e.project)), 0o600)
	os.Chtimes(claudeFile, now.Add(-1*time.Hour), now.Add(-1*time.Hour))

	// Lock the entire project ledger read-only (0500) to prove kernel-enforced zero writes too!
	ledgerDir := filepath.Join(e.project, ".sula-bio")
	privateDir := filepath.Join(ledgerDir, "private")
	localDir := filepath.Join(privateDir, "local")
	_ = os.Chmod(localDir, 0o500)
	_ = os.Chmod(privateDir, 0o500)
	_ = os.Chmod(ledgerDir, 0o500)
	t.Cleanup(func() {
		_ = os.Chmod(ledgerDir, 0o700)
		_ = os.Chmod(privateDir, 0o700)
		_ = os.Chmod(localDir, 0o700)
	})

	writesBefore := store.WriteCount()
	treeBefore := tree(t, ledgerDir)

	readCalls := []struct {
		name string
		args map[string]any
	}{
		{"bio_context", map[string]any{}},
		{"bio_describe", map[string]any{"entity": "@here"}},
		{"bio_world", map[string]any{"entity": "@here"}},
		{"bio_associate", map[string]any{"entity": "@here", "cues": []string{"Read purity"}}},
		{"bio_recall", map[string]any{"entity": "@here", "query": "purity"}},
		{"bio_laws", map[string]any{"entity": "@here"}},
		{"bio_status", map[string]any{"entity": "@here"}},
		{"bio_session_show", map[string]any{"entity": "@here", "session_id": "wp4-cp-sess"}},
		{"bio_session_search", map[string]any{"entity": "@here", "query": "Checkpoint"}},
		{"bio_trace", map[string]any{"entity": "@here", "target": recID}},
	}
	for _, tc := range readCalls {
		rawArgs, _ := json.Marshal(tc.args)
		if _, err := eng.Call(context.Background(), tc.name, rawArgs); err != nil {
			t.Fatalf("MCP read tool %s failed on read-only ledger: %v", tc.name, err)
		}
	}

	if gotWrites := store.WriteCount() - writesBefore; gotWrites != 0 {
		t.Fatalf("READ PURITY VIOLATION: %d store write(s) occurred during MCP read calls!", gotWrites)
	}
	if after := tree(t, ledgerDir); after != treeBefore {
		t.Fatalf("READ PURITY VIOLATION: ledger directory bytes changed during MCP read calls!\n%s", diffTree(treeBefore, after))
	}
	// Pending inbox file MUST still sit untouched in spool/inbox/!
	if _, err := os.Stat(filepath.Join(sp.Inbox, "pending.jsonl")); err != nil {
		t.Fatalf("READ PURITY VIOLATION: pending inbox file was consumed on read: %v", err)
	}

	// Restore writable mode for subsequent setup helpers.
	_ = os.Chmod(ledgerDir, 0o700)
	_ = os.Chmod(privateDir, 0o700)
	_ = os.Chmod(localDir, 0o700)

	// --- capture_health Dead-Man's Switch Proofs ---
	callContext := func() map[string]any {
		res, err := eng.Call(context.Background(), "bio_context", json.RawMessage(`{}`))
		if err != nil {
			t.Fatalf("bio_context: %v", err)
		}
		return res.(map[string]any)
	}
	firstLine := func(m map[string]any) string {
		txt, _ := m["text"].(string)
		line, _, _ := strings.Cut(txt, "\n")
		return line
	}

	// 0. Healthy state (last_capture_at within 2h, recent file, no old unattributed spool): completely silent!
	if err := capture.SaveHealthState(sp, capture.HealthStateFile{
		LastHarvestAt: now.Add(-2 * time.Hour).Format(time.RFC3339),
		Adapters: map[string]capture.AdapterHealthState{
			"claude-jsonl": {
				Adapter:       "claude-jsonl",
				LastCaptureAt: now.Add(-2 * time.Hour).Format(time.RFC3339),
				RetentionDays: 30,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	healthyCtx := callContext()
	if _, hasHealth := healthyCtx["capture_health"]; hasHealth {
		t.Fatalf("expected silent capture_health when healthy, got %+v", healthyCtx["capture_health"])
	}
	if strings.Contains(healthyCtx["text"].(string), bio.WarnCaptureHealth) {
		t.Fatalf("expected no W_CAPTURE_HEALTH in text when healthy: %s", healthyCtx["text"])
	}

	// Trigger 1: Source file mtime newer than last_capture_at by > 24 hours.
	if err := capture.SaveHealthState(sp, capture.HealthStateFile{
		LastHarvestAt: now.Add(-48 * time.Hour).Format(time.RFC3339),
		Adapters: map[string]capture.AdapterHealthState{
			"claude-jsonl": {
				Adapter:       "claude-jsonl",
				LastCaptureAt: now.Add(-48 * time.Hour).Format(time.RFC3339),
				RetentionDays: 30,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	os.Chtimes(claudeFile, now.Add(-1*time.Hour), now.Add(-1*time.Hour)) // 47h ahead of last_capture_at!
	lagCtx := callContext()
	if line1 := firstLine(lagCtx); !strings.Contains(line1, bio.WarnCaptureHealth) || !strings.Contains(line1, ">24h") {
		t.Fatalf("Trigger 1 (>24h mtime lag) missing on line 1 of bio_context: %q", line1)
	}
	if _, ok := lagCtx["capture_health"]; !ok {
		t.Fatal("Trigger 1 missing structured capture_health field")
	}

	// Trigger 2' (v1.1.4): Plain ownerless/unresolved does NOT alarm globally on bio_context;
	// genuine cross-tenant CONFLICT alarms immediately with actionable `sula-bio spool triage` hint.
	os.Remove(claudeFile) // isolate Trigger 2'
	plainRec := capture.SpoolRecord{
		Format:    capture.SpoolRecordFormat,
		SpoolRef:  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		SpooledAt: now.Add(-80 * time.Hour).Format(time.RFC3339),
		Status:    capture.SpoolStatusOwnerless,
		Turn:      capture.TurnV1{Client: "test", ConversationID: "c1", TurnIndex: 1},
	}
	if err := capture.SaveSpoolRecord(sp, plainRec); err != nil {
		t.Fatal(err)
	}
	silentCtx := callContext()
	if strings.Contains(firstLine(silentCtx), bio.WarnCaptureHealth) {
		t.Fatalf("Trigger 2' must stay silent for plain ownerless records on bio_context, got %q", firstLine(silentCtx))
	}

	conflictRec := capture.SpoolRecord{
		Format:          capture.SpoolRecordFormat,
		SpoolRef:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		SpooledAt:       now.Add(-2 * time.Hour).Format(time.RFC3339),
		Status:          capture.SpoolStatusUnattributedTenantConflict,
		ConflictCode:    bio.ErrTenantIsolation,
		ConflictTenants: []string{"alpha", "beta"},
		Turn:            capture.TurnV1{Client: "test", ConversationID: "c1", TurnIndex: 1},
	}
	if err := capture.SaveSpoolRecord(sp, conflictRec); err != nil {
		t.Fatal(err)
	}
	conflictCtx := callContext()
	if line1 := firstLine(conflictCtx); !strings.Contains(line1, bio.WarnCaptureHealth) || !strings.Contains(line1, "cross-tenant conflict") || !strings.Contains(line1, "spool triage") {
		t.Fatalf("Trigger 2' (cross-tenant conflict) missing on line 1 of bio_context: %q", line1)
	}

	// Trigger 3: Uncaptured source within < 7 days of declared retention_days (30d retention, file 25d old -> 5d remaining).
	os.Remove(filepath.Join(sp.Records, conflictRec.SpoolRef+".json"))
	os.Remove(filepath.Join(sp.Unattributed, conflictRec.SpoolRef+".json"))
	os.WriteFile(claudeFile, []byte(`{"type":"user","sessionId":"exp-1","uuid":"e1","timestamp":"2026-11-14T12:00:00Z","message":{"role":"user","content":"Expiring soon"}}`+"\n"), 0o600)
	expMtime := now.Add(-25 * 24 * time.Hour)
	os.Chtimes(claudeFile, expMtime, expMtime)
	// Set last_capture_at to now so Trigger 1 (>24h lag) does NOT fire — ONLY Trigger 3 (<7d retention) fires!
	if err := capture.SaveHealthState(sp, capture.HealthStateFile{
		LastHarvestAt: now.Format(time.RFC3339),
		Adapters: map[string]capture.AdapterHealthState{
			"claude-jsonl": {
				Adapter:       "claude-jsonl",
				LastCaptureAt: now.Format(time.RFC3339),
				RetentionDays: 30,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	expCtx := callContext()
	if line1 := firstLine(expCtx); !strings.Contains(line1, bio.WarnCaptureHealth) || !strings.Contains(line1, "retention expiry") {
		t.Fatalf("Trigger 3 (<7d vendor retention) missing on line 1 of bio_context: %q", line1)
	}
}
