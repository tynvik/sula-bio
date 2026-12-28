package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestV14MCPCuratedOnlyLedgerFacetsChromeAndToolsListBudget verifies that on a
// curated-entry-only ledger (zero sessions), bio_associate with facets prints
// non-zero FACETS counts for matched curated entries, emits zero CJK in bare
// wire chrome, and keeps core MCP tools/list <= 4,300 bytes.
func TestV14MCPCuratedOnlyLedgerFacetsChromeAndToolsListBudget(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	base := t.TempDir()
	proj := filepath.Join(base, "proj")
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(home, "cfg")
	for _, d := range []string{proj, home, cfgDir} {
		_ = os.MkdirAll(d, 0o700)
	}
	svc := &bio.Service{
		BlocklistPath: filepath.Join(base, "absent"),
		Clock:         func() time.Time { return now },
	}
	ctx := context.Background()
	cfg, err := svc.InitializeV3WithOptions(ctx, filepath.Join(proj, ".sula-bio"), bio.ConfigV3{
		DisplayName: "mcp-curated-facets",
		EntityKind:  "project",
		AttachedTo:  bio.Attachment{Type: "path", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(filepath.Join(proj, ".sula-bio"), true, home)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		SourceType:     "told:human",
		Title:          "AmberConsensus uses deterministic lease fencing",
		Body:           "AmberConsensus validates lease fencing tokens on every write.",
		IdempotencyKey: "mcp-f-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind:           "fact",
		Topic:          "ops",
		SourceType:     "told:human",
		Title:          "AmberConsensus heartbeat interval",
		Body:           "Heartbeat stays at 250ms across nodes.",
		IdempotencyKey: "mcp-f-2",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}
	h.Close()

	sess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Core,
		WorkspaceCWD: proj,
		UserHome:     home,
		UserConfig:   cfgDir,
		SystemRoot:   filepath.Join(base, "no-sys"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Bio: svc, Session: sess, HostConfigDir: cfgDir}

	// Verify core MCP tools/list size remains <= 4,300 bytes.
	tlResp := roundTrip(t, eng, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if len(tlResp) == 0 || tlResp[0]["error"] != nil {
		t.Fatalf("tools/list failed: %+v", tlResp)
	}
	rawResult, err := json.Marshal(tlResp[0]["result"])
	if err != nil {
		t.Fatal(err)
	}
	if len(rawResult) > 4300 {
		t.Fatalf("core MCP tools/list size=%d bytes exceeds 4300 byte ceiling", len(rawResult))
	}

	raw, err := eng.Call(ctx, "bio_associate", json.RawMessage(`{
		"entity":"@here",
		"facets":[["AmberConsensus"],["fencing"],["UnmatchedFacetXYZ"]]
	}`))
	if err != nil {
		t.Fatalf("bio_associate failed: %v", err)
	}
	out, ok := raw.(string)
	if !ok {
		t.Fatalf("expected core string output, got %T", raw)
	}
	if !strings.Contains(out, "FACETS f1=2 f2=1 f3=0") {
		t.Fatalf("expected 'FACETS f1=2 f2=1 f3=0' in curated-only MCP output:\n%s", out)
	}
	// Bare chrome lines outside Spotlighting envelopes must contain zero CJK.
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "FACETS ") || strings.HasPrefix(line, "LEDGER ") || strings.HasPrefix(line, "MODE ") {
			for _, r := range line {
				if unicode.Is(unicode.Han, r) {
					t.Fatalf("CJK leaked into bare wire chrome %q", line)
				}
			}
		}
	}
}

// TestV14MCPSessionPreviewPreambleStripAndSpotlightingClosure verifies that
// bio_associate strips <SYSTEM_MESSAGE> and [Agent mail. ...] / ──── From: ...
// preambles on legacy splat / session preview paths while keeping Spotlighting
// envelopes cleanly opened & closed and leaving raw session JSONL untouched.
func TestV14MCPSessionPreviewPreambleStripAndSpotlightingClosure(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 15, 0, 0, time.UTC)
	base := t.TempDir()
	proj := filepath.Join(base, "proj")
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(home, "cfg")
	for _, d := range []string{proj, home, cfgDir} {
		_ = os.MkdirAll(d, 0o700)
	}
	svc := &bio.Service{
		BlocklistPath: filepath.Join(base, "absent"),
		Clock:         func() time.Time { return now },
	}
	ctx := context.Background()
	ledger := filepath.Join(proj, ".sula-bio")
	cfg, err := svc.InitializeV3WithOptions(ctx, ledger, bio.ConfigV3{
		DisplayName: "mcp-preamble-proj",
		EntityKind:  "project",
		AttachedTo:  bio.Attachment{Type: "path", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledger, true, home)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-mcp-preamble",
		Role:      "user",
		Client:    "claude",
		Title:     "[Agent mail. 1 unread message.]",
		Content: "The following is a <SYSTEM_MESSAGE> not actually sent by the user.\n" +
			"<SYSTEM_MESSAGE>\nInternal runner ping SysMsgLeakCheck\n</SYSTEM_MESSAGE>\n" +
			"[Agent mail. Check inbox.]\n" +
			"──── From: coordinator ────\nSubject: Sync\nAgentMailLeakCheck\n────────────────────\n\n" +
			"BerylLedger snapshot verification must stay read-only.",
		Provenance:     "told:agent",
		Timestamp:      now.Add(-5 * time.Minute).Format(time.RFC3339),
		IdempotencyKey: "mcp-pre-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}
	// Remove recall-v1 to exercise the legacy session_catalog / splat path directly.
	if err := os.RemoveAll(bio.RecallV1Dir(h)); err != nil {
		t.Fatal(err)
	}
	h.Close()

	sess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Core,
		WorkspaceCWD: proj,
		UserHome:     home,
		UserConfig:   cfgDir,
		SystemRoot:   filepath.Join(base, "no-sys"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Bio: svc, Session: sess, HostConfigDir: cfgDir}

	raw, err := eng.Call(ctx, "bio_associate", json.RawMessage(`{"entity":"@here","cues":["BerylLedger"]}`))
	if err != nil {
		t.Fatalf("bio_associate failed: %v", err)
	}
	out := raw.(string)
	if !strings.Contains(out, "BerylLedger snapshot verification must stay read-only.") {
		t.Fatalf("expected clean owner prose in MCP output:\n%s", out)
	}
	for _, bad := range []string{"<SYSTEM_MESSAGE>", "SysMsgLeakCheck", "[Agent mail.", "──── From:", "AgentMailLeakCheck"} {
		if strings.Contains(out, bad) {
			t.Fatalf("MCP session preview leaked preamble %q:\n%s", bad, out)
		}
	}
	opens := strings.Count(out, "<<<SULA-BIO-DATA ")
	closes := strings.Count(out, "<<<END-SULA-BIO-DATA ")
	if opens == 0 || opens != closes {
		t.Fatalf("broken Spotlighting envelope closure: opens=%d closes=%d\n%s", opens, closes, out)
	}
}
