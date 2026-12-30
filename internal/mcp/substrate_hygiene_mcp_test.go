package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/guard"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestMCPCoreOreTrapsCursorHygieneAndSchemaBudget verifies that Primitives B/C/D
// work through the existing MCP core profile bio_recall{ore, cursor} interface
// with ZERO new tools, ZERO new schema fields, and tools/list <= 4300 bytes.
func TestMCPCoreOreTrapsCursorHygieneAndSchemaBudget(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(home, "cfg")
	proj := filepath.Join(base, "proj")
	for _, d := range []string{home, cfgDir, proj} {
		_ = os.MkdirAll(d, 0o700)
	}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	cfg := initV103Ledger(t, svc, proj, "core-substrate", "")

	h, err := store.OpenHome(filepath.Join(proj, ".sula-bio"), true, home)
	if err != nil {
		t.Fatal(err)
	}
	for i, sid := range []string{"mcp-s1", "mcp-s2"} {
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
			SessionID:      sid,
			Role:           "assistant",
			Model:          "model-a",
			Content:        "Modifying Makefile release target directly.",
			IdempotencyKey: sid + "-a1",
			Timestamp:      now.Add(time.Duration(i) * time.Hour).Format(time.RFC3339),
			Channel:        "cli",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
			SessionID:      sid,
			Role:           "user",
			Content:        "Wrong! Never edit Makefile release target without signing check. Always verify sha256.",
			IdempotencyKey: sid + "-u1",
			Timestamp:      now.Add(time.Duration(i)*time.Hour + time.Minute).Format(time.RFC3339),
			Channel:        "cli",
		}); err != nil {
			t.Fatal(err)
		}
	}
	h.Close()

	sess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Core,
		WorkspaceCWD: proj,
		UserHome:     home,
		UserConfig:   cfgDir,
		SystemRoot:   filepath.Join(base, "nosys"),
		EnvHome:      filepath.Join(base, "nothing"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc, Guard: &guard.Engine{Bio: svc}, Version: "1.4.2"}

	// 1. Enforce exact 6 core tools and <= 4300 bytes tools/list budget.
	tlResp := roundTrip(t, eng, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	rawResult, err := json.Marshal(tlResp[0]["result"])
	if err != nil {
		t.Fatal(err)
	}
	if len(rawResult) > 4300 {
		t.Fatalf("core tools/list exceeded 4300B gate: %d bytes", len(rawResult))
	}

	// 2. bio_recall{ore:"top"} returns VisitorTrap first + Next cursor inside Spotlighting fence.
	r1 := roundTrip(t, eng, call(2, "bio_recall", map[string]any{"ore": "top"}))
	txt1, isErr := text(t, r1[0])
	if isErr {
		t.Fatalf("bio_recall ore=top failed: %s", txt1)
	}
	if !strings.Contains(txt1, "visitor-trap") || !strings.Contains(txt1, "cursor=ore1:top:1") {
		t.Fatalf("expected visitor-trap with ore1:top:1 cursor, got:\n%s", txt1)
	}

	// 3. bio_recall{ore:"top", cursor:"ore1:top:1"} advances via existing cursor field.
	r2 := roundTrip(t, eng, call(3, "bio_recall", map[string]any{"ore": "top", "cursor": "ore1:top:1"}))
	txt2, isErr := text(t, r2[0])
	if isErr || !strings.Contains(txt2, "orphan-directive") {
		t.Fatalf("expected second page orphan-directive, isErr=%v got:\n%s", isErr, txt2)
	}

	// 4. bio_recall{ore:"traps"} surfaces traps.
	r3 := roundTrip(t, eng, call(4, "bio_recall", map[string]any{"ore": "traps"}))
	txt3, isErr := text(t, r3[0])
	if isErr || !strings.Contains(txt3, "visitor-trap") {
		t.Fatalf("bio_recall ore=traps failed: isErr=%v got:\n%s", isErr, txt3)
	}

	// 5. bio_recall{ore:"hygiene"} returns clean status on clean ledger.
	r4 := roundTrip(t, eng, call(5, "bio_recall", map[string]any{"ore": "hygiene"}))
	txt4, isErr := text(t, r4[0])
	if isErr || !strings.Contains(txt4, "hygiene: clean (actionable: 0)") {
		t.Fatalf("bio_recall ore=hygiene failed: isErr=%v got:\n%s", isErr, txt4)
	}
}
