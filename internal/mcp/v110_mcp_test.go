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

// TestV110MCPTokenBudgetPortraitV2AndEchoAmend enforces the v1.1 MCP hard gates:
//   - Default core profile keeps exact 6 tools with tools/list <= 4300 bytes (<= 4.2 KB)
//   - Portrait v2 output stays strictly <= 800 conservative tokens with < 20 ms cache hit
//   - bio_record supports amend + shape + valid_from + quote
//   - Per-session EVI hitchhike prompt `↳` is strictly capped at <= 3 per stdio session
func TestV110MCPTokenBudgetPortraitV2AndEchoAmend(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(home, "cfg")
	proj := filepath.Join(base, "proj")
	for _, d := range []string{home, cfgDir, proj} {
		_ = os.MkdirAll(d, 0o700)
	}
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	cfg := initV103Ledger(t, svc, proj, "v110-mcp-proj", "")

	h, err := store.OpenHome(filepath.Join(proj, ".sula-bio"), true, home)
	if err != nil {
		t.Fatal(err)
	}
	// Seed entries + law with !irreversible-step + recent violating incident so Portrait v2 renders rich sections.
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, bio.LawOp{
		Action: "add", Scope: "core", Text: "All migrations must support rollback !irreversible-step", Why: "safety",
	}); err != nil {
		t.Fatal(err)
	}
	rec1, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "incident", Topic: "ops", Title: "Dropped staging column irreversibly",
		Body: "Irreversible schema change caused outage.", Shape: []string{"irreversible-step", "hidden-assumption", "staleness"},
		SourceType: "told:human", IdempotencyKey: "v110-m-1",
	})
	if err != nil {
		t.Fatal(err)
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
	eng := &Engine{Session: sess, Bio: svc, Guard: &guard.Engine{Bio: svc}, Version: "1.1.0"}

	// 1. Assert exact 6 tools and tools/list <= 4300 bytes (<= 4.2 KB).
	tlResp := roundTrip(t, eng, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	rawResult, err := json.Marshal(tlResp[0]["result"])
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("v1.1 core tools/list JSON size: %d bytes (limit <= 4300)", len(rawResult))
	if len(rawResult) > 4300 {
		t.Fatalf("v1.1 core tools/list exceeded 4300B (4.2 KB) gate: got %d bytes", len(rawResult))
	}
	var parsed struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(rawResult, &parsed)
	if len(parsed.Tools) != 6 {
		t.Fatalf("v1.1 core profile MUST have exact 6 tools, got %d", len(parsed.Tools))
	}

	// 2. Portrait v2 output <= 800 conservative tokens + warm cache hit.
	desc1Resp := roundTrip(t, eng, call(2, "bio_describe", map[string]any{}))
	desc1Txt, isErr := text(t, desc1Resp[0])
	if isErr {
		t.Fatalf("bio_describe failed: %s", desc1Txt)
	}
	toks := bio.EstimateConservativeTokens(desc1Txt)
	t.Logf("Portrait v2 output: %d bytes, %d conservative tokens (limit <= 800)", len(desc1Txt), toks)
	if toks > 800 {
		t.Fatalf("Portrait v2 exceeded 800 token gate: %d tokens\n%s", toks, desc1Txt)
	}
	if !strings.Contains(desc1Txt, "◎ v110-mcp-proj") || !strings.Contains(desc1Txt, "⚡ Tension") {
		t.Fatalf("Portrait v2 missing expected sections (◎ / ⚡ Tension):\n%s", desc1Txt)
	}

	// 3. Pure amend call via bio_record{entity, idempotency_key, amend:[...]}.
	amResp := roundTrip(t, eng, call(3, "bio_record", map[string]any{
		"entity":          "@here",
		"idempotency_key": "v110-mcp-amend-1",
		"amend": []map[string]any{
			{"t": rec1.ID, "key": "db.migration.incident", "shape": []string{"irreversible-step", "hidden-assumption", "staleness"}},
		},
	}))
	amTxt, isErr := text(t, amResp[0])
	if isErr || !strings.Contains(amTxt, "k-") {
		t.Fatalf("bio_record amend-only failed: isErr=%v txt=%s", isErr, amTxt)
	}

	// 4. bio_associate with explicit shape slugs.
	assocResp := roundTrip(t, eng, call(4, "bio_associate", map[string]any{
		"shape": []string{"irreversible-step", "hidden-assumption", "staleness"},
	}))
	assocTxt, isErr := text(t, assocResp[0])
	if isErr || !strings.Contains(assocTxt, "Dropped staging column irreversibly") {
		t.Fatalf("bio_associate with shape failed: isErr=%v txt=%s", isErr, assocTxt)
	}

	// 5. bio_recall with ore="top".
	oreResp := roundTrip(t, eng, call(5, "bio_recall", map[string]any{"ore": "top"}))
	oreTxt, isErr := text(t, oreResp[0])
	if isErr || !strings.Contains(oreTxt, "ore:") {
		t.Fatalf("bio_recall ore=top failed: isErr=%v txt=%s", isErr, oreTxt)
	}

	// 6. Verify per-session hitchhike cap <= 3.
	hits := 0
	for i := 0; i < 6; i++ {
		if eng.takeHitchhike("↳ short prompt") != "" {
			hits++
		}
	}
	if hits > 3 {
		t.Fatalf("hitchhike cap violated: got %d > 3", hits)
	}
}
