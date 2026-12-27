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
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestAliasCreatedOnlyOnUnmatchedOpen (P3.6 / P3.4):
//   - Opening a session that ALREADY had a lexical match creates NO alias edge.
//   - Opening an unmatched session within 5 tool calls & 10 minutes creates 1 edge per facet (first alt).
//   - Opening > 5 tool calls later creates NO alias edge.
//   - A second distinct MCP process reinforces weight from 0.3 to 0.6.
//   - Results carry via=alias:<id>, and bio_trace alias:<id> renders enveloped audit info.
func TestAliasCreatedOnlyOnUnmatchedOpen(t *testing.T) {
	now := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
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
		DisplayName: "alias-proj", EntityKind: "project",
		AttachedTo: bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(filepath.Join(proj, ".sula-bio"), true, home)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-lex-hit", Role: "user", Client: "claude",
		Content: "Explicit mention of SapphireAnchorDirect in this session.", Provenance: "told:agent",
		Timestamp: now.Add(-10 * time.Minute).Format(time.RFC3339), IdempotencyKey: "al-t-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-unmatched-target", Role: "user", Client: "codex",
		Content: "Completely different vocabulary discussing GraniteStorage quorum recovery.", Provenance: "told:agent",
		Timestamp: now.Add(-5 * time.Minute).Format(time.RFC3339), IdempotencyKey: "al-t-2",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}
	h.Close()

	openEngine := func(procID string) *Engine {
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
		return &Engine{Bio: svc, Session: sess, HostConfigDir: cfgDir, MCPProcessID: procID}
	}

	eng1 := openEngine("mcp-proc-alpha")

	// 1. Lexically matched session -> opening it MUST NOT create an alias edge!
	if _, err := eng1.Call(ctx, "bio_associate", json.RawMessage(`{"entity":"@here","cues":["SapphireAnchorDirect"]}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := eng1.Call(ctx, "bio_recall", json.RawMessage(`{"entity":"@here","id":"session:sess-lex-hit"}`)); err != nil {
		t.Fatal(err)
	}
	hCheck, _ := store.OpenHome(filepath.Join(proj, ".sula-bio"), false, home)
	if edges, _ := bio.LoadAliasEdges(hCheck, now); len(edges) != 0 {
		hCheck.Close()
		t.Fatalf("opening lexically matched session illegally created alias edge: %+v", edges)
	}
	hCheck.Close()

	// 2. Unmatched session opened > 5 tool calls later -> MUST NOT create an alias edge!
	if _, err := eng1.Call(ctx, "bio_associate", json.RawMessage(`{"entity":"@here","cues":["stale-too-far-cue"]}`)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		_, _ = eng1.Call(ctx, "bio_laws", json.RawMessage(`{"entity":"@here"}`))
	}
	if _, err := eng1.Call(ctx, "bio_recall", json.RawMessage(`{"entity":"@here","id":"session:sess-unmatched-target"}`)); err != nil {
		t.Fatal(err)
	}
	hCheck, _ = store.OpenHome(filepath.Join(proj, ".sula-bio"), false, home)
	if edges, _ := bio.LoadAliasEdges(hCheck, now); len(edges) != 0 {
		hCheck.Close()
		t.Fatalf("opening >5 tool calls later illegally created alias edge: %+v", edges)
	}
	hCheck.Close()

	// 3. Unmatched session opened within 5 calls & 10 minutes -> creates 1 edge per facet (first alt)!
	if _, err := eng1.Call(ctx, "bio_associate", json.RawMessage(`{"entity":"@here","facets":[["phoenix-nickname","syn-unused"]]}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := eng1.Call(ctx, "bio_recall", json.RawMessage(`{"entity":"@here","id":"session:sess-unmatched-target"}`)); err != nil {
		t.Fatal(err)
	}
	hCheck, _ = store.OpenHome(filepath.Join(proj, ".sula-bio"), false, home)
	edges, err := bio.LoadAliasEdges(hCheck, now)
	hCheck.Close()
	if err != nil || len(edges) != 1 {
		t.Fatalf("expected 1 alias edge on unmatched open, got len=%d err=%v edges=%+v", len(edges), err, edges)
	}
	if edges[0].Cue != "phoenix-nickname" || edges[0].SID != "sess-unmatched-target" || edges[0].Weight() != 0.3 {
		t.Fatalf("unexpected alias edge after 1 process: %+v weight=%.1f", edges[0], edges[0].Weight())
	}

	// 4. Second distinct MCP process reinforces weight from 0.3 -> 0.6!
	eng2 := openEngine("mcp-proc-beta")
	if _, err := eng2.Call(ctx, "bio_associate", json.RawMessage(`{"entity":"@here","facets":[["phoenix-nickname","syn-unused"]]}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := eng2.Call(ctx, "bio_recall", json.RawMessage(`{"entity":"@here","id":"session:sess-unmatched-target"}`)); err != nil {
		t.Fatal(err)
	}
	hCheck, _ = store.OpenHome(filepath.Join(proj, ".sula-bio"), false, home)
	edges, _ = bio.LoadAliasEdges(hCheck, now)
	hCheck.Close()
	if len(edges) != 1 || edges[0].Weight() != 0.6 {
		t.Fatalf("expected weight 0.6 after 2 distinct MCP processes, got %+v", edges)
	}

	// 5. Subsequent bio_associate surfaces via=alias:<id>, and bio_trace alias:<id> is enveloped!
	assocOut, err := eng2.Call(ctx, "bio_associate", json.RawMessage(`{"entity":"@here","cues":["phoenix-nickname"]}`))
	if err != nil {
		t.Fatal(err)
	}
	wantTag := "via=alias:" + edges[0].ID
	if !strings.Contains(assocOut.(string), wantTag) {
		t.Fatalf("expected %q in bio_associate output:\n%s", wantTag, assocOut.(string))
	}
	traceOut, err := eng2.Call(ctx, "bio_trace", json.RawMessage(`{"entity":"@here","target":"alias:`+edges[0].ID+`"}`))
	if err != nil {
		t.Fatalf("bio_trace alias failed: %v", err)
	}
	trStr := traceOut.(string)
	if !strings.Contains(trStr, "<<<SULA-BIO-DATA") || !strings.Contains(trStr, "phoenix-nickname") {
		t.Fatalf("bio_trace alias missing enveloped record:\n%s", trStr)
	}
}

// TestAliasHiddenVaultIsolation (P3.6 / P3.4):
// Opening a session in a hidden vault NEVER records an alias edge in @here or any other vault;
// edges are stored strictly in the vault owning the session.
func TestAliasHiddenVaultIsolation(t *testing.T) {
	now := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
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

	// Create visible @here vault.
	pCfg, err := svc.InitializeV3WithOptions(ctx, filepath.Join(proj, ".sula-bio"), bio.ConfigV3{
		DisplayName: "visible-here", EntityKind: "project",
		AttachedTo: bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	pHome, _ := store.OpenHome(filepath.Join(proj, ".sula-bio"), true, home)
	_, _ = svc.SessionAppend(ctx, pHome, pCfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-here-vis", Role: "user", Client: "claude",
		Content: "Visible project note.", Provenance: "told:agent",
		Timestamp: now.Add(-5 * time.Minute).Format(time.RFC3339), IdempotencyKey: "iso-h1",
	})
	_, _ = svc.RebuildWorldIndexFromTruth(pHome, pCfg)
	pHome.Close()

	// Create hidden @host vault.
	hCfg, err := svc.InitializeV3WithOptions(ctx, filepath.Join(home, ".sula-bio"), bio.ConfigV3{
		DisplayName: "hidden-host", EntityKind: "machine",
		AttachedTo: bio.Attachment{Type: "machine", Path: home},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	hHome, _ := store.OpenHome(filepath.Join(home, ".sula-bio"), true, home)
	_, _ = svc.SessionAppend(ctx, hHome, hCfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-hidden-secret", Role: "user", Client: "codex",
		Content: "Private hidden vault medical discussion.", Provenance: "told:agent",
		Timestamp: now.Add(-3 * time.Minute).Format(time.RFC3339), IdempotencyKey: "iso-s1",
	})
	_, _ = svc.RebuildWorldIndexFromTruth(hHome, hCfg)
	_, _, _ = bio.SetVisibility(hHome, true, now)
	hHome.Close()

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
	eng := &Engine{Bio: svc, Session: sess, HostConfigDir: cfgDir, MCPProcessID: "mcp-iso-1"}

	// Query on @here, then explicitly open a session on hidden @host.
	_, _ = eng.Call(ctx, "bio_associate", json.RawMessage(`{"entity":"@here","cues":["cross-vault-probe"]}`))
	_, _ = eng.Call(ctx, "bio_recall", json.RawMessage(`{"entity":"@host","id":"session:sess-hidden-secret"}`))

	// @here MUST have ZERO alias edges referencing the hidden vault's session!
	pRead, _ := store.OpenHome(filepath.Join(proj, ".sula-bio"), false, home)
	hereEdges, _ := bio.LoadAliasEdges(pRead, now)
	pRead.Close()
	if len(hereEdges) != 0 {
		t.Fatalf("ISOLATION VIOLATION: hidden vault alias leaked into @here: %+v", hereEdges)
	}
}
