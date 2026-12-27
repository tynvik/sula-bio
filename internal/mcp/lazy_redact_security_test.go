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
	"github.com/tynvik/sula-bio/internal/guard"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestMCPLazyRedactDescribeWorldRecallAssociateAndIsolation(t *testing.T) {
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(userHome, "cfg")
	dataDir := filepath.Join(userHome, "data")
	projA := filepath.Join(base, "proj-a")
	projB := filepath.Join(base, "proj-b")
	privDir := filepath.Join(base, "priv")
	blocklistPath := filepath.Join(privDir, "blocklist.txt")

	for _, d := range []string{userHome, cfgDir, dataDir, projA, projB, privDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	const (
		secretGH = "ghp_zyxwvutsrqponmlkjihgfedcba0987654321"
		secretBL = "MCPSecretSentinel774411"
	)

	now := time.Date(2026, 6, 20, 10, 0, 0, 0, time.UTC)
	svc := &bio.Service{
		BlocklistPath: blocklistPath,
		Clock:         func() time.Time { return now },
	}
	ledgerA := filepath.Join(projA, ".sula-bio")
	ledgerB := filepath.Join(projB, ".sula-bio")

	cfgA, err := svc.InitializeV3WithOptions(context.Background(), ledgerA, bio.Config{
		DisplayName: "tenant-alpha-proj",
		EntityKind:  "project",
		Tenant:      "tenant-alpha",
		AttachedTo:  bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	cfgB, err := svc.InitializeV3WithOptions(context.Background(), ledgerB, bio.Config{
		DisplayName: "tenant-beta-proj",
		EntityKind:  "project",
		Tenant:      "tenant-beta",
		AttachedTo:  bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}

	if err := redact.InitBlocklist(blocklistPath, ledgerA, ledgerB); err != nil {
		t.Fatal(err)
	}
	if err := redact.AddBlockedToken(blocklistPath, secretBL, ledgerA, ledgerB); err != nil {
		t.Fatal(err)
	}

	writeEntry := func(ledger string, in bio.BuildEntryV4Input) {
		t.Helper()
		rec, raw, err := bio.BuildEntryV4(in)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(ledger, filepath.FromSlash(rec.RelPath))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	recentTS := now.Add(-1 * time.Hour).Format(time.RFC3339)
	dueDate := now.AddDate(0, 0, 2).Format("2006-01-02")

	// Seed secret-bearing state + grain entries + >250 background entries in projA.
	writeEntry(ledgerA, bio.BuildEntryV4Input{
		EntityID: cfgA.EntityID, Namespace: "client", IdempotencyKey: "mcp-sec-state",
		Kind: "decision", TemporalLaw: "state", Topic: "security",
		SubjectKey: "mcp.token." + secretBL,
		Title:      "MCP secret bearer " + secretGH + " and " + secretBL,
		Body:       "Contains " + secretGH + " and " + secretBL + " for SolarisBridgeCheck.",
		Tags:       []string{"solaris", secretBL},
		Concepts:   []string{"solaris-bridge", secretBL},
		EventTime:  bio.EventTime{Time: recentTS, Basis: "exact"}, RecordedAt: recentTS,
		ReviewAt:   dueDate,
		SourceType: "told", Provenance: "told:agent", Confidence: "reported",
	})
	writeEntry(ledgerA, bio.BuildEntryV4Input{
		EntityID: cfgA.EntityID, Namespace: "client", IdempotencyKey: "mcp-sec-grain",
		Kind: "reflection", TemporalLaw: "grain", Topic: "security",
		Title:      "Grain note mentioning " + secretBL + " and " + secretGH,
		Body:       "Detailed reflection on SolarisBridgeCheck with " + secretBL,
		EventTime:  bio.EventTime{Time: recentTS, Basis: "exact"}, RecordedAt: recentTS,
		SourceType: "told", Provenance: "told:agent", Confidence: "reported",
	})
	for i := 0; i < 250; i++ {
		ts := now.Add(-time.Duration(300-i) * time.Minute).Format(time.RFC3339)
		writeEntry(ledgerA, bio.BuildEntryV4Input{
			EntityID: cfgA.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("mcp-bg-%04d", i),
			Kind: "fact", TemporalLaw: "state", Topic: "operations",
			SubjectKey: fmt.Sprintf("ops.slot.%04d", i),
			Title:      fmt.Sprintf("Background active record #%04d", i),
			Body:       fmt.Sprintf("Routine status #%04d", i),
			EventTime:  bio.EventTime{Time: ts, Basis: "exact"}, RecordedAt: ts,
			SourceType: "told", Provenance: "told:agent", Confidence: "reported",
		})
	}
	// Seed one record in tenant-beta ledger.
	writeEntry(ledgerB, bio.BuildEntryV4Input{
		EntityID: cfgB.EntityID, Namespace: "client", IdempotencyKey: "beta-1",
		Kind: "fact", TemporalLaw: "state", Topic: "operations",
		SubjectKey: "beta.secret",
		Title:      "Tenant beta confidential item",
		Body:       "Must never be readable from tenant-alpha.",
		EventTime:  bio.EventTime{Time: recentTS, Basis: "exact"}, RecordedAt: recentTS,
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	past := now.Add(-2 * time.Minute)
	for _, ld := range []string{ledgerA, ledgerB} {
		backdateDirTreeV13(t, ld, past)
	}

	sess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Full,
		WorkspaceCWD: projA,
		UserHome:     userHome,
		UserConfig:   cfgDir,
		SystemRoot:   filepath.Join(base, "nosys"),
		EnvHome:      filepath.Join(base, "nothing"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{
		Session:       sess,
		Bio:           svc,
		Guard:         &guard.Engine{Bio: svc},
		Version:       "test",
		NoRefresh:     true,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	}

	assertClean := func(label string, v any) {
		t.Helper()
		raw, _ := json.Marshal(v)
		s := string(raw)
		if strings.Contains(s, secretGH) {
			t.Fatalf("%s leaked secretGH:\n%s", label, s)
		}
		if strings.Contains(s, secretBL) {
			t.Fatalf("%s leaked secretBL:\n%s", label, s)
		}
	}

	ctx := context.Background()
	callTool := func(name string, args map[string]any) any {
		t.Helper()
		raw, _ := json.Marshal(args)
		res, err := eng.Call(ctx, name, raw)
		if err != nil {
			t.Fatalf("%s(%v): %v", name, args, err)
		}
		return res
	}

	// 1. bio_describe (compact + full) + local/portrait.cache on disk
	descCompact := callTool("bio_describe", map[string]any{"mode": "compact"})
	assertClean("bio_describe(compact)", descCompact)

	descCompact2 := callTool("bio_describe", map[string]any{"mode": "compact"})
	assertClean("bio_describe(compact cached)", descCompact2)
	if hit, _ := descCompact2.(map[string]any)["cache_hit"].(bool); !hit {
		t.Fatalf("expected second compact describe to hit portrait.cache, got cache_hit=%v", hit)
	}

	hA, err := store.OpenHome(ledgerA, false, userHome)
	if err != nil {
		t.Fatal(err)
	}
	cachePathA := filepath.Join(hA.CachePath(), bio.PortraitCacheFileName)
	hA.Close()
	cacheBytes, err := os.ReadFile(cachePathA)
	if err != nil {
		t.Fatalf("expected portrait.cache at %s: %v", cachePathA, err)
	}
	assertClean("local/portrait.cache", string(cacheBytes))

	descFull := callTool("bio_describe", map[string]any{"mode": "full"})
	assertClean("bio_describe(full)", descFull)

	// 2. bio_world (text + json + pagination over >200 active state claims)
	worldText := callTool("bio_world", map[string]any{})
	assertClean("bio_world(text)", worldText)

	worldJSON1 := callTool("bio_world", map[string]any{"format": "json", "limit": 100})
	assertClean("bio_world(json page 1)", worldJSON1)
	snap1, ok := worldJSON1.(bio.WorldSnapshot)
	if !ok {
		t.Fatalf("expected bio.WorldSnapshot, got %T", worldJSON1)
	}
	cur1 := snap1.Cursors["state"]
	if cur1 == "" || snap1.Truncated["state"] == 0 {
		t.Fatalf("expected state cursor on 251 active state entries with limit=100, got cursors=%v truncated=%v", snap1.Cursors, snap1.Truncated)
	}
	worldJSON2 := callTool("bio_world", map[string]any{"format": "json", "limit": 100, "cursor": cur1})
	assertClean("bio_world(json page 2)", worldJSON2)

	// 3. bio_recall
	recallOut := callTool("bio_recall", map[string]any{"query": "SolarisBridgeCheck", "limit": 5})
	assertClean("bio_recall", recallOut)

	// 4. bio_associate
	assocOut := callTool("bio_associate", map[string]any{"cues": []string{"SolarisBridgeCheck"}})
	assertClean("bio_associate", assocOut)

	// 5. Cross-tenant isolation: tenant-alpha MUST be blocked from reading tenant-beta!
	crossArgs, _ := json.Marshal(map[string]any{"entity": projB})
	_, crossErr := eng.Call(ctx, "bio_describe", crossArgs)
	if crossErr == nil || bio.ErrorPayload(crossErr).Code != bio.ErrTenantIsolation {
		t.Fatalf("tenant isolation breach: expected E_TENANT_ISOLATION reading %s from tenant-alpha, got %v", projB, crossErr)
	}

	// 5b. Authorized same-tenant cross-ledger read MUST succeed and redact secrets cleanly.
	projPeerOK := filepath.Join(base, "proj-peer-ok")
	ledgerPeerOK := filepath.Join(projPeerOK, ".sula-bio")
	if err := os.MkdirAll(projPeerOK, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPeerOK, err := svc.InitializeV3WithOptions(ctx, ledgerPeerOK, bio.Config{
		DisplayName: "same-tenant-peer-ok",
		EntityKind:  "project",
		Tenant:      "tenant-alpha",
		AttachedTo:  bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	writeEntry(ledgerPeerOK, bio.BuildEntryV4Input{
		EntityID: cfgPeerOK.EntityID, Namespace: "client", IdempotencyKey: "peer-ok-1",
		Kind: "fact", TemporalLaw: "state", Topic: "operations",
		SubjectKey: "peer.status",
		Title:      "Authorized peer status with " + secretBL + " and " + secretGH,
		Body:       "Peer detail containing " + secretBL,
		EventTime:  bio.EventTime{Time: recentTS, Basis: "exact"}, RecordedAt: recentTS,
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	peerDesc := callTool("bio_describe", map[string]any{"entity": projPeerOK, "mode": "compact"})
	assertClean("cross-ledger bio_describe(peer)", peerDesc)
	peerWorld := callTool("bio_world", map[string]any{"entity": projPeerOK})
	assertClean("cross-ledger bio_world(peer)", peerWorld)

	// 6. Corrupt entry in cross-ledger peer fails closed (never silently skipped).
	projSameTenant := filepath.Join(base, "proj-c")
	ledgerC := filepath.Join(projSameTenant, ".sula-bio")
	if err := os.MkdirAll(projSameTenant, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitializeV3WithOptions(ctx, ledgerC, bio.Config{
		DisplayName: "same-tenant-corrupt",
		EntityKind:  "project",
		Tenant:      "tenant-alpha",
		AttachedTo:  bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true}); err != nil {
		t.Fatal(err)
	}
	corruptDir := filepath.Join(ledgerC, "entries", "00")
	if err := os.MkdirAll(corruptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corruptDir, "k-00badbadbad000000000000000.md"), []byte("corrupt-entry-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	hC, err := store.OpenHome(ledgerC, false, userHome)
	if err != nil {
		t.Fatal(err)
	}
	cfgC, err := bio.OpenConfig(hC)
	if err != nil {
		hC.Close()
		t.Fatal(err)
	}
	ledC, err := bio.LoadLedger(ctx, hC, cfgC)
	hC.Close()
	if err != nil {
		t.Fatal(err)
	}
	if accErr := ledC.AccessError(); accErr == nil || bio.ErrorPayload(accErr).Code != bio.ErrCorruptEntry {
		t.Fatalf("expected E_CORRUPT_ENTRY on damaged peer ledger, got %v", accErr)
	}
}
