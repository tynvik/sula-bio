package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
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

var spotlightOpenRe = regexp.MustCompile(`<<<SULA-BIO-DATA nonce=([0-9a-f]{16}) provenance=[^>\s]+ entity=[^>\s]+>>>`)

// assertAllOccurrencesInsideSpotlighting verifies that every occurrence of marker
// in text appears strictly inside a balanced <<<SULA-BIO-DATA nonce=...>>> ...
// <<<END-SULA-BIO-DATA nonce=...>>> envelope (never bare outside an envelope).
func assertAllOccurrencesInsideSpotlighting(t *testing.T, label, text, marker string, mustAppear bool) {
	t.Helper()
	if !strings.Contains(text, marker) {
		if mustAppear {
			t.Fatalf("%s: expected marker %q to be rendered in output:\n%s", label, marker, text)
		}
		return
	}
	// Parse balanced spotlighting spans in text.
	type span struct{ start, end int }
	var spans []span
	pos := 0
	for pos < len(text) {
		loc := spotlightOpenRe.FindStringSubmatchIndex(text[pos:])
		if loc == nil {
			break
		}
		openEnd := pos + loc[1]
		nonce := text[pos+loc[2] : pos+loc[3]]
		closeTok := fmt.Sprintf("<<<END-SULA-BIO-DATA nonce=%s>>>", nonce)
		closeRel := strings.Index(text[openEnd:], closeTok)
		if closeRel < 0 {
			t.Fatalf("%s: unclosed spotlighting envelope for nonce %s:\n%s", label, nonce, text)
		}
		spans = append(spans, span{start: openEnd, end: openEnd + closeRel})
		pos = openEnd + closeRel + len(closeTok)
	}

	searchFrom := 0
	for {
		idx := strings.Index(text[searchFrom:], marker)
		if idx < 0 {
			break
		}
		absStart := searchFrom + idx
		absEnd := absStart + len(marker)
		inside := false
		for _, sp := range spans {
			if absStart >= sp.start && absEnd <= sp.end {
				inside = true
				break
			}
		}
		if !inside {
			t.Fatalf("%s: untrusted marker %q appeared OUTSIDE Spotlighting envelope!\noutput:\n%s", label, marker, text)
		}
		searchFrom = absEnd
	}
}

func setupIsolatedMCPLedger(t *testing.T, now time.Time) (*Engine, *bio.Service, string, bio.Config, string) {
	t.Helper()
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(userHome, "cfg")
	dataDir := filepath.Join(userHome, "data")
	projDir := filepath.Join(base, "proj")
	for _, d := range []string{userHome, cfgDir, dataDir, projDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	svc := &bio.Service{
		BlocklistPath: filepath.Join(base, "absent-blocklist"),
		Clock:         func() time.Time { return now },
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, bio.Config{
		DisplayName: "spotlight-regression",
		EntityKind:  "project",
		AttachedTo:  bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Full,
		WorkspaceCWD: projDir,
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
	return eng, svc, ledgerDir, cfg, userHome
}

func writeRawEntryForMCPTest(t *testing.T, ledgerDir string, in bio.BuildEntryV4Input) bio.EntryV4 {
	t.Helper()
	rec, raw, err := bio.BuildEntryV4(in)
	if err != nil {
		t.Fatalf("BuildEntryV4(%s): %v", in.IdempotencyKey, err)
	}
	p := filepath.Join(ledgerDir, filepath.FromSlash(rec.RelPath))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return rec
}

// TestMCPDescribeTimezoneMixedUntrustedSpotlightingAndRedaction verifies that
// mixed timezone offsets (e.g. -08:00 chronologically newer than Z despite sorting
// earlier lexicographically) are ALWAYS redacted AND enclosed in Spotlighting
// envelopes in final Engine.Call("bio_describe") output for compact and full modes
// across decision, reflection, and ethos entries.
func TestMCPDescribeTimezoneMixedUntrustedSpotlightingAndRedaction(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	baseTS := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	const secretVal = "Zq8vK2mXw9Lr4TnB7sYd"
	const secretExpr = "password=" + secretVal

	for _, kind := range []string{"decision", "reflection", "ethos"} {
		t.Run(kind, func(t *testing.T) {
			eng, _, ledgerDir, cfg, _ := setupIsolatedMCPLedger(t, now)
			law := "state"
			if kind == "reflection" || kind == "ethos" {
				law = "grain"
			}
			// Seed 90 UTC Z entries (12:00Z..13:29Z).
			for i := 0; i < 90; i++ {
				ts := baseTS.Add(time.Duration(i) * time.Minute).Format(time.RFC3339)
				writeRawEntryForMCPTest(t, ledgerDir, bio.BuildEntryV4Input{
					EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("tz-%s-%03d", kind, i),
					Kind: kind, TemporalLaw: law, Topic: "operations",
					Title:      fmt.Sprintf("plain background %s #%03d", kind, i),
					Body:       fmt.Sprintf("body %d", i),
					EventTime:  bio.EventTime{Time: ts, Basis: "exact"}, RecordedAt: ts,
					SourceType: "imported", Provenance: "imported", Confidence: "reported",
				})
			}
			// Plant the chronologically NEWEST entry using -08:00 (09:00-08:00 == 17:00Z,
			// which sorts BEFORE "2026-12-20T12:00:00Z" as a raw string!).
			marker := "TZDeployMarker_" + kind
			writeRawEntryForMCPTest(t, ledgerDir, bio.BuildEntryV4Input{
				EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "tz-target-" + kind,
				Kind: kind, TemporalLaw: law, Topic: "operations",
				Title:      marker + " " + secretExpr,
				Body:       "deployment details " + secretExpr,
				EventTime:  bio.EventTime{Time: "2026-12-20T09:00:00-08:00", Basis: "exact"},
				RecordedAt: "2026-12-20T17:00:00Z",
				SourceType: "imported", Provenance: "imported", Confidence: "reported",
			})

			ctx := context.Background()
			for _, mode := range []string{"full", "compact"} {
				rawArgs, _ := json.Marshal(map[string]any{"mode": mode})
				outAny, err := eng.Call(ctx, "bio_describe", rawArgs)
				if err != nil {
					t.Fatalf("bio_describe(%s/%s): %v", kind, mode, err)
				}
				txt := outAny.(map[string]any)["text"].(string)
				if strings.Contains(txt, secretVal) {
					t.Fatalf("bio_describe(%s/%s) leaked secret!\n%s", kind, mode, txt)
				}
				// In full mode, the newest entry MUST appear and MUST be inside Spotlighting.
				// In compact mode, any occurrence MUST be inside Spotlighting.
				assertAllOccurrencesInsideSpotlighting(t, fmt.Sprintf("tz-%s/%s", kind, mode), txt, marker, mode == "full")
			}
		})
	}
}

// TestMCPDescribe90StepSupersedeChainUntrustedSpotlightingAndRedaction verifies
// that a 90-entry supersede chain cannot crowd out the active surviving entry
// from Spotlighting wrapping or redaction in Engine.Call("bio_describe").
func TestMCPDescribe90StepSupersedeChainUntrustedSpotlightingAndRedaction(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	baseTS := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	const secretVal = "Kp9mQ3vX8nL2wR5tB6yH"
	const secretExpr = "password=" + secretVal

	for _, kind := range []string{"decision", "reflection", "ethos"} {
		t.Run(kind, func(t *testing.T) {
			eng, _, ledgerDir, cfg, _ := setupIsolatedMCPLedger(t, now)
			law := "state"
			if kind == "reflection" || kind == "ethos" {
				law = "grain"
			}
			// Build a 90-entry state supersede chain newer than our surviving active target
			// (89 superseded state steps + 1 active head; surviving target MUST still be
			// rendered, redacted, and enclosed in a Spotlighting envelope).
			var prevID string
			for i := 0; i < 90; i++ {
				ts := baseTS.Add(time.Duration(i) * time.Minute).Format(time.RFC3339)
				rec := writeRawEntryForMCPTest(t, ledgerDir, bio.BuildEntryV4Input{
					EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("sup-%s-%03d", kind, i),
					Kind: "decision", TemporalLaw: "state", Topic: "operations",
					Title:      fmt.Sprintf("chain step #%03d", i),
					Body:       fmt.Sprintf("step %d", i),
					Supersedes: prevID,
					EventTime:  bio.EventTime{Time: ts, Basis: "exact"}, RecordedAt: ts,
					SourceType: "imported", Provenance: "imported", Confidence: "reported",
				})
				prevID = rec.ID
			}
			// Active surviving entry with an earlier timestamp than the 90 superseded steps.
			marker := "SupActiveMarker_" + kind
			writeRawEntryForMCPTest(t, ledgerDir, bio.BuildEntryV4Input{
				EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "sup-target-" + kind,
				Kind: kind, TemporalLaw: law, Topic: "operations",
				Title:      marker + " " + secretExpr,
				Body:       "active body " + secretExpr,
				EventTime:  bio.EventTime{Time: "2026-12-20T09:00:00Z", Basis: "exact"},
				RecordedAt: "2026-12-20T09:00:00Z",
				SourceType: "imported", Provenance: "imported", Confidence: "reported",
			})

			ctx := context.Background()
			for _, mode := range []string{"full", "compact"} {
				rawArgs, _ := json.Marshal(map[string]any{"mode": mode})
				outAny, err := eng.Call(ctx, "bio_describe", rawArgs)
				if err != nil {
					t.Fatalf("bio_describe(%s/%s): %v", kind, mode, err)
				}
				txt := outAny.(map[string]any)["text"].(string)
				if strings.Contains(txt, secretVal) {
					t.Fatalf("bio_describe(%s/%s) leaked secret!\n%s", kind, mode, txt)
				}
				assertAllOccurrencesInsideSpotlighting(t, fmt.Sprintf("sup90-%s/%s", kind, mode), txt, marker, mode == "full")
			}
		})
	}
}

// TestMCPDescribeFullPendingProposalsWithDamagedTarget verifies end-to-end that
// describe(full) preserves exact pending proposals count when a proposal targets
// a damaged entry on disk.
func TestMCPDescribeFullPendingProposalsWithDamagedTarget(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	eng, svc, ledgerDir, cfg, userHome := setupIsolatedMCPLedger(t, now)
	ctx := context.Background()

	h, err := store.OpenHome(ledgerDir, true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "runtime", Title: "Proposal target entry",
		Body: "Healthy payload.", SourceType: "told:human", IdempotencyKey: "mcp-prop-target",
	})
	if err != nil {
		h.Close()
		t.Fatal(err)
	}
	if _, err := svc.SubmitProposal(ctx, h, cfg.EntityID, bio.ProposalInput{
		Namespace:     "workitem",
		Key:           "mcp-prop-damaged",
		Kind:          "classify",
		TargetEntryID: rec.ID,
		Topic:         "operations",
		Title:         "Reclassify damaged target",
		Body:          "Move to operations.",
		Actor:         "guard",
	}); err != nil {
		h.Close()
		t.Fatal(err)
	}
	beforeEntries, err := bio.EnumerateEntries(h.Root(), cfg)
	if err != nil || len(beforeEntries) != 1 {
		h.Close()
		t.Fatalf("EnumerateEntries before tamper: len=%d err=%v", len(beforeEntries), err)
	}
	targetRel := beforeEntries[0].RelPath
	h.Close()

	// Tamper with the target entry on disk so LoadEntriesCataloged excludes it as damaged.
	p := filepath.Join(ledgerDir, filepath.FromSlash(targetRel))
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(raw), "Healthy payload.", "Corrupted payload!", 1)), 0o600); err != nil {
		t.Fatal(err)
	}

	rawArgs, _ := json.Marshal(map[string]any{"mode": "full"})
	outAny, err := eng.Call(ctx, "bio_describe", rawArgs)
	if err != nil {
		t.Fatalf("bio_describe(full): %v", err)
	}
	txt := outAny.(map[string]any)["text"].(string)
	if !strings.Contains(txt, "pending proposals: 1") {
		t.Fatalf("expected 'pending proposals: 1' in describe(full) for damaged target, got:\n%s", txt)
	}
}

// TestMCPDescribeRandomizedPropertyNoLeakAndSpotlighting runs a deterministic
// property test over randomly generated ledgers mixing entry kinds, timezone
// offsets, supersede chains, and untrusted provenances with unique secret titles,
// asserting that final Engine.Call("bio_describe") compact & full outputs NEVER
// leak any raw secret and ALWAYS enclose every rendered untrusted marker inside
// a valid Spotlighting envelope.
func TestMCPDescribeRandomizedPropertyNoLeakAndSpotlighting(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	kinds := []struct {
		kind string
		law  string
	}{
		{"decision", "state"},
		{"fact", "state"},
		{"boundary", "state"},
		{"reflection", "grain"},
		{"impression", "grain"},
		{"ethos", "grain"},
	}
	zones := []*time.Location{
		time.UTC,
		time.FixedZone("UTC-8", -8*3600),
		time.FixedZone("UTC+9", 9*3600),
		time.FixedZone("UTC+530", 5*3600+30*60),
		time.FixedZone("UTC-4", -4*3600),
	}
	provs := []string{"told:agent", "imported", "inferred"}
	topics := []string{"architecture", "operations", "security", "runtime"}

	for trial := 0; trial < 6; trial++ {
		rng := rand.New(rand.NewSource(int64(20261227 + trial*97)))
		eng, _, ledgerDir, cfg, _ := setupIsolatedMCPLedger(t, now)

		var allSecrets []string
		var untrustedMarkers []string
		var ids []string

		for i := 0; i < 120; i++ {
			kd := kinds[rng.Intn(len(kinds))]
			tz := zones[rng.Intn(len(zones))]
			ts := now.Add(-time.Duration(rng.Intn(72*60)) * time.Minute).In(tz).Format(time.RFC3339)
			recAt := now.Add(-time.Duration(rng.Intn(72*60)) * time.Minute).UTC().Format(time.RFC3339)

			sec := fmt.Sprintf("ghp_%04d%04dPropSecret%016x", trial, i, rng.Uint64())
			allSecrets = append(allSecrets, sec)

			prov := "told:human"
			src := "told"
			marker := fmt.Sprintf("HMark_%d_%03d", trial, i)
			if rng.Intn(3) != 0 {
				prov = provs[rng.Intn(len(provs))]
				src = prov
				if prov == "told:agent" {
					src = "told"
				}
				marker = fmt.Sprintf("UMark_%d_%03d", trial, i)
				untrustedMarkers = append(untrustedMarkers, marker)
			}

			sup := ""
			if len(ids) > 0 && rng.Intn(3) == 0 {
				sup = ids[len(ids)-1]
			}
			subj := ""
			if kd.law == "state" && rng.Intn(2) == 0 {
				subj = fmt.Sprintf("prop.slot.%02d", rng.Intn(20))
			}
			revAt := ""
			if rng.Intn(15) == 0 {
				revAt = now.AddDate(0, 0, rng.Intn(5)-1).Format("2006-01-02")
			}

			rec := writeRawEntryForMCPTest(t, ledgerDir, bio.BuildEntryV4Input{
				EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("prop-%d-%03d", trial, i),
				Kind: kd.kind, TemporalLaw: kd.law, Topic: topics[rng.Intn(len(topics))],
				SubjectKey: subj,
				Supersedes: sup,
				Title:      fmt.Sprintf("%s token=%s", marker, sec),
				Body:       fmt.Sprintf("body %s password=%s", marker, sec),
				EventTime:  bio.EventTime{Time: ts, Basis: "exact"}, RecordedAt: recAt,
				ReviewAt:   revAt,
				SourceType: src, Provenance: prov, Confidence: "reported",
			})
			ids = append(ids, rec.ID)
		}

		ctx := context.Background()
		for _, mode := range []string{"compact", "full"} {
			rawArgs, _ := json.Marshal(map[string]any{"mode": mode})
			outAny, err := eng.Call(ctx, "bio_describe", rawArgs)
			if err != nil {
				t.Fatalf("trial %d bio_describe(%s): %v", trial, mode, err)
			}
			txt := outAny.(map[string]any)["text"].(string)
			for _, sec := range allSecrets {
				if strings.Contains(txt, sec) {
					t.Fatalf("trial %d bio_describe(%s) leaked secret %q!\n%s", trial, mode, sec, txt)
				}
			}
			for _, um := range untrustedMarkers {
				assertAllOccurrencesInsideSpotlighting(t, fmt.Sprintf("trial-%d/%s", trial, mode), txt, um, false)
			}
		}
	}
}

// TestV14FullProfileSpotlightingAndFederatedTenantIsolation verifies that v1.4 paths
// do not bypass Spotlighting in full profile (SessionDrill, AliasEdge, RelatedTerms,
// VocabHint) or Tenant Isolation in federated bio_associate.
func TestV14FullProfileSpotlightingAndFederatedTenantIsolation(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(userHome, "cfg")
	projA := filepath.Join(base, "proj-a")
	projB := filepath.Join(base, "proj-b")
	for _, d := range []string{userHome, cfgDir, projA, projB} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	svc := &bio.Service{
		BlocklistPath: filepath.Join(base, "absent"),
		Clock:         func() time.Time { return now },
	}
	ctx := context.Background()

	// Tenant A (@here)
	cfgA, err := svc.InitializeV3WithOptions(ctx, filepath.Join(projA, ".sula-bio"), bio.ConfigV3{
		DisplayName: "tenant-a-proj", EntityKind: "project", Tenant: "tenant-alpha",
		AttachedTo: bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	// Tenant B (@host + peer)
	cfgHost, err := svc.InitializeV3WithOptions(ctx, filepath.Join(userHome, ".sula-bio"), bio.ConfigV3{
		DisplayName: "tenant-b-host", EntityKind: "machine", Tenant: "tenant-beta",
		AttachedTo: bio.Attachment{Type: "machine", Path: userHome},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	cfgB, err := svc.InitializeV3WithOptions(ctx, filepath.Join(projB, ".sula-bio"), bio.ConfigV3{
		DisplayName: "tenant-b-peer", EntityKind: "project", Tenant: "tenant-beta",
		AttachedTo: bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}

	// Populate Tenant A session with drillable tool turn, related owner terms, and an alias edge.
	hA, err := store.OpenHome(filepath.Join(projA, ".sula-bio"), true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	drillToolPayload := "UNTRUSTED_TOOL_DRILL_MARKER_991"
	for _, s := range []struct {
		sid, txt string
	}{
		{"sess-drill-full", "Owner asks about CobaltMesh and GraniteBridge failover."},
		{"sess-drill-peer", "Owner discusses CobaltMesh with GraniteBridge telemetry."},
	} {
		if _, err := svc.SessionAppend(ctx, hA, cfgA.EntityID, bio.SessionAppendInput{
			SessionID: s.sid, Role: "user", Client: "codex",
			Title: s.sid, Content: s.txt, Provenance: "told:agent",
			Timestamp: now.Add(-5 * time.Minute).Format(time.RFC3339), IdempotencyKey: "k-" + s.sid,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.SessionAppend(ctx, hA, cfgA.EntityID, bio.SessionAppendInput{
		SessionID: "sess-drill-full", Role: "tool", Client: "codex",
		Content: drillToolPayload, Provenance: "told:agent",
		Timestamp: now.Add(-4 * time.Minute).Format(time.RFC3339), IdempotencyKey: "k-tool-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BuildRecallIndex(ctx, hA, cfgA); err != nil {
		t.Fatal(err)
	}
	aliasCue := "AliasInjectionCue774"
	aliasEdge, err := bio.RecordAliasEdge(hA, aliasCue, "sess-drill-full", "proc-1", now)
	if err != nil {
		t.Fatal(err)
	}
	// Add an agent entry with a concept so quiet vocab_hint triggers.
	if _, err := svc.Record(ctx, hA, cfgA.EntityID, bio.RecordInput{
		Kind: "fact", TemporalLaw: "state", Topic: "ops",
		Title: "Agent concept record", Body: "body", Concepts: []string{"untrusted-vocab-concept"},
		SourceType: "told:agent", IdempotencyKey: "ag-c1",
	}); err != nil {
		t.Fatal(err)
	}
	hA.Close()

	// Populate Tenant B @host and peerB with distinctive marker.
	hHost, err := store.OpenHome(filepath.Join(userHome, ".sula-bio"), true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	hostSecretMarker := "TENANT_BETA_HOST_COBALT_ONLY"
	if _, err := svc.Record(ctx, hHost, cfgHost.EntityID, bio.RecordInput{
		Kind: "fact", TemporalLaw: "state", Topic: "ops",
		Title: "CobaltMesh " + hostSecretMarker, Body: hostSecretMarker,
		SourceType: "told:human", IdempotencyKey: "hb-1",
	}); err != nil {
		t.Fatal(err)
	}
	hHost.Close()

	hB, err := store.OpenHome(filepath.Join(projB, ".sula-bio"), true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, hB, cfgB.EntityID, bio.RecordInput{
		Kind: "fact", TemporalLaw: "state", Topic: "ops",
		Title: "CobaltMesh TENANT_BETA_PEER_ONLY", Body: "peer beta",
		SourceType: "told:human", IdempotencyKey: "pb-1",
	}); err != nil {
		t.Fatal(err)
	}
	hB.Close()

	// Link projB as a bilateral read-only peer ("peerb") from projA.
	linkBilateralReadonlyPeer(t, svc, userHome, filepath.Join(projA, ".sula-bio"), filepath.Join(projB, ".sula-bio"), "peerb")

	sessFull, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Full,
		WorkspaceCWD: projA,
		UserHome:     userHome,
		UserConfig:   cfgDir,
		SystemRoot:   filepath.Join(base, "no-sys"),
	})
	if err != nil {
		t.Fatal(err)
	}
	engFull := &Engine{Bio: svc, Session: sessFull, HostConfigDir: cfgDir}

	marshalRaw := func(v any) string {
		var buf strings.Builder
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}

	// 1. Full profile bio_recall SessionDrill: BOTH session_drill.text and text MUST be spotlighted.
	drillAny, err := engFull.Call(ctx, "bio_recall", json.RawMessage(`{"entity":"@here","id":"session:sess-drill-full#turn:2"}`))
	if err != nil {
		t.Fatalf("full bio_recall session drill: %v", err)
	}
	assertAllOccurrencesInsideSpotlighting(t, "full bio_recall session_drill", marshalRaw(drillAny), drillToolPayload, false)

	// 2. Full profile bio_trace alias:<id>: alias_edge.cue MUST be spotlighted.
	traceArgs, _ := json.Marshal(map[string]any{"entity": "@here", "target": "alias:" + aliasEdge.ID})
	traceAny, err := engFull.Call(ctx, "bio_trace", traceArgs)
	if err != nil {
		t.Fatalf("full bio_trace alias: %v", err)
	}
	assertAllOccurrencesInsideSpotlighting(t, "full bio_trace alias", marshalRaw(traceAny), strings.ToLower(aliasCue), false)

	// 3. Full profile bio_associate: related_terms MUST be spotlighted AND implicit cross-tenant @host MUST NOT leak.
	assocAny, err := engFull.Call(ctx, "bio_associate", json.RawMessage(`{"cues":["CobaltMesh"]}`))
	if err != nil {
		t.Fatalf("full bio_associate default federated: %v", err)
	}
	assocStr := marshalRaw(assocAny)
	if strings.Contains(assocStr, hostSecretMarker) {
		t.Fatalf("federated bio_associate leaked cross-tenant @host content:\n%s", assocStr)
	}
	if strings.Contains(assocStr, "@host") || strings.Contains(assocStr, "peerb") {
		t.Fatalf("federated bio_associate disclosed cross-tenant handles in NOT SEARCHED:\n%s", assocStr)
	}
	assertAllOccurrencesInsideSpotlighting(t, "full bio_associate related_terms", assocStr, "granitebridge", false)

	// 4. Full profile quiet bio_associate: vocab_hint MUST be spotlighted.
	quietAny, err := engFull.Call(ctx, "bio_associate", json.RawMessage(`{"entity":"@here","cues":["untrusted-vocab-concep"]}`))
	if err != nil {
		t.Fatalf("full bio_associate quiet: %v", err)
	}
	assertAllOccurrencesInsideSpotlighting(t, "full bio_associate quiet vocab_hint", marshalRaw(quietAny), "untrusted-vocab-concept", false)

	// 5. Explicit cross-tenant federated bio_associate MUST fail with E_TENANT_ISOLATION.
	for _, sel := range []string{"@here,peerb", "@peers", "@here,@host", "@here," + projB} {
		args, _ := json.Marshal(map[string]any{"entity": sel, "cues": []string{"CobaltMesh"}})
		if _, err := engFull.Call(ctx, "bio_associate", args); err == nil {
			t.Fatalf("expected E_TENANT_ISOLATION for cross-tenant federated bio_associate(%q), got nil", sel)
		} else if bio.ErrorPayload(err).Code != bio.ErrTenantIsolation {
			t.Fatalf("expected E_TENANT_ISOLATION for bio_associate(%q), got %v", sel, err)
		}
	}
}
