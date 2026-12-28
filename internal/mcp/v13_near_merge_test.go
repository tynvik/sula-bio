package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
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

func hashDirTreeV13(t *testing.T, dir string) string {
	t.Helper()
	h := sha256.New()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		h.Write([]byte(filepath.ToSlash(rel) + "\n"))
		if !d.IsDir() {
			b, rErr := os.ReadFile(p)
			if rErr != nil {
				return rErr
			}
			h.Write(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestV13ReadTimeSpoolMergeZeroDiskMutation(t *testing.T) {
	e := setup(t)
	cfgDir := filepath.Join(e.config, "sula-bio")
	dataDir := filepath.Join(e.base, "sula-data")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	e.svc.Clock = func() time.Time { return now }

	// Simulate 2 unharvested turns written 4 minutes ago into Window A's transcript
	// watched by built-in claude-jsonl adapter (0 harvest runs!).
	transcriptDir := filepath.Join(e.home, ".claude", "projects", "p1")
	if err := os.MkdirAll(transcriptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t1TS := now.Add(-5 * time.Minute).Format(time.RFC3339)
	t2TS := now.Add(-4 * time.Minute).Format(time.RFC3339)
	convFile := filepath.Join(transcriptDir, "win-a.jsonl")
	lines := []map[string]any{
		{
			"type":      "user",
			"sessionId": "win-a",
			"timestamp": t1TS,
			"cwd":       e.project,
			"message":   map[string]any{"role": "user", "content": "Testing manual white balance 3700K in indoor light"},
		},
		{
			"type":      "user",
			"sessionId": "win-a",
			"timestamp": t2TS,
			"cwd":       e.project,
			"message":   map[string]any{"role": "user", "content": "Switching wide lens to single autofocus AFS mode"},
		},
	}
	var rawBuf strings.Builder
	for _, l := range lines {
		b, _ := json.Marshal(l)
		rawBuf.Write(b)
		rawBuf.WriteByte('\n')
	}
	if err := os.WriteFile(convFile, []byte(rawBuf.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	past := now.Add(-4 * time.Minute)
	_ = os.Chtimes(convFile, past, past)

	ledgerDir := filepath.Join(e.project, ".sula-bio")
	eng := e.engine(t, route.Core)
	eng.NoRefresh = true
	eng.HostConfigDir = cfgDir
	eng.HostDataDir = dataDir

	// Snapshot exact byte tree hash & store.WriteCount BEFORE calling bio_describe!
	ledgerBefore := hashDirTreeV13(t, ledgerDir)
	dataBefore := hashDirTreeV13(t, dataDir)
	writesBefore := store.WriteCount()

	outAny, err := eng.Call(context.Background(), "bio_describe", []byte(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("bio_describe failed: %v", err)
	}
	outStr, ok := outAny.(string)
	if !ok {
		if m, mOK := outAny.(map[string]any); mOK {
			outStr, _ = m["text"].(string)
		}
	}
	if !strings.Contains(outStr, "◉ Near") {
		t.Fatalf("expected ◉ Near section in bio_describe output, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "single autofocus AFS") {
		t.Fatalf("expected unharvested Window A utterance in bio_describe output, got:\n%s", outStr)
	}
	if strings.Contains(outStr, "lag claude-jsonl") {
		t.Fatalf("fully read in-memory tail must stay synced (no false lag watermark), got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "<<<SULA-BIO-DATA") {
		t.Fatalf("expected untrusted near-field session quote to be wrapped in Spotlighting envelope:\n%s", outStr)
	}

	// Verify strict read-path purity: ZERO bytes mutated in ledgerDir or dataDir!
	if store.WriteCount() != writesBefore {
		t.Fatalf("READ-PURITY VIOLATION: store.WriteCount increased from %d to %d", writesBefore, store.WriteCount())
	}
	if after := hashDirTreeV13(t, ledgerDir); after != ledgerBefore {
		t.Fatal("READ-PURITY VIOLATION: bio_describe mutated ledger directory on disk!")
	}
	if afterData := hashDirTreeV13(t, dataDir); afterData != dataBefore {
		t.Fatal("READ-PURITY VIOLATION: bio_describe mutated spool data directory on disk!")
	}
}

func backdateDirTreeV13(t *testing.T, root string, ts time.Time) {
	t.Helper()
	var dirs []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		_ = os.Chtimes(p, ts, ts)
		return nil
	})
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.Chtimes(dirs[i], ts, ts)
	}
}

func TestV13DescribeBlocksCrossTenantNearAndNearCross(t *testing.T) {
	base := t.TempDir()
	fakeHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "config", "sula-bio")
	dataDir := filepath.Join(base, "data")
	acmeRoot := filepath.Join(base, "acme")
	globexRoot := filepath.Join(base, "globex")
	for _, d := range []string{fakeHome, cfgDir, dataDir, acmeRoot, globexRoot} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	ctx := context.Background()

	acmeLedger := filepath.Join(acmeRoot, ".sula-bio")
	acmeCfg, err := svc.InitializeV3WithOptions(ctx, acmeLedger, bio.ConfigV3{
		DisplayName: "acme-proj",
		EntityKind:  "project",
		AttachedTo:  bio.Attachment{Type: "path", Path: ".."},
		Policy:      bio.DefaultPolicy(),
	}, bio.InitV3Options{NoGit: true, Tenant: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	globexLedger := filepath.Join(globexRoot, ".sula-bio")
	if _, err := svc.InitializeV3WithOptions(ctx, globexLedger, bio.ConfigV3{
		DisplayName: "globex-proj",
		EntityKind:  "project",
		AttachedTo:  bio.Attachment{Type: "path", Path: ".."},
		Policy:      bio.DefaultPolicy(),
	}, bio.InitV3Options{NoGit: true, Tenant: "globex"}); err != nil {
		t.Fatal(err)
	}

	// Seed acme entries so near-cross WOULD collide if a conflicted session leaked anchors.
	hAcme, err := store.OpenHomeWithOptions(acmeLedger, store.OpenHomeOptions{
		ForWrite: true, UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, hAcme, acmeCfg.EntityID, bio.RecordInput{
		Kind:           "decision",
		Topic:          "hardware",
		Title:          "AlphaReactor BetaCoolant requires GammaShield interlock",
		Body:           "Always enable GammaShield when running AlphaReactor with BetaCoolant.",
		SourceType:     "told:human",
		Actor:          "tester",
		IdempotencyKey: "acme-reactor-1",
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		if _, err := svc.Record(ctx, hAcme, acmeCfg.EntityID, bio.RecordInput{
			Kind:           "fact",
			Topic:          "notes",
			Title:          fmt.Sprintf("Acme background record %d", i),
			Body:           fmt.Sprintf("Routine log entry %d", i),
			SourceType:     "told:human",
			Actor:          "tester",
			IdempotencyKey: fmt.Sprintf("acme-bg-%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	hAcme.Close()

	// Write an unharvested cross-tenant transcript mentioning AlphaReactor + BetaCoolant + GLOBEX_SECRET.
	transcriptDir := filepath.Join(fakeHome, ".claude", "projects", "cross")
	if err := os.MkdirAll(transcriptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	convFile := filepath.Join(transcriptDir, "cross-leak.jsonl")
	rec := map[string]any{
		"type":       "user",
		"sessionId":  "cross-leak",
		"uuid":       "cl-1",
		"timestamp":  now.Add(-3 * time.Minute).Format(time.RFC3339),
		"title":      "GLOBEX_DEAL_TITLE",
		"workspaces": []string{acmeRoot, globexRoot},
		"message":    map[string]any{"role": "user", "content": "Checking AlphaReactor and BetaCoolant for GLOBEX_SECRET_99"},
	}
	raw, _ := json.Marshal(rec)
	if err := os.WriteFile(convFile, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(convFile, now.Add(-3*time.Minute), now.Add(-3*time.Minute))

	sess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Full,
		WorkspaceCWD: acmeRoot,
		UserHome:     fakeHome,
		UserConfig:   filepath.Dir(cfgDir),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{
		Session:       sess,
		Bio:           svc,
		NoRefresh:     true,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	}

	outAny, err := eng.Call(ctx, "bio_describe", []byte(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("bio_describe failed: %v", err)
	}
	outMap := outAny.(map[string]any)
	txt := outMap["text"].(string)
	for _, forbidden := range []string{"GLOBEX_SECRET_99", "GLOBEX_DEAL_TITLE", "cross-leak", "near-cross"} {
		if strings.Contains(txt, forbidden) {
			t.Fatalf("CROSS-TENANT LEAK in bio_describe output (found %q):\n%s", forbidden, txt)
		}
	}
}

func TestV13DescribePortraitCacheNearFieldFreshnessAndPurity(t *testing.T) {
	e := setup(t)
	cfgDir := filepath.Join(e.config, "sula-bio")
	dataDir := filepath.Join(e.base, "sula-data")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	e.svc.Clock = func() time.Time { return now }
	ctx := context.Background()

	eng := e.engine(t, route.Full)
	eng.NoRefresh = true
	eng.HostConfigDir = cfgDir
	eng.HostDataDir = dataDir

	// Seed one entry and backdate ledger tree by 2 minutes so !racy and portrait.cache can operate.
	if _, err := eng.Call(ctx, "bio_record", []byte(`{
		"entity":"@here","kind":"decision","topic":"architecture","source_type":"told:agent",
		"title":"Primary bus uses CANFD_2M","body":"CANFD_2M carries telemetry frames.",
		"idempotency_key":"v13-cache-1"
	}`)); err != nil {
		t.Fatalf("bio_record: %v", err)
	}
	ledgerDir := filepath.Join(e.project, ".sula-bio")
	backdateDirTreeV13(t, ledgerDir, now.Add(-2*time.Minute))

	// Write an unharvested transcript (Quote A).
	transcriptDir := filepath.Join(e.home, ".claude", "projects", "p1")
	if err := os.MkdirAll(transcriptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	convFile := filepath.Join(transcriptDir, "cache-win.jsonl")
	writeTurns := func(quotes ...string) {
		var sb strings.Builder
		for i, q := range quotes {
			b, _ := json.Marshal(map[string]any{
				"type":      "user",
				"sessionId": "cache-win",
				"uuid":      fmt.Sprintf("u-%d", i+1),
				"timestamp": now.Add(-time.Duration(5-i) * time.Minute).Format(time.RFC3339),
				"cwd":       e.project,
				"message":   map[string]any{"role": "user", "content": q},
			})
			sb.Write(b)
			sb.WriteByte('\n')
		}
		if err := os.WriteFile(convFile, []byte(sb.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		mt := now.Add(-4 * time.Minute)
		_ = os.Chtimes(convFile, mt, mt)
	}
	writeTurns("QuoteAlpha initial tuning session")

	// Snapshot truth files (entries/, laws/, bio.json, FORMAT) and spool dataDir before Call 1.
	entriesBefore := hashDirTreeV13(t, filepath.Join(ledgerDir, "entries"))
	dataBefore := hashDirTreeV13(t, dataDir)

	// Call 1: cold cache miss -> computes portrait with QuoteAlpha and persists disposable local/portrait.cache.
	res1Any, err := eng.Call(ctx, "bio_describe", []byte(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("Call 1 bio_describe: %v", err)
	}
	res1 := res1Any.(map[string]any)
	if res1["cache_hit"].(bool) {
		t.Fatalf("expected Call 1 cache_hit=false, got true")
	}
	if !strings.Contains(res1["text"].(string), "QuoteAlpha") {
		t.Fatalf("expected QuoteAlpha in Call 1 output:\n%s", res1["text"])
	}
	if hashDirTreeV13(t, filepath.Join(ledgerDir, "entries")) != entriesBefore {
		t.Fatal("Call 1 mutated entries/ truth files!")
	}
	if hashDirTreeV13(t, dataDir) != dataBefore {
		t.Fatal("Call 1 mutated host spool dataDir!")
	}

	// Call 2: unchanged near-field -> MUST hit portrait.cache with ZERO disk writes!
	writesBeforeCall2 := store.WriteCount()
	res2Any, err := eng.Call(ctx, "bio_describe", []byte(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("Call 2 bio_describe: %v", err)
	}
	res2 := res2Any.(map[string]any)
	if !res2["cache_hit"].(bool) {
		t.Fatalf("expected Call 2 cache_hit=true when near-field is unchanged")
	}
	if store.WriteCount() != writesBeforeCall2 {
		t.Fatalf("expected 0 store writes on Call 2 cache hit, got delta=%d", store.WriteCount()-writesBeforeCall2)
	}
	if !strings.Contains(res2["text"].(string), "QuoteAlpha") {
		t.Fatalf("expected QuoteAlpha in Call 2 cached output:\n%s", res2["text"])
	}

	// Append QuoteBeta to the unharvested transcript (same wall clock!) -> MUST immediately invalidate!
	writeTurns("QuoteAlpha initial tuning session", "QuoteBeta fresh live update")
	res3Any, err := eng.Call(ctx, "bio_describe", []byte(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("Call 3 bio_describe: %v", err)
	}
	res3 := res3Any.(map[string]any)
	if res3["cache_hit"].(bool) {
		t.Fatalf("STALE CACHE BUG: expected Call 3 cache_hit=false after near-field transcript update")
	}
	if !strings.Contains(res3["text"].(string), "QuoteBeta") {
		t.Fatalf("expected fresh QuoteBeta in Call 3 output:\n%s", res3["text"])
	}

	// Call 4: unchanged after QuoteBeta -> MUST hit portrait.cache again with 0 writes!
	writesBeforeCall4 := store.WriteCount()
	res4Any, err := eng.Call(ctx, "bio_describe", []byte(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("Call 4 bio_describe: %v", err)
	}
	res4 := res4Any.(map[string]any)
	if !res4["cache_hit"].(bool) {
		t.Fatalf("expected Call 4 cache_hit=true after QuoteBeta settled")
	}
	if store.WriteCount() != writesBeforeCall4 {
		t.Fatalf("expected 0 store writes on Call 4 cache hit, got delta=%d", store.WriteCount()-writesBeforeCall4)
	}

	// Read-only cache mode (SULA_BIO_READONLY_CACHE=1 + route.Readonly): ZERO disk writes even on cache miss!
	writeTurns("QuoteAlpha initial tuning session", "QuoteBeta fresh live update", "QuoteGamma readonly check")
	t.Setenv("SULA_BIO_READONLY_CACHE", "1")
	writesBeforeRO := store.WriteCount()
	resROAny, err := eng.Call(ctx, "bio_describe", []byte(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("RO bio_describe: %v", err)
	}
	resRO := resROAny.(map[string]any)
	if store.WriteCount() != writesBeforeRO {
		t.Fatalf("READ-PURITY VIOLATION under SULA_BIO_READONLY_CACHE=1: store.WriteCount delta=%d", store.WriteCount()-writesBeforeRO)
	}
	if !strings.Contains(resRO["text"].(string), "QuoteGamma") {
		t.Fatalf("expected fresh QuoteGamma under SULA_BIO_READONLY_CACHE=1:\n%s", resRO["text"])
	}

	// Also verify Readonly profile enforces zero writes even without env var.
	t.Setenv("SULA_BIO_READONLY_CACHE", "")
	roEng := e.engine(t, route.Readonly)
	roEng.NoRefresh = true
	roEng.HostConfigDir = cfgDir
	roEng.HostDataDir = dataDir
	writesBeforeProfRO := store.WriteCount()
	resProfROAny, err := roEng.Call(ctx, "bio_describe", []byte(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("Readonly profile bio_describe: %v", err)
	}
	if store.WriteCount() != writesBeforeProfRO {
		t.Fatalf("READ-PURITY VIOLATION under route.Readonly: store.WriteCount delta=%d", store.WriteCount()-writesBeforeProfRO)
	}
	if !strings.Contains(resProfROAny.(map[string]any)["text"].(string), "QuoteGamma") {
		t.Fatalf("expected fresh QuoteGamma under route.Readonly")
	}
}

func TestV13DescribeLargeLedgerCachePerformance(t *testing.T) {
	numEntries := 1400
	numSessions := 6600
	if testing.Short() {
		numEntries = 200
		numSessions = 600
	}

	base := t.TempDir()
	fakeHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "config", "sula-bio")
	dataDir := filepath.Join(base, "data")
	projDir := filepath.Join(base, "large-proj")
	for _, d := range []string{fakeHome, cfgDir, dataDir, projDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	ctx := context.Background()

	ledgerDir := filepath.Join(projDir, ".sula-bio")
	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, bio.ConfigV3{
		DisplayName: "large-bench",
		EntityKind:  "project",
		AttachedTo:  bio.Attachment{Type: "path", Path: ".."},
		Policy:      bio.DefaultPolicy(),
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}

	// Populate synthetic entries directly as valid Standard 1.0 v4 entry files across 256 hex shards.
	topics := []string{"architecture", "cinema", "audio", "network", "storage", "notes"}
	entryTS := now.Add(-48 * time.Hour).Format(time.RFC3339)
	for i := 0; i < numEntries; i++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("bench-entry-%06d", i)))
		idHex := hex.EncodeToString(sum[:])
		eid := "k-" + idHex
		shard := idHex[:2]
		shardDir := filepath.Join(ledgerDir, "entries", shard)
		if err := os.MkdirAll(shardDir, 0o700); err != nil {
			t.Fatal(err)
		}
		topic := topics[i%len(topics)]
		front := fmt.Sprintf(
			"---\nformat: sula-bio/entry@4\nid: %s\nkind: fact\ntemporal_law: state\ntopic: %s\nsource_type: told:human\nprovenance: told:human\nactor: bench\nrecorded_at: %s\ntitle: Synthetic entry %04d for %s\n---\nBody content for synthetic benchmark entry %04d.\n",
			eid, topic, entryTS, i, topic, i,
		)
		if err := os.WriteFile(filepath.Join(shardDir, eid+".md"), []byte(front), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Populate synthetic sessions across 24 months under PrivateRoot/sessions/.
	hOpen, err := store.OpenHomeWithOptions(ledgerDir, store.OpenHomeOptions{
		ForWrite: true, UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	sessBaseDir := filepath.Join(hOpen.PrivatePath(), "sessions")
	hOpen.Close()

	months := make([]string, 24)
	for m := 0; m < 24; m++ {
		months[m] = now.AddDate(0, -m, 0).Format("2006-01")
		if err := os.MkdirAll(filepath.Join(sessBaseDir, months[m]), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	oldMtime := now.Add(-30 * 24 * time.Hour)
	recentMtime := now.Add(-2 * time.Hour)
	for i := 0; i < numSessions; i++ {
		month := months[i%len(months)]
		sid := fmt.Sprintf("bench-s-%06d", i)
		p := filepath.Join(sessBaseDir, month, sid+".jsonl")
		line := fmt.Sprintf(
			`{"format":"sula-bio/session-turn@2","entity_id":%q,"session_id":%q,"turn_seq":1,"role":"user","timestamp":%q,"recorded_at":%q,"content":"Synthetic session turn %d","provenance":"told:agent"}`+"\n",
			cfg.EntityID, sid, entryTS, entryTS, i,
		)
		if err := os.WriteFile(p, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
		mt := oldMtime
		if i < 6 {
			mt = recentMtime
		}
		_ = os.Chtimes(p, mt, mt)
	}
	backdateDirTreeV13(t, ledgerDir, now.Add(-2*time.Minute))
	// Re-apply recent mtime on top 6 sessions so 72h committed near-field scanning is exercised too.
	for i := 0; i < 6; i++ {
		month := months[i%len(months)]
		p := filepath.Join(sessBaseDir, month, fmt.Sprintf("bench-s-%06d.jsonl", i))
		_ = os.Chtimes(p, recentMtime, recentMtime)
	}

	// Add one unharvested Claude transcript so near-field tail probing is exercised too.
	transcriptDir := filepath.Join(fakeHome, ".claude", "projects", "bench")
	if err := os.MkdirAll(transcriptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	convFile := filepath.Join(transcriptDir, "live-tail.jsonl")
	rawLine, _ := json.Marshal(map[string]any{
		"type":      "user",
		"sessionId": "live-tail",
		"uuid":      "lt-1",
		"timestamp": now.Add(-4 * time.Minute).Format(time.RFC3339),
		"cwd":       projDir,
		"message":   map[string]any{"role": "user", "content": "Active large ledger live tail probe"},
	})
	if err := os.WriteFile(convFile, append(rawLine, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(convFile, now.Add(-4*time.Minute), now.Add(-4*time.Minute))

	sess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Full,
		WorkspaceCWD: projDir,
		UserHome:     fakeHome,
		UserConfig:   filepath.Dir(cfgDir),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{
		Session:       sess,
		Bio:           svc,
		NoRefresh:     true,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	}

	// Measure ProbeNearFieldReadOnly directly (lagging with unharvested tail).
	tProbe0 := time.Now()
	probeSnap := capture.ProbeNearFieldReadOnly(ctx, capture.NearProbeOptions{
		EntityID:      cfg.EntityID,
		EntityRoot:    projDir,
		LedgerDir:     ledgerDir,
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		Now:           now,
	})
	probeLagDur := time.Since(tProbe0)
	if len(probeSnap.Sessions) != 1 {
		t.Fatalf("expected 1 near session in large bench, got %d", len(probeSnap.Sessions))
	}

	// Call 1 (cold cache miss).
	tCold0 := time.Now()
	out1Any, err := eng.Call(ctx, "bio_describe", []byte(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("Call 1 bio_describe: %v", err)
	}
	coldDur := time.Since(tCold0)
	out1 := out1Any.(map[string]any)
	if out1["cache_hit"].(bool) {
		t.Fatalf("expected cold Call 1 cache_hit=false")
	}

	// Simulate fresh CLI invocation by resetting in-process runtime caches before Call 2!
	bio.ResetRuntimeCaches()
	tWarmCLI0 := time.Now()
	out2Any, err := eng.Call(ctx, "bio_describe", []byte(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("Call 2 bio_describe: %v", err)
	}
	warmCLIDur := time.Since(tWarmCLI0)
	out2 := out2Any.(map[string]any)
	if !out2["cache_hit"].(bool) {
		t.Fatalf("expected Call 2 cache_hit=true on large ledger")
	}

	// Call 3 (warm in-process MCP server).
	tWarmMCP0 := time.Now()
	out3Any, err := eng.Call(ctx, "bio_describe", []byte(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("Call 3 bio_describe: %v", err)
	}
	warmMCPDur := time.Since(tWarmMCP0)
	if !out3Any.(map[string]any)["cache_hit"].(bool) {
		t.Fatalf("expected Call 3 cache_hit=true")
	}

	// Also measure ComputePortraitFingerprintWithNear + LoadPortraitCache in isolation (cold process state).
	bio.ResetRuntimeCaches()
	hRead, err := store.OpenHomeWithOptions(ledgerDir, store.OpenHomeOptions{
		ForWrite: false, UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hRead.Close()
	tFP0 := time.Now()
	fp, racy := bio.ComputePortraitFingerprintWithNear(hRead, cfg, "", bio.NearFieldFingerprint(probeSnap), now)
	fpColdDur := time.Since(tFP0)
	tLoad0 := time.Now()
	_, loadOK := bio.LoadPortraitCache(hRead, cfg.EntityID, fp)
	loadDur := time.Since(tLoad0)

	t.Logf("LARGE LEDGER (%d entries / %d sessions): probe_lag=%v | fp_cold=%v (racy=%v) | cache_load=%v (ok=%v) | describe_cold=%v | describe_warm_cli=%v | describe_warm_mcp=%v",
		numEntries, numSessions, probeLagDur, fpColdDur, racy, loadDur, loadOK, coldDur, warmCLIDur, warmMCPDur)

	// Measure ProbeNearFieldReadOnly when all streams are synced (after removing the lagging file).
	_ = os.Remove(convFile)
	tProbeSync0 := time.Now()
	syncSnap := capture.ProbeNearFieldReadOnly(ctx, capture.NearProbeOptions{
		EntityID:      cfg.EntityID,
		EntityRoot:    projDir,
		LedgerDir:     ledgerDir,
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		Now:           now,
	})
	probeSyncDur := time.Since(tProbeSync0)
	t.Logf("LARGE LEDGER probe_synced=%v (sessions=%d watermarks=%d)", probeSyncDur, len(syncSnap.Sessions), len(syncSnap.Watermarks))

	maxWarmCLI := time.Second
	if raceDetectorEnabled {
		maxWarmCLI = 3 * time.Second
	}
	if warmCLIDur > maxWarmCLI {
		t.Fatalf("warm CLI describe exceeded %v target (race=%t): %v", maxWarmCLI, raceDetectorEnabled, warmCLIDur)
	}
}

func TestV13FullProfileAssociateNearCrossSpotlighted(t *testing.T) {
	e := setup(t)
	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	e.svc.Clock = func() time.Time { return now }
	ctx := context.Background()

	eng := e.engine(t, route.Full)
	eng.NoRefresh = true

	// Seed an untrusted (told:agent) entry with 3 distinct symbols plus background entries.
	if _, err := eng.Call(ctx, "bio_record", []byte(`{
		"entity":"@here","kind":"decision","topic":"ops","source_type":"told:agent",
		"title":"RadarChipX WaveGuideY requires ThermalPadZ",
		"body":"Mount ThermalPadZ under RadarChipX and WaveGuideY.",
		"idempotency_key":"nc-spot-1"
	}`)); err != nil {
		t.Fatalf("bio_record 1: %v", err)
	}
	if _, err := eng.Call(ctx, "bio_record", []byte(`{
		"entity":"@here","kind":"decision","topic":"ops","source_type":"told:agent",
		"title":"DeployGate.v1 rollout check",
		"body":"DeployGate.v1 verifies health.",
		"idempotency_key":"nc-spot-2"
	}`)); err != nil {
		t.Fatalf("bio_record 2: %v", err)
	}
	for i := 0; i < 6; i++ {
		if _, err := eng.Call(ctx, "bio_record", []byte(fmt.Sprintf(`{
			"entity":"@here","kind":"fact","topic":"notes","source_type":"told:agent",
			"title":"Background entry %d","body":"Routine background text %d",
			"idempotency_key":"nc-spot-bg-%d"
		}`, i, i, i))); err != nil {
			t.Fatal(err)
		}
	}

	resAny, err := eng.Call(ctx, "bio_associate", []byte(`{
		"entity":"@here",
		"cues":["DeployGate.v1","RadarChipX","WaveGuideY"],
		"limit":1
	}`))
	if err != nil {
		t.Fatalf("bio_associate: %v", err)
	}
	res := resAny.(bio.AssociateResult)
	if len(res.NearCrossLines) == 0 {
		t.Fatalf("expected at least 1 near-cross line, got 0 (text=%s)", res.Text)
	}
	for _, ncl := range res.NearCrossLines {
		if !strings.Contains(ncl, "<<<SULA-BIO-DATA") {
			t.Fatalf("expected untrusted NearCrossLine in Full profile to be wrapped in Spotlighting envelope, got: %q", ncl)
		}
	}
	if !strings.Contains(res.Text, "near-cross") {
		t.Fatalf("expected rebuilt res.Text in Full profile to preserve Spotlighted near-cross lines:\n%s", res.Text)
	}
}

func TestV13DescribeWithHugeSpoolRecordsStaysFastAndReadPure(t *testing.T) {
	e := setup(t)
	cfgDir := filepath.Join(e.config, "sula-bio")
	dataDir := filepath.Join(e.base, "sula-data")
	for _, d := range []string{cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Date(2026, 12, 26, 15, 30, 0, 0, time.UTC)
	e.svc.Clock = func() time.Time { return now }
	ctx := context.Background()

	eng := e.engine(t, route.Full)
	eng.NoRefresh = true
	eng.HostConfigDir = cfgDir
	eng.HostDataDir = dataDir

	// Backdate ledger so portrait.cache warms cleanly on Call 1 and hits on Call 2.
	ledgerDir := filepath.Join(e.project, ".sula-bio")
	backdateDirTreeV13(t, ledgerDir, now.Add(-5*time.Minute))

	sp, err := capture.ResolveSpoolPaths(dataDir, e.home)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sp.Records, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sp.Unattributed, 0o700); err != nil {
		t.Fatal(err)
	}

	numRecords := 2000
	if testing.Short() {
		numRecords = 400
	}
	recBody := []byte(`{"format":"sula-bio/spool-record@1","spool_ref":"r","status":"projected","turn":{"format":"sula-bio/turn@1","client":"claude","conversation_id":"c","turn_index":1,"role":"user","ts":"2026-12-26T15:00:00Z"}}` + "\n")
	for i := 0; i < numRecords; i++ {
		if err := os.WriteFile(filepath.Join(sp.Records, fmt.Sprintf("rec-%06d.json", i)), recBody, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Write a >4 MiB stale spool_index.json + fresh health.json older than sp.Records.
	idxPath := filepath.Join(sp.Root, "spool_index.json")
	var idxBuf strings.Builder
	idxBuf.WriteString(`{"format":"sula-bio/spool-index@2","records_dir_mtime_nano":1,"record_count":1,"entries":{`)
	pad := strings.Repeat("y", 1024)
	for i := 0; i < 4096; i++ {
		if i > 0 {
			idxBuf.WriteByte(',')
		}
		fmt.Fprintf(&idxBuf, `"k%05d":{"s":"projected","sa":"2026-12-26T15:00:00Z","dk":"%s"}`, i, pad)
	}
	idxBuf.WriteString("}}\n")
	if err := os.WriteFile(idxPath, []byte(idxBuf.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	staleMtime := now.Add(-10 * time.Minute)
	_ = os.Chtimes(idxPath, staleMtime, staleMtime)
	idxBefore, err := os.Stat(idxPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := capture.SaveHealthState(sp, capture.HealthStateFile{
		LastHarvestAt:    now.Add(-2 * time.Minute).Format(time.RFC3339),
		ResidueUpdatedAt: now.Add(-2 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(sp.Unattributed, now.Add(-5*time.Minute), now.Add(-5*time.Minute))
	_ = os.Chtimes(sp.HealthFile, now.Add(-2*time.Minute), now.Add(-2*time.Minute))
	_ = os.Chtimes(sp.Records, now, now)

	// Call 1 warms portrait.cache.
	if _, err := eng.Call(ctx, "bio_describe", []byte(`{"entity":"@here"}`)); err != nil {
		t.Fatalf("Call 1 bio_describe: %v", err)
	}

	// Call 2 (warm cache hit, even with sp.Records newer than health.json & 4 MiB stale spool_index.json).
	writesBefore := store.WriteCount()
	t0 := time.Now()
	outAny, err := eng.Call(ctx, "bio_describe", []byte(`{"entity":"@here"}`))
	dur := time.Since(t0)
	if err != nil {
		t.Fatalf("Call 2 bio_describe: %v", err)
	}
	outMap := outAny.(map[string]any)
	if !outMap["cache_hit"].(bool) {
		t.Fatalf("expected Call 2 cache_hit=true")
	}
	if store.WriteCount() != writesBefore {
		t.Fatalf("READ-PURITY VIOLATION on Call 2: store.WriteCount delta=%d", store.WriteCount()-writesBefore)
	}
	idxAfter, err := os.Stat(idxPath)
	if err != nil {
		t.Fatal(err)
	}
	if idxAfter.Size() != idxBefore.Size() || !idxAfter.ModTime().Equal(idxBefore.ModTime()) {
		t.Fatal("READ-PURITY VIOLATION: bio_describe modified spool_index.json")
	}
	t.Logf("DESCRIBE WITH HUGE SPOOL (%d records, stale 4 MiB spool_index.json): warm_call=%v", numRecords, dur)
	if dur > 300*time.Millisecond {
		t.Fatalf("warm bio_describe unexpectedly slow with huge spool: %v", dur)
	}
}
