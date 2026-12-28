package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime/pprof"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/guard"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

func buildScaleActiveLedger(t testing.TB, ledgerDir, userHome string, totalActive int, grainPct int, now time.Time) (*store.Home, bio.Config, *bio.Service) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(ledgerDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(userHome, 0o700); err != nil {
		t.Fatal(err)
	}
	svc := &bio.Service{
		BlocklistPath: filepath.Join(userHome, "absent-blocklist"),
		Clock:         func() time.Time { return now },
	}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, bio.Config{
		EntityKind:  "project",
		DisplayName: fmt.Sprintf("scale-active-%d", totalActive),
		AttachedTo:  bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 256; i++ {
		if err := os.MkdirAll(filepath.Join(ledgerDir, "entries", fmt.Sprintf("%02x", i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	topics := []string{"architecture", "operations", "security", "release", "runtime", "storage", "network", "testing"}
	baseTS := now.Add(-time.Duration(totalActive) * time.Minute)
	grainCutoff := (totalActive * grainPct) / 100

	for i := 0; i < totalActive; i++ {
		ts := baseTS.Add(time.Duration(i) * time.Minute).UTC().Format(time.RFC3339)
		topic := topics[i%len(topics)]
		isGrain := i < grainCutoff
		in := bio.BuildEntryV4Input{
			EntityID:       cfg.EntityID,
			Namespace:      "client",
			IdempotencyKey: fmt.Sprintf("active-%06d", i),
			Topic:          topic,
			EventTime:      bio.EventTime{Time: ts, Basis: "exact"},
			RecordedAt:     ts,
			SourceType:     "told",
			Provenance:     "told:agent",
			Confidence:     "reported",
		}
		if isGrain {
			in.Kind = "impression"
			in.TemporalLaw = "grain"
			in.Title = fmt.Sprintf("Grain note #%06d for %s pipeline verification", i, topic)
			in.Body = fmt.Sprintf("Observed steady throughput for %s worker-%04d at batch %d. Check docs/runbook_%02d.md for details.", topic, i%1000, i, i%20)
		} else {
			in.Kind = "fact"
			if i%7 == 0 {
				in.Kind = "decision"
			}
			in.TemporalLaw = "state"
			in.SubjectKey = fmt.Sprintf("%s.item.%06d", topic, i)
			in.Title = fmt.Sprintf("Active %s record #%06d uses profile v%d", topic, i, (i%5)+1)
			in.Body = fmt.Sprintf("Service %s component-%05d is configured with profile v%d and verified against suite-%03d in staging.", topic, i, (i%5)+1, i%200)
			if i%5000 == 0 {
				in.ReviewAt = now.AddDate(0, 0, 2).Format("2006-01-02")
			}
		}
		rec, raw, err := bio.BuildEntryV4(in)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ledgerDir, filepath.FromSlash(rec.RelPath)), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Backdate files past 3s racy-clean boundary so warm SBEC01 / portrait cache hits cleanly.
	past := now.Add(-20 * time.Second)
	_ = filepath.Walk(ledgerDir, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, past, past)
		}
		return nil
	})

	cfg, err = bio.OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	return h, cfg, svc
}

func runScaleSuite(t *testing.T, totalActive, grainPct int) {
	t.Helper()
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	projDir := filepath.Join(base, "proj")
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	now := time.Now().UTC().Truncate(time.Second)

	tSeed := time.Now()
	h, cfg, svc := buildScaleActiveLedger(t, ledgerDir, userHome, totalActive, grainPct, now)
	defer h.Close()
	seedDur := time.Since(tSeed)

	cfgDir := filepath.Join(userHome, ".config", "sula-bio")
	dataDir := filepath.Join(userHome, ".local", "share", "sula-bio")
	_ = os.MkdirAll(cfgDir, 0o700)
	_ = os.MkdirAll(dataDir, 0o700)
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
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	}

	ctx := context.Background()
	bound := route.BoundEntity{
		Handle:   "@here",
		EntityID: cfg.EntityID,
		RoleKind: "self",
		Writable: true,
	}

	// 1. Cold describe compact (no SBEC01 catalog, no portrait.cache)
	bio.ResetRuntimeCaches()
	t0 := time.Now()
	outColdCompact, err := eng.DescribeWithMode(ctx, h, bound, cfg, "compact", 0)
	durColdCompact := time.Since(t0)
	if err != nil {
		t.Fatalf("cold describe compact: %v", err)
	}
	catSize := int64(-1)
	if st, err := os.Stat(filepath.Join(h.CachePath(), bio.EntryCatalogFileName)); err == nil {
		catSize = st.Size()
	}

	// 2. Warm catalog + cold portrait.cache describe compact
	bio.InvalidatePortraitCache(h)
	t0 = time.Now()
	outWarmCatCompact, err := eng.DescribeWithMode(ctx, h, bound, cfg, "compact", 0)
	durWarmCatCompact := time.Since(t0)
	if err != nil {
		t.Fatalf("warm-catalog describe compact: %v", err)
	}

	// 3. Warm portrait.cache describe compact
	t0 = time.Now()
	outWarmPortCompact, err := eng.DescribeWithMode(ctx, h, bound, cfg, "compact", 0)
	durWarmPortCompact := time.Since(t0)
	if err != nil {
		t.Fatalf("warm-portrait describe compact: %v", err)
	}

	// 4. Warm catalog describe full
	t0 = time.Now()
	outFull, err := eng.DescribeWithMode(ctx, h, bound, cfg, "full", 0)
	durFull := time.Since(t0)
	if err != nil {
		t.Fatalf("warm-catalog describe full: %v", err)
	}

	// 5. Warm catalog LoadLedger + WorldFromLedger + bio_world
	t0 = time.Now()
	led, err := bio.LoadLedger(ctx, h, cfg)
	durLoadLedger := time.Since(t0)
	if err != nil {
		t.Fatalf("LoadLedger: %v", err)
	}
	t0 = time.Now()
	snap, _, _, err := svc.WorldFromLedger(ctx, h, cfg, led, bio.WorldOptions{})
	durWorldFromLedger := time.Since(t0)
	if err != nil {
		t.Fatalf("WorldFromLedger: %v", err)
	}

	// 6. Full MCP bio_world (text)
	rawArgs, _ := json.Marshal(map[string]any{})
	t0 = time.Now()
	worldRes, err := eng.Call(ctx, "bio_world", rawArgs)
	durMCPWorld := time.Since(t0)
	if err != nil {
		t.Fatalf("bio_world: %v", err)
	}
	worldText, _ := worldRes.(string)

	// 7. Full MCP bio_world (json, default limit=200)
	rawArgsJSON, _ := json.Marshal(map[string]any{"format": "json"})
	t0 = time.Now()
	_, err = eng.Call(ctx, "bio_world", rawArgsJSON)
	durMCPWorldJSON := time.Since(t0)
	if err != nil {
		t.Fatalf("bio_world json: %v", err)
	}

	t.Logf("N=%d (grain=%d%%) | seed=%v | catalog_bytes=%d (hit=%v)",
		totalActive, grainPct, seedDur.Round(time.Millisecond), catSize, led.CatalogHit())
	t.Logf("  describe(compact) cold_catalog=%v (len=%d) | warm_catalog_cold_portrait=%v (len=%d) | warm_portrait=%v (cache_hit=%v)",
		durColdCompact.Round(time.Millisecond), len(outColdCompact["text"].(string)),
		durWarmCatCompact.Round(time.Millisecond), len(outWarmCatCompact["text"].(string)),
		durWarmPortCompact.Round(time.Millisecond), outWarmPortCompact["cache_hit"])
	t.Logf("  describe(full)    warm_catalog=%v (len=%d)",
		durFull.Round(time.Millisecond), len(outFull["text"].(string)))
	t.Logf("  world             LoadLedger=%v | WorldFromLedger=%v (active=%d, text=%dB) | bio_world(text)=%v (%dB) | bio_world(json)=%v",
		durLoadLedger.Round(time.Millisecond),
		durWorldFromLedger.Round(time.Millisecond), snap.TotalActive, len(snap.Text),
		durMCPWorld.Round(time.Millisecond), len(worldText),
		durMCPWorldJSON.Round(time.Millisecond))
}

func TestScaleActive30kBaseline(t *testing.T) {
	if os.Getenv("SULA_BIO_SCALE_BENCH") != "1" {
		t.Skip("set SULA_BIO_SCALE_BENCH=1 to run 30k/100k scale benchmark")
	}
	t.Run("30k_state_only", func(t *testing.T) {
		runScaleSuite(t, 30_000, 0)
	})
	t.Run("30k_mixed_20pct_grain", func(t *testing.T) {
		runScaleSuite(t, 30_000, 20)
	})
}

func TestScaleActive100kBaseline(t *testing.T) {
	if os.Getenv("SULA_BIO_SCALE_BENCH") != "1" {
		t.Skip("set SULA_BIO_SCALE_BENCH=1 to run 30k/100k scale benchmark")
	}
	t.Run("100k_state_only", func(t *testing.T) {
		runScaleSuite(t, 100_000, 0)
	})
}

func TestProfile30kBreakdown(t *testing.T) {
	profDir := os.Getenv("SULA_BIO_PROF_DIR")
	if profDir == "" {
		t.Skip("set SULA_BIO_PROF_DIR to capture 30k CPU profiles")
	}
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	projDir := filepath.Join(base, "proj")
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	now := time.Now().UTC().Truncate(time.Second)

	h, cfg, svc := buildScaleActiveLedger(t, ledgerDir, userHome, 30_000, 20, now)
	defer h.Close()

	cfgDir := filepath.Join(userHome, ".config", "sula-bio")
	dataDir := filepath.Join(userHome, ".local", "share", "sula-bio")
	_ = os.MkdirAll(cfgDir, 0o700)
	_ = os.MkdirAll(dataDir, 0o700)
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
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	}
	ctx := context.Background()
	bound := route.BoundEntity{Handle: "@here", EntityID: cfg.EntityID, RoleKind: "self", Writable: true}

	// Warm SBEC01 catalog once.
	if _, err := bio.LoadEntriesCataloged(h, cfg, true); err != nil {
		t.Fatal(err)
	}

	profileOp := func(name string, fn func()) {
		f, err := os.Create(filepath.Join(profDir, name+".prof"))
		if err != nil {
			t.Fatal(err)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			f.Close()
			t.Fatal(err)
		}
		t0 := time.Now()
		fn()
		dur := time.Since(t0)
		pprof.StopCPUProfile()
		f.Close()
		t.Logf("profile %s: %v", name, dur.Round(time.Millisecond))
	}

	bio.InvalidatePortraitCache(h)
	profileOp("describe_compact", func() {
		if _, err := eng.DescribeWithMode(ctx, h, bound, cfg, "compact", 0); err != nil {
			t.Fatal(err)
		}
	})

	profileOp("describe_full", func() {
		if _, err := eng.DescribeWithMode(ctx, h, bound, cfg, "full", 0); err != nil {
			t.Fatal(err)
		}
	})

	led, err := bio.LoadLedger(ctx, h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	profileOp("world_from_ledger", func() {
		if _, _, _, err := svc.WorldFromLedger(ctx, h, cfg, led, bio.WorldOptions{}); err != nil {
			t.Fatal(err)
		}
	})

	rawArgs, _ := json.Marshal(map[string]any{})
	profileOp("mcp_world_text", func() {
		if _, err := eng.Call(ctx, "bio_world", rawArgs); err != nil {
			t.Fatal(err)
		}
	})
}

func TestProfile30kColdCatalogBreakdown(t *testing.T) {
	if os.Getenv("SULA_BIO_SCALE_BENCH") != "1" {
		t.Skip("set SULA_BIO_SCALE_BENCH=1 to measure 30k cold catalog phase breakdown")
	}
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	projDir := filepath.Join(base, "proj")
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	now := time.Now().UTC().Truncate(time.Second)

	h, cfg, svc := buildScaleActiveLedger(t, ledgerDir, userHome, 30_000, 0, now)
	defer h.Close()

	cfgDir := filepath.Join(userHome, ".config", "sula-bio")
	dataDir := filepath.Join(userHome, ".local", "share", "sula-bio")
	_ = os.MkdirAll(cfgDir, 0o700)
	_ = os.MkdirAll(dataDir, 0o700)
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
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	}
	ctx := context.Background()
	bound := route.BoundEntity{Handle: "@here", EntityID: cfg.EntityID, RoleKind: "self", Writable: true}

	// Phase 1: Pure cold LoadLedger (read disk + parse + verify, NO catalog write)
	bio.ResetRuntimeCaches()
	_ = os.Remove(filepath.Join(h.CachePath(), bio.EntryCatalogFileName))
	t0 := time.Now()
	led, err := bio.LoadLedger(ctx, h, cfg)
	durColdReadParse := time.Since(t0)
	if err != nil {
		t.Fatal(err)
	}

	// Phase 2: Encode + write entry_catalog.bin (~49.4 MB)
	t0 = time.Now()
	if err := led.PersistCatalog(h); err != nil {
		t.Fatal(err)
	}
	durWriteCatalog := time.Since(t0)

	// Phase 3: Assemble Portrait v2 purely in memory (AssemblePortraitV2WithNear)
	pol, err := svc.PolicyFor(h)
	if err != nil {
		t.Fatal(err)
	}
	laws, _ := bio.ReadLawsTolerant(h, cfg)
	t0 = time.Now()
	_ = bio.AssemblePortraitV2(cfg, led.Entries(), laws, nil, bio.OreState{}, nil, "", "", pol, now, bio.DefaultPortraitTokenBudget)
	durAssemble := time.Since(t0)

	// Phase 4: Full end-to-end cold describe(compact) (for total comparison)
	bio.ResetRuntimeCaches()
	_ = os.Remove(filepath.Join(h.CachePath(), bio.EntryCatalogFileName))
	bio.InvalidatePortraitCache(h)
	t0 = time.Now()
	if _, err := eng.DescribeWithMode(ctx, h, bound, cfg, "compact", 0); err != nil {
		t.Fatal(err)
	}
	durTotalCold := time.Since(t0)

	t.Logf("30k cold describe(compact) phase breakdown: total=%v | cold_read+parse=%v | write_catalog=%v | assemble_portrait=%v",
		durTotalCold.Round(time.Millisecond),
		durColdReadParse.Round(time.Millisecond),
		durWriteCatalog.Round(time.Millisecond),
		durAssemble.Round(time.Millisecond))
}
