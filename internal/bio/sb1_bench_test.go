package bio

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

func buildSB1BenchLedger(t testing.TB, ledgerDir, userHome, name string, grainCount int, mode string, now time.Time) (*store.Home, Config, *Service) {
	t.Helper()
	_ = os.MkdirAll(filepath.Dir(ledgerDir), 0o700)
	svc := &Service{
		BlocklistPath: filepath.Join(filepath.Dir(ledgerDir), "absent-blocklist"),
		Clock:         func() time.Time { return now },
	}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, Config{
		EntityKind:  "project",
		DisplayName: name,
	}, InitV3Options{NoGit: true})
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
	writeRec := func(in BuildEntryV4Input) EntryV4 {
		rec, raw, err := BuildEntryV4(in)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ledgerDir, filepath.FromSlash(rec.RelPath)), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return rec
	}

	writeRec(BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "cont-a",
		Kind: "decision", TemporalLaw: "state", Topic: "architecture", SubjectKey: "deploy.region",
		Title: "Deploy primary in eu-central-1", Body: "Region A.",
		EventTime: EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	writeRec(BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "cont-b",
		Kind: "decision", TemporalLaw: "state", Topic: "architecture", SubjectKey: "deploy.region",
		Title: "Deploy primary in ap-northeast-1", Body: "Region B.",
		EventTime: EventTime{Time: "2026-01-02T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-02T00:00:00Z",
		SourceType: "told", Provenance: "told:agent", Confidence: "reported",
	})

	dueDate := now.AddDate(0, 0, 2).Format("2006-01-02")
	for i := 0; i < 5; i++ {
		writeRec(BuildEntryV4Input{
			EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("due-state-%02d", i),
			Kind: "decision", TemporalLaw: "state", Topic: "operations", SubjectKey: fmt.Sprintf("ops.due.slot%02d", i),
			Title: fmt.Sprintf("Ops due check slot %02d uses mode v%d", i, i+1), Body: fmt.Sprintf("Verify slot %02d.", i),
			EventTime:  EventTime{Time: fmt.Sprintf("2026-02-%02dT10:00:00Z", i+1), Basis: "exact"},
			RecordedAt: fmt.Sprintf("2026-02-%02dT10:00:00Z", i+1),
			ReviewAt:   dueDate, SourceType: "told", Provenance: "told:human", Confidence: "reported",
		})
	}
	writeRec(BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "shadow-old",
		Kind: "decision", TemporalLaw: "state", Topic: "operations", SubjectKey: "ops.cache.backend",
		Title: "Cache backend uses Redis 6", Body: "Older cache backend.",
		EventTime: EventTime{Time: "2026-01-10T10:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-10T10:00:00Z",
		ReviewAt: dueDate, SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	writeRec(BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "shadow-new",
		Kind: "decision", TemporalLaw: "state", Topic: "operations", SubjectKey: "ops.cache.backend",
		Title: "Cache backend uses Valkey 8", Body: "Newer cache backend.",
		EventTime: EventTime{Time: "2026-02-15T10:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-15T10:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	if mode == "trigger_no_common" || mode == "trigger_real_df" {
		writeRec(BuildEntryV4Input{
			EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "exp-target",
			Kind: "decision", TemporalLaw: "state", Topic: "runtime", SubjectKey: "runtime.port",
			Title: "alpha = 8080", Body: "Config at srv/alpha/config.yaml",
			Anchors:   []string{"symbol:SharedCoreBridge"},
			EventTime: EventTime{Time: "2026-01-05T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-05T00:00:00Z",
			SourceType: "told", Provenance: "told:human", Confidence: "reported",
		})
		if mode == "trigger_no_common" {
			// OldVal="8080" matches PrimaryVal="8080" -> triggers sharesHighIDF, ZERO common rankable anchors!
			writeRec(BuildEntryV4Input{
				EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "unkeyed-nocommon",
				Kind: "decision", TemporalLaw: "state", Topic: "operations",
				Title: "zeta migrated from 8080 to 9090", Body: "Unrelated prose.",
				Anchors:   []string{"symbol:DisjointOnlyAnchor"},
				EventTime: EventTime{Time: "2026-02-10T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-10T00:00:00Z",
				SourceType: "told", Provenance: "told:human", Confidence: "reported",
			})
		} else {
			// OldVal="8080" matches PrimaryVal="8080" AND shares explicit rankable anchor "symbol:SharedCoreBridge"
			// -> PROVABLY executes parallel ensureDF across all 7,000+ entries!
			writeRec(BuildEntryV4Input{
				EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "unkeyed-realdf",
				Kind: "decision", TemporalLaw: "state", Topic: "runtime",
				Title: "zeta migrated from 8080 to 9090", Body: "Updated srv/alpha/config.yaml directly.",
				Anchors:   []string{"symbol:SharedCoreBridge"},
				EventTime: EventTime{Time: "2026-02-10T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-10T00:00:00Z",
				SourceType: "told", Provenance: "told:human", Confidence: "reported",
			})
		}
	}

	baseTS := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < grainCount; i++ {
		ts := baseTS.Add(time.Duration(i) * time.Minute).Format(time.RFC3339)
		writeRec(BuildEntryV4Input{
			EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("grain-%05d", i),
			Kind: "impression", TemporalLaw: "grain", Topic: "journal",
			Title:     fmt.Sprintf("Grain observation #%05d steady workload", i),
			Body:      fmt.Sprintf("Log line #%05d path var/log/app_%03d.log metric=%d.", i, i%50, i),
			EventTime: EventTime{Time: ts, Basis: "exact"}, RecordedAt: ts,
			SourceType: "told", Provenance: "told:human", Confidence: "reported",
		})
	}
	// Backdate ledger entries BEFORE warming SBEC01 catalog so the persisted catalog
	// records matching FileMtime/ShardMtime and warm iterations hit CatalogHit()==true!
	past := time.Now().Add(-15 * time.Second)
	_ = filepath.Walk(ledgerDir, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, past, past)
		}
		return nil
	})
	cfg, err = OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	return h, cfg, svc
}

func TestBenchFixtureTriggerRealDFRunsEnsureDF(t *testing.T) {
	// Proves benchmark integrity: trigger_no_common does pair-local extraction (df==nil, extracts==2),
	// whereas trigger_real_df genuinely runs parallel ensureDF across all 7,000+ entries!
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		mode         string
		wantDF       bool
		wantParallel bool
		minExtracts  int
		maxExtracts  int
	}{
		{"no_trigger", false, false, 0, 0},
		{"trigger_no_common", false, false, 2, 2},
		{"trigger_real_df", true, true, 7000, 7050},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			base := t.TempDir()
			userHome := filepath.Join(base, "home")
			h, cfg, svc := buildSB1BenchLedger(t, filepath.Join(base, "ledger", ".sula-bio"), userHome, "verify-"+tc.mode, 7000, tc.mode, now)
			defer h.Close()
			if _, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, true); err != nil {
				t.Fatal(err)
			}
			// Verify warm catalog actually hits!
			snap, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, false)
			if err != nil {
				t.Fatal(err)
			}
			if !snap.CatalogHit {
				t.Fatalf("%s: expected warm CatalogHit=true after warming", tc.mode)
			}
			entries, err := LoadEntriesCataloged(h, cfg, false)
			if err != nil {
				t.Fatal(err)
			}
			fold := FoldEntriesV4(entries)
			amend := ApplyAmendmentsWithGovernance(fold.Canonical, false)
			aliases := ExtractTrustedConceptAliases(fold)
			_, oracle := buildSlotIndexInternal(fold, amend, aliases, false, true)
			if (oracle.df != nil) != tc.wantDF {
				t.Fatalf("%s: oracle.df!=nil is %v, want %v", tc.mode, oracle.df != nil, tc.wantDF)
			}
			if runtime.GOMAXPROCS(0) > 1 && oracle.parallelDF != tc.wantParallel {
				t.Fatalf("%s: oracle.parallelDF=%v, want %v", tc.mode, oracle.parallelDF, tc.wantParallel)
			}
			if oracle.extracts < tc.minExtracts || oracle.extracts > tc.maxExtracts {
				t.Fatalf("%s: oracle.extracts=%d outside [%d,%d]", tc.mode, oracle.extracts, tc.minExtracts, tc.maxExtracts)
			}
		})
	}
}

// BenchmarkDueOnlyHeavy measures in-process warm-catalog World(DueOnly: true) on 7,000+ entries.
func BenchmarkDueOnlyHeavy(b *testing.B) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for _, mode := range []string{"no_trigger", "trigger_no_common", "trigger_real_df"} {
		b.Run(mode, func(b *testing.B) {
			base := b.TempDir()
			userHome := filepath.Join(base, "home")
			h, cfg, svc := buildSB1BenchLedger(b, filepath.Join(base, "ledger", ".sula-bio"), userHome, "bench-"+mode, 7000, mode, now)
			defer h.Close()
			if _, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, true); err != nil {
				b.Fatal(err)
			}
			snapCheck, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, false)
			if err != nil || !snapCheck.CatalogHit {
				b.Fatalf("expected warm CatalogHit=true: hit=%v err=%v", snapCheck.CatalogHit, err)
			}
			b.ResetTimer()
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, false); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkBindThenWorld measures true cold-catalog bind + single-load WorldFromLedger on 7,000+ entries
// (clearing both in-memory runtime caches and on-disk entry_catalog.bin before each iteration).
func BenchmarkBindThenWorld(b *testing.B) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	b.Run("cold_catalog", func(b *testing.B) {
		base := b.TempDir()
		userHome := filepath.Join(base, "home")
		h, cfg, svc := buildSB1BenchLedger(b, filepath.Join(base, "ledger", ".sula-bio"), userHome, "bench-cold-7k", 7000, "trigger_no_common", now)
		defer h.Close()
		b.ResetTimer()
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			ResetRuntimeCaches()
			_ = os.Remove(entryCatalogPath(h))
			b.StartTimer()
			c := cfg
			led, err := HydrateConfigLoaded(context.Background(), h, &c)
			if err != nil {
				b.Fatal(err)
			}
			_ = led.PersistCatalog(h)
			if _, _, _, err := svc.WorldFromLedger(context.Background(), h, c, led, WorldOptions{DueOnly: true}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestBenchGateSB1(t *testing.T) {
	if os.Getenv("MEMLEDGER_BENCH_GATE") != "1" {
		t.Skip("set MEMLEDGER_BENCH_GATE=1 to run all 4 same-machine SB-1 ratio benchmark gates")
	}
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	runWarm := func(mode string) (testing.BenchmarkResult, *store.Home, Config, *Service) {
		base := t.TempDir()
		userHome := filepath.Join(base, "home")
		h, cfg, svc := buildSB1BenchLedger(t, filepath.Join(base, "ledger", ".sula-bio"), userHome, "gate-"+mode, 7000, mode, now)
		t.Cleanup(func() { h.Close() })
		if _, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, true); err != nil {
			t.Fatal(err)
		}
		res := testing.Benchmark(func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, false); err != nil {
					b.Fatal(err)
				}
			}
		})
		return res, h, cfg, svc
	}

	// Gate 1 & 2: no_trigger vs trigger_no_common (must be <= 1.25x no_trigger).
	rNoTrig, _, _, _ := runWarm("no_trigger")
	rNoCommon, hNC, cfgNC, svcNC := runWarm("trigger_no_common")
	ratioNC := float64(rNoCommon.NsPerOp()) / float64(max(1, rNoTrig.NsPerOp()))
	t.Logf("Gate 1/2: no_trigger=%dms trigger_no_common=%dms ratio=%.2f (<= 1.25)", rNoTrig.NsPerOp()/1e6, rNoCommon.NsPerOp()/1e6, ratioNC)
	if ratioNC > 1.25 {
		t.Fatalf("Gate 2 FAILED: trigger_no_common exceeded no_trigger * 1.25: %d vs %d ns/op", rNoCommon.NsPerOp(), rNoTrig.NsPerOp())
	}

	// Gate 3: trigger_real_df (parallel ensureDF) <= v1.1.6 eager DF reference * 1.00
	// (apples-to-apples SlotIndex comparison AND full World vs no_trigger+eager).
	rRealDFWorld, hRD, cfgRD, _ := runWarm("trigger_real_df")
	entriesRD, err := LoadEntriesCataloged(hRD, cfgRD, false)
	if err != nil {
		t.Fatal(err)
	}
	foldRD := FoldEntriesV4(entriesRD)
	amendRD := ApplyAmendmentsWithGovernance(foldRD.Canonical, false)
	aliasesRD := ExtractTrustedConceptAliases(foldRD)
	rNewSlotDF := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_, _ = buildSlotIndexInternal(foldRD, amendRD, aliasesRD, false, true)
		}
	})
	rV116Ref := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_ = v116ReferenceBuildSlotIndex(entriesRD, amendRD, aliasesRD, false)
		}
	})
	t.Logf("Gate 3: new_parallel_df_slot_index=%dms vs v116_eager_slot_index=%dms (ratio=%.2f <= 1.00); full_world_real_df=%dms vs baseline_world_plus_eager=%dms",
		rNewSlotDF.NsPerOp()/1e6, rV116Ref.NsPerOp()/1e6,
		float64(rNewSlotDF.NsPerOp())/float64(max(1, rV116Ref.NsPerOp())),
		rRealDFWorld.NsPerOp()/1e6, (rNoTrig.NsPerOp()+rV116Ref.NsPerOp())/1e6)
	if float64(rNewSlotDF.NsPerOp()) > float64(rV116Ref.NsPerOp())*1.00 {
		t.Fatalf("Gate 3 FAILED: parallel ensureDF slot index (%d ns/op) exceeded v1.1.6 eager DF reference (%d ns/op)", rNewSlotDF.NsPerOp(), rV116Ref.NsPerOp())
	}

	// Gate 4: BindThenWorld/cold_catalog <= single (LoadLedger + WorldFromLedger) * 1.10.
	rBindWorld := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			ResetRuntimeCaches()
			_ = os.Remove(entryCatalogPath(hNC))
			b.StartTimer()
			c := cfgNC
			led, err := HydrateConfigLoaded(context.Background(), hNC, &c)
			if err != nil {
				b.Fatal(err)
			}
			_ = led.PersistCatalog(hNC)
			if _, _, _, err := svcNC.WorldFromLedger(context.Background(), hNC, c, led, WorldOptions{DueOnly: true}); err != nil {
				b.Fatal(err)
			}
		}
	})
	rSingleLoad := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			ResetRuntimeCaches()
			_ = os.Remove(entryCatalogPath(hNC))
			b.StartTimer()
			led, err := LoadLedger(context.Background(), hNC, cfgNC)
			if err != nil {
				b.Fatal(err)
			}
			_ = led.PersistCatalog(hNC)
			if _, _, _, err := svcNC.WorldFromLedger(context.Background(), hNC, cfgNC, led, WorldOptions{DueOnly: true}); err != nil {
				b.Fatal(err)
			}
		}
	})
	ratioCold := float64(rBindWorld.NsPerOp()) / float64(max(1, rSingleLoad.NsPerOp()))
	t.Logf("Gate 4: BindThenWorld/cold=%dms single_load=%dms ratio=%.2f (<= 1.10)", rBindWorld.NsPerOp()/1e6, rSingleLoad.NsPerOp()/1e6, ratioCold)
	if ratioCold > 1.10 {
		t.Fatalf("Gate 4 FAILED: BindThenWorld/cold (%d ns/op) exceeded single LoadLedger+World * 1.10 (%d ns/op)", rBindWorld.NsPerOp(), rSingleLoad.NsPerOp())
	}
}

// TestExportCLIBenchFixtures is an opt-in helper (gated by SB1_EXPORT_CLI_FIXTURE)
// used by the external reproducible CLI benchmark harness to generate deterministic
// 7k + federated fixtures outside the repository.
func TestExportCLIBenchFixtures(t *testing.T) {
	root := os.Getenv("SB1_EXPORT_CLI_FIXTURE")
	if root == "" {
		t.Skip("set SB1_EXPORT_CLI_FIXTURE=<tmp-dir> to export CLI benchmark fixtures")
	}
	userHome, _ := os.UserHomeDir()
	now := time.Now().UTC()

	hNC, cfgNC, svcNC := buildSB1BenchLedger(t, filepath.Join(root, "heavy-nocommon", ".sula-bio"), userHome, "heavy-7k-nocommon", 7000, "trigger_no_common", now)
	if _, err := svcNC.World(hNC, cfgNC, WorldOptions{DueOnly: true}, true); err != nil {
		t.Fatal(err)
	}
	hNC.Close()

	hRD, cfgRD, svcRD := buildSB1BenchLedger(t, filepath.Join(root, "heavy-realdf", ".sula-bio"), userHome, "heavy-7k-realdf", 7000, "trigger_real_df", now)
	if _, err := svcRD.World(hRD, cfgRD, WorldOptions{DueOnly: true}, true); err != nil {
		t.Fatal(err)
	}
	hRD.Close()

	fedRoot := filepath.Join(root, "fed")
	hHub, cfgHub, svcHub := buildSB1BenchLedger(t, filepath.Join(fedRoot, "hub", ".sula-bio"), userHome, "fed-hub", 1500, "trigger_no_common", now)
	if _, err := svcHub.World(hHub, cfgHub, WorldOptions{DueOnly: true}, true); err != nil {
		t.Fatal(err)
	}
	var hubPeers []Peer
	for i := 1; i <= 6; i++ {
		pName := fmt.Sprintf("peer-%02d", i)
		pDir := filepath.Join(fedRoot, pName, ".sula-bio")
		hp, cfgp, svcp := buildSB1BenchLedger(t, pDir, userHome, pName, 1500, "trigger_no_common", now)
		if _, err := svcp.World(hp, cfgp, WorldOptions{DueOnly: true}, true); err != nil {
			t.Fatal(err)
		}
		pPeer := Peer{EntityID: cfgHub.EntityID, Alias: "hub", Path: filepath.Join(fedRoot, "hub", ".sula-bio"), InboundGrant: PeerAccessReadOnly}
		pBytes, _ := json.MarshalIndent(map[string]any{"format": "sula-bio/peers@1", "peers": []Peer{pPeer}}, "", "  ")
		_ = os.WriteFile(filepath.Join(hp.PrivatePath(), "peers.json"), pBytes, 0o600)
		if _, err := ApprovePeerTrust(hp, pPeer, "bench", now); err != nil {
			t.Fatal(err)
		}
		hp.Close()
		hubPeers = append(hubPeers, Peer{EntityID: cfgp.EntityID, Alias: pName, Path: pDir, OutboundAccess: PeerAccessReadOnly})
	}
	hBytes, _ := json.MarshalIndent(map[string]any{"format": "sula-bio/peers@1", "peers": hubPeers}, "", "  ")
	_ = os.WriteFile(filepath.Join(hHub.PrivatePath(), "peers.json"), hBytes, 0o600)
	for _, hpEntry := range hubPeers {
		if _, err := ApprovePeerTrust(hHub, hpEntry, "bench", now); err != nil {
			t.Fatal(err)
		}
	}
	hHub.Close()
}
