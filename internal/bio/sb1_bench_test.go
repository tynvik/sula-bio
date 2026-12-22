package bio

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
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
			Title: "alpha = 8080", Body: "Path /srv/alpha/config.yaml",
			EventTime: EventTime{Time: "2026-01-05T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-05T00:00:00Z",
			SourceType: "told", Provenance: "told:human", Confidence: "reported",
		})
		if mode == "trigger_no_common" {
			writeRec(BuildEntryV4Input{
				EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "unkeyed-nocommon",
				Kind: "decision", TemporalLaw: "state", Topic: "operations",
				Title: "zeta migrated from 8080 to 9090", Body: "Unrelated prose.",
				EventTime: EventTime{Time: "2026-02-10T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-10T00:00:00Z",
				SourceType: "told", Provenance: "told:human", Confidence: "reported",
			})
		} else {
			writeRec(BuildEntryV4Input{
				EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "unkeyed-realdf",
				Kind: "decision", TemporalLaw: "state", Topic: "runtime",
				Title: "zeta migrated from 8080 to 9090", Body: "Updated /srv/alpha/config.yaml directly.",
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
			Body:      fmt.Sprintf("Log line #%05d path /var/log/app_%03d.log metric=%d.", i, i%50, i),
			EventTime: EventTime{Time: ts, Basis: "exact"}, RecordedAt: ts,
			SourceType: "told", Provenance: "told:human", Confidence: "reported",
		})
	}
	cfg, err = OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	return h, cfg, svc
}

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
			past := time.Now().Add(-10 * time.Second)
			_ = filepath.Walk(base, func(p string, info os.FileInfo, err error) error {
				if err == nil {
					_ = os.Chtimes(p, past, past)
				}
				return nil
			})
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

func BenchmarkBindThenWorld(b *testing.B) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	b.Run("cold_catalog", func(b *testing.B) {
		base := b.TempDir()
		userHome := filepath.Join(base, "home")
		h, cfg, svc := buildSB1BenchLedger(b, filepath.Join(base, "ledger", ".sula-bio"), userHome, "bench-cold", 3000, "trigger_no_common", now)
		defer h.Close()
		b.ResetTimer()
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			ResetRuntimeCaches()
			_ = os.Remove(entryCatalogPath(h))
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
		t.Skip("set MEMLEDGER_BENCH_GATE=1 to run same-machine SB-1 ratio benchmark gates")
	}
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	runBench := func(mode string) testing.BenchmarkResult {
		base := t.TempDir()
		userHome := filepath.Join(base, "home")
		h, cfg, svc := buildSB1BenchLedger(t, filepath.Join(base, "ledger", ".sula-bio"), userHome, "gate-"+mode, 7000, mode, now)
		defer h.Close()
		if _, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, true); err != nil {
			t.Fatal(err)
		}
		past := time.Now().Add(-10 * time.Second)
		_ = filepath.Walk(base, func(p string, info os.FileInfo, err error) error {
			if err == nil {
				_ = os.Chtimes(p, past, past)
			}
			return nil
		})
		return testing.Benchmark(func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, false); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	rNoTrig := runBench("no_trigger")
	rNoCommon := runBench("trigger_no_common")
	t.Logf("no_trigger=%dms trigger_no_common=%dms ratio=%.2f", rNoTrig.NsPerOp()/1e6, rNoCommon.NsPerOp()/1e6, float64(rNoCommon.NsPerOp())/float64(max(1, rNoTrig.NsPerOp())))
	if float64(rNoCommon.NsPerOp()) > float64(rNoTrig.NsPerOp())*1.25 {
		t.Fatalf("trigger_no_common exceeded no_trigger * 1.25: %d vs %d ns/op", rNoCommon.NsPerOp(), rNoTrig.NsPerOp())
	}
}
