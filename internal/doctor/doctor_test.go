package doctor

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

func ledger(t *testing.T) (string, bio.ConfigV3, *bio.Service) {
	t.Helper()
	base := t.TempDir()
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	path := filepath.Join(base, "bio")
	cfg, err := svc.InitializeV3(context.Background(), path, bio.ConfigV3{DisplayName: "doctor", EntityKind: "custom", AttachedTo: bio.Attachment{Type: "proxy"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	return path, cfg, svc
}

func check(rep Report, name string) Check {
	for _, c := range rep.Checks {
		if c.Name == name {
			return c
		}
	}
	return Check{}
}

func addLaws(t *testing.T, path string, cfg bio.ConfigV3, svc *bio.Service, n int) string {
	t.Helper()
	h, err := store.OpenHome(path, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	head := bio.EmptyLawsHead
	for i := 0; i < n; i++ {
		r, err := svc.ApplyLaw(context.Background(), h, cfg.EntityID, bio.LawOp{Action: "add", ExpectHead: head, OpID: "law-op-doc-" + string(rune('a'+i)) + "1", Text: "rule " + string(rune('a'+i)), Why: "doctor test"})
		if err != nil {
			t.Fatal(err)
		}
		head = r.Head
	}
	return head
}

func TestTornTailQuarantineAndFrozenWrites(t *testing.T) {
	path, cfg, svc := ledger(t)
	addLaws(t, path, cfg, svc, 2)
	ctx := context.Background()
	h0, _ := store.OpenHome(path, false, "")
	ll, err := bio.ReadLawLedger(h0, cfg)
	h0.Close()
	if err != nil || len(ll.Events) != 2 {
		t.Fatalf("ReadLawLedger: len=%d err=%v", len(ll.Events), err)
	}
	evPath := filepath.Join(path, filepath.FromSlash(ll.Events[0].RelPath))
	good, err := os.ReadFile(evPath)
	if err != nil {
		t.Fatal(err)
	}

	// Tampering a content-addressed law-event@4 file must be detected by doctor and freeze law writes.
	tampered := []byte(strings.Replace(string(good), "rule ", "ruleX ", 1))
	if err := os.WriteFile(evPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	rep := Run(ctx, Options{Path: path})
	if rep.Healthy || check(rep, "laws").Status != "error" {
		t.Fatalf("law event tamper not detected: %+v", check(rep, "laws"))
	}
	h, _ := store.OpenHome(path, true, "")
	_, applyErr := svc.ApplyLaw(ctx, h, cfg.EntityID, bio.LawOp{Action: "add", Text: "x", Why: "y"})
	h.Close()
	if code := bio.ErrorPayload(applyErr).Code; code != bio.ErrLawsCorrupt {
		t.Fatalf("writes must freeze on corrupt law DAG: %v", applyErr)
	}
	// doctor --fix must NEVER silently overwrite a corrupt content-addressed law event.
	fixed := Run(ctx, Options{Path: path, Fix: true})
	if lc := check(fixed, "laws"); lc.Status != "error" {
		t.Fatalf("corrupt law event must not be silently repaired: %+v", lc)
	}
	if after, _ := os.ReadFile(evPath); string(after) != string(tampered) {
		t.Fatal("unsafe repair modified corrupt law event")
	}
	_ = os.WriteFile(evPath, good, 0o600)
	if okRep := Run(ctx, Options{Path: path}); !okRep.Healthy {
		t.Fatalf("restored ledger should be healthy: %+v", okRep.Checks)
	}
}

func TestLawsDriftProtection(t *testing.T) {
	path, cfg, svc := ledger(t)
	addLaws(t, path, cfg, svc, 1)
	ctx := context.Background()
	// In Standard 1.0, views/laws.md is a gitignored derived view regenerated on demand.
	viewMD := filepath.Join(path, "views", "laws.md")
	_ = os.Remove(viewMD)
	rep := Run(ctx, Options{Path: path, Fix: true})
	if !rep.Healthy {
		t.Fatalf("doctor --fix on valid DAG failed: %+v", rep.Checks)
	}
	raw, err := os.ReadFile(viewMD)
	if err != nil || !strings.Contains(string(raw), "rule a") {
		t.Fatalf("views/laws.md not regenerated: %q %v", string(raw), err)
	}
}

func TestPermissionAndIgnoreRepair(t *testing.T) {
	path, _, _ := ledger(t)
	ctx := context.Background()
	os.Chmod(filepath.Join(path, "bio.json"), 0o644)
	os.Chmod(filepath.Join(path, "entries"), 0o755)
	os.WriteFile(filepath.Join(path, ".gitignore"), []byte("local/\n"), 0o600)
	rep := Run(ctx, Options{Path: path})
	if rep.Healthy || check(rep, "permissions").Status != "error" {
		t.Fatalf("drift undetected: %+v", check(rep, "permissions"))
	}
	fixed := Run(ctx, Options{Path: path, Fix: true})
	if !fixed.Healthy || check(fixed, "permissions").Status != "fixed" {
		t.Fatalf("repair: %+v", fixed.Checks)
	}
	st, _ := os.Stat(filepath.Join(path, "bio.json"))
	raw, _ := os.ReadFile(filepath.Join(path, ".gitignore"))
	if st == nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) || !strings.Contains(string(raw), "*.corrupt-*") || !strings.HasPrefix(string(raw), "local/\n") {
		t.Fatalf("repaired state %v %q", st, raw)
	}
	if again := Run(ctx, Options{Path: path}); !again.Healthy {
		t.Fatalf("not healthy after repair: %+v", again.Checks)
	}
}

func TestThreeDimensionalStatus(t *testing.T) {
	path, cfg, svc := ledger(t)
	h, _ := store.OpenHome(path, true, "")
	ctx := context.Background()
	if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{Title: "untagged", Body: "b", SourceType: "unspecified"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{Topic: "new-area", Title: "t", Body: "b", SourceType: "told:human", IdempotencyKey: "status-key-1"}); err != nil {
		t.Fatal(err)
	}
	h.Close()
	st, err := BuildStatus(ctx, Options{Path: path})
	if err != nil || st.Structure.Status != "ok" {
		t.Fatalf("%+v %v", st.Structure, err)
	}
	m := st.Maintenance
	if m.UnsortedEntries != 1 || len(m.UncataloguedTopics) != 1 || !st.Persistence.GitHeadExcludesUntracked || st.Persistence.LedgerHead == "" {
		t.Fatalf("status %+v %+v", m, st.Persistence)
	}
	// Tamper FORMAT to verify BuildStatus reports structure error.
	os.WriteFile(filepath.Join(path, "FORMAT"), []byte("bad-format\n"), 0o600)
	st, _ = BuildStatus(ctx, Options{Path: path})
	if st.Structure.Status != "error" {
		t.Fatal("structure error not surfaced")
	}
}

func TestLegacyLedgerReadOnly(t *testing.T) {
	base := t.TempDir()
	old := filepath.Join(base, "old")
	os.MkdirAll(filepath.Join(old, "entries"), 0o700)
	os.WriteFile(filepath.Join(old, "bio.json"), []byte(`{"schema_version":"0.2","machine_id":"0123456789abcdef0123456789abcdef","name":"legacy","mode":"personal","created_at":"2026-11-01T00:00:00Z","peers":[]}`), 0o600)
	os.WriteFile(filepath.Join(old, "laws.md"), []byte("# Standing Laws\n\n## 安全与红线\n\n- 旧规则\n"), 0o600)
	os.WriteFile(filepath.Join(old, "laws.history.jsonl"), nil, 0o600)
	before, _ := os.ReadDir(old)
	rep := Run(context.Background(), Options{Path: old, Fix: true})
	if rep.Healthy {
		t.Fatalf("legacy pre-1.0 ledger must fail closed: %+v", rep)
	}
	after, _ := os.ReadDir(old)
	if len(after) != len(before) {
		t.Fatal("doctor --fix created files in a legacy ledger")
	}
}

func TestEmbeddedProjectGitCheckoutPermissions(t *testing.T) {
	base := t.TempDir()
	proj := filepath.Join(base, "proj")
	os.MkdirAll(proj, 0o700)
	path := filepath.Join(proj, ".sula-bio")
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := svc.InitializeV3(context.Background(), path, bio.ConfigV3{
		DisplayName:     "proj",
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(path, true, "")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Title: "first", Body: "body", SourceType: "told:human", IdempotencyKey: "perm-test-0001",
	})
	if err != nil {
		t.Fatal(err)
	}
	entryObj, err := bio.ReadEntry(h.Root(), cfg, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	h.Close()

	// Simulate standard git clone / git checkout permissions (0755 dirs, 0644 files)
	// on the Git-tracked truth layer while keeping locks/ and local/ at 0700/0600.
	shard := rec.ID[2:4]
	for _, d := range []string{path, filepath.Join(path, "entries"), filepath.Join(path, "entries", shard), filepath.Join(path, "proposals"), filepath.Join(path, "proposals", "items"), filepath.Join(path, "proposals", "decisions")} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(path, "FORMAT"), filepath.Join(path, "bio.json"), filepath.Join(path, ".gitignore"), filepath.Join(path, filepath.FromSlash(entryObj.RelPath))} {
		if err := os.Chmod(f, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	rep := Run(ctx, Options{Path: path})
	if !rep.Healthy || check(rep, "permissions").Status != "ok" {
		t.Fatalf("0755/0644 project truth layer should be healthy: %+v", check(rep, "permissions"))
	}
	// doctor --fix must NOT consider 0755/0644 truth layer as drifted.
	fixRep := Run(ctx, Options{Path: path, Fix: true})
	if !fixRep.Healthy || check(fixRep, "permissions").Status != "ok" {
		t.Fatalf("doctor --fix should leave healthy 0755/0644 untouched: %+v", check(fixRep, "permissions"))
	}
	// Subsequent writes into an existing 0755 shard directory must succeed.
	h, err = store.OpenHome(path, true, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Title: "second", Body: "body 2", SourceType: "told:agent", IdempotencyKey: "perm-test-0002",
	}); err != nil {
		t.Fatalf("write into 0755 project truth shard failed: %v", err)
	}
	h.Close()

	if runtime.GOOS != "windows" {
		// World-writable (0666/0777) truth files MUST still be rejected and repaired.
		os.Chmod(filepath.Join(path, "bio.json"), 0o666)
		if bad := Run(ctx, Options{Path: path}); bad.Healthy || check(bad, "permissions").Status != "error" {
			t.Fatalf("world-writable bio.json must fail: %+v", check(bad, "permissions"))
		}
		if fixed := Run(ctx, Options{Path: path, Fix: true}); !fixed.Healthy || check(fixed, "permissions").Status != "fixed" {
			t.Fatalf("doctor --fix should repair 0666 bio.json: %+v", check(fixed, "permissions"))
		}

		// Runtime private locks/ and local/ MUST stay strictly 0700/0600.
		locksDir := filepath.Join(path, "private", "locks")
		os.Chmod(locksDir, 0o755)
		if bad := Run(ctx, Options{Path: path}); bad.Healthy || check(bad, "permissions").Status != "error" {
			t.Fatalf("0755 locks/ must fail: %+v", check(bad, "permissions"))
		}
		if fixed := Run(ctx, Options{Path: path, Fix: true}); !fixed.Healthy || check(fixed, "permissions").Status != "fixed" {
			t.Fatalf("doctor --fix should tighten locks/ back to 0700: %+v", check(fixed, "permissions"))
		}
		if st, _ := os.Stat(locksDir); st.Mode().Perm() != 0o700 {
			t.Fatalf("locks/ mode %v want 0700", st.Mode().Perm())
		}
	}
}

func TestFastStatusEpistemicHonestyVsDoctor(t *testing.T) {
	path, cfg, svc := ledger(t)
	ctx := context.Background()
	h, err := store.OpenHome(path, true, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Title: "entry 1", Body: "body 1", SourceType: "told:human", IdempotencyKey: "honest-0001",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-honest-01", Role: "user", Content: "hello world",
		IdempotencyKey: "honest-turn-1", Channel: "cli",
	}); err != nil {
		t.Fatal(err)
	}
	h.Close()

	// 1. Read-only BuildStatus (AllowCacheWrite=false) must not create cache files and must report honest fast-path summaries.
	_ = os.Remove(filepath.Join(path, "private", "local", "entry_catalog.bin"))
	writesBefore := store.WriteCount()
	stRO, err := BuildStatus(ctx, Options{Path: path, Service: svc, AllowCacheWrite: false})
	if err != nil || stRO.Structure.Status != "ok" {
		t.Fatalf("status ro failed: %+v err=%v", stRO.Structure, err)
	}
	if store.WriteCount() != writesBefore {
		t.Fatalf("AllowCacheWrite=false performed %d writes", store.WriteCount()-writesBefore)
	}
	if _, err := os.Stat(filepath.Join(path, "private", "local", "entry_catalog.bin")); !os.IsNotExist(err) {
		t.Fatalf("AllowCacheWrite=false wrote entry_catalog.bin")
	}

	// 2. Cache-enabled BuildStatus (cold then warm) populates local caches and matches doctor metrics.
	stWarm, err := BuildStatus(ctx, Options{Path: path, Service: svc, AllowCacheWrite: true})
	if err != nil || stWarm.Structure.Status != "ok" {
		t.Fatalf("status warm failed: %+v err=%v", stWarm.Structure, err)
	}
	if _, err := os.Stat(filepath.Join(path, "private", "local", "entry_catalog.bin")); err != nil {
		t.Fatalf("expected entry_catalog.bin cache file: %v", err)
	}
	if stWarm.Maintenance.EntryCount != 1 || stWarm.Maintenance.SessionCount != 1 || stWarm.Maintenance.SessionTurnCount != 1 {
		t.Fatalf("unexpected fast status maintenance counts: %+v", stWarm.Maintenance)
	}

	statusCheck := func(name string) Check {
		for _, c := range stWarm.Structure.Checks {
			if c.Name == name {
				return c
			}
		}
		return Check{}
	}
	pChk := statusCheck("permissions")
	if !strings.Contains(pChk.Summary, "top-level paths") || !strings.Contains(pChk.Summary, "sula-bio doctor") {
		t.Fatalf("status permissions check must honestly disclose top-level scope: %q", pChk.Summary)
	}
	eChk := statusCheck("entries")
	if !strings.Contains(eChk.Summary, "SBEC01; deep verify: doctor") {
		t.Fatalf("status entries check must honestly disclose SBEC01 fast check: %q", eChk.Summary)
	}
	sChk := statusCheck("sessions")
	if !strings.Contains(sChk.Summary, "catalog; deep hash verify: doctor") {
		t.Fatalf("status sessions check must honestly disclose catalog fast check: %q", sChk.Summary)
	}

	// 3. Full doctor still performs deep walk + full hash verification and reports exact full-tree counts.
	doc := Run(ctx, Options{Path: path, Service: svc})
	if !doc.Healthy {
		t.Fatalf("doctor unhealthy: %+v", doc.Checks)
	}
	dp := check(doc, "permissions")
	if strings.Contains(dp.Summary, "top-level") || (!strings.Contains(dp.Summary, "paths match") && !strings.Contains(dp.Summary, "paths checked")) {
		t.Fatalf("doctor permissions check should report full-tree count: %q", dp.Summary)
	}
	ds := check(doc, "sessions")
	if strings.Contains(ds.Summary, "catalog") || ds.Summary != "1 sessions, 1 turns" {
		t.Fatalf("doctor sessions check should report full hash-verified count: %q", ds.Summary)
	}
}
