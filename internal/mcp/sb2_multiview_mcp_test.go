package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

func sb2InitLedger(t testing.TB, base, name, userHome string, now time.Time) (string, bio.Config, *bio.Service) {
	t.Helper()
	dir := filepath.Join(base, name, ".sula-bio")
	_ = os.MkdirAll(filepath.Dir(dir), 0o700)
	svc := &bio.Service{
		BlocklistPath: filepath.Join(base, "absent-bl"),
		Clock:         func() time.Time { return now },
	}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), dir, bio.Config{
		EntityKind:  "project",
		DisplayName: name,
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	return dir, cfg, svc
}

func assertPeerNoDerivedArtifacts(t *testing.T, peerDir string) {
	t.Helper()
	_ = filepath.WalkDir(peerDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := d.Name()
		if name == bio.EntryCatalogFileName || name == "world_skel" || name == "world_skel.key" || strings.HasSuffix(name, ".tmp") || strings.Contains(name, ".tmp.") {
			t.Fatalf("R11 FAILED: unexpected derived/temp artifact inside peer directory: %s", p)
		}
		return nil
	})
}

func sb2CallWorldMV(t *testing.T, eng *Engine, args map[string]any) (bio.WorldMultiViewSnapshot, error) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	out, err := eng.Call(context.Background(), "bio_world", raw)
	if err != nil {
		return bio.WorldMultiViewSnapshot{}, err
	}
	snap, ok := out.(bio.WorldMultiViewSnapshot)
	if !ok {
		t.Fatalf("expected bio.WorldMultiViewSnapshot, got %T", out)
	}
	return snap, nil
}

func TestR2HungRootStuckIOBoundedGoroutines(t *testing.T) {
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

	hereDir, _, svc := sb2InitLedger(t, base, "r2-here", userHome, now)
	peerOKDir, _, _ := sb2InitLedger(t, base, "r2-ok", userHome, now)
	peerHungDir, _, _ := sb2InitLedger(t, base, "r2-hung", userHome, now)

	for _, pair := range [][2]string{{"ok-peer", peerOKDir}, {"hung-peer", peerHungDir}} {
		if _, err := svc.LinkPeers(context.Background(), bio.PeerLinkOptions{
			FromPath: hereDir, AsAlias: pair[0], ToPath: pair[1], Access: bio.PeerAccessReadOnly, UserHome: userHome,
		}); err != nil {
			t.Fatal(err)
		}
	}

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: filepath.Dir(hereDir), UserHome: userHome, DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	unblock := make(chan struct{})
	hungEntered := make(chan struct{})
	hungExited := make(chan struct{})
	var hungEnterOnce, hungExitOnce sync.Once
	var hungCalls atomic.Int64
	defer func() {
		close(unblock)
		select {
		case <-hungEntered:
			select {
			case <-hungExited:
			case <-time.After(5 * time.Second):
			}
		default:
		}
	}()

	eng := &Engine{
		Session: sess,
		Bio:     svc,
		// Iter 0 uses the production 5s per-entity timeout + 30s wall ceiling so
		// healthy @here and ok-peer never race against an ultra-tight deadline on
		// slow -race runners while hung-peer genuinely triggers per-entity timeout.
		WorldEntityTimeout: 5 * time.Second,
		WorldWallTimeout:   30 * time.Second,
		testWorldFoldHook: func(ctx context.Context, b route.BoundEntity) {
			if b.Handle == "hung-peer" {
				hungCalls.Add(1)
				hungEnterOnce.Do(func() { close(hungEntered) })
				defer hungExitOnce.Do(func() { close(hungExited) })
				// Simulate uninterruptible kernel NFS hang (ignores ctx until test cleanup).
				<-unblock
			}
		},
	}

	// Warm goroutine baseline.
	runtime.GC()
	baseG := runtime.NumGoroutine()

	args := map[string]any{
		"entity": "@peers",
		"views":  []map[string]any{{"name": "att", "partitions": []string{"due", "contested"}}},
	}
	sawStuckIO := false
	for i := 0; i < 50; i++ {
		if i == 1 {
			// Once iter 0 has deterministically marked hung-peer overdue (stuck_io),
			// raise per-entity/wall safety ceilings so iterations 1..49 never fail due
			// to healthy ok-peer/@here scheduling stalls while hung-peer fast-fails.
			eng.WorldEntityTimeout = 30 * time.Second
			eng.WorldWallTimeout = 60 * time.Second
		}
		snap, err := sb2CallWorldMV(t, eng, args)
		if err != nil {
			t.Fatalf("iter %d: %v", i, err)
		}
		if snap.Coverage.TimedOut != 1 || snap.Coverage.OK != 2 || snap.Coverage.Complete {
			t.Fatalf("R2 FAILED at iter %d: hang not reported as incomplete timeout: %+v", i, snap.Coverage)
		}
		if !strings.HasPrefix(snap.Text, "⚠ INCOMPLETE:") {
			t.Fatalf("R2 FAILED: incomplete response missing ⚠ INCOMPLETE header:\n%s", snap.Text)
		}
		if got := hungCalls.Load(); got != 1 {
			t.Fatalf("R2 FAILED at iter %d: hung-peer hook invoked %d times (want 1; stuck_io must prevent re-entry)", i, got)
		}
		if i == 0 && !eng.getWorldGate().isOverdue(peerHungDir) {
			t.Fatal("R2 FAILED: iter 0 timeout did not mark hung-peer overdue in worldGate")
		}
		iterStuck := false
		for _, f := range snap.Coverage.Faults {
			if f.Handle == "hung-peer" && f.Phase == "stuck_io" {
				sawStuckIO = true
				iterStuck = true
			}
		}
		if i > 0 && !iterStuck {
			t.Fatalf("R2 FAILED at iter %d: hung-peer did not fast-fail with phase=stuck_io: %+v", i, snap.Coverage.Faults)
		}
	}
	if !sawStuckIO {
		t.Fatal("R2 FAILED: repeated hung root never fast-failed with phase=stuck_io")
	}
	if d := runtime.NumGoroutine() - baseG; d > worldAllHardWorkers+4 {
		t.Fatalf("R2 FAILED: goroutines grew by %d (ceiling %d)", d, worldAllHardWorkers+4)
	}
}

func TestR7MultiViewWMC2MidnightPaginationE2E(t *testing.T) {
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)

	// Local-timezone clock that crosses midnight between page 1 and page 2 in ANY host TZ!
	zone := time.Local
	curTime := time.Date(2026, 3, 9, 23, 59, 0, 0, zone)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	hereDir, _, _ := sb2InitLedger(t, base, "r7-here", userHome, curTime)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent-bl"), Clock: clock}

	wantHandles := []string{"@here", "peer-1", "peer-2", "peer-3"}
	for idx, alias := range wantHandles[1:] {
		pDir, pCfg, pSvc := sb2InitLedger(t, base, alias, userHome, curTime)
		h, err := store.OpenHome(pDir, true, userHome)
		if err != nil {
			t.Fatal(err)
		}
		// Due on 2026-03-10: under within=0, NOT due at 2026-03-09 23:59, WOULD become due at 2026-03-10 00:01 if as_of drifted!
		if _, err := pSvc.Record(context.Background(), h, pCfg.EntityID, bio.RecordInput{
			Kind: "decision", TemporalLaw: "state", Topic: "infra",
			SubjectKey: fmt.Sprintf("progress.p%d", idx),
			Title:      strings.Repeat(fmt.Sprintf("Payload-%d ", idx), 20),
			Body:       "Progress body.", ReviewAt: "2026-03-10",
			SourceType: "told:human", IdempotencyKey: fmt.Sprintf("r7-p-%d", idx),
		}); err != nil {
			t.Fatal(err)
		}
		h.Close()
		if _, err := svc.LinkPeers(context.Background(), bio.PeerLinkOptions{
			FromPath: hereDir, AsAlias: alias, ToPath: pDir, Access: bio.PeerAccessReadOnly, UserHome: userHome,
		}); err != nil {
			t.Fatal(err)
		}
	}

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: filepath.Dir(hereDir), UserHome: userHome, DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc}

	// Invalid wmc1: cursor on multi-view MUST be rejected with 0 catalog loads!
	loadsBefore := bio.EntryCatalogLoads.Load()
	if _, err := sb2CallWorldMV(t, eng, map[string]any{
		"entity": "@peers",
		"views":  []map[string]any{{"name": "v1", "partitions": []string{"due"}}},
		"cursor": "wmc1:eyJzIjoiQHBlZXJzIn0",
	}); bio.ErrorPayload(err).Code != bio.ErrCursorMismatch {
		t.Fatalf("expected wmc1: rejected on multi-view with E_CURSOR_MISMATCH, got %v", err)
	}
	if d := bio.EntryCatalogLoads.Load() - loadsBefore; d != 0 {
		t.Fatalf("invalid cursor caused %d catalog loads (want 0)", d)
	}

	// Page 1 at 23:59 with budget_bytes=1800 forcing 1 whole entity per page across midnight.
	zero := 0
	p1, err := sb2CallWorldMV(t, eng, map[string]any{
		"entity":       "@peers",
		"budget_bytes": 1800,
		"views": []map[string]any{
			{"name": "due", "partitions": []string{"due"}, "due_within": zero},
			{"name": "prog", "partitions": []string{"active"}, "subject_prefix": "progress."},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p1.NextCursor == "" || !strings.HasPrefix(p1.NextCursor, "wmc2:") {
		t.Fatalf("expected wmc2: next_cursor on page 1, got %q", p1.NextCursor)
	}

	// Advance clock past midnight to 2026-03-10 00:01!
	clockMu.Lock()
	curTime = time.Date(2026, 3, 10, 0, 1, 0, 0, zone)
	clockMu.Unlock()

	seen := map[string]bool{}
	collect := func(snap bio.WorldMultiViewSnapshot) {
		for _, ent := range snap.Entities {
			if seen[ent.Handle] {
				t.Fatalf("R7 FAILED: duplicate entity %q across pages", ent.Handle)
			}
			seen[ent.Handle] = true
			if len(ent.Views) > 0 && len(ent.Views[0].DueReviews) != 0 {
				t.Fatalf("R7 FAILED: entity %q saw midnight-drifted due review: %+v", ent.Handle, ent.Views[0].DueReviews)
			}
		}
	}
	collect(p1)

	cursor := p1.NextCursor
	for cursor != "" {
		pNext, err := sb2CallWorldMV(t, eng, map[string]any{
			"entity":       "@peers",
			"budget_bytes": 1800,
			"cursor":       cursor,
			"views": []map[string]any{
				{"name": "due", "partitions": []string{"due"}, "due_within": zero},
				{"name": "prog", "partitions": []string{"active"}, "subject_prefix": "progress."},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if pNext.AsOf != p1.AsOf {
			t.Fatalf("R7 FAILED: as_of drifted across midnight: %q -> %q", p1.AsOf, pNext.AsOf)
		}
		collect(pNext)
		cursor = pNext.NextCursor
	}
	if len(seen) != len(wantHandles) {
		t.Fatalf("R7 FAILED: expected %d disjoint entities across pages, got %d (%v)", len(wantHandles), len(seen), seen)
	}
}

func TestR11MultiViewPeerZeroWriteColdHotAndCorrupt(t *testing.T) {
	bio.ResetRuntimeCaches()
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

	hereDir, _, svc := sb2InitLedger(t, base, "r11-here", userHome, now)
	peerDir, peerCfg, peerSvc := sb2InitLedger(t, base, "r11-peer", userHome, now)
	ph, err := store.OpenHome(peerDir, true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if _, err := peerSvc.Record(context.Background(), ph, peerCfg.EntityID, bio.RecordInput{
			Kind: "decision", TemporalLaw: "state", Topic: "infra",
			SubjectKey: fmt.Sprintf("progress.k%d", i), Title: fmt.Sprintf("Peer item %d", i),
			Body: "Peer details.", ReviewAt: "2026-03-11",
			SourceType: "told:human", IdempotencyKey: fmt.Sprintf("r11-%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	peerPrivate := ph.PrivatePath()
	ph.Close()

	if _, err := svc.LinkPeers(context.Background(), bio.PeerLinkOptions{
		FromPath: hereDir, AsAlias: "peer-ro", ToPath: peerDir, Access: bio.PeerAccessReadOnly, UserHome: userHome,
	}); err != nil {
		t.Fatal(err)
	}

	// Ensure peer has NO entry_catalog.bin before exercising cold/warm/heal scans so
	// assertPeerNoDerivedArtifacts proves zero catalog/skeleton/temp writes inside peerDir.
	_ = os.Remove(filepath.Join(peerPrivate, "local", bio.EntryCatalogFileName))

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: filepath.Dir(hereDir), UserHome: userHome, DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc}

	// Use authoritative os.Lstat tree() (server_test.go) rather than cached WalkDir d.Info()
	// so Windows NTFS lazily-flushed directory index timestamps never cause false diffs.
	peerTreeBefore := tree(t, peerDir)

	args := map[string]any{
		"entity":       "@peers",
		"budget_bytes": 65536,
		"views": []map[string]any{
			{"name": "att", "partitions": []string{"due", "contested"}},
			{"name": "prog", "partitions": []string{"active"}, "subject_prefix": "progress."},
		},
	}

	// 1. Cold scan (persists SBWS01 into callerHome ONLY, never peerDir).
	snapCold, err := sb2CallWorldMV(t, eng, args)
	if err != nil {
		t.Fatal(err)
	}
	if !snapCold.Coverage.Complete || snapCold.Coverage.OK != 2 || len(snapCold.Entities) != 2 {
		t.Fatalf("unexpected cold snap: %+v", snapCold)
	}
	if got := tree(t, peerDir); got != peerTreeBefore {
		t.Fatalf("R11 FAILED: peer directory modified during cold multi-view scan:\n%s", diffTree(peerTreeBefore, got))
	}
	assertPeerNoDerivedArtifacts(t, peerDir)

	// Verify Spotlighting wrapped ALL peer fields (Entities[1] is peer-ro; Entities[0] is @here)!
	if !strings.Contains(snapCold.Entities[1].Views[0].DueReviews[0].Title, "<<<SULA-BIO-DATA ") {
		t.Fatalf("SB-2 Spotlighting FAILED: peer due title unwrapped: %q", snapCold.Entities[1].Views[0].DueReviews[0].Title)
	}

	// 2. Warm SBWS01 hot path (must assert verified SBWS01 hot hits, leave peerDir untouched, AND match cold!).
	hotBefore := bio.SkeletonHotHits.Load()
	snapHot, err := sb2CallWorldMV(t, eng, args)
	if err != nil {
		t.Fatal(err)
	}
	if gotHits := bio.SkeletonHotHits.Load() - hotBefore; gotHits < 2 {
		t.Fatalf("R11 FAILED: expected >= 2 verified SBWS01 hot hits (@here + peer), got %d", gotHits)
	}
	if len(snapHot.Entities[1].Views[0].DueReviews) != 10 || len(snapHot.Entities[1].Views[1].Topics) != 1 {
		t.Fatalf("warm SBWS01 hot path diverged from cold: %+v", snapHot.Entities[1].Views)
	}
	if got := tree(t, peerDir); got != peerTreeBefore {
		t.Fatalf("R11 FAILED: peer directory modified during warm SBWS01 hot path:\n%s", diffTree(peerTreeBefore, got))
	}
	assertPeerNoDerivedArtifacts(t, peerDir)

	// 3. Corrupt reader-side SBWS01 skeleton -> quarantine + cold rebuild -> peerDir STILL untouched!
	skelMatches := findSkeletonFiles(t, hereDir, userHome)
	if len(skelMatches) == 0 {
		t.Fatal("R11 FAILED: no SBWS01 skeleton .bin files found before corruption step")
	}
	for _, sm := range skelMatches {
		raw, _ := os.ReadFile(sm)
		if len(raw) > 120 {
			raw[120] ^= 0xff
			_ = os.WriteFile(sm, raw, 0o600)
		}
	}
	snapHeal, err := sb2CallWorldMV(t, eng, args)
	if err != nil {
		t.Fatal(err)
	}
	if !snapHeal.Coverage.Complete || len(snapHeal.Entities[1].Views[0].DueReviews) != 10 {
		t.Fatalf("corrupt skeleton self-heal failed: %+v", snapHeal)
	}
	if got := tree(t, peerDir); got != peerTreeBefore {
		t.Fatalf("R11 FAILED: peer directory modified during corrupt-skeleton self-heal:\n%s", diffTree(peerTreeBefore, got))
	}
	assertPeerNoDerivedArtifacts(t, peerDir)
}

func TestSB2MultiViewEmptyIntersectionDeniedAndSingleBind(t *testing.T) {
	bio.ResetRuntimeCaches()
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

	hereDir, _, svc := sb2InitLedger(t, base, "cov-here", userHome, now)
	peerDir, peerCfg, _ := sb2InitLedger(t, base, "cov-peer", userHome, now)

	// Link with outbound allow_topics=["ops"], then edit peer's inbound grant to allow_topics=["finance"]
	// so bilateral intersection is EMPTY -> MUST count as FaultDenied (NOT OK-empty)!
	if _, err := svc.LinkPeers(context.Background(), bio.PeerLinkOptions{
		FromPath: hereDir, AsAlias: "empty-peer", ToPath: peerDir,
		Access: bio.PeerAccessReadOnly, AllowTopics: []string{"ops"}, UserHome: userHome,
	}); err != nil {
		t.Fatal(err)
	}
	// Mutate target peer's inbound scope to disjoint topic "finance".
	ph, err := store.OpenHome(peerDir, true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	pCfg, err := bio.OpenConfig(ph)
	if err != nil {
		t.Fatal(err)
	}
	for i := range pCfg.Peers {
		pCfg.Peers[i].AllowTopics = []string{"finance"}
	}
	rawPeers, _ := json.Marshal(map[string]any{
		"format": "sula-bio/peers@1",
		"peers":  pCfg.Peers,
	})
	if err := os.WriteFile(filepath.Join(ph.PrivatePath(), "peers.json"), rawPeers, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range pCfg.Peers {
		if _, err := bio.ApprovePeerTrust(ph, p, "disjoint scope", now); err != nil {
			t.Fatal(err)
		}
	}
	_ = peerCfg
	ph.Close()

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: filepath.Dir(hereDir), UserHome: userHome, DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc}

	// 1. Single-entity multi-view on @here: verify BindVerifiedRuns == 1 and 4 views projected!
	bBefore := bio.BindVerifiedRuns.Load()
	snapHere, err := sb2CallWorldMV(t, eng, map[string]any{
		"entity": "@here",
		"views": []map[string]any{
			{"name": "v1", "partitions": []string{"due"}},
			{"name": "v2", "partitions": []string{"contested"}},
			{"name": "v3", "partitions": []string{"active"}},
			{"name": "v4", "partitions": []string{"laws"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d := bio.BindVerifiedRuns.Load() - bBefore; d != 1 {
		t.Fatalf("expected BindVerifiedRuns==1 for single-entity 4-view world, got %d", d)
	}
	if !snapHere.Coverage.Complete || snapHere.Coverage.OK != 1 || len(snapHere.Entities[0].Views) != 4 {
		t.Fatalf("unexpected single-entity multi-view snap: %+v", snapHere)
	}

	// 2. @peers with EmptyIntersection MUST report Denied=1, OK=1 (@here), Complete=false!
	snapPeers, err := sb2CallWorldMV(t, eng, map[string]any{
		"entity": "@peers",
		"views":  []map[string]any{{"name": "v1", "partitions": []string{"due"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if snapPeers.Coverage.Complete || snapPeers.Coverage.Denied != 1 || snapPeers.Coverage.OK != 1 || snapPeers.Coverage.Targets != 2 {
		t.Fatalf("EmptyIntersection must be FaultDenied (not OK-empty): %+v", snapPeers.Coverage)
	}
	if !strings.HasPrefix(snapPeers.Text, "⚠ INCOMPLETE:") {
		t.Fatalf("expected ⚠ INCOMPLETE banner on denied peer:\n%s", snapPeers.Text)
	}
}

func findSkeletonFiles(t testing.TB, roots ...string) []string {
	t.Helper()
	var found []string
	for _, r := range roots {
		if r == "" {
			continue
		}
		_ = filepath.WalkDir(r, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if filepath.Base(filepath.Dir(p)) == "world_skel" && strings.HasSuffix(d.Name(), ".bin") {
				found = append(found, p)
			}
			return nil
		})
	}
	return found
}

func TestP0_1MultiViewTenantFirewall(t *testing.T) {
	bio.ResetRuntimeCaches()
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	userConfig := filepath.Join(base, "config")
	_ = os.MkdirAll(userHome, 0o700)
	_ = os.MkdirAll(userConfig, 0o700)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

	dirA, cfgA, svcA := sb2InitLedger(t, base, "tenant-a", userHome, now)
	dirB, cfgB, svcB := sb2InitLedger(t, base, "tenant-b", userHome, now)

	// Assign distinct tenants via entity.tenant entries (testing real hydration too!).
	setTenant := func(dir string, cfg bio.Config, svc *bio.Service, tenant string) {
		h, err := store.OpenHome(dir, true, userHome)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		if _, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
			Kind: "boundary", TemporalLaw: "state", Topic: "governance", SubjectKey: "entity.tenant",
			Title: "Tenant " + tenant, Body: tenant, SourceType: "told:human", IdempotencyKey: "ten-" + tenant,
		}); err != nil {
			t.Fatal(err)
		}
	}
	setTenant(dirA, cfgA, svcA, "alpha")
	setTenant(dirB, cfgB, svcB, "beta")

	// Register tenant-b under userConfig so explicit alias "tenant-b" and @id:<cfgB> resolve!
	if err := route.UpdateRegistration(userConfig, "tenant-b", &route.Registration{Path: dirB, EntityID: cfgB.EntityID}); err != nil {
		t.Fatal(err)
	}

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: filepath.Dir(dirA), UserHome: userHome, UserConfig: userConfig, DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svcA}
	views := []map[string]any{{"name": "v1", "partitions": []string{"due", "active"}}}

	// 1. Explicit handle "tenant-b" -> MUST fail closed with E_TENANT_ISOLATION!
	if _, err := sb2CallWorldMV(t, eng, map[string]any{"entity": "tenant-b", "views": views}); bio.ErrorPayload(err).Code != bio.ErrTenantIsolation {
		t.Fatalf("P0-1 FAILED (explicit handle): got %v, want %s", err, bio.ErrTenantIsolation)
	}
	// 2. Explicit @id:<cfgB.EntityID> -> MUST fail closed with E_TENANT_ISOLATION!
	if _, err := sb2CallWorldMV(t, eng, map[string]any{"entity": "@id:" + cfgB.EntityID, "views": views}); bio.ErrorPayload(err).Code != bio.ErrTenantIsolation {
		t.Fatalf("P0-1 FAILED (@id): got %v, want %s", err, bio.ErrTenantIsolation)
	}
	// 3. Explicit path:<dirB> -> MUST fail closed with E_TENANT_ISOLATION!
	if _, err := sb2CallWorldMV(t, eng, map[string]any{"entity": "path:" + dirB, "views": views}); bio.ErrorPayload(err).Code != bio.ErrTenantIsolation {
		t.Fatalf("P0-1 FAILED (path): got %v, want %s", err, bio.ErrTenantIsolation)
	}
	// 4. Switched cwd to tenant-b + explicit handle "tenant-b" -> MUST fail closed with E_TENANT_ISOLATION!
	if _, err := sb2CallWorldMV(t, eng, map[string]any{"cwd": filepath.Dir(dirB), "entity": "tenant-b", "views": views}); bio.ErrorPayload(err).Code != bio.ErrTenantIsolation {
		t.Fatalf("P0-1 FAILED (switched cwd + handle): got %v, want %s", err, bio.ErrTenantIsolation)
	}
	// 5. Switched cwd to tenant-b + @here -> MUST fail closed with E_TENANT_ISOLATION!
	if _, err := sb2CallWorldMV(t, eng, map[string]any{"cwd": filepath.Dir(dirB), "entity": "@here", "views": views}); bio.ErrorPayload(err).Code != bio.ErrTenantIsolation {
		t.Fatalf("P0-1 FAILED (switched cwd + @here): got %v, want %s", err, bio.ErrTenantIsolation)
	}
	// 6. Control: tenant-a reading itself (@here) succeeds!
	if snap, err := sb2CallWorldMV(t, eng, map[string]any{"entity": "@here", "views": views}); err != nil || !snap.Coverage.Complete {
		t.Fatalf("P0-1 control (@here) failed: snap=%+v err=%v", snap, err)
	}
}

func TestP1_5ResolutionStageHangAndHereDedicatedLane(t *testing.T) {
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

	hereDir, _, svc := sb2InitLedger(t, base, "p15-here", userHome, now)
	hungDir, _, _ := sb2InitLedger(t, base, "p15-hung", userHome, now)
	okDir, _, _ := sb2InitLedger(t, base, "p15-ok", userHome, now)

	for _, pair := range [][2]string{{"hung-open", hungDir}, {"ok-open", okDir}} {
		if _, err := svc.LinkPeers(context.Background(), bio.PeerLinkOptions{
			FromPath: hereDir, AsAlias: pair[0], ToPath: pair[1], Access: bio.PeerAccessReadOnly, UserHome: userHome,
		}); err != nil {
			t.Fatal(err)
		}
	}

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: filepath.Dir(hereDir), UserHome: userHome, DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	unblock := make(chan struct{})
	hungEntered := make(chan struct{})
	hungExited := make(chan struct{})
	var hungEnterOnce, hungExitOnce sync.Once
	var hungOpenCalls atomic.Int64
	prevHook := route.SetTestBindVerifiedOpenHook(func(ctx context.Context, bound route.BoundEntity) {
		if bound.Handle == "hung-open" {
			hungOpenCalls.Add(1)
			hungEnterOnce.Do(func() { close(hungEntered) })
			defer hungExitOnce.Do(func() { close(hungExited) })
			// Blocks BEFORE store.OpenHome (resolution/open stage!), NOT in testWorldFoldHook!
			<-unblock
		}
	})
	defer func() {
		route.SetTestBindVerifiedOpenHook(prevHook)
		close(unblock)
		select {
		case <-hungEntered:
			select {
			case <-hungExited:
			case <-time.After(5 * time.Second):
			}
		default:
		}
	}()

	eng := &Engine{
		Session: sess,
		Bio:     svc,
		// Production 5s entity timeout on iter 0 so healthy @here and ok-open never
		// lose a timing race under overloaded -race runners.
		WorldEntityTimeout: 5 * time.Second,
		WorldWallTimeout:   30 * time.Second,
	}

	baseG := runtime.NumGoroutine()
	args := map[string]any{
		"entity": "@peers",
		"views":  []map[string]any{{"name": "v1", "partitions": []string{"due"}}},
	}
	sawStuck := false
	for i := 0; i < 10; i++ {
		if i == 1 {
			// Once iter 0 has marked hung-open overdue (stuck_io), raise safety ceilings
			// so healthy @here and ok-open never time out on subsequent fast-fail checks.
			eng.WorldEntityTimeout = 30 * time.Second
			eng.WorldWallTimeout = 60 * time.Second
		}
		start := time.Now()
		snap, err := sb2CallWorldMV(t, eng, args)
		if err != nil {
			t.Fatalf("iter %d: %v", i, err)
		}
		if snap.Coverage.Complete || snap.Coverage.TimedOut != 1 || snap.Coverage.OK != 2 {
			t.Fatalf("P1-5 iter %d unexpected coverage: %+v", i, snap.Coverage)
		}
		if got := hungOpenCalls.Load(); got != 1 {
			t.Fatalf("P1-5 iter %d re-entered hung-open hook (%d times, want 1)", i, got)
		}
		if i == 0 && !eng.getWorldGate().isOverdue(hungDir) {
			t.Fatal("P1-5 FAILED: iter 0 timeout did not mark hung-open overdue in worldGate")
		}
		iterStuck := false
		for _, f := range snap.Coverage.Faults {
			if f.Handle == "hung-open" && f.Phase == "stuck_io" {
				sawStuck = true
				iterStuck = true
			}
		}
		if i > 0 && !iterStuck {
			t.Fatalf("P1-5 iter %d did not fast-fail hung-open with phase=stuck_io: %+v", i, snap.Coverage.Faults)
		}
		if i > 0 && time.Since(start) > 15*time.Second {
			t.Fatalf("P1-5 iter %d exceeded generous fast-fail ceiling (took %v)", i, time.Since(start))
		}
	}
	if !sawStuck {
		t.Fatal("P1-5 FAILED: resolution-stage hang never transitioned to stuck_io")
	}
	if d := runtime.NumGoroutine() - baseG; d > worldAllHardWorkers+4 {
		t.Fatalf("P1-5 FAILED: goroutines grew by %d", d)
	}

	// P2 dedicated @here lane: saturate ALL remaining semaphore slots with hung workers
	// (remember hung-open is already occupying 1 slot), then verify @here still completes immediately!
	gate := eng.getWorldGate()
	var held []func()
	for i := 0; i < worldAllHardWorkers; i++ {
		acqCtx, acqCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		rel, _, ok := gate.acquire(acqCtx, fmt.Sprintf("/fake-busy-%d", i), false)
		acqCancel()
		if !ok {
			break
		}
		held = append(held, rel)
	}
	if len(held) == 0 {
		t.Fatal("failed to saturate gate slots")
	}
	defer func() {
		for _, rel := range held {
			rel()
		}
	}()
	snapHere, err := sb2CallWorldMV(t, eng, map[string]any{
		"entity": "@here",
		"views":  []map[string]any{{"name": "v1", "partitions": []string{"due"}}},
	})
	if err != nil || !snapHere.Coverage.Complete || snapHere.Coverage.OK != 1 {
		t.Fatalf("P2 dedicated @here lane FAILED under full semaphore saturation: snap=%+v err=%v", snapHere, err)
	}
}

func TestP1_6RevokedPeerDeniedAndSkeletonPurged(t *testing.T) {
	bio.ResetRuntimeCaches()
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

	hereDir, _, svc := sb2InitLedger(t, base, "p16-here", userHome, now)
	peerDir, _, _ := sb2InitLedger(t, base, "p16-peer", userHome, now)

	if _, err := svc.LinkPeers(context.Background(), bio.PeerLinkOptions{
		FromPath: hereDir, AsAlias: "rev-peer", ToPath: peerDir, Access: bio.PeerAccessReadOnly, UserHome: userHome,
	}); err != nil {
		t.Fatal(err)
	}

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: filepath.Dir(hereDir), UserHome: userHome, DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc}
	args := map[string]any{
		"entity": "@peers",
		"views":  []map[string]any{{"name": "v1", "partitions": []string{"due"}}},
	}

	// 1. Warm skeletons so both @here and rev-peer have .bin skeletons, and plant a .bad-* sibling!
	if snap, err := sb2CallWorldMV(t, eng, args); err != nil || !snap.Coverage.Complete {
		t.Fatalf("warm step failed: snap=%+v err=%v", snap, err)
	}
	binsBefore := findSkeletonFiles(t, hereDir, userHome)
	if len(binsBefore) < 2 {
		t.Fatalf("expected >= 2 skeleton .bin files before revocation, got %v", binsBefore)
	}
	for _, b := range binsBefore {
		if err := os.WriteFile(b+".bad-999", []byte("stale-bad"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 2. Revoke rev-peer's inbound grant on peerDir!
	ph, err := store.OpenHome(peerDir, true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	pCfg, err := bio.OpenConfig(ph)
	if err != nil {
		t.Fatal(err)
	}
	for i := range pCfg.Peers {
		pCfg.Peers[i].InboundGrant = bio.PeerAccessNone
	}
	rawPeers, _ := json.Marshal(map[string]any{"format": "sula-bio/peers@1", "peers": pCfg.Peers})
	if err := os.WriteFile(filepath.Join(ph.PrivatePath(), "peers.json"), rawPeers, 0o600); err != nil {
		t.Fatal(err)
	}
	ph.Close()

	// 3. Re-query @peers -> revoked peer MUST be FaultDenied (Complete=false, Denied=1) AND purge .bin + .bad-*!
	snapRev, err := sb2CallWorldMV(t, eng, args)
	if err != nil {
		t.Fatal(err)
	}
	if snapRev.Coverage.Complete || snapRev.Coverage.Denied != 1 || snapRev.Coverage.OK != 1 || snapRev.Coverage.Targets != 2 {
		t.Fatalf("P1-6 FAILED: revoked peer not reported as Denied: %+v", snapRev.Coverage)
	}
	binsAfter := findSkeletonFiles(t, hereDir, userHome)
	if len(binsAfter) != 1 {
		t.Fatalf("P1-6 FAILED: expected only @here skeleton to remain (1), got %d: %v", len(binsAfter), binsAfter)
	}
	// Check that revoked peer's .bad-999 was also purged (only 1 .bad-999 for @here should remain).
	badCount := 0
	for _, root := range []string{hereDir, userHome} {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.Contains(d.Name(), ".bin.bad-") {
				badCount++
			}
			return nil
		})
	}
	if badCount != 1 {
		t.Fatalf("P1-6 FAILED: expected revoked peer .bad-* purged (leaving 1 for @here), got %d", badCount)
	}
}

func TestP1_9BudgetAndVPOCursorPagination(t *testing.T) {
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

	hereDir, cfg, svc := sb2InitLedger(t, base, "p19-here", userHome, now)
	h, err := store.OpenHome(hereDir, true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	const nItems = 24
	for i := 0; i < nItems; i++ {
		if _, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
			Kind: "decision", TemporalLaw: "state", Topic: "infra",
			SubjectKey: fmt.Sprintf("item.k%02d", i),
			Title:      fmt.Sprintf("Budgeted item %02d with descriptive text for sizing", i),
			Body:       "Detailed summary line for item.",
			ReviewAt:   "2026-03-11",
			SourceType: "told:human", IdempotencyKey: fmt.Sprintf("p19-%02d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	h.Close()

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: filepath.Dir(hereDir), UserHome: userHome, DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc}

	views := []map[string]any{
		{"name": "due", "partitions": []string{"due"}},
		{"name": "act", "partitions": []string{"active"}},
	}

	seenDue := map[string]bool{}
	seenAct := map[string]bool{}
	cursor := ""
	pages := 0
	var sampleCur bio.WorldCursorV2
	gotMidEntityCur := false

	for {
		args := map[string]any{
			"entity":       "@here",
			"budget_bytes": 2400,
			"views":        views,
		}
		if cursor != "" {
			args["cursor"] = cursor
		}
		snap, err := sb2CallWorldMV(t, eng, args)
		if err != nil {
			t.Fatalf("page %d failed: %v", pages, err)
		}
		pages++
		if pages > 60 {
			t.Fatal("P1-9 FAILED: pagination did not terminate")
		}
		for _, ent := range snap.Entities {
			for _, vw := range ent.Views {
				for _, d := range vw.DueReviews {
					if seenDue[d.ID] {
						t.Fatalf("P1-9 FAILED: duplicate due review %s across pages", d.ID)
					}
					seenDue[d.ID] = true
				}
				for _, ts := range vw.Topics {
					for _, c := range ts.Claims {
						if seenAct[c.ID] {
							t.Fatalf("P1-9 FAILED: duplicate active claim %s across pages", c.ID)
						}
						seenAct[c.ID] = true
					}
				}
			}
		}
		if snap.NextCursor == "" {
			break
		}
		dec, err := bio.DecodeWorldCursorV2(snap.NextCursor)
		if err != nil {
			t.Fatalf("invalid next_cursor %q: %v", snap.NextCursor, err)
		}
		if dec.V != "" {
			gotMidEntityCur = true
			sampleCur = dec
		}
		cursor = snap.NextCursor
	}
	if !gotMidEntityCur || pages < 3 {
		t.Fatalf("P1-9 FAILED: expected mid-entity V/P/O pagination (>= 3 pages), got pages=%d mid=%v", pages, gotMidEntityCur)
	}
	if len(seenDue) != nItems || len(seenAct) != nItems {
		t.Fatalf("P1-9 FAILED: incomplete V/P/O pagination: due=%d/%d act=%d/%d", len(seenDue), nItems, len(seenAct), nItems)
	}

	// Tampered V, P, O cursors MUST be rejected with E_CURSOR_MISMATCH!
	badCases := []bio.WorldCursorV2{
		{Q: sampleCur.Q, D: sampleCur.D, T: sampleCur.T, N: sampleCur.N, E: sampleCur.E, H: sampleCur.H, V: "no_such_view", P: "due", O: 0},
		{Q: sampleCur.Q, D: sampleCur.D, T: sampleCur.T, N: sampleCur.N, E: sampleCur.E, H: sampleCur.H, V: "due", P: "grain", O: 0},
		{Q: sampleCur.Q, D: sampleCur.D, T: sampleCur.T, N: sampleCur.N, E: sampleCur.E, H: sampleCur.H, V: "due", P: "due", O: nItems + 50},
	}
	for i, bc := range badCases {
		tok, err := bio.EncodeWorldCursorV2(bc)
		if err != nil {
			t.Fatalf("encode badCase %d: %v", i, err)
		}
		if _, err := sb2CallWorldMV(t, eng, map[string]any{"entity": "@here", "views": views, "cursor": tok}); bio.ErrorPayload(err).Code != bio.ErrCursorMismatch {
			t.Fatalf("P1-9 FAILED: tampered cursor case %d accepted (err=%v)", i, err)
		}
	}
}

func TestP1_11HiddenLedgerExplicitSelectorNoOracle(t *testing.T) {
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

	hereDir, cfgHere, svc := sb2InitLedger(t, base, "p111-here", userHome, now)
	hiddenDir, cfgHidden, svcHidden := sb2InitLedger(t, base, "p111-hidden", userHome, now)

	// P1-11: Assign distinct tenants so we prove hidden ledger in ANOTHER tenant returns
	// generic E_ENTITY_NOT_FOUND (identical to nonexistent path), NEVER E_TENANT_ISOLATION
	// and NEVER leaking tenant name or hidden EntityID!
	setTen := func(dir string, cfg bio.Config, s *bio.Service, ten string) {
		h, err := store.OpenHome(dir, true, userHome)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		if _, err := s.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
			Kind: "boundary", TemporalLaw: "state", Topic: "governance", SubjectKey: "entity.tenant",
			Title: "Tenant " + ten, Body: ten, SourceType: "told:human", IdempotencyKey: "p111-ten-" + ten,
		}); err != nil {
			t.Fatal(err)
		}
	}
	setTen(hereDir, cfgHere, svc, "alpha")
	setTen(hiddenDir, cfgHidden, svcHidden, "secret-beta-tenant")

	// Mark hiddenDir as hidden via sovereign PrivateRoot/visibility.json!
	hh, err := store.OpenHome(hiddenDir, true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bio.SetVisibility(hh, true, now); err != nil {
		hh.Close()
		t.Fatal(err)
	}
	hh.Close()

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: filepath.Dir(hereDir), UserHome: userHome, DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc}
	views := []map[string]any{{"name": "v1", "partitions": []string{"due"}}}

	_, errHidden := sb2CallWorldMV(t, eng, map[string]any{"entity": "path:" + hiddenDir, "views": views})
	_, errMissing := sb2CallWorldMV(t, eng, map[string]any{"entity": "path:" + filepath.Join(base, "does-not-exist"), "views": views})
	epH := bio.ErrorPayload(errHidden)
	epM := bio.ErrorPayload(errMissing)
	if epH.Code != bio.ErrEntityNotFound || epM.Code != bio.ErrEntityNotFound || epH.Message != epM.Message {
		t.Fatalf("P1-11 FAILED: hidden oracle leak: hidden=%+v missing=%+v", epH, epM)
	}
	errStr := fmt.Sprintf("%v", errHidden)
	for _, secret := range []string{"secret-beta-tenant", cfgHidden.EntityID} {
		if strings.Contains(errStr, secret) {
			t.Fatalf("P1-11 FAILED: hidden error leaked %q: %s", secret, errStr)
		}
	}
}

func TestNP1_1CancelThenRetryStuckIOAndHereCap(t *testing.T) {
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

	hereDir, _, svc := sb2InitLedger(t, base, "np11-here", userHome, now)
	hungDir, _, _ := sb2InitLedger(t, base, "np11-hung", userHome, now)
	okDir, _, _ := sb2InitLedger(t, base, "np11-ok", userHome, now)

	for _, pair := range [][2]string{{"hung-cancel", hungDir}, {"ok-cancel", okDir}} {
		if _, err := svc.LinkPeers(context.Background(), bio.PeerLinkOptions{
			FromPath: hereDir, AsAlias: pair[0], ToPath: pair[1], Access: bio.PeerAccessReadOnly, UserHome: userHome,
		}); err != nil {
			t.Fatal(err)
		}
	}

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: filepath.Dir(hereDir), UserHome: userHome, DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	unblock := make(chan struct{})
	hungStarted := make(chan struct{})
	hungExited := make(chan struct{})
	var hungOnce, hungExitOnce sync.Once
	var hungHookCalls sync.Mutex
	hungCalls := 0
	defer func() {
		close(unblock)
		select {
		case <-hungStarted:
			select {
			case <-hungExited:
			case <-time.After(5 * time.Second):
			}
		default:
		}
	}()

	eng := &Engine{
		Session:            sess,
		Bio:                svc,
		WorldEntityTimeout: 3 * time.Second,
		WorldWallTimeout:   30 * time.Second,
		testWorldFoldHook: func(ctx context.Context, b route.BoundEntity) {
			if b.Handle == "hung-cancel" {
				hungHookCalls.Lock()
				hungCalls++
				hungHookCalls.Unlock()
				hungOnce.Do(func() { close(hungStarted) })
				defer hungExitOnce.Do(func() { close(hungExited) })
				<-unblock
			}
		},
	}

	raw, _ := json.Marshal(map[string]any{
		"entity": "@peers",
		"views":  []map[string]any{{"name": "v1", "partitions": []string{"due"}}},
	})

	// 1. Start call, wait deterministically until hung-cancel is actively inside worldGate,
	// then explicitly cancel ctx (context.Canceled) well before perEntityTimeout!
	cancelCtx, cancel := context.WithCancel(context.Background())
	callDone := make(chan struct{})
	go func() {
		defer close(callDone)
		_, _ = eng.Call(cancelCtx, "bio_world", raw)
	}()
	select {
	case <-hungStarted:
	case <-time.After(15 * time.Second):
		cancel()
		t.Fatal("N-P1-1 setup FAILED: hung-cancel worker never started")
	}
	cancel()
	<-callDone

	// Poll deterministically until the N-P1-1 bounded watcher marks hung-cancel overdue
	// (no blind wall-clock sleep!).
	waitDeadline := time.Now().Add(15 * time.Second)
	for !eng.getWorldGate().isOverdue(hungDir) && time.Now().Before(waitDeadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if !eng.getWorldGate().isOverdue(hungDir) {
		t.Fatal("N-P1-1 FAILED: bounded overdue watcher never marked hung-cancel as stuck_io")
	}

	// 2. Subsequent retry MUST immediately fast-fail with phase="stuck_io" without invoking
	// hung-cancel a second time (hungCalls MUST stay == 1) and without starving healthy peers!
	eng.WorldEntityTimeout = 30 * time.Second
	eng.WorldWallTimeout = 60 * time.Second
	out, err := eng.Call(context.Background(), "bio_world", raw)
	if err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	snap := out.(bio.WorldMultiViewSnapshot)
	hungHookCalls.Lock()
	gotCalls := hungCalls
	hungHookCalls.Unlock()
	if gotCalls != 1 {
		t.Fatalf("N-P1-1 FAILED: hung-cancel was entered %d times after client cancel (want 1; stuck_io did not engage)", gotCalls)
	}
	sawStuck := false
	for _, f := range snap.Coverage.Faults {
		if f.Handle == "hung-cancel" && f.Phase == "stuck_io" {
			sawStuck = true
		}
	}
	if !sawStuck || snap.Coverage.OK != 2 {
		t.Fatalf("N-P1-1 FAILED: expected hung-cancel stuck_io and 2 healthy OK, got %+v", snap.Coverage)
	}

	// 3. Dedicated @here lane cap (worldHereHardWorkers=4): saturating all 4 @here slots must queue/bound a 5th call!
	gate := eng.getWorldGate()
	var heldHere []func()
	for i := 0; i < worldHereHardWorkers; i++ {
		rel, _, ok := gate.acquire(context.Background(), fmt.Sprintf("/fake-here-%d", i), true)
		if !ok {
			t.Fatalf("failed to acquire @here lane slot %d", i)
		}
		heldHere = append(heldHere, rel)
	}
	defer func() {
		for _, rel := range heldHere {
			rel()
		}
	}()
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer shortCancel()
	if _, phase, ok := gate.acquire(shortCtx, "/fake-here-overflow", true); ok || phase != "queued" {
		t.Fatalf("N-P1-1 FAILED: @here lane exceeded cap %d: ok=%v phase=%q", worldHereHardWorkers, ok, phase)
	}
}

func TestP1_5BoundedCallerHomeAndPathOpen(t *testing.T) {
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

	hereDir, _, svc := sb2InitLedger(t, base, "p15b-here", userHome, now)
	targetDir, _, _ := sb2InitLedger(t, base, "p15b-target", userHome, now)

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: filepath.Dir(hereDir), UserHome: userHome, DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	views := []map[string]any{{"name": "v1", "partitions": []string{"due"}}}

	// 1. Hung path: resolution is bounded by perEntityTimeout!
	unblockPath := make(chan struct{})
	pathExited := make(chan struct{})
	var pathExitOnce sync.Once
	defer func() {
		close(unblockPath)
		select {
		case <-pathExited:
		case <-time.After(5 * time.Second):
		}
	}()
	var pathHookCalls atomic.Int64
	engPath := &Engine{
		Session:            sess,
		Bio:                svc,
		WorldEntityTimeout: 500 * time.Millisecond,
		WorldWallTimeout:   15 * time.Second,
		testResolveTargetHook: func(ctx context.Context, selector string) {
			pathHookCalls.Add(1)
			defer pathExitOnce.Do(func() { close(pathExited) })
			<-unblockPath
		},
	}
	start := time.Now()
	if _, err := sb2CallWorldMV(t, engPath, map[string]any{"entity": "path:" + targetDir, "views": views}); bio.ErrorPayload(err).Code != bio.ErrEntityOffline {
		t.Fatalf("P1-5 FAILED: hung path: open expected E_ENTITY_OFFLINE, got %v", err)
	}
	if pathHookCalls.Load() != 1 {
		t.Fatalf("P1-5 FAILED: expected path hook called once, got %d", pathHookCalls.Load())
	}
	if dt := time.Since(start); dt > 10*time.Second {
		t.Fatalf("P1-5 FAILED: hung path: open not bounded (took %v)", dt)
	}

	// 2. Hung caller @here home open is bounded by perEntityTimeout!
	unblockCaller := make(chan struct{})
	callerExited := make(chan struct{})
	var callerExitOnce sync.Once
	defer func() {
		close(unblockCaller)
		select {
		case <-callerExited:
		case <-time.After(5 * time.Second):
		}
	}()
	var callerHookCalls atomic.Int64
	engCaller := &Engine{
		Session:            sess,
		Bio:                svc,
		WorldEntityTimeout: 500 * time.Millisecond,
		WorldWallTimeout:   15 * time.Second,
		testCallerHomeOpenHook: func(ctx context.Context, rootPath string) {
			callerHookCalls.Add(1)
			defer callerExitOnce.Do(func() { close(callerExited) })
			<-unblockCaller
		},
	}
	start2 := time.Now()
	if _, err := sb2CallWorldMV(t, engCaller, map[string]any{"entity": "@here", "views": views}); bio.ErrorPayload(err).Code != bio.ErrEntityOffline {
		t.Fatalf("P1-5 FAILED: hung caller-home open expected E_ENTITY_OFFLINE, got %v", err)
	}
	if callerHookCalls.Load() != 1 {
		t.Fatalf("P1-5 FAILED: expected caller-home hook called once, got %d", callerHookCalls.Load())
	}
	if dt := time.Since(start2); dt > 10*time.Second {
		t.Fatalf("P1-5 FAILED: hung caller-home open not bounded (took %v)", dt)
	}
}

func TestP2LongPathHandleWMC2Cursor(t *testing.T) {
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

	hereDir, _, svc := sb2InitLedger(t, base, "longpath-here", userHome, now)
	// Build a deeply nested path so "path:" + deepDir is > 150 chars (> 128B cursor N cap).
	deepParent := filepath.Join(base, strings.Repeat("segment-0123456789/", 8))
	deepDir := filepath.Join(deepParent, "deep-target", ".sula-bio")
	if err := os.MkdirAll(filepath.Dir(deepDir), 0o700); err != nil {
		t.Fatal(err)
	}
	cfgDeep, err := svc.InitializeV3WithOptions(context.Background(), deepDir, bio.Config{
		EntityKind: "project", DisplayName: "deep-target",
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	dh, err := store.OpenHome(deepDir, true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	const nItems = 12
	for i := 0; i < nItems; i++ {
		if _, err := svc.Record(context.Background(), dh, cfgDeep.EntityID, bio.RecordInput{
			Kind: "decision", TemporalLaw: "state", Topic: "infra",
			SubjectKey: fmt.Sprintf("deep.k%02d", i),
			Title:      fmt.Sprintf("Deep item %02d with descriptive text", i),
			Body:       "Deep body", ReviewAt: "2026-03-11",
			SourceType: "told:human", IdempotencyKey: fmt.Sprintf("deep-%02d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	dh.Close()

	sel := "path:" + deepDir
	if len(sel) <= 150 {
		t.Fatalf("expected selector > 150 chars, got %d", len(sel))
	}
	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: filepath.Dir(hereDir), UserHome: userHome, DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc}
	views := []map[string]any{{"name": "due", "partitions": []string{"due"}}}

	seen := map[string]bool{}
	cursor := ""
	pages := 0
	for {
		args := map[string]any{"entity": sel, "budget_bytes": 1600, "views": views}
		if cursor != "" {
			args["cursor"] = cursor
		}
		snap, err := sb2CallWorldMV(t, eng, args)
		if err != nil {
			t.Fatalf("long path cursor page %d failed: %v", pages, err)
		}
		pages++
		for _, ent := range snap.Entities {
			for _, vw := range ent.Views {
				for _, d := range vw.DueReviews {
					seen[d.ID] = true
				}
			}
		}
		if snap.NextCursor == "" {
			break
		}
		cursor = snap.NextCursor
	}
	if pages < 2 || len(seen) != nItems {
		t.Fatalf("P2 long path cursor FAILED: pages=%d seen=%d/%d", pages, len(seen), nItems)
	}
}

func TestP1_12MultiViewCompleteSpotlighting(t *testing.T) {
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

	hereDir, cfg, svc := sb2InitLedger(t, base, "p112-here", userHome, now)
	h, err := store.OpenHome(hereDir, true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", TemporalLaw: "state", Topic: "infra", SubjectKey: "untrusted.slot",
		Title: "Untrusted agent claim", Body: "Claim body",
		SourceType: "told:agent", ActorRole: "executor", Model: "agent-x", Harness: "cli",
		Concepts: []string{"poison-concept"}, Anchors: []string{"symbol:PoisonAnchor"},
		EvidenceRefs:   []string{"git-commit:0123456789abcdef0123456789abcdef01234567"},
		IdempotencyKey: "p112-agent",
	}); err != nil {
		t.Fatal(err)
	}
	h.Close()

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: filepath.Dir(hereDir), UserHome: userHome, DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc}
	snap, err := sb2CallWorldMV(t, eng, map[string]any{
		"entity": "@here",
		"views":  []map[string]any{{"name": "full", "partitions": []string{"active", "focus"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	vw := snap.Entities[0].Views[0]
	claim := vw.Topics[0].Claims[0]
	for name, val := range map[string]string{
		"Model":       claim.Model,
		"Harness":     claim.Harness,
		"ActorRole":   claim.ActorRole,
		"EvidenceRef": claim.EvidenceRefs[0],
	} {
		if !strings.Contains(val, "<<<SULA-BIO-DATA ") {
			t.Fatalf("P1-12 FAILED: untrusted %s unwrapped: %q", name, val)
		}
	}
	if vw.Focus == nil || len(vw.Focus.HotAnchors) == 0 {
		t.Fatalf("expected Focus.HotAnchors populated: %+v", vw.Focus)
	}
	for _, ha := range vw.Focus.HotAnchors {
		if !strings.Contains(ha.Anchor, "<<<SULA-BIO-DATA ") {
			t.Fatalf("P1-12 FAILED: own-ledger untrusted HotAnchor unwrapped: %q", ha.Anchor)
		}
	}
}

func TestP2MultiViewMutualExclusionMCP(t *testing.T) {
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	hereDir, _, svc := sb2InitLedger(t, base, "p2-mutex", userHome, now)

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: filepath.Dir(hereDir), UserHome: userHome, DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc}

	loadsBefore := bio.EntryCatalogLoads.Load()
	// 1. views + legacy filter -> E_INVALID_REQUEST
	if _, err := sb2CallWorldMV(t, eng, map[string]any{
		"entity": "@here",
		"topic":  "infra",
		"views":  []map[string]any{{"name": "v1", "partitions": []string{"due"}}},
	}); bio.ErrorPayload(err).Code != bio.ErrInvalidRequest {
		t.Fatalf("P2 FAILED: views+topic not rejected: %v", err)
	}
	// 2. as_of without views -> E_INVALID_REQUEST
	raw, _ := json.Marshal(map[string]any{"entity": "@here", "as_of": "2026-03-10"})
	if _, err := eng.Call(context.Background(), "bio_world", raw); bio.ErrorPayload(err).Code != bio.ErrInvalidRequest {
		t.Fatalf("P2 FAILED: as_of without views not rejected: %v", err)
	}
	// 3. deadline_ms without views on @peers -> E_INVALID_REQUEST
	raw2, _ := json.Marshal(map[string]any{"entity": "@peers", "deadline_ms": 1000})
	if _, err := eng.Call(context.Background(), "bio_world", raw2); bio.ErrorPayload(err).Code != bio.ErrInvalidRequest {
		t.Fatalf("P2 FAILED: deadline_ms without views on @peers not rejected: %v", err)
	}
	if d := bio.EntryCatalogLoads.Load() - loadsBefore; d != 0 {
		t.Fatalf("P2 FAILED: invalid mutual-exclusion calls triggered %d catalog loads (want 0)", d)
	}
}

// BenchmarkWorldAll128 benchmarks 128-peer multi-view federation across /hot, /cold, and /one_hung (§2.5.6).
func BenchmarkWorldAll128(b *testing.B) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	base := b.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)

	hereDir, _, svc := sb2InitLedger(b, base, "b128-here", userHome, now)
	const nPeers = 128
	for i := 0; i < nPeers; i++ {
		alias := fmt.Sprintf("peer-%03d", i)
		pDir, pCfg, pSvc := sb2InitLedger(b, base, alias, userHome, now)
		ph, err := store.OpenHome(pDir, true, userHome)
		if err != nil {
			b.Fatal(err)
		}
		for eIdx := 0; eIdx < 20; eIdx++ {
			if eIdx == 0 {
				if _, err := pSvc.Record(context.Background(), ph, pCfg.EntityID, bio.RecordInput{
					Kind: "decision", TemporalLaw: "state", Topic: "infra",
					SubjectKey: "progress.status", Title: fmt.Sprintf("Peer %03d ok", i), Body: "ok",
					ReviewAt: "2026-03-11", SourceType: "told:human", IdempotencyKey: fmt.Sprintf("b128-%03d-state", i),
				}); err != nil {
					b.Fatal(err)
				}
			} else {
				if _, err := pSvc.Record(context.Background(), ph, pCfg.EntityID, bio.RecordInput{
					Kind: "impression", TemporalLaw: "grain", Topic: "journal",
					Title: fmt.Sprintf("Peer %03d grain %02d", i, eIdx), Body: "historical grain",
					SourceType: "told:human", IdempotencyKey: fmt.Sprintf("b128-%03d-g-%02d", i, eIdx),
				}); err != nil {
					b.Fatal(err)
				}
			}
		}
		ph.Close()
		if _, err := svc.LinkPeers(context.Background(), bio.PeerLinkOptions{
			FromPath: hereDir, AsAlias: alias, ToPath: pDir, Access: bio.PeerAccessReadOnly,
			AllowOver64Peers: true, UserHome: userHome,
		}); err != nil {
			b.Fatal(err)
		}
	}

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: filepath.Dir(hereDir), UserHome: userHome, DeferHydrate: true,
	})
	if err != nil {
		b.Fatal(err)
	}
	rawArgs, _ := json.Marshal(map[string]any{
		"entity": "@peers",
		"views": []map[string]any{
			{"name": "att", "partitions": []string{"due", "contested"}},
			{"name": "prog", "partitions": []string{"active"}, "subject_prefix": "progress."},
		},
		"as_of": "2026-03-10",
	})

	b.Run("cold", func(b *testing.B) {
		b.Setenv("MEMLEDGER_NO_SKELETON", "1")
		eng := &Engine{Session: sess, Bio: svc, WorldWallTimeout: 30 * time.Second}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			out, err := eng.Call(context.Background(), "bio_world", rawArgs)
			if err != nil {
				b.Fatal(err)
			}
			snap := out.(bio.WorldMultiViewSnapshot)
			if !snap.Coverage.Complete || snap.Coverage.OK != nPeers+1 {
				b.Fatalf("cold 128 incomplete: %+v", snap.Coverage)
			}
		}
	})

	b.Run("hot", func(b *testing.B) {
		eng := &Engine{Session: sess, Bio: svc, WorldWallTimeout: 30 * time.Second}
		// Warm all 129 skeletons once.
		if _, err := eng.Call(context.Background(), "bio_world", rawArgs); err != nil {
			b.Fatal(err)
		}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			hitsBefore := bio.SkeletonHotHits.Load()
			out, err := eng.Call(context.Background(), "bio_world", rawArgs)
			if err != nil {
				b.Fatal(err)
			}
			snap := out.(bio.WorldMultiViewSnapshot)
			if !snap.Coverage.Complete || snap.Coverage.OK != nPeers+1 {
				b.Fatalf("hot 128 incomplete: %+v", snap.Coverage)
			}
			if gotHits := bio.SkeletonHotHits.Load() - hitsBefore; gotHits < nPeers {
				b.Fatalf("hot 128 expected >= %d verified SkeletonHotHits, got %d", nPeers, gotHits)
			}
		}
	})

	b.Run("one_hung", func(b *testing.B) {
		unblock := make(chan struct{})
		defer close(unblock)
		eng := &Engine{
			Session:            sess,
			Bio:                svc,
			WorldEntityTimeout: 2 * time.Second,
			WorldWallTimeout:   30 * time.Second,
			testWorldFoldHook: func(ctx context.Context, bnd route.BoundEntity) {
				if bnd.Handle == "peer-000" {
					<-unblock
				}
			},
		}
		// Prime once so peer-000 enters stuck_io and healthy 128 skeletons are warm.
		if _, err := eng.Call(context.Background(), "bio_world", rawArgs); err != nil {
			b.Fatal(err)
		}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			out, err := eng.Call(context.Background(), "bio_world", rawArgs)
			if err != nil {
				b.Fatal(err)
			}
			snap := out.(bio.WorldMultiViewSnapshot)
			if snap.Coverage.Complete || snap.Coverage.TimedOut != 1 || snap.Coverage.OK != nPeers {
				b.Fatalf("one_hung 128 unexpected coverage: %+v", snap.Coverage)
			}
		}
	})
}
