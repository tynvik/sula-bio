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
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

func sb2InitLedger(t *testing.T, base, name, userHome string, now time.Time) (string, bio.Config, *bio.Service) {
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

func sb2TreeDigest(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		contentHash := ""
		if info.Mode().IsRegular() {
			raw, rErr := os.ReadFile(p)
			if rErr != nil {
				return rErr
			}
			sum := sha256.Sum256(raw)
			contentHash = hex.EncodeToString(sum[:8])
		}
		lines = append(lines, fmt.Sprintf("%s|%v|%d|%d|%s", filepath.ToSlash(rel), d.IsDir(), info.Size(), info.ModTime().UnixNano(), contentHash))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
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
	defer close(unblock)

	eng := &Engine{
		Session:            sess,
		Bio:                svc,
		WorldEntityTimeout: 300 * time.Millisecond,
		WorldWallTimeout:   4 * time.Second,
		testWorldFoldHook: func(ctx context.Context, b route.BoundEntity) {
			if b.Handle == "hung-peer" {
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
		snap, err := sb2CallWorldMV(t, eng, args)
		if err != nil {
			t.Fatalf("iter %d: %v", i, err)
		}
		if snap.Coverage.TimedOut != 1 || snap.Coverage.Complete {
			t.Fatalf("R2 FAILED at iter %d: hang not reported as incomplete timeout: %+v", i, snap.Coverage)
		}
		if !strings.HasPrefix(snap.Text, "⚠ INCOMPLETE:") {
			t.Fatalf("R2 FAILED: incomplete response missing ⚠ INCOMPLETE header:\n%s", snap.Text)
		}
		for _, f := range snap.Coverage.Faults {
			if f.Phase == "stuck_io" {
				sawStuckIO = true
			}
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

	// Page 1 at 23:59 with tight budget forcing pagination (1 entity per page).
	zero := 0
	p1, err := sb2CallWorldMV(t, eng, map[string]any{
		"entity":       "@peers",
		"budget_bytes": 600,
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

	// Advance clock past midnight to 2026-03-10 00:01+05:30!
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
			if len(ent.Views[0].DueReviews) != 0 {
				t.Fatalf("R7 FAILED: entity %q saw midnight-drifted due review: %+v", ent.Handle, ent.Views[0].DueReviews)
			}
		}
	}
	collect(p1)

	cursor := p1.NextCursor
	for cursor != "" {
		pNext, err := sb2CallWorldMV(t, eng, map[string]any{
			"entity":       "@peers",
			"budget_bytes": 600,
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
	ph.Close()

	if _, err := svc.LinkPeers(context.Background(), bio.PeerLinkOptions{
		FromPath: hereDir, AsAlias: "peer-ro", ToPath: peerDir, Access: bio.PeerAccessReadOnly, UserHome: userHome,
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

	peerDigestBefore := sb2TreeDigest(t, peerDir)

	args := map[string]any{
		"entity": "@peers",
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
	if got := sb2TreeDigest(t, peerDir); got != peerDigestBefore {
		t.Fatal("R11 FAILED: peer directory modified during cold multi-view scan")
	}

	// Verify Spotlighting wrapped ALL peer fields (Entities[1] is peer-ro; Entities[0] is @here)!
	if !strings.Contains(snapCold.Entities[1].Views[0].DueReviews[0].Title, "<<<SULA-BIO-DATA ") {
		t.Fatalf("SB-2 Spotlighting FAILED: peer due title unwrapped: %q", snapCold.Entities[1].Views[0].DueReviews[0].Title)
	}

	// 2. Warm SBWS01 hot path (must also leave peerDir untouched AND produce matching counts!).
	snapHot, err := sb2CallWorldMV(t, eng, args)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapHot.Entities[1].Views[0].DueReviews) != 10 || len(snapHot.Entities[1].Views[1].Topics) != 1 {
		t.Fatalf("warm SBWS01 hot path diverged from cold: %+v", snapHot.Entities[1].Views)
	}
	if got := sb2TreeDigest(t, peerDir); got != peerDigestBefore {
		t.Fatal("R11 FAILED: peer directory modified during warm SBWS01 hot path")
	}

	// 3. Corrupt reader-side SBWS01 skeleton -> quarantine + cold rebuild -> peerDir STILL untouched!
	skelMatches, _ := filepath.Glob(filepath.Join(hereDir, "local", "world_skel", "*.bin"))
	if len(skelMatches) == 0 {
		// Also check external cache dir under userHome.
		skelMatches, _ = filepath.Glob(filepath.Join(userHome, "*", "*", "*", "local", "world_skel", "*.bin"))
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
	if got := sb2TreeDigest(t, peerDir); got != peerDigestBefore {
		t.Fatal("R11 FAILED: peer directory modified during corrupt-skeleton self-heal")
	}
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
