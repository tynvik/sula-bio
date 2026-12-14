package capture

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

// makeFakeGitRepo creates a pure-filesystem main Git checkout (.git/HEAD,
// .git/logs/HEAD with birthUnix) with zero git subprocesses.
func makeFakeGitRepo(t *testing.T, repoDir, branch string, birthUnix int64) string {
	t.Helper()
	dotGit := filepath.Join(repoDir, ".git")
	if err := os.MkdirAll(filepath.Join(dotGit, "logs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dotGit, "HEAD"), []byte("ref: refs/heads/"+branch+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if birthUnix > 0 {
		logLine := fmt.Sprintf("0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 dev <dev@example.test> %d +0000\tinit\n", birthUnix)
		if err := os.WriteFile(filepath.Join(dotGit, "logs", "HEAD"), []byte(logLine), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dotGit
}

// makeFakeGitWorktree creates a pure-filesystem linked Git worktree pointing to
// mainDotGit/worktrees/<wtName> with logs/HEAD birth timestamp birthUnix.
func makeFakeGitWorktree(t *testing.T, mainDotGit, wtDir, wtName, branch string, birthUnix int64) string {
	t.Helper()
	if err := os.MkdirAll(wtDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wtGitDir := filepath.Join(mainDotGit, "worktrees", wtName)
	if err := os.MkdirAll(filepath.Join(wtGitDir, "logs"), 0o700); err != nil {
		t.Fatal(err)
	}
	dotGitFile := filepath.Join(wtDir, ".git")
	if err := os.WriteFile(dotGitFile, []byte("gitdir: "+wtGitDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtGitDir, "commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtGitDir, "gitdir"), []byte(dotGitFile+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtGitDir, "HEAD"), []byte("ref: refs/heads/"+branch+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if birthUnix > 0 {
		logLine := fmt.Sprintf("0000000000000000000000000000000000000000 2222222222222222222222222222222222222222 dev <dev@example.test> %d +0000\tcheckout\n", birthUnix)
		if err := os.WriteFile(filepath.Join(wtGitDir, "logs", "HEAD"), []byte(logLine), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return wtGitDir
}

// TestV114PooledSlotPathReuseAcrossTenants verifies P2 temporal interval proof:
// <pool>/slot-3 holds Repo A (tenant alpha) at T0..T0+15m, is deleted and reused
// for Repo B (tenant beta) at T0+20m..T0+40m, then deleted (and also checked while
// Repo B is still live on disk). Deferred harvest at T0+55m attributes A's session
// strictly to A and B's session strictly to B with ZERO cross-tenant leaks or false conflicts.
func TestV114PooledSlotPathReuseAcrossTenants(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	repoA := filepath.Join(base, "repo-alpha")
	repoB := filepath.Join(base, "repo-beta")
	slot := filepath.Join(base, "pool", "slot-3")
	for _, d := range []string{home, cfgDir, dataDir, repoA, repoB} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	t0 := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return t0 }}

	dotGitA := makeFakeGitRepo(t, repoA, "main", t0.Add(-24*time.Hour).Unix())
	dotGitB := makeFakeGitRepo(t, repoB, "main", t0.Add(-24*time.Hour).Unix())
	eidA, ledgerA := initTestEntity(t, svc, repoA, "repo-alpha", "alpha", false)
	eidB, ledgerB := initTestEntity(t, svc, repoB, "repo-beta", "beta", false)

	sp, err := ResolveSpoolPaths(dataDir, home)
	if err != nil {
		t.Fatal(err)
	}

	// Phase 1 (T0..T0+15m): slot-3 hosts Repo A worktree; witness birth + death, then rm -rf slot-3.
	makeFakeGitWorktree(t, dotGitA, slot, "slot-3-a", "feat-a", t0.Unix())
	subA := filepath.Join(slot, "pkg", "auth")
	os.MkdirAll(subA, 0o700)
	obsA, _, okA := ObserveGitPath(dataDir, home, subA, "birth", "mcp.cwd", "", 4001, t0.Unix(), t0)
	if !okA {
		t.Fatalf("expected ObserveGitPath birth for slot-3 Repo A")
	}
	deathA := obsA
	deathA.Ev = "death"
	deathA.T = t0.Add(15 * time.Minute).Unix()
	AppendWitnessObs(dataDir, home, deathA)
	os.RemoveAll(slot)

	// Phase 2 (T0+20m..T0+40m): slot-3 is reused for Repo B worktree; witness birth + death, then rm -rf slot-3.
	tBStart := t0.Add(20 * time.Minute)
	makeFakeGitWorktree(t, dotGitB, slot, "slot-3-b", "feat-b", tBStart.Unix())
	subB := filepath.Join(slot, "internal", "billing")
	os.MkdirAll(subB, 0o700)
	obsB, _, okB := ObserveGitPath(dataDir, home, subB, "birth", "mcp.cwd", "", 4002, tBStart.Unix(), tBStart)
	if !okB {
		t.Fatalf("expected ObserveGitPath birth for slot-3 Repo B")
	}
	deathB := obsB
	deathB.Ev = "death"
	deathB.T = t0.Add(40 * time.Minute).Unix()
	AppendWitnessObs(dataDir, home, deathB)

	// First test LIVE path-reuse contradiction guard while Repo B STILL exists on disk at slot-3!
	// Turn A occurred at T0+5m in subA; even though slot-3 currently belongs to Repo B on disk,
	// Repo A's turn MUST project ONLY to Repo A (never leaking into live Repo B or causing tenant conflict!).
	turnA := TurnV1{
		Format:         TurnV1Format,
		Client:         "test-cli",
		ConversationID: "conv-alpha-1",
		TurnIndex:      1,
		Role:           "user",
		CWD:            subA,
		TS:             t0.Add(5 * time.Minute).Format(time.RFC3339),
		Completeness:   "complete",
		ContentParts:   []ContentPart{{Type: "text", Text: "Alpha secret token architecture note"}},
	}
	turnB := TurnV1{
		Format:         TurnV1Format,
		Client:         "test-cli",
		ConversationID: "conv-beta-1",
		TurnIndex:      1,
		Role:           "user",
		CWD:            subB,
		TS:             t0.Add(25 * time.Minute).Format(time.RFC3339),
		Completeness:   "complete",
		ContentParts:   []ContentPart{{Type: "text", Text: "Beta billing settlement ledger note"}},
	}

	// Remove slot-3 before deferred harvest at T0+55m (standard ephemeral pooled-slot lifecycle).
	os.RemoveAll(slot)
	tHarvest := t0.Add(55 * time.Minute)
	if _, _, _, err := EnqueueTurnsWithHome(sp, []TurnV1{turnA, turnB}, "tier-c", "test", "", home, redact.Policy{}, tHarvest, false); err != nil {
		t.Fatal(err)
	}

	hRep, err := Harvest(ctx, svc, HarvestOptions{
		UserHome:      home,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{ledgerA, ledgerB},
		Now:           func() time.Time { return tHarvest },
	})
	if err != nil {
		t.Fatalf("deferred harvest failed: %v", err)
	}
	if hRep.TurnsAppended != 2 || hRep.Attribution.TenantConflicts != 0 {
		t.Fatalf("expected 2 clean projections and 0 conflicts, got %+v", hRep)
	}

	// Verify Repo A received ONLY Alpha turn, and Repo B received ONLY Beta turn.
	assertOnlyTurn := func(ledger, wantSubstr, forbidSubstr, wantEID string) {
		t.Helper()
		h, oErr := store.OpenHome(ledger, false, home)
		if oErr != nil {
			t.Fatal(oErr)
		}
		defer h.Close()
		cfg, _ := bio.OpenConfig(h)
		sessions, sErr := bio.LoadAllSessions(h, cfg)
		if sErr != nil {
			t.Fatal(sErr)
		}
		var all strings.Builder
		turnCount := 0
		for _, s := range sessions {
			for _, tr := range s.Turns {
				turnCount++
				all.WriteString(tr.Content)
				all.WriteByte('\n')
			}
		}
		if turnCount != 1 || !strings.Contains(all.String(), wantSubstr) || strings.Contains(all.String(), forbidSubstr) {
			t.Fatalf("entity %s (%s) isolation violation: turns=%d content=%q", wantEID, ledger, turnCount, all.String())
		}
	}
	assertOnlyTurn(ledgerA, "Alpha secret token", "Beta billing", eidA)
	assertOnlyTurn(ledgerB, "Beta billing", "Alpha secret token", eidB)

	// Also verify live path-reuse contradiction guard directly on ScoreTurnWithContext
	// when Repo B is recreated live at slot-3 and Turn A is re-scored!
	makeFakeGitWorktree(t, dotGitB, slot, "slot-3-live-b", "feat-b2", tBStart.Unix())
	cat := DiscoverEntities(DiscoverOptions{
		UserHome:      home,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{ledgerA, ledgerB},
	})
	decA := cat.ScoreTurnWithContext(turnA, buildSpoolPathProofWithHome(turnA, home), t0.Add(5*time.Minute), tHarvest)
	if decA.TenantConflict || len(decA.Matched) != 1 || decA.Matched[0].Entity.EntityID != eidA {
		t.Fatalf("live path-reuse contradiction guard failed: expected ONLY eidA=%s, got dec=%+v", eidA, decA)
	}
}

// TestV114PresumedNullDefaultsVsPositiveFactsAndGuards verifies P3:
//   - Casual chat in os.TempDir() or $HOME (no repo files) -> ownerless (7d, healthy/silent)
//   - Session with cwd=/tmp touching <repo>/main.go -> PROJECTED to <repo>
//   - External git worktree inside $TMPDIR/wt-123 -> PROJECTED to <repo>
//   - Explicit ∅ link overrides unowned git repo -> ownerless
//   - Tree-link guards on / & $HOME (E_INVALID_REQUEST) and world-writable dir (E_PERMISSION_MISMATCH)
func TestV114PresumedNullDefaultsVsPositiveFactsAndGuards(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	repoDir := filepath.Join(base, "proj-real")
	scratchInTmp := filepath.Join(base, "casual-scratch")
	wtInTmp := filepath.Join(base, "wt-123")
	for _, d := range []string{home, cfgDir, dataDir, repoDir, scratchInTmp} {
		os.MkdirAll(d, 0o700)
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return now }}
	dotGit := makeFakeGitRepo(t, repoDir, "main", now.Add(-time.Hour).Unix())
	eid, ledger := initTestEntity(t, svc, repoDir, "proj-real", "", false)
	mainGo := filepath.Join(repoDir, "main.go")
	os.WriteFile(mainGo, []byte("package main\n"), 0o600)
	makeFakeGitWorktree(t, dotGit, wtInTmp, "wt-123", "feat-tmp", now.Unix())

	sp, _ := ResolveSpoolPaths(dataDir, home)
	turns := []TurnV1{
		{
			Format: TurnV1Format, Client: "c", ConversationID: "casual-tmp", TurnIndex: 1, Role: "user",
			CWD: scratchInTmp, TS: now.Format(time.RFC3339), Completeness: "complete",
			ContentParts: []ContentPart{{Type: "text", Text: "Quick math question in temp dir"}},
		},
		{
			Format: TurnV1Format, Client: "c", ConversationID: "casual-home", TurnIndex: 1, Role: "user",
			CWD: home, TS: now.Format(time.RFC3339), Completeness: "complete",
			ContentParts: []ContentPart{{Type: "text", Text: "General chat at $HOME"}},
		},
		{
			Format: TurnV1Format, Client: "c", ConversationID: "tmp-edits-repo", TurnIndex: 1, Role: "user",
			CWD: scratchInTmp, PathsTouched: []string{mainGo}, TS: now.Format(time.RFC3339), Completeness: "complete",
			ContentParts: []ContentPart{{Type: "text", Text: "Edited main.go from temp cwd"}},
		},
		{
			Format: TurnV1Format, Client: "c", ConversationID: "wt-in-tmp", TurnIndex: 1, Role: "user",
			CWD: wtInTmp, TS: now.Format(time.RFC3339), Completeness: "complete",
			ContentParts: []ContentPart{{Type: "text", Text: "Worktree inside TMPDIR"}},
		},
	}
	if _, _, _, err := EnqueueTurnsWithHome(sp, turns, "tier-c", "c", "", home, redact.Policy{}, now, false); err != nil {
		t.Fatal(err)
	}

	hRep, err := Harvest(ctx, svc, HarvestOptions{
		UserHome:      home,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{ledger},
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("harvest: %v", err)
	}
	if hRep.TurnsAppended != 2 || hRep.Attribution.Ownerless != 2 || hRep.Attribution.Unresolved != 0 {
		t.Fatalf("expected 2 projected + 2 ownerless + 0 unresolved, got %+v", hRep.Attribution)
	}

	// Verify both @host and project capture_health stay 100% healthy/silent!
	hHost := EvaluateCaptureHealth(cfgDir, dataDir, home, now.Add(96*time.Hour))
	if !hHost.Healthy {
		t.Fatalf("expected healthy @host with ownerless turns, got %+v", hHost)
	}
	hProj := EvaluateCaptureHealthForEntity(cfgDir, dataDir, home, now.Add(96*time.Hour), eid, now)
	if !hProj.Healthy {
		t.Fatalf("expected healthy project with ownerless turns, got %+v", hProj)
	}

	// Verify guards on ValidateHostLink.
	target := eid
	if _, err := route.ValidateHostLink("/", route.LinkScopeTree, &target, ledger, home); bio.ErrorPayload(err).Code != bio.ErrInvalidRequest {
		t.Fatalf("expected E_INVALID_REQUEST for tree link on /, got %v", err)
	}
	if _, err := route.ValidateHostLink(home, route.LinkScopeTree, &target, ledger, home); bio.ErrorPayload(err).Code != bio.ErrInvalidRequest {
		t.Fatalf("expected E_INVALID_REQUEST for tree link on $HOME, got %v", err)
	}
	// Exact link on $HOME -> @host IS allowed!
	hostStr := "@host"
	if _, err := route.ValidateHostLink(home, route.LinkScopeExact, &hostStr, filepath.Join(home, ".sula-bio"), home); err != nil {
		t.Fatalf("expected exact link on $HOME -> @host to succeed, got %v", err)
	}
	if runtime.GOOS != "windows" {
		worldDir := filepath.Join(base, "world-writable")
		os.MkdirAll(worldDir, 0o777)
		os.Chmod(worldDir, 0o777)
		if _, err := route.ValidateHostLink(filepath.Join(worldDir, "sub"), route.LinkScopeTree, &target, ledger, home); bio.ErrorPayload(err).Code != "E_PERMISSION_MISMATCH" {
			t.Fatalf("expected E_PERMISSION_MISMATCH for non-null link under 0777 dir, got %v", err)
		}
		// ∅ link under 0777 dir IS allowed!
		if _, err := route.ValidateHostLink(filepath.Join(worldDir, "sub"), route.LinkScopeTree, nil, "", home); err != nil {
			t.Fatalf("expected null link under 0777 dir to succeed, got %v", err)
		}
	}
}

// TestV114UnownedToInitAutomaticBackfillAndTwoClockRetention verifies:
//  1. Uninitialized git repo turns classify as UNOWNED{g} (silent in health).
//  2. Initializing .sula-bio in that repo bumps epoch and next `Harvest(DueOnly: true)` backfills automatically.
//  3. Two-clock pruning: ownerless pruned at 7d; unowned/unresolved kept at 50d and pruned at 90d.
func TestV114UnownedToInitAutomaticBackfillAndTwoClockRetention(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	uninitRepo := filepath.Join(base, "uninit-repo")
	for _, d := range []string{home, cfgDir, dataDir, uninitRepo} {
		os.MkdirAll(d, 0o700)
	}
	now := time.Date(2026, 12, 14, 14, 0, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return now }}
	makeFakeGitRepo(t, uninitRepo, "main", now.Add(-2*time.Hour).Unix())

	sp, _ := ResolveSpoolPaths(dataDir, home)
	turn := TurnV1{
		Format: TurnV1Format, Client: "c", ConversationID: "unowned-1", TurnIndex: 1, Role: "user",
		CWD: uninitRepo, TS: now.Format(time.RFC3339), Completeness: "complete",
		ContentParts: []ContentPart{{Type: "text", Text: "Before sula-bio init in this git repo"}},
	}
	if _, _, _, err := EnqueueTurnsWithHome(sp, []TurnV1{turn}, "tier-c", "c", "", home, redact.Policy{}, now, false); err != nil {
		t.Fatal(err)
	}

	// Pass 1: classifies as UNOWNED{g}, silent in health!
	rep1, err := Harvest(ctx, svc, HarvestOptions{
		UserHome: home, HostConfigDir: cfgDir, HostDataDir: dataDir, DueOnly: true,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep1.Attribution.Unowned != 1 || rep1.TurnsAppended != 0 {
		t.Fatalf("expected 1 unowned + 0 appended before init, got %+v", rep1.Attribution)
	}
	if ch := EvaluateCaptureHealth(cfgDir, dataDir, home, now.Add(96*time.Hour)); !ch.Healthy {
		t.Fatalf("unowned repo must not alarm capture_health: %+v", ch)
	}

	// Pass 2: initialize .sula-bio inside uninitRepo -> next Harvest(DueOnly: true) automatically projects!
	_, ledgerDir := initTestEntity(t, svc, uninitRepo, "uninit-repo", "", false)
	rep2, err := Harvest(ctx, svc, HarvestOptions{
		UserHome: home, HostConfigDir: cfgDir, HostDataDir: dataDir, DueOnly: true,
		ExtraLedgers: []string{ledgerDir},
		Now:          func() time.Time { return now.Add(time.Minute) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep2.TurnsAppended != 1 {
		t.Fatalf("expected automatic backfill of 1 turn after init, got %+v", rep2)
	}

	// Two-clock retention test: ownerless 8d pruned, ownerless 3d kept; unowned 50d kept, unowned 91d pruned.
	recs := []SpoolRecord{
		{Format: SpoolRecordFormat, SpoolRef: "10000000000000000000000000000001", SpooledAt: now.Add(-8 * 24 * time.Hour).Format(time.RFC3339), Status: SpoolStatusOwnerless, Turn: TurnV1{Client: "c", ConversationID: "o-old", TurnIndex: 1}},
		{Format: SpoolRecordFormat, SpoolRef: "10000000000000000000000000000002", SpooledAt: now.Add(-3 * 24 * time.Hour).Format(time.RFC3339), Status: SpoolStatusOwnerless, Turn: TurnV1{Client: "c", ConversationID: "o-new", TurnIndex: 1}},
		{Format: SpoolRecordFormat, SpoolRef: "10000000000000000000000000000003", SpooledAt: now.Add(-50 * 24 * time.Hour).Format(time.RFC3339), Status: SpoolStatusUnowned, Turn: TurnV1{Client: "c", ConversationID: "u-mid", TurnIndex: 1}},
		{Format: SpoolRecordFormat, SpoolRef: "10000000000000000000000000000004", SpooledAt: now.Add(-91 * 24 * time.Hour).Format(time.RFC3339), Status: SpoolStatusUnowned, Turn: TurnV1{Client: "c", ConversationID: "u-old", TurnIndex: 1}},
	}
	for _, r := range recs {
		if err := SaveSpoolRecord(sp, r); err != nil {
			t.Fatal(err)
		}
	}
	pRep, err := PruneSpool(sp, now, false)
	if err != nil {
		t.Fatal(err)
	}
	if pRep.PrunedOwnerless != 1 || pRep.PrunedUnattributed != 1 {
		t.Fatalf("expected PrunedOwnerless=1 PrunedUnattributed=1, got %+v", pRep)
	}
}

// TestV114DeletedAncestorSafetyGuardAndLinkConflict verifies:
//  1. Deleted path inside an external sibling worktree (NOT EntityRoot, no Witness proof)
//     scores +40 near-miss -> UNRESOLVED{E} rather than silently auto-projecting.
//  2. Deleted subdir inside EntityRoot itself STILL projects normally (+70).
//  3. Same-anchor conflict between .sula-bio-link and links.json -> UNRESOLVED{A, B}.
func TestV114DeletedAncestorSafetyGuardAndLinkConflict(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	repoA := filepath.Join(base, "repo-a")
	repoB := filepath.Join(base, "repo-b")
	wtSurviving := filepath.Join(base, "wt-surviving")
	conflictDir := filepath.Join(base, "conflict-ws")
	for _, d := range []string{home, cfgDir, dataDir, repoA, repoB, conflictDir} {
		os.MkdirAll(d, 0o700)
	}
	now := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return now }}
	dotGitA := makeFakeGitRepo(t, repoA, "main", now.Add(-time.Hour).Unix())
	makeFakeGitWorktree(t, dotGitA, wtSurviving, "wt-s", "feat", now.Add(-time.Hour).Unix())
	eidA, ledgerA := initTestEntity(t, svc, repoA, "repo-a", "", false)
	eidB, ledgerB := initTestEntity(t, svc, repoB, "repo-b", "", false)

	cat := DiscoverEntities(DiscoverOptions{
		UserHome: home, HostConfigDir: cfgDir, HostDataDir: dataDir,
		ExtraLedgers: []string{ledgerA, ledgerB},
	})

	// 1. Deleted nested dir inside surviving external worktree (no Witness, not inside EntityRoot):
	//    must NOT auto-project; must surface as UNRESOLVED{eidA} near-miss (+40)!
	deletedExt := filepath.Join(wtSurviving, "deleted-untracked", "deep", "pkg")
	decNear := cat.ScoreTurnWithContext(TurnV1{
		Format: TurnV1Format, Client: "c", ConversationID: "del-ext", TurnIndex: 1, Role: "user",
		CWD: deletedExt, TS: now.Format(time.RFC3339),
	}, nil, now, now)
	if len(decNear.Matched) != 0 || decNear.Status != SpoolStatusUnresolved || len(decNear.NearMiss) != 1 || decNear.NearMiss[0].Entity.EntityID != eidA {
		t.Fatalf("expected UNRESOLVED near-miss for deleted external worktree subdir, got %+v", decNear)
	}

	// 2. Deleted subdir inside EntityRoot itself STILL projects cleanly (+70)!
	deletedInRoot := filepath.Join(repoA, "deleted-subdir", "foo.go")
	decRoot := cat.ScoreTurnWithContext(TurnV1{
		Format: TurnV1Format, Client: "c", ConversationID: "del-root", TurnIndex: 1, Role: "user",
		CWD: deletedInRoot, TS: now.Format(time.RFC3339),
	}, nil, now, now)
	if len(decRoot.Matched) != 1 || decRoot.Matched[0].Entity.EntityID != eidA || decRoot.Status != SpoolStatusProjected {
		t.Fatalf("expected direct EntityRoot containment to project deleted subdir, got %+v", decRoot)
	}

	// 3. Same-anchor conflict between .sula-bio-link (-> A) and links.json (-> B) -> UNRESOLVED{A, B}!
	if _, _, err := route.WriteWorkspaceLink(conflictDir, ledgerA, home); err != nil {
		t.Fatal(err)
	}
	if _, err := route.UpsertHostLink(cfgDir, home, conflictDir, route.LinkScopeTree, &eidB, ledgerB); err != nil {
		t.Fatal(err)
	}
	cat2 := DiscoverEntities(DiscoverOptions{
		UserHome: home, HostConfigDir: cfgDir, HostDataDir: dataDir,
		ExtraLedgers: []string{ledgerA, ledgerB},
	})
	decConf := cat2.ScoreTurnWithContext(TurnV1{
		Format: TurnV1Format, Client: "c", ConversationID: "link-conf", TurnIndex: 1, Role: "user",
		CWD: conflictDir, TS: now.Format(time.RFC3339),
	}, nil, now, now)
	if !decConf.Ambiguous || len(decConf.Matched) != 0 || decConf.Status != SpoolStatusUnresolved || len(decConf.NearMiss) != 2 {
		t.Fatalf("expected Ambiguous UNRESOLVED{A,B} on same-anchor link conflict, got %+v", decConf)
	}
}

// TestV114TierBHookSessionStartWitnessAndStopIngest verifies SessionStart witness-only
// hook succeeds cleanly (recording sk-keyed obs) and Stop hook ingests & projects immediately.
func TestV114TierBHookSessionStartWitnessAndStopIngest(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	repoDir := filepath.Join(base, "repo-hook")
	wtDir := filepath.Join(base, "wt-hook")
	for _, d := range []string{home, cfgDir, dataDir, repoDir} {
		os.MkdirAll(d, 0o700)
	}
	now := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return now }}
	dotGit := makeFakeGitRepo(t, repoDir, "main", now.Add(-time.Hour).Unix())
	makeFakeGitWorktree(t, dotGit, wtDir, "wt-hook", "feat-hook", now.Unix())
	_, ledger := initTestEntity(t, svc, repoDir, "repo-hook", "", false)

	// 1. SessionStart hook (no transcript_path) emits witness obs while wtDir is alive.
	startPayload, _ := json.Marshal(HookPayload{
		HookEventName: "SessionStart",
		SessionID:     "hook-sess-42",
		CWD:           wtDir,
	})
	startRep, err := IngestHook(ctx, svc, "auto", strings.NewReader(string(startPayload)), HarvestOptions{
		UserHome: home, HostConfigDir: cfgDir, HostDataDir: dataDir, ExtraLedgers: []string{ledger},
		Now: func() time.Time { return now },
	})
	if err != nil || startRep.Status != "ok" {
		t.Fatalf("SessionStart hook failed: err=%v rep=%+v", err, startRep)
	}

	// Delete wtDir BEFORE Stop hook runs — SessionStart witness must still prove wtDir -> repoDir!
	os.RemoveAll(wtDir)

	transcript := filepath.Join(home, ".claude", "projects", "p", "hook-sess-42.jsonl")
	os.MkdirAll(filepath.Dir(transcript), 0o700)
	os.WriteFile(transcript, []byte(fmt.Sprintf(`{"type":"user","sessionId":"hook-sess-42","uuid":"u1","timestamp":%q,"cwd":%q,"message":{"role":"user","content":"Turn captured right after worktree removal"}}`+"\n",
		now.Add(10*time.Second).Format(time.RFC3339), wtDir)), 0o600)
	stopPayload, _ := json.Marshal(HookPayload{
		HookEventName:  "Stop",
		SessionID:      "hook-sess-42",
		TranscriptPath: transcript,
		CWD:            wtDir,
	})
	stopRep, err := IngestHook(ctx, svc, "auto", strings.NewReader(string(stopPayload)), HarvestOptions{
		UserHome: home, HostConfigDir: cfgDir, HostDataDir: dataDir, ExtraLedgers: []string{ledger},
		Now: func() time.Time { return now.Add(15 * time.Second) },
	})
	if err != nil || stopRep.TurnsAppended != 1 {
		t.Fatalf("Stop hook failed to project deleted worktree via SessionStart witness: err=%v rep=%+v", err, stopRep)
	}
}
