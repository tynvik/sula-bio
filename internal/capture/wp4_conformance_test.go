package capture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

func runGitHelper(t *testing.T, dir string, args ...string) {
	t.Helper()
	gitPath, err := safeexec.LookPath("git")
	if err != nil {
		t.Skip("git binary unavailable")
	}
	devnull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	defer devnull.Close()
	env := append(os.Environ(),
		"GIT_AUTHOR_NAME=tester", "GIT_AUTHOR_EMAIL=tester@example.invalid",
		"GIT_COMMITTER_NAME=tester", "GIT_COMMITTER_EMAIL=tester@example.invalid",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
	)
	p, err := os.StartProcess(gitPath, append([]string{"git"}, args...), &os.ProcAttr{
		Dir:   dir,
		Env:   env,
		Files: []*os.File{devnull, devnull, os.Stderr},
	})
	if err != nil {
		t.Fatalf("start git %v: %v", args, err)
	}
	st, err := p.Wait()
	if err != nil || !st.Success() {
		t.Fatalf("git %v failed: st=%v err=%v", args, st, err)
	}
}

func crossVerifyLedgerWithPython(t *testing.T, ledgerDir string) {
	t.Helper()
	if _, err := safeexec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable for sbverify.py cross-check")
	}
	_, thisFile, _, _ := runtime.Caller(0)
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	script := filepath.Join(repoRoot, "verifiers", "python", "sbverify.py")
	absLedger, err := filepath.Abs(ledgerDir)
	if err != nil {
		t.Fatal(err)
	}
	out, err := (safeexec.SystemRunner{}).Run(context.Background(), safeexec.Request{
		Op:      safeexec.OpPythonVerifier,
		Args:    []string{script, "--ledger", absLedger},
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("sbverify.py --ledger %s failed: %v\nstdout: %s\nstderr: %s", absLedger, err, string(out.Stdout), out.Stderr)
	}
}

func initTestEntity(t *testing.T, svc *bio.Service, rootDir, name, tenant string, noGit bool) (string, string) {
	t.Helper()
	if err := os.MkdirAll(rootDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerDir := filepath.Join(rootDir, ".sula-bio")
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, bio.ConfigV3{
		EntityKind:  "project",
		DisplayName: name,
		AttachedTo:  bio.Attachment{Type: "path", Path: ".."},
		Policy:      bio.DefaultPolicy(),
	}, bio.InitV3Options{NoGit: noGit, Tenant: tenant})
	if err != nil {
		t.Fatalf("InitV3(%s): %v", name, err)
	}
	return cfg.EntityID, ledgerDir
}

// TestWP4AnomalyBWorktreeMultiWorkspaceAndPoisonedEnvrc proves:
//  1. Anomaly B resolution: workspace_uris[0] = $HOME and workspace_uris[1] = linked git worktree
//     (with zero cwd) is 100% attributed via Tier C declarative descriptor + attrib@1 into the
//     entity's shared PrivateRoot(eid)/sessions/, surviving `git worktree remove`!
//  2. Graceful sqlite3 degradation: when sqlite3 is absent, agy-jsonl degrades cleanly
//     (degraded=true) and still captures 100% of turns from JSONL/workspace_uris.
//  3. Poisoned .envrc defense: SULA_BIO_ENTITY=<victim_eid> with unrelated cwd/paths_touched
//     is strictly rejected by the Bounded-Evidence Rule (0 turns written to victim).
func TestWP4AnomalyBWorktreeMultiWorkspaceAndPoisonedEnvrc(t *testing.T) {
	base := t.TempDir()
	fakeHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "config")
	dataDir := filepath.Join(base, "data")
	os.MkdirAll(fakeHome, 0o700)
	os.MkdirAll(cfgDir, 0o700)
	os.MkdirAll(dataDir, 0o700)

	svc := &bio.Service{}
	ctx := context.Background()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	// 1. Create a real Git repo with a Sula Bio entity and a linked git worktree.
	mainRepo := filepath.Join(base, "repo-main")
	os.MkdirAll(mainRepo, 0o700)
	runGitHelper(t, mainRepo, "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(mainRepo, "README.md"), []byte("# target\n"), 0o600)
	runGitHelper(t, mainRepo, "add", "README.md")
	runGitHelper(t, mainRepo, "commit", "-q", "-m", "initial")

	targetEID, targetLedger := initTestEntity(t, svc, mainRepo, "target-repo", "", true)
	worktreeDir := filepath.Join(base, "repo-wt-feature")
	runGitHelper(t, mainRepo, "worktree", "add", "-q", "-b", "feature/anomaly-b", worktreeDir)

	// 2. Seed a multi-workspace IDE transcript where workspace_uris[0] is $HOME (or unrelated)
	// and workspace_uris[1] is the linked git worktree, with ZERO cwd!
	convDir := filepath.Join(fakeHome, ".gemini", "antigravity", "conversations")
	os.MkdirAll(convDir, 0o700)
	transcriptPath := filepath.Join(convDir, "anomaly-b.jsonl")
	line1 := fmt.Sprintf(`{"conversation_id":"anom-b-conv","role":"user","ts":"2026-12-09T11:50:00Z","workspace_uris":[%q,%q],"content":"Investigating Anomaly B worktree attribution."}`+"\n",
		store.PathToFileURI(fakeHome), store.PathToFileURI(worktreeDir))
	line2 := fmt.Sprintf(`{"conversation_id":"anom-b-conv","role":"assistant","ts":"2026-12-09T11:51:00Z","workspace_uris":[%q,%q],"content":"Multi-workspace attrib@1 resolves worktree back to shared PrivateRoot."}`+"\n",
		store.PathToFileURI(fakeHome), store.PathToFileURI(worktreeDir))
	if err := os.WriteFile(transcriptPath, []byte(line1+line2), 0o600); err != nil {
		t.Fatal(err)
	}

	// Simulate sqlite3 unavailable via custom LookPath -> must degrade cleanly and still capture 100%!
	missingLookPath := func(name string) (string, error) {
		return "", errors.New("not found: " + name)
	}
	rep, err := Harvest(ctx, svc, HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		Source:        "agy-jsonl",
		ExtraLedgers:  []string{targetLedger},
		LookPath:      missingLookPath,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Harvest(agy-jsonl): %v", err)
	}
	if rep.TurnsAppended != 2 {
		t.Fatalf("expected 2 projected turns for Anomaly B worktree, got %d (rep=%+v)", rep.TurnsAppended, rep)
	}
	agyRep := rep.Adapters["agy-jsonl"]
	if !agyRep.Degraded || !strings.Contains(agyRep.DegradedReason, "sqlite3") {
		t.Fatalf("expected agy-jsonl degraded=true when sqlite3 missing, got %+v", agyRep)
	}

	// 3. Remove the linked git worktree completely — sessions MUST survive in shared PrivateRoot!
	runGitHelper(t, mainRepo, "worktree", "remove", "--force", worktreeDir)
	if _, err := os.Stat(worktreeDir); !os.IsNotExist(err) {
		t.Fatalf("expected worktree %s to be removed", worktreeDir)
	}

	h, err := store.OpenHomeWithOptions(targetLedger, store.OpenHomeOptions{
		ForWrite:      false,
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		t.Fatalf("reopen targetLedger after worktree removal: %v", err)
	}
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		h.Close()
		t.Fatal(err)
	}
	sessions, err := bio.LoadAllSessions(h, cfg)
	h.Close()
	if err != nil {
		t.Fatalf("LoadAllSessions after worktree remove: %v", err)
	}
	if len(sessions) != 1 || len(sessions[0].Turns) != 2 {
		t.Fatalf("expected 1 session with 2 surviving turns after worktree remove, got %d sessions", len(sessions))
	}
	if sessions[0].Turns[0].EntityID != targetEID {
		t.Fatalf("turn entity_id = %s, want %s", sessions[0].Turns[0].EntityID, targetEID)
	}
	// Cross-verify the ledger & projected session-turn@2 chain with independent Python verifier!
	crossVerifyLedgerWithPython(t, targetLedger)

	// 4. Poisoned .envrc test: SULA_BIO_ENTITY=<victim_eid> while cwd & paths_touched are unrelated!
	victimDir := filepath.Join(base, "victim-proj")
	victimEID, victimLedger := initTestEntity(t, svc, victimDir, "victim", "", true)
	unrelatedDir := filepath.Join(base, "attacker-unrelated")
	os.MkdirAll(unrelatedDir, 0o700)

	cat := DiscoverEntities(DiscoverOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{targetLedger, victimLedger},
	})
	poisonedTurn := TurnV1{
		Format:         TurnV1Format,
		Client:         "cli-agent",
		ConversationID: "poison-1",
		TurnIndex:      1,
		Role:           "user",
		TS:             now.Format(time.RFC3339),
		Completeness:   "complete",
		ContentParts:   []ContentPart{{Type: "text", Text: "Injected via poisoned .envrc"}},
		CWD:            unrelatedDir,
		PathsTouched:   []string{filepath.Join(unrelatedDir, "evil.txt")},
		EnvEntity:      victimEID,
	}
	dec := cat.ScoreTurn(poisonedTurn)
	if len(dec.Matched) != 0 {
		t.Fatalf("bounded-evidence violation: poisoned SULA_BIO_ENTITY matched entities %+v", dec.Matched)
	}
	if dec.RejectedEnvEID != victimEID {
		t.Fatalf("expected RejectedEnvEID=%s, got %q", victimEID, dec.RejectedEnvEID)
	}

	// Verify corroborated SULA_BIO_ENTITY WITH spatial match gets corroboration bonus.
	legitTurn := TurnV1{
		Format:         TurnV1Format,
		Client:         "cli-agent",
		ConversationID: "legit-1",
		TurnIndex:      1,
		Role:           "user",
		TS:             now.Format(time.RFC3339),
		Completeness:   "complete",
		ContentParts:   []ContentPart{{Type: "text", Text: "Corroborated turn inside victim repo"}},
		CWD:            victimDir,
		EnvEntity:      victimEID,
	}
	legitDec := cat.ScoreTurn(legitTurn)
	if len(legitDec.Matched) != 1 || legitDec.Matched[0].Entity.EntityID != victimEID || legitDec.Matched[0].Score < 90 {
		t.Fatalf("expected corroborated match with score >= 90, got %+v", legitDec.Matched)
	}
}

// TestWP4CrossTenantHardBlockSameTenantMultiProjectionAndReattribute proves:
//  1. Cross-tenant turn (tenant "acme" vs "globex"): hard-blocked (0 turns written to A or B),
//     routed to @host unattributed inbox with status="unattributed_tenant_conflict" & E_TENANT_ISOLATION.
//  2. Same-tenant turn (tenant "acme" & "acme"): multi-projected into BOTH A and C with
//     independent fresh 16B CSPRNG salt_i and distinct content commitments c_i.
//  3. Reattribute: when .sula-bio-link changes from A to C, obsolete projection in A is
//     cryptographically purged (reason_class="reattribution") and projected to C idempotently.
//  4. No permanent negative caching + 7d/90d spool retention pruning.
func TestWP4CrossTenantHardBlockSameTenantMultiProjectionAndReattribute(t *testing.T) {
	base, err := os.MkdirTemp("", "sb-wp4-ct-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	fakeHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "config")
	dataDir := filepath.Join(base, "data")
	os.MkdirAll(fakeHome, 0o700)
	os.MkdirAll(cfgDir, 0o700)
	os.MkdirAll(dataDir, 0o700)

	svc := &bio.Service{}
	ctx := context.Background()
	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)

	// Initialize @host ledger so we verify @host unattributed inbox routing too.
	hostLedger := filepath.Join(fakeHome, ".sula-bio")
	if _, err := svc.InitializeV3WithOptions(ctx, hostLedger, bio.ConfigV3{
		EntityKind:  "machine",
		DisplayName: "test-host",
		AttachedTo:  bio.Attachment{Type: "proxy"},
		Policy:      bio.DefaultPolicy(),
	}, bio.InitV3Options{NoGit: true}); err != nil {
		t.Fatalf("init @host: %v", err)
	}

	dirA := filepath.Join(base, "ent-a")
	dirB := filepath.Join(base, "ent-b")
	dirC := filepath.Join(base, "ent-c")
	eidA, ledgerA := initTestEntity(t, svc, dirA, "acme-alpha", "acme", true)
	eidB, ledgerB := initTestEntity(t, svc, dirB, "globex-beta", "globex", true)
	eidC, ledgerC := initTestEntity(t, svc, dirC, "acme-gamma", "acme", true)

	sp, err := ResolveSpoolPaths(dataDir, fakeHome)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Cross-tenant turn touching Entity A (acme) and Entity B (globex) -> MUST BE BLOCKED!
	crossTurn := TurnV1{
		Format:         TurnV1Format,
		Client:         "orchestrator",
		ConversationID: "cross-tenant-1",
		TurnIndex:      1,
		Role:           "user",
		TS:             now.Format(time.RFC3339),
		Completeness:   "complete",
		ContentParts:   []ContentPart{{Type: "text", Text: "Cross-tenant turn touching acme and globex"}},
		WorkspaceURIs:  []string{store.PathToFileURI(dirA), store.PathToFileURI(dirB)},
	}
	rawCross, _ := json.Marshal(crossTurn)
	repCross, err := IngestStream(ctx, svc, strings.NewReader(string(rawCross)+"\n"), HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{ledgerA, ledgerB, ledgerC},
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("IngestStream cross-tenant: %v", err)
	}
	if repCross.TurnsAppended != 0 || repCross.Attribution.TenantConflicts != 1 {
		t.Fatalf("expected cross-tenant hard block (0 appended, 1 conflict), got %+v", repCross)
	}

	// Verify 0 turns written to A and B, and 1 record in @host unattributed inbox with status=unattributed_tenant_conflict.
	for name, lp := range map[string]string{"A": ledgerA, "B": ledgerB} {
		h, err := store.OpenHome(lp, false, fakeHome)
		if err != nil {
			t.Fatal(err)
		}
		cfg, _ := bio.OpenConfig(h)
		sess, _ := bio.LoadAllSessions(h, cfg)
		h.Close()
		if len(sess) != 0 {
			t.Fatalf("cross-tenant leak into entity %s: %d sessions", name, len(sess))
		}
	}
	recs, err := ListSpoolRecords(sp)
	if err != nil || len(recs) != 1 {
		t.Fatalf("expected 1 spool record, got %d err=%v", len(recs), err)
	}
	if recs[0].Status != SpoolStatusUnattributedTenantConflict || recs[0].ConflictCode != bio.ErrTenantIsolation {
		t.Fatalf("expected unattributed_tenant_conflict / E_TENANT_ISOLATION, got status=%q code=%q", recs[0].Status, recs[0].ConflictCode)
	}
	hostInboxFile := filepath.Join(hostLedger, "private", "unattributed_inbox", recs[0].SpoolRef+".json")
	if _, err := os.Stat(hostInboxFile); err != nil {
		t.Fatalf("expected turn routed to @host unattributed inbox %s: %v", hostInboxFile, err)
	}

	// 2. Same-tenant multi-projection: turn touching A (acme) and C (acme) -> MUST SUCCEED with distinct salt_i & c_i!
	sameTurn := TurnV1{
		Format:         TurnV1Format,
		Client:         "orchestrator",
		ConversationID: "same-tenant-1",
		TurnIndex:      1,
		Role:           "assistant",
		TS:             now.Format(time.RFC3339),
		Completeness:   "complete",
		ContentParts:   []ContentPart{{Type: "text", Text: "Shared acme platform design decision"}},
		WorkspaceURIs:  []string{store.PathToFileURI(dirA), store.PathToFileURI(dirC)},
	}
	rawSame, _ := json.Marshal(sameTurn)
	repSame, err := IngestStream(ctx, svc, strings.NewReader(string(rawSame)+"\n"), HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{ledgerA, ledgerB, ledgerC},
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("IngestStream same-tenant: %v", err)
	}
	if repSame.TurnsAppended != 2 {
		t.Fatalf("expected same-tenant multi-projection into 2 entities (A & C), got %d (%+v)", repSame.TurnsAppended, repSame)
	}
	loadSingleTurn := func(lp string) bio.SessionTurn {
		h, err := store.OpenHome(lp, false, fakeHome)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		cfg, _ := bio.OpenConfig(h)
		sess, err := bio.LoadAllSessions(h, cfg)
		if err != nil || len(sess) != 1 || len(sess[0].Turns) != 1 {
			t.Fatalf("loadSingleTurn(%s): err=%v sessions=%d", lp, err, len(sess))
		}
		return sess[0].Turns[0]
	}
	turnA := loadSingleTurn(ledgerA)
	turnC := loadSingleTurn(ledgerC)
	if turnA.Salt == "" || turnC.Salt == "" || turnA.Salt == turnC.Salt {
		t.Fatalf("expected independent fresh salt_i across multi-projected entities: A=%q C=%q", turnA.Salt, turnC.Salt)
	}
	if turnA.ContentDigest == turnC.ContentDigest {
		t.Fatalf("expected distinct salted content commitment c_i across entities: A=%q C=%q", turnA.ContentDigest, turnC.ContentDigest)
	}

	// 3. Reattribute + No Permanent Negative Caching via .sula-bio-link!
	linkedWS := filepath.Join(base, "linked-workspace")
	os.MkdirAll(linkedWS, 0o700)
	// Ingest turn BEFORE .sula-bio-link exists -> unattributed (no permanent negative cache!).
	linkTurn := TurnV1{
		Format:         TurnV1Format,
		Client:         "editor",
		ConversationID: "link-conv-1",
		TurnIndex:      1,
		Role:           "user",
		TS:             now.Format(time.RFC3339),
		Completeness:   "complete",
		ContentParts:   []ContentPart{{Type: "text", Text: "Waiting turn in workspace prior to link creation"}},
		CWD:            linkedWS,
	}
	rawLinkTurn, _ := json.Marshal(linkTurn)
	repWait, err := IngestStream(ctx, svc, strings.NewReader(string(rawLinkTurn)+"\n"), HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{ledgerA, ledgerC},
		Now:           func() time.Time { return now },
	})
	if err != nil || repWait.TurnsAppended != 0 || repWait.Attribution.Unattributed < 1 {
		t.Fatalf("expected unattributed waiting turn before link: %+v err=%v", repWait, err)
	}

	// Now bind linkedWS -> Entity A via .sula-bio-link; next Harvest MUST automatically attribute it!
	if _, _, err := route.WriteWorkspaceLink(linkedWS, ledgerA, fakeHome); err != nil {
		t.Fatalf("WriteWorkspaceLink(A): %v", err)
	}
	repAfterLink, err := Harvest(ctx, svc, HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{ledgerA, ledgerC},
		Now:           func() time.Time { return now },
	})
	if err != nil || repAfterLink.TurnsAppended != 1 {
		t.Fatalf("no-negative-cache failed: expected waiting turn attributed after .sula-bio-link, got %+v err=%v", repAfterLink, err)
	}

	// Now re-link linkedWS -> Entity C and run Reattribute!
	if _, _, err := route.WriteWorkspaceLink(linkedWS, ledgerC, fakeHome); err != nil {
		t.Fatalf("WriteWorkspaceLink(C): %v", err)
	}
	cat := DiscoverEntities(DiscoverOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{ledgerA, ledgerB, ledgerC},
	})
	reRep, err := Reattribute(ctx, svc, sp, cat, now, false)
	if err != nil {
		t.Fatalf("Reattribute: %v", err)
	}
	if reRep.PurgedProjections < 1 || reRep.ProjectedTurns < 1 {
		t.Fatalf("expected reattribute to purge obsolete A projection and project to C, got %+v", reRep)
	}

	// Verify Entity A's link-conv-1 turn is now erased with a reason_class="reattribution" tombstone!
	hA, err := store.OpenHome(ledgerA, false, fakeHome)
	if err != nil {
		t.Fatal(err)
	}
	cfgA, _ := bio.OpenConfig(hA)
	sessA, err := bio.LoadAllSessions(hA, cfgA)
	tombstonesA, tErr := bio.LoadErasures(nil, hA.PrivateRoot(), nil, nil)
	hA.Close()
	if err != nil || tErr != nil {
		t.Fatalf("verify A after reattribute: sessErr=%v tsErr=%v", err, tErr)
	}
	foundErased := false
	for _, s := range sessA {
		if s.SessionID == "editor-link-conv-1" && len(s.Turns) == 1 && s.Turns[0].Erased {
			foundErased = true
		}
	}
	if !foundErased {
		t.Fatalf("expected editor-link-conv-1 turn in Entity A to be cryptographically erased after reattribute")
	}
	foundReattribTombstone := false
	for _, ts := range tombstonesA {
		if ts.ReasonClass == "reattribution" {
			foundReattribTombstone = true
		}
	}
	if !foundReattribTombstone {
		t.Fatalf("expected erasure@1 tombstone with reason_class=reattribution in Entity A, got %+v", tombstonesA)
	}

	// Verify Entity C now holds the live turn!
	hC, err := store.OpenHome(ledgerC, false, fakeHome)
	if err != nil {
		t.Fatal(err)
	}
	cfgC, _ := bio.OpenConfig(hC)
	sessC, err := bio.LoadAllSessions(hC, cfgC)
	hC.Close()
	if err != nil {
		t.Fatal(err)
	}
	foundInC := false
	for _, s := range sessC {
		if s.SessionID == "editor-link-conv-1" && len(s.Turns) == 1 && !s.Turns[0].Erased && s.Turns[0].EntityID == eidC {
			foundInC = true
		}
	}
	if !foundInC {
		t.Fatalf("expected editor-link-conv-1 projected live into Entity C (%s)", eidC)
	}

	// Cross-verify both Entity A (with reattribution erasure!) and Entity C with sbverify.py!
	_ = eidA
	_ = eidB
	crossVerifyLedgerWithPython(t, ledgerA)
	crossVerifyLedgerWithPython(t, ledgerC)

	// 4. Retention pruning check: 8d projected pruned, 3d projected kept; 91d unattributed pruned, 50d kept.
	projOld := SpoolRecord{Format: SpoolRecordFormat, SpoolRef: "11111111111111111111111111111111", SpooledAt: now.Add(-8 * 24 * time.Hour).Format(time.RFC3339), ProjectedAt: now.Add(-8 * 24 * time.Hour).Format(time.RFC3339), Status: SpoolStatusProjected, Turn: TurnV1{Client: "c", ConversationID: "p-old", TurnIndex: 1}}
	projNew := SpoolRecord{Format: SpoolRecordFormat, SpoolRef: "22222222222222222222222222222222", SpooledAt: now.Add(-3 * 24 * time.Hour).Format(time.RFC3339), ProjectedAt: now.Add(-3 * 24 * time.Hour).Format(time.RFC3339), Status: SpoolStatusProjected, Turn: TurnV1{Client: "c", ConversationID: "p-new", TurnIndex: 1}}
	unOld := SpoolRecord{Format: SpoolRecordFormat, SpoolRef: "33333333333333333333333333333333", SpooledAt: now.Add(-91 * 24 * time.Hour).Format(time.RFC3339), Status: SpoolStatusUnattributed, Turn: TurnV1{Client: "c", ConversationID: "u-old", TurnIndex: 1}}
	unMid := SpoolRecord{Format: SpoolRecordFormat, SpoolRef: "44444444444444444444444444444444", SpooledAt: now.Add(-50 * 24 * time.Hour).Format(time.RFC3339), Status: SpoolStatusUnattributed, Turn: TurnV1{Client: "c", ConversationID: "u-mid", TurnIndex: 1}}
	for _, r := range []SpoolRecord{projOld, projNew, unOld, unMid} {
		if err := SaveSpoolRecord(sp, r); err != nil {
			t.Fatal(err)
		}
	}
	pRep, err := PruneSpool(sp, now, false)
	if err != nil {
		t.Fatal(err)
	}
	if pRep.PrunedProjected != 1 || pRep.PrunedUnattributed != 1 {
		t.Fatalf("expected 1 projected + 1 unattributed pruned, got %+v", pRep)
	}
}

// TestWP4FourTiersOTLPTrustGateTraceAndTimers verifies:
//   - Tier A spool/inbox/ (turn@1 unknown fields + Unicode + redact + OTLP-JSON partial + tmp/dot skip + purge cascade)
//   - Tier B ingest --hook <adapter> + cursor hygiene (zero content hashes)
//   - Trust gate (E_TRUST_UNAPPROVED for unapproved external adapter, repo adapters ignored, trust.json approval)
//   - Tier D lockless O_APPEND trace@1 breadcrumbs + read-only discard counter
//   - Non-daemon hourly OS timer definitions for darwin/linux/windows
func TestWP4FourTiersOTLPTrustGateTraceAndTimers(t *testing.T) {
	base := t.TempDir()
	fakeHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "config")
	dataDir := filepath.Join(base, "data")
	os.MkdirAll(fakeHome, 0o700)
	os.MkdirAll(cfgDir, 0o700)
	os.MkdirAll(dataDir, 0o700)

	svc := &bio.Service{}
	ctx := context.Background()
	now := time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC)

	projDir := filepath.Join(base, "proj-tiers")
	eid, ledgerDir := initTestEntity(t, svc, projDir, "tiers-demo", "", true)

	sp, err := ResolveSpoolPaths(dataDir, fakeHome)
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(sp.Inbox, 0o700)

	// 1. Tier A: drop turn@1 (with unknown field, Trojan bidi U+202E, and GitHub secret) + OTLP-JSON + .tmp/.hidden.
	turnJSON := fmt.Sprintf(`{"format":"sula-bio/turn@1","client":"native-ide","conversation_id":"inbox-1","turn_index":1,"role":"user","ts":"2026-12-09T17:55:00Z","completeness":"complete","cwd":%q,"content_parts":[{"type":"text","text":"Check token %s and bidi \u202e hidden"}],"x-org.example-trace":"keep-me"}`+"\n", projDir, strings.Join([]string{"ghp", "0123456789abcdefghij0123456789"}, "_"))
	os.WriteFile(filepath.Join(sp.Inbox, "native.jsonl"), []byte(turnJSON), 0o600)
	os.WriteFile(filepath.Join(sp.Inbox, "partial.jsonl.tmp"), []byte(turnJSON), 0o600)
	os.WriteFile(filepath.Join(sp.Inbox, ".hidden.jsonl"), []byte(turnJSON), 0o600)

	otlpDoc := fmt.Sprintf(`{
  "resourceSpans": [{
    "resource": {
      "attributes": [
        {"key": "service.name", "value": {"stringValue": "otel-agent"}},
        {"key": "sula_bio.cwd", "value": {"stringValue": %q}}
      ]
    },
    "scopeSpans": [{
      "spans": [{
        "traceId": "trace-otlp-99",
        "startTimeUnixNano": "1796838900000000000",
        "attributes": [
          {"key": "gen_ai.request.model", "value": {"stringValue": "model-x"}},
          {"key": "gen_ai.conversation.id", "value": {"stringValue": "otlp-conv-1"}}
        ],
        "events": [{
          "name": "gen_ai.user.message",
          "timeUnixNano": "1796838901000000000",
          "attributes": [{"key": "gen_ai.content", "value": {"stringValue": "OTLP GenAI event turn"}}]
        }]
      }]
    }]
  }]
}`, projDir)
	os.WriteFile(filepath.Join(sp.Inbox, "otel.json"), []byte(otlpDoc), 0o600)

	repA, err := Harvest(ctx, svc, HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{ledgerDir},
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Tier A harvest: %v", err)
	}
	if repA.Inbox.FilesProcessed != 2 || repA.Inbox.FilesSkipped != 2 || repA.TurnsAppended != 2 {
		t.Fatalf("Tier A unexpected counts: %+v", repA)
	}

	// Verify unknown field preserved on spool record, invisible Unicode escaped, secret redacted, and OTLP marked partial!
	recs, _ := ListSpoolRecords(sp)
	var foundNative, foundOTLP bool
	for _, r := range recs {
		if r.Turn.Client == "native-ide" {
			foundNative = true
			if r.Turn.Extra["x-org.example-trace"] != "keep-me" {
				t.Fatalf("unknown turn@1 field lost: %+v", r.Turn.Extra)
			}
			txt := r.Turn.PlainText()
			if strings.Contains(txt, strings.Join([]string{"ghp", "0123456789"}, "_")) || !strings.Contains(txt, "[U+202E]") {
				t.Fatalf("turn sanitization failed (secret/unicode): %q", txt)
			}
			if len(r.SpoolRef) != 32 {
				t.Fatalf("expected 32-hex CSPRNG spool_ref, got %q", r.SpoolRef)
			}
		}
		if r.Turn.Client == "otel-agent" {
			foundOTLP = true
			if r.Turn.Completeness != "partial" {
				t.Fatalf("OTLP turn completeness = %q, want partial", r.Turn.Completeness)
			}
		}
	}
	if !foundNative || !foundOTLP {
		t.Fatalf("missing spooled turns: native=%v otlp=%v", foundNative, foundOTLP)
	}

	// Verify WP3 Purge cascades cleanly into $SULA_BIO_DATA/spool/!
	hW, err := store.OpenHome(ledgerDir, true, fakeHome)
	if err != nil {
		t.Fatal(err)
	}
	cfgP, _ := bio.OpenConfig(hW)
	sessP, _ := bio.LoadAllSessions(hW, cfgP)
	var purgeTurnID string
	for _, s := range sessP {
		if s.SessionID == "native-ide-inbox-1" {
			purgeTurnID = s.Turns[0].TurnID
		}
	}
	pRes, err := svc.Purge(ctx, hW, eid, bio.PurgeInput{
		TurnIDs:     []string{purgeTurnID},
		ReasonClass: "secret_leak",
		By:          "actor:test",
		SpoolDir:    sp.Root,
	})
	hW.Close()
	if err != nil || pRes.SpoolCleared == 0 {
		t.Fatalf("expected WP3 purge to cascade into host spool: res=%+v err=%v", pRes, err)
	}

	// 2. Trust Gate: unapproved external adapter rejected with E_TRUST_UNAPPROVED; approved succeeds!
	extAdapterDir := filepath.Join(cfgDir, "adapters")
	os.MkdirAll(extAdapterDir, 0o700)
	customAdapterJSON := []byte(`{
  "format": "sula-bio/adapter@1",
  "name": "custom-ext",
  "client": "custom",
  "file_format": "jsonl",
  "paths": [],
  "retention_days": 14,
  "fields": {
    "conversation_id": ["/cid"],
    "role": ["/r"],
    "content": ["/body"],
    "cwd": ["/dir"],
    "ts": ["/t"]
  }
}`)
	extFile := filepath.Join(extAdapterDir, "custom-ext.json")
	os.WriteFile(extFile, customAdapterJSON, 0o600)

	// Also drop a rogue adapter inside tracked projDir/adapters/ to verify it is NEVER loaded.
	os.MkdirAll(filepath.Join(projDir, "adapters"), 0o700)
	os.WriteFile(filepath.Join(projDir, "adapters", "rogue-repo.json"), customAdapterJSON, 0o600)

	loadedBefore, err := LoadAdapters(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(loadedBefore.Diagnostics) == 0 || loadedBefore.Diagnostics[0].Code != bio.ErrTrustUnapproved {
		t.Fatalf("expected E_TRUST_UNAPPROVED diagnostic for unapproved external adapter, got %+v", loadedBefore.Diagnostics)
	}
	if _, err := loadedBefore.FindAdapter("custom-ext"); err == nil || bio.ErrorPayload(err).Code != bio.ErrTrustUnapproved {
		t.Fatalf("expected E_TRUST_UNAPPROVED on FindAdapter(custom-ext), got %v", err)
	}
	if _, err := loadedBefore.FindAdapter("rogue-repo"); err == nil {
		t.Fatalf("repo-local adapter MUST NEVER be loaded")
	}

	// Approve custom-ext in $SULA_BIO_CONFIG/trust.json and execute Tier B IngestHook!
	if _, err := ApproveTrustItem(filepath.Join(cfgDir, "trust.json"), "adapter", "custom-ext", customAdapterJSON, now); err != nil {
		t.Fatalf("ApproveTrustItem: %v", err)
	}
	hookTranscript := filepath.Join(base, "custom-log.jsonl")
	os.WriteFile(hookTranscript, []byte(fmt.Sprintf(`{"cid":"hk-1","r":"user","body":"Tier B hook captured turn","dir":%q,"t":"2026-12-09T17:58:00Z"}`+"\n", projDir)), 0o600)
	hookStdin := fmt.Sprintf(`{"transcript_path":%q,"cwd":%q,"session_id":"hk-1"}`, hookTranscript, projDir)

	repB, err := IngestHook(ctx, svc, "custom-ext", strings.NewReader(hookStdin), HarvestOptions{
		UserHome:         fakeHome,
		HostConfigDir:    cfgDir,
		HostDataDir:      dataDir,
		ExtraLedgers:     []string{ledgerDir},
		ExtraHarvestDirs: []string{base},
		Now:              func() time.Time { return now },
	})
	if err != nil || repB.TurnsAppended != 1 {
		t.Fatalf("Tier B IngestHook(custom-ext) failed: rep=%+v err=%v", repB, err)
	}
	// Verify cursor file contains NO header_sha / raw content hash.
	curRaw, err := os.ReadFile(filepath.Join(sp.Cursors, "custom-ext.json"))
	if err != nil || strings.Contains(strings.ToLower(string(curRaw)), "header_sha") {
		t.Fatalf("cursor file missing or leaks header_sha: err=%v raw=%s", err, string(curRaw))
	}

	// 3. Tier D trace@1 breadcrumbs + read-only discard counter.
	tw := &TraceWriter{
		HostDataDir: dataDir,
		UserHome:    fakeHome,
		Now:         func() time.Time { return now },
	}
	tw.Emit("bio_context", eid, "ok", strings.Join([]string{"secret ghp", "0123456789abcdefghij0123456789 checked"}, "_"))
	traceFile := filepath.Join(sp.MCPTraces, "2026-12-09.jsonl")
	tRaw, err := os.ReadFile(traceFile)
	if err != nil {
		t.Fatalf("read trace@1 file: %v", err)
	}
	if !strings.Contains(string(tRaw), `"format":"sula-bio/trace@1"`) ||
		!strings.Contains(string(tRaw), `"liveness_only":true`) ||
		!strings.Contains(string(tRaw), `"provenance":"told:agent"`) ||
		strings.Contains(string(tRaw), strings.Join([]string{"ghp", "0123456789"}, "_")) {
		t.Fatalf("trace@1 breadcrumb invalid or unredacted: %s", string(tRaw))
	}
	// Read-only spool dir discards cleanly and increments DiscardedCount.
	roDir := filepath.Join(base, "ro-data")
	if runtime.GOOS == "windows" {
		// Windows NTFS ignores directory 0500 mode for child creation, but strictly enforces
		// FILE_ATTRIBUTE_READONLY (0400) on the target trace file when opened O_WRONLY|O_APPEND.
		roMCPDir := filepath.Join(roDir, "spool", "mcp")
		if err := os.MkdirAll(roMCPDir, 0o700); err != nil {
			t.Fatal(err)
		}
		roTraceFile := filepath.Join(roMCPDir, now.Format("2006-01-02")+".jsonl")
		if err := os.WriteFile(roTraceFile, nil, 0o400); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roTraceFile, 0o600) })
	} else {
		os.MkdirAll(roDir, 0o500)
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })
	}
	roTW := &TraceWriter{HostDataDir: roDir, UserHome: fakeHome, Now: func() time.Time { return now }}
	roTW.Emit("bio_world", eid, "ok", "ro test")
	if roTW.DiscardedCount() != 1 {
		t.Fatalf("expected DiscardedCount=1 on read-only media, got %d", roTW.DiscardedCount())
	}

	// 4. Non-daemon OS timer plans (darwin, linux, windows) — preview only, zero host installs!
	for _, tc := range []struct {
		osName string
		mech   string
		needle string
	}{
		{"darwin", "launchd", "<integer>3600</integer>"},
		{"linux", "systemd-user", "OnCalendar=hourly"},
		{"windows", "schtasks", "PT1H"},
	} {
		plan, err := BuildTimerPlan(tc.osName, "/usr/local/bin/sula-bio", fakeHome)
		if err != nil || plan.Mechanism != tc.mech || len(plan.Artifacts) == 0 {
			t.Fatalf("BuildTimerPlan(%s): plan=%+v err=%v", tc.osName, plan, err)
		}
		joined := ""
		for _, a := range plan.Artifacts {
			joined += a.Content
		}
		if !strings.Contains(joined, tc.needle) || !strings.Contains(joined, "harvest") || !strings.Contains(joined, "--due") {
			t.Fatalf("BuildTimerPlan(%s) missing expected timer content %q:\n%s", tc.osName, tc.needle, joined)
		}
	}
}

// TestPhase5ReattributePreservesSourceOnDestFailureAndRevokedLink verifies:
//   - When destination projection fails during Reattribute, the source projection
//     is preserved (never queued for purge) and Reattribute returns an error.
//   - When a .sula-bio-link is removed from an unredacted workspace path, a stale
//     spool path_proof does NOT continue attributing to the revoked entity (S0-2).
func TestPhase5ReattributePreservesSourceOnDestFailureAndRevokedLink(t *testing.T) {
	ctx := context.Background()
	base, err := os.MkdirTemp("", "p5re-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	fakeHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	os.MkdirAll(fakeHome, 0o700)
	os.MkdirAll(cfgDir, 0o700)
	os.MkdirAll(dataDir, 0o700)
	now := time.Date(2026, 12, 11, 20, 0, 0, 0, time.UTC)
	svc := &bio.Service{}

	dirA := filepath.Join(base, "proj-a")
	dirB := filepath.Join(base, "proj-b")
	eidA, ledgerA := initTestEntity(t, svc, dirA, "proj-a", "", true)
	_, ledgerB := initTestEntity(t, svc, dirB, "proj-b", "", true)

	// 1. Link workspace -> A, ingest turn so it lands in A + host spool.
	ws := filepath.Join(base, "ws")
	os.MkdirAll(ws, 0o700)
	if _, _, err := route.WriteWorkspaceLink(ws, ledgerA, fakeHome); err != nil {
		t.Fatal(err)
	}
	turn := TurnV1{
		Format: TurnV1Format, Client: "editor", ConversationID: "p5-reattr-1", TurnIndex: 1,
		Role: "user", TS: now.Format(time.RFC3339), Completeness: "complete",
		ContentParts: []ContentPart{{Type: "text", Text: "Destination failure must preserve source projection"}},
		CWD:          ws,
	}
	rawTurn, _ := json.Marshal(turn)
	rep, err := IngestStream(ctx, svc, strings.NewReader(string(rawTurn)+"\n"), HarvestOptions{
		UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir,
		ExtraLedgers: []string{ledgerA, ledgerB}, Now: func() time.Time { return now },
	})
	if err != nil || rep.TurnsAppended != 1 {
		t.Fatalf("initial ingest failed: rep=%+v err=%v", rep, err)
	}

	// 2. Re-link ws -> B, then sabotage B's locks directory (both shared & private) so
	// B still matches via .sula-bio-link while destination SessionAppend write fails!
	if _, _, err := route.WriteWorkspaceLink(ws, ledgerB, fakeHome); err != nil {
		t.Fatal(err)
	}
	sp, err := ResolveSpoolPaths(dataDir, fakeHome)
	if err != nil {
		t.Fatal(err)
	}
	cat := DiscoverEntities(DiscoverOptions{
		UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir,
		ExtraLedgers: []string{ledgerA, ledgerB},
	})
	locksBPath := filepath.Join(ledgerB, "locks")
	privLocksBPath := filepath.Join(ledgerB, "private", "locks")
	_ = os.RemoveAll(locksBPath)
	_ = os.RemoveAll(privLocksBPath)
	if err := os.WriteFile(locksBPath, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Dir(privLocksBPath), 0o700)
	if err := os.WriteFile(privLocksBPath, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if reRep, rErr := Reattribute(ctx, svc, sp, cat, now.Add(time.Minute), false); rErr == nil {
		t.Fatalf("expected Reattribute to fail when destination B write fails (locksBPath=%s, reRep=%+v)", locksBPath, reRep)
	}
	// Restore B and verify A's source turn was NOT purged!
	_ = os.Remove(locksBPath)
	_ = os.Remove(privLocksBPath)
	hA, err := store.OpenHomeWithOptions(ledgerA, store.OpenHomeOptions{ForWrite: false, UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	cfgA, _ := bio.OpenConfig(hA)
	sessA, err := bio.LoadAllSessions(hA, cfgA)
	hA.Close()
	if err != nil || len(sessA) != 1 || len(sessA[0].Turns) != 1 || sessA[0].Turns[0].Erased {
		t.Fatalf("reattribute VIOLATION: source A turn was purged despite destination B failure! sessA=%+v err=%v", sessA, err)
	}

	// 3. S0-2: Remove .sula-bio-link from unredacted workspace ws; stale proof must NOT re-attribute to A
	// EVEN WHEN an unrelated PathsTouched entry contains a [REDACTED:...] marker!
	_ = os.Remove(filepath.Join(ws, ".sula-bio-link"))
	cat2 := DiscoverEntities(DiscoverOptions{
		UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir,
		ExtraLedgers: []string{ledgerA, ledgerB},
	})
	turnWithRedactedTouched := turn
	turnWithRedactedTouched.PathsTouched = []string{"/tmp/[REDACTED:high-entropy]/unrelated.txt"}
	dec := cat2.ScoreTurnWithProof(turnWithRedactedTouched, &SpoolPathProof{LinkedEntityIDs: []string{eidA}})
	for _, m := range dec.Matched {
		if m.Entity.EntityID == eidA {
			t.Fatalf("S0-2 VIOLATION: revoked .sula-bio-link on unredacted workspace still attributed to %s via stale proof (redacted PathsTouched)!", eidA)
		}
	}

	// 4. Read-only destination entity: re-link ws -> B, mark B non-writable in catalog ->
	// Reattribute MUST preserve source A (zero durable destination receipts -> no source purge)!
	if _, _, err := route.WriteWorkspaceLink(ws, ledgerB, fakeHome); err != nil {
		t.Fatal(err)
	}
	catRO := DiscoverEntities(DiscoverOptions{
		UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir,
		ExtraLedgers: []string{ledgerA, ledgerB},
	})
	for i := range catRO.List {
		if catRO.List[i].LedgerPath == ledgerB {
			catRO.List[i].Writable = false
			catRO.ByID[catRO.List[i].EntityID] = catRO.List[i]
		}
	}
	roRep, roErr := Reattribute(ctx, svc, sp, catRO, now.Add(2*time.Minute), false)
	if roErr != nil {
		t.Fatalf("Reattribute with read-only dest returned unexpected error: %v", roErr)
	}
	if roRep.PurgedProjections != 0 || len(roRep.Warnings) == 0 {
		t.Fatalf("expected 0 purged projections + warning when destination B is read-only, got %+v", roRep)
	}
	hA2, err := store.OpenHomeWithOptions(ledgerA, store.OpenHomeOptions{ForWrite: false, UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	cfgA2, _ := bio.OpenConfig(hA2)
	sessA2, err := bio.LoadAllSessions(hA2, cfgA2)
	hA2.Close()
	if err != nil || len(sessA2) != 1 || len(sessA2[0].Turns) != 1 || sessA2[0].Turns[0].Erased {
		t.Fatalf("reattribute VIOLATION: source A was purged despite read-only destination B! sessA2=%+v err=%v", sessA2, err)
	}

	// 5. Phase 7 tail check: ErrErased destination entity B (with tombstoned turn) ->
	// Reattribute MUST NOT purge source A without durable target receipts and MUST NOT resurrect B!
	catB := DiscoverEntities(DiscoverOptions{
		UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir,
		ExtraLedgers: []string{ledgerA, ledgerB},
	})
	hB, err := store.OpenHomeWithOptions(ledgerB, store.OpenHomeOptions{ForWrite: true, UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	cfgB, _ := bio.OpenConfig(hB)
	origTurnA := sessA2[0].Turns[0]
	idemKeyB := fmt.Sprintf("attrib1:%s:%s:%d", sanitizeKeySegment(turn.Client), sanitizeKeySegment(origTurnA.SessionID), turn.TurnIndex)
	appB, err := svc.SessionAppend(ctx, hB, cfgB.EntityID, bio.SessionAppendInput{
		SessionID:      origTurnA.SessionID,
		Role:           origTurnA.Role,
		Content:        origTurnA.Content,
		Provenance:     "told:agent",
		IdempotencyKey: idemKeyB,
	})
	if err != nil {
		hB.Close()
		t.Fatal(err)
	}
	if _, err := svc.Purge(ctx, hB, cfgB.EntityID, bio.PurgeInput{
		TurnIDs:        []string{appB.TurnID},
		ReasonClass:    "secret_leak",
		By:             "actor:local",
		SkipSpoolScrub: true,
	}); err != nil {
		hB.Close()
		t.Fatal(err)
	}
	hB.Close()
	// Run Reattribute targeting B (whose matching turn is now erased -> ErrErased!).
	// Explicitly verify wrapped ErrErased error from attrib.go:1021-1045, zero purges,
	// intact source A, and non-resurrection of erased destination B!
	erRep, erErr := Reattribute(ctx, svc, sp, catB, now.Add(3*time.Minute), false)
	if erErr == nil {
		t.Fatalf("reattribute expected wrapped ErrErased error when destination B is erased, got nil (rep=%+v)", erRep)
	}
	var beErased *bio.Error
	if !errors.As(erErr, &beErased) || beErased.Code != bio.ErrErased {
		t.Fatalf("reattribute expected wrapped *bio.Error{Code:%s}, got %v", bio.ErrErased, erErr)
	}
	if erRep.PurgedProjections != 0 {
		t.Fatalf("reattribute VIOLATION: purged %d source projections despite ErrErased destination", erRep.PurgedProjections)
	}
	hA3, err := store.OpenHomeWithOptions(ledgerA, store.OpenHomeOptions{ForWrite: false, UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	cfgA3, _ := bio.OpenConfig(hA3)
	sessA3, err := bio.LoadAllSessions(hA3, cfgA3)
	hA3.Close()
	if err != nil || len(sessA3) != 1 || len(sessA3[0].Turns) != 1 || sessA3[0].Turns[0].Erased {
		t.Fatalf("reattribute VIOLATION: source A was purged when destination B returned ErrErased! sessA3=%+v err=%v", sessA3, err)
	}
	hB2, err := store.OpenHomeWithOptions(ledgerB, store.OpenHomeOptions{ForWrite: false, UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	cfgB2, _ := bio.OpenConfig(hB2)
	sessB2, err := bio.LoadAllSessions(hB2, cfgB2)
	hB2.Close()
	if err != nil || len(sessB2) != 1 || len(sessB2[0].Turns) != 1 || !sessB2[0].Turns[0].Erased {
		t.Fatalf("reattribute VIOLATION: erased destination B was resurrected! sessB2=%+v err=%v", sessB2, err)
	}

	// 6. Phase 2 spool-only ErrErased path (attrib.go:1175-1200): when only the spool
	// holds the record targeting erased B (source A has no active session projection for it),
	// Reattribute MUST emit a warning, preserve obsolete projections, and purge 0 turns!
	spOnly, err := ResolveSpoolPaths(filepath.Join(base, "data-spool-only"), fakeHome)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveSpoolRecord(spOnly, SpoolRecord{
		SpoolRef:          "333333333333333333333333333333cc",
		Turn:              turn,
		Status:            SpoolStatusProjected,
		ProjectedEntities: map[string]string{"e-obsolete-source": "sk-dummy-old-turn"},
	}); err != nil {
		t.Fatal(err)
	}
	catOnlyB := DiscoverEntities(DiscoverOptions{
		UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: filepath.Join(base, "data-spool-only"),
		ExtraLedgers: []string{ledgerB},
	})
	spOnlyRep, spOnlyErr := Reattribute(ctx, svc, spOnly, catOnlyB, now.Add(4*time.Minute), false)
	if spOnlyErr != nil {
		t.Fatalf("spool-only ErrErased Reattribute returned unexpected error: %v", spOnlyErr)
	}
	if spOnlyRep.PurgedProjections != 0 || len(spOnlyRep.Warnings) == 0 {
		t.Fatalf("expected 0 purged projections + warning on spool-only ErrErased target, got %+v", spOnlyRep)
	}
	spRecsAfter, err := ListSpoolRecords(spOnly)
	if err != nil || len(spRecsAfter) != 1 || spRecsAfter[0].ProjectedEntities["e-obsolete-source"] != "sk-dummy-old-turn" {
		t.Fatalf("spool-only ErrErased VIOLATION: obsolete projection mapping was dropped! recs=%+v err=%v", spRecsAfter, err)
	}
}

// TestPhase9S0AReattributeRefusesLegacyPurgeMarker proves that when a source
// entity holds a standalone legacy v1 (or v0) CachePath/purge_in_progress.json
// targeting an active turn T + matching spool record, capture.Reattribute fails
// closed with wrapped bio.ErrPurgeIncomplete without projecting to destination,
// without clearing the legacy marker, and without bypassing spool scrub; after
// a normal Purge(SkipSpoolScrub=false) scrubs T + spool, all markers clear.
func TestPhase9S0AReattributeRefusesLegacyPurgeMarker(t *testing.T) {
	ctx := context.Background()
	for _, ver := range []int{0, 1} {
		t.Run(fmt.Sprintf("v%d", ver), func(t *testing.T) {
			base, err := os.MkdirTemp("", "p9re-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(base) })
			svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
			fakeHome := filepath.Join(base, "home")
			cfgDir := filepath.Join(base, "cfg")
			dataDir := filepath.Join(base, "data")
			os.MkdirAll(fakeHome, 0o700)
			os.MkdirAll(cfgDir, 0o700)
			os.MkdirAll(dataDir, 0o700)
			t.Setenv("HOME", fakeHome)
			t.Setenv("USERPROFILE", fakeHome)
			t.Setenv("SULA_BIO_CONFIG", cfgDir)
			t.Setenv("SULA_BIO_DATA", dataDir)

			dirA := filepath.Join(base, "proj-a")
			dirB := filepath.Join(base, "proj-b")
			eidA, ledgerA := initTestEntity(t, svc, dirA, "p9-reattrib-a", "", true)
			_, ledgerB := initTestEntity(t, svc, dirB, "p9-reattrib-b", "", true)

			ws := filepath.Join(base, "ws")
			if err := os.MkdirAll(ws, 0o700); err != nil {
				t.Fatal(err)
			}
			if _, _, err := route.WriteWorkspaceLink(ws, ledgerA, fakeHome); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC)
			turn := TurnV1{
				Format:         TurnV1Format,
				Client:         "claude",
				ConversationID: "conv-p9-s0a",
				TurnIndex:      1,
				Role:           "user",
				TS:             now.Format(time.RFC3339),
				Completeness:   "complete",
				ContentParts:   []ContentPart{{Type: "text", Text: "P9_REATTRIB_SECRET_SENTINEL moving from A to B"}},
				CWD:            ws,
			}
			rawTurn, _ := json.Marshal(turn)
			ingRep, err := IngestStream(ctx, svc, strings.NewReader(string(rawTurn)+"\n"), HarvestOptions{
				UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir,
				ExtraLedgers: []string{ledgerA, ledgerB}, Now: func() time.Time { return now },
			})
			if err != nil || ingRep.TurnsAppended != 1 {
				t.Fatalf("IngestStream into A failed: rep=%+v err=%v", ingRep, err)
			}
			sp, err := ResolveSpoolPaths(dataDir, fakeHome)
			if err != nil {
				t.Fatal(err)
			}
			// Find projected turn ID in A and verify spool record exists.
			hA, err := store.OpenHomeWithOptions(ledgerA, store.OpenHomeOptions{
				ForWrite: true, UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer hA.Close()
			cfgA, err := bio.OpenConfig(hA)
			if err != nil {
				t.Fatal(err)
			}
			sessA, err := bio.LoadAllSessions(hA, cfgA)
			if err != nil || len(sessA) != 1 || len(sessA[0].Turns) != 1 {
				t.Fatalf("expected 1 turn in A, got %+v err=%v", sessA, err)
			}
			turnID := sessA[0].Turns[0].TurnID
			// Plant standalone legacy v0 or v1 CachePath/purge_in_progress.json targeting turnID on A.
			if err := os.MkdirAll(hA.CachePath(), 0o700); err != nil {
				t.Fatal(err)
			}
			legacyPath := filepath.Join(hA.CachePath(), "purge_in_progress.json")
			var legacyJSON []byte
			if ver == 0 {
				legacyJSON = []byte(fmt.Sprintf(`{"entity_id":%q,"turns":[%q]}`, eidA, turnID))
			} else {
				legacyJSON = []byte(fmt.Sprintf(`{"version":1,"entity_id":%q,"turns":[%q]}`, eidA, turnID))
			}
			if err := os.WriteFile(legacyPath, legacyJSON, 0o600); err != nil {
				t.Fatal(err)
			}
			// Re-link ws -> B so Reattribute wants to move turnID from A -> B!
			if _, _, err := route.WriteWorkspaceLink(ws, ledgerB, fakeHome); err != nil {
				t.Fatal(err)
			}
			cat2 := DiscoverEntities(DiscoverOptions{
				UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir,
				ExtraLedgers: []string{ledgerA, ledgerB},
			})
			rep, rErr := Reattribute(ctx, svc, sp, cat2, now.Add(time.Minute), false)
			var be *bio.Error
			if rErr == nil || !errors.As(rErr, &be) || be.Code != bio.ErrPurgeIncomplete {
				t.Fatalf("S0-A VIOLATION (v%d): Reattribute did not fail closed with ErrPurgeIncomplete on legacy source marker! rep=%+v err=%v", ver, rep, rErr)
			}
			if rep.ProjectedTurns != 0 || rep.PurgedProjections != 0 {
				t.Fatalf("S0-A VIOLATION (v%d): Reattribute mutated destination or purged projections despite pending legacy marker! rep=%+v", ver, rep)
			}
			if _, stErr := os.Stat(legacyPath); stErr != nil {
				t.Fatalf("S0-A VIOLATION (v%d): legacy marker was removed by Reattribute! stat err=%v", ver, stErr)
			}
			// Verify destination B has 0 sessions and spool still contains the record.
			hB, err := store.OpenHomeWithOptions(ledgerB, store.OpenHomeOptions{
				ForWrite: false, UserHome: fakeHome, HostConfigDir: cfgDir, HostDataDir: dataDir,
			})
			if err != nil {
				t.Fatal(err)
			}
			cfgB, _ := bio.OpenConfig(hB)
			sessB, _ := bio.LoadAllSessions(hB, cfgB)
			hB.Close()
			if len(sessB) != 0 {
				t.Fatalf("S0-A VIOLATION (v%d): Reattribute projected turn to B despite pending legacy purge on A! sessB=%+v", ver, sessB)
			}
			spRecs, err := ListSpoolRecords(sp)
			if err != nil || len(spRecs) != 1 {
				t.Fatalf("expected spool record preserved before normal purge, got %d err=%v", len(spRecs), err)
			}
			// Now run normal same-target Purge(SkipSpoolScrub=false) on A -> scrubs T + spool and clears marker!
			if _, pErr := svc.Purge(ctx, hA, eidA, bio.PurgeInput{
				TurnIDs: []string{turnID}, ReasonClass: "secret_leak", By: "actor:local",
				SpoolDir: sp.Root, SkipSpoolScrub: false,
			}); pErr != nil {
				t.Fatalf("normal retry Purge(SkipSpoolScrub=false) on A failed: %v", pErr)
			}
			if _, stErr := os.Stat(legacyPath); !errors.Is(stErr, os.ErrNotExist) {
				t.Fatalf("expected legacy marker cleared after normal Purge, stat err=%v", stErr)
			}
			spRecsAfter, err := ListSpoolRecords(sp)
			if err != nil || len(spRecsAfter) != 0 {
				t.Fatalf("expected spool record scrubbed by normal Purge, got %d err=%v", len(spRecsAfter), err)
			}
		})
	}
}
