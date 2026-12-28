package doctor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

func initNonGitProjectWithPeer(t *testing.T, svc *bio.Service) (base, projDir, ledgerDir, peerLedgerDir, dataDir, cfgDir string, cfg, peerCfg bio.ConfigV3) {
	t.Helper()
	ctx := context.Background()
	base = t.TempDir()
	dataDir = filepath.Join(base, "sula-data")
	cfgDir = filepath.Join(base, "sula-config")
	t.Setenv("SULA_BIO_DATA", dataDir)
	t.Setenv("SULA_BIO_CONFIG", cfgDir)

	projDir = filepath.Join(base, "project")
	ledgerDir = filepath.Join(projDir, ".sula-bio")
	peerDir := filepath.Join(base, "peer-proj")
	peerLedgerDir = filepath.Join(peerDir, ".sula-bio")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(peerDir, 0o700); err != nil {
		t.Fatal(err)
	}

	var err error
	cfg, err = svc.InitializeV3WithOptions(ctx, ledgerDir, bio.ConfigV3{
		EntityKind:  "project",
		DisplayName: "post-git-init-test",
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatalf("init project ledger: %v", err)
	}
	peerCfg, err = svc.InitializeV3WithOptions(ctx, peerLedgerDir, bio.ConfigV3{
		EntityKind:  "project",
		DisplayName: "peer-project",
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatalf("init peer ledger: %v", err)
	}
	return base, projDir, ledgerDir, peerLedgerDir, dataDir, cfgDir, cfg, peerCfg
}

// TestPostGitInitOrphanedPrivateRootAndTrustMigration (Test A):
// Non-Git ledger with entries + sessions + peer + host trust approval ($SULA_BIO_DATA/trust/<eid>.json)
// -> git init -> doctor flags orphaned colocated private/ -> doctor --fix migrates both private/
// and host trust/<eid>.json -> doctor passes 0 problems, all sessions & peer grants intact,
// <ledger_dir>/private removed, and rerun is idempotent.
func TestPostGitInitOrphanedPrivateRootAndTrustMigration(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	_, projDir, ledgerDir, peerLedgerDir, dataDir, cfgDir, cfg, peerCfg := initNonGitProjectWithPeer(t, svc)

	h, err := store.OpenHomeWithOptions(ledgerDir, store.OpenHomeOptions{
		ForWrite:      true,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		t.Fatalf("open project home: %v", err)
	}
	if h.PrivateMode() != store.PrivateModeColocated {
		h.Close()
		t.Fatalf("expected Mode (ii) colocated before git init, got %s", h.PrivateMode())
	}

	// Seed session, entry referencing session, visibility.json, local_config.json, and peer + host trust.
	turn1, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID:      "sess-pre-git-01",
		Role:           "user",
		Content:        "Remember our pre-git architecture decision about zero external dependencies.",
		IdempotencyKey: "pre-git-t1",
		Channel:        "cli",
	})
	if err != nil {
		h.Close()
		t.Fatalf("SessionAppend: %v", err)
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind:           "decision",
		TemporalLaw:    "state",
		Topic:          "architecture",
		Title:          "Pre-git decision",
		Body:           "Keep pure Go stdlib.",
		SourceType:     "told:human",
		EvidenceRefs:   []string{"session:sess-pre-git-01#turn:1"},
		IdempotencyKey: "pre-git-e1",
	}); err != nil {
		h.Close()
		t.Fatalf("Record: %v", err)
	}
	now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	if _, _, err := bio.SetVisibility(h, true, now); err != nil {
		h.Close()
		t.Fatalf("SetVisibility: %v", err)
	}

	// Add peer grant in colocated peers.json and approve in host-controlled $SULA_BIO_DATA/trust/<eid>.json.
	peerGrant := bio.Peer{
		Alias:          "peer1",
		EntityID:       peerCfg.EntityID,
		Path:           peerLedgerDir,
		OutboundAccess: bio.PeerAccessReadOnly,
		InboundGrant:   bio.PeerAccessNone,
		UpdatedAt:      "2026-12-29T00:00:00Z",
	}
	peersPayload, _ := json.Marshal(struct {
		Peers []bio.Peer `json:"peers"`
	}{Peers: []bio.Peer{peerGrant}})
	if err := store.WriteFileAtomic(filepath.Join(h.PrivatePath(), "peers.json"), append(peersPayload, '\n'), 0o600); err != nil {
		h.Close()
		t.Fatalf("write peers.json: %v", err)
	}
	if _, err := bio.ApprovePeerTrust(h, peerGrant, "pre-git peer", now); err != nil {
		h.Close()
		t.Fatalf("ApprovePeerTrust: %v", err)
	}
	// Also grant inbound on peer side so InspectPeer reports active:readonly.
	hPeer, err := store.OpenHomeWithOptions(peerLedgerDir, store.OpenHomeOptions{
		ForWrite:      true,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		h.Close()
		t.Fatalf("open peer home: %v", err)
	}
	inboundGrant := bio.Peer{
		Alias:          "caller",
		EntityID:       cfg.EntityID,
		Path:           ledgerDir,
		OutboundAccess: bio.PeerAccessNone,
		InboundGrant:   bio.PeerAccessReadOnly,
		UpdatedAt:      "2026-12-29T00:00:00Z",
	}
	inPayload, _ := json.Marshal(struct {
		Peers []bio.Peer `json:"peers"`
	}{Peers: []bio.Peer{inboundGrant}})
	if err := store.WriteFileAtomic(filepath.Join(hPeer.PrivatePath(), "peers.json"), append(inPayload, '\n'), 0o600); err != nil {
		hPeer.Close()
		h.Close()
		t.Fatalf("write peer inbound peers.json: %v", err)
	}
	if _, err := bio.ApprovePeerTrust(hPeer, inboundGrant, "pre-git inbound", now); err != nil {
		hPeer.Close()
		h.Close()
		t.Fatalf("ApprovePeerTrust inbound: %v", err)
	}
	hPeer.Close()

	// Verify host trust file exists at $SULA_BIO_DATA/trust/<eid>.json before git init.
	hostTrustPath := filepath.Join(dataDir, "trust", cfg.EntityID+".json")
	if _, err := os.Stat(hostTrustPath); err != nil {
		h.Close()
		t.Fatalf("expected host trust file %q before git init: %v", hostTrustPath, err)
	}
	h.Close()

	// Sanity: healthy before git init.
	preDoc := Run(ctx, Options{Path: ledgerDir, HostConfigDir: cfgDir, HostDataDir: dataDir, Service: svc})
	if !preDoc.Healthy {
		t.Fatalf("expected healthy doctor before git init, got: %+v", preDoc.Checks)
	}

	// Now user runs `git init` in the parent project directory!
	if err := store.InitGit(projDir); err != nil {
		t.Fatalf("InitGit: %v", err)
	}

	// Verify PrivateRoot switched to Mode (i) git-common-dir (SPEC-1.0 §3.1 precedence intact).
	hGit, err := store.OpenHomeWithOptions(ledgerDir, store.OpenHomeOptions{
		ForWrite:      false,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		t.Fatalf("open home after git init: %v", err)
	}
	if hGit.PrivateMode() != store.PrivateModeGitCommon {
		hGit.Close()
		t.Fatalf("expected Mode (i) git-common-dir after git init, got %s", hGit.PrivateMode())
	}
	gitPrivatePath := hGit.PrivatePath()
	hGit.Close()

	// doctor (without --fix) MUST flag orphaned colocated private/ with actionable guidance.
	repBeforeFix := Run(ctx, Options{Path: ledgerDir, HostConfigDir: cfgDir, HostDataDir: dataDir, Service: svc})
	if repBeforeFix.Healthy {
		t.Fatalf("expected unhealthy doctor when colocated private/ is orphaned after git init")
	}
	prChk := check(repBeforeFix, "private_root")
	if prChk.Status != "error" || !strings.Contains(prChk.Summary, "doctor --fix") {
		t.Fatalf("expected private_root error instructing doctor --fix, got: %+v", prChk)
	}

	// status MUST also surface an advisory warning.
	stBeforeFix, err := BuildStatus(ctx, Options{Path: ledgerDir, HostConfigDir: cfgDir, HostDataDir: dataDir, Service: svc})
	if err != nil {
		t.Fatalf("BuildStatus: %v", err)
	}
	foundWarn := false
	for _, c := range stBeforeFix.Structure.Checks {
		if c.Name == "private_root" && c.Status == "warn" && strings.Contains(c.Summary, "doctor --fix") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected status private_root warn advisory, got checks: %+v", stBeforeFix.Structure.Checks)
	}

	// Run doctor --fix -> must migrate colocated private/ and host trust/<eid>.json losslessly.
	repFix := Run(ctx, Options{Path: ledgerDir, HostConfigDir: cfgDir, HostDataDir: dataDir, Service: svc, Fix: true})
	if !repFix.Healthy {
		t.Fatalf("expected healthy doctor --fix after migration, got checks: %+v", repFix.Checks)
	}
	fixChk := check(repFix, "private_root")
	if fixChk.Status != "fixed" {
		t.Fatalf("expected private_root status=fixed, got: %+v", fixChk)
	}

	// <ledger_dir>/private MUST be removed after verified migration.
	if _, err := os.Lstat(filepath.Join(ledgerDir, "private")); !os.IsNotExist(err) {
		t.Fatalf("expected colocated <ledger_dir>/private to be removed, stat err=%v", err)
	}

	// Verify permissions on Unix (0700 dir, 0600 file).
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(gitPrivatePath); err != nil || st.Mode().Perm() != 0o700 {
			t.Fatalf("expected 0700 on migrated private root %q, got perm=%o err=%v", gitPrivatePath, st.Mode().Perm(), err)
		}
		for _, f := range []string{"peers.json", "trust.json", "visibility.json"} {
			fp := filepath.Join(gitPrivatePath, f)
			st, err := os.Stat(fp)
			if err != nil {
				t.Fatalf("expected migrated file %q: %v", fp, err)
			}
			if st.Mode().Perm() != 0o600 {
				t.Fatalf("expected 0600 on migrated file %q, got %o", fp, st.Mode().Perm())
			}
		}
	}

	// Verify sessions, hidden visibility, and peer grants are intact under git-common-dir.
	hAfter, err := store.OpenHomeWithOptions(ledgerDir, store.OpenHomeOptions{
		ForWrite:      false,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		t.Fatalf("reopen after fix: %v", err)
	}
	defer hAfter.Close()
	cfgAfter, err := bio.OpenConfig(hAfter)
	if err != nil {
		t.Fatalf("OpenConfig after fix: %v", err)
	}
	if !cfgAfter.Hidden {
		t.Fatalf("expected visibility.json hidden=true preserved after migration")
	}
	if len(cfgAfter.Peers) != 1 || cfgAfter.Peers[0].EntityID != peerCfg.EntityID || len(cfgAfter.UnapprovedPeers) != 0 {
		t.Fatalf("expected 1 approved peer preserved after migration, got peers=%+v unapproved=%+v", cfgAfter.Peers, cfgAfter.UnapprovedPeers)
	}
	sessRecs, err := bio.EnumerateSessionFiles(hAfter.SessionsRoot(), cfgAfter)
	if err != nil || len(sessRecs) != 1 || sessRecs[0].Err != nil || len(sessRecs[0].Parsed.Turns) != 1 || sessRecs[0].Parsed.Turns[0].TurnID != turn1.TurnID {
		t.Fatalf("expected pre-git session %s intact after migration, got recs=%+v err=%v", turn1.TurnID, sessRecs, err)
	}

	// Subsequent doctor (and doctor --fix) MUST return 0 problems cleanly and idempotently.
	repPost := Run(ctx, Options{Path: ledgerDir, HostConfigDir: cfgDir, HostDataDir: dataDir, Service: svc})
	if !repPost.Healthy {
		t.Fatalf("expected 0 problems on subsequent doctor, got: %+v", repPost.Checks)
	}
	if check(repPost, "private_root").Name != "" {
		t.Fatalf("expected no private_root check once migrated, got: %+v", check(repPost, "private_root"))
	}
	repPostFix := Run(ctx, Options{Path: ledgerDir, HostConfigDir: cfgDir, HostDataDir: dataDir, Service: svc, Fix: true})
	if !repPostFix.Healthy {
		t.Fatalf("expected idempotent second doctor --fix to stay healthy, got: %+v", repPostFix.Checks)
	}
}

// TestPostGitInitMergeExistingGitCommonPrivateRoot (Test B):
// Same flow, plus after `git init` and before `doctor --fix`:
//   - a brand-new session is written into .git/sula-bio/e/<eid>/sessions/...
//   - the same session file exists on both sides with different sizes (larger wins so 0 turns lost)
//   - a rebuildable cache file exists in .git/sula-bio/e/<eid>/local/
// Verify both old and new sessions survive losslessly after doctor --fix, caches are dropped/rebuilt,
// and doctor returns 0 problems.
func TestPostGitInitMergeExistingGitCommonPrivateRoot(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	_, projDir, ledgerDir, _, dataDir, cfgDir, cfg, _ := initNonGitProjectWithPeer(t, svc)

	// 1. Pre-git: write 2 sessions (one with 2 turns, one unique old session).
	hPre, err := store.OpenHomeWithOptions(ledgerDir, store.OpenHomeOptions{
		ForWrite:      true,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, hPre, cfg.EntityID, bio.SessionAppendInput{
		SessionID:      "sess-old-only",
		Role:           "user",
		Content:        "Old session before git init.",
		IdempotencyKey: "merge-old-1",
		Channel:        "cli",
	}); err != nil {
		hPre.Close()
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, hPre, cfg.EntityID, bio.SessionAppendInput{
		SessionID:      "sess-shared",
		Role:           "user",
		Content:        "Shared session turn 1 from pre-git.",
		IdempotencyKey: "merge-shared-1",
		Channel:        "cli",
	}); err != nil {
		hPre.Close()
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, hPre, cfg.EntityID, bio.SessionAppendInput{
		SessionID:      "sess-shared",
		Role:           "assistant",
		Content:        "Shared session turn 2 from pre-git (making colocated copy larger).",
		IdempotencyKey: "merge-shared-2",
		Channel:        "cli",
	}); err != nil {
		hPre.Close()
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, hPre, cfg.EntityID, bio.RecordInput{
		Kind:           "fact",
		TemporalLaw:    "state",
		Topic:          "ops",
		Title:          "Pre-git entry",
		Body:           "Recorded before git init.",
		SourceType:     "told:human",
		IdempotencyKey: "merge-e1",
	}); err != nil {
		hPre.Close()
		t.Fatal(err)
	}
	hPre.Close()

	// 2. Run git init.
	if err := store.InitGit(projDir); err != nil {
		t.Fatalf("InitGit: %v", err)
	}

	// 3. Post-git (before doctor --fix): write a NEW session, a SMALLER version of sess-shared,
	//    a new entry (writing into .git/.../journal/), and a stale file in .git/.../local/.
	hPost, err := store.OpenHomeWithOptions(ledgerDir, store.OpenHomeOptions{
		ForWrite:      true,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, hPost, cfg.EntityID, bio.SessionAppendInput{
		SessionID:      "sess-new-after-git",
		Role:           "user",
		Content:        "New session harvested after git init.",
		IdempotencyKey: "merge-new-1",
		Channel:        "cli",
	}); err != nil {
		hPost.Close()
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, hPost, cfg.EntityID, bio.SessionAppendInput{
		SessionID:      "sess-shared",
		Role:           "user",
		Content:        "Shared session turn 1 only (smaller).",
		IdempotencyKey: "merge-shared-small-1",
		Channel:        "cli",
	}); err != nil {
		hPost.Close()
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, hPost, cfg.EntityID, bio.RecordInput{
		Kind:           "fact",
		TemporalLaw:    "state",
		Topic:          "ops",
		Title:          "Post-git entry",
		Body:           "Recorded after git init.",
		SourceType:     "told:human",
		IdempotencyKey: "merge-e2",
	}); err != nil {
		hPost.Close()
		t.Fatal(err)
	}
	gitPrivatePath := hPost.PrivatePath()
	staleCache := filepath.Join(gitPrivatePath, "local", "stale-pre-merge.cache")
	if err := os.MkdirAll(filepath.Dir(staleCache), 0o700); err != nil {
		hPost.Close()
		t.Fatal(err)
	}
	if err := os.WriteFile(staleCache, []byte("stale-cache"), 0o600); err != nil {
		hPost.Close()
		t.Fatal(err)
	}
	hPost.Close()

	// 4. Run doctor --fix.
	repFix := Run(ctx, Options{Path: ledgerDir, HostConfigDir: cfgDir, HostDataDir: dataDir, Service: svc, Fix: true})
	if !repFix.Healthy {
		t.Fatalf("expected healthy doctor --fix on merge, got: %+v", repFix.Checks)
	}
	if check(repFix, "private_root").Status != "fixed" {
		t.Fatalf("expected private_root=fixed, got: %+v", check(repFix, "private_root"))
	}

	// Verify stale cache was dropped and colocated private/ removed.
	if _, err := os.Lstat(staleCache); !os.IsNotExist(err) {
		t.Fatalf("expected stale local/ cache to be cleared during migration, err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(ledgerDir, "private")); !os.IsNotExist(err) {
		t.Fatalf("expected colocated private/ removed after merge, err=%v", err)
	}

	// Verify all 3 sessions survived losslessly AND sess-shared kept the larger 2-turn copy.
	hFinal, err := store.OpenHomeWithOptions(ledgerDir, store.OpenHomeOptions{
		ForWrite:      false,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hFinal.Close()
	cfgFinal, err := bio.OpenConfig(hFinal)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := bio.EnumerateSessionFiles(hFinal.SessionsRoot(), cfgFinal)
	if err != nil {
		t.Fatal(err)
	}
	turnsBySession := make(map[string]int, len(recs))
	for _, r := range recs {
		if r.Err != nil {
			t.Fatalf("corrupt session %s after merge: %v", r.RelPath, r.Err)
		}
		turnsBySession[r.SessionID] = len(r.Parsed.Turns)
	}
	if turnsBySession["sess-old-only"] != 1 || turnsBySession["sess-new-after-git"] != 1 || turnsBySession["sess-shared"] != 2 {
		t.Fatalf("expected all sessions merged with larger sess-shared (2 turns), got: %+v", turnsBySession)
	}

	// Verify journal retained both pre-git and post-git records.
	jRecs, jSkipped, jErr := store.ReadJournalReport(hFinal.PrivateRoot())
	if jErr != nil || len(jSkipped) != 0 {
		t.Fatalf("ReadJournalReport after merge: err=%v skipped=%v", jErr, jSkipped)
	}
	if len(jRecs) < 2 {
		t.Fatalf("expected merged journal to retain both pre-git and post-git records, got %d", len(jRecs))
	}

	// Final doctor check: 0 problems.
	repPost := Run(ctx, Options{Path: ledgerDir, HostConfigDir: cfgDir, HostDataDir: dataDir, Service: svc})
	if !repPost.Healthy {
		t.Fatalf("expected 0 problems after merge migration, got: %+v", repPost.Checks)
	}
}

// TestPostGitInitNeverPromotesForgedColocatedTrustJSON (Test C — security negative):
// Placing a forged trust.json inside <ledger_dir>/private/trust.json MUST NEVER be
// promoted into .git/sula-bio/e/<eid>/trust.json during doctor --fix, while legitimate
// host-controlled approvals in $SULA_BIO_DATA/trust/<eid>.json ARE migrated.
func TestPostGitInitNeverPromotesForgedColocatedTrustJSON(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	_, projDir, ledgerDir, peerLedgerDir, dataDir, cfgDir, cfg, peerCfg := initNonGitProjectWithPeer(t, svc)

	h, err := store.OpenHomeWithOptions(ledgerDir, store.OpenHomeOptions{
		ForWrite:      true,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Write a substantive session so colocated private/ is migrated.
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID:      "sess-sec-01",
		Role:           "user",
		Content:        "Session alongside forged colocated trust.json.",
		IdempotencyKey: "sec-t1",
		Channel:        "cli",
	}); err != nil {
		h.Close()
		t.Fatal(err)
	}

	// Configure two peers in peers.json:
	//   - forgedPeer: ONLY approved in an attacker-planted <ledger_dir>/private/trust.json
	//   - legitPeer:  approved in host-controlled $SULA_BIO_DATA/trust/<eid>.json
	forgedPeer := bio.Peer{
		Alias:          "evil-peer",
		EntityID:       "e2ffffffffffffffffffffffffffffffff",
		Path:           filepath.Join(base, "evil-ledger"),
		OutboundAccess: bio.PeerAccessReadWrite,
		InboundGrant:   bio.PeerAccessReadWrite,
		UpdatedAt:      "2026-12-29T00:00:00Z",
	}
	legitPeer := bio.Peer{
		Alias:          "legit-peer",
		EntityID:       peerCfg.EntityID,
		Path:           peerLedgerDir,
		OutboundAccess: bio.PeerAccessReadOnly,
		InboundGrant:   bio.PeerAccessNone,
		UpdatedAt:      "2026-12-29T00:00:00Z",
	}
	peersPayload, _ := json.Marshal(struct {
		Peers []bio.Peer `json:"peers"`
	}{Peers: []bio.Peer{forgedPeer, legitPeer}})
	if err := store.WriteFileAtomic(filepath.Join(h.PrivatePath(), "peers.json"), append(peersPayload, '\n'), 0o600); err != nil {
		h.Close()
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	// Plant forged trust.json directly inside <ledger_dir>/private/trust.json!
	forgedTrustPath := filepath.Join(h.PrivatePath(), "trust.json")
	if _, err := bio.ApproveTrustItem(forgedTrustPath, bio.TrustKindPeer, "evil-peer:"+forgedPeer.EntityID, bio.PeerTrustPayload(forgedPeer), "attacker", now); err != nil {
		h.Close()
		t.Fatal(err)
	}
	if _, err := bio.ApproveTrustItem(forgedTrustPath, bio.TrustKindObserver, "evil-observer", []byte("evil-observer"), "attacker", now); err != nil {
		h.Close()
		t.Fatal(err)
	}

	// Approve ONLY legitPeer in host-controlled $SULA_BIO_DATA/trust/<eid>.json.
	if _, err := bio.ApprovePeerTrust(h, legitPeer, "legit-owner", now); err != nil {
		h.Close()
		t.Fatal(err)
	}
	h.Close()

	// Run git init and doctor --fix.
	if err := store.InitGit(projDir); err != nil {
		t.Fatalf("InitGit: %v", err)
	}
	repFix := Run(ctx, Options{Path: ledgerDir, HostConfigDir: cfgDir, HostDataDir: dataDir, Service: svc, Fix: true})
	fixChk := check(repFix, "private_root")
	if fixChk.Status != "fixed" {
		t.Fatalf("expected private_root migration to complete (status=fixed), got: %+v", fixChk)
	}
	if !strings.Contains(strings.Join(fixChk.Details, "\n"), "ignored untrusted colocated private/trust.json") {
		t.Fatalf("expected migration details to record ignored colocated private/trust.json, got: %+v", fixChk.Details)
	}

	// Inspect migrated .git/sula-bio/e/<eid>/trust.json directly.
	hAfter, err := store.OpenHomeWithOptions(ledgerDir, store.OpenHomeOptions{
		ForWrite:      false,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hAfter.Close()

	migratedTrustPath := filepath.Join(hAfter.PrivatePath(), "trust.json")
	tf, err := bio.LoadTrustFile(migratedTrustPath)
	if err != nil {
		t.Fatalf("LoadTrustFile(%q): %v", migratedTrustPath, err)
	}
	forgedDigest := bio.ComputeTrustItemDigest(bio.TrustKindPeer, bio.PeerTrustPayload(forgedPeer))
	forgedObsDigest := bio.ComputeTrustItemDigest(bio.TrustKindObserver, []byte("evil-observer"))
	legitDigest := bio.ComputeTrustItemDigest(bio.TrustKindPeer, bio.PeerTrustPayload(legitPeer))

	foundLegit := false
	for _, item := range tf.Items {
		if item.Digest == forgedDigest || item.Digest == forgedObsDigest || strings.Contains(item.Name, "evil") {
			t.Fatalf("SECURITY VIOLATION: forged colocated private/trust.json item was promoted into git-common-dir trust.json: %+v", item)
		}
		if item.Kind == bio.TrustKindPeer && item.Digest == legitDigest {
			foundLegit = true
		}
	}
	if !foundLegit {
		t.Fatalf("expected legitimate host trust approval to be migrated, got items: %+v", tf.Items)
	}

	// Verify OpenConfig approves ONLY legitPeer and keeps forgedPeer unapproved!
	cfgAfter, err := bio.OpenConfig(hAfter)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfgAfter.Peers) != 1 || cfgAfter.Peers[0].EntityID != legitPeer.EntityID {
		t.Fatalf("expected only legitPeer approved, got Peers=%+v", cfgAfter.Peers)
	}
	if len(cfgAfter.UnapprovedPeers) != 1 || cfgAfter.UnapprovedPeers[0].EntityID != forgedPeer.EntityID {
		t.Fatalf("expected forgedPeer to remain unapproved, got UnapprovedPeers=%+v", cfgAfter.UnapprovedPeers)
	}

	// Sub-check: when NO host trust file exists at all, a forged colocated private/trust.json
	// MUST NOT create any trust.json in git-common-dir.
	base2 := t.TempDir()
	dataDir2 := filepath.Join(base2, "sula-data")
	cfgDir2 := filepath.Join(base2, "sula-config")
	projDir2 := filepath.Join(base2, "proj2")
	ledgerDir2 := filepath.Join(projDir2, ".sula-bio")
	if err := os.MkdirAll(projDir2, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg2, err := svc.InitializeV3WithOptions(ctx, ledgerDir2, bio.ConfigV3{
		EntityKind:  "project",
		DisplayName: "forged-only-test",
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h2, err := store.OpenHomeWithOptions(ledgerDir2, store.OpenHomeOptions{
		ForWrite:      true,
		HostConfigDir: cfgDir2,
		HostDataDir:   dataDir2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h2, cfg2.EntityID, bio.SessionAppendInput{
		SessionID:      "sess-forged-only",
		Role:           "user",
		Content:        "Session with only forged trust.json.",
		IdempotencyKey: "sec-forged-only-1",
		Channel:        "cli",
	}); err != nil {
		h2.Close()
		t.Fatal(err)
	}
	if _, err := bio.ApproveTrustItem(filepath.Join(h2.PrivatePath(), "trust.json"), bio.TrustKindObserver, "evil-obs-2", []byte("evil-obs-2"), "attacker", now); err != nil {
		h2.Close()
		t.Fatal(err)
	}
	h2.Close()
	if err := store.InitGit(projDir2); err != nil {
		t.Fatal(err)
	}
	rep2 := Run(ctx, Options{Path: ledgerDir2, HostConfigDir: cfgDir2, HostDataDir: dataDir2, Service: svc, Fix: true})
	if !rep2.Healthy || check(rep2, "private_root").Status != "fixed" {
		t.Fatalf("expected healthy private_root fix on forged-only ledger, got: %+v", rep2.Checks)
	}
	h2After, err := store.OpenHomeWithOptions(ledgerDir2, store.OpenHomeOptions{
		ForWrite:      false,
		HostConfigDir: cfgDir2,
		HostDataDir:   dataDir2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h2After.Close()
	if _, err := os.Lstat(filepath.Join(h2After.PrivatePath(), "trust.json")); !os.IsNotExist(err) {
		t.Fatalf("SECURITY VIOLATION: git-common-dir trust.json should not exist when only forged colocated trust.json was present, stat err=%v", err)
	}
}
