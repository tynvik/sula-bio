package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolvePrivateRootThreeModesAndSecurity(t *testing.T) {
	base := t.TempDir()
	hostCfg := filepath.Join(base, "host-config")
	hostData := filepath.Join(base, "host-data")
	if err := os.MkdirAll(hostCfg, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(hostData, 0o700); err != nil {
		t.Fatal(err)
	}

	eid := "e2abcdefghijklmnopqrstuvwxyz234567"

	// 1. Mode (ii): Colocated non-Git directory -> <entity_root>/.sula-bio/private/
	nonGitDir := filepath.Join(base, "non-git-proj")
	if err := os.MkdirAll(filepath.Join(nonGitDir, ".sula-bio"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Hard Security Rule: tracked placement.json inside repo or .sula-bio MUST be ignored.
	evilPlacement := `{"rules":[{"entity_id":"` + eid + `","mode":"external","private_root":"/tmp/evil-override"}]}`
	if err := os.WriteFile(filepath.Join(nonGitDir, "placement.json"), []byte(evilPlacement), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonGitDir, ".sula-bio", "placement.json"), []byte(evilPlacement), 0o600); err != nil {
		t.Fatal(err)
	}

	resColoc, err := ResolvePrivateRootWithOptions(PrivateRootOptions{
		EntityRoot:    nonGitDir,
		EntityID:      eid,
		HostConfigDir: hostCfg,
		HostDataDir:   hostData,
		CeilingDir:    base,
	})
	if err != nil {
		t.Fatalf("Mode (ii) resolve: %v", err)
	}
	wantColoc := filepath.Join(CanonicalPath(nonGitDir), ".sula-bio", "private")
	if resColoc.Mode != PrivateModeColocated || !SamePath(resColoc.Path, wantColoc) {
		t.Fatalf("Mode (ii): got mode=%s path=%s, want mode=%s path=%s", resColoc.Mode, resColoc.Path, PrivateModeColocated, wantColoc)
	}

	// Verify SeedSharedPlaneHygiene writes .gitignore, .gitattributes, and .ignore.
	if err := SeedSharedPlaneHygiene(filepath.Join(nonGitDir, ".sula-bio"), 0o600); err != nil {
		t.Fatalf("SeedSharedPlaneHygiene: %v", err)
	}
	for name, mustContain := range map[string]string{
		".gitignore":     "private/",
		".gitattributes": "linguist-generated=true",
		".ignore":        "entries/",
	} {
		raw, err := os.ReadFile(filepath.Join(nonGitDir, ".sula-bio", name))
		if err != nil || !strings.Contains(string(raw), mustContain) {
			t.Fatalf("hygiene file %s missing %q: err=%v raw=%q", name, mustContain, err, string(raw))
		}
	}

	// 2. Mode (i): Git common-dir (main repo + linked worktree via gitfile + commondir).
	mainRepo := filepath.Join(base, "git-repo")
	mainGit := filepath.Join(mainRepo, ".git")
	wtGitDir := filepath.Join(mainGit, "worktrees", "wt-feat")
	linkedWT := filepath.Join(base, "git-repo-wt")
	for _, d := range []string{mainGit, wtGitDir, linkedWT} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(mainGit, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtGitDir, "HEAD"), []byte("ref: refs/heads/feat\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtGitDir, "commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(linkedWT, ".git"), []byte("gitdir: "+wtGitDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	resMain, err := ResolvePrivateRootWithOptions(PrivateRootOptions{
		EntityRoot:    mainRepo,
		EntityID:      eid,
		HostConfigDir: hostCfg,
		HostDataDir:   hostData,
		CeilingDir:    base,
	})
	if err != nil {
		t.Fatalf("Mode (i) main resolve: %v", err)
	}
	resWT, err := ResolvePrivateRootWithOptions(PrivateRootOptions{
		EntityRoot:    linkedWT,
		EntityID:      eid,
		HostConfigDir: hostCfg,
		HostDataDir:   hostData,
		CeilingDir:    base,
	})
	if err != nil {
		t.Fatalf("Mode (i) worktree resolve: %v", err)
	}
	wantGitPriv := filepath.Join(CanonicalPath(mainGit), "sula-bio", "e", eid)
	if resMain.Mode != PrivateModeGitCommon || !SamePath(resMain.Path, wantGitPriv) {
		t.Fatalf("Mode (i) main: got mode=%s path=%s, want %s", resMain.Mode, resMain.Path, wantGitPriv)
	}
	if resWT.Mode != PrivateModeGitCommon || !SamePath(resWT.Path, wantGitPriv) || !resWT.IsWorktree {
		t.Fatalf("Mode (i) worktree: got %+v, want path=%s IsWorktree=true", resWT, wantGitPriv)
	}
	if !SameGitCommonDir(mainRepo, linkedWT) {
		t.Fatal("SameGitCommonDir(mainRepo, linkedWT) must be true")
	}

	// 3. Mode (iii): Host Sandbox Override ($SULA_BIO_CONFIG/placement.json) overrides Mode (i) & (ii).
	placement := PlacementConfig{
		Rules: []PlacementRule{
			{EntityID: eid, Mode: "external"},
			{PathPrefix: nonGitDir, Mode: "external", PrivateRoot: filepath.Join(hostData, "custom-sandbox")},
		},
	}
	rawPlace, _ := json.Marshal(placement)
	if err := os.WriteFile(filepath.Join(hostCfg, "placement.json"), rawPlace, 0o600); err != nil {
		t.Fatal(err)
	}
	resExtGit, err := ResolvePrivateRootWithOptions(PrivateRootOptions{
		EntityRoot:    linkedWT,
		EntityID:      eid,
		HostConfigDir: hostCfg,
		HostDataDir:   hostData,
		CeilingDir:    base,
	})
	if err != nil {
		t.Fatalf("Mode (iii) eid override: %v", err)
	}
	wantExt := filepath.Join(hostData, "e", eid)
	if resExtGit.Mode != PrivateModeExternal || !SamePath(resExtGit.Path, wantExt) {
		t.Fatalf("Mode (iii) eid override: got mode=%s path=%s, want %s", resExtGit.Mode, resExtGit.Path, wantExt)
	}

	resExtPrefix, err := ResolvePrivateRootWithOptions(PrivateRootOptions{
		EntityRoot:    nonGitDir,
		EntityID:      "e2otherentity234567234567234567234",
		HostConfigDir: hostCfg,
		HostDataDir:   hostData,
		CeilingDir:    base,
	})
	if err != nil {
		t.Fatalf("Mode (iii) prefix override: %v", err)
	}
	wantPrefixExt := filepath.Join(hostData, "custom-sandbox")
	if resExtPrefix.Mode != PrivateModeExternal || !SamePath(resExtPrefix.Path, wantPrefixExt) {
		t.Fatalf("Mode (iii) prefix override: got mode=%s path=%s, want %s", resExtPrefix.Mode, resExtPrefix.Path, wantPrefixExt)
	}
}

func TestInspectGitWorktreeStatePerWorktreeIsolation(t *testing.T) {
	base := t.TempDir()
	mainRepo := filepath.Join(base, "repo")
	mainGit := filepath.Join(mainRepo, ".git")
	wtGit := filepath.Join(mainGit, "worktrees", "wt1")
	wtDir := filepath.Join(base, "wt1")
	for _, d := range []string{mainGit, wtGit, wtDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(mainGit, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
	_ = os.WriteFile(filepath.Join(wtGit, "HEAD"), []byte("0123456789abcdef0123456789abcdef01234567\n"), 0o600)
	_ = os.WriteFile(filepath.Join(wtGit, "commondir"), []byte("../..\n"), 0o600)
	_ = os.WriteFile(filepath.Join(wtDir, ".git"), []byte("gitdir: "+wtGit+"\n"), 0o600)

	// Main worktree is attached; linked worktree is detached.
	stMain := InspectGitWorktreeStateWithCeiling(mainRepo, base)
	if !stMain.IsGit || stMain.Detached || stMain.BlocksSharedWrite() || stMain.Banner() != "" {
		t.Fatalf("unexpected main state: %+v", stMain)
	}
	stWT := InspectGitWorktreeStateWithCeiling(wtDir, base)
	if !stWT.IsGit || !stWT.Detached || !stWT.BlocksSharedWrite() || stWT.ShortSHA != "0123456" {
		t.Fatalf("unexpected detached worktree state: %+v", stWT)
	}
	if want := "detached @ 0123456: historical memory view"; stWT.Banner() != want {
		t.Fatalf("banner = %q, want %q", stWT.Banner(), want)
	}

	// Re-attach wt1 HEAD, then verify rebase-merge/, MERGE_HEAD, and BISECT_LOG in per-worktree git_dir.
	_ = os.WriteFile(filepath.Join(wtGit, "HEAD"), []byte("ref: refs/heads/feat\n"), 0o600)
	if st := InspectGitWorktreeStateWithCeiling(wtDir, base); st.BlocksSharedWrite() {
		t.Fatalf("clean attached branch should allow shared writes: %+v", st)
	}

	for _, op := range []struct {
		name string
		dir  bool
		want string
	}{
		{"rebase-merge", true, "rebase"},
		{"rebase-apply", true, "rebase"},
		{"MERGE_HEAD", false, "merge"},
		{"BISECT_LOG", false, "bisect"},
	} {
		p := filepath.Join(wtGit, op.name)
		if op.dir {
			_ = os.MkdirAll(p, 0o700)
		} else {
			_ = os.WriteFile(p, []byte("deadbeef\n"), 0o600)
		}
		st := InspectGitWorktreeStateWithCeiling(wtDir, base)
		if !st.BlocksSharedWrite() || st.InProgressOp != op.want {
			t.Fatalf("%s: expected BlocksSharedWrite=true op=%s, got %+v", op.name, op.want, st)
		}
		// Main worktree must remain unaffected!
		if stM := InspectGitWorktreeStateWithCeiling(mainRepo, base); stM.BlocksSharedWrite() {
			t.Fatalf("per-worktree %s leaked into main worktree: %+v", op.name, stM)
		}
		_ = os.RemoveAll(p)
	}
}

func TestJournalWALDetachedApplyRecoverAndProvenance(t *testing.T) {
	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	gitDir := filepath.Join(repo, ".git")
	ledger := filepath.Join(repo, ".sula-bio")
	for _, d := range []string{gitDir, ledger} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
	eid := "e2journaltest234567234567234567234"
	bioJSON := `{"entity_id":"` + eid + `","format":"sula-bio/entity@1"}` + "\n"
	_ = os.WriteFile(filepath.Join(ledger, "bio.json"), []byte(bioJSON), 0o600)

	hostCfg := filepath.Join(base, "cfg")
	hostData := filepath.Join(base, "data")
	_ = os.MkdirAll(hostCfg, 0o700)
	_ = os.MkdirAll(hostData, 0o700)

	ctx := context.Background()
	h, err := OpenHomeWithOptions(ledger, OpenHomeOptions{
		ForWrite:      true,
		HostConfigDir: hostCfg,
		HostDataDir:   hostData,
		CeilingDir:    base,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// 1. Attached write publishes to SharedRoot and logs committed WAL record.
	rel1 := "entries/ab/k-ab01.md"
	payload1 := []byte("---\ntitle: \"one\"\n---\n\nbody one\n")
	err = h.Update(ctx, func(tx *Tx) error {
		if err := tx.EnsureDir("entries"); err != nil {
			return err
		}
		if err := tx.EnsureShardDir("entries", "ab"); err != nil {
			return err
		}
		return tx.PublishNew(rel1, payload1, "op-1")
	})
	if err != nil {
		t.Fatalf("attached write failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(ledger, filepath.FromSlash(rel1))); err != nil {
		t.Fatalf("attached shared file missing: %v", err)
	}

	// Simulate untracked deletion (e.g. git clean -fd).
	if err := os.Remove(filepath.Join(ledger, filepath.FromSlash(rel1))); err != nil {
		t.Fatal(err)
	}
	unpub, err := FindUnpublishedJournal(h.SharedRoot(), h.PrivateRoot(), eid, ScopeForHome(h))
	if err != nil || len(unpub) != 1 || unpub[0].RelPath != rel1 {
		t.Fatalf("FindUnpublishedJournal = %+v err=%v", unpub, err)
	}

	// Explicit recover restores file and verifies seal.
	recRes, err := RecoverUnpublished(ctx, h)
	if err != nil || recRes.Count != 1 {
		t.Fatalf("RecoverUnpublished = %+v err=%v", recRes, err)
	}
	got1, err := os.ReadFile(filepath.Join(ledger, filepath.FromSlash(rel1)))
	if err != nil || string(got1) != string(payload1) {
		t.Fatalf("recovered payload mismatch: %q err=%v", string(got1), err)
	}

	// 2. Detach HEAD: shared-plane write must stage pending without dirtying SharedRoot.
	_ = os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("deadbeef0123456789abcdef0123456789abcdef\n"), 0o600)
	rel2 := "entries/cd/k-cd02.md"
	payload2 := []byte("---\ntitle: \"detached\"\n---\n\nbody two\n")
	err = h.Update(ctx, func(tx *Tx) error {
		if err := tx.EnsureDir("entries"); err != nil {
			return err
		}
		if err := tx.EnsureShardDir("entries", "cd"); err != nil {
			return err
		}
		return tx.PublishNew(rel2, payload2, "op-2")
	})
	var detErr *DetachedHeadError
	if !errors.As(err, &detErr) || detErr.Status != "journaled" || detErr.Reason != "E_DETACHED_HEAD" {
		t.Fatalf("expected DetachedHeadError, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(ledger, "entries", "cd")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("detached write must not dirty working tree: %v", statErr)
	}

	// Private-plane write while detached MUST succeed normally.
	err = h.Update(ctx, func(tx *Tx) error {
		if err := tx.EnsureDir("sessions"); err != nil {
			return err
		}
		if err := tx.EnsureDir("sessions/2026-12"); err != nil {
			return err
		}
		return tx.PublishNew("sessions/2026-12/s1.jsonl", []byte("{\"turn\":1}\n"), "sess-1")
	})
	if err != nil {
		t.Fatalf("private-plane session write while detached failed: %v", err)
	}

	// ApplyPendingJournal refuses while still detached.
	if _, err := ApplyPendingJournal(ctx, h); !errors.As(err, &detErr) {
		t.Fatalf("ApplyPendingJournal while detached should fail with E_DETACHED_HEAD, got %v", err)
	}

	// Re-attach branch and materialize pending journal idempotently.
	_ = os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
	applyRes, err := ApplyPendingJournal(ctx, h)
	if err != nil || applyRes.Count != 1 {
		t.Fatalf("ApplyPendingJournal = %+v err=%v", applyRes, err)
	}
	got2, err := os.ReadFile(filepath.Join(ledger, filepath.FromSlash(rel2)))
	if err != nil || string(got2) != string(payload2) {
		t.Fatalf("applied payload mismatch: %q err=%v", string(got2), err)
	}
	// Second run is idempotent (0 applied).
	applyRes2, err := ApplyPendingJournal(ctx, h)
	if err != nil || applyRes2.Count != 0 {
		t.Fatalf("second ApplyPendingJournal should be idempotent, got %+v err=%v", applyRes2, err)
	}

	// 3. Provenance check: out-of-band injected file flagged W_FORGED_OR_FOREIGN in Mode (iii).
	forgedRel := "entries/ff/k-forged.md"
	_ = os.MkdirAll(filepath.Join(ledger, "entries", "ff"), 0o700)
	_ = os.WriteFile(filepath.Join(ledger, filepath.FromSlash(forgedRel)), []byte("---\ntitle: \"forged\"\n---\n\nforged body\n"), 0o600)
	findings, err := CheckProvenance(h.SharedRoot(), h.PrivateRoot(), eid, PrivateModeExternal, ResolveHostID(), "")
	if err != nil || len(findings) != 1 || findings[0].Code != WarnForgedOrForeign || findings[0].RelPath != forgedRel {
		t.Fatalf("CheckProvenance = %+v err=%v", findings, err)
	}
}

func TestPathToFileURIAndRacyClean(t *testing.T) {
	if got := PathToFileURI(`C:\Users\alice\repo`); got != "file:///C:/Users/alice/repo" {
		t.Fatalf("PathToFileURI drive = %q", got)
	}
	if got := PathToFileURI(`\\fileserver\share\repo`); got != "file://fileserver/share/repo" {
		t.Fatalf("PathToFileURI UNC = %q", got)
	}
	if got := PathToFileURI("/Users/alice/my repo"); got != "file:///Users/alice/my%20repo" {
		t.Fatalf("PathToFileURI posix = %q", got)
	}

	built := time.Unix(1700000010, 0).UTC()
	if !NeedsRacyRecheckForCaps(time.Unix(1700000007, 0).UTC(), built, FSCaps{FSType: "exfat", LocalTimeMtime: true}) {
		t.Fatal("exact 3s boundary on exfat must recheck")
	}
	if NeedsRacyRecheckForCaps(time.Unix(1700000006, 0).UTC(), built, FSCaps{FSType: "exfat", LocalTimeMtime: true}) {
		t.Fatal("4s old file on exfat should stay cached")
	}
}

func TestJournalScopingNoCrossWorktreeOrBranchBleed(t *testing.T) {
	base := t.TempDir()
	mainRepo := filepath.Join(base, "repo-main")
	mainGit := filepath.Join(mainRepo, ".git")
	mainLedger := filepath.Join(mainRepo, ".sula-bio")
	wtB := filepath.Join(base, "repo-other")
	wtBGit := filepath.Join(mainGit, "worktrees", "other")
	wtBLedger := filepath.Join(wtB, ".sula-bio")

	for _, d := range []string{
		filepath.Join(mainGit, "refs", "heads"),
		wtBGit,
		mainLedger,
		wtBLedger,
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sha1 := "1111111111111111111111111111111111111111"
	sha2 := "2222222222222222222222222222222222222222"
	_ = os.WriteFile(filepath.Join(mainGit, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
	_ = os.WriteFile(filepath.Join(mainGit, "refs", "heads", "main"), []byte(sha1+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(mainGit, "refs", "heads", "other"), []byte(sha1+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(wtB, ".git"), []byte("gitdir: "+wtBGit+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(wtBGit, "HEAD"), []byte("ref: refs/heads/other\n"), 0o600)
	_ = os.WriteFile(filepath.Join(wtBGit, "commondir"), []byte("../..\n"), 0o600)
	_ = os.WriteFile(filepath.Join(wtBGit, "gitdir"), []byte(filepath.Join(wtB, ".git")+"\n"), 0o600)

	eid := "e2scopejournal23456723456723456723"
	bioJSON := `{"entity_id":"` + eid + `","format":"sula-bio/entity@1"}` + "\n"
	_ = os.WriteFile(filepath.Join(mainLedger, "bio.json"), []byte(bioJSON), 0o600)
	_ = os.WriteFile(filepath.Join(wtBLedger, "bio.json"), []byte(bioJSON), 0o600)

	hostCfg := filepath.Join(base, "cfg")
	hostData := filepath.Join(base, "data")
	_ = os.MkdirAll(hostCfg, 0o700)
	_ = os.MkdirAll(hostData, 0o700)

	ctx := context.Background()
	hMain, err := OpenHomeWithOptions(mainLedger, OpenHomeOptions{
		ForWrite:      true,
		HostConfigDir: hostCfg,
		HostDataDir:   hostData,
		CeilingDir:    base,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hMain.Close()

	hOther, err := OpenHomeWithOptions(wtBLedger, OpenHomeOptions{
		ForWrite:      true,
		HostConfigDir: hostCfg,
		HostDataDir:   hostData,
		CeilingDir:    base,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hOther.Close()

	// 1. Write entry on main (Worktree A) at sha1.
	relA := "entries/aa/k-aa01.md"
	payloadA := []byte("---\ntitle: \"main-only\"\n---\n\nmain body\n")
	if err := hMain.Update(ctx, func(tx *Tx) error {
		if err := tx.EnsureDir("entries"); err != nil {
			return err
		}
		if err := tx.EnsureShardDir("entries", "aa"); err != nil {
			return err
		}
		return tx.PublishNew(relA, payloadA, "op-a")
	}); err != nil {
		t.Fatalf("publish on main: %v", err)
	}

	// Simulate commit on main moving HEAD to sha2.
	_ = os.WriteFile(filepath.Join(mainGit, "refs", "heads", "main"), []byte(sha2+"\n"), 0o600)

	// Linked Worktree B (branch other, still at sha1) MUST NOT see main's entry as unpublished.
	unpubB, err := FindUnpublishedJournal(hOther.SharedRoot(), hOther.PrivateRoot(), eid, ScopeForHome(hOther))
	if err != nil || len(unpubB) != 0 {
		t.Fatalf("Worktree B bled unpublished from main: %+v err=%v", unpubB, err)
	}
	recB, err := RecoverUnpublished(ctx, hOther)
	if err != nil || recB.Count != 0 {
		t.Fatalf("RecoverUnpublished on Worktree B must restore 0, got %+v err=%v", recB, err)
	}
	if _, err := os.Stat(filepath.Join(wtBLedger, filepath.FromSlash(relA))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Worktree B must not receive main's entry: %v", err)
	}

	// 2. Branch switch in Worktree A to `other` (with relA removed from working tree) MUST NOT trigger unpublished.
	_ = os.Remove(filepath.Join(mainLedger, filepath.FromSlash(relA)))
	_ = os.WriteFile(filepath.Join(mainGit, "HEAD"), []byte("ref: refs/heads/other\n"), 0o600)
	unpubSwitched, err := FindUnpublishedJournal(hMain.SharedRoot(), hMain.PrivateRoot(), eid, ScopeForHome(hMain))
	if err != nil || len(unpubSwitched) != 0 {
		t.Fatalf("branch switch in Worktree A bled unpublished: %+v err=%v", unpubSwitched, err)
	}

	// 3. Bisect in Worktree A MUST NOT trigger unpublished.
	_ = os.WriteFile(filepath.Join(mainGit, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
	_ = os.WriteFile(filepath.Join(mainGit, "BISECT_LOG"), []byte("# bisect\n"), 0o600)
	unpubBisect, err := FindUnpublishedJournal(hMain.SharedRoot(), hMain.PrivateRoot(), eid, ScopeForHome(hMain))
	if err != nil || len(unpubBisect) != 0 {
		t.Fatalf("bisect in Worktree A must not report unpublished: %+v err=%v", unpubBisect, err)
	}
	_ = os.Remove(filepath.Join(mainGit, "BISECT_LOG"))

	// 4. Mid-flight crash (published=false) on main at sha2 MUST be recoverable in Worktree A (main),
	//    and MUST NOT bleed into Worktree B (other).
	relCrash := "entries/bb/k-bb02.md"
	payloadCrash := []byte("---\ntitle: \"crashed-write\"\n---\n\ncrash recovery body\n")
	hMain.fault = func(step string) error {
		if step == "link" || step == "rename" {
			return errors.New("injected crash before publish")
		}
		return nil
	}
	err = hMain.Update(ctx, func(tx *Tx) error {
		if err := tx.EnsureShardDir("entries", "bb"); err != nil {
			return err
		}
		return tx.PublishNew(relCrash, payloadCrash, "op-crash")
	})
	hMain.fault = nil
	if err == nil {
		t.Fatal("expected injected crash error")
	}
	// Worktree B must still see 0 unpublished.
	if uB, err := FindUnpublishedJournal(hOther.SharedRoot(), hOther.PrivateRoot(), eid, ScopeForHome(hOther)); err != nil || len(uB) != 0 {
		t.Fatalf("Worktree B must not see Worktree A's crashed write: %+v err=%v", uB, err)
	}
	// Worktree A on main MUST see the crashed write and recover it cleanly.
	uA, err := FindUnpublishedJournal(hMain.SharedRoot(), hMain.PrivateRoot(), eid, ScopeForHome(hMain))
	if err != nil || len(uA) != 1 || uA[0].RelPath != relCrash || uA[0].Published {
		t.Fatalf("Worktree A expected 1 crashed unpublished record, got %+v err=%v", uA, err)
	}
	recA, err := RecoverUnpublished(ctx, hMain)
	if err != nil || recA.Count != 1 {
		t.Fatalf("RecoverUnpublished crash recovery = %+v err=%v", recA, err)
	}
	gotCrash, err := os.ReadFile(filepath.Join(mainLedger, filepath.FromSlash(relCrash)))
	if err != nil || string(gotCrash) != string(payloadCrash) {
		t.Fatalf("crash-recovered content mismatch: %q err=%v", string(gotCrash), err)
	}
}
