package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/doctor"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

func runGitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	gitPath, err := safeexec.LookPath("git")
	if err != nil {
		t.Skip("git binary unavailable")
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = inW.Close()
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		t.Fatal(err)
	}
	env := append(os.Environ(),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	)
	proc, err := os.StartProcess(gitPath, append([]string{"git"}, args...), &os.ProcAttr{
		Dir:   dir,
		Env:   env,
		Files: []*os.File{inR, outW, outW},
	})
	_ = inR.Close()
	_ = outW.Close()
	if err != nil {
		_ = outR.Close()
		t.Fatalf("start git %v: %v", args, err)
	}
	raw, _ := io.ReadAll(outR)
	_ = outR.Close()
	st, err := proc.Wait()
	if err != nil || !st.Success() {
		t.Fatalf("git %v in %s failed: err=%v status=%v\n%s", args, dir, err, st, string(raw))
	}
	return strings.TrimSpace(string(raw))
}

// TestWP2EndToEndGitWorktreeSiblingJournalRecoverAndDetachedApply proves:
//  1. Sibling git worktrees share one PrivateRoot(eid) under <git_common_dir>/sula-bio/e/<eid>/
//     and are recognized as sibling-worktree (never triggering E_ENTITY_DUPLICATE_PRIMARY).
//  2. git clean -fdx + git worktree remove leaves sessions 100% intact and `sula-bio recover`
//     restores deleted uncommitted shared-plane records (flagged W_JOURNAL_UNPUBLISHED by doctor).
//  3. Detached HEAD shared-plane write returns E_DETACHED_HEAD staged as pending without
//     dirtying the working tree, describe/world emit the detached banner, private session writes
//     continue normally, and `sula-bio journal apply` after branch checkout materializes cleanly.
//  4. `doctor --provenance` flags out-of-band injected records under Mode (iii) with W_FORGED_OR_FOREIGN.
func TestWP2EndToEndGitWorktreeSiblingJournalRecoverAndDetachedApply(t *testing.T) {
	if _, err := safeexec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	userCfg := filepath.Join(base, "config")
	hostData := filepath.Join(base, "data")
	for _, d := range []string{userHome, userCfg, hostData} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", userHome)
	t.Setenv("USERPROFILE", userHome)
	t.Setenv("APPDATA", userCfg)
	t.Setenv("LOCALAPPDATA", hostData)
	t.Setenv("SULA_BIO_CONFIG", userCfg)
	t.Setenv("SULA_BIO_DATA", hostData)
	t.Setenv("SULA_BIO_SYSTEM_ROOT", filepath.Join(base, "no-sys"))

	mainRepo := filepath.Join(base, "repo-main")
	if err := os.MkdirAll(mainRepo, 0o700); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, mainRepo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(mainRepo, "README.md"), []byte("# repo\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent-bl")}
	ledgerMain := filepath.Join(mainRepo, ".sula-bio")
	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerMain, bio.ConfigV3{
		EntityKind:      "project",
		DisplayName:     "wp2-worktree-repo",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatalf("InitializeV3: %v", err)
	}
	runGitCmd(t, mainRepo, "add", ".")
	runGitCmd(t, mainRepo, "commit", "-m", "initial ledger commit")

	// Add a real linked worktree.
	wt2 := filepath.Join(base, "repo-wt2")
	runGitCmd(t, mainRepo, "worktree", "add", "-b", "feat/wt2", wt2)
	ledgerWT2 := filepath.Join(wt2, ".sula-bio")

	// 1. Open route.Session seeing both mainRepo and wt2: MUST be sibling-worktree, ZERO duplicate-primary!
	sess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Full,
		WorkspaceCWD: wt2,
		ExtraRoots:   []string{ledgerMain},
		UserHome:     userHome,
		UserConfig:   userCfg,
		SystemRoot:   filepath.Join(base, "no-sys"),
	})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	for _, b := range sess.ListEntities() {
		if b.EntityID == cfg.EntityID && b.Conflict == "duplicate-primary" {
			t.Fatalf("sibling worktree triggered duplicate-primary: %+v", b)
		}
	}
	hWT2, boundWT2, err := sess.BindWrite("@here")
	if err != nil {
		t.Fatalf("BindWrite on sibling worktree failed: %v", err)
	}
	if boundWT2.ReplicaKind != "sibling-worktree" {
		t.Fatalf("expected ReplicaKind=sibling-worktree, got %+v", boundWT2)
	}
	if hWT2.PrivateMode() != store.PrivateModeGitCommon {
		t.Fatalf("expected Mode (i) git-common-dir, got %s (%s)", hWT2.PrivateMode(), hWT2.PrivatePath())
	}

	// Write a session turn AND an uncommitted shared-plane entry from wt2.
	if _, err := svc.SessionAppend(ctx, hWT2, cfg.EntityID, bio.SessionAppendInput{
		SessionID:      "wt2-session-01",
		Role:           "user",
		Content:        "Session written inside linked worktree wt2",
		IdempotencyKey: "wt2-turn-1",
		Channel:        "cli",
	}); err != nil {
		t.Fatalf("SessionAppend in wt2: %v", err)
	}
	rec, err := svc.Record(ctx, hWT2, cfg.EntityID, bio.RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		Title:          "Uncommitted decision in wt2",
		Body:           "Must survive git clean -fdx via PrivateRoot journal recover.",
		SourceType:     "told:human",
		IdempotencyKey: "wt2-decision-1",
	})
	if err != nil {
		t.Fatalf("Record in wt2: %v", err)
	}
	entRec, err := bio.ReadEntry(hWT2.Root(), cfg, rec.ID)
	if err != nil {
		t.Fatalf("ReadEntry in wt2: %v", err)
	}
	hWT2.Close()

	entryRel := entRec.RelPath
	entryAbsWT2 := filepath.Join(ledgerWT2, filepath.FromSlash(entryRel))
	if _, err := os.Stat(entryAbsWT2); err != nil {
		t.Fatalf("expected uncommitted entry at %s: %v", entryAbsWT2, err)
	}

	// 2. Run `git clean -fdx` inside wt2 -> deletes uncommitted entry, leaves PrivateRoot intact!
	runGitCmd(t, wt2, "clean", "-fdx")
	if _, err := os.Stat(entryAbsWT2); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("git clean -fdx should have deleted uncommitted entry: %v", err)
	}

	// Doctor must detect W_JOURNAL_UNPUBLISHED and doctor --fix must NOT auto-resurrect.
	docRep := doctor.Run(ctx, doctor.Options{Path: ledgerWT2, Service: svc, Fix: true, HostConfigDir: userCfg, HostDataDir: hostData})
	foundUnpubWarn := false
	for _, a := range docRep.Advisory {
		if strings.Contains(a, store.WarnJournalUnpublished) {
			foundUnpubWarn = true
		}
	}
	if !foundUnpubWarn {
		t.Fatalf("expected doctor advisory with %s, got %+v", store.WarnJournalUnpublished, docRep.Advisory)
	}
	if _, err := os.Stat(entryAbsWT2); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("doctor --fix must NOT auto-resurrect deleted entry")
	}

	// CLI `sula-bio recover` restores the deleted uncommitted entry cleanly.
	var recOut, recErr strings.Builder
	code := run([]string{"--home", ledgerWT2, "--json", "recover"}, strings.NewReader(""), &recOut, &recErr)
	if code != 0 {
		t.Fatalf("sula-bio recover failed (code=%d): out=%s err=%s", code, recOut.String(), recErr.String())
	}
	if _, err := os.Stat(entryAbsWT2); err != nil {
		t.Fatalf("recover did not restore entry %s: %v", entryAbsWT2, err)
	}

	// Remove wt2 completely -> session written in wt2 MUST remain 100% intact from mainRepo!
	runGitCmd(t, mainRepo, "worktree", "remove", "--force", wt2)
	hMain, err := store.OpenHomeWithOptions(ledgerMain, store.OpenHomeOptions{ForWrite: true, HostConfigDir: userCfg, HostDataDir: hostData})
	if err != nil {
		t.Fatal(err)
	}
	psMain, err := bio.ReadSession(hMain.SessionsRoot(), cfg, "wt2-session-01")
	if err != nil || len(psMain.Turns) != 1 || !strings.Contains(psMain.Turns[0].Content, "linked worktree wt2") {
		t.Fatalf("session lost after worktree remove: ps=%+v err=%v", psMain, err)
	}
	hMain.Close()

	// 3. Detached HEAD in mainRepo -> shared write returns E_DETACHED_HEAD, working tree stays clean,
	//    describe & world show detached banner, session writes still succeed, checkout main + journal apply materializes!
	runGitCmd(t, mainRepo, "checkout", "--detach", "HEAD")
	shortSHA := runGitCmd(t, mainRepo, "rev-parse", "--short=7", "HEAD")
	wantBanner := "detached @ " + shortSHA + ": historical memory view"

	var descOut, descErr strings.Builder
	if code := run([]string{"--home", ledgerMain, "describe"}, strings.NewReader(""), &descOut, &descErr); code != 0 {
		t.Fatalf("describe while detached failed: code=%d err=%s", code, descErr.String())
	}
	if !strings.Contains(descOut.String(), wantBanner) {
		t.Fatalf("describe missing banner %q:\n%s", wantBanner, descOut.String())
	}

	var worldOut, worldErr strings.Builder
	if code := run([]string{"--home", ledgerMain, "world"}, strings.NewReader(""), &worldOut, &worldErr); code != 0 {
		t.Fatalf("world while detached failed: code=%d err=%s", code, worldErr.String())
	}
	if !strings.Contains(worldOut.String(), wantBanner) {
		t.Fatalf("world missing banner %q:\n%s", wantBanner, worldOut.String())
	}

	// Shared-plane write while detached -> E_DETACHED_HEAD + clean git status.
	hDet, err := store.OpenHomeWithOptions(ledgerMain, store.OpenHomeOptions{ForWrite: true, HostConfigDir: userCfg, HostDataDir: hostData})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Record(ctx, hDet, cfg.EntityID, bio.RecordInput{
		Kind:           "fact",
		Topic:          "architecture",
		Title:          "Detached fact staged in WAL",
		Body:           "Staged while inspecting historical commit.",
		SourceType:     "told:human",
		IdempotencyKey: "detached-fact-1",
	})
	ep := bio.ErrorPayload(err)
	if ep.Code != bio.ErrDetachedHead || ep.Detail["status"] != "journaled" || ep.Detail["reason"] != bio.ErrDetachedHead {
		t.Fatalf("expected E_DETACHED_HEAD journaled, got %+v (err=%v)", ep, err)
	}
	if status := runGitCmd(t, mainRepo, "status", "--porcelain"); status != "" {
		t.Fatalf("detached shared write dirtied working tree:\n%s", status)
	}

	// Private-plane session write while detached succeeds without error.
	if _, err := svc.SessionAppend(ctx, hDet, cfg.EntityID, bio.SessionAppendInput{
		SessionID:      "detached-sess-01",
		Role:           "user",
		Content:        "Private turn while detached",
		IdempotencyKey: "detached-turn-1",
		Channel:        "cli",
	}); err != nil {
		t.Fatalf("private session write while detached failed: %v", err)
	}
	hDet.Close()

	// CLI `journal apply` refuses while detached.
	var jFailOut, jFailErr strings.Builder
	if code := run([]string{"--home", ledgerMain, "--json", "journal", "apply"}, strings.NewReader(""), &jFailOut, &jFailErr); code == 0 {
		t.Fatalf("journal apply while detached should fail, got out=%s", jFailOut.String())
	}

	// Checkout main and run CLI `sula-bio journal apply` -> materializes pending entry cleanly!
	runGitCmd(t, mainRepo, "checkout", "main")
	var jOut, jErr strings.Builder
	if code := run([]string{"--home", ledgerMain, "--json", "journal", "apply"}, strings.NewReader(""), &jOut, &jErr); code != 0 {
		t.Fatalf("journal apply after checkout failed: code=%d out=%s err=%s", code, jOut.String(), jErr.String())
	}
	var applyRes store.JournalApplyResult
	if err := json.Unmarshal([]byte(jOut.String()), &applyRes); err != nil || applyRes.Count != 1 {
		t.Fatalf("unexpected journal apply result: %s err=%v", jOut.String(), err)
	}
	if _, err := os.Stat(filepath.Join(ledgerMain, filepath.FromSlash(applyRes.Applied[0]))); err != nil {
		t.Fatalf("applied entry missing on disk: %v", err)
	}

	// 4. Mode (iii) external sandbox + `sula-bio doctor --provenance` flags W_FORGED_OR_FOREIGN.
	placeBytes, _ := json.Marshal(store.PlacementConfig{
		Rules: []store.PlacementRule{{EntityID: cfg.EntityID, Mode: "external"}},
	})
	if err := os.WriteFile(filepath.Join(userCfg, "placement.json"), placeBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var provOut, provErr strings.Builder
	code = run([]string{"--home", ledgerMain, "--json", "doctor", "--provenance"}, strings.NewReader(""), &provOut, &provErr)
	if code != 0 {
		t.Fatalf("doctor --provenance failed: code=%d out=%s err=%s", code, provOut.String(), provErr.String())
	}
	if !strings.Contains(provOut.String(), store.WarnForgedOrForeign) {
		t.Fatalf("expected %s in doctor --provenance output:\n%s", store.WarnForgedOrForeign, provOut.String())
	}
}

func TestWP2NoCrossWorktreeOrBranchJournalBleed(t *testing.T) {
	if _, err := safeexec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	userCfg := filepath.Join(base, "config")
	hostData := filepath.Join(base, "data")
	for _, d := range []string{userHome, userCfg, hostData} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", userHome)
	t.Setenv("USERPROFILE", userHome)
	t.Setenv("APPDATA", userCfg)
	t.Setenv("LOCALAPPDATA", hostData)
	t.Setenv("SULA_BIO_CONFIG", userCfg)
	t.Setenv("SULA_BIO_DATA", hostData)
	t.Setenv("SULA_BIO_SYSTEM_ROOT", filepath.Join(base, "no-sys"))

	repoA := filepath.Join(base, "repo-a")
	if err := os.MkdirAll(repoA, 0o700); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repoA, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoA, "README.md"), []byte("# repo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ledgerA := filepath.Join(repoA, ".sula-bio")
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent-bl")}
	if _, err := svc.InitializeV3WithOptions(context.Background(), ledgerA, bio.ConfigV3{
		EntityKind:      "project",
		DisplayName:     "cross-branch-test",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
	}, bio.InitV3Options{NoGit: true}); err != nil {
		t.Fatalf("InitializeV3: %v", err)
	}
	runGitCmd(t, repoA, "add", ".")
	runGitCmd(t, repoA, "commit", "-m", "init ledger")

	// Create linked worktree B on branch `other` at initial commit.
	repoB := filepath.Join(base, "repo-b")
	runGitCmd(t, repoA, "worktree", "add", "-b", "other", repoB, "HEAD")
	ledgerB := filepath.Join(repoB, ".sula-bio")

	// Write a branch-local entry on main (Worktree A) and commit it.
	var tellOut, tellErr strings.Builder
	if code := runWithTTY([]string{
		"--home", ledgerA, "--json", "tell",
		"--kind", "decision", "--topic", "architecture",
		"--source", "human",
		"--title", "Main branch local decision",
		"--text", "Committed on main only",
		"--idempotency-key", "main-only-decision-1",
	}, strings.NewReader(""), &tellOut, &tellErr, func() bool { return true }); code != 0 {
		t.Fatalf("tell on main failed: code=%d out=%s err=%s", code, tellOut.String(), tellErr.String())
	}
	runGitCmd(t, repoA, "add", ".sula-bio")
	runGitCmd(t, repoA, "commit", "-m", "main branch entry")

	// Worktree B (branch other): `journal status` MUST report unpublished_count == 0,
	// and `recover` MUST restore 0 files and leave branch other's .sula-bio/entries clean!
	var stOut, stErr strings.Builder
	if code := run([]string{"--home", ledgerB, "--json", "journal", "status"}, strings.NewReader(""), &stOut, &stErr); code != 0 {
		t.Fatalf("journal status in worktree B failed: code=%d out=%s err=%s", code, stOut.String(), stErr.String())
	}
	var stPayload struct {
		UnpublishedCount int `json:"unpublished_count"`
		PendingCount     int `json:"pending_count"`
	}
	if err := json.Unmarshal([]byte(stOut.String()), &stPayload); err != nil {
		t.Fatalf("parse journal status: %v (%s)", err, stOut.String())
	}
	if stPayload.UnpublishedCount != 0 {
		t.Fatalf("Worktree B misreported unpublished_count=%d (want 0): %s", stPayload.UnpublishedCount, stOut.String())
	}

	var recOut, recErr strings.Builder
	if code := run([]string{"--home", ledgerB, "--json", "recover"}, strings.NewReader(""), &recOut, &recErr); code != 0 {
		t.Fatalf("recover in worktree B failed: code=%d out=%s err=%s", code, recOut.String(), recErr.String())
	}
	var recPayload store.RecoverResult
	if err := json.Unmarshal([]byte(recOut.String()), &recPayload); err != nil {
		t.Fatalf("parse recover: %v (%s)", err, recOut.String())
	}
	if recPayload.Count != 0 {
		t.Fatalf("recover in worktree B bled %d record(s) from main: %+v", recPayload.Count, recPayload)
	}
	if gitStatus := runGitCmd(t, repoB, "status", "--porcelain"); gitStatus != "" {
		t.Fatalf("Worktree B working tree dirtied by recover:\n%s", gitStatus)
	}

	// Single worktree branch switch: switch repoA to `other2` (forked from initial commit).
	runGitCmd(t, repoA, "checkout", "-b", "other2", "HEAD~1")
	var st2Out, st2Err strings.Builder
	if code := run([]string{"--home", ledgerA, "--json", "journal", "status"}, strings.NewReader(""), &st2Out, &st2Err); code != 0 {
		t.Fatalf("journal status after branch switch failed: code=%d out=%s err=%s", code, st2Out.String(), st2Err.String())
	}
	stPayload = struct {
		UnpublishedCount int `json:"unpublished_count"`
		PendingCount     int `json:"pending_count"`
	}{}
	if err := json.Unmarshal([]byte(st2Out.String()), &stPayload); err != nil {
		t.Fatalf("parse journal status after switch: %v", err)
	}
	if stPayload.UnpublishedCount != 0 {
		t.Fatalf("single-worktree branch switch misreported unpublished_count=%d (want 0)", stPayload.UnpublishedCount)
	}
}

func TestSBVerifyGitCommonDirWorktreeAndUnicodeSessions(t *testing.T) {
	if _, err := safeexec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}
	if _, err := safeexec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Clean(filepath.Join(wd, "..", "..", "verifiers", "python", "sbverify.py"))

	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	userCfg := filepath.Join(base, "config")
	hostData := filepath.Join(base, "data")
	for _, d := range []string{userHome, userCfg, hostData} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", userHome)
	t.Setenv("USERPROFILE", userHome)
	t.Setenv("APPDATA", userCfg)
	t.Setenv("LOCALAPPDATA", hostData)
	t.Setenv("SULA_BIO_CONFIG", userCfg)
	t.Setenv("SULA_BIO_DATA", hostData)
	t.Setenv("SULA_BIO_SYSTEM_ROOT", filepath.Join(base, "no-sys"))

	repo := filepath.Join(base, "repo-main")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repo, "init", "-b", "main")
	_ = os.WriteFile(filepath.Join(repo, "README.md"), []byte("# repo\n"), 0o600)

	ctx := context.Background()
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent-bl")}
	ledgerMain := filepath.Join(repo, ".sula-bio")
	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerMain, bio.ConfigV3{
		EntityKind:      "project",
		DisplayName:     "sbverify-git-sessions",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatalf("InitializeV3: %v", err)
	}
	runGitCmd(t, repo, "add", ".")
	runGitCmd(t, repo, "commit", "-m", "init")

	hMain, err := store.OpenHomeWithOptions(ledgerMain, store.OpenHomeOptions{ForWrite: true, HostConfigDir: userCfg, HostDataDir: hostData})
	if err != nil {
		t.Fatal(err)
	}
	// Append two turns including unescaped UTF-8 U+2028 and U+2029 line/paragraph separators.
	if _, err := svc.SessionAppend(ctx, hMain, cfg.EntityID, bio.SessionAppendInput{
		SessionID:      "git-sess-01",
		Role:           "user",
		Content:        "Turn one with\u2028line-sep and\u2029para-sep",
		IdempotencyKey: "git-turn-1",
		Channel:        "cli",
	}); err != nil {
		t.Fatalf("SessionAppend 1: %v", err)
	}
	if _, err := svc.SessionAppend(ctx, hMain, cfg.EntityID, bio.SessionAppendInput{
		SessionID:      "git-sess-01",
		Role:           "assistant",
		Content:        "Turn two\u0085with NEL",
		IdempotencyKey: "git-turn-2",
		Channel:        "cli",
	}); err != nil {
		t.Fatalf("SessionAppend 2: %v", err)
	}
	privPath := hMain.PrivatePath()
	hMain.Close()

	// Linked worktree sharing <git-common-dir>/sula-bio/e/<eid>/.
	wt := filepath.Join(base, "repo-wt")
	runGitCmd(t, repo, "worktree", "add", "-b", "feat/verify", wt)
	ledgerWT := filepath.Join(wt, ".sula-bio")

	runner := safeexec.SystemRunner{}
	verifyViaPython := func(args ...string) map[string]any {
		t.Helper()
		res, err := runner.Run(ctx, safeexec.Request{
			Op:      safeexec.OpPythonVerifier,
			Args:    append([]string{scriptPath}, args...),
			Timeout: 10 * time.Second,
		})
		if err != nil {
			t.Fatalf("sbverify.py %v failed: %v\nstdout: %s\nstderr: %s", args, err, string(res.Stdout), res.Stderr)
		}
		var out map[string]any
		if err := json.Unmarshal(res.Stdout, &out); err != nil {
			t.Fatalf("parse sbverify output: %v (%s)", err, string(res.Stdout))
		}
		return out
	}

	// 1. Standard Git repo auto-resolves <git-common-dir>/sula-bio/e/<eid>/sessions/.
	outMain := verifyViaPython("--ledger", ledgerMain)
	if got := int(outMain["session_turns"].(float64)); got != 2 {
		t.Fatalf("standard git repo sbverify session_turns=%d, want 2 (%+v)", got, outMain)
	}

	// 2. Linked Git worktree auto-resolves <git-common-dir>/sula-bio/e/<eid>/sessions/.
	outWT := verifyViaPython("--ledger", ledgerWT)
	if got := int(outWT["session_turns"].(float64)); got != 2 {
		t.Fatalf("linked worktree sbverify session_turns=%d, want 2 (%+v)", got, outWT)
	}

	// 3. Explicit --private-root flag works cleanly.
	outExplicit := verifyViaPython("--ledger", ledgerMain, "--private-root", privPath)
	if got := int(outExplicit["session_turns"].(float64)); got != 2 {
		t.Fatalf("explicit --private-root sbverify session_turns=%d, want 2 (%+v)", got, outExplicit)
	}

	// 4. Malicious .git file trying to hijack main repo's worktree/gitdir MUST be rejected safely (0 session_turns).
	evilDir := filepath.Join(base, "evil-repo")
	evilLedger := filepath.Join(evilDir, ".sula-bio")
	if err := os.MkdirAll(evilLedger, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{"FORMAT", "bio.json"} {
		raw, err := os.ReadFile(filepath.Join(ledgerMain, fn))
		if err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(evilLedger, fn), raw, 0o600)
	}
	// Point evil .git file at the linked worktree's gitdir (back-reference points to wt/.git, NOT evilDir/.git!).
	_ = os.WriteFile(filepath.Join(evilDir, ".git"), []byte("gitdir: "+filepath.Join(repo, ".git", "worktrees", "repo-wt")+"\n"), 0o600)
	outEvil := verifyViaPython("--ledger", evilLedger)
	if got := int(outEvil["session_turns"].(float64)); got != 0 {
		t.Fatalf("malicious .git pointer must not traverse into foreign git-common-dir: got session_turns=%d", got)
	}
}
