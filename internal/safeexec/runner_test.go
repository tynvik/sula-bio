package safeexec

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemRunner(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("GIT_DIR", filepath.Join(dir, "decoy"))
	t.Setenv("GIT_CONFIG_COUNT", "not-a-number")
	runner := SystemRunner{}
	t.Run("fixed-path-with-bounded-output", func(t *testing.T) {
		out, err := runner.Run(context.Background(), Request{Op: OpUname})
		if err != nil || len(out.Stdout) == 0 {
			t.Fatalf("uname: %v %q", err, out.Stderr)
		}
		out, err = runner.Run(context.Background(), Request{Op: OpUname, MaxStdout: 1})
		if err == nil || !out.Truncated || len(out.Stdout) != 1 {
			t.Fatalf("cap: %v %+v", err, out)
		}
	})
	t.Run("reject-arguments", func(t *testing.T) {
		_, err := runner.Run(context.Background(), Request{Op: OpToolVersion, Args: []string{"./git"}})
		if err == nil {
			t.Fatal("accepted unlisted binary")
		}
	})
	t.Run("ignore-caller-git-environment", func(t *testing.T) {
		if _, err := runner.Run(context.Background(), Request{Op: OpGitInitMain, WorkDir: dir}); err != nil {
			t.Fatal(err)
		}
		configPath := filepath.Join(dir, ".git", "config")
		before, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Run(context.Background(), Request{Op: OpGitStatusPorcelain, WorkDir: dir}); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(configPath)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("changed config", err)
		}
	})
}

func TestGitConfigPreflight(t *testing.T) {
	dir := t.TempDir()
	meta := filepath.Join(dir, ".git")
	if err := os.Mkdir(meta, 0700); err != nil {
		t.Fatal(err)
	}
	for _, config := range []string{"[includeIf \"gitdir:/tmp/\"]\n path = extra\n", "[core]\n fsmonitor = true\n", "[filter \"external\"]\n clean = tool\n"} {
		if err := os.WriteFile(filepath.Join(meta, "config"), []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := (SystemRunner{}).Run(context.Background(), Request{Op: OpGitStatusPorcelain, WorkDir: dir})
		if err == nil || out.Reason != "unsafe-git-config" || len(out.Stdout) != 0 {
			t.Fatalf("preflight: %v %+v", err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(meta, "HEAD"), []byte("ref: refs/heads/main\n"), 0600); err != nil {
		t.Fatal(err)
	}
	oid := strings.Repeat("a", 40)
	if err := os.WriteFile(filepath.Join(meta, "packed-refs"), []byte(oid+" refs/heads/main\n"), 0600); err != nil {
		t.Fatal(err)
	}
	branch, head, err := ReadHead(dir)
	if branch != "main" || head != oid || err != nil {
		t.Fatalf("HEAD: %q %q %v", branch, head, err)
	}
}

func runGitForTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	devnull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	defer devnull.Close()
	env := append(os.Environ(),
		"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.invalid",
		"GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.invalid",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
	)
	p, err := os.StartProcess("/usr/bin/git", append([]string{"git"}, args...), &os.ProcAttr{Dir: dir, Env: env, Files: []*os.File{devnull, devnull, os.Stderr}})
	if err != nil {
		t.Fatal(err)
	}
	st, err := p.Wait()
	if err != nil || !st.Success() {
		t.Fatalf("git %v: %v %v", args, st, err)
	}
}

func TestWorktreeGitGuardAndUntrustedReaders(t *testing.T) {
	base := t.TempDir()
	mainRepo := filepath.Join(base, "main")
	if err := os.MkdirAll(mainRepo, 0o700); err != nil {
		t.Fatal(err)
	}
	runGitForTest(t, mainRepo, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(mainRepo, "go.mod"), []byte("module wt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitForTest(t, mainRepo, "add", "go.mod")
	runGitForTest(t, mainRepo, "commit", "-q", "-m", "initial commit")
	runGitForTest(t, mainRepo, "tag", "v0.1.0")
	runGitForTest(t, mainRepo, "tag", "-a", "v0.2.0", "-m", "release")

	wt := filepath.Join(base, "wt-feature")
	runGitForTest(t, mainRepo, "worktree", "add", "-q", "-b", "feature", wt)

	// Pure-Go untrusted readers work on a legitimate worktree (zero subprocesses).
	branch, oid, err := ReadHead(wt)
	if err != nil || branch != "feature" || len(oid) != 40 {
		t.Fatalf("worktree ReadHead: branch=%q oid=%q err=%v", branch, oid, err)
	}
	tags, complete, err := ReadTagRefs(wt)
	if err != nil || !complete || tags["v0.1.0"] == "" || tags["v0.2.0"] == "" {
		t.Fatalf("worktree ReadTagRefs: tags=%v complete=%v err=%v", tags, complete, err)
	}

	// FindParentGitRoot detects a worktree from a nested subdirectory.
	sub := filepath.Join(wt, "nested", "dir")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if root, ok := FindParentGitRoot(sub); !ok || root != wt {
		t.Fatalf("FindParentGitRoot(%s) = (%q, %v), want %q", sub, root, ok, wt)
	}

	// Trusted safeexec Git operations succeed on a legitimate worktree.
	runner := SystemRunner{}
	if out, err := runner.Run(context.Background(), Request{Op: OpGitStatusPorcelain, WorkDir: wt}); err != nil {
		t.Fatalf("worktree status: %v %q", err, out.Stderr)
	}
	if out, err := runner.Run(context.Background(), Request{Op: OpGitLogFirstParentPage, WorkDir: wt, Args: []string{oid, "5"}}); err != nil || !strings.Contains(string(out.Stdout), "initial commit") {
		t.Fatalf("worktree log: %v %q %q", err, string(out.Stdout), out.Stderr)
	}

	// Reject forged one-way gitfile pointing to main .git.
	forged := filepath.Join(base, "forged-one-way")
	os.MkdirAll(forged, 0o700)
	os.WriteFile(filepath.Join(forged, ".git"), []byte("gitdir: "+filepath.Join(mainRepo, ".git")+"\n"), 0o600)
	if _, _, err := ReadHead(forged); err == nil {
		t.Fatal("accepted one-way external gitfile in ReadHead")
	}
	if out, err := runner.Run(context.Background(), Request{Op: OpGitStatusPorcelain, WorkDir: forged}); err == nil || out.Reason != "unsafe-git-config" {
		t.Fatalf("accepted one-way external gitfile in runner: %v %+v", err, out)
	}

	// Reject forged external gitdir not under <commondir>/worktrees/<name>.
	fakeWT := filepath.Join(base, "fake-wt")
	fakeMeta := filepath.Join(base, "fake-meta")
	os.MkdirAll(fakeWT, 0o700)
	os.MkdirAll(fakeMeta, 0o700)
	os.WriteFile(filepath.Join(fakeWT, ".git"), []byte("gitdir: "+fakeMeta+"\n"), 0o600)
	os.WriteFile(filepath.Join(fakeMeta, "commondir"), []byte(filepath.Join(mainRepo, ".git")+"\n"), 0o600)
	os.WriteFile(filepath.Join(fakeMeta, "gitdir"), []byte(filepath.Join(fakeWT, ".git")+"\n"), 0o600)
	os.WriteFile(filepath.Join(fakeMeta, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
	if _, _, err := ReadHead(fakeWT); err == nil {
		t.Fatal("accepted forged external gitdir outside commondir/worktrees")
	}

	// Reject symlinked .git file pointing at real worktree .git.
	symWT := filepath.Join(base, "sym-wt")
	os.MkdirAll(symWT, 0o700)
	os.Symlink(filepath.Join(wt, ".git"), filepath.Join(symWT, ".git"))
	if _, _, err := ReadHead(symWT); err == nil {
		t.Fatal("accepted symlinked .git file")
	}

	// Reject legitimate worktree when commondir config has hooksPath or fsmonitor.
	origCfg, err := os.ReadFile(filepath.Join(mainRepo, ".git", "config"))
	if err != nil {
		t.Fatal(err)
	}
	for _, badLine := range []string{"\n[core]\n\thooksPath = /tmp/evil\n", "\n[core]\n\tfsmonitor = /tmp/evil\n", "\n[includeIf \"gitdir:/\"]\n\tpath = /tmp/evil\n"} {
		os.WriteFile(filepath.Join(mainRepo, ".git", "config"), append(append([]byte{}, origCfg...), []byte(badLine)...), 0o600)
		if out, err := runner.Run(context.Background(), Request{Op: OpGitStatusPorcelain, WorkDir: wt}); err == nil || out.Reason != "unsafe-git-config" {
			t.Fatalf("worktree accepted unsafe commondir config %q: %v %+v", badLine, err, out)
		}
	}
	os.WriteFile(filepath.Join(mainRepo, ".git", "config"), origCfg, 0o600)
	// Reject worktree if config.worktree is present.
	wtGitDir := filepath.Join(mainRepo, ".git", "worktrees", "wt-feature")
	os.WriteFile(filepath.Join(wtGitDir, "config.worktree"), []byte("[core]\n\tfsmonitor = true\n"), 0o600)
	if out, err := runner.Run(context.Background(), Request{Op: OpGitStatusPorcelain, WorkDir: wt}); err == nil || out.Reason != "unsafe-git-config" {
		t.Fatalf("worktree accepted config.worktree: %v %+v", err, out)
	}
	os.Remove(filepath.Join(wtGitDir, "config.worktree"))
	// Reject worktree if commondir has objects/info/alternates.
	os.MkdirAll(filepath.Join(mainRepo, ".git", "objects", "info"), 0o700)
	os.WriteFile(filepath.Join(mainRepo, ".git", "objects", "info", "alternates"), []byte("/tmp/alt\n"), 0o600)
	if out, err := runner.Run(context.Background(), Request{Op: OpGitStatusPorcelain, WorkDir: wt}); err == nil || out.Reason != "unsafe-git-config" {
		t.Fatalf("worktree accepted alternates: %v %+v", err, out)
	}
}

func TestOpSQLiteAgySummariesValidation(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "conversation_summaries.db")
	if err := os.WriteFile(dbPath, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(dir, "sym.db")
	if err := os.Symlink(dbPath, symPath); err != nil {
		t.Fatal(err)
	}
	notDB := filepath.Join(dir, "plain.txt")
	if err := os.WriteFile(notDB, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}

	// Valid args build fixed read-only invocation.
	if args, ok := buildSQLiteAgySummariesArgs([]string{dbPath, "immutable", "conv-1234"}); !ok || len(args) != 5 || !strings.Contains(args[3], "?immutable=1") {
		t.Fatalf("expected valid immutable args, got %v ok=%v", args, ok)
	}
	if args, ok := buildSQLiteAgySummariesArgs([]string{dbPath, "ro", "conv-1234"}); !ok || !strings.Contains(args[3], "?mode=ro") {
		t.Fatalf("expected valid ro args, got %v ok=%v", args, ok)
	}

	// Reject malformed modes, SQL injection payloads, symlinks, non-.db paths, and oversized batches.
	badCases := [][]string{
		{dbPath, "rw", "conv-1234"},
		{dbPath, "ro"},
		{dbPath, "ro", "conv' OR '1'='1"},
		{dbPath, "ro", "conv;DROP TABLE conversation_summaries"},
		{dbPath, "ro", "abc"}, // too short (<4)
		{symPath, "ro", "conv-1234"},
		{notDB, "ro", "conv-1234"},
		{"relative.db", "ro", "conv-1234"},
	}
	for _, tc := range badCases {
		if _, ok := buildSQLiteAgySummariesArgs(tc); ok {
			t.Fatalf("accepted invalid OpSQLiteAgySummaries args: %v", tc)
		}
	}
	tooMany := make([]string, 0, maxSQLiteAgyBatchIDs+3)
	tooMany = append(tooMany, dbPath, "immutable")
	for i := 0; i < maxSQLiteAgyBatchIDs+1; i++ {
		tooMany = append(tooMany, "conv-valid-id")
	}
	if _, ok := buildSQLiteAgySummariesArgs(tooMany); ok {
		t.Fatal("accepted batch larger than maxSQLiteAgyBatchIDs")
	}
}
