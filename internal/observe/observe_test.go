package observe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

type spyRunner struct{ calls atomic.Int64 }

func (s *spyRunner) Run(ctx context.Context, req safeexec.Request) (safeexec.Output, error) {
	s.calls.Add(1)
	return safeexec.SystemRunner{}.Run(ctx, req)
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	gitPath, err := safeexec.LookPath("git")
	if err != nil {
		t.Fatalf("git unavailable: %v", err)
	}
	devnull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	defer devnull.Close()
	env := append(os.Environ(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.invalid", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.invalid",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
	p, err := os.StartProcess(gitPath, append([]string{"git", "-c", "maintenance.auto=false", "-c", "gc.auto=0"}, args...), &os.ProcAttr{Dir: dir, Env: env, Files: []*os.File{devnull, devnull, os.Stderr}})
	if err != nil {
		t.Fatal(err)
	}
	st, err := p.Wait()
	if err != nil || !st.Success() {
		t.Fatalf("git %v: %v %v", args, st, err)
	}
}

func digestTree(t *testing.T, root string) string {
	t.Helper()
	h := sha256.New()
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, lErr := os.Lstat(p)
		if lErr != nil {
			info, lErr = d.Info()
		}
		if lErr != nil || info == nil {
			return fmt.Errorf("stat %s: %w", p, lErr)
		}
		if runtime.GOOS == "windows" && info.IsDir() {
			fmt.Fprintf(h, "%s %v %d\n", p, info.Mode(), info.Size())
		} else {
			fmt.Fprintf(h, "%s %v %d %d\n", p, info.Mode(), info.Size(), info.ModTime().UnixNano())
		}
		if info.Mode().IsRegular() {
			raw, _ := os.ReadFile(p)
			h.Write(raw)
		}
		return nil
	}); err != nil {
		t.Fatalf("digestTree(%s): %v", root, err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func maliciousRepo(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo")
	os.MkdirAll(repo, 0o700)
	runGit(t, repo, "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module evil\n"), 0o600)
	runGit(t, repo, "add", "go.mod")
	runGit(t, repo, "commit", "-q", "-m", "init")
	marker := filepath.Join(dir, "pwned")
	script := filepath.Join(dir, "monitor.sh")
	os.WriteFile(script, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o700)
	f, _ := os.OpenFile(filepath.Join(repo, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0)
	fmt.Fprintf(f, "[core]\n\tfsmonitor = %s\n\thooksPath = %s\n[includeIf \"gitdir:/\"]\n\tpath = %s\n", script, dir, script)
	f.Close()
	os.WriteFile(filepath.Join(repo, "git"), []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o700)
	return repo, marker
}

func TestUntrustedGitZeroSubprocess(t *testing.T) {
	repo, marker := maliciousRepo(t)
	t.Setenv("GIT_DIR", filepath.Join(repo, "elsewhere"))
	before := digestTree(t, repo)
	spy := &spyRunner{}
	cfg := bio.ConfigV3{EntityKind: "project", AttachedTo: bio.Attachment{Type: "path", Path: repo}, Policy: bio.DefaultPolicy()}
	env := SubjectEnv{Entity: cfg, SubjectDir: repo, Runner: spy, Now: time.Now}
	for _, o := range []Observer{gitObserver{}, treeObserver{}} {
		s, err := o.Sample(context.Background(), env)
		if err != nil {
			t.Fatal(err)
		}
		if o.ID() == "git@1" && (!s.Groups["git_refs"].Complete || s.Groups["git_refs"].Values["git.branch"] != "main") {
			t.Fatalf("pure-Go refs: %+v", s.Groups)
		}
	}
	batch, err := gitObserver{}.Page(context.Background(), env, Cursor{}, 50)
	if err != nil || batch.SkippedReason != "untrusted-git" {
		t.Fatalf("historian: %+v %v", batch, err)
	}
	if spy.calls.Load() != 0 {
		t.Fatalf("untrusted repository caused %d subprocesses", spy.calls.Load())
	}
	env.Entity.Policy.TrustedGit = true
	s, _ := gitObserver{}.Sample(context.Background(), env)
	if _, ok := s.Transient["git.dirty"]; ok {
		t.Fatal("trusted mode ran git status despite fsmonitor/includeIf")
	}
	batch, _ = gitObserver{}.Page(context.Background(), env, Cursor{}, 50)
	if batch.SkippedReason != "unsafe-git-config" {
		t.Fatalf("trusted historian on unsafe config: %+v", batch)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("malicious hook or fake git executed")
	}
	if digestTree(t, repo) != before {
		t.Fatal("observation modified the repository")
	}
	// A gitfile pointing outside the subject and alternates are refused too.
	other := t.TempDir()
	os.WriteFile(filepath.Join(other, ".git"), []byte("gitdir: "+filepath.Join(repo, ".git")+"\n"), 0o600)
	env2 := SubjectEnv{Entity: cfg, SubjectDir: other, Runner: spy, Now: time.Now}
	env2.Entity.Policy.TrustedGit = true
	if b, _ := (gitObserver{}).Page(context.Background(), env2, Cursor{}, 10); b.SkippedReason == "" {
		t.Fatalf("external gitdir accepted: %+v", b)
	}
	t.Logf("untrusted: 0 subprocesses; trusted: unsafe config skipped; repository bytes unchanged")
}

func TestTreeSpecialFiles(t *testing.T) {
	private := t.TempDir()
	t.Setenv("TMPDIR", private)
	dir := t.TempDir()
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("outside"), 0o600)
	os.Symlink(filepath.Join(outside, "secret"), filepath.Join(dir, "README.md"))
	os.Symlink("go.mod", filepath.Join(dir, "inner-link"))
	_ = makeTestFIFO(filepath.Join(dir, "Makefile"), 0o600)
	big := make([]byte, 4<<20+1)
	os.WriteFile(filepath.Join(dir, "package.json"), big, 0o600)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module ok\n"), 0o600)
	env := SubjectEnv{Entity: bio.ConfigV3{EntityKind: "directory"}, SubjectDir: dir, Now: time.Now}
	done := make(chan Sample, 1)
	go func() {
		s, _ := treeObserver{}.Sample(context.Background(), env)
		done <- s
	}()
	select {
	case s := <-done:
		m := s.Groups["manifests"]
		if _, ok := m.Values["manifests.Makefile"]; ok {
			t.Fatal("read a FIFO")
		}
		if _, ok := m.Values["manifests.README.md"]; ok {
			t.Fatal("followed a symlink")
		}
		if _, ok := m.Values["manifests.package.json"]; ok || m.Reason != "manifest-budget" || m.Complete {
			t.Fatalf("oversized manifest: %+v", m)
		}
		if m.Values["manifests.go.mod"] == "" {
			t.Fatal("regular manifest missing")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("tree observer blocked")
	}
	// Concurrent same-size rewrites never yield an accepted torn hash.
	os.Remove(filepath.Join(dir, "package.json"))
	stop := make(chan struct{})
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				os.WriteFile(filepath.Join(dir, "package.json"), []byte(fmt.Sprintf(`{"v":%06d}`, i%1000000)), 0o600)
			}
		}
	}()
	for i := 0; i < 20; i++ {
		s, _ := treeObserver{}.Sample(context.Background(), env)
		m := s.Groups["manifests"]
		if v, ok := m.Values["manifests.package.json"]; ok && len(v) != 64 {
			t.Fatalf("bad hash %q", v)
		}
	}
	close(stop)
	if left, _ := filepath.Glob(filepath.Join(private, "sula-bio-cor-*")); len(left) != 0 {
		t.Fatalf("copy-on-read residue %v", left)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp") || strings.HasPrefix(e.Name(), ".sula") {
			t.Fatalf("residue %s", e.Name())
		}
	}
	// Verify bounded depth traversal: directory walks up to depth 6, volume up to depth 2.
	deep := filepath.Join(dir, "a", "b", "c")
	os.MkdirAll(deep, 0o700)
	for i := 0; i < 10; i++ {
		os.WriteFile(filepath.Join(deep, fmt.Sprintf("f%d.txt", i)), []byte("x"), 0o600)
	}
	dirSample, _ := treeObserver{}.Sample(context.Background(), env)
	if dirSample.Groups["tree_top"].Values["tree.file_bucket"] != "10" {
		t.Fatalf("depth-6 file_bucket want 10, got %s", dirSample.Groups["tree_top"].Values["tree.file_bucket"])
	}
	volSample, _ := treeObserver{}.Sample(context.Background(), SubjectEnv{Entity: bio.ConfigV3{EntityKind: "volume"}, SubjectDir: dir, Now: time.Now})
	if volSample.Groups["tree_top"].Values["tree.file_bucket"] != "1" {
		t.Fatalf("volume depth-2 file_bucket want 1, got %s", volSample.Groups["tree_top"].Values["tree.file_bucket"])
	}
}

func TestLegacyKeysAndPartialGroups(t *testing.T) {
	legacy := map[string]string{"branch": "main", "head": "4f1e8c02b9a1d3e5f708192a3b4c5d6e7f8091a2", "kernel": "24.1.0", "sha256 go.mod": "abc",
		"attribute voltage": "12 V", "dirty": "true", "tailscale": "100.1.2.3", "os": "darwin 15", "top_level_sha256": "x", "mount /Volumes/x": "apfs"}
	before := map[string]Group{}
	for k, v := range legacy {
		g, nk, nv, ok := MapLegacyKey("project", k, v)
		if !ok {
			continue
		}
		grp := before[g]
		if grp.Values == nil {
			grp.Values = map[string]string{}
		}
		grp.Values[nk] = nv
		before[g] = grp
	}
	next := map[string]Group{
		"git_refs":   {Complete: true, Values: map[string]string{"git.branch": "main", "git.head": "4f1e8c02b9a1d3e5f708192a3b4c5d6e7f8091a2"}},
		"identity":   {Complete: true, Values: map[string]string{"host.kernel": "24.1.0"}},
		"manifests":  {Complete: true, Values: map[string]string{"manifests.go.mod": "abc"}},
		"attributes": {Complete: true, Values: map[string]string{"proxy.attr.voltage": "12 V"}},
		"tree_top":   {Complete: true, Values: map[string]string{"tree.top_sha256": "new-baseline"}},
	}
	_, changes := DiffGroups(before, next)
	for _, c := range changes {
		if c.Before != nil && c.After == nil {
			t.Fatalf("false deletion after migration: %+v", c)
		}
		if c.Field != "tree.top_sha256" {
			t.Fatalf("unexpected change %s", c.Field)
		}
	}
	merged, changes := DiffGroups(next, map[string]Group{"git_refs": {Complete: false, Reason: "timeout"}})
	if len(changes) != 0 || merged["git_refs"].Values["git.branch"] != "main" {
		t.Fatalf("incomplete group deleted keys: %+v %+v", changes, merged["git_refs"])
	}
	_, changes = DiffGroups(next, map[string]Group{"git_refs": {Complete: true, Values: map[string]string{}}})
	if len(changes) != 2 {
		t.Fatalf("complete empty group must delete: %+v", changes)
	}
}

func TestObserveCommitDebounceAndRefresh(t *testing.T) {
	base := t.TempDir()
	subject := filepath.Join(base, "subject")
	os.MkdirAll(subject, 0o700)
	os.WriteFile(filepath.Join(subject, "go.mod"), []byte("module a\n"), 0o600)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	path := filepath.Join(base, "ledger")
	cfg, err := svc.InitializeV3(context.Background(), path, bio.ConfigV3{DisplayName: "dir", EntityKind: "directory", AttachedTo: bio.Attachment{Type: "path", Path: subject}}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := store.OpenHome(path, true, "")
	defer h.Close()
	ctx := context.Background()
	first, err := ObserveSubject(ctx, svc, h, cfg, true, false, false)
	if err != nil || first.EntryID == "" {
		t.Fatalf("baseline %+v %v", first, err)
	}
	again, _ := ObserveSubject(ctx, svc, h, cfg, true, false, false)
	if again.EntryID != "" || again.Refresh != "noop" {
		t.Fatalf("unchanged subject wrote %+v", again)
	}
	os.WriteFile(filepath.Join(subject, "go.mod"), []byte("module b\n"), 0o600)
	changed, _ := ObserveSubject(ctx, svc, h, cfg, true, false, false)
	if changed.EntryID == "" || len(changed.Changes) == 0 {
		t.Fatalf("stable manifest change not committed %+v", changed)
	}
	// Read-triggered refresh honours the cooldown window.
	os.WriteFile(filepath.Join(subject, "go.mod"), []byte("module c\n"), 0o600)
	state, _ := MaybeRefresh(ctx, svc, path, "", cfg)
	if state != "committed" {
		t.Fatalf("first refresh %s", state)
	}
	if state, _ := MaybeRefresh(ctx, svc, path, "", cfg); state != "skipped:cooldown" {
		t.Fatalf("cooldown %s", state)
	}
	os.RemoveAll(h.CachePath())
	if state, _ := MaybeRefresh(ctx, svc, path, "", cfg); state != "noop" && state != "committed" {
		t.Fatalf("after cache loss %s", state)
	}
}

func TestGitBranchArchaeologyIsBounded(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	os.MkdirAll(repo, 0o700)
	runGit(t, repo, "init", "-q", "-b", "main")
	for i := 0; i < 3; i++ {
		runGit(t, repo, "commit", "-q", "--allow-empty", "-m", fmt.Sprintf("main %d", i))
	}
	runGit(t, repo, "checkout", "-q", "-b", "feature")
	for i := 0; i < 2; i++ {
		runGit(t, repo, "commit", "-q", "--allow-empty", "-m", fmt.Sprintf("feature %d", i))
	}
	cfg := bio.ConfigV3{EntityKind: "git-branch", AttachedTo: bio.Attachment{Type: "path", Path: repo}, Policy: bio.DefaultPolicy(), Attributes: map[string]string{}}
	cfg.Policy.TrustedGit = true
	env := SubjectEnv{Entity: cfg, SubjectDir: repo, Now: time.Now}
	var titles []string
	cur := Cursor{}
	for i := 0; i < 5 && !cur.Completed; i++ {
		b, err := gitObserver{}.Page(context.Background(), env, cur, 1)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range b.Items {
			titles = append(titles, it.Title)
		}
		cur = b.Next
		if b.Done {
			break
		}
	}
	if strings.Join(titles, ",") != "feature 1,feature 0" {
		t.Fatalf("branch archaeology %v", titles)
	}
}

func TestWorktreeObserveAndArchaeology(t *testing.T) {
	base := t.TempDir()
	mainRepo := filepath.Join(base, "main")
	os.MkdirAll(mainRepo, 0o700)
	runGit(t, mainRepo, "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(mainRepo, "go.mod"), []byte("module wt\n"), 0o600)
	runGit(t, mainRepo, "add", "go.mod")
	runGit(t, mainRepo, "commit", "-q", "-m", "root commit")
	runGit(t, mainRepo, "tag", "v1.0.0")
	wt := filepath.Join(base, "wt")
	runGit(t, mainRepo, "worktree", "add", "-q", "-b", "wt-branch", wt)

	// Untrusted worktree: pure-Go git_refs + git_tags with 0 subprocesses.
	spy := &spyRunner{}
	cfg := bio.ConfigV3{EntityKind: "project", LocalAttachment: true, AttachedTo: bio.Attachment{Type: "path", Path: ".."}, Policy: bio.DefaultPolicy()}
	env := SubjectEnv{Entity: cfg, SubjectDir: wt, Runner: spy, Now: time.Now}
	s, err := gitObserver{}.Sample(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Groups["git_refs"].Complete || s.Groups["git_refs"].Values["git.branch"] != "wt-branch" {
		t.Fatalf("untrusted worktree git_refs: %+v", s.Groups["git_refs"])
	}
	if !s.Groups["git_tags"].Complete || s.Groups["git_tags"].Values["git.tags_sha256"] == "" {
		t.Fatalf("untrusted worktree git_tags: %+v", s.Groups["git_tags"])
	}
	if spy.calls.Load() != 0 {
		t.Fatalf("untrusted worktree ran %d subprocesses", spy.calls.Load())
	}

	// Trusted worktree: git status and archaeology both succeed.
	env.Entity.Policy.TrustedGit = true
	s2, err := gitObserver{}.Sample(context.Background(), env)
	if err != nil || s2.Transient["git.dirty"] != "false" {
		t.Fatalf("trusted worktree sample: %+v %v", s2, err)
	}
	batch, err := gitObserver{}.Page(context.Background(), env, Cursor{Adapter: "git@1", BudgetVer: 1}, 50)
	if err != nil || batch.SkippedReason != "" || len(batch.Items) == 0 {
		t.Fatalf("trusted worktree archaeology: %+v %v", batch, err)
	}
}

func TestSummarizeSampleOrdersStableBeforeTransientAndCleanLineBreaks(t *testing.T) {
	sample := Sample{
		Adapter: "host@1",
		Groups: map[string]Group{
			"identity": {Complete: true, Values: map[string]string{"host.os": "macOS 15", "host.arch": "arm64"}},
			"network":  {Complete: false, Reason: "timeout"},
		},
		Transient: map[string]string{
			"host.listen.50001": "ephemeral-proc",
			"host.uptime":       "12345",
		},
	}
	summary := SummarizeSample(sample)
	idxOS := strings.Index(summary, "- host.os=macOS 15")
	idxInc := strings.Index(summary, "- network=incomplete:timeout")
	idxTrans := strings.Index(summary, "- *host.listen.50001=ephemeral-proc")
	if idxOS < 0 || idxInc < 0 || idxTrans < 0 || !(idxOS < idxInc && idxInc < idxTrans) {
		t.Fatalf("expected stable < incomplete < transient ordering, got:\n%s", summary)
	}
	// Verify DescribeV3 truncates live blocks on line boundaries (never gluing "## Recent").
	longLive := strings.Repeat("- host.mount.aaaaaaaaaaaaaaaa.fstype=/dev/disk1s1\n", 30)
	cfg := bio.ConfigV3{DisplayName: "box", EntityKind: "machine", EntityID: strings.Repeat("a", 32), RoleKind: "primary"}
	out := bio.DescribeV3(cfg, nil, bio.LawLedger{Head: bio.EmptyLawsHead}, longLive, "", 0, 3072)
	if !strings.Contains(out, "\n## Recent\n") {
		t.Fatalf("DescribeV3 glued ## Recent onto truncated line:\n%s", out)
	}
}
