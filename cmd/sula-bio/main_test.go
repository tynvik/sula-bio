package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

func cliRun(t *testing.T, stdin string, args ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := runWithTTY(args, strings.NewReader(stdin), &out, &errb, func() bool { return true })
	return out.String(), errb.String(), code
}

func cliRunNonTTY(t *testing.T, stdin string, args ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return out.String(), errb.String(), code
}

func isolate(t *testing.T) string {
	t.Helper()
	base, err := os.MkdirTemp("", "sb-cli-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	home := filepath.Join(base, "home")
	os.MkdirAll(home, 0o700)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	t.Setenv("SULA_BIO_HOME", "")
	t.Setenv("SULA_BIO_ENTITY", "")
	t.Setenv("SULA_BIO_CONFIG", filepath.Join(base, "sula-config"))
	t.Setenv("SULA_BIO_DATA", filepath.Join(base, "sula-data"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "xdg-config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(base, "xdg-data"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(base, "xdg-cache"))
	t.Setenv("SULA_BIO_SYSTEM_ROOT", filepath.Join(base, "no-system"))
	prevLookPath := harnessLookPathOverride
	harnessLookPathOverride = func(string) (string, error) { return "", os.ErrNotExist }
	t.Cleanup(func() { harnessLookPathOverride = prevLookPath })
	return base
}

func gitRun(t *testing.T, dir string, stdin []byte, args ...string) {
	t.Helper()
	gitPath, err := safeexec.LookPath("git")
	if err != nil {
		t.Fatalf("git unavailable: %v", err)
	}
	r, w, _ := os.Pipe()
	devnull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	defer devnull.Close()
	env := append(os.Environ(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.invalid", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.invalid",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
	p, err := os.StartProcess(gitPath, append([]string{"git", "-c", "maintenance.auto=false", "-c", "gc.auto=0"}, args...), &os.ProcAttr{Dir: dir, Env: env, Files: []*os.File{r, devnull, os.Stderr}})
	r.Close()
	if err != nil {
		t.Fatal(err)
	}
	if stdin != nil {
		w.Write(stdin)
	}
	w.Close()
	st, err := p.Wait()
	if err != nil || !st.Success() {
		t.Fatalf("git %v: %v %v", args, st, err)
	}
}

func treeHash(t *testing.T, root string) string {
	t.Helper()
	h := sha256.New()
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root && os.IsNotExist(err) {
				return nil
			}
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
		t.Fatalf("treeHash(%s): %v", root, err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestCLIWriteTargetsAndInertReads(t *testing.T) {
	base := isolate(t)
	proj := filepath.Join(base, "proj")
	os.MkdirAll(proj, 0o700)
	if _, e, c := cliRun(t, "", "init", "--kind", "machine", "--name", "bench-host", "--no-archaeology", "--no-git"); c != 0 {
		t.Fatalf("host init: %s", e)
	}
	t.Chdir(proj)
	if _, e, c := cliRun(t, "", "--here", "init", "--no-git"); c != 0 {
		t.Fatalf("here init: %s", e)
	}
	snapshot := treeHash(t, base)
	writes := [][]string{
		{"tell", "--source", "human", "--title", "x", "--text", "y"},
		{"note", "--title", "x", "--body", "y"},
		{"infer", "--title", "x", "--text", "y", "--confidence", "likely", "--evidence", "entry:r-00000000000000000000000000000000"},
		{"correct", "--supersedes", "r-00000000000000000000000000000000", "--source", "human", "--title", "x", "--text", "y"},
		{"resolve", "--resolves", "a,b", "--title", "x", "--text", "y"},
		{"annotate", "--target", "r-00", "--topic", "ops"},
		{"laws", "add", "--expect-head", bio.EmptyLawsHead, "--op-id", "law-op-cli-1", "--text", "x", "--why", "y"},
		{"proposals", "accept", "--id", "p-" + strings.Repeat("0", 64), "--why", "x"},
		{"observe", "--apply"},
		{"archaeology", "--apply"},
		{"views", "rebuild"},
		{"rebind", "--mark-backup", "--why", "x"},
	}
	for _, args := range writes {
		out, errText, code := cliRun(t, "", args...)
		if code != 2 || !strings.Contains(errText, "E_ENTITY_REQUIRED") {
			t.Fatalf("%v without a target: code %d %s %s", args, code, out, errText)
		}
	}
	for _, args := range [][]string{{"describe", "--no-refresh"}, {"recall", "--no-refresh"}, {"laws", "show"}, {"status"}, {"doctor"}, {"context"},
		{"--entity", "@here", "recall", "--no-refresh"}, {"--entity", "@host", "laws", "log"}, {"--entity", "@here", "proposals", "list"}} {
		if _, e, c := cliRun(t, "", args...); c != 0 {
			t.Fatalf("%v: %d %s", args, c, e)
		}
	}
	if after := treeHash(t, base); after != snapshot {
		t.Fatal("rejected writes or --no-refresh reads changed bytes on disk")
	}
	out, e, c := cliRun(t, "", "--entity", "@here", "--json", "tell", "--source", "human", "--title", "Bench PSU is 12V", "--text", "measured", "--idempotency-key", "cli-key-0001")
	if c != 0 || !strings.Contains(out, `"id":"k-`) {
		t.Fatalf("explicit write: %d %s %s", c, out, e)
	}
	if _, e, c := cliRun(t, "", "--entity", "@here", "tell", "--source", "human", "--title", "Bench PSU is 24V", "--text", "measured", "--idempotency-key", "cli-key-0001"); c != 3 || !strings.Contains(e, "E_IDEMPOTENCY_CONFLICT") {
		t.Fatalf("conflict exit: %d %s", c, e)
	}
	if out, _, c := cliRun(t, "", "--entity", "@here", "--json", "observe", "--precheck"); c != 0 && c != 10 {
		t.Fatalf("precheck exit %d %s", c, out)
	}
}

func TestCLIForkRebindAndLegacyRefusal(t *testing.T) {
	base := isolate(t)
	src := filepath.Join(base, "src", ".sula-bio")
	os.MkdirAll(filepath.Dir(src), 0o700)
	if _, e, c := cliRun(t, "", "--home", src, "init", "--kind", "device", "--name", "rig", "--no-git"); c != 0 {
		t.Fatal(e)
	}
	before := treeHash(t, src)
	fork := filepath.Join(base, "fork", ".sula-bio")
	os.MkdirAll(filepath.Dir(fork), 0o700)
	out, e, c := cliRun(t, "", "--json", "--root", src, "--home", fork, "init", "--fork-from", "@id:"+readID(t, src), "--why", "second rig", "--no-git")
	if c != 0 {
		t.Fatalf("fork: %s %s", out, e)
	}
	var res struct {
		EntityID string `json:"entity_id"`
	}
	json.Unmarshal([]byte(out), &res)
	if res.EntityID == readID(t, src) || treeHash(t, src) != before {
		t.Fatal("fork reused the ID or touched the source")
	}
	if _, e, c := cliRun(t, "", "--home", fork, "register", "--alias", "rig-two"); c != 0 {
		t.Fatal(e)
	}
	if out, _, c := cliRun(t, "", "context"); c != 0 || !strings.Contains(out, "rig-two") {
		t.Fatalf("registered alias missing: %s", out)
	}
	if _, e, c := cliRun(t, "", "--entity", "rig-two", "rebind", "--mark-backup", "--why", "cold spare"); c != 0 {
		t.Fatal(e)
	}
	if _, e, c := cliRun(t, "", "--entity", "rig-two", "tell", "--source", "human", "--title", "x", "--text", "y"); c != 3 || !strings.Contains(e, "E_ENTITY_READONLY_ROLE") {
		t.Fatalf("backup write: %d %s", c, e)
	}
	legacy := filepath.Join(base, "legacy")
	os.MkdirAll(filepath.Join(legacy, "entries"), 0o700)
	os.WriteFile(filepath.Join(legacy, "bio.json"), []byte(`{"schema_version":"0.2","machine_id":"0123456789abcdef0123456789abcdef","name":"old","mode":"personal","created_at":"2026-01-01T00:00:00Z","peers":[]}`), 0o600)
	os.WriteFile(filepath.Join(legacy, "laws.md"), []byte("# Standing Laws\n"), 0o600)
	os.WriteFile(filepath.Join(legacy, "laws.history.jsonl"), nil, 0o600)
	legacyBefore := treeHash(t, legacy)
	if _, e, c := cliRun(t, "", "--home", legacy, "note", "--title", "x", "--body", "y"); c != 3 || !strings.Contains(e, "E_FORMAT_TOO_OLD") {
		t.Fatalf("legacy write: %d %s", c, e)
	}
	if _, e, c := cliRun(t, "", "--home", legacy, "describe"); c != 3 || !strings.Contains(e, "E_FORMAT_TOO_OLD") {
		t.Fatalf("legacy read must fail closed: %d %s", c, e)
	}
	if treeHash(t, legacy) != legacyBefore {
		t.Fatal("legacy ledger changed")
	}
}

func readID(t *testing.T, path string) string {
	t.Helper()
	h, err := store.OpenHome(path, false, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	cfg, err := bio.LoadConfigV3(h.Root())
	if err != nil {
		t.Fatal(err)
	}
	return cfg.EntityID
}

// T16: 10,000 real commits; init with trusted archaeology within 5 s;
// resumable paging without duplicates; force-push resets the cursor.
func TestTenThousandCommitArchaeology(t *testing.T) {
	base := isolate(t)
	repo := filepath.Join(base, "repo")
	os.MkdirAll(repo, 0o700)
	gitRun(t, repo, nil, "init", "-q", "-b", "main")
	var stream bytes.Buffer
	start := time.Date(2024, 1, 1, 0, 0, 0, 0, time.FixedZone("", 8*3600)).Unix()
	for i := 1; i <= 10_000; i++ {
		fmt.Fprintf(&stream, "commit refs/heads/main\nmark :%d\ncommitter a <a@example.invalid> %d +0000\ndata %d\ncommit %05d\n", i, start+int64(i)*60, len(fmt.Sprintf("commit %05d", i)), i)
		if i > 1 {
			fmt.Fprintf(&stream, "from :%d\n", i-1)
		}
		fmt.Fprintf(&stream, "M 644 inline go.mod\ndata %d\nmodule m%05d\n\n", len(fmt.Sprintf("module m%05d\n", i)), i)
	}
	gitRun(t, repo, stream.Bytes(), "fast-import", "--quiet")
	gitRun(t, repo, nil, "checkout", "-q", "main")
	gitRun(t, repo, nil, "tag", "light-1", "main~10")
	gitRun(t, repo, nil, "tag", "-a", "v1.0.0", "-m", "release", "main~5000")
	ledger := filepath.Join(base, "ledger")
	began := time.Now()
	out, e, c := cliRun(t, "", "--json", "--home", ledger, "init", "--kind", "project", "--subject", repo, "--trusted-git", "--no-git")
	elapsed := time.Since(began)
	if c != 0 {
		t.Fatalf("init: %s %s", out, e)
	}
	maxInitElapsed := 5*time.Second + 500*time.Millisecond
	if runtime.GOOS == "windows" {
		maxInitElapsed = 15 * time.Second
	}
	if elapsed > maxInitElapsed {
		t.Fatalf("init took %v (limit %v)", elapsed, maxInitElapsed)
	}
	traces := func() map[string]bio.EntryV3 {
		h, _ := store.OpenHome(ledger, false, "")
		defer h.Close()
		cfg, _ := bio.LoadConfigV3(h.Root())
		entries, err := bio.EnumerateEntries(h.Root(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bio.EntryV3{}
		for _, en := range entries {
			if en.KeyNS == "trace" {
				if _, dup := m[en.ID]; dup {
					t.Fatalf("duplicate trace ID %s", en.ID)
				}
				m[en.ID] = en
			}
		}
		return m
	}
	first := traces()
	if len(first) == 0 || len(first) > 201 {
		t.Fatalf("init traces %d", len(first))
	}
	for _, en := range first {
		isCommit := false
		for _, ref := range en.EvidenceRefs {
			if strings.HasPrefix(ref, "git-commit:") {
				isCommit = true
			}
		}
		if isCommit && en.EventTime.Time != "" && !strings.HasSuffix(en.EventTime.Time, "Z") && !strings.HasSuffix(en.EventTime.Time, "+00:00") {
			t.Fatalf("committer zone lost: %s", en.EventTime.Time)
		}
	}
	// Interrupted run (tiny budget) followed by a resumed run (--timeout per spec §4.5).
	cliRun(t, "", "--home", ledger, "archaeology", "--apply", "--max", "300", "--timeout", "50ms")
	if _, e, c := cliRun(t, "", "--home", ledger, "archaeology", "--apply", "--max", "300", "--timeout", "180s"); c != 0 {
		t.Fatalf("resume: %s", e)
	}
	second := traces()
	if len(second) <= len(first) {
		t.Fatalf("resume made no progress: %d -> %d", len(first), len(second))
	}
	out, _, _ = cliRun(t, "", "--json", "--home", ledger, "archaeology", "--max", "5")
	// Force-push: replace history so the saved cursor's next OID disappears.
	gitRun(t, repo, nil, "checkout", "-q", "--orphan", "rewritten")
	gitRun(t, repo, nil, "commit", "-q", "-m", "rewritten root")
	gitRun(t, repo, nil, "branch", "-q", "-D", "main")
	gitRun(t, repo, nil, "branch", "-q", "-m", "main")
	gitRun(t, repo, nil, "tag", "-d", "v1.0.0")
	gitRun(t, repo, nil, "tag", "-d", "light-1")
	gitRun(t, repo, nil, "reflog", "expire", "--expire=now", "--all")
	gitRun(t, repo, nil, "gc", "-q", "--prune=now")
	out, e, c = cliRun(t, "", "--json", "--home", ledger, "archaeology", "--apply", "--max", "50")
	if c != 0 || !strings.Contains(out, "missing-oid") {
		t.Fatalf("force-push reset: %d %s %s", c, out, e)
	}
	t.Logf("init with 10k commits in %v; %d traces after init, %d after resume; force-push reported missing-oid", elapsed, len(first), len(second))
}

func TestCLIStatusExitCodes(t *testing.T) {
	base := isolate(t)
	ledger := filepath.Join(base, "l")
	if _, e, c := cliRun(t, "", "--home", ledger, "init", "--kind", "custom", "--name", "x", "--no-git"); c != 0 {
		t.Fatal(e)
	}
	if _, _, c := cliRun(t, "", "--home", ledger, "status"); c != 0 {
		t.Fatalf("healthy status exit %d", c)
	}
	// Tamper a law-event@4 file to trigger a structure error (exit 5).
	if _, e, c := cliRun(t, "", "--home", ledger, "laws", "add", "--text", "Keep integrity", "--why", "test"); c != 0 {
		t.Fatal(e)
	}
	lawFiles, _ := filepath.Glob(filepath.Join(ledger, "laws", "events", "*", "*.json"))
	if len(lawFiles) != 1 {
		t.Fatalf("expected 1 law event file, got %v", lawFiles)
	}
	origLaw, _ := os.ReadFile(lawFiles[0])
	os.WriteFile(lawFiles[0], []byte(strings.Replace(string(origLaw), "Keep integrity", "Tampered!", 1)), 0o600)
	if _, _, c := cliRun(t, "", "--home", ledger, "status"); c != 5 {
		t.Fatalf("structure error exit %d", c)
	}
	if _, _, c := cliRun(t, "", "--home", ledger, "doctor", "--fix"); c != 5 {
		t.Fatalf("doctor must refuse tampered law event: %d", c)
	}
	os.WriteFile(lawFiles[0], origLaw, 0o600)
	if _, _, c := cliRun(t, "", "--home", ledger, "doctor"); c != 0 {
		t.Fatalf("doctor after restore %d", c)
	}
	_ = context.Background()
}

func TestPhase2P0ProjectWorkflowFixes(t *testing.T) {
	base := isolate(t)
	repo := filepath.Join(base, "proj")
	os.MkdirAll(repo, 0o700)
	gitRun(t, repo, nil, "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module demo\n"), 0o600)
	gitRun(t, repo, nil, "add", "go.mod")
	gitRun(t, repo, nil, "commit", "-q", "-m", "initial")

	t.Chdir(repo)
	// P0-1: --here init inside parent Git repo skips nested .sula-bio/.git.
	// P0-4: without --trusted-git, init explicitly reports skipped git@1.
	initOut, initErr, code := cliRun(t, "", "--here", "init", "--name", "demo")
	if code != 0 {
		t.Fatalf("here init: %d %s %s", code, initOut, initErr)
	}
	if !strings.Contains(initOut, "skipped git@1: untrusted-git") {
		t.Fatalf("init should report skipped git@1 reason, got: %s", initOut)
	}
	if _, err := os.Stat(filepath.Join(repo, ".sula-bio", ".git")); !os.IsNotExist(err) {
		t.Fatalf("nested .sula-bio/.git should not exist inside parent Git repo")
	}
	// Parent git add .sula-bio must succeed cleanly.
	gitRun(t, repo, nil, "add", ".sula-bio")

	// Standard 1.0: bio.json is pure immutable entity@1; runtime config opened via OpenConfig has relative ".." and read_refresh=false.
	rawBio, err := os.ReadFile(filepath.Join(repo, ".sula-bio", "bio.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawBio), `"format":"sula-bio/entity@1"`) {
		t.Fatalf("expected Standard 1.0 entity@1 bio.json, got:\n%s", rawBio)
	}
	hDemo, err := store.OpenHome(filepath.Join(repo, ".sula-bio"), false, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := bio.OpenConfig(hDemo)
	hDemo.Close()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AttachedTo.Type != "path" || cfg.AttachedTo.Path != ".." {
		t.Fatalf("attached_to = %+v, want path '..'", cfg.AttachedTo)
	}
	if cfg.Policy.ReadRefresh {
		t.Fatal("local_attachment ledger should default to read_refresh=false")
	}

	// P0-1 status: recognizes parent Git tracking.
	stOut, stErr, code := cliRun(t, "", "--entity", "@here", "status")
	if code != 0 || !strings.Contains(stOut, "git=true(parent)") {
		t.Fatalf("status parent git: code=%d out=%q err=%q", code, stOut, stErr)
	}

	// P0-5: modifying go.mod and running describe (without --no-refresh) does not write dirty files.
	beforeLedger := treeHash(t, filepath.Join(repo, ".sula-bio"))
	os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module demo\n\ngo 1.27\n"), 0o600)
	if out, errText, code := cliRun(t, "", "--entity", "@here", "describe"); code != 0 {
		t.Fatalf("describe: %d %s %s", code, out, errText)
	}
	if afterLedger := treeHash(t, filepath.Join(repo, ".sula-bio")); afterLedger != beforeLedger {
		t.Fatal("describe dirtied embedded project ledger despite read_refresh=false")
	}
	// Explicit observe --apply resolves ".." and commits the change.
	if out, errText, code := cliRun(t, "", "--entity", "@here", "observe", "--apply"); code != 0 || !strings.Contains(out, "manifests.go.mod") {
		t.Fatalf("observe --apply: %d %s %s", code, out, errText)
	}

	// P0-1 --own-git: explicitly allows nested .sula-bio/.git when requested.
	repo2 := filepath.Join(base, "proj-own")
	os.MkdirAll(repo2, 0o700)
	gitRun(t, repo2, nil, "init", "-q", "-b", "main")
	t.Chdir(repo2)
	if out, errText, code := cliRun(t, "", "--here", "init", "--own-git", "--no-archaeology"); code != 0 {
		t.Fatalf("own-git init: %d %s %s", code, out, errText)
	}
	if _, err := os.Stat(filepath.Join(repo2, ".sula-bio", ".git")); err != nil {
		t.Fatalf("--own-git did not create nested .git: %v", err)
	}
}

func TestPhase2P1AndP2UXFixes(t *testing.T) {
	base := isolate(t)
	t.Chdir(base)

	// P1-1: --help, help <cmd>, and group --help all exit 0 with empty stderr.
	helpCmds := [][]string{
		{"--help"},
		{"help"},
		{"help", "init"},
		{"init", "--help"},
		{"laws", "--help"},
		{"laws", "add", "--help"},
		{"proposals", "--help"},
		{"guard", "--help"},
		{"redact", "--help"},
		{"views", "--help"},
		{"topics", "--help"},
		{"signal", "--help"},
		{"attach", "--help"},
		{"mcp", "--help"},
	}
	for _, args := range helpCmds {
		out, errText, code := cliRun(t, "", args...)
		if code != 0 || strings.TrimSpace(out) == "" || errText != "" {
			t.Fatalf("%v: code=%d out=%q err=%q", args, code, out, errText)
		}
	}

	// P1-6: empty context shows onboarding guidance in human mode and empty array in JSON.
	ctxHuman, _, code := cliRun(t, "", "context")
	if code != 0 || !strings.Contains(ctxHuman, "sula-bio --here init") {
		t.Fatalf("empty context human: %d %q", code, ctxHuman)
	}
	ctxJSON, _, code := cliRun(t, "", "--json", "context")
	if code != 0 || !strings.Contains(ctxJSON, `"entities":[]`) {
		t.Fatalf("empty context json: %d %q", code, ctxJSON)
	}

	// Set up host + project + fake ~/.claude to test harness advisory scoping.
	os.MkdirAll(filepath.Join(os.Getenv("HOME"), ".claude"), 0o700)
	if _, e, c := cliRun(t, "", "init", "--kind", "machine", "--name", "host-box", "--no-archaeology", "--no-git"); c != 0 {
		t.Fatalf("host init: %s", e)
	}
	proj := filepath.Join(base, "app")
	os.MkdirAll(proj, 0o700)
	t.Chdir(proj)
	if _, e, c := cliRun(t, "", "--here", "init", "--name", "app", "--no-git"); c != 0 {
		t.Fatalf("here init: %s", e)
	}

	// P1-6: @here doctor suppresses global harness advisories unless --check-harnesses is set.
	docHere, _, c := cliRun(t, "", "--entity", "@here", "doctor")
	if c != 0 || strings.Contains(docHere, "advisory: harness") {
		t.Fatalf("@here doctor should not emit harness advisories: code=%d %s", c, docHere)
	}
	docCheck, _, c := cliRun(t, "", "--entity", "@here", "doctor", "--check-harnesses")
	if c != 0 || !strings.Contains(docCheck, "advisory: harness claude") {
		t.Fatalf("@here doctor --check-harnesses should report claude: code=%d %s", c, docCheck)
	}
	docHost, _, c := cliRun(t, "", "--entity", "@host", "doctor")
	if c != 0 || !strings.Contains(docHost, "advisory: harness claude") {
		t.Fatalf("@host doctor should report claude: code=%d %s", c, docHost)
	}

	// P1-3: recall --id and --verbose render full body and metadata.
	recOut, e, c := cliRun(t, "", "--entity", "@here", "--json", "tell", "--source", "human", "--topic", "custom-topic", "--tags", "alpha,beta",
		"--title", "Detailed decision", "--text", "Line one of body.\nLine two of body.", "--idempotency-key", "ux-key-0001")
	if c != 0 {
		t.Fatalf("tell: %s", e)
	}
	var rec struct {
		ID string `json:"id"`
	}
	json.Unmarshal([]byte(recOut), &rec)
	fullRecall, _, c := cliRun(t, "", "--entity", "@here", "recall", "--id", rec.ID[:12])
	if c != 0 || !strings.Contains(fullRecall, "Line one of body.") || !strings.Contains(fullRecall, "tags:") || !strings.Contains(fullRecall, "alpha, beta") {
		t.Fatalf("recall --id full output missing body/meta: %s", fullRecall)
	}
	verboseRecall, _, c := cliRun(t, "", "--entity", "@here", "recall", "--verbose", "--limit", "5")
	if c != 0 || !strings.Contains(verboseRecall, "Line two of body.") {
		t.Fatalf("recall --verbose missing body: %s", verboseRecall)
	}

	// P1-7: describe --mode full expands over compact.
	compactDesc, _, c := cliRun(t, "", "--entity", "@here", "describe")
	if c != 0 {
		t.Fatal("compact describe failed")
	}
	fullDesc, _, c := cliRun(t, "", "--entity", "@here", "describe", "--mode", "full")
	if c != 0 || fullDesc == compactDesc || !strings.Contains(fullDesc, "ledger:") || !strings.Contains(fullDesc, "custom-topic") {
		t.Fatalf("describe --mode full did not expand:\ncompact:\n%s\nfull:\n%s", compactDesc, fullDesc)
	}

	// Standard 1.0: topics derive dynamically from active entries (bio.json is immutable).
	topicsOut, _, c := cliRun(t, "", "--entity", "@here", "topics", "list")
	if c != 0 || !strings.Contains(topicsOut, "custom-topic") {
		t.Fatalf("topics list: %d %s", c, topicsOut)
	}
	if _, _, c := cliRun(t, "", "--entity", "@here", "topics", "add", "Invalid_Topic"); c != 2 {
		t.Fatalf("topics add should fail with exit 2 in Standard 1.0, got %d", c)
	}

	// P1-5 & P1-7: rebind --why writes an audit event and outputs human text.
	rebindOut, e, c := cliRun(t, "", "--entity", "@here", "rebind", "--read-refresh", "true", "--why", "audit trail verification")
	if c != 0 || !strings.HasPrefix(rebindOut, "rebound ") {
		t.Fatalf("rebind human output: %d %q %q", c, rebindOut, e)
	}
	auditRecall, _, c := cliRun(t, "", "--entity", "@here", "recall", "--query", "audit trail verification", "--verbose")
	if c != 0 || !strings.Contains(auditRecall, "why: audit trail verification") || !strings.Contains(auditRecall, "read_refresh: false -> true") {
		t.Fatalf("rebind audit event missing: %s", auditRecall)
	}

	// P1-7: views rebuild outputs human text (not bare JSON) while --json stays structured.
	viewsOut, e, c := cliRun(t, "", "--entity", "@here", "views", "rebuild")
	if c != 0 || !strings.HasPrefix(viewsOut, "rebuilt views:") {
		t.Fatalf("views rebuild human: %d %q %q", c, viewsOut, e)
	}
	viewsCheckOut, e, c := cliRun(t, "", "--entity", "@here", "views", "rebuild", "--check")
	if c != 0 || !strings.HasPrefix(viewsCheckOut, "views ok:") {
		t.Fatalf("views check human: %d %q %q", c, viewsCheckOut, e)
	}
}

func TestUsageBannerUsesDynamicVersion(t *testing.T) {
	want := "sula-bio — Sula Bio " + usageVersionLabel()
	out, _, code := cliRun(t, "", "help")
	if code != 0 || !strings.HasPrefix(out, want+" entity memory") || strings.Contains(out, "Sula Bio v1.1") {
		t.Fatalf("unexpected help banner (code=%d): %q", code, out)
	}
	outAll, _, code := cliRun(t, "", "help", "--all")
	if code != 0 || !strings.HasPrefix(outAll, want+" full command reference") || strings.Contains(outAll, "Sula Bio v1.1") {
		t.Fatalf("unexpected help --all banner (code=%d): %q", code, outAll)
	}
}

func TestCLIZeroOracleErrorRemediation(t *testing.T) {
	// 1. Exact recoverable whitelist mapping.
	wantHints := map[string]string{
		bio.ErrEntityRequired:  "sula-bio context",
		bio.ErrHereAmbiguous:   "sula-bio --entity <id-or-dir> status",
		bio.ErrExpectRev:       "sula-bio status --json",
		bio.ErrLawsContested:   "sula-bio laws show",
		bio.ErrDetachedHead:    "sula-bio journal status",
		bio.ErrTrustUnapproved: "sula-bio trust list",
		bio.ErrFormatTooOld:    "sula-bio migrate --dry-run",
		bio.ErrFSReadOnly:      "sula-bio doctor",
	}
	for code, want := range wantHints {
		if got := cliNextStepHint(code, "tell"); got != want {
			t.Fatalf("cliNextStepHint(%s) = %q, want %q", code, got, want)
		}
		// Human stderr includes "  Next step: <hint>" and never interpolates unsanitized detail/paths.
		var outBuf, errBuf bytes.Buffer
		c := &cli{stdout: &outBuf, stderr: &errBuf, subcmd: "tell"}
		err := &bio.Error{
			Code:    code,
			Message: "simulated error",
			Detail:  map[string]any{"path": "/secret/path/should/not/be/interpolated"},
		}
		rc := c.exit(err)
		if rc != exitCode(code) {
			t.Fatalf("exit(%s) code = %d, want %d", code, rc, exitCode(code))
		}
		errStr := errBuf.String()
		if !strings.Contains(errStr, "sula-bio: "+code+": ") {
			t.Fatalf("human stderr missing code prefix for %s: %q", code, errStr)
		}
		nextLine := "  Next step: " + want + "\n"
		if !strings.Contains(errStr, nextLine) {
			t.Fatalf("human stderr missing %q for %s: %q", nextLine, code, errStr)
		}
		// Extract the Next step line specifically and verify no detail interpolation.
		for _, ln := range strings.Split(errStr, "\n") {
			if strings.HasPrefix(ln, "  Next step:") && strings.Contains(ln, "/secret/path") {
				t.Fatalf("next step interpolated unsanitized path: %q", ln)
			}
		}

		// JSON output includes "next_step" alongside ok/code/message/detail.
		outBuf.Reset()
		errBuf.Reset()
		cJSON := &cli{g: globals{json: true}, stdout: &outBuf, stderr: &errBuf, subcmd: "tell"}
		if rc := cJSON.exit(err); rc != exitCode(code) {
			t.Fatalf("json exit(%s) code = %d, want %d", code, rc, exitCode(code))
		}
		var env map[string]any
		if uErr := json.Unmarshal(outBuf.Bytes(), &env); uErr != nil {
			t.Fatalf("invalid json error output for %s: %v (%s)", code, uErr, outBuf.String())
		}
		if env["ok"] != false || env["code"] != code || env["next_step"] != want {
			t.Fatalf("unexpected json error envelope for %s: %+v", code, env)
		}
	}

	// 2. Zero-oracle redline: existence/tenant/scope/erasure codes MUST NEVER emit Next step / next_step.
	zeroOracleCodes := []string{
		bio.ErrErased,
		bio.ErrEntityNotFound,
		bio.ErrTenantIsolation,
		bio.ErrPeerScopeDenied,
		bio.ErrUnauthorizedPurge,
		bio.ErrPeerUnauthorized,
	}
	for _, code := range zeroOracleCodes {
		if got := cliNextStepHint(code, "recall"); got != "" {
			t.Fatalf("zero-oracle violation: cliNextStepHint(%s) = %q, want empty", code, got)
		}
		var outBuf, errBuf bytes.Buffer
		c := &cli{stdout: &outBuf, stderr: &errBuf, subcmd: "recall"}
		c.exit(&bio.Error{Code: code, Message: "denied"})
		if strings.Contains(errBuf.String(), "Next step:") {
			t.Fatalf("zero-oracle human stderr leaked Next step for %s: %q", code, errBuf.String())
		}
		outBuf.Reset()
		errBuf.Reset()
		cJSON := &cli{g: globals{json: true}, stdout: &outBuf, stderr: &errBuf, subcmd: "recall"}
		cJSON.exit(&bio.Error{Code: code, Message: "denied"})
		if strings.Contains(outBuf.String(), "next_step") {
			t.Fatalf("zero-oracle json leaked next_step key for %s: %s", code, outBuf.String())
		}
	}

	// 3. End-to-end CLI check: real E_ENTITY_REQUIRED emits Next step; real E_ENTITY_NOT_FOUND does not.
	base := isolate(t)
	proj := filepath.Join(base, "proj-remed")
	_ = os.MkdirAll(proj, 0o700)
	if _, e, c := cliRun(t, "", "init", "--kind", "machine", "--name", "host-r", "--no-archaeology", "--no-git"); c != 0 {
		t.Fatalf("host init: %s", e)
	}
	t.Chdir(proj)
	if _, e, c := cliRun(t, "", "--here", "init", "--no-git"); c != 0 {
		t.Fatalf("here init: %s", e)
	}
	_, errText, code := cliRun(t, "", "tell", "--source", "human", "--title", "t", "--text", "body")
	if code != 2 || !strings.Contains(errText, "E_ENTITY_REQUIRED") || !strings.Contains(errText, "  Next step: sula-bio context\n") {
		t.Fatalf("expected E_ENTITY_REQUIRED with Next step, got code=%d stderr=%q", code, errText)
	}
	jsonOut, _, code := cliRun(t, "", "--json", "tell", "--source", "human", "--title", "t", "--text", "body")
	if code != 2 || !strings.Contains(jsonOut, `"next_step":"sula-bio context"`) {
		t.Fatalf("expected json next_step for E_ENTITY_REQUIRED, got code=%d stdout=%q", code, jsonOut)
	}
	jsonNF, errNF, code := cliRun(t, "", "--json", "--entity", "does-not-exist-entity", "status")
	if code != 2 || strings.Contains(jsonNF, "next_step") || strings.Contains(errNF, "Next step:") {
		t.Fatalf("zero-oracle E_ENTITY_NOT_FOUND leaked hint: code=%d out=%q err=%q", code, jsonNF, errNF)
	}
}
