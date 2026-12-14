package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/safeexec"
)

func TestV112OnboardFreshRepoWithSimulatedHistory(t *testing.T) {
	gitBin, err := safeexec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}

	tmp := t.TempDir()
	fakeHome := filepath.Join(tmp, "home")
	dataDir := filepath.Join(tmp, "data")
	cfgDir := filepath.Join(tmp, "config")
	repoDir := filepath.Join(tmp, "demo-service")
	os.MkdirAll(fakeHome, 0o700)
	os.MkdirAll(dataDir, 0o700)
	os.MkdirAll(cfgDir, 0o700)
	os.MkdirAll(repoDir, 0o700)

	runGit := func(args ...string) {
		t.Helper()
		devnull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
		if devnull != nil {
			defer devnull.Close()
		}
		env := append(os.Environ(),
			"GIT_AUTHOR_NAME=Test Dev",
			"GIT_AUTHOR_EMAIL=dev@example.com",
			"GIT_COMMITTER_NAME=Test Dev",
			"GIT_COMMITTER_EMAIL=dev@example.com",
		)
		p, err := os.StartProcess(gitBin, append([]string{"git"}, args...), &os.ProcAttr{
			Dir:   repoDir,
			Env:   env,
			Files: []*os.File{devnull, devnull, os.Stderr},
		})
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		st, err := p.Wait()
		if err != nil || !st.Success() {
			t.Fatalf("git %v: st=%v err=%v", args, st, err)
		}
	}
	runGit("init", "-b", "main")
	os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# demo-service\n"), 0o644)
	runGit("add", "README.md")
	runGit("commit", "-m", "init: initial demo-service scaffold")
	os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644)
	runGit("add", "main.go")
	runGit("commit", "-m", "feat: add release v0.1.0 baseline")
	runGit("tag", "-a", "v0.1.0", "-m", "Release v0.1.0")

	claudeDir := filepath.Join(fakeHome, ".claude", "projects", "demo-service")
	os.MkdirAll(claudeDir, 0o700)
	transcript := strings.Join([]string{
		fmt.Sprintf(`{"type":"user","sessionId":"sim-onboard-1","uuid":"u1","timestamp":"2026-12-14T09:00:00Z","cwd":%q,"message":{"role":"user","content":"Always run go test -race before merging changes in demo-service; never skip race detector."}}`, repoDir),
		fmt.Sprintf(`{"type":"assistant","sessionId":"sim-onboard-1","uuid":"a1","timestamp":"2026-12-14T09:00:10Z","cwd":%q,"message":{"role":"assistant","content":"Acknowledged, I ran go test without -race."}}`, repoDir),
		fmt.Sprintf(`{"type":"user","sessionId":"sim-onboard-1","uuid":"u2","timestamp":"2026-12-14T09:00:20Z","cwd":%q,"message":{"role":"user","content":"Wrong! Don't drop -race when running go test in demo-service. Always keep -race enabled."}}`, repoDir),
	}, "\n") + "\n"
	os.WriteFile(filepath.Join(claudeDir, "sim-onboard-1.jsonl"), []byte(transcript), 0o600)

	origWD, _ := os.Getwd()
	if err := os.Chdir(repoDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("SULA_BIO_DATA", dataDir)
	t.Setenv("SULA_BIO_CONFIG", cfgDir)

	var stdout, stderr bytes.Buffer
	code := run([]string{"onboard", "--no-setup", "--harvest-timeout", "10s"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("sula-bio onboard failed (code=%d): stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "◎ demo-service") {
		t.Fatalf("expected Portrait v2 header in onboard output:\n%s", out)
	}
	if !strings.Contains(out, "onboard: initialized demo-service") {
		t.Fatalf("expected English onboarding summary:\n%s", out)
	}
	if !strings.Contains(out, "next: sula-bio recall --ore top") {
		t.Fatalf("expected next-step hint in onboard output:\n%s", out)
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--json", "onboard", "--no-setup", "--harvest-timeout", "10s"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("second sula-bio onboard --json failed (code=%d): %s", code, stderr.String())
	}
	var rep onboardReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("parse onboard json: %v\nraw=%s", err, stdout.String())
	}
	if !rep.Reused || rep.Created {
		t.Fatalf("expected second onboard run to reuse ledger idempotently: %+v", rep)
	}
	if rep.SessionsCount < 1 || rep.TurnsCount < 3 {
		t.Fatalf("expected simulated session transcript harvested (sessions>=1, turns>=3), got sessions=%d turns=%d", rep.SessionsCount, rep.TurnsCount)
	}
	if rep.OreDirectives+rep.VisitorTraps+rep.OreVeins == 0 {
		t.Fatalf("expected ore@2 prospecting to extract directives/traps/veins from simulated history, got %+v", rep)
	}
	if rep.Archaeology.Created != 0 || rep.Archaeology.Replayed == 0 {
		t.Fatalf("expected idempotent milestone replay on second onboard run, got %+v", rep.Archaeology)
	}

	repoDir2 := filepath.Join(tmp, "demo-bootstrap")
	os.MkdirAll(repoDir2, 0o700)
	if err := os.Chdir(repoDir2); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"init", "--bootstrap", "--no-setup", "--name", "demo-bootstrap"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("init --bootstrap failed (code=%d): stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	if !strings.Contains(stdout.String(), "◎ demo-bootstrap") || !strings.Contains(stdout.String(), "onboard: initialized demo-bootstrap") {
		t.Fatalf("init --bootstrap did not render onboard Portrait v2:\n%s", stdout.String())
	}
}
