package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

const harvestSubprocEnv = "SULA_BIO_TEST_HARVEST_SUBPROC"

// TestHarvestSubprocessHelper runs inside a child OS process spawned via
// os.StartProcess(os.Args[0], ...) so tests can verify real kernel flock release
// on SIGKILL and real SIGTERM prompt shutdown without importing os/exec.
func TestHarvestSubprocessHelper(t *testing.T) {
	mode := os.Getenv(harvestSubprocEnv)
	if mode == "" {
		return
	}
	switch mode {
	case "hold_lock":
		// Acquire `.harvest_due.lock` inside `harvest --due` while reading a blocking
		// FIFO/pipe or large synthetic set, signaling READY once started.
		argsStr := os.Getenv("SULA_BIO_TEST_HARVEST_ARGS")
		args := strings.Split(argsStr, "\x1f")
		_, _ = io.WriteString(os.Stdout, "READY\n")
		code := runWithTTY(args, strings.NewReader(""), os.Stdout, os.Stderr, func() bool { return false })
		os.Exit(code)
	case "hold_flock_wait":
		lockPath := os.Getenv("SULA_BIO_TEST_LOCK_PATH")
		unlock, acquired, err := store.LockFile(context.Background(), lockPath, 0o600, true)
		if err != nil || !acquired {
			os.Exit(2)
		}
		defer unlock()
		_, _ = io.WriteString(os.Stdout, "READY\n")
		// Block until killed (SIGKILL) or stdin closes so parent tests real cross-process
		// contention and kernel auto-release on abrupt termination.
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
}

func spawnTestSubprocess(t *testing.T, extraEnv []string, testName string) (*os.Process, *os.File, *os.File) {
	t.Helper()
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		_ = rOut.Close()
		_ = wOut.Close()
		t.Fatal(err)
	}
	env := append(os.Environ(), extraEnv...)
	proc, err := os.StartProcess(os.Args[0], []string{os.Args[0], "-test.run=^" + testName + "$"}, &os.ProcAttr{
		Env:   env,
		Files: []*os.File{os.Stdin, wOut, wErr},
	})
	_ = wOut.Close()
	_ = wErr.Close()
	if err != nil {
		_ = rOut.Close()
		_ = rErr.Close()
		t.Fatalf("StartProcess: %v", err)
	}
	return proc, rOut, rErr
}

// TestCLIHarvestDueCrossProcessLockAndCrashRelease verifies:
//  1. While a separate OS process holds `.harvest_due.lock`, `sula-bio --json harvest --due`
//     exits 0 immediately with `{"status":"skipped_locked","skipped_locked":true}`.
//  2. When the lock-holding child process is killed (`SIGKILL`), the OS kernel automatically
//     releases `.harvest_due.lock` and the next `sula-bio --json harvest --due` succeeds.
func TestCLIHarvestDueCrossProcessLockAndCrashRelease(t *testing.T) {
	base := isolate(t)
	home := os.Getenv("HOME")
	dataDir := os.Getenv("SULA_BIO_DATA")
	proj := filepath.Join(base, "synth-cli-lock")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(proj)
	if _, e, c := cliRun(t, "", "--here", "init", "--name", "synth-cli-lock", "--no-git"); c != 0 {
		t.Fatalf("init: %s", e)
	}

	// Seed 5 synthetic transcripts to project once the lock holder is killed.
	cdir := filepath.Join(home, ".claude", "projects", "lock-bench")
	if err := os.MkdirAll(cdir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		line := fmt.Sprintf(`{"type":"user","sessionId":"cp-lock-%04d","uuid":"u-%d","timestamp":"2026-12-28T02:00:00Z","cwd":%q,"message":{"role":"user","content":"Synthetic note %d for cross-process lock verification."}}`+"\n",
			i, i, proj, i)
		if err := os.WriteFile(filepath.Join(cdir, fmt.Sprintf("f-%04d.jsonl", i)), []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	lockFile := filepath.Join(dataDir, "spool", ".harvest_due.lock")
	rIn, wIn, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = rIn.Close()
		_ = wIn.Close()
	}()
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rOut.Close() }()
	env := append(os.Environ(),
		harvestSubprocEnv+"=hold_flock_wait",
		"SULA_BIO_TEST_LOCK_PATH="+lockFile,
	)
	proc, err := os.StartProcess(os.Args[0], []string{os.Args[0], "-test.run=^TestHarvestSubprocessHelper$"}, &os.ProcAttr{
		Env:   env,
		Files: []*os.File{rIn, wOut, os.Stderr},
	})
	_ = wOut.Close()
	if err != nil {
		t.Fatalf("StartProcess: %v", err)
	}

	// Wait until child acquires `.harvest_due.lock` and writes READY.
	readyBuf := make([]byte, 6)
	if _, err := io.ReadFull(rOut, readyBuf); err != nil {
		_ = proc.Kill()
		_, _ = proc.Wait()
		t.Fatalf("child failed to signal READY: %v", err)
	}

	out, errTxt, code := cliRun(t, "", "--json", "harvest", "--due")
	if code != 0 {
		_ = proc.Kill()
		_, _ = proc.Wait()
		t.Fatalf("contender harvest --due failed: code=%d out=%q err=%q", code, out, errTxt)
	}
	var parsed struct {
		Status        string `json:"status"`
		SkippedLocked bool   `json:"skipped_locked"`
		TurnsAppended int    `json:"turns_appended"`
	}
	if jErr := json.Unmarshal([]byte(out), &parsed); jErr != nil {
		_ = proc.Kill()
		_, _ = proc.Wait()
		t.Fatalf("decode contender json: %v (%q)", jErr, out)
	}
	if !parsed.SkippedLocked || parsed.Status != "skipped_locked" || parsed.TurnsAppended != 0 {
		_ = proc.Kill()
		_, _ = proc.Wait()
		t.Fatalf("expected status=skipped_locked with 0 appended turns while child held lock, got %+v", parsed)
	}

	// Simulate abrupt crash (`SIGKILL`) of the holder and verify kernel auto-releases flock!
	_ = proc.Kill()
	_, _ = proc.Wait()

	// Immediately after SIGKILL, a new `harvest --due` must acquire the lock and project all 5 turns!
	outAfter, errAfter, codeAfter := cliRun(t, "", "--json", "harvest", "--due")
	if codeAfter != 0 {
		t.Fatalf("harvest --due after holder SIGKILL failed: code=%d out=%q err=%q", codeAfter, outAfter, errAfter)
	}
	var parsedAfter struct {
		Status        string `json:"status"`
		SkippedLocked bool   `json:"skipped_locked"`
		TurnsAppended int    `json:"turns_appended"`
	}
	if err := json.Unmarshal([]byte(outAfter), &parsedAfter); err != nil {
		t.Fatalf("decode post-crash json: %v (%q)", err, outAfter)
	}
	if parsedAfter.SkippedLocked || parsedAfter.Status != "ok" || parsedAfter.TurnsAppended != 5 {
		t.Fatalf("expected status=ok with 5 appended turns after holder crash auto-released flock, got %+v", parsedAfter)
	}
}

// TestCLIHarvestSIGTERMExitsWithinOneSecond verifies that sending SIGTERM to an
// active `sula-bio --timeout 30s harvest --due` process cancels its context and
// exits cleanly in well under 2 seconds (never hanging in deferred rebuilds).
func TestCLIHarvestSIGTERMExitsWithinOneSecond(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX SIGTERM delivery test runs on Unix platforms")
	}
	base := isolate(t)
	home := os.Getenv("HOME")
	dataDir := os.Getenv("SULA_BIO_DATA")
	proj := filepath.Join(base, "synth-cli-sigterm")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(proj)
	if _, e, c := cliRun(t, "", "--here", "init", "--name", "synth-cli-sigterm", "--no-git"); c != 0 {
		t.Fatalf("init: %s", e)
	}

	cdir := filepath.Join(home, ".claude", "projects", "sigterm-bench")
	if err := os.MkdirAll(cdir, 0o700); err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("Synthetic payload for SIGTERM responsiveness check. ", 40)
	for i := 0; i < 450; i++ {
		var sb strings.Builder
		for j := 1; j <= 10; j++ {
			fmt.Fprintf(&sb, `{"type":"user","sessionId":"sig-sess-%04d","uuid":"u-%d-%d","timestamp":"2026-12-28T02:10:00Z","cwd":%q,"message":{"role":"user","content":"%s turn %d"}}`+"\n",
				i, i, j, proj, body, j)
		}
		if err := os.WriteFile(filepath.Join(cdir, fmt.Sprintf("s-%04d.jsonl", i)), []byte(sb.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	argsJoined := strings.Join([]string{"--timeout", "30s", "harvest", "--due"}, "\x1f")
	proc, rOut, rErr := spawnTestSubprocess(t, []string{
		harvestSubprocEnv + "=hold_lock",
		"SULA_BIO_TEST_HARVEST_ARGS=" + argsJoined,
	}, "TestHarvestSubprocessHelper")
	defer func() {
		_ = rOut.Close()
		_ = rErr.Close()
	}()

	readyBuf := make([]byte, 6)
	_, _ = io.ReadFull(rOut, readyBuf)
	lockFile := filepath.Join(dataDir, "spool", ".harvest_due.lock")
	waitLock := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitLock) {
		if _, err := os.Stat(lockFile); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	sigStart := time.Now()
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		_ = proc.Kill()
		_, _ = proc.Wait()
		t.Fatalf("Signal(SIGTERM): %v", err)
	}

	waitDone := make(chan error, 1)
	go func() {
		var outRest, errRest bytes.Buffer
		_, _ = io.Copy(&outRest, rOut)
		_, _ = io.Copy(&errRest, rErr)
		_, wErr := proc.Wait()
		waitDone <- wErr
	}()

	select {
	case <-waitDone:
		elapsed := time.Since(sigStart)
		if elapsed > 1800*time.Millisecond {
			t.Fatalf("SIGTERM exit took %s (must exit promptly in <1.8s)", elapsed)
		}
	case <-time.After(2 * time.Second):
		_ = proc.Kill()
		_, _ = proc.Wait()
		t.Fatalf("process hung for >2s after SIGTERM without exiting!")
	}
}
