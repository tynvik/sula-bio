package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestV14CLIInitWithEntityPathAndErrorPaths verifies that `sula-bio --entity <dir> init`
// initializes <dir>/.sula-bio (or <dir> when already ending in .sula-bio) without
// touching $HOME/.sula-bio, rejects aliases and flag conflicts cleanly with actionable
// non-zero errors, and preserves default behavior when --entity is omitted.
func TestV14CLIInitWithEntityPathAndErrorPaths(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	workCWD := filepath.Join(base, "cwd")
	for _, d := range []string{home, cfgDir, dataDir, workCWD} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if vol := filepath.VolumeName(home); vol != "" {
		t.Setenv("HOMEDRIVE", vol)
		t.Setenv("HOMEPATH", strings.TrimPrefix(home, vol))
	}
	t.Setenv("SULA_BIO_CONFIG", cfgDir)
	t.Setenv("SULA_BIO_DATA", dataDir)
	t.Setenv("SULA_BIO_SYSTEM_ROOT", filepath.Join(base, "no-sys"))
	t.Setenv("SULA_BIO_HOME", "")

	runCLI := func(cwd string, args ...string) (int, string, string) {
		oldWD, _ := os.Getwd()
		if cwd != "" {
			_ = os.Chdir(cwd)
			t.Cleanup(func() { _ = os.Chdir(oldWD) })
		}
		var out, errBuf bytes.Buffer
		code := run(args, strings.NewReader(""), &out, &errBuf)
		if cwd != "" {
			_ = os.Chdir(oldWD)
		}
		return code, out.String(), errBuf.String()
	}

	homeLedger := filepath.Join(home, ".sula-bio")
	assertHomeUntouched := func(step string) {
		t.Helper()
		if _, err := os.Stat(homeLedger); !os.IsNotExist(err) {
			t.Fatalf("%s unexpectedly created $HOME/.sula-bio (err=%v)", step, err)
		}
	}

	// 1. --entity /path/to/proj init -> initializes <proj>/.sula-bio; $HOME/.sula-bio untouched.
	proj1 := filepath.Join(base, "proj-one")
	if err := os.MkdirAll(proj1, 0o700); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(workCWD, "--entity", proj1, "init", "--no-git", "--no-archaeology")
	if code != 0 {
		t.Fatalf("--entity <dir> init failed (%d): out=%s err=%s", code, out, errOut)
	}
	assertHomeUntouched("--entity <dir> init")
	ledger1 := filepath.Join(proj1, ".sula-bio")
	h1, err := store.OpenHome(ledger1, false, home)
	if err != nil {
		t.Fatalf("expected ledger at %s: %v", ledger1, err)
	}
	cfg1, err := bio.OpenConfig(h1)
	h1.Close()
	if err != nil {
		t.Fatal(err)
	}
	if cfg1.EntityKind != "directory" || cfg1.DisplayName != "proj-one" || cfg1.AttachedTo.Path != ".." {
		t.Fatalf("unexpected cfg for --entity <dir> init: kind=%q name=%q attached=%+v", cfg1.EntityKind, cfg1.DisplayName, cfg1.AttachedTo)
	}

	// 2. --entity /path/to/proj2/.sula-bio init -> initializes <proj2>/.sula-bio directly (no double .sula-bio).
	proj2 := filepath.Join(base, "proj-two")
	if err := os.MkdirAll(proj2, 0o700); err != nil {
		t.Fatal(err)
	}
	ledger2 := filepath.Join(proj2, ".sula-bio")
	code, out, errOut = runCLI(workCWD, "--entity", ledger2, "init", "--no-git", "--no-archaeology")
	if code != 0 {
		t.Fatalf("--entity <dir>/.sula-bio init failed (%d): out=%s err=%s", code, out, errOut)
	}
	assertHomeUntouched("--entity <dir>/.sula-bio init")
	if _, err := os.Stat(filepath.Join(ledger2, "bio.json")); err != nil {
		t.Fatalf("expected bio.json at %s: %v", ledger2, err)
	}
	if _, err := os.Stat(filepath.Join(ledger2, ".sula-bio")); !os.IsNotExist(err) {
		t.Fatalf("unexpected nested .sula-bio under %s", ledger2)
	}

	// 3. Error paths: @host alias, bare alias, empty --entity, and conflict with --home / --here.
	proj3 := filepath.Join(base, "proj-three")
	if err := os.MkdirAll(proj3, 0o700); err != nil {
		t.Fatal(err)
	}
	errCases := []struct {
		name string
		args []string
	}{
		{"alias_at_host", []string{"--entity", "@host", "init", "--no-git", "--no-archaeology"}},
		{"alias_at_here", []string{"--entity", "@here", "init", "--no-git", "--no-archaeology"}},
		{"alias_bare", []string{"--entity", "work", "init", "--no-git", "--no-archaeology"}},
		{"empty_entity", []string{"--entity=", "init", "--no-git", "--no-archaeology"}},
		{"conflict_home", []string{"--entity", proj3, "--home", filepath.Join(base, "other-home"), "init", "--no-git", "--no-archaeology"}},
		{"conflict_here", []string{"--entity", proj3, "--here", "init", "--no-git", "--no-archaeology"}},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runCLI(workCWD, tc.args...)
			if code == 0 {
				t.Fatalf("%s unexpectedly succeeded: out=%s", tc.name, out)
			}
			combined := out + errOut
			if !strings.Contains(combined, "--home") || !strings.Contains(combined, "onboard") {
				t.Fatalf("%s error should point users to --home and onboard, got: %q", tc.name, combined)
			}
			assertHomeUntouched(tc.name)
		})
	}
	if _, err := os.Stat(filepath.Join(proj3, ".sula-bio")); !os.IsNotExist(err) {
		t.Fatalf("conflicting init unexpectedly created %s/.sula-bio", proj3)
	}

	// 4. Omitting --entity preserves default behavior: initializes $HOME/.sula-bio as machine.
	code, out, errOut = runCLI(workCWD, "init", "--no-git", "--no-archaeology")
	if code != 0 {
		t.Fatalf("default init without --entity failed (%d): out=%s err=%s", code, out, errOut)
	}
	hHome, err := store.OpenHome(homeLedger, false, home)
	if err != nil {
		t.Fatalf("default init did not create $HOME/.sula-bio: %v", err)
	}
	cfgHome, err := bio.OpenConfig(hHome)
	hHome.Close()
	if err != nil {
		t.Fatal(err)
	}
	if cfgHome.EntityKind != "machine" {
		t.Fatalf("default init EntityKind=%q, want \"machine\"", cfgHome.EntityKind)
	}
}
