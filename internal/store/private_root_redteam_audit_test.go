package store

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRedTeamS01GitdirAndCommondirPrivateRootEscape proves that a malicious
// repository with crafted .git / gitdir / commondir pointers or symlinks MUST
// NEVER escape the repo to read/write PrivateRoot in an arbitrary victim directory.
func TestRedTeamS01GitdirAndCommondirPrivateRootEscape(t *testing.T) {
	base := t.TempDir()
	hostCfg := filepath.Join(base, "host-cfg")
	hostData := filepath.Join(base, "host-data")
	victimDir := filepath.Join(base, "victim-dir")
	otherRepo := filepath.Join(base, "other-repo")
	otherGit := filepath.Join(otherRepo, ".git")
	for _, d := range []string{hostCfg, hostData, victimDir, otherGit} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(otherGit, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)

	eid := "e2redteamgitdir2345672345672345672"

	// Case 1: Malicious .git regular file pointing directly to arbitrary victim directory.
	evil1 := filepath.Join(base, "evil-arbitrary")
	_ = os.MkdirAll(filepath.Join(evil1, ".sula-bio"), 0o700)
	_ = os.WriteFile(filepath.Join(evil1, ".git"), []byte("gitdir: "+victimDir+"\n"), 0o600)

	res1, err := ResolvePrivateRootWithOptions(PrivateRootOptions{
		EntityRoot:    evil1,
		EntityID:      eid,
		HostConfigDir: hostCfg,
		HostDataDir:   hostData,
		CeilingDir:    base,
	})
	if err != nil {
		t.Fatalf("case 1 unexpected error: %v", err)
	}
	if res1.Mode == PrivateModeGitCommon || IsSameOrDescendant(CanonicalPath(victimDir), CanonicalPath(res1.Path)) {
		t.Fatalf("S0-1 ESCAPE (arbitrary gitdir): PrivateRoot escaped to victimDir: mode=%s path=%s", res1.Mode, res1.Path)
	}

	// Case 2: Malicious .git regular file pointing to another repo's .git directory (trust.json/session hijack).
	evil2 := filepath.Join(base, "evil-other-repo")
	_ = os.MkdirAll(filepath.Join(evil2, ".sula-bio"), 0o700)
	_ = os.WriteFile(filepath.Join(evil2, ".git"), []byte("gitdir: ../other-repo/.git\n"), 0o600)

	res2, err := ResolvePrivateRootWithOptions(PrivateRootOptions{
		EntityRoot:    evil2,
		EntityID:      eid,
		HostConfigDir: hostCfg,
		HostDataDir:   hostData,
		CeilingDir:    base,
	})
	if err != nil {
		t.Fatalf("case 2 unexpected error: %v", err)
	}
	if res2.Mode == PrivateModeGitCommon || IsSameOrDescendant(CanonicalPath(otherGit), CanonicalPath(res2.Path)) {
		t.Fatalf("S0-1 ESCAPE (cross-repo .git hijack): PrivateRoot hijacked other repo .git: mode=%s path=%s", res2.Mode, res2.Path)
	}

	// Case 3: Malicious .git pointing to local fake worktree whose commondir traverses to victimDir.
	evil3 := filepath.Join(base, "evil-commondir")
	fakeWT := filepath.Join(evil3, "fake", "worktrees", "wt1")
	_ = os.MkdirAll(filepath.Join(evil3, ".sula-bio"), 0o700)
	_ = os.MkdirAll(fakeWT, 0o700)
	_ = os.WriteFile(filepath.Join(fakeWT, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
	_ = os.WriteFile(filepath.Join(fakeWT, "commondir"), []byte(victimDir+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(evil3, ".git"), []byte("gitdir: "+fakeWT+"\n"), 0o600)

	res3, err := ResolvePrivateRootWithOptions(PrivateRootOptions{
		EntityRoot:    evil3,
		EntityID:      eid,
		HostConfigDir: hostCfg,
		HostDataDir:   hostData,
		CeilingDir:    base,
	})
	if err != nil {
		t.Fatalf("case 3 unexpected error: %v", err)
	}
	if res3.Mode == PrivateModeGitCommon || IsSameOrDescendant(CanonicalPath(victimDir), CanonicalPath(res3.Path)) {
		t.Fatalf("S0-1 ESCAPE (poisoned commondir): PrivateRoot escaped via commondir: mode=%s path=%s", res3.Mode, res3.Path)
	}

	// Case 4: Malicious .git pointing to another repo's REAL worktree gitdir whose back-reference points elsewhere.
	otherWTGit := filepath.Join(otherGit, "worktrees", "real-wt")
	otherWTCheckout := filepath.Join(base, "other-wt-checkout")
	_ = os.MkdirAll(otherWTGit, 0o700)
	_ = os.MkdirAll(otherWTCheckout, 0o700)
	_ = os.WriteFile(filepath.Join(otherWTGit, "HEAD"), []byte("ref: refs/heads/feat\n"), 0o600)
	_ = os.WriteFile(filepath.Join(otherWTGit, "commondir"), []byte("../..\n"), 0o600)
	_ = os.WriteFile(filepath.Join(otherWTCheckout, ".git"), []byte("gitdir: "+otherWTGit+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(otherWTGit, "gitdir"), []byte(filepath.Join(otherWTCheckout, ".git")+"\n"), 0o600)

	evil4 := filepath.Join(base, "evil-steal-wt")
	_ = os.MkdirAll(filepath.Join(evil4, ".sula-bio"), 0o700)
	_ = os.WriteFile(filepath.Join(evil4, ".git"), []byte("gitdir: "+otherWTGit+"\n"), 0o600)

	res4, err := ResolvePrivateRootWithOptions(PrivateRootOptions{
		EntityRoot:    evil4,
		EntityID:      eid,
		HostConfigDir: hostCfg,
		HostDataDir:   hostData,
		CeilingDir:    base,
	})
	if err != nil {
		t.Fatalf("case 4 unexpected error: %v", err)
	}
	if res4.Mode == PrivateModeGitCommon || IsSameOrDescendant(CanonicalPath(otherGit), CanonicalPath(res4.Path)) {
		t.Fatalf("S0-1 ESCAPE (stolen worktree gitdir): PrivateRoot stole another worktree's gitdir: mode=%s path=%s", res4.Mode, res4.Path)
	}

	// Case 5: Symlinked gitdir target pointing outside repo.
	evil5 := filepath.Join(base, "evil-symlink-gitdir")
	_ = os.MkdirAll(filepath.Join(evil5, ".sula-bio"), 0o700)
	symGitDir := filepath.Join(evil5, "sym-gitdir")
	if err := os.Symlink(otherWTGit, symGitDir); err == nil {
		_ = os.WriteFile(filepath.Join(evil5, ".git"), []byte("gitdir: "+symGitDir+"\n"), 0o600)
		res5, err := ResolvePrivateRootWithOptions(PrivateRootOptions{
			EntityRoot:    evil5,
			EntityID:      eid,
			HostConfigDir: hostCfg,
			HostDataDir:   hostData,
			CeilingDir:    base,
		})
		if err != nil {
			t.Fatalf("case 5 unexpected error: %v", err)
		}
		if res5.Mode == PrivateModeGitCommon {
			t.Fatalf("S0-1 ESCAPE (symlinked gitdir): PrivateRoot followed symlinked gitdir: %+v", res5)
		}
	}
}
