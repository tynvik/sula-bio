package store

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestResolveRootPrecedence(t *testing.T) {
	tmp := t.TempDir()
	userHome := filepath.Join(tmp, "userhome")
	sysRoot := filepath.Join(tmp, "varlib")
	envRoot := filepath.Join(tmp, "envhome")
	flagRoot := filepath.Join(tmp, "flaghome")

	// 1. Default falls back to ~/.sula-bio when system bio.json does not exist.
	res, err := ResolveRoot(ResolveOptions{SystemRoot: sysRoot, UserHome: userHome})
	if err != nil {
		t.Fatalf("ResolveRoot default: %v", err)
	}
	if res.Mode != ModePersonal || res.Root != filepath.Join(userHome, ".sula-bio") {
		t.Fatalf("unexpected default resolution: %+v", res)
	}

	// 2. Readable system bio.json activates system mode automatically.
	if err := os.MkdirAll(sysRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysRoot, "bio.json"), []byte(`{"mode":"system"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = ResolveRoot(ResolveOptions{SystemRoot: sysRoot, UserHome: userHome})
	if err != nil {
		t.Fatal(err)
	}
	if res.Mode != ModeSystem || res.Root != sysRoot {
		t.Fatalf("expected system auto resolution, got %+v", res)
	}

	// 3. Env overrides system auto.
	res, err = ResolveRoot(ResolveOptions{EnvHome: envRoot, SystemRoot: sysRoot, UserHome: userHome})
	if err != nil {
		t.Fatal(err)
	}
	if res.Root != envRoot || res.Source != "env:SULA_BIO_HOME" {
		t.Fatalf("expected env override, got %+v", res)
	}

	// 4. Flag overrides env and system auto.
	res, err = ResolveRoot(ResolveOptions{FlagHome: flagRoot, EnvHome: envRoot, SystemRoot: sysRoot, UserHome: userHome})
	if err != nil {
		t.Fatal(err)
	}
	if res.Root != flagRoot || res.Source != "flag:--home" {
		t.Fatalf("expected flag override, got %+v", res)
	}
}

func TestWriteAtomicAndConcurrentFlock(t *testing.T) {
	root := t.TempDir()
	perms := PermsForMode(ModePersonal)
	if err := EnsureDir(root, perms.Dir); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(root, "atomic.txt")
	if err := WriteFileAtomic(target, []byte("hello world\n"), perms.File); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600, got %o", info.Mode().Perm())
	}

	logFile := filepath.Join(root, "concurrent.jsonl")
	var wg sync.WaitGroup
	const workers = 16
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			err := WithWriteLock(root, ModePersonal, func() error {
				return AppendLineLocked(logFile, []byte(fmt.Sprintf(`{"worker":%d}`, id)), perms.File)
			})
			if err != nil {
				t.Errorf("worker %d: %v", id, err)
			}
		}(i)
	}
	wg.Wait()

	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := splitNonEmpty(string(raw))
	if len(lines) != workers {
		t.Fatalf("expected %d lines, got %d", workers, len(lines))
	}
}

func TestSystemPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shared group mode permissions are not supported on Windows")
	}
	root := filepath.Join(t.TempDir(), "sys")
	perms := PermsForMode(ModeSystem)
	if err := EnsureDir(root, perms.Dir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if requireSetgid && info.Mode()&os.ModeSetgid == 0 {
		t.Fatalf("expected setgid bit on system dir, got mode %v", info.Mode())
	}
	if info.Mode().Perm() != 0o775 {
		t.Fatalf("expected 0775 perm, got %o", info.Mode().Perm())
	}
}

func TestSupplementaryGroupPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX supplementary groups are not supported on Windows")
	}
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	gid := -1
	for _, group := range groups {
		if group != os.Getegid() {
			gid = group
			break
		}
	}
	if gid < 0 {
		t.Fatal("supplementary group required for this acceptance test")
	}
	for _, mask := range []int{0022, 0077} {
		t.Run(fmt.Sprintf("%04o", mask), func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "shared")
			previous := setTestUmask(mask)
			defer setTestUmask(previous)
			perms := PermsForMode(ModeSystem)
			if err := EnsureDirGroup(root, perms.Dir, gid); err != nil {
				t.Fatal(err)
			}
			entries := filepath.Join(root, "entries")
			shard := filepath.Join(entries, "7c")
			for _, dir := range []string{entries, shard} {
				if err := EnsureDir(dir, perms.Dir); err != nil {
					t.Fatal(err)
				}
			}
			if err := WithWriteLock(root, ModeSystem, func() error {
				return WriteFileAtomic(filepath.Join(shard, "record.md"), []byte("sample"), perms.File)
			}); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{root, entries, shard, filepath.Join(shard, "record.md"), filepath.Join(root, "locks"), filepath.Join(root, "locks", "write.lock")} {
				st, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				want := perms.File
				if st.IsDir() {
					want = perms.Dir
				}
				if err := VerifyPermissions(st, want, gid); err != nil {
					t.Errorf("%s: %v", path, err)
				}
			}
		})
	}
}

func TestLocalDiscoveryBoundary(t *testing.T) {
	parent := t.TempDir()
	child := filepath.Join(parent, "project", "nested")
	if err := os.MkdirAll(child, 0700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(parent, "project", ".sula-bio")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "bio.json"), []byte(`{"local_attachment":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	opts := ResolveOptions{CWD: child, Discover: true, UserHome: parent, SystemRoot: filepath.Join(parent, "sys")}
	t.Setenv("SULA_BIO_HOME", "")
	r, _ := ResolveRoot(opts)
	if r.Root != root {
		t.Fatal(r)
	}
	opts.EnvHome = parent
	r, _ = ResolveRoot(opts)
	if r.Root != parent {
		t.Fatal(r)
	}
	opts.Here = true
	r, _ = ResolveRoot(opts)
	if r.Root != filepath.Join(child, ".sula-bio") {
		t.Fatal(r)
	}
	opts.FlagHome = root
	r, _ = ResolveRoot(opts)
	if r.Root != root {
		t.Fatal(r)
	}
}

func TestLinkedTargetsRefused(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	p := filepath.Join(root, "locks")
	if err := os.Symlink(outside, p); err != nil {
		t.Fatal(err)
	}
	if err := WithWriteLock(root, ModePersonal, func() error { return nil }); err == nil {
		t.Fatal("linked locks accepted")
	}
	if err := WriteFileAtomic(filepath.Join(p, "text"), []byte("text"), 0600); err == nil {
		t.Fatal("linked destination accepted")
	}
}

// T22 (Linux contract on any host): a shared directory whose S_ISGID bit was
// stripped by the kernel must fail with E_SETGID_STRIPPED, never pass.
func TestSetgidStrippedIsReported(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := fileStatMeta(st)
	if !m.ok {
		t.Skip("POSIX stat metadata unavailable on this OS")
	}
	gid := m.gid
	err = verifyPermissions(st, os.ModeSetgid|0o775, gid, true)
	if err == nil || !strings.HasPrefix(err.Error(), "E_SETGID_STRIPPED") {
		t.Fatalf("stripped setgid accepted: %v", err)
	}
	if err := verifyPermissions(st, os.ModeSetgid|0o775, gid, false); err != nil {
		t.Fatalf("Darwin semantics must accept inherited gid without setgid: %v", err)
	}
}

// T22: System-mode Home with a real supplementary group under umask 0022 and
// 0077: root, shard, lock and record carry the target gid and 0775/0660.
func TestSystemHomeGroupInheritance(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shared group inheritance is not supported on Windows")
	}
	groups, _ := os.Getgroups()
	gid := -1
	for _, g := range groups {
		if g != os.Getegid() {
			gid = g
			break
		}
	}
	if gid < 0 {
		t.Fatal("supplementary group required for this acceptance test")
	}
	grp, err := user.LookupGroupId(fmt.Sprint(gid))
	if err != nil {
		t.Fatal(err)
	}
	for _, mask := range []int{0o022, 0o077} {
		t.Run(fmt.Sprintf("%04o", mask), func(t *testing.T) {
			previous := setTestUmask(mask)
			defer setTestUmask(previous)
			root := filepath.Join(t.TempDir(), "shared")
			if err := EnsureDirGroup(root, PermsForMode(ModeSystem).Dir, gid); err != nil {
				t.Fatal(err)
			}
			cfg := fmt.Sprintf(`{"mode":"system","group":%q,"entity_id":"0123456789abcdef0123456789abcdef"}`, grp.Name)
			if err := os.WriteFile(filepath.Join(root, "bio.json"), []byte(cfg), 0o660); err != nil {
				t.Fatal(err)
			}
			os.Chown(filepath.Join(root, "bio.json"), -1, gid)
			os.Chmod(filepath.Join(root, "bio.json"), 0o660)
			h, err := OpenHome(root, true, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			err = h.Update(context.Background(), func(tx *Tx) error {
				if err := tx.EnsureDir("entries"); err != nil {
					return err
				}
				if err := tx.EnsureShardDir("entries", "7c"); err != nil {
					return err
				}
				return tx.PublishNew("entries/7c/k-7c.md", []byte("record\n"), "k")
			})
			if err != nil {
				t.Fatal(err)
			}
			perms := PermsForMode(ModeSystem)
			checkPaths := []string{
				root,
				filepath.Join(root, "entries"),
				filepath.Join(root, "entries", "7c"),
				filepath.Join(root, "entries", "7c", "k-7c.md"),
				filepath.Join(h.PrivatePath(), "locks"),
				filepath.Join(h.PrivatePath(), "locks", "write.lock"),
			}
			for _, p := range checkPaths {
				st, err := os.Lstat(p)
				if err != nil {
					t.Fatal(err)
				}
				want := perms.File
				if st.IsDir() {
					want = perms.Dir
				}
				if err := VerifyPermissions(st, want, gid); err != nil {
					t.Errorf("%s: %v", p, err)
				}
			}
		})
	}
}
