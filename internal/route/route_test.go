package route

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
)

type world struct {
	base, home, config, system string
	svc                        *bio.Service
}

func newWorld(t *testing.T) world {
	t.Helper()
	base := t.TempDir()
	w := world{base: base, home: filepath.Join(base, "home"), config: filepath.Join(base, "home", "config"), system: filepath.Join(base, "var-lib-absent")}
	w.svc = &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	if err := os.MkdirAll(w.config, 0o700); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w world) init(t *testing.T, path, kind string, local bool) bio.ConfigV3 {
	t.Helper()
	cfg, err := w.svc.InitializeV3(context.Background(), path, bio.ConfigV3{DisplayName: filepath.Base(filepath.Dir(path)), EntityKind: kind,
		LocalAttachment: local, AttachedTo: bio.Attachment{Type: "proxy"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func (w world) session(t *testing.T, profile Profile, cwd string) *Session {
	t.Helper()
	s, err := OpenSession(SessionOptions{Profile: profile, WorkspaceCWD: cwd, UserHome: w.home, UserConfig: w.config, SystemRoot: w.system, EnvHome: "-unused-"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func treeDigest(t *testing.T, root string) string {
	t.Helper()
	h := sha256.New()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if runtime.GOOS == "windows" && info.IsDir() {
			fmt.Fprintf(h, "%s|%v|%d\n", p, info.Mode(), info.Size())
		} else {
			fmt.Fprintf(h, "%s|%v|%d|%d\n", p, info.Mode(), info.Size(), info.ModTime().UnixNano())
		}
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			h.Write(raw)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestWorkspaceIsolationAndHostVisibility(t *testing.T) {
	w := newWorld(t)
	host := w.init(t, filepath.Join(w.home, ".sula-bio"), "machine", false)
	a := filepath.Join(w.base, "work", "a")
	b := filepath.Join(w.base, "work", "b")
	for _, d := range []string{a, b} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ca := w.init(t, filepath.Join(a, ".sula-bio"), "project", true)
	cb := w.init(t, filepath.Join(b, ".sula-bio"), "project", true)
	sa, sb := w.session(t, Full, a), w.session(t, Full, b)
	for _, c := range []struct {
		s    *Session
		want string
	}{{sa, ca.EntityID}, {sb, cb.EntityID}} {
		h, bound, err := c.s.BindWrite("@here")
		if err != nil {
			t.Fatal(err)
		}
		h.Close()
		if bound.EntityID != c.want {
			t.Fatalf("@here bound %s want %s", bound.EntityID, c.want)
		}
		h, bound, err = c.s.BindRead("@host")
		if err != nil || bound.EntityID != host.EntityID {
			t.Fatalf("@host hidden: %v", err)
		}
		h.Close()
		if _, err := c.s.CliWriteTarget(""); bio.ErrorPayload(err).Code != "E_ENTITY_REQUIRED" {
			t.Fatalf("ambiguous CLI write allowed: %v", err)
		}
	}
	if _, _, err := sa.BindWrite("@id:" + ca.EntityID[:8]); bio.ErrorPayload(err).Code != "E_ENTITY_REQUIRED" {
		t.Fatalf("prefix write accepted: %v", err)
	}
	if h, _, err := sa.BindRead("@id:" + ca.EntityID[:8]); err != nil {
		t.Fatalf("prefix read: %v", err)
	} else {
		h.Close()
	}
	if _, _, err := sa.BindRead("@id:" + cb.EntityID); bio.ErrorPayload(err).Code != "E_ENTITY_NOT_FOUND" {
		t.Fatalf("session A reached workspace B: %v", err)
	}
	for _, bad := range []string{"@HERE", " @here", "@here^5", "＠here", "../x", "*"} {
		if _, _, err := sa.BindRead(bad); err == nil {
			t.Fatalf("handle %q accepted", bad)
		}
	}
}

func TestDuplicatePrimaryRebindAndFork(t *testing.T) {
	w := newWorld(t)
	w.init(t, filepath.Join(w.home, ".sula-bio"), "machine", false)
	proj := filepath.Join(w.base, "proj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	orig := w.init(t, filepath.Join(proj, ".sula-bio"), "project", true)
	copyDir := filepath.Join(w.base, "backup-copy")
	if err := os.CopyFS(copyDir, os.DirFS(filepath.Join(proj, ".sula-bio"))); err != nil {
		t.Fatal(err)
	}
	if err := filepath.WalkDir(copyDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.Chmod(p, 0o700)
		}
		return os.Chmod(p, 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	if err := UpdateRegistration(w.config, "copy", &Registration{Path: copyDir, EntityID: orig.EntityID}); err != nil {
		t.Fatal(err)
	}
	s := w.session(t, Full, proj)
	for _, handle := range []string{"@here", "copy"} {
		if _, _, err := s.BindWrite(handle); bio.ErrorPayload(err).Code != "E_ENTITY_DUPLICATE_PRIMARY" {
			t.Fatalf("%s write with duplicate primary: %v", handle, err)
		}
		h, _, err := s.BindRead(handle)
		if err != nil {
			t.Fatalf("%s read: %v", handle, err)
		}
		h.Close()
	}
	if _, err := s.Rebind(context.Background(), RebindOptions{Entity: "copy", Role: "backup_readonly", Why: "restore drill copy"}); err != nil {
		t.Fatal(err)
	}
	s = w.session(t, Full, proj)
	h, _, err := s.BindWrite("@here")
	if err != nil {
		t.Fatalf("primary after rebind: %v", err)
	}
	h.Close()
	if _, _, err := s.BindWrite("copy"); bio.ErrorPayload(err).Code != "E_ENTITY_READONLY_ROLE" {
		t.Fatalf("backup write: %v", err)
	}
	before := treeDigest(t, filepath.Join(proj, ".sula-bio"))
	src, _, err := s.BindRead("@here")
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := bio.EnumerateEntries(src.Root(), orig)
	src.Close()
	forkDir := filepath.Join(w.base, "fork", ".sula-bio")
	os.MkdirAll(filepath.Dir(forkDir), 0o700)
	forked, err := w.svc.InitializeV3(context.Background(), forkDir, bio.ConfigV3{DisplayName: "fork", EntityKind: "project", AttachedTo: bio.Attachment{Type: "proxy"},
		ForkedFrom: &bio.ForkedFromV1{EntityID: orig.EntityID, ForkedAt: "2026-12-02T00:00:00Z", Why: "branch"}}, true)
	_ = entries
	if err != nil || forked.EntityID == orig.EntityID || forked.ForkedFrom == nil || forked.ForkedFrom.EntityID != orig.EntityID {
		t.Fatalf("fork %+v %v", forked, err)
	}
	if treeDigest(t, filepath.Join(proj, ".sula-bio")) != before {
		t.Fatal("fork modified the source ledger")
	}
}

func TestOfflineEntityNeverFallsBackToHost(t *testing.T) {
	w := newWorld(t)
	host := w.init(t, filepath.Join(w.home, ".sula-bio"), "machine", false)
	vol := filepath.Join(w.base, "volume-proxy")
	cfg := w.init(t, vol, "volume", false)
	if err := UpdateRegistration(w.config, "ext-vol", &Registration{Path: vol, EntityID: cfg.EntityID}); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(vol, vol+"-unplugged"); err != nil {
		t.Fatal(err)
	}
	hostBefore := treeDigest(t, filepath.Join(w.home, ".sula-bio"))
	s := w.session(t, Full, w.base)
	if _, _, err := s.BindWrite("ext-vol"); bio.ErrorPayload(err).Code != "E_ENTITY_OFFLINE" {
		t.Fatalf("offline write: %v", err)
	}
	if _, _, err := s.BindRead("ext-vol"); bio.ErrorPayload(err).Code != "E_ENTITY_OFFLINE" {
		t.Fatalf("offline read: %v", err)
	}
	if treeDigest(t, filepath.Join(w.home, ".sula-bio")) != hostBefore {
		t.Fatal("offline target fell back to @host")
	}
	_ = host
}

func TestReadonlySessionWritesNothing(t *testing.T) {
	w := newWorld(t)
	proj := filepath.Join(w.base, "ro")
	os.MkdirAll(proj, 0o700)
	w.init(t, filepath.Join(proj, ".sula-bio"), "project", true)
	before := treeDigest(t, w.base)
	s := w.session(t, Readonly, proj)
	if _, _, err := s.BindWrite("@here"); bio.ErrorPayload(err).Code != "E_PROFILE_FORBIDDEN" {
		t.Fatalf("readonly write: %v", err)
	}
	h, _, err := s.BindRead("@here")
	if err != nil {
		t.Fatal(err)
	}
	h.Close()
	if treeDigest(t, w.base) != before {
		t.Fatal("readonly session changed files")
	}
}
