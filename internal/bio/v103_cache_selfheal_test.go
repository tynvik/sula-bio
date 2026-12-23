package bio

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
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

func snapshotTruthFiles(t *testing.T, ledgerDir string) map[string]string {
	t.Helper()
	snap := make(map[string]string)
	truthTargets := []string{"FORMAT", "bio.json", "entries", "laws", "sessions", "erasures", "journal"}
	for _, name := range truthTargets {
		root := filepath.Join(ledgerDir, name)
		st, err := os.Stat(root)
		if err != nil {
			continue
		}
		if !st.IsDir() {
			raw, rErr := os.ReadFile(root)
			if rErr != nil {
				t.Fatalf("read truth file %s: %v", root, rErr)
			}
			sum := sha256.Sum256(raw)
			snap[name] = fmt.Sprintf("%s|%d", hex.EncodeToString(sum[:]), st.ModTime().UnixNano())
			continue
		}
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			info, iErr := d.Info()
			if iErr != nil {
				return nil
			}
			raw, rErr := os.ReadFile(p)
			if rErr != nil {
				t.Fatalf("read truth file %s: %v", p, rErr)
			}
			rel, _ := filepath.Rel(ledgerDir, p)
			sum := sha256.Sum256(raw)
			snap[filepath.ToSlash(rel)] = fmt.Sprintf("%s|%d", hex.EncodeToString(sum[:]), info.ModTime().UnixNano())
			return nil
		})
	}
	return snap
}

func assertTruthSnapshotsEqual(t *testing.T, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("truth file count changed: before=%d after=%d", len(before), len(after))
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("truth file mutated on read path: %s before=%s after=%s", k, v, after[k])
		}
	}
}

// TestV103SessionCacheDecoupledFromGovDigest verifies that entry/law writes and
// entry-only erasures change governance digest WITHOUT invalidating the
// session catalog or triggering full session JSONL re-parses.
func TestV103SessionCacheDecoupledFromGovDigest(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	projDir := filepath.Join(base, "proj")
	_ = os.MkdirAll(projDir, 0o700)
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}

	cfg, err := svc.InitializeV3(ctx, ledgerDir, ConfigV3{
		DisplayName: "decouple-proj",
		EntityKind:  "project",
		AttachedTo:  Attachment{Type: "path", Path: ".."},
		Policy:      DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer h.Close()

	for i := 0; i < 6; i++ {
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
			SessionID:      fmt.Sprintf("sess-%02d", i),
			Role:           "user",
			Title:          fmt.Sprintf("Orbit calibration %d", i),
			Content:        fmt.Sprintf("Telemetry check for SolarValve-%d.", i),
			Provenance:     "told:agent",
			IdempotencyKey: fmt.Sprintf("dec-s-%d", i),
			Timestamp:      now.Add(time.Duration(i) * time.Minute).Format(time.RFC3339),
		}); err != nil {
			t.Fatalf("session append %d: %v", i, err)
		}
	}

	// Build warm session cache.
	if _, err := svc.LoadOrBuildSessionCatalog(h, cfg, true); err != nil {
		t.Fatalf("build session catalog: %v", err)
	}

	idxGovBefore, err := indexGovDigestStrict(h, cfg)
	if err != nil {
		t.Fatalf("indexGovDigestStrict: %v", err)
	}
	sessGovBefore, err := sessionGovDigestStrict(h, cfg)
	if err != nil {
		t.Fatalf("sessionGovDigestStrict: %v", err)
	}

	// Mutate entries, laws, and execute an entry-only erasure (Purge).
	rec, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		Title:          "Use ring buffer for telemetry",
		Body:           "Fixed ring buffer avoids heap spikes.",
		SourceType:     "told:agent",
		Actor:          "tester",
		IdempotencyKey: "dec-entry-1",
	})
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	laws, _ := ReadLawsTolerant(h, cfg)
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action: "add", ExpectHead: laws.Head, OpID: "dec-law-1",
		Scope: "core", Text: "Always bound ring buffer allocation.", Why: "safety", Actor: "tester",
	}); err != nil {
		t.Fatalf("apply law: %v", err)
	}
	if _, err := svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
		EntryIDs:    []string{rec.ID},
		ReasonClass: "user_request",
		By:          "tester",
	}); err != nil {
		t.Fatalf("purge entry: %v", err)
	}

	// Re-warm session catalog after Purge (Purge removes local caches, so rebuild once then test entry/law mutation!).
	if _, err := svc.LoadOrBuildSessionCatalog(h, cfg, true); err != nil {
		t.Fatalf("rewarm session catalog: %v", err)
	}
	// Verify sessionGovDigestStrict STILL matches pre-entry-erasure digest!
	sessGovAfterEntryErasure, err := sessionGovDigestStrict(h, cfg)
	if err != nil {
		t.Fatalf("sessionGovDigestStrict after entry erasure: %v", err)
	}
	idxGovAfterEntryErasure, err := indexGovDigestStrict(h, cfg)
	if err != nil {
		t.Fatalf("indexGovDigestStrict after entry erasure: %v", err)
	}
	if idxGovAfterEntryErasure == idxGovBefore {
		t.Fatalf("expected indexGovDigestStrict to change after entry erasure")
	}
	if sessGovAfterEntryErasure != sessGovBefore {
		t.Fatalf("entry-only erasure invalidated sessionGovDigestStrict: before=%s after=%s", sessGovBefore, sessGovAfterEntryErasure)
	}

	// Now add another entry + law and verify 0 JSONL files are opened when listing/summarizing sessions!
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "runtime", Title: "Telemetry frame size is 4KB",
		Body: "Fixed 4KB frames.", SourceType: "told:agent", Actor: "tester", IdempotencyKey: "dec-entry-2",
	}); err != nil {
		t.Fatalf("record 2: %v", err)
	}
	ResetIndexTelemetry()
	_, list := ListSessionsCached(h, cfg, nil, redact.Policy{}, 10, true)
	if len(list) != 6 {
		t.Fatalf("got %d sessions, want 6", len(list))
	}
	tel := ReadIndexTelemetry()
	if tel.JSONLFilesOpened != 0 {
		t.Fatalf("expected 0 JSONL files opened after entry write, got %d", tel.JSONLFilesOpened)
	}
}

// TestV103DerivedCacheSelfHealAndTruthPurity verifies:
//  1. Missing/stale local/ derived cache self-heals atomically on read when allowWriteCache=true
//     with ZERO mutations to truth-layer files (entries/, laws/, bio.json, FORMAT, sessions/, erasures/).
//  2. Subsequent read hits warm cache with 0 JSONL opens.
//  3. SULA_BIO_READONLY_CACHE=1, allowWriteCache=false, and FORMAT write=2 all degrade cleanly
//     to in-memory with ZERO disk writes.
func TestV103DerivedCacheSelfHealAndTruthPurity(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	projDir := filepath.Join(base, "proj")
	_ = os.MkdirAll(projDir, 0o700)
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	now := time.Date(2026, 12, 12, 11, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}

	cfg, err := svc.InitializeV3(ctx, ledgerDir, ConfigV3{
		DisplayName: "selfheal-proj",
		EntityKind:  "project",
		AttachedTo:  Attachment{Type: "path", Path: ".."},
		Policy:      DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer h.Close()

	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "decision", Topic: "storage", Title: "Atomic cache rename",
		Body: "Derived caches use temp+rename.", SourceType: "told:human", Actor: "tester", IdempotencyKey: "sh-1",
	}); err != nil {
		t.Fatalf("record: %v", err)
	}
	for i := 0; i < 4; i++ {
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
			SessionID: fmt.Sprintf("sh-sess-%d", i), Role: "user",
			Title: fmt.Sprintf("Cache healing %d", i), Content: "Verify atomic rename fallback.",
			Provenance: "told:agent", IdempotencyKey: fmt.Sprintf("sh-s-%d", i),
		}); err != nil {
			t.Fatalf("session append: %v", err)
		}
	}

	// Wipe derived cache completely.
	if err := os.RemoveAll(h.CachePath()); err != nil {
		t.Fatalf("remove cache: %v", err)
	}
	truthBefore := snapshotTruthFiles(t, ledgerDir)

	// First read with allowWriteCache=true must self-heal local/ while keeping truth layer untouched.
	if _, err := svc.LoadOrBuildSessionCatalog(h, cfg, true); err != nil {
		t.Fatalf("LoadOrBuildSessionCatalog self-heal: %v", err)
	}
	if _, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: []string{"Atomic"}, Limit: 5}, true); err != nil {
		t.Fatalf("Associate self-heal: %v", err)
	}
	truthAfter := snapshotTruthFiles(t, ledgerDir)
	assertTruthSnapshotsEqual(t, truthBefore, truthAfter)

	// Verify session_meta.json and world_index.json were healed on disk.
	if _, err := os.Stat(filepath.Join(h.CachePath(), sessionMetaFileName)); err != nil {
		t.Fatalf("expected session_meta.json to be self-healed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.CachePath(), worldIndexFileName)); err != nil {
		t.Fatalf("expected world_index.json to be self-healed: %v", err)
	}

	// Second read must hit warm cache with 0 JSONL opens.
	ResetIndexTelemetry()
	_, warmList := ListSessionsCached(h, cfg, nil, redact.Policy{}, 10, true)
	if len(warmList) != 4 {
		t.Fatalf("warm ListSessionsCached: got %d want 4", len(warmList))
	}
	if tel := ReadIndexTelemetry(); tel.JSONLFilesOpened != 0 {
		t.Fatalf("expected 0 JSONL opens on warm self-healed cache, got %d", tel.JSONLFilesOpened)
	}

	// Gate 1: SULA_BIO_READONLY_CACHE=1 disables cache self-heal writes.
	if err := os.RemoveAll(h.CachePath()); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SULA_BIO_READONLY_CACHE", "1")
	if _, err := svc.LoadOrBuildSessionCatalog(h, cfg, true); err != nil {
		t.Fatalf("readonly env fallback failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.CachePath(), sessionMetaFileName)); !os.IsNotExist(err) {
		t.Fatalf("SULA_BIO_READONLY_CACHE=1 must not write session_meta.json")
	}
	t.Setenv("SULA_BIO_READONLY_CACHE", "")

	// Gate 2: allowWriteCache=false (cross-entity / read-only caller) writes nothing.
	if err := os.RemoveAll(h.CachePath()); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.LoadOrBuildSessionCatalog(h, cfg, false); err != nil {
		t.Fatalf("allowWriteCache=false fallback failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.CachePath(), sessionMetaFileName)); !os.IsNotExist(err) {
		t.Fatalf("allowWriteCache=false must not write session_meta.json")
	}

	// Gate 3: FORMAT write=2 forward-compat read-only gate writes nothing.
	if err := os.WriteFile(filepath.Join(ledgerDir, "FORMAT"), []byte(strings.Replace(FormatHeaderV1, "write=1", "write=2", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgRO, err := OpenConfig(h)
	if err != nil {
		t.Fatalf("OpenConfig write=2: %v", err)
	}
	if cfgRO.FormatAccess.CanWrite() {
		t.Fatalf("expected FormatAccess.CanWrite()==false for write=2")
	}
	if _, err := svc.LoadOrBuildSessionCatalog(h, cfgRO, true); err != nil {
		t.Fatalf("FORMAT write=2 fallback failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.CachePath(), sessionMetaFileName)); !os.IsNotExist(err) {
		t.Fatalf("FORMAT write=2 must not write session_meta.json")
	}
}

func runGitForTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	gitPath, err := safeexec.LookPath("git")
	if err != nil {
		t.Skip("git unavailable")
	}
	devnull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	defer devnull.Close()
	env := append(os.Environ(),
		"GIT_AUTHOR_NAME=tester", "GIT_AUTHOR_EMAIL=tester@example.invalid",
		"GIT_COMMITTER_NAME=tester", "GIT_COMMITTER_EMAIL=tester@example.invalid",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
	)
	p, err := os.StartProcess(gitPath, append([]string{"git"}, args...), &os.ProcAttr{
		Dir:   dir,
		Env:   env,
		Files: []*os.File{devnull, devnull, devnull},
	})
	if err != nil {
		t.Fatalf("start git %v: %v", args, err)
	}
	st, err := p.Wait()
	if err != nil || !st.Success() {
		t.Fatalf("git %v failed: st=%v err=%v", args, st, err)
	}
}

// TestV103VisibilityPersistenceDoesNotModifyBioJSON verifies hide/unhide state
// persists in PrivateRoot(eid)/visibility.json (0600), leaves bio.json immutable,
// survives local/ cache wipes, and is shared cleanly across Git worktrees.
func TestV103VisibilityPersistenceDoesNotModifyBioJSON(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	// 1. Non-Git colocated ledger
	base := t.TempDir()
	plainDir := filepath.Join(base, "plain-proj")
	_ = os.MkdirAll(plainDir, 0o700)
	plainLedger := filepath.Join(plainDir, ".sula-bio")
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	if _, err := svc.InitializeV3(ctx, plainLedger, ConfigV3{
		DisplayName: "plain-vault", EntityKind: "project",
		AttachedTo: Attachment{Type: "path", Path: ".."}, Policy: DefaultPolicy(),
	}, true); err != nil {
		t.Fatalf("init plain: %v", err)
	}
	bioBefore, err := os.ReadFile(filepath.Join(plainLedger, "bio.json"))
	if err != nil {
		t.Fatal(err)
	}
	hPlain, err := store.OpenHome(plainLedger, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer hPlain.Close()

	if IsHidden(hPlain) {
		t.Fatalf("new ledger should default to visible")
	}
	st, changed, err := SetVisibility(hPlain, true, now)
	if err != nil || !changed || !st.Hidden || st.Schema != VisibilitySchema {
		t.Fatalf("SetVisibility(true): st=%+v changed=%v err=%v", st, changed, err)
	}
	// Idempotent second call.
	st2, changed2, err := SetVisibility(hPlain, true, now.Add(time.Minute))
	if err != nil || changed2 || !st2.Hidden {
		t.Fatalf("idempotent SetVisibility(true): st=%+v changed=%v err=%v", st2, changed2, err)
	}
	// Verify file permissions 0600 (POSIX) and bio.json untouched.
	info, err := os.Stat(VisibilityPath(hPlain))
	if err != nil {
		t.Fatalf("stat visibility.json: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("visibility.json mode=%o want 0600", perm)
		}
	}
	bioAfter, _ := os.ReadFile(filepath.Join(plainLedger, "bio.json"))
	if string(bioBefore) != string(bioAfter) {
		t.Fatalf("SetVisibility mutated immutable bio.json!")
	}
	// Surviving local/ cache wipe.
	_ = os.RemoveAll(hPlain.CachePath())
	if !IsHidden(hPlain) {
		t.Fatalf("hidden state lost after wiping local/ cache")
	}
	if _, changed, err := SetVisibility(hPlain, false, now.Add(2*time.Minute)); err != nil || !changed || IsHidden(hPlain) {
		t.Fatalf("SetVisibility(false) failed: changed=%v err=%v hidden=%v", changed, err, IsHidden(hPlain))
	}

	// 2. Git repo + sibling worktree sharing PrivateRoot(eid)/visibility.json
	gitRepo := filepath.Join(base, "git-vault")
	if err := os.MkdirAll(gitRepo, 0o700); err != nil {
		t.Fatal(err)
	}
	runGitForTest(t, gitRepo, "init", "-b", "main")
	gitLedger := filepath.Join(gitRepo, ".sula-bio")
	if _, err := svc.InitializeV3(ctx, gitLedger, ConfigV3{
		DisplayName: "git-vault", EntityKind: "project",
		AttachedTo: Attachment{Type: "path", Path: ".."}, Policy: DefaultPolicy(),
	}, true); err != nil {
		t.Fatalf("init git vault: %v", err)
	}
	runGitForTest(t, gitRepo, "add", ".sula-bio")
	runGitForTest(t, gitRepo, "commit", "-m", "init ledger")

	wtDir := filepath.Join(base, "git-vault-wt")
	runGitForTest(t, gitRepo, "worktree", "add", "-b", "feat-vis", wtDir)

	hMain, err := store.OpenHome(gitLedger, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer hMain.Close()
	hWT, err := store.OpenHome(filepath.Join(wtDir, ".sula-bio"), true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer hWT.Close()

	if _, _, err := SetVisibility(hMain, true, now); err != nil {
		t.Fatalf("SetVisibility on main: %v", err)
	}
	if !IsHidden(hWT) {
		t.Fatalf("sibling Git worktree did not observe shared PrivateRoot visibility.json")
	}
	if !strings.Contains(VisibilityPath(hMain), "sula-bio") {
		t.Fatalf("unexpected visibility path: %s", VisibilityPath(hMain))
	}
}
