package route

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

func sb1RouteInitLedger(t *testing.T, dir, userHome, name string) (bio.Config, *bio.Service) {
	t.Helper()
	_ = os.MkdirAll(dir, 0o700)
	svc := &bio.Service{BlocklistPath: filepath.Join(filepath.Dir(dir), "absent-blocklist")}
	ledgerDir := filepath.Join(dir, ".sula-bio")
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, bio.Config{
		EntityKind:  "project",
		DisplayName: name,
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	return cfg, svc
}

func sb1RouteWriteEntry(t *testing.T, ledgerDir string, in bio.BuildEntryV4Input) bio.EntryV4 {
	t.Helper()
	rec, raw, err := bio.BuildEntryV4(in)
	if err != nil {
		t.Fatal(err)
	}
	full := filepath.Join(ledgerDir, filepath.FromSlash(rec.RelPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return rec
}

func sb1TreeDigest(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		// Use authoritative os.Lstat rather than cached WalkDir d.Info() (WIN32_FIND_DATA)
		// so Windows NTFS lazily-flushed directory index timestamps never cause false diffs.
		info, iErr := os.Lstat(p)
		if iErr != nil {
			return iErr
		}
		if d.IsDir() {
			lines = append(lines, fmt.Sprintf("D|%s|%d", rel, info.ModTime().UnixNano()))
			return nil
		}
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			return rErr
		}
		sum := sha256.Sum256(raw)
		lines = append(lines, fmt.Sprintf("F|%s|%d|%d|%s", rel, info.Size(), info.ModTime().UnixNano(), hex.EncodeToString(sum[:])))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(lines)
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l))
		h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestBindTenantFailClosedOnLoadError(t *testing.T) {
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	userCfg := filepath.Join(base, "config")
	_ = os.MkdirAll(userHome, 0o700)
	_ = os.MkdirAll(userCfg, 0o700)

	callerDir := filepath.Join(base, "caller")
	targetDir := filepath.Join(base, "target")
	callerCfg, _ := sb1RouteInitLedger(t, callerDir, userHome, "caller")
	targetCfg, svcTarget := sb1RouteInitLedger(t, targetDir, userHome, "target")

	// Set caller tenant = tenant-a.
	sb1RouteWriteEntry(t, filepath.Join(callerDir, ".sula-bio"), bio.BuildEntryV4Input{
		EntityID: callerCfg.EntityID, Namespace: "client", IdempotencyKey: "caller-tenant",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-a", Body: "tenant: tenant-a",
		EventTime: bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	// Subtest A (R1 / P1-8): All 256 shards exist in target; target starts as tenant-a, then switches to tenant-b
	// inside an existing shard with BOTH new file and sub-shard backdated to t2 = now-8s (strictly outside 3s window!)
	// while restoring top-level entries/ mtime to t1 = now-15s -> BindVerified MUST reject via SHA-256 sub-shard finger!
	targetLedger := filepath.Join(targetDir, ".sula-bio")
	for i := 0; i < 256; i++ {
		if err := os.MkdirAll(filepath.Join(targetLedger, "entries", fmt.Sprintf("%02x", i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 36; i++ {
		sb1RouteWriteEntry(t, targetLedger, bio.BuildEntryV4Input{
			EntityID: targetCfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("tp-%02d", i),
			Kind: "impression", TemporalLaw: "grain", Topic: "journal",
			Title: fmt.Sprintf("Pad %d", i), Body: "Pad.",
			EventTime: bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
			SourceType: "told", Provenance: "told:human", Confidence: "reported",
		})
	}
	sb1RouteWriteEntry(t, targetLedger, bio.BuildEntryV4Input{
		EntityID: targetCfg.EntityID, Namespace: "client", IdempotencyKey: "target-tenant-a",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-a", Body: "tenant: tenant-a",
		EventTime: bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	t1 := time.Now().Add(-15 * time.Second)
	_ = filepath.Walk(targetLedger, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, t1, t1)
		}
		return nil
	})
	th, err := store.OpenHome(targetLedger, true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svcTarget.World(th, targetCfg, bio.WorldOptions{DueOnly: true}, true); err != nil {
		t.Fatal(err)
	}
	th.Close()

	sess, err := OpenSession(SessionOptions{
		Profile:      Full,
		WorkspaceCWD: callerDir,
		UserHome:     userHome,
		UserConfig:   userCfg,
		SystemRoot:   filepath.Join(base, "no-sys"),
		ExtraRoots:   []string{targetDir},
	})
	if err != nil {
		t.Fatal(err)
	}
	var targetBound BoundEntity
	for _, b := range sess.ListEntities() {
		if b.EntityID == targetCfg.EntityID {
			targetBound = b
		}
	}
	if targetBound.EntityID == "" {
		t.Fatal("target entity not bound in session")
	}

	// First bind succeeds (both tenant-a) and warms hydrateMem.
	h1, _, err := sess.BindVerified(targetBound)
	if err != nil {
		t.Fatalf("expected initial same-tenant BindVerified to succeed: %v", err)
	}
	h1.Close()

	// Write tenant-b into existing shard, backdate new file & shard dir to t2 = now-8s (outside 3s window!),
	// and restore top-level entries/ mtime to t1!
	topPath := filepath.Join(targetLedger, "entries")
	topInfo, err := os.Stat(topPath)
	if err != nil {
		t.Fatal(err)
	}
	recB := sb1RouteWriteEntry(t, targetLedger, bio.BuildEntryV4Input{
		EntityID: targetCfg.EntityID, Namespace: "client", IdempotencyKey: "target-tenant-b",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-b", Body: "tenant: tenant-b",
		EventTime: bio.EventTime{Time: "2026-02-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	t2 := time.Now().Add(-8 * time.Second)
	recBPath := filepath.Join(targetLedger, filepath.FromSlash(recB.RelPath))
	_ = os.Chtimes(recBPath, t2, t2)
	_ = os.Chtimes(filepath.Dir(recBPath), t2, t2)
	_ = os.Chtimes(topPath, topInfo.ModTime(), topInfo.ModTime())

	if h2, _, bErr := sess.BindVerified(targetBound); bio.ErrorPayload(bErr).Code != bio.ErrTenantIsolation {
		if h2 != nil {
			h2.Close()
		}
		t.Fatalf("R1/P1-8 FAILED: stale tenant accepted by BindVerified (outside 3s window): err=%v", bErr)
	}

	// Subtest B (H6 + INV-1.1a): Corrupt target entry -> fail closed & nil ledger!
	corruptDir := filepath.Join(base, "corrupt-target")
	corruptCfg, _ := sb1RouteInitLedger(t, corruptDir, userHome, "corrupt")
	corruptLedger := filepath.Join(corruptDir, ".sula-bio")
	badFile := filepath.Join(corruptLedger, "entries", "aa", "k-aa0000000000.000000000000.md")
	_ = os.MkdirAll(filepath.Dir(badFile), 0o700)
	_ = os.WriteFile(badFile, []byte("not-a-valid-entry"), 0o600)

	corruptBound := BoundEntity{
		Handle:   "@id:" + corruptCfg.EntityID,
		RootPath: corruptLedger,
		EntityID: corruptCfg.EntityID,
		Online:   true,
	}
	if hBad, _, bErr := sess.BindVerified(corruptBound); bErr == nil || bio.ErrorPayload(bErr).Code != bio.ErrEntityChanged {
		if hBad != nil {
			hBad.Close()
		}
		t.Fatalf("H6 FAILED: BindVerified must fail closed on target hydration error, got err=%v", bErr)
	}
	if hBad, _, ledBad, bErr := sess.BindVerifiedLedger(context.Background(), corruptBound); bErr == nil || ledBad != nil {
		if hBad != nil {
			hBad.Close()
		}
		t.Fatalf("INV-1.1a FAILED: BindVerifiedLedger must fail and return nil ledger, got led=%v err=%v", ledBad, bErr)
	}
}

func TestBindCallerCorruptBeforeAndAfterSessionOpen(t *testing.T) {
	// P0-1: A corrupt caller @here ledger (either BEFORE session open or AFTER session open)
	// MUST NEVER disable the tenant firewall! Also verifies live caller tenant changes in
	// long-lived sessions (non-sticky HereTenantChecked).
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	userCfg := filepath.Join(base, "config")
	_ = os.MkdirAll(userHome, 0o700)
	_ = os.MkdirAll(userCfg, 0o700)

	targetDir := filepath.Join(base, "target-b")
	targetCfg, _ := sb1RouteInitLedger(t, targetDir, userHome, "target-b")
	sb1RouteWriteEntry(t, filepath.Join(targetDir, ".sula-bio"), bio.BuildEntryV4Input{
		EntityID: targetCfg.EntityID, Namespace: "client", IdempotencyKey: "tb-1",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-b", Body: "tenant: tenant-b",
		EventTime: bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	targetBound := BoundEntity{
		Handle:   "@id:" + targetCfg.EntityID,
		RootPath: filepath.Join(targetDir, ".sula-bio"),
		EntityID: targetCfg.EntityID,
		Online:   true,
	}

	// Case 1: Caller corrupted BEFORE OpenSession (non-deferred MCP session!).
	callerBeforeDir := filepath.Join(base, "caller-before")
	callerBeforeCfg, _ := sb1RouteInitLedger(t, callerBeforeDir, userHome, "caller-before")
	sb1RouteWriteEntry(t, filepath.Join(callerBeforeDir, ".sula-bio"), bio.BuildEntryV4Input{
		EntityID: callerBeforeCfg.EntityID, Namespace: "client", IdempotencyKey: "cb-t",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-a", Body: "tenant: tenant-a",
		EventTime: bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	// Plant corrupt stray .md in caller's entries/ BEFORE OpenSession.
	badBefore := filepath.Join(callerBeforeDir, ".sula-bio", "entries", "stray-corrupt.md")
	_ = os.WriteFile(badBefore, []byte("corrupt"), 0o600)

	sessBefore, err := OpenSession(SessionOptions{
		Profile:      Full,
		WorkspaceCWD: callerBeforeDir,
		UserHome:     userHome,
		UserConfig:   userCfg,
		SystemRoot:   filepath.Join(base, "no-sys"),
		ExtraRoots:   []string{targetDir},
	})
	if err != nil {
		t.Fatal(err)
	}
	if h, _, bErr := sessBefore.BindVerified(targetBound); bErr == nil || bio.ErrorPayload(bErr).Code != bio.ErrEntityChanged {
		if h != nil {
			h.Close()
		}
		t.Fatalf("P0-1 FAILED (corrupt BEFORE open): BindVerified bypassed tenant firewall: err=%v", bErr)
	}
	if h, _, led, bErr := sessBefore.BindVerifiedLedger(context.Background(), targetBound); bErr == nil || led != nil || bio.ErrorPayload(bErr).Code != bio.ErrEntityChanged {
		if h != nil {
			h.Close()
		}
		t.Fatalf("P0-1 FAILED (corrupt BEFORE open): BindVerifiedLedger bypassed tenant firewall: led=%v err=%v", led, bErr)
	}
	if h, _, bErr := sessBefore.BindRead("path:" + targetDir); bErr == nil || bio.ErrorPayload(bErr).Code != bio.ErrEntityChanged {
		if h != nil {
			h.Close()
		}
		t.Fatalf("P0-1 FAILED (corrupt BEFORE open): BindRead(path) bypassed tenant firewall: err=%v", bErr)
	}

	// Case 2: Caller clean at OpenSession, then corrupted AFTER OpenSession, AND self-BindVerified
	// is invoked first (which previously overwrote caller tenant to "" via RecordHereHydrated!).
	callerAfterDir := filepath.Join(base, "caller-after")
	callerAfterCfg, _ := sb1RouteInitLedger(t, callerAfterDir, userHome, "caller-after")
	sb1RouteWriteEntry(t, filepath.Join(callerAfterDir, ".sula-bio"), bio.BuildEntryV4Input{
		EntityID: callerAfterCfg.EntityID, Namespace: "client", IdempotencyKey: "ca-t",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-a", Body: "tenant: tenant-a",
		EventTime: bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	sessAfter, err := OpenSession(SessionOptions{
		Profile:      Full,
		WorkspaceCWD: callerAfterDir,
		UserHome:     userHome,
		UserConfig:   userCfg,
		SystemRoot:   filepath.Join(base, "no-sys"),
		ExtraRoots:   []string{targetDir},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt caller AFTER OpenSession.
	badAfter := filepath.Join(callerAfterDir, ".sula-bio", "entries", "bb", "k-bb0000000000.000000000000.md")
	_ = os.MkdirAll(filepath.Dir(badAfter), 0o700)
	_ = os.WriteFile(badAfter, []byte("corrupt-entry"), 0o600)

	// Bind self (@here) via BindVerified(needLedger=false): must NOT clear caller tenant or turn off firewall!
	var hereBound BoundEntity
	for _, b := range sessAfter.ListEntities() {
		if b.Handle == "@here" {
			hereBound = b
		}
	}
	if hSelf, _, err := sessAfter.BindVerified(hereBound); err == nil {
		hSelf.Close()
	}
	// Now attempting to bind tenant-b target MUST STILL FAIL CLOSED!
	if h, _, bErr := sessAfter.BindVerified(targetBound); bErr == nil || bio.ErrorPayload(bErr).Code != bio.ErrEntityChanged {
		if h != nil {
			h.Close()
		}
		t.Fatalf("P0-1 FAILED (corrupt AFTER open): BindVerified bypassed tenant firewall: err=%v", bErr)
	}
	if h, _, led, bErr := sessAfter.BindReadLedger(context.Background(), "path:"+targetDir); bErr == nil || led != nil || bio.ErrorPayload(bErr).Code != bio.ErrEntityChanged {
		if h != nil {
			h.Close()
		}
		t.Fatalf("P0-1 FAILED (corrupt AFTER open): BindReadLedger(path) bypassed tenant firewall: led=%v err=%v", led, bErr)
	}

	// Case 3: Caller tenant mutates live from tenant-b -> tenant-c in a long-lived session (no sticky cache!).
	_ = os.Remove(badAfter)
	callerLiveDir := filepath.Join(base, "caller-live")
	callerLiveCfg, _ := sb1RouteInitLedger(t, callerLiveDir, userHome, "caller-live")
	sb1RouteWriteEntry(t, filepath.Join(callerLiveDir, ".sula-bio"), bio.BuildEntryV4Input{
		EntityID: callerLiveCfg.EntityID, Namespace: "client", IdempotencyKey: "cl-tb",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-b", Body: "tenant: tenant-b",
		EventTime: bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	sessLive, err := OpenSession(SessionOptions{
		Profile:      Full,
		WorkspaceCWD: callerLiveDir,
		UserHome:     userHome,
		UserConfig:   userCfg,
		SystemRoot:   filepath.Join(base, "no-sys"),
		ExtraRoots:   []string{targetDir},
	})
	if err != nil {
		t.Fatal(err)
	}
	hOK, _, err := sessLive.BindVerified(targetBound)
	if err != nil {
		t.Fatalf("expected same-tenant (tenant-b) bind to succeed initially: %v", err)
	}
	hOK.Close()

	// Mutate caller's tenant on disk to tenant-c!
	sb1RouteWriteEntry(t, filepath.Join(callerLiveDir, ".sula-bio"), bio.BuildEntryV4Input{
		EntityID: callerLiveCfg.EntityID, Namespace: "client", IdempotencyKey: "cl-tc",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-c", Body: "tenant: tenant-c",
		EventTime: bio.EventTime{Time: "2026-02-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	if hDeny, _, bErr := sessLive.BindVerified(targetBound); bio.ErrorPayload(bErr).Code != bio.ErrTenantIsolation {
		if hDeny != nil {
			hDeny.Close()
		}
		t.Fatalf("P0-1 FAILED (live caller tenant drift): expected ErrTenantIsolation, got err=%v", bErr)
	}
}

func TestBindNestedLedgerEnforcesTenantIsolation(t *testing.T) {
	// P1-2: cwd is in /outer/inner (@here = inner, tenant-inner); path selector points to /outer
	// (different EntityID, tenant-outer). Even though isWorkspaceInsideLedger(/outer) is true,
	// cfg.EntityID != @here.EntityID so tenant isolation MUST reject!
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	userCfg := filepath.Join(base, "config")
	_ = os.MkdirAll(userHome, 0o700)
	_ = os.MkdirAll(userCfg, 0o700)

	outerDir := filepath.Join(base, "outer")
	innerDir := filepath.Join(outerDir, "inner")
	outerCfg, _ := sb1RouteInitLedger(t, outerDir, userHome, "outer")
	innerCfg, _ := sb1RouteInitLedger(t, innerDir, userHome, "inner")

	sb1RouteWriteEntry(t, filepath.Join(outerDir, ".sula-bio"), bio.BuildEntryV4Input{
		EntityID: outerCfg.EntityID, Namespace: "client", IdempotencyKey: "outer-t",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-outer", Body: "tenant: tenant-outer",
		EventTime: bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	sb1RouteWriteEntry(t, filepath.Join(innerDir, ".sula-bio"), bio.BuildEntryV4Input{
		EntityID: innerCfg.EntityID, Namespace: "client", IdempotencyKey: "inner-t",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-inner", Body: "tenant: tenant-inner",
		EventTime: bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	for _, deferHydrate := range []bool{false, true} {
		sess, err := OpenSession(SessionOptions{
			Profile:      Full,
			WorkspaceCWD: innerDir,
			UserHome:     userHome,
			UserConfig:   userCfg,
			SystemRoot:   filepath.Join(base, "no-sys"),
			DeferHydrate: deferHydrate,
		})
		if err != nil {
			t.Fatal(err)
		}
		if h, _, led, bErr := sess.BindReadLedger(context.Background(), "path:"+outerDir); bio.ErrorPayload(bErr).Code != bio.ErrTenantIsolation || led != nil {
			if h != nil {
				h.Close()
			}
			t.Fatalf("P1-2 FAILED (defer=%v): BindReadLedger(nested outer) expected ErrTenantIsolation & nil led, got led=%v err=%v", deferHydrate, led, bErr)
		}
		if h, _, bErr := sess.BindRead("path:" + outerDir); bio.ErrorPayload(bErr).Code != bio.ErrTenantIsolation {
			if h != nil {
				h.Close()
			}
			t.Fatalf("P1-2 FAILED (defer=%v): BindRead(nested outer) expected ErrTenantIsolation, got err=%v", deferHydrate, bErr)
		}
		outerBound := BoundEntity{
			Handle:   "@here^1",
			RootPath: filepath.Join(outerDir, ".sula-bio"),
			EntityID: outerCfg.EntityID,
			Online:   true,
		}
		if h, _, led, bErr := sess.BindVerifiedLedger(context.Background(), outerBound); bio.ErrorPayload(bErr).Code != bio.ErrTenantIsolation || led != nil {
			if h != nil {
				h.Close()
			}
			t.Fatalf("P1-2 FAILED (defer=%v): BindVerifiedLedger(nested outer) expected ErrTenantIsolation, got led=%v err=%v", deferHydrate, led, bErr)
		}
	}
}

func TestBindSiblingWorktreePathSelector(t *testing.T) {
	// P1-3: A path selector pointing to a sibling git worktree MUST close the sibling handle
	// and delegate to bindLedger(ctx, "@here"), returning @here's own ledger and tenant!
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	userCfg := filepath.Join(base, "config")
	_ = os.MkdirAll(userHome, 0o700)
	_ = os.MkdirAll(userCfg, 0o700)

	mainWT := filepath.Join(base, "repo-main")
	mainGit := filepath.Join(mainWT, ".git")
	wtGitDir := filepath.Join(mainGit, "worktrees", "sib")
	siblingWT := filepath.Join(base, "repo-sibling")
	for _, d := range []string{mainGit, wtGitDir, siblingWT} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(mainGit, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
	_ = os.WriteFile(filepath.Join(wtGitDir, "HEAD"), []byte("ref: refs/heads/sib\n"), 0o600)
	_ = os.WriteFile(filepath.Join(wtGitDir, "commondir"), []byte("../..\n"), 0o600)
	_ = os.WriteFile(filepath.Join(siblingWT, ".git"), []byte("gitdir: "+wtGitDir+"\n"), 0o600)

	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent-blocklist")}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), filepath.Join(mainWT, ".sula-bio"), bio.Config{
		EntityKind:  "project",
		DisplayName: "wt-main",
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	// Copy FORMAT + bio.json into siblingWT/.sula-bio (simulating a sibling worktree checkout without mainWT's tenant entry).
	sibLedger := filepath.Join(siblingWT, ".sula-bio")
	_ = os.MkdirAll(sibLedger, 0o700)
	for _, fn := range []string{"FORMAT", "bio.json"} {
		raw, err := os.ReadFile(filepath.Join(mainWT, ".sula-bio", fn))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sibLedger, fn), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Add tenant-a ONLY in mainWT (uncommitted), leaving siblingWT without any tenant entry!
	sb1RouteWriteEntry(t, filepath.Join(mainWT, ".sula-bio"), bio.BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "wt-tenant",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-a", Body: "tenant: tenant-a",
		EventTime: bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	sess, err := OpenSession(SessionOptions{
		Profile:      Full,
		WorkspaceCWD: mainWT,
		UserHome:     userHome,
		UserConfig:   userCfg,
		SystemRoot:   filepath.Join(base, "no-sys"),
	})
	if err != nil {
		t.Fatal(err)
	}
	h, bound, led, err := sess.BindReadLedger(context.Background(), "path:"+siblingWT)
	if err != nil {
		t.Fatalf("BindReadLedger(siblingWT): %v", err)
	}
	defer h.Close()

	wantPath := filepath.Join(mainWT, ".sula-bio")
	if !store.SamePath(h.Path(), wantPath) {
		t.Fatalf("P1-3 FAILED: returned handle path=%q, want @here path=%q", h.Path(), wantPath)
	}
	if bound.Tenant != "tenant-a" || led.Config().Tenant != "tenant-a" {
		t.Fatalf("P1-3 FAILED: sibling worktree blanked tenant: bound=%q led=%q", bound.Tenant, led.Config().Tenant)
	}
	liveTenant, tErr := sess.HereTenantChecked(context.Background())
	if tErr != nil || liveTenant != "tenant-a" {
		t.Fatalf("P1-3 FAILED: caller @here tenant corrupted: tenant=%q err=%v", liveTenant, tErr)
	}
}

func TestBindCopiedEntityIDDifferentPathRejectsCrossTenant(t *testing.T) {
	// Round-3 hardening: a copied ledger with @here's EntityID at an unrelated path
	// (neither same path nor same git common dir) with a different tenant MUST NOT
	// bypass route-level tenant isolation!
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	userCfg := filepath.Join(base, "config")
	_ = os.MkdirAll(userHome, 0o700)
	_ = os.MkdirAll(userCfg, 0o700)

	hereDir := filepath.Join(base, "here-proj")
	hereCfg, _ := sb1RouteInitLedger(t, hereDir, userHome, "here-orig")
	sb1RouteWriteEntry(t, filepath.Join(hereDir, ".sula-bio"), bio.BuildEntryV4Input{
		EntityID: hereCfg.EntityID, Namespace: "client", IdempotencyKey: "orig-t",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-a", Body: "tenant: tenant-a",
		EventTime: bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	// Copy FORMAT + bio.json (identical EntityID!) into an unrelated directory and set tenant-b.
	copyDir := filepath.Join(base, "unrelated-copy")
	copyLedger := filepath.Join(copyDir, ".sula-bio")
	_ = os.MkdirAll(copyLedger, 0o700)
	for _, fn := range []string{"FORMAT", "bio.json"} {
		raw, err := os.ReadFile(filepath.Join(hereDir, ".sula-bio", fn))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(copyLedger, fn), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sb1RouteWriteEntry(t, copyLedger, bio.BuildEntryV4Input{
		EntityID: hereCfg.EntityID, Namespace: "client", IdempotencyKey: "copy-t",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-b", Body: "tenant: tenant-b",
		EventTime: bio.EventTime{Time: "2026-01-02T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-02T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	for _, deferHydrate := range []bool{false, true} {
		sess, err := OpenSession(SessionOptions{
			Profile:      Full,
			WorkspaceCWD: hereDir,
			UserHome:     userHome,
			UserConfig:   userCfg,
			SystemRoot:   filepath.Join(base, "no-sys"),
			DeferHydrate: deferHydrate,
		})
		if err != nil {
			t.Fatal(err)
		}
		h, _, led, err := sess.BindReadLedger(context.Background(), "path:"+copyDir)
		if h != nil {
			h.Close()
		}
		if led != nil {
			t.Fatalf("defer=%v: INV-1.1a violated: non-nil ledger on cross-tenant copied-ID path", deferHydrate)
		}
		if err == nil || bio.ErrorPayload(err).Code != bio.ErrTenantIsolation {
			t.Fatalf("defer=%v: copied-ID ledger at unrelated path with tenant-b MUST reject with ErrTenantIsolation, got %v", deferHydrate, err)
		}
		h2, _, err2 := sess.BindRead("path:" + copyDir)
		if h2 != nil {
			h2.Close()
		}
		if err2 == nil || bio.ErrorPayload(err2).Code != bio.ErrTenantIsolation {
			t.Fatalf("defer=%v: BindRead(copied-ID) MUST reject with ErrTenantIsolation, got %v", deferHydrate, err2)
		}
	}
}

func TestConcurrentBindReadAndVerifiedLedgerRace(t *testing.T) {
	// P1-4: 12 concurrent goroutines binding @here AND a real external same-tenant
	// target on the same Session under -race (exercises concurrent hereTenantChecked too!).
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	userCfg := filepath.Join(base, "config")
	_ = os.MkdirAll(userHome, 0o700)
	_ = os.MkdirAll(userCfg, 0o700)

	hereDir := filepath.Join(base, "here")
	hereCfg, _ := sb1RouteInitLedger(t, hereDir, userHome, "here-race")
	sb1RouteWriteEntry(t, filepath.Join(hereDir, ".sula-bio"), bio.BuildEntryV4Input{
		EntityID: hereCfg.EntityID, Namespace: "client", IdempotencyKey: "hr-t",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-a", Body: "tenant: tenant-a",
		EventTime: bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	extDir := filepath.Join(base, "ext-same-tenant")
	extCfg, _ := sb1RouteInitLedger(t, extDir, userHome, "ext-race")
	sb1RouteWriteEntry(t, filepath.Join(extDir, ".sula-bio"), bio.BuildEntryV4Input{
		EntityID: extCfg.EntityID, Namespace: "client", IdempotencyKey: "ext-t",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-a", Body: "tenant: tenant-a",
		EventTime: bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	sess, err := OpenSession(SessionOptions{
		Profile:      Full,
		WorkspaceCWD: hereDir,
		UserHome:     userHome,
		UserConfig:   userCfg,
		SystemRoot:   filepath.Join(base, "no-sys"),
		ExtraRoots:   []string{extDir},
	})
	if err != nil {
		t.Fatal(err)
	}
	var hereBound, extBound BoundEntity
	for _, b := range sess.ListEntities() {
		if b.Handle == "@here" {
			hereBound = b
		} else if b.EntityID == extCfg.EntityID {
			extBound = b
		}
	}
	if extBound.EntityID == "" {
		t.Fatal("expected external extra root entity in session")
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for g := 0; g < 12; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for iter := 0; iter < 5; iter++ {
				h1, b1, l1, err := sess.BindReadLedger(context.Background(), "@here")
				if err != nil {
					errCh <- fmt.Errorf("g%d BindReadLedger(@here): %w", id, err)
					return
				}
				if b1.Tenant != "tenant-a" || l1 == nil {
					h1.Close()
					errCh <- fmt.Errorf("g%d unexpected @here tenant=%q", id, b1.Tenant)
					return
				}
				h1.Close()

				h2, b2, l2, err := sess.BindVerifiedLedger(context.Background(), hereBound)
				if err != nil {
					errCh <- fmt.Errorf("g%d BindVerifiedLedger(@here): %w", id, err)
					return
				}
				if b2.Tenant != "tenant-a" || l2 == nil {
					h2.Close()
					errCh <- fmt.Errorf("g%d unexpected verified @here tenant=%q", id, b2.Tenant)
					return
				}
				h2.Close()

				// External target exercises concurrent hereTenantChecked() calls on the same Session!
				h3, b3, l3, err := sess.BindVerifiedLedger(context.Background(), extBound)
				if err != nil {
					errCh <- fmt.Errorf("g%d BindVerifiedLedger(ext): %w", id, err)
					return
				}
				if b3.Tenant != "tenant-a" || l3 == nil {
					h3.Close()
					errCh <- fmt.Errorf("g%d unexpected ext tenant=%q", id, b3.Tenant)
					return
				}
				h3.Close()

				_ = sess.ListEntities()
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestBenchGateSB1RouteBindThenWorld(t *testing.T) {
	// Gate 4 routed through real route.OpenSession + BindReadLedger + WorldFromLedger
	// so any double-load regression in the route layer fails Gate 4!
	if os.Getenv("MEMLEDGER_BENCH_GATE") != "1" {
		t.Skip("set MEMLEDGER_BENCH_GATE=1 to run route-layer Gate 4 benchmark")
	}
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	userCfg := filepath.Join(base, "config")
	_ = os.MkdirAll(userHome, 0o700)
	_ = os.MkdirAll(userCfg, 0o700)

	projDir := filepath.Join(base, "gate4-proj")
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	_ = os.MkdirAll(projDir, 0o700)
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	svc := &bio.Service{
		BlocklistPath: filepath.Join(base, "absent"),
		Clock:         func() time.Time { return now },
	}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, bio.Config{
		EntityKind: "project", DisplayName: "gate4-route",
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 256; i++ {
		_ = os.MkdirAll(filepath.Join(ledgerDir, "entries", fmt.Sprintf("%02x", i)), 0o700)
	}
	baseTS := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 7000; i++ {
		ts := baseTS.Add(time.Duration(i) * time.Minute).Format(time.RFC3339)
		sb1RouteWriteEntry(t, ledgerDir, bio.BuildEntryV4Input{
			EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("g4-%05d", i),
			Kind: "impression", TemporalLaw: "grain", Topic: "journal",
			Title: fmt.Sprintf("Gate4 grain #%05d", i), Body: fmt.Sprintf("Body %d.", i),
			EventTime: bio.EventTime{Time: ts, Basis: "exact"}, RecordedAt: ts,
			SourceType: "told", Provenance: "told:human", Confidence: "reported",
		})
	}
	past := time.Now().Add(-15 * time.Second)
	_ = filepath.Walk(ledgerDir, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, past, past)
		}
		return nil
	})
	rawHome, err := store.OpenHome(ledgerDir, false, userHome)
	if err != nil {
		t.Fatal(err)
	}
	defer rawHome.Close()
	catPath := filepath.Join(rawHome.PrivatePath(), "local", bio.EntryCatalogFileName)

	// Verify exact single-load invariant through real OpenSession(DeferHydrate: true) + BindReadLedger!
	bio.ResetRuntimeCaches()
	_ = os.Remove(catPath)
	beforeLoads := bio.EntryCatalogLoads.Load()
	sessCheck, err := OpenSession(SessionOptions{
		Profile: Full, WorkspaceCWD: projDir, UserHome: userHome, UserConfig: userCfg,
		SystemRoot: filepath.Join(base, "no-sys"), DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	hCheck, _, ledCheck, err := sessCheck.BindReadLedger(context.Background(), "@here")
	if err != nil {
		t.Fatal(err)
	}
	_ = ledCheck.PersistCatalog(hCheck)
	if _, _, _, err := svc.WorldFromLedger(context.Background(), hCheck, ledCheck.Config(), ledCheck, bio.WorldOptions{DueOnly: true}); err != nil {
		hCheck.Close()
		t.Fatal(err)
	}
	hCheck.Close()
	if delta := bio.EntryCatalogLoads.Load() - beforeLoads; delta != 1 {
		t.Fatalf("Gate 4 route-layer single-load FAILED: EntryCatalogLoads delta=%d, want 1", delta)
	}

	// Interleaved 3 paired runs (after 1 warmup) to eliminate thermal/GC order bias.
	runRouteOnce := func() time.Duration {
		bio.ResetRuntimeCaches()
		_ = os.Remove(catPath)
		t0 := time.Now()
		sess, err := OpenSession(SessionOptions{
			Profile: Full, WorkspaceCWD: projDir, UserHome: userHome, UserConfig: userCfg,
			SystemRoot: filepath.Join(base, "no-sys"), DeferHydrate: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		h, _, led, err := sess.BindReadLedger(context.Background(), "@here")
		if err != nil {
			t.Fatal(err)
		}
		_ = led.PersistCatalog(h)
		if _, _, _, err := svc.WorldFromLedger(context.Background(), h, led.Config(), led, bio.WorldOptions{DueOnly: true}); err != nil {
			h.Close()
			t.Fatal(err)
		}
		h.Close()
		return time.Since(t0)
	}
	runSingleOnce := func() time.Duration {
		bio.ResetRuntimeCaches()
		_ = os.Remove(catPath)
		t0 := time.Now()
		led, err := bio.LoadLedger(context.Background(), rawHome, cfg)
		if err != nil {
			t.Fatal(err)
		}
		_ = led.PersistCatalog(rawHome)
		if _, _, _, err := svc.WorldFromLedger(context.Background(), rawHome, cfg, led, bio.WorldOptions{DueOnly: true}); err != nil {
			t.Fatal(err)
		}
		return time.Since(t0)
	}
	// 1 warmup pair.
	_ = runRouteOnce()
	_ = runSingleOnce()
	var routeDurs, singleDurs []time.Duration
	for i := 0; i < 3; i++ {
		routeDurs = append(routeDurs, runRouteOnce())
		singleDurs = append(singleDurs, runSingleOnce())
	}
	slices.Sort(routeDurs)
	slices.Sort(singleDurs)
	routeMed := routeDurs[1]
	singleMed := singleDurs[1]
	ratio := float64(routeMed) / float64(max(1, int64(singleMed)))
	t.Logf("Gate 4 (real route OpenSession+BindReadLedger, median of 3): route=%dms single_load=%dms ratio=%.2f (<= 1.10)",
		routeMed.Milliseconds(), singleMed.Milliseconds(), ratio)
	if ratio > 1.10 {
		t.Fatalf("Gate 4 (route) FAILED: route OpenSession+BindReadLedger+World (%v) exceeded single_load*1.10 (%v)",
			routeMed, singleMed)
	}
}
