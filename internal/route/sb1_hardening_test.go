package route

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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
		info, iErr := d.Info()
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

	// Subtest A (R1): All 256 shards exist in target; target starts as tenant-a, then switches to tenant-b
	// inside an existing shard while restoring top-level entries/ mtime -> BindVerified MUST reject!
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
	// Warm catalog and backdate > 10s so hydrateMem caches tenant-a.
	th, err := store.OpenHome(targetLedger, true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svcTarget.World(th, targetCfg, bio.WorldOptions{DueOnly: true}, true); err != nil {
		t.Fatal(err)
	}
	th.Close()
	past := time.Now().Add(-10 * time.Second)
	_ = filepath.Walk(targetLedger, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, past, past)
		}
		return nil
	})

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

	// First bind succeeds (both tenant-a).
	h1, _, err := sess.BindVerified(targetBound)
	if err != nil {
		t.Fatalf("expected initial same-tenant BindVerified to succeed: %v", err)
	}
	h1.Close()

	// Now write tenant-b into existing shard and restore top-level entries/ mtime.
	topPath := filepath.Join(targetLedger, "entries")
	topInfo, err := os.Stat(topPath)
	if err != nil {
		t.Fatal(err)
	}
	sb1RouteWriteEntry(t, targetLedger, bio.BuildEntryV4Input{
		EntityID: targetCfg.EntityID, Namespace: "client", IdempotencyKey: "target-tenant-b",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-b", Body: "tenant: tenant-b",
		EventTime: bio.EventTime{Time: "2026-02-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	_ = os.Chtimes(topPath, topInfo.ModTime(), topInfo.ModTime())

	if h2, _, bErr := sess.BindVerified(targetBound); bio.ErrorPayload(bErr).Code != bio.ErrTenantIsolation {
		if h2 != nil {
			h2.Close()
		}
		t.Fatalf("R1 FAILED: stale tenant accepted by BindVerified: err=%v", bErr)
	}

	// Subtest B (H6 + INV-1.1a): Corrupt an entry in a second target ledger so HydrateConfigChecked fails ->
	// BindVerified MUST fail closed (ErrEntityChanged), and BindVerifiedLedger MUST return nil ledger!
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
		t.Fatalf("H6 FAILED: BindVerified must fail closed on hydration load error, got err=%v", bErr)
	}
	if hBad, _, ledBad, bErr := sess.BindVerifiedLedger(context.Background(), corruptBound); bErr == nil || ledBad != nil {
		if hBad != nil {
			hBad.Close()
		}
		t.Fatalf("INV-1.1a FAILED: BindVerifiedLedger must fail and return nil ledger, got led=%v err=%v", ledBad, bErr)
	}
}

func TestPeerBindNeverPersistsCatalog(t *testing.T) {
	// R11 / INV-1.1b: Binding a peer with >=32 entries and no entry_catalog.bin MUST NEVER touch peer's tree.
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	userCfg := filepath.Join(base, "config")
	_ = os.MkdirAll(userHome, 0o700)
	_ = os.MkdirAll(userCfg, 0o700)

	callerDir := filepath.Join(base, "caller")
	peerDir := filepath.Join(base, "peer")
	callerCfg, _ := sb1RouteInitLedger(t, callerDir, userHome, "caller")
	peerCfg, _ := sb1RouteInitLedger(t, peerDir, userHome, "peer")

	peerLedger := filepath.Join(peerDir, ".sula-bio")
	for i := 0; i < 48; i++ {
		sb1RouteWriteEntry(t, peerLedger, bio.BuildEntryV4Input{
			EntityID: peerCfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("peer-e-%02d", i),
			Kind: "impression", TemporalLaw: "grain", Topic: "journal",
			Title: fmt.Sprintf("Peer note %d", i), Body: "Body.",
			EventTime: bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
			SourceType: "told", Provenance: "told:human", Confidence: "reported",
		})
	}

	// Configure bilateral readonly peer link + trust approvals.
	ch, err := store.OpenHome(filepath.Join(callerDir, ".sula-bio"), true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	ph, err := store.OpenHome(peerLedger, true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	pOut := bio.Peer{EntityID: peerCfg.EntityID, Alias: "peer-ro", Path: peerLedger, OutboundAccess: bio.PeerAccessReadOnly}
	pIn := bio.Peer{EntityID: callerCfg.EntityID, Alias: "caller", Path: filepath.Join(callerDir, ".sula-bio"), InboundGrant: bio.PeerAccessReadOnly}
	outBytes, _ := json.MarshalIndent(map[string]any{"format": "sula-bio/peers@1", "peers": []bio.Peer{pOut}}, "", "  ")
	inBytes, _ := json.MarshalIndent(map[string]any{"format": "sula-bio/peers@1", "peers": []bio.Peer{pIn}}, "", "  ")
	_ = os.WriteFile(filepath.Join(ch.PrivatePath(), "peers.json"), outBytes, 0o600)
	_ = os.WriteFile(filepath.Join(ph.PrivatePath(), "peers.json"), inBytes, 0o600)
	if _, err := bio.ApprovePeerTrust(ch, pOut, "test", now); err != nil {
		t.Fatal(err)
	}
	if _, err := bio.ApprovePeerTrust(ph, pIn, "test", now); err != nil {
		t.Fatal(err)
	}
	peerPrivate := ph.PrivatePath()
	ch.Close()
	ph.Close()

	// Ensure peer has NO entry_catalog.bin before binding.
	_ = os.Remove(filepath.Join(peerPrivate, "local", bio.EntryCatalogFileName))

	beforeLedger := sb1TreeDigest(t, peerDir)
	beforePrivate := sb1TreeDigest(t, peerPrivate)

	sess, err := OpenSession(SessionOptions{
		Profile:      Full,
		WorkspaceCWD: callerDir,
		UserHome:     userHome,
		UserConfig:   userCfg,
		SystemRoot:   filepath.Join(base, "no-sys"),
		DeferHydrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	targets, _, err := sess.ResolvePeersGroup()
	if err != nil {
		t.Fatal(err)
	}
	var peerBound BoundEntity
	for _, b := range targets {
		if b.EntityID == peerCfg.EntityID {
			peerBound = b
		}
	}
	if peerBound.EntityID == "" || !peerBound.IsPeer {
		t.Fatalf("peer not resolved in @peers: %+v", targets)
	}
	h, liveBound, led, err := sess.BindVerifiedLedger(context.Background(), peerBound)
	if err != nil {
		t.Fatalf("BindVerifiedLedger(peer): %v", err)
	}
	if liveBound.RoleKind != "peer" || led == nil || len(led.Entries()) != 48 {
		t.Fatalf("unexpected peer bind result: role=%q entries=%d", liveBound.RoleKind, len(led.Entries()))
	}
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent-blocklist")}
	if _, _, _, err := svc.WorldFromLedger(context.Background(), h, led.Config(), led, bio.WorldOptions{DueOnly: true}); err != nil {
		t.Fatal(err)
	}
	h.Close()

	if afterLedger := sb1TreeDigest(t, peerDir); afterLedger != beforeLedger {
		t.Fatal("R11 FAILED: peer ledger directory tree was modified during read!")
	}
	if afterPrivate := sb1TreeDigest(t, peerPrivate); afterPrivate != beforePrivate {
		t.Fatal("R11 FAILED: peer PrivateRoot directory tree was modified (catalog persisted on peer)!")
	}
}
