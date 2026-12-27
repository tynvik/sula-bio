package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

func setupDoctorLedger(t *testing.T, name string) (string, bio.ConfigV3, *bio.Service) {
	t.Helper()
	base := t.TempDir()
	proj := filepath.Join(base, name)
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(proj, ".sula-bio")
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := svc.InitializeV3(context.Background(), path, bio.ConfigV3{
		DisplayName:     name,
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	return path, cfg, svc
}

// TestDoctorUniversalFS_HygieneParasitesSyncConflictsAndDeadLease tests that:
// 1. Doctor flags verified parasites, sync conflicts, and dead orphan write.lease.
// 2. Doctor --fix removes verified AppleDouble/parasites and dead write.lease.
// 3. Doctor --fix NEVER deletes sync-conflict artifacts.
// 4. Zero-byte local/clock_regress (power-loss stub) does NOT trigger false error.
func TestDoctorUniversalFS_HygieneParasitesSyncConflictsAndDeadLease(t *testing.T) {
	path, cfg, svc := setupDoctorLedger(t, "hygiene")
	ctx := context.Background()

	h, err := store.OpenHome(path, true, "")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind:           "fact",
		Topic:          "architecture",
		Title:          "Hygiene baseline",
		Body:           "Baseline entry for doctor hygiene tests.",
		SourceType:     "told:agent",
		IdempotencyKey: "hyg-base-0001",
		Channel:        "cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	h.Close()

	// 1. Inject binary AppleDouble, .DS_Store, sync conflict, dead orphan write.lease, and 0-byte clock_regress.
	adMagic := append([]byte{0x00, 0x05, 0x16, 0x07, 0x00, 0x02, 0x00, 0x00}, make([]byte, 32)...)
	shardDir := filepath.Join(path, "entries", rec.ID[2:4])
	adFile := filepath.Join(shardDir, "._"+rec.ID+".md")
	dsFile := filepath.Join(path, "entries", ".DS_Store")
	conflictFile := filepath.Join(shardDir, rec.ID+".sync-conflict-20261208-120000-ABC.md")
	if err := os.WriteFile(adFile, adMagic, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dsFile, adMagic, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conflictFile, []byte("precious user conflict copy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Dead orphan write.lease (stale foreign host > 1 hour old).
	deadLease := store.LeaseRecord{
		Format:       "sula-bio/lock-lease@1",
		Token:        "dead-orphan-token",
		Seq:          1,
		PID:          999999,
		HostID:       "dead-host-xyz",
		AcquiredUTC:  time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339Nano),
		HeartbeatUTC: time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339Nano),
		TTLSec:       60,
	}
	leaseBytes, _ := json.Marshal(deadLease)
	leasePath := filepath.Join(path, "private", "locks", "write.lease")
	if err := os.WriteFile(leasePath, leaseBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	// 0-byte power-loss stub for local/clock_regress.
	if err := os.MkdirAll(filepath.Join(path, "private", "local"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "private", "local", "clock_regress"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// Run read-only doctor first.
	rep := Run(ctx, Options{Path: path, Service: svc})
	if rep.Healthy {
		t.Fatalf("expected doctor to flag sync conflict / dead lease, got Healthy=true")
	}
	var allDetails []string
	for _, c := range rep.Checks {
		allDetails = append(allDetails, c.Summary)
		allDetails = append(allDetails, c.Details...)
	}
	joined := strings.Join(allDetails, "\n")
	if !strings.Contains(joined, "sync-conflict") && !strings.Contains(joined, "conflict") {
		t.Fatalf("expected sync conflict in checks, got: %s", joined)
	}
	if strings.Contains(joined, "clock regression") {
		t.Fatalf("0-byte local/clock_regress stub must NOT falsely trigger clock regression: %s", joined)
	}

	// Run doctor --fix: must remove AppleDouble, .DS_Store, dead lease, and MUST PRESERVE sync conflict!
	_ = Run(ctx, Options{Path: path, Service: svc, Fix: true})
	if _, err := os.Stat(adFile); !os.IsNotExist(err) {
		t.Fatalf("doctor --fix should have removed binary AppleDouble %s", adFile)
	}
	if _, err := os.Stat(dsFile); !os.IsNotExist(err) {
		t.Fatalf("doctor --fix should have removed .DS_Store %s", dsFile)
	}
	if _, err := os.Stat(leasePath); !os.IsNotExist(err) {
		t.Fatalf("doctor --fix should have removed dead orphan write.lease")
	}
	if raw, err := os.ReadFile(conflictFile); err != nil || string(raw) != "precious user conflict copy\n" {
		t.Fatalf("doctor --fix MUST NEVER delete sync conflict file! err=%v", err)
	}
}

// TestDoctorUniversalFS_CRLFRecoveryAndTamperRefusal verifies that doctor --fix
// restores hash-verified CRLF truth files to LF and installs .gitattributes,
// while REFUSING to overwrite a tampered CRLF file.
func TestDoctorUniversalFS_CRLFRecoveryAndTamperRefusal(t *testing.T) {
	path, cfg, svc := setupDoctorLedger(t, "crlf-doc")
	ctx := context.Background()

	h, err := store.OpenHome(path, true, "")
	if err != nil {
		t.Fatal(err)
	}
	rec1, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind:           "fact",
		Topic:          "architecture",
		Title:          "Valid CRLF entry",
		Body:           "Original valid body.\nSecond line.\n",
		SourceType:     "told:agent",
		IdempotencyKey: "doc-crlf-0001",
		Channel:        "cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	rec2, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind:           "fact",
		Topic:          "architecture",
		Title:          "Tampered CRLF entry",
		Body:           "Will be tampered.\nSecond line.\n",
		SourceType:     "told:agent",
		IdempotencyKey: "doc-crlf-0002",
		Channel:        "cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	h.Close()

	// Remove .gitattributes to simulate pre-v1.2.0 ledger checked out with core.autocrlf=true.
	_ = os.Remove(filepath.Join(path, ".gitattributes"))

	entryFile := func(id string) (string, []byte) {
		m, _ := filepath.Glob(filepath.Join(path, "entries", id[2:4], id+".*.md"))
		if len(m) != 1 {
			t.Fatalf("expected one file for %s, got %v", id, m)
		}
		raw, err := os.ReadFile(m[0])
		if err != nil {
			t.Fatal(err)
		}
		return m[0], raw
	}
	p1, b1 := entryFile(rec1.ID)
	p2, b2 := entryFile(rec2.ID)
	crlf1 := bytes.ReplaceAll(b1, []byte("\n"), []byte("\r\n"))
	crlf2Tampered := bytes.Replace(bytes.ReplaceAll(b2, []byte("\n"), []byte("\r\n")), []byte("Will be tampered."), []byte("WAS TAMPERED!"), 1)
	_ = os.WriteFile(p1, crlf1, 0o600)
	_ = os.WriteFile(p2, crlf2Tampered, 0o600)

	// Run doctor --fix.
	rep := Run(ctx, Options{Path: path, Service: svc, Fix: true})

	// 1. Valid CRLF entry MUST be restored to canonical LF.
	after1, _ := os.ReadFile(p1)
	if bio.HasCRLF(after1) {
		t.Fatalf("expected valid CRLF entry to be restored to LF by doctor --fix")
	}
	// 2. .gitattributes MUST be installed.
	if ga, err := os.ReadFile(filepath.Join(path, ".gitattributes")); err != nil || !strings.Contains(string(ga), "-text") {
		t.Fatalf("expected doctor --fix to install .gitattributes, got %q err=%v", string(ga), err)
	}
	// 3. Tampered CRLF entry MUST NOT be overwritten and MUST remain flagged as a problem!
	after2, _ := os.ReadFile(p2)
	if !bytes.Equal(after2, crlf2Tampered) {
		t.Fatalf("doctor --fix MUST NOT silently overwrite a tampered CRLF file!")
	}
	if rep.Healthy {
		t.Fatalf("expected doctor report to remain !Healthy with tampered entry present")
	}
}

// TestDoctorUniversalFS_PureReadOnlyContainerZeroProblems verifies that running
// doctor on a locked-down read-only ledger with local/ deleted, empty HOME, and
// read-only TMPDIR reports 0 problems.
func TestDoctorUniversalFS_PureReadOnlyContainerZeroProblems(t *testing.T) {
	path, cfg, svc := setupDoctorLedger(t, "ro-doc")
	ctx := context.Background()

	h, err := store.OpenHome(path, true, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind:           "decision",
		Topic:          "operations",
		Title:          "Read-only doctor check",
		Body:           "Must report zero problems in pure read-only container.",
		SourceType:     "told:agent",
		IdempotencyKey: "ro-doc-0001",
		Channel:        "cli",
	}); err != nil {
		t.Fatal(err)
	}
	h.Close()

	_ = os.RemoveAll(filepath.Join(path, "local"))
	roTmp := filepath.Join(t.TempDir(), "ro-tmp")
	_ = os.MkdirAll(roTmp, 0o555)
	t.Cleanup(func() {
		_ = os.Chmod(roTmp, 0o700)
	})

	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	t.Setenv("APPDATA", "")
	t.Setenv("LOCALAPPDATA", "")
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("TMPDIR", roTmp)
	t.Setenv("TEMP", roTmp)
	t.Setenv("TMP", roTmp)

	rep := Run(ctx, Options{Path: path, Service: svc})
	if !rep.Healthy {
		t.Fatalf("expected Healthy=true in read-only container env (no HOME, ro TMPDIR, no local/), got %+v", rep.Checks)
	}
	// Verify doctor did NOT write or recreate local/ on read-only run.
	if _, err := os.Stat(filepath.Join(path, "local")); !os.IsNotExist(err) {
		t.Fatalf("read-only doctor must not recreate local/ directory")
	}

	// Verify read-only mount permission policy accepts 0444/0555 snapshots when caps.ReadOnly == true.
	roFile := filepath.Join(t.TempDir(), "ro-snap.md")
	_ = os.WriteFile(roFile, []byte("ok\n"), 0o444)
	_ = os.Chmod(roFile, 0o444)
	t.Cleanup(func() { _ = os.Chmod(roFile, 0o600) })
	st, err := os.Lstat(roFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyPermissionsForCaps(st, 0o600, -1, store.FSCaps{PermClass: store.PermAuthoritativePOSIX, ReadOnly: true}); err != nil {
		t.Fatalf("VerifyPermissionsForCaps on ReadOnly mount rejected 0444 snapshot: %v", err)
	}
}
