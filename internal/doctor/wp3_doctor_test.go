package doctor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestWP3DoctorFormatGateAndPurgeVerification verifies:
//   - Missing FORMAT fails closed with E_FORMAT_TOO_OLD and doctor --fix NEVER touches legacy ledgers
//   - FORMAT write > 1 downgrades to read-only advisory without mutating
//   - Healthy Standard 1.0 ledger with entry@4 + laws@4 + session-turn@2 + erasure@1 passes doctor with 0 errors
//   - Erased entry missing tombstone fails doctor with E_UNAUTHORIZED_PURGE.
func TestWP3DoctorFormatGateAndPurgeVerification(t *testing.T) {
	ctx := context.Background()

	// 1. Legacy ledger missing FORMAT -> E_FORMAT_TOO_OLD; doctor --fix MUST NOT modify a single byte.
	legacyDir := filepath.Join(t.TempDir(), "legacy", ".sula-bio")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyBio := `{"schema_version":"3","entity_id":"1234567890abcdef1234567890abcdef"}` + "\n"
	if err := os.WriteFile(filepath.Join(legacyDir, "bio.json"), []byte(legacyBio), 0o600); err != nil {
		t.Fatal(err)
	}
	repLegacy := Run(ctx, Options{Path: legacyDir, Fix: true})
	if repLegacy.Healthy || !strings.Contains(check(repLegacy, "format").Summary, bio.ErrFormatTooOld) {
		t.Fatalf("expected E_FORMAT_TOO_OLD for missing FORMAT, got %+v", repLegacy.Checks)
	}
	if _, err := os.Stat(filepath.Join(legacyDir, "FORMAT")); !os.IsNotExist(err) {
		t.Fatalf("doctor --fix illegally created FORMAT in legacy ledger!")
	}
	if after, _ := os.ReadFile(filepath.Join(legacyDir, "bio.json")); string(after) != legacyBio {
		t.Fatalf("doctor --fix illegally modified legacy bio.json!")
	}

	// 2. Full Standard 1.0 ledger with purged entry + purged session turn passes doctor with 0 errors!
	base := t.TempDir()
	ledgerDir := filepath.Join(base, "std1", ".sula-bio")
	if err := os.MkdirAll(filepath.Dir(ledgerDir), 0o700); err != nil {
		t.Fatal(err)
	}
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, bio.Config{
		EntityKind:  "project",
		DisplayName: "wp3-doctor-check",
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	e1, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", TemporalLaw: "state", Topic: "architecture",
		Title: "Keep Standard 1.0 clean", Body: "Salted commitments everywhere.",
		SourceType: "told:human", IdempotencyKey: "doc-e1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, bio.LawOp{
		Action: "add", Scope: "core", Text: "Zero external dependencies.", Why: "craft",
	}); err != nil {
		t.Fatal(err)
	}
	t1, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-doc-1", Role: "user", Content: "Turn to purge", IdempotencyKey: "doc-t1", Channel: "cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	pRes, err := svc.Purge(ctx, h, cfg.EntityID, bio.PurgeInput{
		EntryIDs: []string{e1.ID}, TurnIDs: []string{t1.TurnID}, ReasonClass: "policy", By: "actor:admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	h.Close()

	repOK := Run(ctx, Options{Path: ledgerDir})
	if !repOK.Healthy {
		t.Fatalf("expected healthy doctor on Standard 1.0 ledger with valid erasures, got %+v", repOK.Checks)
	}

	// 3. Removing shared tombstone -> doctor MUST fail with E_UNAUTHORIZED_PURGE!
	if err := os.Remove(filepath.Join(ledgerDir, filepath.FromSlash(pRes.SharedTombstone))); err != nil {
		t.Fatal(err)
	}
	repBad := Run(ctx, Options{Path: ledgerDir})
	if repBad.Healthy || check(repBad, "entries").Status != "error" || !strings.Contains(strings.Join(check(repBad, "entries").Details, " "), bio.ErrUnauthorizedPurge) {
		t.Fatalf("expected E_UNAUTHORIZED_PURGE when tombstone deleted, got %+v", check(repBad, "entries"))
	}

	// 4. FORMAT write=2 downgrade -> read-only advisory, writes fail closed with E_FORMAT_READONLY_DOWNGRADE!
	if err := os.WriteFile(filepath.Join(ledgerDir, "FORMAT"), []byte("sula-bio/format read=1 write=2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hRO, err := store.OpenHome(ledgerDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer hRO.Close()
	if _, err := svc.Record(ctx, hRO, cfg.EntityID, bio.RecordInput{
		Title: "Blocked by FORMAT write=2", Body: "x", SourceType: "told:human", IdempotencyKey: "ro-block-1",
	}); bio.ErrorPayload(err).Code != bio.ErrFormatReadOnly {
		t.Fatalf("expected %s for FORMAT write=2, got %v", bio.ErrFormatReadOnly, err)
	}
}
