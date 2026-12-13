package doctor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

func isolateDoctorEnv(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	t.Setenv("HOME", filepath.Join(base, "home"))
	t.Setenv("USERPROFILE", filepath.Join(base, "home"))
	t.Setenv("APPDATA", filepath.Join(base, "appdata"))
	t.Setenv("LOCALAPPDATA", filepath.Join(base, "localappdata"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "xdg-config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(base, "xdg-data"))
	t.Setenv("SULA_BIO_CONFIG", filepath.Join(base, "sula-config"))
	t.Setenv("SULA_BIO_DATA", filepath.Join(base, "sula-data"))
	return base
}

func makeDoctorKey(t *testing.T) (ed25519.PrivateKey, string, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, pubLine, fp := bio.SignSSHSIGEd25519(priv, []byte("probe"), "probe")
	return priv, pubLine, fp
}

func TestHP2_DoctorGovernedSignedErasureAndAudits(t *testing.T) {
	ctx := context.Background()
	base := isolateDoctorEnv(t)
	projDir := filepath.Join(base, "proj")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")

	privA, pubA, fpA := makeDoctorKey(t)
	nextObj, _ := bio.MarshalJCS(map[string]any{"keys": []string{fpA}, "threshold": 1}, true)
	nextDigest := "sha256:" + bio.DomainSHA256Hex(bio.DomainNextKeys, nextObj)

	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, bio.Config{
		DisplayName:     "hp2-doctor",
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: projDir},
	}, bio.InitOptions{
		NoGit: true,
		Inception: &bio.InceptionV1{
			Keys:       []string{fpA},
			Threshold:  1,
			NextDigest: nextDigest,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(filepath.Join(ledgerDir, "controllers"), 0o700); err != nil {
		t.Fatal(err)
	}
	pkRaw, _ := bio.MarshalJCS(map[string]string{fpA: pubA}, false)
	if err := os.WriteFile(filepath.Join(ledgerDir, "controllers", "pubkeys.json"), append(pkRaw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write a signed entry@4 and purge it with controller signature!
	bIn := bio.BuildEntryV4Input{
		EntityID:       cfg.EntityID,
		Namespace:      "cli",
		IdempotencyKey: "doc-purge-1",
		Kind:           "fact",
		Title:          "Secret",
		Body:           "Secret body\n",
		RecordedAt:     "2026-12-10T00:00:00Z",
		SourceType:     "told",
		Provenance:     "told:human✓",
		Signer:         fpA,
		Sig:            "pending",
		SaltOverride:   bytes.Repeat([]byte{0x41}, 16),
	}
	e, _, err := bio.BuildEntryV4(bIn)
	if err != nil {
		t.Fatal(err)
	}
	sig, _, _ := bio.SignSSHSIGEd25519(privA, []byte(e.Seal), bio.SSHSIGNamespaceEntry)
	bIn.Sig = sig
	e, raw, err := bio.BuildEntryV4(bIn)
	if err != nil {
		t.Fatal(err)
	}
	rel := bio.EntryRelPathV4(e.HK, e.ContentHex)
	if err := os.MkdirAll(filepath.Dir(filepath.Join(ledgerDir, rel)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ledgerDir, rel), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	if _, err := svc.Purge(ctx, h, cfg.EntityID, bio.PurgeInput{
		EntryIDs:    []string{e.ID},
		ReasonClass: "secret_leak",
		By:          fpA,
		SignFunc: func(seal string) (string, error) {
			s, _, _ := bio.SignSSHSIGEd25519(privA, []byte(seal), bio.SSHSIGNamespaceErasure)
			return s, nil
		},
	}); err != nil {
		t.Fatalf("Purge signed: %v", err)
	}

	// S0-01: doctor.Run MUST pass with 0 problems on validly signed erasure@1 tombstone AND include "controllers" check!
	docOpts := Options{
		Path:          ledgerDir,
		WorkspaceDir:  projDir,
		UserHome:      filepath.Join(base, "home"),
		HostConfigDir: filepath.Join(base, "sula-config"),
		HostDataDir:   filepath.Join(base, "sula-data"),
		Service:       svc,
	}
	rep := Run(ctx, docOpts)
	if !rep.Healthy {
		t.Fatalf("doctor.Run expected Healthy on governed ledger with signed erasure, got checks: %+v", rep.Checks)
	}
	foundControllers := false
	for _, c := range rep.Checks {
		if c.Name == "controllers" {
			foundControllers = true
			if c.Status != "ok" {
				t.Fatalf("controllers check expected ok, got %+v", c)
			}
		}
	}
	if !foundControllers {
		t.Fatalf("doctor report missing 'controllers' check")
	}

	// Plant a symlink inside controllers/ -> doctor symlink audit MUST catch it!
	decoy := filepath.Join(base, "outside.txt")
	_ = os.WriteFile(decoy, []byte("x"), 0o600)
	symPath := filepath.Join(ledgerDir, "controllers", "evil-link")
	if err := os.Symlink(decoy, symPath); err != nil {
		t.Fatal(err)
	}
	repSym := Run(ctx, docOpts)
	if repSym.Healthy {
		t.Fatalf("doctor MUST flag symlink under controllers/")
	}
	_ = os.Remove(symPath)

	// Plant an unsigned told:human✓ entry on disk -> doctor MUST fail with E_BAD_SIGNATURE!
	forged, forgedSignedRaw, err := bio.BuildEntryV4(bio.BuildEntryV4Input{
		EntityID:       cfg.EntityID,
		Namespace:      "cli",
		IdempotencyKey: "unsigned-doc-chk",
		Kind:           "fact",
		Title:          "Forged",
		Body:           "Forged\n",
		RecordedAt:     "2026-12-10T00:00:01Z",
		SourceType:     "told",
		Provenance:     "told:human✓",
		Signer:         fpA,
		Sig:            "pending",
	})
	if err != nil {
		t.Fatal(err)
	}
	var stripped []string
	for _, ln := range strings.Split(string(forgedSignedRaw), "\n") {
		if !strings.HasPrefix(ln, "sig: ") {
			stripped = append(stripped, ln)
		}
	}
	forgedRaw := []byte(strings.Join(stripped, "\n"))
	forgedRel := bio.EntryRelPathV4(forged.HK, forged.ContentHex)
	if err := os.MkdirAll(filepath.Dir(filepath.Join(ledgerDir, forgedRel)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ledgerDir, forgedRel), forgedRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	repBad := Run(ctx, docOpts)
	if repBad.Healthy {
		t.Fatalf("doctor MUST fail on unsigned told:human✓ entry on disk")
	}
}
