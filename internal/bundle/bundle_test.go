package bundle

import (
	"archive/tar"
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
	"github.com/tynvik/sula-bio/internal/trust"
)

func TestBundleExportImportRoundTripAndTamperRejection(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}

	// Create source ledger with entries + standing laws + session turn.
	srcProj := filepath.Join(base, "src")
	dstProj := filepath.Join(base, "dst")
	os.MkdirAll(srcProj, 0o700)
	os.MkdirAll(dstProj, 0o700)

	srcLedger := filepath.Join(srcProj, ".sula-bio")
	cfgSrc, err := svc.InitializeV3(ctx, srcLedger, bio.ConfigV3{
		DisplayName:     "bundle-src",
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: srcProj},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	hSrc, err := store.OpenHome(srcLedger, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer hSrc.Close()

	if _, err := svc.Record(ctx, hSrc, cfgSrc.EntityID, bio.RecordInput{
		Kind:           "decision",
		SourceType:     "told:human",
		Topic:          "architecture",
		Title:          "Offline bundle test decision",
		Body:           "Unidirectional bundles use POSIX ustar + SSHSIG.",
		IdempotencyKey: "bundle-dec-001",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyLaw(ctx, hSrc, cfgSrc.EntityID, bio.LawOp{
		Action: "add",
		Text:   "Never run bidirectional cross-host sync",
		Why:    "SPEC-1.0 §8.6",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, hSrc, cfgSrc.EntityID, bio.SessionAppendInput{
		SessionID:      "sess-bundle-1",
		Role:           "user",
		Content:        "Exporting session turn into offline bundle",
		IdempotencyKey: "turn-bundle-001",
	}); err != nil {
		t.Fatal(err)
	}

	// Copy FORMAT + bio.json to dst so dst shares the same entity_id (federated replica).
	dstLedger := filepath.Join(dstProj, ".sula-bio")
	os.MkdirAll(dstLedger, 0o700)
	for _, fn := range []string{"FORMAT", "bio.json"} {
		b, err := os.ReadFile(filepath.Join(srcLedger, fn))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dstLedger, fn), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hDst, err := store.OpenHome(dstLedger, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer hDst.Close()
	cfgDst, err := bio.OpenConfig(hDst)
	if err != nil {
		t.Fatal(err)
	}

	// Generate Ed25519 signing key.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubLine, fp, err := trust.FormatEd25519SSHPubKey(pub, "bundle@sula-bio.invalid")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Export signed .tar.gz bundle including sessions.
	bundlePath := filepath.Join(base, "out.tar.gz")
	expRes, err := Export(ctx, hSrc, cfgSrc, ExportOptions{
		OutPath:         bundlePath,
		IncludeSessions: true,
		Signer:          fp,
		SignFunc: func(digest string) (string, string, error) {
			sig, _, gotFP, err := trust.SignSSHSIGEd25519(priv, []byte(digest), trust.NamespaceBundle)
			return sig, gotFP, err
		},
	})
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}
	if !expRes.Signed || !expRes.Compressed || expRes.MemberCount < 3 {
		t.Fatalf("unexpected export result: %+v", expRes)
	}

	// 2. Import with wrong public key MUST fail with E_BAD_SIGNATURE.
	wrongPub, _, _ := ed25519.GenerateKey(rand.Reader)
	wrongPubLine, _, _ := trust.FormatEd25519SSHPubKey(wrongPub, "wrong@sula-bio.invalid")
	_, err = Import(ctx, hDst, cfgDst, ImportOptions{
		InPath:           bundlePath,
		RequireSignature: true,
		PubKeys:          map[string]string{fp: wrongPubLine},
	})
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrBadSignature {
		t.Fatalf("wrong pubkey expected E_BAD_SIGNATURE, got %v", err)
	}

	// 3. Valid signed import succeeds and merges entries + laws + sessions cleanly.
	impRes, err := Import(ctx, hDst, cfgDst, ImportOptions{
		InPath:           bundlePath,
		RequireSignature: true,
		PubKeys:          map[string]string{fp: pubLine},
	})
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if !impRes.SignatureVerified || impRes.Added < 3 {
		t.Fatalf("unexpected import result: %+v", impRes)
	}
	// Verify re-importing is idempotent (all skipped).
	impRes2, err := Import(ctx, hDst, cfgDst, ImportOptions{
		InPath:           bundlePath,
		RequireSignature: true,
		PubKeys:          map[string]string{fp: pubLine},
	})
	if err != nil || impRes2.Added != 0 || impRes2.SkippedExisting != impRes.MembersChecked {
		t.Fatalf("idempotent re-import failed: res=%+v err=%v", impRes2, err)
	}

	// Verify imported entries and laws are readable in dst ledger!
	entries, err := bio.EnumerateEntries(hDst.Root(), cfgDst)
	if err != nil || len(entries) != 1 || entries[0].Title != "Offline bundle test decision" {
		t.Fatalf("imported entries mismatch: len=%d err=%v", len(entries), err)
	}
	laws, err := bio.ReadLawLedger(hDst, cfgDst)
	if err != nil || len(laws.Rules) != 1 {
		t.Fatalf("imported laws mismatch: len=%d err=%v", len(laws.Rules), err)
	}

	// 4. Tampered member digest MUST fail with E_CHECKSUM_MISMATCH.
	plainPath := filepath.Join(base, "plain.tar")
	if _, err := Export(ctx, hSrc, cfgSrc, ExportOptions{OutPath: plainPath}); err != nil {
		t.Fatal(err)
	}
	rawTar, err := os.ReadFile(plainPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(rawTar, []byte("Unidirectional bundles"), []byte("Tampered------ bundles"), 1)
	tamperPath := filepath.Join(base, "tampered.tar")
	if err := os.WriteFile(tamperPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Import(ctx, hDst, cfgDst, ImportOptions{InPath: tamperPath})
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrChecksumMismatch {
		t.Fatalf("tampered bundle expected E_CHECKSUM_MISMATCH, got %v", err)
	}

	// 5. Path traversal tar member MUST fail with E_FS_UNSAFE.
	var evil bytes.Buffer
	tw := tar.NewWriter(&evil)
	_ = tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeReg,
		Name:     "../escape.txt",
		Size:     4,
		Mode:     0o644,
	})
	_, _ = tw.Write([]byte("evil"))
	_ = tw.Close()
	evilPath := filepath.Join(base, "evil.tar")
	if err := os.WriteFile(evilPath, evil.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Import(ctx, hDst, cfgDst, ImportOptions{InPath: evilPath})
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrFSUnsafe {
		t.Fatalf("path traversal bundle expected E_FS_UNSAFE, got %v", err)
	}

	_ = strings.TrimSpace(expRes.BundleDigest)
}
