package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

func isolateBundleEnv(t *testing.T) string {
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

func makeBundleKey(t *testing.T) (ed25519.PrivateKey, string, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, pubLine, fp := bio.SignSSHSIGEd25519(priv, []byte("probe"), "probe")
	return priv, pubLine, fp
}

func buildCustomTarGz(t *testing.T, files map[string][]byte, order []string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "custom.tar.gz")
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, name := range order {
		data := files[name]
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o600,
			Size:     int64(len(data)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

func sha256Prefixed(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func TestHP2_BundlePreFlightCritUnknownFieldCaseDupAtomicAndThreshold(t *testing.T) {
	ctx := context.Background()
	base := isolateBundleEnv(t)

	privA, pubA, fpA := makeBundleKey(t)
	privB, pubB, fpB := makeBundleKey(t)
	nextObj, _ := bio.MarshalJCS(map[string]any{"keys": []string{fpA, fpB}, "threshold": 2}, true)
	nextDigest := "sha256:" + bio.DomainSHA256Hex(bio.DomainNextKeys, nextObj)

	srcProj := filepath.Join(base, "src")
	dstProj := filepath.Join(base, "dst")
	_ = os.MkdirAll(srcProj, 0o700)
	_ = os.MkdirAll(dstProj, 0o700)
	srcLedger := filepath.Join(srcProj, ".sula-bio")
	dstLedger := filepath.Join(dstProj, ".sula-bio")

	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := svc.InitializeV3WithOptions(ctx, srcLedger, bio.Config{
		DisplayName:     "hp2-bundle",
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: srcProj},
	}, bio.InitOptions{
		NoGit: true,
		Inception: &bio.InceptionV1{
			Keys:       []string{fpA, fpB},
			Threshold:  2,
			NextDigest: nextDigest,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcLedger, "controllers"), 0o700); err != nil {
		t.Fatal(err)
	}
	pkRaw, _ := bio.MarshalJCS(map[string]string{fpA: pubA, fpB: pubB}, false)
	if err := os.WriteFile(filepath.Join(srcLedger, "controllers", "pubkeys.json"), append(pkRaw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	// Clone bio.json + FORMAT + controllers/pubkeys.json to destination ledger (same entity_id, threshold=2).
	if err := os.MkdirAll(filepath.Join(dstLedger, "controllers"), 0o700); err != nil {
		t.Fatal(err)
	}
	bioBytes, _ := os.ReadFile(filepath.Join(srcLedger, "bio.json"))
	fmtBytes, _ := os.ReadFile(filepath.Join(srcLedger, "FORMAT"))
	_ = os.WriteFile(filepath.Join(dstLedger, "bio.json"), bioBytes, 0o600)
	_ = os.WriteFile(filepath.Join(dstLedger, "FORMAT"), fmtBytes, 0o600)
	_ = os.WriteFile(filepath.Join(dstLedger, "controllers", "pubkeys.json"), append(pkRaw, '\n'), 0o600)

	dstHome, err := store.OpenHome(dstLedger, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer dstHome.Close()
	dstCfg, err := bio.OpenConfig(dstHome)
	if err != nil {
		t.Fatal(err)
	}

	// Build two valid entry@4 files.
	e1, e1Raw, err := bio.BuildEntryV4(bio.BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "cli", IdempotencyKey: "b-1",
		Kind: "fact", Title: "Entry 1", Body: "Body 1\n", RecordedAt: "2026-12-10T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	e1Rel := bio.EntryRelPathV4(e1.HK, e1.ContentHex)

	e2, e2Raw, err := bio.BuildEntryV4(bio.BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "cli", IdempotencyKey: "b-2",
		Kind: "fact", Title: "Entry 2", Body: "Body 2\n", RecordedAt: "2026-12-10T00:00:01Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	e2Rel := bio.EntryRelPathV4(e2.HK, e2.ContentHex)

	makeManifest := func(members []map[string]any, extra map[string]any, signers map[string]ed25519.PrivateKey) ([]byte, []byte) {
		memAny := make([]any, len(members))
		for i, mm := range members {
			memAny[i] = mm
		}
		m := map[string]any{
			"created_at": "2026-12-10T00:00:02Z",
			"crit":       []any{},
			"entity_id":  cfg.EntityID,
			"format":     BundleFormat,
			"members":    memAny,
			"redactions": []any{},
		}
		for k, v := range extra {
			m[k] = v
		}
		dig, err := computeManifestDigestFromMap(m)
		if err != nil {
			t.Fatal(err)
		}
		m["bundle_digest"] = dig
		var sigBlob []byte
		if len(signers) == 1 {
			for fp, priv := range signers {
				s, _, _ := bio.SignSSHSIGEd25519(priv, []byte(dig), bio.SSHSIGNamespaceBundle)
				m["signer"] = fp
				sigBlob = []byte(s)
			}
		} else if len(signers) > 1 {
			sm := map[string]any{}
			for fp, priv := range signers {
				s, _, _ := bio.SignSSHSIGEd25519(priv, []byte(dig), bio.SSHSIGNamespaceBundle)
				sm[fp] = s
			}
			m["sigs"] = sm
			sigBlob, _ = json.Marshal(sm)
		}
		raw, err := bio.MarshalJCS(m, false)
		if err != nil {
			t.Fatal(err)
		}
		return append(raw, '\n'), sigBlob
	}

	// 1. Non-array crit in MANIFEST.json MUST fail with E_UNSUPPORTED_CRIT.
	mCrit, sigCrit := makeManifest([]map[string]any{{"path": e1Rel, "sha256": sha256Prefixed(e1Raw), "size": len(e1Raw)}}, map[string]any{"crit": "v2"}, map[string]ed25519.PrivateKey{fpA: privA, fpB: privB})
	pCrit := buildCustomTarGz(t, map[string][]byte{"MANIFEST.json": mCrit, "MANIFEST.sig": sigCrit, e1Rel: e1Raw}, []string{"MANIFEST.json", "MANIFEST.sig", e1Rel})
	if _, err := Import(ctx, dstHome, dstCfg, ImportOptions{InPath: pCrit}); err == nil || bio.ErrorPayload(err).Code != bio.ErrUnsupportedCrit {
		t.Fatalf("non-array crit expected E_UNSUPPORTED_CRIT, got %v", err)
	}

	// 2. Case-folded duplicate member paths MUST fail.
	e1Upper := strings.ToUpper(e1Rel[:7]) + e1Rel[7:]
	mDup, sigDup := makeManifest([]map[string]any{
		{"path": e1Rel, "sha256": sha256Prefixed(e1Raw), "size": len(e1Raw)},
		{"path": e1Upper, "sha256": sha256Prefixed(e1Raw), "size": len(e1Raw)},
	}, nil, map[string]ed25519.PrivateKey{fpA: privA, fpB: privB})
	pDup := buildCustomTarGz(t, map[string][]byte{"MANIFEST.json": mDup, "MANIFEST.sig": sigDup, e1Rel: e1Raw, e1Upper: e1Raw}, []string{"MANIFEST.json", "MANIFEST.sig", e1Rel, e1Upper})
	if _, err := Import(ctx, dstHome, dstCfg, ImportOptions{InPath: pDup}); err == nil {
		t.Fatalf("case-folded duplicate member paths must be rejected")
	}

	// 3. M-of-N threshold enforcement (threshold=2): 1-of-2 signature MUST fail!
	mOne, sigOne := makeManifest([]map[string]any{{"path": e1Rel, "sha256": sha256Prefixed(e1Raw), "size": len(e1Raw)}}, nil, map[string]ed25519.PrivateKey{fpA: privA})
	pOne := buildCustomTarGz(t, map[string][]byte{"MANIFEST.json": mOne, "MANIFEST.sig": sigOne, e1Rel: e1Raw}, []string{"MANIFEST.json", "MANIFEST.sig", e1Rel})
	if _, err := Import(ctx, dstHome, dstCfg, ImportOptions{InPath: pOne}); err == nil || bio.ErrorPayload(err).Code != bio.ErrBadSignature {
		t.Fatalf("1-of-2 signed bundle on threshold=2 ledger expected E_BAD_SIGNATURE, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dstLedger, e1Rel)); !os.IsNotExist(err) {
		t.Fatalf("rejected 1-of-2 bundle must not write %s", e1Rel)
	}

	// 4. Atomic zero-partial-write: pre-plant conflicting bytes at e2Rel; bundle contains [e1Rel, e2Rel] with valid 2-of-2 sig -> MUST fail BEFORE writing e1Rel!
	e2Abs := filepath.Join(dstLedger, e2Rel)
	if err := os.MkdirAll(filepath.Dir(e2Abs), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e2Abs, []byte("conflicting-existing-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	mAtom, sigAtom := makeManifest([]map[string]any{
		{"path": e1Rel, "sha256": sha256Prefixed(e1Raw), "size": len(e1Raw)},
		{"path": e2Rel, "sha256": sha256Prefixed(e2Raw), "size": len(e2Raw)},
	}, nil, map[string]ed25519.PrivateKey{fpA: privA, fpB: privB})
	pAtom := buildCustomTarGz(t, map[string][]byte{"MANIFEST.json": mAtom, "MANIFEST.sig": sigAtom, e1Rel: e1Raw, e2Rel: e2Raw}, []string{"MANIFEST.json", "MANIFEST.sig", e1Rel, e2Rel})
	if _, err := Import(ctx, dstHome, dstCfg, ImportOptions{InPath: pAtom}); err == nil || bio.ErrorPayload(err).Code != bio.ErrChecksumMismatch {
		t.Fatalf("conflicting destination member expected E_CHECKSUM_MISMATCH, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dstLedger, e1Rel)); !os.IsNotExist(err) {
		t.Fatalf("ATOMICITY VIOLATED: failed import partially wrote %s!", e1Rel)
	}
	_ = os.Remove(e2Abs)

	// 5. Unknown non-critical field in MANIFEST.json preserved in bundle_digest + 2-of-2 threshold sig -> SUCCEEDS!
	mOK, sigOK := makeManifest([]map[string]any{
		{"path": e1Rel, "sha256": sha256Prefixed(e1Raw), "size": len(e1Raw)},
		{"path": e2Rel, "sha256": sha256Prefixed(e2Raw), "size": len(e2Raw)},
	}, map[string]any{"x_future_noncrit": "preserved-in-digest"}, map[string]ed25519.PrivateKey{fpA: privA, fpB: privB})
	pOK := buildCustomTarGz(t, map[string][]byte{"MANIFEST.json": mOK, "MANIFEST.sig": sigOK, e1Rel: e1Raw, e2Rel: e2Raw}, []string{"MANIFEST.json", "MANIFEST.sig", e1Rel, e2Rel})
	res, err := Import(ctx, dstHome, dstCfg, ImportOptions{InPath: pOK})
	if err != nil {
		t.Fatalf("valid 2-of-2 bundle with unknown non-critical field failed: %v", err)
	}
	if res.Added != 2 {
		t.Fatalf("expected 2 added files, got %d", res.Added)
	}
}
