package upgrade

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/trust"
)

// TestHP1_UpToDateSameReleaseSeqAndConflictingVersion verifies S1-08(1):
//   - Same release_seq & same version -> up_to_date cleanly for both --check and normal upgrade (0 downloads).
//   - Same release_seq & conflicting version -> E_INVALID_MANIFEST.
//   - Lower release_seq -> E_INVALID_MANIFEST rollback.
func TestHP1_UpToDateSameReleaseSeqAndConflictingVersion(t *testing.T) {
	ctx := context.Background()
	plat := runtime.GOOS + "/" + runtime.GOARCH
	binName := fmt.Sprintf("sula-bio-%s-%s", runtime.GOOS, runtime.GOARCH)
	realBin := realTestGoBinary(t)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pubLine, _, err := trust.FormatEd25519SSHPubKey(pub, "test-release@sula-bio.invalid")
	if err != nil {
		t.Fatal(err)
	}

	var dlCount atomic.Int32
	var manifestMu sync.RWMutex
	var servedManifest []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest.json":
			manifestMu.RLock()
			cp := servedManifest
			manifestMu.RUnlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(cp)
		case "/releases/latest/" + binName:
			dlCount.Add(1)
			_, _ = w.Write(realBin)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	distDir := t.TempDir()
	writeExecutable(t, filepath.Join(distDir, binName), realBin)

	m, err := BuildManifest(BuildManifestOptions{
		DistDir:    distDir,
		Version:    "1.0.0",
		BaseURL:    srv.URL + "/releases/latest",
		ReleaseSeq: 1,
		ReleasedAt: now,
		Expires:    now.Add(30 * 24 * time.Hour),
		PrivateKey: priv,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawM, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	manifestMu.Lock()
	servedManifest = rawM
	manifestMu.Unlock()

	targetPath := filepath.Join(t.TempDir(), "sula-bio")
	writeExecutable(t, targetPath, []byte("current-v1.0.0"))

	// 1. CheckOnly with CurrentReleaseSeq == 1 & CurrentVersion == "1.0.0" -> up_to_date.
	resChk, err := Run(ctx, Options{
		CurrentVersion:    "v1.0.0",
		CurrentReleaseSeq: 1,
		ManifestURL:       srv.URL + "/releases/latest.json",
		TargetPath:        targetPath,
		PublicKey:         pubLine,
		CheckOnly:         true,
		Platform:          plat,
		Now:               func() time.Time { return now },
	})
	if err != nil || resChk.Status != "up_to_date" || !resChk.OK {
		t.Fatalf("CheckOnly same release_seq & version expected up_to_date, got res=%+v err=%v", resChk, err)
	}

	// 2. Normal upgrade with CurrentReleaseSeq == 1 & CurrentVersion == "1.0.0" -> up_to_date, 0 downloads.
	resRun, err := Run(ctx, Options{
		CurrentVersion:    "1.0.0",
		CurrentReleaseSeq: 1,
		ManifestURL:       srv.URL + "/releases/latest.json",
		TargetPath:        targetPath,
		PublicKey:         pubLine,
		Platform:          plat,
		Now:               func() time.Time { return now },
	})
	if err != nil || resRun.Status != "up_to_date" || !resRun.OK {
		t.Fatalf("normal upgrade same release_seq & version expected up_to_date, got res=%+v err=%v", resRun, err)
	}
	if dlCount.Load() != 0 {
		t.Fatalf("up_to_date must not download binary, got %d downloads", dlCount.Load())
	}

	// 3. Same release_seq (1 == 1) with DIFFERENT version ("0.9.9" != "1.0.0") -> E_INVALID_MANIFEST.
	_, err = Run(ctx, Options{
		CurrentVersion:    "0.9.9",
		CurrentReleaseSeq: 1,
		ManifestURL:       srv.URL + "/releases/latest.json",
		TargetPath:        targetPath,
		PublicKey:         pubLine,
		Platform:          plat,
		Now:               func() time.Time { return now },
	})
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrInvalidManifest {
		t.Fatalf("same release_seq with conflicting version expected E_INVALID_MANIFEST, got %v", err)
	}

	// 4. Lower release_seq (1 < 2) -> E_INVALID_MANIFEST rollback.
	_, err = Run(ctx, Options{
		CurrentVersion:    "1.0.0",
		CurrentReleaseSeq: 2,
		ManifestURL:       srv.URL + "/releases/latest.json",
		TargetPath:        targetPath,
		PublicKey:         pubLine,
		Platform:          plat,
		Now:               func() time.Time { return now },
	})
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrInvalidManifest {
		t.Fatalf("lower release_seq rollback expected E_INVALID_MANIFEST, got %v", err)
	}
}

// TestHP1_ManifestCritAndUnknownFieldJCSPreservation verifies S1-08(2):
//   - Non-empty or non-array crit rejected with E_UNSUPPORTED_CRIT.
//   - Empty crit: [] accepted.
//   - Unknown non-critical fields are preserved verbatim in ManifestDigest / VerifyManifestBytes,
//     and tampering with an unknown field after signing fails with E_BAD_SIGNATURE.
func TestHP1_ManifestCritAndUnknownFieldJCSPreservation(t *testing.T) {
	pub, priv, fp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pubLine, _, err := trust.FormatEd25519SSHPubKey(pub, "test@sula-bio.invalid")
	if err != nil {
		t.Fatal(err)
	}

	signRawObj := func(obj map[string]any) []byte {
		t.Helper()
		env := make(map[string]any, len(obj))
		for k, v := range obj {
			if k == "sig" || k == "signer" {
				continue
			}
			env[k] = v
		}
		jcsBytes, err := bio.MarshalJCS(env, true)
		if err != nil {
			t.Fatal(err)
		}
		digest := bio.DomainSHA256Digest(bio.DomainRelease, jcsBytes)
		sig, _, _, err := trust.SignSSHSIGEd25519(priv, []byte(digest), trust.NamespaceRelease)
		if err != nil {
			t.Fatal(err)
		}
		signed := make(map[string]any, len(obj)+2)
		for k, v := range obj {
			signed[k] = v
		}
		signed["signer"] = fp
		signed["sig"] = sig
		raw, err := json.MarshalIndent(signed, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	baseObj := map[string]any{
		"format":      ManifestFormat,
		"crit":        []any{},
		"release_seq": int64(2),
		"expires":     "2030-01-01T00:00:00Z",
		"version":     "1.0.0",
		"tag":         "v1.0.0",
		"channel":     "stable",
		"next_digest": EmbeddedReleaseNextDigest,
		"platforms": map[string]any{
			"linux/amd64": map[string]any{
				"filename":    "sula-bio-linux-amd64",
				"url":         "https://bio.sula.page/releases/latest/sula-bio-linux-amd64",
				"size":        int64(1024),
				"sha256":      "sha256:" + strings.Repeat("a", 64),
				"x-extra-sig": "nested-unknown-preserved",
			},
		},
		"x-grease-1234": "preserved-in-digest",
	}

	// 1. Valid signed manifest with crit: [] and unknown fields verifies cleanly.
	goodRaw := signRawObj(baseObj)
	m, err := VerifyManifestBytes(goodRaw, pubLine)
	if err != nil {
		t.Fatalf("VerifyManifestBytes with crit:[] and unknown fields failed: %v", err)
	}
	if err := ValidateManifestAt(m, 1, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("ValidateManifestAt failed: %v", err)
	}

	// 2. Tampering with unknown non-critical field AFTER signing MUST fail with E_BAD_SIGNATURE!
	tamperedRaw := bytes.Replace(goodRaw, []byte("preserved-in-digest"), []byte("TAMPERED-IN-DIGEST!"), 1)
	if _, err := VerifyManifestBytes(tamperedRaw, pubLine); err == nil || bio.ErrorPayload(err).Code != bio.ErrBadSignature {
		t.Fatalf("tampering unknown field must fail with E_BAD_SIGNATURE, got %v", err)
	}

	// 3. Non-empty crit rejected with E_UNSUPPORTED_CRIT.
	badCritObj := make(map[string]any, len(baseObj))
	for k, v := range baseObj {
		badCritObj[k] = v
	}
	badCritObj["crit"] = []any{"future-ext@2"}
	if _, err := VerifyManifestBytes(signRawObj(badCritObj), pubLine); err == nil || bio.ErrorPayload(err).Code != bio.ErrUnsupportedCrit {
		t.Fatalf("non-empty crit expected E_UNSUPPORTED_CRIT, got %v", err)
	}

	// 4. Non-array crit rejected with E_UNSUPPORTED_CRIT.
	nonArrayCrit := make(map[string]any, len(baseObj))
	for k, v := range baseObj {
		nonArrayCrit[k] = v
	}
	nonArrayCrit["crit"] = "not-an-array"
	if _, err := ParseManifestBytes(signRawObj(nonArrayCrit)); err == nil || bio.ErrorPayload(err).Code != bio.ErrUnsupportedCrit {
		t.Fatalf("non-array crit expected E_UNSUPPORTED_CRIT, got %v", err)
	}
}

// TestHP1_VerifyStaticModuleVersion verifies S1-08(3).
func TestHP1_VerifyStaticModuleVersion(t *testing.T) {
	if err := verifyStaticModuleVersion(StaticBinaryInfo{ModuleVersion: "(devel)"}, "1.0.0"); err != nil {
		t.Fatalf("(devel) build should pass: %v", err)
	}
	if err := verifyStaticModuleVersion(StaticBinaryInfo{ModuleVersion: ""}, "1.0.0"); err != nil {
		t.Fatalf("empty module version should pass: %v", err)
	}
	if err := verifyStaticModuleVersion(StaticBinaryInfo{ModuleVersion: "v1.0.0"}, "1.0.0"); err != nil {
		t.Fatalf("matching module version should pass: %v", err)
	}
	if err := verifyStaticModuleVersion(StaticBinaryInfo{ModuleVersion: "v1.2.2-0.20261211005350-c6e2a9d69b50", LDVersion: "0.6.0"}, "0.6.0"); err != nil {
		t.Fatalf("VCS pseudo-version with matching ldflags should pass: %v", err)
	}
	err := verifyStaticModuleVersion(StaticBinaryInfo{ModuleVersion: "v1.2.2-0.20261211005350-c6e2a9d69b50", LDVersion: "0.5.0"}, "0.6.0")
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrVerifyBinaryFailed {
		t.Fatalf("mismatched ldflags version expected E_VERIFY_BINARY_FAILED, got %v", err)
	}
	err = verifyStaticModuleVersion(StaticBinaryInfo{ModuleVersion: "v0.9.0"}, "1.0.0")
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrVerifyBinaryFailed {
		t.Fatalf("mismatched module version expected E_VERIFY_BINARY_FAILED, got %v", err)
	}
}

// TestHP1_InstallerScriptsAndWorkflowHardening verifies S1-08(4,5,6).
func TestHP1_InstallerScriptsAndWorkflowHardening(t *testing.T) {
	_, testFile, _, _ := runtime.Caller(0)
	repoRoot := filepath.Join(filepath.Dir(testFile), "..", "..")

	// Check install.ps1 hardening invariants.
	ps1Raw, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "install.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	ps1 := string(ps1Raw)
	for _, want := range []string{
		"^[A-Za-z0-9._-]+$",
		"67108864",
		"ReparsePoint",
		"E_UNSUPPORTED_CRIT",
	} {
		if !strings.Contains(ps1, want) {
			t.Errorf("scripts/install.ps1 missing required hardening check %q", want)
		}
	}

	// Check install.sh hardening invariants.
	shRaw, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	sh := string(shRaw)
	for _, want := range []string{
		"--proto '=https' --tlsv1.2",
		"[ ! -L \"${EXTRACT_DIR}/sula-bio\" ]",
		"--no-same-owner",
		"E_UNSUPPORTED_CRIT",
	} {
		if !strings.Contains(sh, want) {
			t.Errorf("scripts/install.sh missing required hardening check %q", want)
		}
	}

	// Check .github/workflows/release.yml has zero direct github.event.inputs.* or steps.meta.outputs.* inside run: scripts.
	ymlRaw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	inRun := false
	runIndent := 0
	for i, line := range strings.Split(string(ymlRaw), "\n") {
		trimmed := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if strings.HasPrefix(trimmed, "run:") {
			inRun = true
			runIndent = indent
			if strings.Contains(trimmed, "${{") {
				t.Errorf("release.yml:%d interpolates ${{ ... }} directly in run:", i+1)
			}
			continue
		}
		if inRun && trimmed != "" && indent <= runIndent {
			inRun = false
		}
		if inRun && strings.Contains(line, "${{") {
			t.Errorf("release.yml:%d interpolates ${{ ... }} directly inside run: shell block: %s", i+1, trimmed)
		}
	}

	// End-to-end install.sh test: symlink sula-bio inside .tar.gz archive MUST be rejected!
	if runtime.GOOS == "windows" {
		return
	}
	if _, err := safeexec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen unavailable")
	}
	if _, err := safeexec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	if _, err := safeexec.LookPath("sh"); err != nil {
		t.Skip("sh unavailable")
	}

	var tarBuf bytes.Buffer
	gzw := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gzw)
	if err := tw.WriteHeader(&tar.Header{
		Name:     "sula-bio",
		Typeflag: tar.TypeSymlink,
		Linkname: "/bin/sh",
		Mode:     0o777,
	}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	tgzBytes := tarBuf.Bytes()
	sum := sha256.Sum256(tgzBytes)

	runner := safeexec.SystemRunner{}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	keyDir := t.TempDir()
	keyPath := filepath.Join(keyDir, "root_ed25519")
	out, err := runner.Run(ctx, safeexec.Request{
		Op:      safeexec.OpSSHKeygenGenKey,
		Args:    []string{keyPath, "release-root@sula-bio.org"},
		Timeout: 10 * time.Second,
	})
	if err != nil || out.ExitCode != 0 {
		t.Fatalf("ssh-keygen failed: %v %s", err, out.Stderr)
	}
	pubRaw, _ := os.ReadFile(keyPath + ".pub")
	pubLine := strings.TrimSpace(string(pubRaw))

	plat := runtime.GOOS + "/" + runtime.GOARCH
	artName := fmt.Sprintf("sula-bio-%s-%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	var manifestMu sync.RWMutex
	var servedManifest []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest.json":
			manifestMu.RLock()
			cp := servedManifest
			manifestMu.RUnlock()
			_, _ = w.Write(cp)
		case "/" + artName:
			_, _ = w.Write(tgzBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	m := Manifest{
		Format:     ManifestFormat,
		ReleaseSeq: 1,
		Expires:    time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		Version:    "1.0.0",
		Tag:        "v1.0.0",
		Channel:    DefaultChannel,
		NextDigest: EmbeddedReleaseNextDigest,
		Platforms: map[string]PlatformArtifact{
			plat: {
				Filename: artName,
				URL:      srv.URL + "/" + artName,
				Size:     int64(len(tgzBytes)),
				SHA256:   "sha256:" + hex.EncodeToString(sum[:]),
			},
		},
	}
	if err := SignManifestWithSSHKeygen(ctx, runner, &m, keyPath, pubLine); err != nil {
		t.Fatalf("SignManifestWithSSHKeygen: %v", err)
	}
	rawM, _ := json.MarshalIndent(m, "", "  ")
	manifestMu.Lock()
	servedManifest = rawM
	manifestMu.Unlock()

	bindir := filepath.Join(t.TempDir(), "bin")
	scriptPath := filepath.Join(repoRoot, "scripts", "install.sh")
	resOut, _ := runner.Run(ctx, safeexec.Request{
		Op:      safeexec.OpInstallScript,
		Args:    []string{scriptPath, "--manifest-url", srv.URL + "/latest.json", "--bindir", bindir, "--pubkey", pubLine},
		Timeout: 15 * time.Second,
	})
	if resOut.ExitCode == 0 {
		t.Fatalf("install.sh MUST reject symlink sula-bio inside .tar.gz archive; stdout=%s", string(resOut.Stdout))
	}
	if _, statErr := os.Stat(filepath.Join(bindir, "sula-bio")); !os.IsNotExist(statErr) {
		t.Fatalf("symlink binary must not be installed into bindir")
	}
}
