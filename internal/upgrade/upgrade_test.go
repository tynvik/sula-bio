package upgrade

import (
	"bytes"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/trust"
)

// realTestGoBinary returns the bytes of the currently running compiled Go test
// binary — a real Mach-O/ELF/PE executable with valid debug/buildinfo for
// github.com/tynvik/sula-bio on the host OS/arch — without compiling anything extra.
func realTestGoBinary(t *testing.T) []byte {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func writeExecutable(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.5.0", "0.6.0", -1},
		{"0.6.0-dev+abc123", "0.6.0", -1},
		{"v0.6.0", "0.6.0", 0},
		{"0.6.0", "0.6.0", 0},
		{"0.6.1", "0.6.0", 1},
		{"1.0.0", "0.9.9", 1},
	}
	for _, tc := range cases {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestEmbeddedRootKeyIsNonEmptyAndValid(t *testing.T) {
	if strings.TrimSpace(EmbeddedReleaseRootPubKey) == "" {
		t.Fatal("EmbeddedReleaseRootPubKey must never be empty")
	}
	if _, _, _, err := trust.SSHKeyFingerprint(EmbeddedReleaseRootPubKey); err != nil {
		t.Fatalf("EmbeddedReleaseRootPubKey invalid: %v", err)
	}
	if !bio.IsSHA256Digest(EmbeddedReleaseNextDigest) {
		t.Fatalf("EmbeddedReleaseNextDigest invalid: %q", EmbeddedReleaseNextDigest)
	}
}

func TestValidateURLSecurityGate(t *testing.T) {
	okURLs := []string{
		"https://bio.sula.page/releases/latest.json",
		"http://127.0.0.1:8080/releases/latest.json",
		"http://localhost:9000/latest.json",
		"http://[::1]:8080/latest.json",
	}
	for _, u := range okURLs {
		if err := ValidateURL(u); err != nil {
			t.Errorf("ValidateURL(%q) unexpectedly rejected: %v", u, err)
		}
	}

	badURLs := []string{
		"http://example.com/releases/latest.json",
		"http://bio.sula.page/releases/latest.json",
		"http://192.168.1.50/latest.json",
		"ftp://bio.sula.page/latest.json",
		"file:///etc/passwd",
		"",
	}
	for _, u := range badURLs {
		err := ValidateURL(u)
		if err == nil {
			t.Errorf("ValidateURL(%q) should have been rejected", u)
			continue
		}
		if code := bio.ErrorPayload(err).Code; code != bio.ErrInsecureUpgradeURL {
			t.Errorf("ValidateURL(%q) got code %s, want %s", u, code, bio.ErrInsecureUpgradeURL)
		}
	}
}

// TestWP5UpgradeSignedZeroExecutionAndNegativeSecuritySuite executes Mandatory
// Verification Gate #3:
//   (a) unsigned manifest rejected fail-closed (E_BAD_SIGNATURE),
//   (b) tampered binary rejected (E_CHECKSUM_MISMATCH),
//   (c) old and equal release_seq rollback attack rejected (E_INVALID_MANIFEST),
//   (d) expired expires freeze attack rejected (E_INVALID_MANIFEST),
//   (e) non-HTTPS remote URL rejected (E_INSECURE_UPGRADE_URL),
//   (f) wrong OS/arch or non-Go canary script rejected (E_VERIFY_BINARY_FAILED)
//       AND proves via canary sentinel file that candidate payload is NEVER executed!
//   (g) valid SSHSIG-signed release@1 + real Go binary upgrades atomically with zero execution!
func TestWP5UpgradeSignedZeroExecutionAndNegativeSecuritySuite(t *testing.T) {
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
	var servedManifest []byte
	var servedBinary []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(servedManifest)
		case "/releases/latest/" + binName:
			dlCount.Add(1)
			_, _ = w.Write(servedBinary)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	distDir := t.TempDir()
	writeExecutable(t, filepath.Join(distDir, binName), realBin)
	servedBinary = realBin

	buildAndSet := func(seq int64, exp time.Time, sign bool) Manifest {
		t.Helper()
		var k []byte
		if sign {
			k = priv
		}
		m, err := BuildManifest(BuildManifestOptions{
			DistDir:    distDir,
			Version:    "1.0.0",
			BaseURL:    srv.URL + "/releases/latest",
			ReleaseSeq: seq,
			ReleasedAt: now,
			Expires:    exp,
			PrivateKey: k,
		})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		servedManifest = raw
		return m
	}

	targetDir := t.TempDir()
	targetPath := filepath.Join(targetDir, "sula-bio")
	writeExecutable(t, targetPath, []byte("old-binary-bytes"))

	// (a) Unsigned manifest MUST fail closed with E_BAD_SIGNATURE (even without --pubkey!).
	buildAndSet(5, now.Add(30*24*time.Hour), false)
	_, err = Run(ctx, Options{
		CurrentVersion:    "0.9.0",
		CurrentReleaseSeq: 4,
		ManifestURL:       srv.URL + "/releases/latest.json",
		TargetPath:        targetPath,
		Platform:          plat,
		Now:               func() time.Time { return now },
	})
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrBadSignature {
		t.Fatalf("(a) unsigned manifest expected E_BAD_SIGNATURE, got %v", err)
	}

	// (a2) Explicit --insecure-skip-signature emits prominent stderr warning.
	var warnBuf bytes.Buffer
	chkSkip, err := Run(ctx, Options{
		CurrentVersion:        "0.9.0",
		CurrentReleaseSeq:     4,
		ManifestURL:           srv.URL + "/releases/latest.json",
		TargetPath:            targetPath,
		InsecureSkipSignature: true,
		CheckOnly:             true,
		Platform:              plat,
		Now:                   func() time.Time { return now },
		Stderr:                &warnBuf,
	})
	if err != nil || chkSkip.SignatureVerified || !strings.Contains(warnBuf.String(), "--insecure-skip-signature") {
		t.Fatalf("(a2) insecure skip failed: res=%+v err=%v stderr=%q", chkSkip, err, warnBuf.String())
	}

	// (c) Rollback attack: old release_seq (3 < 4) AND equal release_seq (4 == 4) rejected with E_INVALID_MANIFEST!
	for _, badSeq := range []int64{3, 4} {
		buildAndSet(badSeq, now.Add(30*24*time.Hour), true)
		_, err = Run(ctx, Options{
			CurrentVersion:    "0.9.0",
			CurrentReleaseSeq: 4,
			ManifestURL:       srv.URL + "/releases/latest.json",
			TargetPath:        targetPath,
			PublicKey:         pubLine,
			Platform:          plat,
			Now:               func() time.Time { return now },
		})
		if err == nil || bio.ErrorPayload(err).Code != bio.ErrInvalidManifest {
			t.Fatalf("(c) rollback release_seq=%d expected E_INVALID_MANIFEST, got %v", badSeq, err)
		}
	}

	// (d) Freeze attack: expired manifest (expires <= now) rejected with E_INVALID_MANIFEST!
	buildAndSet(5, now.Add(-1*time.Second), true)
	_, err = Run(ctx, Options{
		CurrentVersion:    "0.9.0",
		CurrentReleaseSeq: 4,
		ManifestURL:       srv.URL + "/releases/latest.json",
		TargetPath:        targetPath,
		PublicKey:         pubLine,
		Platform:          plat,
		Now:               func() time.Time { return now },
	})
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrInvalidManifest {
		t.Fatalf("(d) expired manifest expected E_INVALID_MANIFEST, got %v", err)
	}

	// (e) Non-HTTPS remote URL rejected with E_INSECURE_UPGRADE_URL!
	_, err = Run(ctx, Options{
		CurrentVersion:    "0.9.0",
		CurrentReleaseSeq: 4,
		ManifestURL:       "http://releases.example.com/latest.json",
		TargetPath:        targetPath,
		PublicKey:         pubLine,
		Platform:          plat,
		Now:               func() time.Time { return now },
	})
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrInsecureUpgradeURL {
		t.Fatalf("(e) non-HTTPS URL expected E_INSECURE_UPGRADE_URL, got %v", err)
	}

	// (b) Tampered binary bytes rejected with E_CHECKSUM_MISMATCH!
	buildAndSet(5, now.Add(30*24*time.Hour), true)
	tampered := append([]byte(nil), realBin...)
	tampered[len(tampered)-1] ^= 0xff
	servedBinary = tampered
	_, err = Run(ctx, Options{
		CurrentVersion:    "0.9.0",
		CurrentReleaseSeq: 4,
		ManifestURL:       srv.URL + "/releases/latest.json",
		TargetPath:        targetPath,
		PublicKey:         pubLine,
		Platform:          plat,
		Now:               func() time.Time { return now },
	})
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrChecksumMismatch {
		t.Fatalf("(b) tampered binary expected E_CHECKSUM_MISMATCH, got %v", err)
	}

	// (f) ZERO-EXECUTION CANARY PROOF:
	//     Serve a valid SSHSIG-signed manifest pointing to an executable shell script
	//     that creates a canary sentinel file if EVER executed. Prove:
	//     1) VerifyBinaryStatic rejects it with E_VERIFY_BINARY_FAILED, AND
	//     2) The canary sentinel file does NOT exist (payload was NEVER executed)!
	canaryDir := t.TempDir()
	canarySentinel := filepath.Join(canaryDir, "EXECUTED_CANARY")
	canaryScript := []byte(fmt.Sprintf("#!/bin/sh\ntouch %q\necho \"sula-bio 1.0.0\"\nexit 0\n", canarySentinel))
	writeExecutable(t, filepath.Join(distDir, binName), canaryScript)
	servedBinary = canaryScript
	buildAndSet(5, now.Add(30*24*time.Hour), true)
	_, err = Run(ctx, Options{
		CurrentVersion:    "0.9.0",
		CurrentReleaseSeq: 4,
		ManifestURL:       srv.URL + "/releases/latest.json",
		TargetPath:        targetPath,
		PublicKey:         pubLine,
		Platform:          plat,
		Now:               func() time.Time { return now },
	})
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrVerifyBinaryFailed {
		t.Fatalf("(f) canary script expected E_VERIFY_BINARY_FAILED, got %v", err)
	}
	if _, sErr := os.Stat(canarySentinel); !os.IsNotExist(sErr) {
		t.Fatal("CRITICAL SECURITY FAILURE: candidate binary was EXECUTED during upgrade verification!")
	}

	// (f2) Wrong OS/arch header verification rejected with E_VERIFY_BINARY_FAILED!
	wrongOS := "linux"
	if runtime.GOOS == "linux" {
		wrongOS = "darwin"
	}
	writeExecutable(t, filepath.Join(distDir, binName), realBin)
	if _, err := VerifyBinaryStatic(filepath.Join(distDir, binName), wrongOS, runtime.GOARCH, DefaultModulePath); err == nil || bio.ErrorPayload(err).Code != bio.ErrVerifyBinaryFailed {
		t.Fatalf("(f2) wrong OS header expected E_VERIFY_BINARY_FAILED, got %v", err)
	}

	// (g) Valid SSHSIG-signed release@1 + real Go binary upgrades atomically with zero execution!
	servedBinary = realBin
	buildAndSet(5, now.Add(30*24*time.Hour), true)
	res, err := Run(ctx, Options{
		CurrentVersion:    "0.9.0",
		CurrentReleaseSeq: 4,
		ManifestURL:       srv.URL + "/releases/latest.json",
		TargetPath:        targetPath,
		PublicKey:         pubLine,
		Platform:          plat,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("(g) valid zero-exec upgrade failed: %v", err)
	}
	if res.Status != "upgraded" || !res.SignatureVerified || res.ReleaseSeq != 5 || res.StaticInfo == nil {
		t.Fatalf("(g) unexpected upgrade result: %+v", res)
	}
	if res.StaticInfo.ModulePath != DefaultModulePath {
		t.Fatalf("(g) unexpected static module path: %+v", res.StaticInfo)
	}
	gotBytes, err := os.ReadFile(targetPath)
	if err != nil || !bytes.Equal(gotBytes, realBin) {
		t.Fatalf("(g) target binary was not atomically replaced")
	}
	entries, _ := os.ReadDir(targetDir)
	if runtime.GOOS == "windows" {
		// SPEC-1.0 §9.5: Windows leaves <exe>.old until next launch calls CleanupOldBinary.
		if len(entries) != 2 {
			t.Fatalf("(g) expected target + .old on Windows, got: %v", entries)
		}
		oldBytes, err := os.ReadFile(targetPath + ".old")
		if err != nil || !bytes.Equal(oldBytes, []byte("old-binary-bytes")) {
			t.Fatalf("(g) expected .old backup with original binary, got err=%v bytes=%q", err, string(oldBytes))
		}
		CleanupOldBinary(targetPath)
		entries, _ = os.ReadDir(targetDir)
	}
	if len(entries) != 1 || entries[0].Name() != "sula-bio" {
		t.Fatalf("(g) unexpected leftover temp files: %v", entries)
	}
}

func TestUpgradeDefaultTimeoutsAndSlowBinaryStream(t *testing.T) {
	// 1. Verify production defaults: 180s binary download, 15s manifest, short connect/TLS/header timeouts, no 30s total client cap.
	if DefaultDownloadTimeout != 180*time.Second {
		t.Fatalf("DefaultDownloadTimeout = %v, want 180s", DefaultDownloadTimeout)
	}
	if DefaultManifestTimeout != 15*time.Second {
		t.Fatalf("DefaultManifestTimeout = %v, want 15s", DefaultManifestTimeout)
	}
	cli := newDefaultUpgradeHTTPClient()
	if cli.Timeout != 0 {
		t.Fatalf("default upgrade http.Client.Timeout = %v, want 0 (per-request context timeouts)", cli.Timeout)
	}
	tr, ok := cli.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", cli.Transport)
	}
	if tr.TLSHandshakeTimeout != DefaultTLSHandshakeTimeout || tr.ResponseHeaderTimeout != DefaultResponseHeaderTimeout {
		t.Fatalf("unexpected transport timeouts: tls=%v header=%v", tr.TLSHandshakeTimeout, tr.ResponseHeaderTimeout)
	}

	// 2. Verify slow binary body stream succeeds when > manifestTimeout while within downloadTimeout,
	//    and slow manifest still fails fast under manifestTimeout.
	prevMan, prevDL := manifestTimeoutOverride, downloadTimeoutOverride
	manifestTimeoutOverride = 120 * time.Millisecond
	downloadTimeoutOverride = 800 * time.Millisecond
	t.Cleanup(func() {
		manifestTimeoutOverride = prevMan
		downloadTimeoutOverride = prevDL
	})

	payload := bytes.Repeat([]byte("SULA-STREAM-CHUNK-"), 128)
	sum := sha256.Sum256(payload)
	artDigest := "sha256:" + hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow-manifest.json":
			time.Sleep(250 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		case "/slow-binary":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			half := len(payload) / 2
			_, _ = w.Write(payload[:half])
			if fl != nil {
				fl.Flush()
			}
			// Stream takes 240ms (> 120ms manifest timeout, < 800ms download timeout).
			time.Sleep(240 * time.Millisecond)
			_, _ = w.Write(payload[half:])
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Slow manifest must time out fast under manifest timeout.
	if _, err := fetchManifestRaw(context.Background(), cli, srv.URL+"/slow-manifest.json"); err == nil {
		t.Fatal("expected slow manifest to fail under fast manifest timeout")
	}

	// Slow binary stream must succeed under relaxed download timeout.
	stageDir := t.TempDir()
	tmpPath, err := downloadAndStage(context.Background(), cli, PlatformArtifact{
		URL:    srv.URL + "/slow-binary",
		Size:   int64(len(payload)),
		SHA256: artDigest,
	}, stageDir)
	if err != nil {
		t.Fatalf("slow binary stream should succeed under relaxed download timeout: %v", err)
	}
	got, err := os.ReadFile(tmpPath)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("staged slow binary payload mismatch: err=%v len=%d", err, len(got))
	}
}
