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

func TestOfficialMirrorFallbackURLs(t *testing.T) {
	cases := []struct {
		name        string
		primaryURL  string
		manifestURL string
		tag         string
		filename    string
		want        []string
	}{
		{
			name:        "github_to_bio_sula_page_with_bio_manifest",
			primaryURL:  "https://github.com/tynvik/sula-bio/releases/download/v1.4.2/sula-bio-linux-amd64",
			manifestURL: "https://bio.sula.page/releases/latest.json",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        []string{"https://bio.sula.page/releases/v1.4.2/sula-bio-linux-amd64"},
		},
		{
			name:        "github_to_bio_sula_page_empty_manifest",
			primaryURL:  "https://github.com/tynvik/sula-bio/releases/download/v1.4.2/sula-bio-darwin-arm64",
			manifestURL: "",
			tag:         "v1.4.2",
			filename:    "sula-bio-darwin-arm64",
			want:        []string{"https://bio.sula.page/releases/v1.4.2/sula-bio-darwin-arm64"},
		},
		{
			name:        "bio_sula_page_tagged_to_github",
			primaryURL:  "https://bio.sula.page/releases/v1.4.2/sula-bio-linux-amd64",
			manifestURL: "https://bio.sula.page/releases/latest.json",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        []string{"https://github.com/tynvik/sula-bio/releases/download/v1.4.2/sula-bio-linux-amd64"},
		},
		{
			name:        "bio_sula_page_latest_to_github_using_tag",
			primaryURL:  "https://bio.sula.page/releases/latest/sula-bio-windows-amd64.exe",
			manifestURL: "https://bio.sula.page/releases/latest.json",
			tag:         "v1.4.2",
			filename:    "sula-bio-windows-amd64.exe",
			want:        []string{"https://github.com/tynvik/sula-bio/releases/download/v1.4.2/sula-bio-windows-amd64.exe"},
		},
		{
			name:        "bio_sula_page_flat_releases_to_github_using_tag",
			primaryURL:  "https://bio.sula.page/releases/sula-bio-linux-arm64",
			manifestURL: "https://github.com/tynvik/sula-bio/releases/latest/download/latest.json",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-arm64",
			want:        []string{"https://github.com/tynvik/sula-bio/releases/download/v1.4.2/sula-bio-linux-arm64"},
		},
		{
			name:        "bio_sula_page_latest_without_tag_returns_none",
			primaryURL:  "https://bio.sula.page/releases/latest/sula-bio-linux-amd64",
			manifestURL: "https://bio.sula.page/releases/latest.json",
			tag:         "",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "loopback_127_returns_none",
			primaryURL:  "http://127.0.0.1:8080/releases/v1.4.2/sula-bio-linux-amd64",
			manifestURL: "http://127.0.0.1:8080/latest.json",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "localhost_returns_none",
			primaryURL:  "http://localhost:9000/sula-bio-linux-amd64",
			manifestURL: "http://localhost:9000/latest.json",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "custom_private_mirror_returns_none",
			primaryURL:  "https://mirror.corp.example/releases/v1.4.2/sula-bio-linux-amd64",
			manifestURL: "https://mirror.corp.example/releases/latest.json",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "loopback_manifest_suppresses_external_fallback",
			primaryURL:  "https://github.com/tynvik/sula-bio/releases/download/v1.4.2/sula-bio-linux-amd64",
			manifestURL: "http://127.0.0.1:8080/latest.json",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "custom_manifest_suppresses_external_fallback",
			primaryURL:  "https://github.com/tynvik/sula-bio/releases/download/v1.4.2/sula-bio-linux-amd64",
			manifestURL: "https://private.mirror.invalid/latest.json",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "other_github_repo_returns_none",
			primaryURL:  "https://github.com/evil/sula-bio/releases/download/v1.4.2/sula-bio-linux-amd64",
			manifestURL: "",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "lookalike_host_returns_none",
			primaryURL:  "https://github.com.evil.invalid/tynvik/sula-bio/releases/download/v1.4.2/sula-bio-linux-amd64",
			manifestURL: "",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "plaintext_http_github_rejected",
			primaryURL:  "http://github.com/tynvik/sula-bio/releases/download/v1.4.2/sula-bio-linux-amd64",
			manifestURL: "",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "path_traversal_in_url_rejected",
			primaryURL:  "https://github.com/tynvik/sula-bio/releases/download/../evil/sula-bio-linux-amd64",
			manifestURL: "",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "percent_encoded_traversal_rejected",
			primaryURL:  "https://github.com/tynvik/sula-bio/releases/download/v1.4.2/..%2Fevil",
			manifestURL: "",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "path_traversal_in_tag_arg_rejected",
			primaryURL:  "https://bio.sula.page/releases/latest/sula-bio-linux-amd64",
			manifestURL: "",
			tag:         "../v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "slash_in_tag_arg_rejected",
			primaryURL:  "https://bio.sula.page/releases/latest/sula-bio-linux-amd64",
			manifestURL: "",
			tag:         "v1.4.2/evil",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "backslash_in_filename_arg_rejected",
			primaryURL:  "https://github.com/tynvik/sula-bio/releases/download/v1.4.2/sula-bio-linux-amd64",
			manifestURL: "",
			tag:         "v1.4.2",
			filename:    `sula-bio\evil`,
			want:        nil,
		},
		{
			name:        "query_string_rejected",
			primaryURL:  "https://github.com/tynvik/sula-bio/releases/download/v1.4.2/sula-bio-linux-amd64?foo=bar",
			manifestURL: "",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "explicit_port_rejected",
			primaryURL:  "https://github.com:8443/tynvik/sula-bio/releases/download/v1.4.2/sula-bio-linux-amd64",
			manifestURL: "",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "userinfo_rejected",
			primaryURL:  "https://user@github.com/tynvik/sula-bio/releases/download/v1.4.2/sula-bio-linux-amd64",
			manifestURL: "",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
		{
			name:        "mismatched_tag_rejected",
			primaryURL:  "https://github.com/tynvik/sula-bio/releases/download/v1.4.1/sula-bio-linux-amd64",
			manifestURL: "",
			tag:         "v1.4.2",
			filename:    "sula-bio-linux-amd64",
			want:        nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := OfficialMirrorFallbackURLs(tc.primaryURL, tc.manifestURL, tc.tag, tc.filename)
			if len(got) != len(tc.want) {
				t.Fatalf("OfficialMirrorFallbackURLs(%q, %q, %q, %q) = %v, want %v", tc.primaryURL, tc.manifestURL, tc.tag, tc.filename, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("fallback[%d] = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestUpgradeDownloadFallbackAndFailClosedIntegrity(t *testing.T) {
	// Verify connect/TLS/header timeouts stay prompt (<= 20s) while total download stays 180s.
	if DefaultConnectTimeout > 20*time.Second || DefaultTLSHandshakeTimeout > 20*time.Second || DefaultResponseHeaderTimeout > 20*time.Second {
		t.Fatalf("expected prompt transport timeouts <= 20s, got connect=%v tls=%v header=%v",
			DefaultConnectTimeout, DefaultTLSHandshakeTimeout, DefaultResponseHeaderTimeout)
	}
	if DefaultDownloadTimeout != 180*time.Second {
		t.Fatalf("DefaultDownloadTimeout = %v, want 180s", DefaultDownloadTimeout)
	}

	ctx := context.Background()
	plat := runtime.GOOS + "/" + runtime.GOARCH
	binName := fmt.Sprintf("sula-bio-%s-%s", runtime.GOOS, runtime.GOARCH)
	realBin := realTestGoBinary(t)
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pubLine, _, err := trust.FormatEd25519SSHPubKey(pub, "test-release@sula-bio.invalid")
	if err != nil {
		t.Fatal(err)
	}

	var primaryHits atomic.Int32
	var fallbackHits atomic.Int32
	var primaryMode atomic.Int32  // 0=503, 1=stall/timeout
	var fallbackMode atomic.Int32 // 0=valid, 1=tampered-bytes, 2=truncated-size

	var servedManifest []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(servedManifest)
		case "/primary/" + binName:
			primaryHits.Add(1)
			switch primaryMode.Load() {
			case 0:
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			case 1:
				// Stall headers longer than test ResponseHeaderTimeout to simulate hung upstream.
				select {
				case <-time.After(2 * time.Second):
				case <-r.Context().Done():
				}
			}
		case "/fallback/" + binName:
			fallbackHits.Add(1)
			switch fallbackMode.Load() {
			case 0:
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(realBin)
			case 1:
				tampered := append([]byte(nil), realBin...)
				tampered[len(tampered)-1] ^= 0xff
				_, _ = w.Write(tampered)
			case 2:
				_, _ = w.Write(realBin[:len(realBin)/2])
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	distDir := t.TempDir()
	writeExecutable(t, filepath.Join(distDir, binName), realBin)
	m, err := BuildManifest(BuildManifestOptions{
		DistDir:    distDir,
		Version:    "1.4.2",
		Tag:        "v1.4.2",
		BaseURL:    srv.URL + "/primary",
		ReleaseSeq: 18,
		ReleasedAt: now,
		Expires:    now.Add(30 * 24 * time.Hour),
		PrivateKey: priv,
	})
	if err != nil {
		t.Fatal(err)
	}
	servedManifest, err = json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	prevHook := fallbackURLsOverride
	t.Cleanup(func() {
		fallbackURLsOverride = prevHook
	})
	fallbackURLsOverride = func(primaryURL, manifestURL, tag, filename string) []string {
		return []string{srv.URL + "/fallback/" + filename}
	}

	// 1. Primary 503 -> fallback serves exact matching real Go binary -> full Run() succeeds & verifies SHA-256 + static buildinfo.
	t.Run("Primary503FallsBackAndVerifies", func(t *testing.T) {
		primaryHits.Store(0)
		fallbackHits.Store(0)
		primaryMode.Store(0)
		fallbackMode.Store(0)

		targetDir := t.TempDir()
		targetPath := filepath.Join(targetDir, "sula-bio")
		writeExecutable(t, targetPath, []byte("old-binary"))

		var stderrBuf bytes.Buffer
		res, err := Run(ctx, Options{
			CurrentVersion:    "1.4.1",
			CurrentReleaseSeq: 17,
			ManifestURL:       srv.URL + "/releases/latest.json",
			TargetPath:        targetPath,
			PublicKey:         pubLine,
			Platform:          plat,
			Now:               func() time.Time { return now },
			Stderr:            &stderrBuf,
		})
		if err != nil {
			t.Fatalf("fallback upgrade failed: %v", err)
		}
		if res.Status != "upgraded" || !res.SignatureVerified || res.StaticInfo == nil {
			t.Fatalf("unexpected result: %+v", res)
		}
		if res.ArtifactURL != srv.URL+"/fallback/"+binName {
			t.Fatalf("ArtifactURL = %q, want fallback URL", res.ArtifactURL)
		}
		if primaryHits.Load() != 1 || fallbackHits.Load() != 1 {
			t.Fatalf("hits primary=%d fallback=%d, want 1 and 1", primaryHits.Load(), fallbackHits.Load())
		}
		if !strings.Contains(stderrBuf.String(), "falling back to official mirror") {
			t.Fatalf("expected fallback diagnostic on stderr, got %q", stderrBuf.String())
		}
		gotBytes, err := os.ReadFile(targetPath)
		if err != nil || !bytes.Equal(gotBytes, realBin) {
			t.Fatalf("target binary not updated from verified fallback")
		}
	})

	// 2. Primary stalls past transport ResponseHeaderTimeout -> fails over promptly to fallback & succeeds.
	t.Run("PrimaryHeaderTimeoutFallsBackPromptly", func(t *testing.T) {
		primaryHits.Store(0)
		fallbackHits.Store(0)
		primaryMode.Store(1)
		fallbackMode.Store(0)

		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.ResponseHeaderTimeout = 150 * time.Millisecond
		fastClient := &http.Client{Transport: tr}

		targetDir := t.TempDir()
		targetPath := filepath.Join(targetDir, "sula-bio")
		writeExecutable(t, targetPath, []byte("old-binary"))

		var stderrBuf bytes.Buffer
		start := time.Now()
		res, err := Run(ctx, Options{
			CurrentVersion:    "1.4.1",
			CurrentReleaseSeq: 17,
			ManifestURL:       srv.URL + "/releases/latest.json",
			TargetPath:        targetPath,
			PublicKey:         pubLine,
			Platform:          plat,
			Now:               func() time.Time { return now },
			Stderr:            &stderrBuf,
			HTTPClient:        fastClient,
		})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("timeout fallback upgrade failed: %v", err)
		}
		if elapsed >= 1500*time.Millisecond {
			t.Fatalf("expected prompt failover on header timeout, took %v", elapsed)
		}
		if res.Status != "upgraded" || primaryHits.Load() != 1 || fallbackHits.Load() != 1 {
			t.Fatalf("unexpected result=%+v primaryHits=%d fallbackHits=%d", res, primaryHits.Load(), fallbackHits.Load())
		}
	})

	// 3. NEGATIVE: Primary fails (503), fallback serves tampered bytes -> fails closed with E_CHECKSUM_MISMATCH!
	t.Run("TamperedFallbackFailsClosed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mode int32
		}{
			{name: "wrong_bytes", mode: 1},
			{name: "truncated_size", mode: 2},
		} {
			t.Run(tc.name, func(t *testing.T) {
				primaryHits.Store(0)
				fallbackHits.Store(0)
				primaryMode.Store(0)
				fallbackMode.Store(tc.mode)

				targetDir := t.TempDir()
				targetPath := filepath.Join(targetDir, "sula-bio")
				orig := []byte("original-safe-binary")
				writeExecutable(t, targetPath, orig)

				var stderrBuf bytes.Buffer
				_, err := Run(ctx, Options{
					CurrentVersion:    "1.4.1",
					CurrentReleaseSeq: 17,
					ManifestURL:       srv.URL + "/releases/latest.json",
					TargetPath:        targetPath,
					PublicKey:         pubLine,
					Platform:          plat,
					Now:               func() time.Time { return now },
					Stderr:            &stderrBuf,
				})
				if err == nil || bio.ErrorPayload(err).Code != bio.ErrChecksumMismatch {
					t.Fatalf("expected E_CHECKSUM_MISMATCH for tampered fallback (%s), got %v", tc.name, err)
				}
				if primaryHits.Load() != 1 || fallbackHits.Load() != 1 {
					t.Fatalf("hits primary=%d fallback=%d, want 1 and 1", primaryHits.Load(), fallbackHits.Load())
				}
				got, readErr := os.ReadFile(targetPath)
				if readErr != nil || !bytes.Equal(got, orig) {
					t.Fatalf("target binary was modified on failed tampered fallback")
				}
			})
		}
	})

	// 4. NEGATIVE: Plaintext non-loopback fallback URL is rejected by ValidateURL with E_INSECURE_UPGRADE_URL.
	t.Run("InsecureFallbackURLRejected", func(t *testing.T) {
		primaryMode.Store(0)
		fallbackURLsOverride = func(primaryURL, manifestURL, tag, filename string) []string {
			return []string{"http://evil.example.invalid/releases/" + tag + "/" + filename}
		}

		targetDir := t.TempDir()
		targetPath := filepath.Join(targetDir, "sula-bio")
		writeExecutable(t, targetPath, []byte("old-binary"))

		var stderrBuf bytes.Buffer
		_, err := Run(ctx, Options{
			CurrentVersion:    "1.4.1",
			CurrentReleaseSeq: 17,
			ManifestURL:       srv.URL + "/releases/latest.json",
			TargetPath:        targetPath,
			PublicKey:         pubLine,
			Platform:          plat,
			Now:               func() time.Time { return now },
			Stderr:            &stderrBuf,
		})
		if err == nil || bio.ErrorPayload(err).Code != bio.ErrInsecureUpgradeURL {
			t.Fatalf("expected E_INSECURE_UPGRADE_URL for insecure fallback, got %v", err)
		}
	})
}
