package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/upgrade"
)

func TestCLIV06UpgradeManifestAndInstallScriptE2E(t *testing.T) {
	oldVer := version
	version = "0.6.0-dev"
	t.Cleanup(func() { version = oldVer })
	base := isolate(t)

	// 1. Help text for release & upgrade commands exits 0 cleanly.
	for _, args := range [][]string{
		{"upgrade", "--help"},
		{"help", "upgrade"},
		{"release-manifest", "--help"},
		{"help", "release-manifest"},
		{"release-keygen", "--help"},
		{"help", "release-keygen"},
	} {
		out, errText, code := cliRun(t, "", args...)
		if code != 0 || strings.TrimSpace(out) == "" || errText != "" {
			t.Fatalf("help %v: code=%d out=%q err=%q", args, code, out, errText)
		}
	}

	// 2. Generate Ed25519 keypair via CLI and verify 0600 mode on private key.
	keyDir := filepath.Join(base, "keys")
	privPath := filepath.Join(keyDir, "release.key")
	pubPath := filepath.Join(keyDir, "release.pub")
	kgOut, kgErr, code := cliRun(t, "", "--json", "release-keygen", "--out-private", privPath, "--out-public", pubPath)
	if code != 0 {
		t.Fatalf("release-keygen failed: code=%d out=%q err=%q", code, kgOut, kgErr)
	}
	st, err := os.Stat(privPath)
	if err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
		t.Fatalf("private key mode = %o, want 0600 (err=%v)", st.Mode().Perm(), err)
	}
	var kg struct {
		KeyID     string `json:"key_id"`
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal([]byte(kgOut), &kg); err != nil || len(kg.PublicKey) != 64 {
		t.Fatalf("invalid keygen json: %s", kgOut)
	}
	sshPubLine, err := upgrade.ParseSSHPublicKey(kg.PublicKey)
	if err != nil {
		t.Fatalf("ParseSSHPublicKey: %v", err)
	}

	// 3. Build a real compiled Go sula-bio binary for host platform so both
	// zero-execution static ELF/Mach-O/PE + debug/buildinfo verification AND install.sh work end-to-end.
	serveRoot := filepath.Join(base, "serve")
	latestDir := filepath.Join(serveRoot, "releases", "latest")
	if err := os.MkdirAll(latestDir, 0o755); err != nil {
		t.Fatal(err)
	}
	hostPlat := runtime.GOOS + "/" + runtime.GOARCH
	hostBinName := fmt.Sprintf("sula-bio-%s-%s", runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		hostBinName += ".exe"
	}
	hostBinPath := filepath.Join(latestDir, hostBinName)
	goBin := goBinaryPath()
	buildEnv := append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=")
	if msg, err := startProcess(t, ".", buildEnv, nil, goBin, "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -X main.version=0.6.0 -X main.releaseSeq=2", "-o", hostBinPath, "."); err != nil {
		t.Fatalf("build host sula-bio binary: %v\n%s", err, msg)
	}
	realGoBin, err := os.ReadFile(hostBinPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, plat := range []string{"darwin/arm64", "darwin/amd64", "linux/amd64", "linux/arm64"} {
		if plat == hostPlat {
			continue
		}
		osName, archName, _ := strings.Cut(plat, "/")
		p := filepath.Join(latestDir, fmt.Sprintf("sula-bio-%s-%s", osName, archName))
		if err := os.WriteFile(p, []byte("placeholder-binary"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	srv := httptest.NewServer(http.FileServer(http.Dir(serveRoot)))
	defer srv.Close()

	// 4. Generate signed sula-bio/release@1 manifest via CLI release-manifest.
	manifestOut := filepath.Join(serveRoot, "releases", "latest.json")
	rmOut, rmErr, code := cliRun(t, "", "release-manifest",
		"--dist", latestDir,
		"--version", "0.6.0",
		"--release-seq", "2",
		"--base-url", srv.URL+"/releases/latest",
		"--sign-key", privPath,
		"--out", manifestOut,
	)
	if code != 0 || !strings.Contains(rmOut, "sula-bio/release@1 v0.6.0") || !strings.Contains(rmOut, "signed:"+kg.KeyID) {
		t.Fatalf("release-manifest failed: code=%d out=%q err=%q", code, rmOut, rmErr)
	}

	// 5. CLI `upgrade --check` (read-only).
	targetBin := filepath.Join(base, "bin", "sula-bio")
	if runtime.GOOS == "windows" {
		targetBin += ".exe"
	}
	if err := os.MkdirAll(filepath.Dir(targetBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetBin, []byte("old-stub"), 0o755); err != nil {
		t.Fatal(err)
	}

	chkOut, chkErr, code := cliRun(t, "", "--json", "upgrade",
		"--check",
		"--url", srv.URL+"/releases/latest.json",
		"--pubkey", kg.PublicKey,
		"--target", targetBin,
	)
	if code != 0 || !strings.Contains(chkOut, `"status":"upgrade_available"`) || !strings.Contains(chkOut, `"signature_verified":true`) {
		t.Fatalf("upgrade --check failed: code=%d out=%q err=%q", code, chkOut, chkErr)
	}

	// 6. CLI `upgrade` rejects remote plaintext HTTP with exit 2 and E_INSECURE_UPGRADE_URL.
	badOut, _, code := cliRun(t, "", "--json", "upgrade", "--url", "http://example.com/releases/latest.json", "--target", targetBin)
	if code != 2 || !strings.Contains(badOut, "E_INSECURE_UPGRADE_URL") {
		t.Fatalf("insecure upgrade url expected exit 2 E_INSECURE_UPGRADE_URL, got code=%d out=%q", code, badOut)
	}

	// 7. CLI `upgrade` rejects wrong pubkey with exit 3 and E_BAD_SIGNATURE.
	wrongPub, _, _, _ := upgrade.GenerateKeyPair()
	sigOut, _, code := cliRun(t, "", "--json", "upgrade",
		"--url", srv.URL+"/releases/latest.json",
		"--pubkey", fmt.Sprintf("%x", wrongPub),
		"--target", targetBin,
	)
	if code != 3 || !strings.Contains(sigOut, "E_BAD_SIGNATURE") {
		t.Fatalf("wrong pubkey expected exit 3 E_BAD_SIGNATURE, got code=%d out=%q", code, sigOut)
	}

	// 8. CLI full signed atomic `upgrade` replaces target binary via zero-execution static verification.
	upOut, upErr, code := cliRun(t, "", "--json", "upgrade",
		"--url", srv.URL+"/releases/latest.json",
		"--pubkey", kg.PublicKey,
		"--target", targetBin,
	)
	if code != 0 || !strings.Contains(upOut, `"status":"upgraded"`) || !strings.Contains(upOut, `"signature_verified":true`) || !strings.Contains(upOut, `"static_info":{`) {
		t.Fatalf("upgrade failed: code=%d out=%q err=%q", code, upOut, upErr)
	}
	gotBinBytes, err := os.ReadFile(targetBin)
	if err != nil || len(gotBinBytes) != len(realGoBin) {
		t.Fatalf("upgraded binary size mismatch: got=%d want=%d err=%v", len(gotBinBytes), len(realGoBin), err)
	}

	// 9. Signed POSIX scripts/install.sh end-to-end test in isolated HOME & BINDIR.
	if runtime.GOOS != "windows" {
		_, testFile, _, _ := runtime.Caller(0)
		installScript := filepath.Join(filepath.Dir(testFile), "..", "..", "scripts", "install.sh")
		installHome := filepath.Join(base, "install-home")
		installBinDir := filepath.Join(installHome, "custom-bin")
		os.MkdirAll(installHome, 0o700)
		installEnv := []string{
			"HOME=" + installHome,
			"PATH=/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin",
			"BINDIR=" + installBinDir,
			"SULA_BIO_MANIFEST_URL=" + srv.URL + "/releases/latest.json",
			"SULA_BIO_RELEASE_PUBKEY=" + sshPubLine,
		}
		shOut, err := startProcess(t, installHome, installEnv, nil, "/bin/sh", installScript)
		if err != nil {
			t.Fatalf("scripts/install.sh failed: %v\n%s", err, shOut)
		}
		installedBin := filepath.Join(installBinDir, "sula-bio")
		installedInfo, err := os.Stat(installedBin)
		if err != nil || installedInfo.Size() != int64(len(realGoBin)) {
			t.Fatalf("installed binary verification failed: err=%v info=%v (install.sh out=%s)", err, installedInfo, shOut)
		}

		// 10. Signed scripts/install.sh rejects tampered binary and leaves target untouched.
		tampered := append([]byte(nil), realGoBin...)
		tampered[len(tampered)-1] ^= 0xFF
		if err := os.WriteFile(hostBinPath, tampered, 0o755); err != nil {
			t.Fatal(err)
		}
		tamperBinDir := filepath.Join(installHome, "tamper-bin")
		tamperEnv := []string{
			"HOME=" + installHome,
			"PATH=/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin",
			"BINDIR=" + tamperBinDir,
			"SULA_BIO_MANIFEST_URL=" + srv.URL + "/releases/latest.json",
			"SULA_BIO_RELEASE_PUBKEY=" + sshPubLine,
		}
		tamperOut, tamperErr := startProcess(t, installHome, tamperEnv, nil, "/bin/sh", installScript)
		if tamperErr == nil || !strings.Contains(tamperOut, "SHA-256 mismatch") {
			t.Fatalf("scripts/install.sh should reject tampered binary, got err=%v out=%q", tamperErr, tamperOut)
		}
		if _, err := os.Stat(filepath.Join(tamperBinDir, "sula-bio")); !os.IsNotExist(err) {
			t.Fatalf("scripts/install.sh installed binary despite SHA-256 mismatch")
		}
	}
}
