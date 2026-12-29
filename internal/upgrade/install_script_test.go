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
	"sync"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/safeexec"
)

func TestInstallScriptPinnedKeyMatchesEmbedded(t *testing.T) {
	_, testFile, _, _ := runtime.Caller(0)
	repoRoot := filepath.Join(filepath.Dir(testFile), "..", "..")
	for _, rel := range []string{"scripts/install.sh", "scripts/install.ps1"} {
		raw, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if !strings.Contains(string(raw), EmbeddedReleaseRootPubKey) {
			t.Errorf("%s does not pin exact EmbeddedReleaseRootPubKey %q", rel, EmbeddedReleaseRootPubKey)
		}
	}
}

func TestInstallScriptsOfficialMirrorFallbackWiring(t *testing.T) {
	_, testFile, _, _ := runtime.Caller(0)
	repoRoot := filepath.Join(filepath.Dir(testFile), "..", "..")

	shRaw, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	sh := string(shRaw)
	for _, want := range []string{
		"--connect-timeout 15",
		"derive_official_fallback",
		"https://bio.sula.page/releases/",
		"https://github.com/tynvik/sula-bio/releases/download/",
		`validate_url "$FALLBACK_URL"`,
	} {
		if !strings.Contains(sh, want) {
			t.Errorf("scripts/install.sh missing official mirror fallback invariant %q", want)
		}
	}

	ps1Raw, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "install.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	ps1 := string(ps1Raw)
	for _, want := range []string{
		"Get-OfficialMirrorFallbackUrl",
		"https://bio.sula.page/releases/",
		"https://github.com/tynvik/sula-bio/releases/download/",
		"Assert-SafeUrl $fallbackUrl",
		"-TimeoutSec",
	} {
		if !strings.Contains(ps1, want) {
			t.Errorf("scripts/install.ps1 missing official mirror fallback invariant %q", want)
		}
	}
}

func TestInstallScriptEndToEndSSHSIG(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX install.sh end-to-end test runs on Unix platforms")
	}
	if _, err := safeexec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen unavailable: " + err.Error())
	}
	if _, err := safeexec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable: " + err.Error())
	}
	if _, err := safeexec.LookPath("sh"); err != nil {
		t.Skip("sh unavailable: " + err.Error())
	}

	_, testFile, _, _ := runtime.Caller(0)
	scriptPath, err := filepath.Abs(filepath.Join(filepath.Dir(testFile), "..", "..", "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}

	runner := safeexec.SystemRunner{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Generate two real OpenSSH Ed25519 keypairs via ssh-keygen (trusted root + wrong key).
	keyDir := t.TempDir()
	rootKey := filepath.Join(keyDir, "root_ed25519")
	wrongKey := filepath.Join(keyDir, "wrong_ed25519")
	for _, pair := range [][2]string{{rootKey, "release-root@sula-bio.org"}, {wrongKey, "attacker@example.invalid"}} {
		out, err := runner.Run(ctx, safeexec.Request{
			Op:      safeexec.OpSSHKeygenGenKey,
			Args:    []string{pair[0], pair[1]},
			Timeout: 10 * time.Second,
		})
		if err != nil || out.ExitCode != 0 {
			t.Fatalf("ssh-keygen failed for %s: err=%v exit=%d stderr=%s", pair[0], err, out.ExitCode, out.Stderr)
		}
	}
	rootPubRaw, err := os.ReadFile(rootKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	wrongPubRaw, err := os.ReadFile(wrongKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	rootPub := strings.TrimSpace(string(rootPubRaw))
	wrongPub := strings.TrimSpace(string(wrongPubRaw))

	// Use the current test executable itself as a real compiled native binary artifact!
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	artifactBytes, err := os.ReadFile(selfExe)
	if err != nil {
		t.Fatal(err)
	}
	artSum := sha256.Sum256(artifactBytes)
	artDigest := "sha256:" + hex.EncodeToString(artSum[:])

	plat := runtime.GOOS + "/" + runtime.GOARCH
	artFilename := fmt.Sprintf("sula-bio-%s-%s", runtime.GOOS, runtime.GOARCH)

	// Configurable loopback HTTP server for positive & negative scenarios.
	var (
		serveMu        sync.RWMutex
		servedManifest []byte
		servedBinary   []byte
	)
	setServed := func(manifest, binary []byte) {
		serveMu.Lock()
		servedManifest = manifest
		servedBinary = binary
		serveMu.Unlock()
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveMu.RLock()
		manifestCopy := servedManifest
		binaryCopy := servedBinary
		serveMu.RUnlock()
		switch r.URL.Path {
		case "/latest.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(manifestCopy)
		case "/" + artFilename:
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(binaryCopy)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	buildSignedManifest := func(keyPath, pubLine string, expires time.Time, seq int64) Manifest {
		m := Manifest{
			Format:     ManifestFormat,
			ReleaseSeq: seq,
			Expires:    expires.UTC().Format(time.RFC3339),
			Version:    "1.0.0",
			Tag:        "v1.0.0",
			ReleasedAt: time.Now().UTC().Format(time.RFC3339),
			Channel:    DefaultChannel,
			NextDigest: EmbeddedReleaseNextDigest,
			Platforms: map[string]PlatformArtifact{
				plat: {
					Filename: artFilename,
					URL:      srv.URL + "/" + artFilename,
					Size:     int64(len(artifactBytes)),
					SHA256:   artDigest,
				},
			},
		}
		if err := SignManifestWithSSHKeygen(ctx, runner, &m, keyPath, pubLine); err != nil {
			t.Fatalf("SignManifestWithSSHKeygen: %v", err)
		}
		// Cross-check Go's pure-stdlib verifier accepts the ssh-keygen signature too.
		if err := VerifyManifestSSHSIG(m, pubLine); err != nil {
			t.Fatalf("Go VerifyManifestSSHSIG failed on ssh-keygen signature: %v", err)
		}
		return m
	}

	mustMarshal := func(m Manifest) []byte {
		raw, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return append(raw, '\n')
	}

	runInstaller := func(bindir, pubLine string, extraArgs ...string) (safeexec.Output, error) {
		args := []string{
			scriptPath,
			"--manifest-url", srv.URL + "/latest.json",
			"--bindir", bindir,
			"--pubkey", pubLine,
		}
		args = append(args, extraArgs...)
		return runner.Run(ctx, safeexec.Request{
			Op:      safeexec.OpInstallScript,
			Args:    args,
			Timeout: 15 * time.Second,
		})
	}

	// 1. POSITIVE: Valid ssh-keygen -Y sign manifest + matching binary installs cleanly.
	t.Run("ValidSignedReleaseInstallsCleanly", func(t *testing.T) {
		m := buildSignedManifest(rootKey, rootPub, time.Now().UTC().Add(24*time.Hour), 1)
		setServed(mustMarshal(m), artifactBytes)

		bindir := filepath.Join(t.TempDir(), "bin")
		out, err := runInstaller(bindir, rootPub)
		if err != nil || out.ExitCode != 0 {
			t.Fatalf("expected EXIT 0, got err=%v exit=%d stdout=%s stderr=%s", err, out.ExitCode, string(out.Stdout), out.Stderr)
		}
		installedPath := filepath.Join(bindir, "sula-bio")
		got, err := os.ReadFile(installedPath)
		if err != nil {
			t.Fatalf("installed binary missing: %v", err)
		}
		if !bytes.Equal(got, artifactBytes) {
			t.Fatalf("installed binary bytes differ from served artifact")
		}
		st, err := os.Stat(installedPath)
		if err != nil || st.Mode().Perm()&0o111 == 0 {
			t.Fatalf("installed binary not executable: mode=%v err=%v", st.Mode(), err)
		}
	})

	// 2. NEGATIVE: Tampered binary (SHA-256 mismatch) MUST fail closed with zero binary installed.
	t.Run("TamperedBinaryFailsClosed", func(t *testing.T) {
		m := buildSignedManifest(rootKey, rootPub, time.Now().UTC().Add(24*time.Hour), 2)
		tampered := append([]byte(nil), artifactBytes...)
		tampered[len(tampered)-1] ^= 0xFF
		setServed(mustMarshal(m), tampered)

		bindir := filepath.Join(t.TempDir(), "bin")
		out, _ := runInstaller(bindir, rootPub)
		if out.ExitCode == 0 {
			t.Fatalf("expected non-zero exit for tampered binary; stdout=%s", string(out.Stdout))
		}
		if _, err := os.Stat(filepath.Join(bindir, "sula-bio")); !os.IsNotExist(err) {
			t.Fatalf("binary must not be installed after SHA-256 mismatch")
		}
	})

	// 3. NEGATIVE: Tampered manifest (modified field after signing) MUST fail closed.
	t.Run("TamperedManifestFailsClosed", func(t *testing.T) {
		m := buildSignedManifest(rootKey, rootPub, time.Now().UTC().Add(24*time.Hour), 3)
		m.Version = "9.9.9-tampered"
		setServed(mustMarshal(m), artifactBytes)

		bindir := filepath.Join(t.TempDir(), "bin")
		out, _ := runInstaller(bindir, rootPub)
		if out.ExitCode == 0 {
			t.Fatalf("expected non-zero exit for tampered manifest; stdout=%s", string(out.Stdout))
		}
		if _, err := os.Stat(filepath.Join(bindir, "sula-bio")); !os.IsNotExist(err) {
			t.Fatalf("binary must not be installed after tampered manifest")
		}
	})

	// 4. NEGATIVE: Expired manifest (freeze attack) MUST fail closed even with valid signature.
	t.Run("ExpiredManifestFailsClosed", func(t *testing.T) {
		m := buildSignedManifest(rootKey, rootPub, time.Now().UTC().Add(-1*time.Hour), 4)
		setServed(mustMarshal(m), artifactBytes)

		bindir := filepath.Join(t.TempDir(), "bin")
		out, _ := runInstaller(bindir, rootPub)
		if out.ExitCode == 0 {
			t.Fatalf("expected non-zero exit for expired manifest; stdout=%s", string(out.Stdout))
		}
		if _, err := os.Stat(filepath.Join(bindir, "sula-bio")); !os.IsNotExist(err) {
			t.Fatalf("binary must not be installed for expired manifest")
		}
	})

	// 5. NEGATIVE: Wrong-key signature MUST fail closed.
	t.Run("WrongKeySignatureFailsClosed", func(t *testing.T) {
		m := buildSignedManifest(wrongKey, wrongPub, time.Now().UTC().Add(24*time.Hour), 5)
		setServed(mustMarshal(m), artifactBytes)

		bindir := filepath.Join(t.TempDir(), "bin")
		out, _ := runInstaller(bindir, rootPub)
		if out.ExitCode == 0 {
			t.Fatalf("expected non-zero exit for wrong-key signature; stdout=%s", string(out.Stdout))
		}
		if _, err := os.Stat(filepath.Join(bindir, "sula-bio")); !os.IsNotExist(err) {
			t.Fatalf("binary must not be installed for wrong-key signature")
		}
	})

	// 6. NEGATIVE: Unsigned manifest MUST fail closed.
	t.Run("UnsignedManifestFailsClosed", func(t *testing.T) {
		m := buildSignedManifest(rootKey, rootPub, time.Now().UTC().Add(24*time.Hour), 6)
		m.Sig = ""
		setServed(mustMarshal(m), artifactBytes)

		bindir := filepath.Join(t.TempDir(), "bin")
		out, _ := runInstaller(bindir, rootPub)
		if out.ExitCode == 0 {
			t.Fatalf("expected non-zero exit for unsigned manifest; stdout=%s", string(out.Stdout))
		}
		if _, err := os.Stat(filepath.Join(bindir, "sula-bio")); !os.IsNotExist(err) {
			t.Fatalf("binary must not be installed for unsigned manifest")
		}
	})
}
