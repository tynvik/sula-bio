package upgrade

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/safeexec"
)

func TestVerifyReleaseSyncScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX verify-release-sync.sh test runs on Unix platforms")
	}
	if _, err := safeexec.LookPath("sh"); err != nil {
		t.Skip("sh unavailable: " + err.Error())
	}
	if _, err := safeexec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable: " + err.Error())
	}

	_, testFile, _, _ := runtime.Caller(0)
	scriptPath, err := filepath.Abs(filepath.Join(filepath.Dir(testFile), "..", "..", "scripts", "verify-release-sync.sh"))
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu         sync.RWMutex
		siteBody   []byte
		ghBody     []byte
		siteSig    []byte
		ghSig      []byte
		siteStatus int
		ghStatus   int
	)
	setServed := func(site, gh, sSig, gSig []byte, sCode, gCode int) {
		mu.Lock()
		siteBody = site
		ghBody = gh
		siteSig = sSig
		ghSig = gSig
		siteStatus = sCode
		ghStatus = gCode
		mu.Unlock()
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		sb, gb, ss, gs, sc, gc := siteBody, ghBody, siteSig, ghSig, siteStatus, ghStatus
		mu.RUnlock()
		switch r.URL.Path {
		case "/site/latest.json":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(sc)
			_, _ = w.Write(sb)
		case "/gh/latest.json":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(gc)
			_, _ = w.Write(gb)
		case "/site/MANIFEST.sig":
			w.WriteHeader(sc)
			_, _ = w.Write(ss)
		case "/gh/latest.json.sig":
			w.WriteHeader(gc)
			_, _ = w.Write(gs)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	makeManifest := func(ver, tag string, seq int64, sig string) []byte {
		doc := map[string]any{
			"format":      ManifestFormat,
			"release_seq": seq,
			"expires":     "2027-03-23T08:55:35Z",
			"version":     ver,
			"tag":         tag,
			"released_at": "2026-12-23T08:55:35Z",
			"channel":     DefaultChannel,
			"platforms": map[string]any{
				"linux/amd64": map[string]any{
					"filename": "sula-bio-linux-amd64",
					"url":      "https://github.com/tynvik/sula-bio/releases/download/" + tag + "/sula-bio-linux-amd64",
					"size":     17453216,
					"sha256":   "sha256:c1a6d968d1c4af75f9306079713f02eb57eb4244bf198c4a5f645e930eb3452c",
				},
			},
			"next_digest": EmbeddedReleaseNextDigest,
			"signer":      "SHA256:GpQoA6orjQo8jaesHypIHnMwCWZKsEIjyL/eiZ+Msmc",
			"sig":         sig,
		}
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return append(raw, '\n')
	}

	runner := safeexec.SystemRunner{}
	runCheck := func(extraArgs ...string) (safeexec.Output, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		args := []string{scriptPath}
		args = append(args, extraArgs...)
		return runner.Run(ctx, safeexec.Request{
			Op:      safeexec.OpVerifyReleaseSyncScript,
			Args:    args,
			Timeout: 10 * time.Second,
		})
	}

	const validSig = "-----BEGIN SSH SIGNATURE-----\nTESTSIG\n-----END SSH SIGNATURE-----\n"
	good := makeManifest("1.2.0", "v1.2.0", 13, validSig)

	t.Run("ExactParitySucceeds", func(t *testing.T) {
		setServed(good, good, []byte(validSig), []byte(validSig), http.StatusOK, http.StatusOK)
		out, err := runCheck(
			"--site-url", srv.URL+"/site/latest.json",
			"--github-url", srv.URL+"/gh/latest.json",
			"--tag", "v1.2.0",
			"--expect-version", "1.2.0",
			"--expect-seq", "13",
			"--site-sig-url", srv.URL+"/site/MANIFEST.sig",
			"--github-sig-url", srv.URL+"/gh/latest.json.sig",
		)
		if err != nil || out.ExitCode != 0 {
			t.Fatalf("expected EXIT 0, got err=%v exit=%d stdout=%s stderr=%s", err, out.ExitCode, string(out.Stdout), out.Stderr)
		}
		if !strings.Contains(string(out.Stdout), "verify-release-sync: OK version=1.2.0 tag=v1.2.0 release_seq=13") {
			t.Fatalf("unexpected stdout: %s", string(out.Stdout))
		}
	})

	t.Run("VersionMismatchFailsClosed", func(t *testing.T) {
		stale := makeManifest("1.1.6", "v1.1.6", 13, validSig)
		setServed(stale, good, []byte(validSig), []byte(validSig), http.StatusOK, http.StatusOK)
		out, _ := runCheck("--site-url", srv.URL+"/site/latest.json", "--github-url", srv.URL+"/gh/latest.json")
		if out.ExitCode == 0 {
			t.Fatalf("expected non-zero exit on version mismatch; stdout=%s", string(out.Stdout))
		}
		if !strings.Contains(out.Stderr, "version:") {
			t.Fatalf("expected version mismatch diagnostic, got stderr=%s", out.Stderr)
		}
	})

	t.Run("ReleaseSeqMismatchFailsClosed", func(t *testing.T) {
		stale := makeManifest("1.2.0", "v1.2.0", 11, validSig)
		setServed(stale, good, []byte(validSig), []byte(validSig), http.StatusOK, http.StatusOK)
		out, _ := runCheck("--site-url", srv.URL+"/site/latest.json", "--github-url", srv.URL+"/gh/latest.json")
		if out.ExitCode == 0 {
			t.Fatalf("expected non-zero exit on release_seq mismatch; stdout=%s", string(out.Stdout))
		}
		if !strings.Contains(out.Stderr, "release_seq:") {
			t.Fatalf("expected release_seq mismatch diagnostic, got stderr=%s", out.Stderr)
		}
	})

	t.Run("ByteDriftSHA256MismatchFailsClosed", func(t *testing.T) {
		drifted := append(append([]byte(nil), good...), '\n')
		setServed(drifted, good, []byte(validSig), []byte(validSig), http.StatusOK, http.StatusOK)
		out, _ := runCheck("--site-url", srv.URL+"/site/latest.json", "--github-url", srv.URL+"/gh/latest.json")
		if out.ExitCode == 0 {
			t.Fatalf("expected non-zero exit on byte drift; stdout=%s", string(out.Stdout))
		}
		if !strings.Contains(out.Stderr, "sha256:") {
			t.Fatalf("expected sha256 mismatch diagnostic, got stderr=%s", out.Stderr)
		}
	})

	t.Run("DetachedSigMismatchFailsClosed", func(t *testing.T) {
		setServed(good, good, []byte("-----BEGIN SSH SIGNATURE-----\nSTALE\n-----END SSH SIGNATURE-----\n"), []byte(validSig), http.StatusOK, http.StatusOK)
		out, _ := runCheck(
			"--site-url", srv.URL+"/site/latest.json",
			"--github-url", srv.URL+"/gh/latest.json",
			"--site-sig-url", srv.URL+"/site/MANIFEST.sig",
			"--github-sig-url", srv.URL+"/gh/latest.json.sig",
		)
		if out.ExitCode == 0 {
			t.Fatalf("expected non-zero exit on detached sig mismatch; stdout=%s", string(out.Stdout))
		}
		if !strings.Contains(out.Stderr, "signature") {
			t.Fatalf("expected signature mismatch diagnostic, got stderr=%s", out.Stderr)
		}
	})

	t.Run("ExpectedSeqMismatchFailsClosed", func(t *testing.T) {
		setServed(good, good, []byte(validSig), []byte(validSig), http.StatusOK, http.StatusOK)
		out, _ := runCheck(
			"--site-url", srv.URL+"/site/latest.json",
			"--github-url", srv.URL+"/gh/latest.json",
			"--expect-seq", "14",
		)
		if out.ExitCode == 0 {
			t.Fatalf("expected non-zero exit on expect-seq mismatch; stdout=%s", string(out.Stdout))
		}
		if !strings.Contains(out.Stderr, "expected release_seq 14") {
			t.Fatalf("expected release_seq diagnostic, got stderr=%s", out.Stderr)
		}
	})

	t.Run("PlaintextNonLoopbackHTTPRejected", func(t *testing.T) {
		out, _ := runCheck(
			"--site-url", "http://example.invalid/releases/latest.json",
			"--github-url", srv.URL+"/gh/latest.json",
		)
		if out.ExitCode == 0 {
			t.Fatalf("expected non-zero exit on plaintext non-loopback HTTP; stdout=%s", string(out.Stdout))
		}
		if !strings.Contains(out.Stderr, "plaintext http://") {
			t.Fatalf("expected plaintext http rejection, got stderr=%s", out.Stderr)
		}
	})

	t.Run("Site404FailsClosed", func(t *testing.T) {
		setServed([]byte("not found"), good, nil, nil, http.StatusNotFound, http.StatusOK)
		out, _ := runCheck("--site-url", srv.URL+"/site/latest.json", "--github-url", srv.URL+"/gh/latest.json")
		if out.ExitCode == 0 {
			t.Fatalf("expected non-zero exit on HTTP 404; stdout=%s", string(out.Stdout))
		}
		if !strings.Contains(out.Stderr, "HTTP 404") {
			t.Fatalf("expected HTTP 404 diagnostic, got stderr=%s", out.Stderr)
		}
	})
}
