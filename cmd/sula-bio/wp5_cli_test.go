package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/trust"
)

func TestCLIWP5TrustControllersAndBundleE2E(t *testing.T) {
	base := isolate(t)
	proj := filepath.Join(base, "proj")
	replica := filepath.Join(base, "replica")
	os.MkdirAll(proj, 0o700)
	os.MkdirAll(replica, 0o700)

	projHome := filepath.Join(proj, ".sula-bio")
	repHome := filepath.Join(replica, ".sula-bio")

	// 1. Initialize project ledger and add one decision.
	if out, errText, code := cliRun(t, "", "--home", projHome, "init", "--name", "wp5-cli-proj", "--kind", "project", "--no-git"); code != 0 {
		t.Fatalf("init failed: code=%d out=%q err=%q", code, out, errText)
	}
	if out, errText, code := cliRun(t, "", "--home", projHome, "tell", "--source", "human", "--title", "CLI Bundle Entry", "--text", "Standard 1.0 WP5 CLI check", "--idempotency-key", "wp5-cli-entry-1"); code != 0 {
		t.Fatalf("tell failed: code=%d out=%q err=%q", code, out, errText)
	}

	// 2. Trust CLI: approve -> list -> revoke.
	sampleAdapter := filepath.Join(base, "custom-adapter.json")
	os.WriteFile(sampleAdapter, []byte(`{"format":"sula-bio/adapter@1","adapter":"custom"}`+"\n"), 0o600)
	if out, errText, code := cliRun(t, "", "--home", projHome, "--json", "trust", "approve", "--kind", "adapter", "--name", "custom", "--file", sampleAdapter); code != 0 || !strings.Contains(out, `"kind":"adapter"`) {
		t.Fatalf("trust approve failed: code=%d out=%q err=%q", code, out, errText)
	}
	if out, errText, code := cliRun(t, "", "--home", projHome, "--json", "trust", "list"); code != 0 || !strings.Contains(out, `"name":"custom"`) {
		t.Fatalf("trust list failed: code=%d out=%q err=%q", code, out, errText)
	}
	if out, errText, code := cliRun(t, "", "--home", projHome, "--json", "trust", "revoke", "--kind", "adapter", "--target", "custom"); code != 0 || !strings.Contains(out, `"removed":1`) {
		t.Fatalf("trust revoke failed: code=%d out=%q err=%q", code, out, errText)
	}

	// 3. Controllers CLI: bootstrap (requires --approve) -> status -> rotate (via ssh-keygen!).
	if _, err := safeexec.LookPath("ssh-keygen"); err == nil {
		keyDir := filepath.Join(base, "sshkeys")
		os.MkdirAll(keyDir, 0o700)
		k1 := filepath.Join(keyDir, "k1")
		k2 := filepath.Join(keyDir, "k2")
		k3 := filepath.Join(keyDir, "k3")
		runner := safeexec.SystemRunner{}
		for _, kp := range []string{k1, k2, k3} {
			if out, err := runner.Run(context.Background(), safeexec.Request{
				Op:      safeexec.OpSSHKeygenGenKey,
				Args:    []string{kp, "wp5-cli@sula-bio.invalid"},
				Timeout: 10 * time.Second,
			}); err != nil {
				t.Fatalf("ssh-keygen: %v (exit=%d stdout=%q stderr=%q)", err, out.ExitCode, string(out.Stdout), out.Stderr)
			}
		}
		pub2Raw, _ := os.ReadFile(k2 + ".pub")
		fp2, _, _, err := trust.SSHKeyFingerprint(string(pub2Raw))
		if err != nil {
			t.Fatal(err)
		}
		pub3Raw, _ := os.ReadFile(k3 + ".pub")
		fp3, _, _, err := trust.SSHKeyFingerprint(string(pub3Raw))
		if err != nil {
			t.Fatal(err)
		}
		nd2, _ := trust.ComputeNextDigest([]string{fp2}, 1)
		nd3, _ := trust.ComputeNextDigest([]string{fp3}, 1)

		// Unapproved bootstrap fails closed with E_TRUST_UNAPPROVED (exit 3).
		outUn, _, codeUn := cliRun(t, "", "--home", projHome, "--json", "controllers", "bootstrap", "--pubkeys", k1+".pub", "--threshold", "1", "--next-digest", nd2)
		if codeUn != 3 || !strings.Contains(outUn, "E_TRUST_UNAPPROVED") {
			t.Fatalf("unapproved bootstrap expected exit 3 E_TRUST_UNAPPROVED, got code=%d out=%q", codeUn, outUn)
		}
		// Approved bootstrap succeeds.
		if out, errText, code := cliRun(t, "", "--home", projHome, "--json", "controllers", "bootstrap", "--pubkeys", k1+".pub", "--threshold", "1", "--next-digest", nd2, "--approve"); code != 0 || !strings.Contains(out, `"event_hash":"sha256:`) {
			t.Fatalf("approved bootstrap failed: code=%d out=%q err=%q", code, out, errText)
		}
		// Rotate via ssh-keygen -Y sign succeeds.
		if out, errText, code := cliRun(t, "", "--home", projHome, "--json", "controllers", "rotate", "--new-pubkeys", k2+".pub", "--new-threshold", "1", "--new-next-digest", nd3, "--sign-keys", k1); code != 0 {
			t.Fatalf("controllers rotate failed: code=%d out=%q err=%q", code, out, errText)
		}
		// Status reports active key fp2.
		stOut, stErr, code := cliRun(t, "", "--home", projHome, "--json", "controllers", "status")
		if code != 0 || !strings.Contains(stOut, fp2) {
			t.Fatalf("controllers status failed: code=%d out=%q err=%q", code, stOut, stErr)
		}

		// 4. Bundle CLI: signed export -> replica import!
		os.MkdirAll(repHome, 0o700)
		for _, fn := range []string{"FORMAT", "bio.json"} {
			b, err := os.ReadFile(filepath.Join(projHome, fn))
			if err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(repHome, fn), b, 0o600)
		}
		bundleFile := filepath.Join(base, "federation.tar.gz")
		expOut, expErr, code := cliRun(t, "", "--home", projHome, "--json", "bundle", "export", "--out", bundleFile, "--sign-key", k2)
		if code != 0 {
			t.Fatalf("bundle export failed: code=%d out=%q err=%q", code, expOut, expErr)
		}
		var expRes struct {
			Signed      bool `json:"signed"`
			MemberCount int  `json:"member_count"`
		}
		if err := json.Unmarshal([]byte(expOut), &expRes); err != nil || !expRes.Signed || expRes.MemberCount < 1 {
			t.Fatalf("unexpected bundle export json: %s", expOut)
		}
		impOut, impErr, code := cliRun(t, "", "--home", repHome, "--json", "bundle", "import", "--in", bundleFile, "--pubkey", k2+".pub", "--require-signature")
		if code != 0 || !strings.Contains(impOut, `"signature_verified":true`) {
			t.Fatalf("bundle import failed: code=%d out=%q err=%q", code, impOut, impErr)
		}
	}
}
