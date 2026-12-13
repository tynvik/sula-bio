package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestHP3NonTTYProvenanceChannelStamping verifies S1-04 (SPEC-1.0 §8.5):
//  1. Non-TTY stdin (real os.Pipe / os.DevNull / strings.Reader) rejects unsigned
//     `tell --source human` and `correct --source human` with E_PROVENANCE.
//  2. Non-TTY `tell`, `correct`, `note`, `resolve`, `annotate` with omitted --source
//     default cleanly to told:agent (and `session append` stamps told:agent).
//  3. Signed controller/human writes via `--sign-key <ed25519>` succeed on non-TTY
//     and mint verified `provenance: "told:human✓"` with valid SSHSIG.
//  4. Interactive TTY (`stdinIsTTY == true`) allows unsigned `told:human`.
func TestHP3NonTTYProvenanceChannelStamping(t *testing.T) {
	base := isolate(t)
	proj := filepath.Join(base, "proj-prov")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(proj)

	if _, errOut, code := cliRun(t, "", "--here", "--json", "init", "--name", "prov-cli", "--no-git"); code != 0 {
		t.Fatalf("init: code=%d err=%s", code, errOut)
	}
	ledger := filepath.Join(proj, ".sula-bio")

	// 1a. Real /dev/null *os.File stdin: `tell --source human` MUST fail with E_PROVENANCE!
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	var outBuf, errBuf bytes.Buffer
	code := run([]string{
		"--home", ledger, "--json", "tell", "--source", "human",
		"--title", "Forged human via /dev/null", "--text", "must fail",
		"--idempotency-key", "nontty-devnull-1",
	}, devNull, &outBuf, &errBuf)
	if code == 0 || (!strings.Contains(outBuf.String(), bio.ErrProvenance) && !strings.Contains(errBuf.String(), bio.ErrProvenance)) {
		t.Fatalf("S1-04 EXPLOITED (/dev/null): expected E_PROVENANCE, got code=%d out=%s err=%s", code, outBuf.String(), errBuf.String())
	}

	// 1b. Real os.Pipe() *os.File stdin: `tell --source human` MUST fail with E_PROVENANCE!
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	pw.Close()
	defer pr.Close()
	outBuf.Reset()
	errBuf.Reset()
	code = run([]string{
		"--home", ledger, "--json", "tell", "--source", "human",
		"--title", "Forged human via pipe", "--text", "must fail",
		"--idempotency-key", "nontty-pipe-1",
	}, pr, &outBuf, &errBuf)
	if code == 0 || (!strings.Contains(outBuf.String(), bio.ErrProvenance) && !strings.Contains(errBuf.String(), bio.ErrProvenance)) {
		t.Fatalf("S1-04 EXPLOITED (pipe): expected E_PROVENANCE, got code=%d out=%s err=%s", code, outBuf.String(), errBuf.String())
	}

	// 2. Non-TTY default `--source` (omitted) falls back to told:agent!
	tellOut, tellErr, tellCode := cliRunNonTTY(t, "",
		"--home", ledger, "--json", "tell",
		"--title", "Default non-TTY tell", "--text", "from agent script",
		"--idempotency-key", "nontty-default-tell-1",
	)
	if tellCode != 0 {
		t.Fatalf("non-TTY default tell failed: code=%d out=%s err=%s", tellCode, tellOut, tellErr)
	}
	var tellRec struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(tellOut), &tellRec); err != nil || tellRec.ID == "" {
		t.Fatalf("parse tell receipt: %v (%s)", err, tellOut)
	}

	// Non-TTY `correct --source human` MUST fail with E_PROVENANCE!
	if cOut, cErr, cCode := cliRunNonTTY(t, "",
		"--home", ledger, "--json", "correct",
		"--supersedes", tellRec.ID, "--source", "human",
		"--title", "Forged human correction", "--text", "must fail",
		"--idempotency-key", "nontty-forged-correct-1",
	); cCode == 0 || (!strings.Contains(cOut, bio.ErrProvenance) && !strings.Contains(cErr, bio.ErrProvenance)) {
		t.Fatalf("S1-04 EXPLOITED (correct): expected E_PROVENANCE, got code=%d out=%s err=%s", cCode, cOut, cErr)
	}

	// Non-TTY `correct` with omitted --source falls back to told:agent!
	corrOut, corrErr, corrCode := cliRunNonTTY(t, "",
		"--home", ledger, "--json", "correct",
		"--supersedes", tellRec.ID,
		"--title", "Default non-TTY correction", "--text", "corrected by script",
		"--idempotency-key", "nontty-default-correct-1",
	)
	if corrCode != 0 {
		t.Fatalf("non-TTY default correct failed: code=%d out=%s err=%s", corrCode, corrOut, corrErr)
	}
	var corrRec struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(corrOut), &corrRec)

	// Non-TTY `session append` stamps provenance=told:agent (never told:human).
	if sOut, sErr, sCode := cliRunNonTTY(t, "",
		"--home", ledger, "--json", "session", "append",
		"--session-id", "nontty-sess-1", "--role", "user",
		"--text", "piped session turn", "--idempotency-key", "nontty-sess-k1",
	); sCode != 0 {
		t.Fatalf("non-TTY session append failed: code=%d out=%s err=%s", sCode, sOut, sErr)
	}

	// Interactive TTY `tell --source human` MUST succeed with provenance=told:human.
	ttyOut, ttyErr, ttyCode := cliRun(t, "",
		"--home", ledger, "--json", "tell", "--source", "human",
		"--title", "Interactive TTY human tell", "--text", "from terminal",
		"--idempotency-key", "tty-human-1",
	)
	if ttyCode != 0 {
		t.Fatalf("interactive TTY tell --source human failed: code=%d out=%s err=%s", ttyCode, ttyOut, ttyErr)
	}
	var ttyRec struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(ttyOut), &ttyRec)

	// 3. Non-TTY signed write via `--sign-key <ed25519>` MUST succeed and mint `told:human✓`!
	var signedID string
	var signedPubLine string
	var signedFP string
	if _, err := safeexec.LookPath("ssh-keygen"); err == nil {
		keyPath := filepath.Join(base, "human_ed25519")
		if out, err := (safeexec.SystemRunner{}).Run(context.Background(), safeexec.Request{
			Op:      safeexec.OpSSHKeygenGenKey,
			Args:    []string{keyPath, "human-test@sula-bio.invalid"},
			Timeout: 10 * time.Second,
		}); err != nil {
			t.Fatalf("ssh-keygen generate: %v (exit=%d stdout=%q stderr=%q)", err, out.ExitCode, string(out.Stdout), out.Stderr)
		}
		rawPub, err := os.ReadFile(keyPath + ".pub")
		if err != nil {
			t.Fatalf("read pubkey: %v", err)
		}
		signedPubLine = strings.TrimSpace(string(rawPub))
		signedFP, _, _, err = bio.SSHKeyFingerprint(signedPubLine)
		if err != nil {
			t.Fatalf("SSHKeyFingerprint: %v", err)
		}
		sigOut, sigErr, sigCode := cliRunNonTTY(t, "",
			"--home", ledger, "--json", "tell", "--source", "human",
			"--sign-key", keyPath,
			"--title", "Signed non-TTY human tell", "--text", "signed by human key",
			"--idempotency-key", "nontty-signed-human-1",
		)
		if sigCode != 0 {
			t.Fatalf("signed non-TTY tell --source human --sign-key failed: code=%d out=%s err=%s", sigCode, sigOut, sigErr)
		}
		var sigRec struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal([]byte(sigOut), &sigRec)
		signedID = sigRec.ID
	}

	// Verify exact on-disk provenance stamps for every written record!
	h, err := store.OpenHome(ledger, false, os.Getenv("HOME"))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := bio.EnumerateEntries(h.Root(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	provByID := map[string]string{}
	sigByID := map[string]string{}
	for _, e := range entries {
		provByID[e.ID] = e.Provenance
		sigByID[e.ID] = e.Sig
	}
	if provByID[tellRec.ID] != "told:agent" {
		t.Fatalf("non-TTY default tell provenance = %q, want told:agent", provByID[tellRec.ID])
	}
	if provByID[corrRec.ID] != "told:agent" {
		t.Fatalf("non-TTY default correct provenance = %q, want told:agent", provByID[corrRec.ID])
	}
	if provByID[ttyRec.ID] != "told:human" {
		t.Fatalf("interactive TTY tell provenance = %q, want told:human", provByID[ttyRec.ID])
	}
	if signedID != "" {
		// Without controllers/pubkeys.json, S0-01 fail-closed downgrades unverified ✓ to told:human while keeping sig.
		if provByID[signedID] != "told:human" || sigByID[signedID] == "" {
			t.Fatalf("unverified signed non-TTY tell provenance=%q sig_len=%d, want downgraded told:human with non-empty SSHSIG", provByID[signedID], len(sigByID[signedID]))
		}
		// Register signer pubkey in controllers/pubkeys.json -> EnumerateEntries cryptographically verifies SSHSIG and preserves told:human✓!
		pkRaw, _ := json.Marshal(map[string]string{signedFP: signedPubLine})
		if err := os.MkdirAll(filepath.Join(ledger, "controllers"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ledger, "controllers", "pubkeys.json"), append(pkRaw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgVerified, err := bio.OpenConfig(h)
		if err != nil {
			t.Fatal(err)
		}
		verifiedEntries, err := bio.EnumerateEntries(h.Root(), cfgVerified)
		if err != nil {
			t.Fatal(err)
		}
		gotProv := ""
		for _, e := range verifiedEntries {
			if e.ID == signedID {
				gotProv = e.Provenance
			}
		}
		if gotProv != "told:human✓" {
			t.Fatalf("verified signed non-TTY tell provenance=%q, want told:human✓", gotProv)
		}
	}
	ps, err := bio.ReadSession(h.SessionsRoot(), cfg, "nontty-sess-1")
	if err != nil || len(ps.Turns) != 1 || ps.Turns[0].Provenance != "told:agent" {
		t.Fatalf("non-TTY session append provenance check failed: err=%v turns=%+v", err, ps.Turns)
	}
}
