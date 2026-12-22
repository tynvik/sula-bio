package bio

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

func syntheticOpenSSHKeyPair(t *testing.T) (priv ed25519.PrivateKey, pubLine string, fp string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Minimal OpenSSH ssh-ed25519 wire blob: string("ssh-ed25519") || string(32-byte pubkey)
	var blob []byte
	putStr := func(b []byte) {
		n := len(b)
		blob = append(blob, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
		blob = append(blob, b...)
	}
	putStr([]byte("ssh-ed25519"))
	putStr(pub)
	line := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " test@local"
	derived, _, _, err := SSHKeyFingerprint(line)
	if err != nil {
		t.Fatal(err)
	}
	return priv, line, derived
}

func TestV116ScrubSpoolDirReplayedTurnIDAndIndexPreserved(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	spoolDir := filepath.Join(base, "spool")
	os.MkdirAll(filepath.Join(spoolDir, "records"), 0o700)

	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	if err := os.MkdirAll(filepath.Join(base, "proj"), 0o700); err != nil {
		t.Fatal(err)
	}
	ledger := filepath.Join(base, "proj", ".sula-bio")
	cfg, err := svc.InitializeV3(ctx, ledger, ConfigV3{
		DisplayName: "scrub-test", EntityKind: "project", LocalAttachment: true,
		AttachedTo: Attachment{Type: "path", Path: ".."}, Policy: DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledger, true, home)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Append turn without spool_ref, then write a spool record that recorded "replayed" (lacking TurnID!).
	res, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-replay", Role: "user", Content: "SECRET_REPLAYED_PAYLOAD",
		IdempotencyKey: "k-rep-1", Timestamp: "2026-12-21T00:00:00Z",
		Client: "test-client", TurnIndex: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	// DeriveTurnID uses (eid, client, conversation_id, turn_index). In SessionAppend without
	// explicit conversation_id, conversation_id defaults to SessionID.
	recPath := filepath.Join(spoolDir, "records", "ref-replayed-1.json")
	recJSON, _ := json.Marshal(map[string]any{
		"format":             "sula-bio/spool-record@1",
		"spool_ref":          "ref-replayed-1",
		"status":             "projected",
		"projected_entities": map[string]string{cfg.EntityID: "replayed"},
		"turn": map[string]any{
			"client":          "test-client",
			"conversation_id": "sess-replay",
			"turn_index":      1,
			"content":         "SECRET_REPLAYED_PAYLOAD",
		},
	})
	os.WriteFile(recPath, recJSON, 0o600)
	idxPath := filepath.Join(spoolDir, "spool_index.json")
	os.WriteFile(idxPath, []byte(`{"entries":{"ref-replayed-1":{"status":"projected"},"ref-keep":{"status":"projected"}}}`), 0o600)

	if _, err := svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
		TurnIDs:     []string{res.TurnID},
		ReasonClass: "secret_leak",
		SpoolDir:    spoolDir,
	}); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if _, err := os.Stat(recPath); !os.IsNotExist(err) {
		t.Fatalf("PB-02: replayed spool record without spool_ref was not scrubbed via TurnIDV2!")
	}
	rawIdx, err := os.ReadFile(idxPath)
	if err != nil {
		t.Fatalf("PB-02: spool_index.json was deleted instead of updated cleanly: %v", err)
	}
	if strings.Contains(string(rawIdx), "ref-replayed-1") || !strings.Contains(string(rawIdx), "ref-keep") {
		t.Fatalf("PB-02: spool_index.json not updated cleanly: %s", string(rawIdx))
	}
}

func TestV116SbverifyPubkeyFingerprintBindingAndMalformedTrust(t *testing.T) {
	py, err := safeexec.LookPath("python3")
	if err != nil || py == "" {
		t.Skip("python3 not installed")
	}
	scriptPath, err := filepath.Abs(filepath.Join("..", "..", "verifiers", "python", "sbverify.py"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(scriptPath); err != nil {
		t.Skip("sbverify.py not found relative to test package")
	}

	// Build a governed ledger with inception controller fp1 and corrupt priv/trust.json (PB-03).
	priv1, pk1, fp1 := syntheticOpenSSHKeyPair(t)
	priv2, pk2, fp2 := syntheticOpenSSHKeyPair(t)
	if fp1 == fp2 {
		t.Fatal("generated identical fingerprints")
	}
	base := t.TempDir()
	projDir := filepath.Join(base, "gov")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	nextObj, _ := MarshalJCS(map[string]any{"keys": []string{fp2}, "threshold": 1}, true)
	nextDig := "sha256:" + DomainSHA256Hex(DomainNextKeys, nextObj)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, Config{
		DisplayName:     "gov-pb01",
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      Attachment{Type: "path", Path: projDir},
		Policy:          DefaultPolicy(),
	}, InitOptions{
		NoGit: true,
		Inception: &InceptionV1{
			Keys:       []string{fp1},
			Threshold:  1,
			NextDigest: nextDig,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrlDir := filepath.Join(ledgerDir, "controllers")
	if err := os.MkdirAll(ctrlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writePubkeys := func(m map[string]string) {
		raw, _ := json.Marshal(m)
		if err := os.WriteFile(filepath.Join(ctrlDir, "pubkeys.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeLaw := func(signerPriv ed25519.PrivateKey, nonce string) string {
		lawEv := map[string]any{
			"at":        "2026-12-20T10:01:00Z",
			"by":        fp1,
			"crit":      []string{},
			"entity_id": cfg.EntityID,
			"format":    LawEventV4Format,
			"nonce":     nonce,
			"op":        "add",
			"parents":   []string{},
			"reason":    "pb01 check",
			"scope":     "core",
			"text":      "Verify pubkey fingerprint binding.",
		}
		lawJCS, _ := MarshalJCS(lawEv, true)
		lawHash := "sha256:" + DomainSHA256Hex(DomainLawEvent, lawJCS)
		lawSig, _, _ := SignSSHSIGEd25519(signerPriv, []byte(lawHash), SSHSIGNamespaceLawEvent)
		lawWrap, _ := MarshalJCS(map[string]any{"event": lawEv, "event_hash": lawHash, "sig": lawSig}, true)
		lawHex := strings.TrimPrefix(lawHash, "sha256:")
		lawPath := filepath.Join(ledgerDir, "laws", "events", lawHex[:2], lawHex+".json")
		if err := os.MkdirAll(filepath.Dir(lawPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(lawPath, append(lawWrap, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		return lawPath
	}

	writePubkeys(map[string]string{fp1: pk1})
	law1 := writeLaw(priv1, "0123456789abcdef0123456789abcdef")

	privRoot := filepath.Join(ledgerDir, "private")
	if err := os.MkdirAll(privRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	// PB-03: Malformed trust.json must not crash sbverify.py.
	if err := os.WriteFile(filepath.Join(privRoot, "trust.json"), []byte("{corrupt trust json"), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := safeexec.SystemRunner{}
	res, err := runner.Run(context.Background(), safeexec.Request{
		Op:      safeexec.OpPythonVerifier,
		Args:    []string{scriptPath, "--ledger", ledgerDir},
		Timeout: 15 * time.Second,
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("PB-03: sbverify --ledger should pass valid governed ledger even with corrupt trust.json: err=%v exit=%d stdout=%s stderr=%s", err, res.ExitCode, string(res.Stdout), res.Stderr)
	}

	// PB-01: Tamper pubkeys.json so fp1 -> pk2 (mismatched key!) and forge a law signed by priv2 claiming by=fp1.
	_ = os.Remove(law1)
	writePubkeys(map[string]string{fp1: pk2})
	writeLaw(priv2, "fedcba9876543210fedcba9876543210")

	tamperRes, tamperErr := runner.Run(context.Background(), safeexec.Request{
		Op:      safeexec.OpPythonVerifier,
		Args:    []string{scriptPath, "--ledger", ledgerDir},
		Timeout: 15 * time.Second,
	})
	if tamperErr == nil && tamperRes.ExitCode == 0 {
		t.Fatalf("PB-01 VIOLATION: sbverify accepted mismatched fp1->pk2 pubkey forgery! stdout=%s", string(tamperRes.Stdout))
	}
}
