package trust

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

type trustSpecVector struct {
	ID          string         `json:"id"`
	Category    string         `json:"category"`
	Description string         `json:"description"`
	Input       map[string]any `json:"input"`
	Expect      map[string]any `json:"expect"`
}

func normalizeNumMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = normalizeNumVal(v)
	}
	return out
}

func normalizeNumVal(v any) any {
	switch x := v.(type) {
	case json.Number:
		s := x.String()
		if !strings.ContainsAny(s, ".eE") {
			if n, err := strconv.ParseInt(s, 10, 64); err == nil {
				return n
			}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f
		}
		return s
	case map[string]any:
		return normalizeNumMap(x)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = normalizeNumVal(item)
		}
		return out
	default:
		return v
	}
}

// TestSpecVectorsGoWP5Trust executes 100% of spec/vectors/trust/vectors.json
// completing 11/11 Go golden vector conformance in lockstep with sbverify.py.
func TestSpecVectorsGoWP5Trust(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	p := filepath.Join(filepath.Dir(file), "..", "..", "spec", "vectors", "trust", "vectors.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read trust vectors: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var vecs []trustSpecVector
	if err := dec.Decode(&vecs); err != nil {
		t.Fatalf("parse trust vectors: %v", err)
	}
	if len(vecs) < 25 {
		t.Fatalf("expected >= 25 trust vectors, got %d", len(vecs))
	}

	for _, v := range vecs {
		v.Input = normalizeNumMap(v.Input)
		v.Expect = normalizeNumMap(v.Expect)
		op, _ := v.Input["op"].(string)

		var gotResult string
		var gotErr error
		switch op {
		case "sshsig":
			sig, _ := v.Input["sig"].(string)
			payload, _ := v.Input["payload"].(string)
			ns, _ := v.Input["namespace"].(string)
			pk, _ := v.Input["pubkey"].(string)
			gotErr = VerifySSHSIG(sig, []byte(payload), ns, pk)
			if gotErr == nil {
				gotResult = "ok"
			}
		case "rotate":
			activeKeys := sliceStringFromAny(v.Input["active_keys"])
			thr := intFromAny(v.Input["threshold"])
			signers := sliceStringFromAny(v.Input["valid_signers"])
			prevNext, _ := v.Input["prev_next_digest"].(string)
			newKeysObj, _ := v.Input["new_keys_obj"].(map[string]any)
			gotErr = VerifyRotate(activeKeys, thr, signers, prevNext, newKeysObj)
			if gotErr == nil {
				gotResult = "ok"
			}
		case "revoke":
			honoredTxt, _ := v.Input["honored_txt"].(string)
			honorRoot, _ := v.Input["honor_root"].(string)
			targetSeal, _ := v.Input["target_seal"].(string)
			endorsed, _ := v.Input["endorsed"].(bool)
			gotResult, gotErr = VerifyRevokeStatus([]byte(honoredTxt), honorRoot, targetSeal, endorsed)
		case "trust_item":
			kind, _ := v.Input["kind"].(string)
			rawStr, _ := v.Input["raw"].(string)
			approvedHash, _ := v.Input["approved_hash"].(string)
			gotResult, gotErr = VerifyTrustItem(kind, []byte(rawStr), approvedHash)
		case "fido_gate":
			reqFido, _ := v.Input["require_fido"].(bool)
			pk, _ := v.Input["pubkey"].(string)
			gotErr = CheckFIDOGate(reqFido, pk)
			if gotErr == nil {
				gotResult = "ok"
			}
		default:
			t.Fatalf("%s: unknown trust vector op %q", v.ID, op)
		}

		if wantErr, hasErr := v.Expect["error"].(string); hasErr {
			if gotErr == nil {
				t.Fatalf("%s (%s): expected error %s, got result %q", v.ID, v.Description, wantErr, gotResult)
			}
			if code := bio.ErrorPayload(gotErr).Code; code != wantErr {
				t.Fatalf("%s (%s): got error %s (%v), want %s", v.ID, v.Description, code, gotErr, wantErr)
			}
			continue
		}
		if gotErr != nil {
			t.Fatalf("%s (%s): unexpected error %s (%v)", v.ID, v.Description, bio.ErrorPayload(gotErr).Code, gotErr)
		}
		if wantRes, ok := v.Expect["result"].(string); ok && gotResult != wantRes {
			t.Fatalf("%s (%s): result=%q want %q", v.ID, v.Description, gotResult, wantRes)
		}
	}
}

// TestSSHSIGAll7NamespacesInteropWithSSHKeygen proves bidirectional 100% interop
// between pure Go stdlib SSHSIG and real system `ssh-keygen -Y sign` / `-Y verify`
// across all 7 Standard 1.0 namespaces.
func TestSSHSIGAll7NamespacesInteropWithSSHKeygen(t *testing.T) {
	if _, err := safeexec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not available on host: " + err.Error())
	}
	ctx := context.Background()
	runner := safeexec.SystemRunner{}

	td := t.TempDir()
	keyPath := filepath.Join(td, "id_ed25519")
	if out, err := runner.Run(ctx, safeexec.Request{
		Op:      safeexec.OpSSHKeygenGenKey,
		Args:    []string{keyPath, "wp5-interop@sula-bio.invalid"},
		Timeout: 10 * time.Second,
	}); err != nil {
		t.Fatalf("generate ssh key: %v (exit=%d stdout=%q stderr=%q)", err, out.ExitCode, string(out.Stdout), out.Stderr)
	}
	pubRaw, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pubkeyLine := strings.TrimSpace(string(pubRaw))
	payload := []byte("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

	// Direction A: system `ssh-keygen -Y sign` (via safeexec) -> Go `VerifySSHSIG`.
	for _, ns := range AllNamespaces {
		sig, err := SignWithSSHKeygen(ctx, runner, keyPath, payload, ns)
		if err != nil {
			t.Fatalf("SignWithSSHKeygen(%s): %v", ns, err)
		}
		if err := VerifySSHSIG(sig, payload, ns, pubkeyLine); err != nil {
			t.Fatalf("Go VerifySSHSIG failed on ssh-keygen sig for %s: %v", ns, err)
		}
		// Cross-namespace replay MUST fail.
		otherNS := NamespaceEntry
		if ns == NamespaceEntry {
			otherNS = NamespaceRelease
		}
		if err := VerifySSHSIG(sig, payload, otherNS, pubkeyLine); err == nil {
			t.Fatalf("cross-namespace replay %s -> %s unexpectedly succeeded", ns, otherNS)
		}
	}

	// Direction B: Go `SignSSHSIGEd25519` -> system `ssh-keygen -Y verify` (via safeexec).
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, ns := range AllNamespaces {
		sig, goPubLine, _, err := SignSSHSIGEd25519(priv, payload, ns)
		if err != nil {
			t.Fatalf("SignSSHSIGEd25519(%s): %v", ns, err)
		}
		if err := VerifyWithSSHKeygen(ctx, runner, sig, payload, ns, goPubLine); err != nil {
			t.Fatalf("ssh-keygen -Y verify failed on Go sig for %s: %v", ns, err)
		}
	}
}

func makeTestKey(t *testing.T) (ed25519.PrivateKey, string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	line, fp, err := FormatEd25519SSHPubKey(pub, "test@sula-bio.invalid")
	if err != nil {
		t.Fatal(err)
	}
	return priv, line, fp
}

func signControllerMap(privs map[string]ed25519.PrivateKey) SignFunc {
	return func(eventHash string) (map[string]string, error) {
		out := make(map[string]string, len(privs))
		for fp, priv := range privs {
			sig, _, _, err := SignSSHSIGEd25519(priv, []byte(eventHash), NamespaceController)
			if err != nil {
				return nil, err
			}
			out[fp] = sig
		}
		return out, nil
	}
}

// TestControllersFullLifecycle tests bootstrap (with trust.json gate), KERI pre-rotation
// (valid + wrong-key rejection E_KEY_ROTATION_INVALID), clockless honored-set revocation
// (honored seal preserved ✓ vs non-honored seal downgraded), and endorse restoring ✓.
func TestControllersFullLifecycle(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	t.Setenv("SULA_BIO_DATA", filepath.Join(base, "host-data"))
	t.Setenv("SULA_BIO_CONFIG", filepath.Join(base, "host-config"))
	projDir := filepath.Join(base, "proj")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := svc.InitializeV3(ctx, ledgerDir, bio.ConfigV3{
		DisplayName:     "ctrl-test",
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: filepath.Join(base, "proj")},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	privA, pubA, fpA := makeTestKey(t)
	_, pubB, fpB := makeTestKey(t)
	privC, pubC, fpC := makeTestKey(t)
	_, pubWrong, fpWrong := makeTestKey(t)

	nextDigestBC, err := ComputeNextDigest([]string{fpB, fpC}, 1)
	if err != nil {
		t.Fatal(err)
	}
	nextDigestCOnly, err := ComputeNextDigest([]string{fpC}, 1)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Bootstrap WITHOUT local trust.json approval MUST fail closed with E_TRUST_UNAPPROVED.
	_, err = BootstrapControllers(ctx, h, cfg, BootstrapOptions{
		Keys:       []string{fpA},
		PubKeys:    map[string]string{fpA: pubA},
		Threshold:  1,
		NextDigest: nextDigestBC,
	})
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrTrustUnapproved {
		t.Fatalf("unapproved bootstrap expected E_TRUST_UNAPPROVED, got %v", err)
	}

	// 2. Bootstrap WITH local trust.json approval succeeds.
	if _, err := BootstrapControllers(ctx, h, cfg, BootstrapOptions{
		Keys:         []string{fpA},
		PubKeys:      map[string]string{fpA: pubA},
		Threshold:    1,
		NextDigest:   nextDigestBC,
		ApproveLocal: true,
	}); err != nil {
		t.Fatalf("approved bootstrap failed: %v", err)
	}
	st, err := EvaluateControllers(h, cfg)
	if err != nil || !st.Enabled || len(st.ActiveKeys) != 1 || st.ActiveKeys[0] != fpA {
		t.Fatalf("post-bootstrap state unexpected: %+v err=%v", st, err)
	}

	// 3. Rotate to wrong key set (violating next_digest) MUST fail with E_KEY_ROTATION_INVALID.
	_, err = RotateControllers(ctx, h, cfg, RotateOptions{
		NewKeys:       []string{fpWrong},
		NewPubKeys:    map[string]string{fpWrong: pubWrong},
		NewThreshold:  1,
		NewNextDigest: nextDigestCOnly,
		Sign:          signControllerMap(map[string]ed25519.PrivateKey{fpA: privA}),
	})
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrKeyRotationInvalid {
		t.Fatalf("wrong next_digest rotation expected E_KEY_ROTATION_INVALID, got %v", err)
	}

	// 4. Valid pre-rotation to {fpB, fpC} matching nextDigestBC succeeds.
	if _, err := RotateControllers(ctx, h, cfg, RotateOptions{
		NewKeys:       []string{fpB, fpC},
		NewPubKeys:    map[string]string{fpB: pubB, fpC: pubC},
		NewThreshold:  1,
		NewNextDigest: nextDigestCOnly,
		Sign:          signControllerMap(map[string]ed25519.PrivateKey{fpA: privA}),
	}); err != nil {
		t.Fatalf("valid rotation failed: %v", err)
	}

	// 5. Clockless revoke of fpB signed by remaining active controller fpC,
	//    honoring sealGood while NOT honoring sealBad.
	sealGood := "sha256:" + strings.Repeat("11", 32)
	sealBad := "sha256:" + strings.Repeat("22", 32)
	if _, err := RevokeController(ctx, h, cfg, RevokeOptions{
		Key:          fpB,
		HonoredSeals: []string{sealGood},
		ReasonClass:  "compromise",
		Sign:         signControllerMap(map[string]ed25519.PrivateKey{fpC: privC}),
	}); err != nil {
		t.Fatalf("revoke failed: %v", err)
	}
	st, err = EvaluateControllers(h, cfg)
	if err != nil {
		t.Fatalf("EvaluateControllers post-revoke: %v", err)
	}
	if got := VerifyRecordTrust(st, fpB, sealGood, true); got != "verified" {
		t.Fatalf("honored seal should remain verified, got %q", got)
	}
	if got := VerifyRecordTrust(st, fpB, sealBad, true); got != "downgraded" {
		t.Fatalf("non-honored seal should downgrade, got %q", got)
	}

	// 6. Active controller fpC endorses sealBad -> restores verified ✓!
	if _, err := EndorseRecord(ctx, h, cfg, EndorseOptions{
		TargetSeal: sealBad,
		Note:       "verified manually after audit",
		Sign:       signControllerMap(map[string]ed25519.PrivateKey{fpC: privC}),
	}); err != nil {
		t.Fatalf("endorse failed: %v", err)
	}
	st, err = EvaluateControllers(h, cfg)
	if err != nil {
		t.Fatalf("EvaluateControllers post-endorse: %v", err)
	}
	if got := VerifyRecordTrust(st, fpB, sealBad, true); got != "verified" {
		t.Fatalf("endorsed seal should be restored to verified, got %q", got)
	}
}

func TestWorkspaceTrustApproveListRevoke(t *testing.T) {
	tp := filepath.Join(t.TempDir(), "trust.json")
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	kinds := []string{KindAdapter, KindPeer, KindObserver, KindExtraDir, KindControllerBootstrap}
	for _, k := range kinds {
		raw := []byte("payload-for-" + k)
		item, err := ApproveTrustItem(tp, k, "item-"+k, raw, "test", now)
		if err != nil {
			t.Fatalf("ApproveTrustItem(%s): %v", k, err)
		}
		if !IsApproved(k, raw, tp) {
			t.Fatalf("IsApproved(%s) returned false", k)
		}
		if IsApproved(k, append(raw, '!'), tp) {
			t.Fatalf("modified payload for %s unexpectedly approved", k)
		}
		if _, err := VerifyTrustItem(k, raw, item.Digest); err != nil {
			t.Fatalf("VerifyTrustItem(%s): %v", k, err)
		}
	}
	list, err := ListTrustItems(tp)
	if err != nil || len(list) != len(kinds) {
		t.Fatalf("ListTrustItems len=%d want %d (err=%v)", len(list), len(kinds), err)
	}
	removed, err := RevokeTrustItem(tp, KindObserver, "item-observer")
	if err != nil || removed != 1 {
		t.Fatalf("RevokeTrustItem removed=%d err=%v", removed, err)
	}
	if IsApproved(KindObserver, []byte("payload-for-observer"), tp) {
		t.Fatal("revoked observer still approved")
	}
}
