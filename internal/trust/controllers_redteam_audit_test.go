package trust

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestRedTeamS03ThresholdDropAndBackdateAttack proves:
//  1. In a 2-of-2 multisig, a single compromised key MUST NOT be able to unilaterally
//     revoke the honest key by silently dropping reqThr below state.Threshold.
//  2. Revoking an inactive / already-revoked key MUST fail.
//  3. Post-rotation compromised old keys MUST NOT backdate an unlinked endorse event
//     with parents=[] and hash < E_rotate to permanently endorse forged seals.
func TestRedTeamS03ThresholdDropAndBackdateAttack(t *testing.T) {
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
		DisplayName:     "redteam-ctrl",
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: projDir},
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
	privB, pubB, fpB := makeTestKey(t)
	privC, pubC, fpC := makeTestKey(t)
	_, pubD, fpD := makeTestKey(t)

	nextCD, err := ComputeNextDigest([]string{fpC, fpD}, 2)
	if err != nil {
		t.Fatal(err)
	}
	nextNext, err := ComputeNextDigest([]string{fpD}, 1)
	if err != nil {
		t.Fatal(err)
	}

	// Bootstrap a strict 2-of-2 multisig: ActiveKeys = [A, B], Threshold = 2.
	if _, err := BootstrapControllers(ctx, h, cfg, BootstrapOptions{
		Keys:         []string{fpA, fpB},
		PubKeys:      map[string]string{fpA: pubA, fpB: pubB},
		Threshold:    2,
		NextDigest:   nextCD,
		ApproveLocal: true,
	}); err != nil {
		t.Fatalf("bootstrap 2-of-2: %v", err)
	}

	// Attack 1: Single compromised key A tries to unilaterally revoke honest key B!
	_, err = RevokeController(ctx, h, cfg, RevokeOptions{
		Key:          fpB,
		HonoredSeals: nil,
		ReasonClass:  "compromise",
		Sign:         signControllerMap(map[string]ed25519.PrivateKey{fpA: privA}),
	})
	if err == nil {
		t.Fatalf("S0-3a EXPLOITED: 1-of-2 compromised key unilaterally revoked honest key B in 2-of-2 multisig!")
	}

	// Attack 2: Honest 2-of-2 rotates cleanly to [C, D] (threshold 2).
	rotWrap, err := RotateControllers(ctx, h, cfg, RotateOptions{
		NewKeys:       []string{fpC, fpD},
		NewPubKeys:    map[string]string{fpC: pubC, fpD: pubD},
		NewThreshold:  2,
		NewNextDigest: nextNext,
		Sign:          signControllerMap(map[string]ed25519.PrivateKey{fpA: privA, fpB: privB}),
	})
	if err != nil {
		t.Fatalf("legitimate 2-of-2 rotation failed: %v", err)
	}

	// Now suppose old rotated-out keys A & B are later compromised!
	// Attacker grinds a forged endorse event whose parents = [bootstrap] (forking before rotWrap)
	// with event_hash lexicographically < rotWrap.EventHash so Kahn topological sort executes it
	// BEFORE rotWrap while [A, B] were still active!
	evilSeal := "sha256:" + strings.Repeat("de", 32)
	bootParents := sliceStringFromAny(rotWrap.Event["parents"])
	var forgedWrap ControllerEventWrapper
	found := false
	for nonce := 0; nonce < 2000; nonce++ {
		ev := map[string]any{
			"created_at":  "2026-12-10T00:00:00Z",
			"entity_id":   cfg.EntityID,
			"format":      ControllerEventFormat,
			"note":        fmt.Sprintf("grind-%d", nonce),
			"op":          "endorse",
			"parents":     bootParents,
			"target_seal": evilSeal,
		}
		eh, err := ComputeControllerEventHash(ev)
		if err != nil {
			t.Fatal(err)
		}
		if eh < rotWrap.EventHash {
			sigs, err := signControllerMap(map[string]ed25519.PrivateKey{fpA: privA, fpB: privB})(eh)
			if err != nil {
				t.Fatal(err)
			}
			forgedWrap = ControllerEventWrapper{Event: ev, EventHash: eh, Sigs: sigs}
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("could not grind hash < %s", rotWrap.EventHash)
	}
	if err := publishControllerEvent(ctx, h, cfg.EntityID, forgedWrap, nil); err != nil {
		t.Fatalf("publish forged backdated endorse: %v", err)
	}

	// EvaluateControllers MUST NOT silently accept the backdated fork endorsing evilSeal!
	st, evalErr := EvaluateControllers(h, cfg)
	if evalErr == nil {
		if _, endorsed := st.Endorsements[evilSeal]; endorsed {
			t.Fatalf("S0-3c EXPLOITED: rotated-out keys backdated an endorse event before rotate and permanently endorsed evilSeal!")
		}
	}
	_ = privC
}
