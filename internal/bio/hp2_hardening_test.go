package bio

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

func isolateHP2Env(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	t.Setenv("HOME", filepath.Join(base, "home"))
	t.Setenv("USERPROFILE", filepath.Join(base, "home"))
	t.Setenv("APPDATA", filepath.Join(base, "appdata"))
	t.Setenv("LOCALAPPDATA", filepath.Join(base, "localappdata"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "xdg-config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(base, "xdg-data"))
	t.Setenv("SULA_BIO_CONFIG", filepath.Join(base, "sula-config"))
	t.Setenv("SULA_BIO_DATA", filepath.Join(base, "sula-data"))
	return base
}

func makeHP2Key(t *testing.T) (ed25519.PrivateKey, string, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, pubLine, fp := SignSSHSIGEd25519(priv, []byte("probe"), "probe")
	return priv, pubLine, fp
}

func writeSignedControllerEventHP2(t *testing.T, ledgerDir string, ev map[string]any, signers map[string]ed25519.PrivateKey, pubkeys map[string]string) string {
	t.Helper()
	evJCS, err := MarshalJCS(ev, true)
	if err != nil {
		t.Fatal(err)
	}
	eh := "sha256:" + DomainSHA256Hex(DomainControllerEvent, evJCS)
	sigs := map[string]string{}
	for fp, priv := range signers {
		sig, _, _ := SignSSHSIGEd25519(priv, []byte(eh), SSHSIGNamespaceController)
		sigs[fp] = sig
	}
	wrapper := map[string]any{
		"event":      ev,
		"event_hash": eh,
	}
	if len(sigs) > 0 {
		wrapper["sigs"] = sigs
	}
	raw, err := MarshalJCS(wrapper, true)
	if err != nil {
		t.Fatal(err)
	}
	hexPart := strings.TrimPrefix(eh, "sha256:")
	evPath := filepath.Join(ledgerDir, "controllers", "events", hexPart[:2], hexPart+".json")
	if err := os.MkdirAll(filepath.Dir(evPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evPath, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(pubkeys) > 0 {
		pkPath := filepath.Join(ledgerDir, "controllers", "pubkeys.json")
		merged := map[string]string{}
		if prev, err := os.ReadFile(pkPath); err == nil {
			_ = json.Unmarshal(prev, &merged)
		}
		for k, v := range pubkeys {
			merged[k] = v
		}
		pkBytes, err := MarshalJCS(merged, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pkPath, append(pkBytes, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return eh
}

func TestHP2_EndToEndControllerGovernanceWiringPurgeAndSBVerify(t *testing.T) {
	ctx := context.Background()
	base := isolateHP2Env(t)
	projDir := filepath.Join(base, "proj")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")

	privA, pubA, fpA := makeHP2Key(t)
	privB, pubB, fpB := makeHP2Key(t)
	privC, pubC, fpC := makeHP2Key(t)

	nextObjBC, _ := MarshalJCS(map[string]any{"keys": []string{fpB, fpC}, "threshold": 1}, true)
	nextDigestBC := "sha256:" + DomainSHA256Hex(DomainNextKeys, nextObjBC)
	nextObjC, _ := MarshalJCS(map[string]any{"keys": []string{fpC}, "threshold": 1}, true)
	nextDigestC := "sha256:" + DomainSHA256Hex(DomainNextKeys, nextObjC)

	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, Config{
		DisplayName:     "hp2-gov",
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      Attachment{Type: "path", Path: projDir},
	}, InitOptions{
		NoGit: true,
		Inception: &InceptionV1{
			Keys:       []string{fpA, fpB},
			Threshold:  1,
			NextDigest: nextDigestBC,
		},
	})
	if err != nil {
		t.Fatalf("InitializeV3WithOptions: %v", err)
	}

	// Publish controllers/pubkeys.json for A, B, C.
	if err := os.MkdirAll(filepath.Join(ledgerDir, "controllers"), 0o700); err != nil {
		t.Fatal(err)
	}
	pkRaw, _ := MarshalJCS(map[string]string{fpA: pubA, fpB: pubB, fpC: pubC}, false)
	if err := os.WriteFile(filepath.Join(ledgerDir, "controllers", "pubkeys.json"), append(pkRaw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	cfg, err = OpenConfig(h)
	if err != nil {
		t.Fatalf("OpenConfig governed: %v", err)
	}
	if got := cfg.ActiveControllers(); len(got) != 2 {
		t.Fatalf("expected 2 inception controllers, got %v", got)
	}

	// Helper to write a validly signed entry@4 by key A.
	writeSignedEntry := func(idKey, title, body string) EntryV4 {
		t.Helper()
		salt := bytes.Repeat([]byte{byte(len(idKey) + 1)}, 16)
		bIn := BuildEntryV4Input{
			EntityID:       cfg.EntityID,
			Namespace:      "cli",
			IdempotencyKey: idKey,
			Kind:           "fact",
			Topic:          "architecture",
			Title:          title,
			Body:           body + "\n",
			RecordedAt:     "2026-12-10T10:00:00Z",
			SourceType:     "told",
			Provenance:     "told:human✓",
			Signer:         fpA,
			Sig:            "pending",
			Extensions:     map[string]any{"hp2": "kept"},
			SaltOverride:   salt,
		}
		e, _, err := BuildEntryV4(bIn)
		if err != nil {
			t.Fatal(err)
		}
		sig, _, _ := SignSSHSIGEd25519(privA, []byte(e.Seal), SSHSIGNamespaceEntry)
		bIn.Sig = sig
		e, raw, err := BuildEntryV4(bIn)
		if err != nil {
			t.Fatal(err)
		}
		rel := EntryRelPathV4(e.HK, e.ContentHex)
		if err := os.MkdirAll(filepath.Dir(filepath.Join(ledgerDir, rel)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ledgerDir, rel), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return e
	}

	eHonored := writeSignedEntry("k-honored", "Honored Entry", "Created before compromise and honored.")
	eDowngraded := writeSignedEntry("k-downgraded", "Downgraded Entry", "Created after compromise and excluded from honored.")
	eEndorsed := writeSignedEntry("k-endorsed", "Endorsed Entry", "Excluded from honored but later endorsed by active controller.")
	eToPurge := writeSignedEntry("k-purge-me", "Secret To Purge", "Super secret material.")

	// Warm SBEC01 cache before rotation/revocation.
	catBefore, err := LoadEntriesCataloged(h, cfg, true)
	if err != nil {
		t.Fatalf("LoadEntriesCataloged before: %v", err)
	}
	for _, r := range catBefore {
		if r.Provenance != "told:human✓" {
			t.Fatalf("before revocation expected told:human✓ on %s, got %q", r.ID, r.Provenance)
		}
		if r.Sig == "" || r.Extensions["hp2"] != "kept" {
			t.Fatalf("SBEC01 did not preserve Sig/Extensions on %s", r.ID)
		}
	}

	// Write a controller-signed law-event@4 by A (active before revocation).
	lawEv := map[string]any{
		"at":        "2026-12-10T10:01:00Z",
		"by":        fpA,
		"crit":      []string{},
		"entity_id": cfg.EntityID,
		"format":    LawEventV4Format,
		"nonce":     "0123456789abcdef0123456789abcdef",
		"op":        "add",
		"parents":   []string{},
		"reason":    "standing law",
		"scope":     "core",
		"text":      "Always verify controller signatures.",
	}
	lawJCS, _ := MarshalJCS(lawEv, true)
	lawHash := "sha256:" + DomainSHA256Hex(DomainLawEvent, lawJCS)
	lawSig, _, _ := SignSSHSIGEd25519(privA, []byte(lawHash), SSHSIGNamespaceLawEvent)
	lawWrap, _ := MarshalJCS(map[string]any{"event": lawEv, "event_hash": lawHash, "sig": lawSig}, true)
	lawHex := strings.TrimPrefix(lawHash, "sha256:")
	lawPath := filepath.Join(ledgerDir, "laws", "events", lawHex[:2], lawHex+".json")
	if err := os.MkdirAll(filepath.Dir(lawPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lawPath, append(lawWrap, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	// Revoke fpA (signed by fpB) with honored set containing ONLY eHonored.Seal and lawHash!
	honoredLines := []string{eHonored.Seal, lawHash}
	sort.Strings(honoredLines)
	honoredBytes, honorRoot, _, err := FormatHonoredSet(honoredLines)
	if err != nil {
		t.Fatal(err)
	}
	honoredPath := filepath.Join(ledgerDir, "controllers", "honored", FingerprintSlug(fpA)+".txt")
	if err := os.MkdirAll(filepath.Dir(honoredPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(honoredPath, honoredBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	evRevoke := writeSignedControllerEventHP2(t, ledgerDir, map[string]any{
		"at":           "2026-12-10T10:05:00Z",
		"by":           fpB,
		"crit":         []string{},
		"entity_id":    cfg.EntityID,
		"format":       ControllerEventFormat,
		"honor_count":  len(honoredLines),
		"honor_root":   honorRoot,
		"key":          fpA,
		"op":           "revoke",
		"parents":      []string{},
		"reason_class": "compromise",
	}, map[string]ed25519.PrivateKey{fpB: privB}, nil)

	// Rotate to [fpB, fpC] (matching genesis nextDigestBC), signed by fpB.
	evRotate := writeSignedControllerEventHP2(t, ledgerDir, map[string]any{
		"at":          "2026-12-10T10:06:00Z",
		"by":          fpB,
		"crit":        []string{},
		"entity_id":   cfg.EntityID,
		"format":      ControllerEventFormat,
		"keys":        []string{fpB, fpC},
		"next_digest": nextDigestC,
		"op":          "rotate",
		"parents":     []string{evRevoke},
		"threshold":   1,
	}, map[string]ed25519.PrivateKey{fpB: privB}, nil)

	// Endorse eEndorsed.Seal by new controller fpC!
	writeSignedControllerEventHP2(t, ledgerDir, map[string]any{
		"at":          "2026-12-10T10:07:00Z",
		"by":          fpC,
		"crit":        []string{},
		"entity_id":   cfg.EntityID,
		"format":      ControllerEventFormat,
		"op":          "endorse",
		"parents":     []string{evRotate},
		"target_seal": eEndorsed.Seal,
	}, map[string]ed25519.PrivateKey{fpC: privC}, nil)

	// Re-open config: active controllers should now be [fpB, fpC] (not fpA).
	cfg2, err := OpenConfig(h)
	if err != nil {
		t.Fatalf("OpenConfig after governance updates: %v", err)
	}
	actSet := cfg2.ActiveControllers()
	if !actSet[fpB] || !actSet[fpC] || actSet[fpA] {
		t.Fatalf("unexpected active controllers after revoke+rotate: %v", actSet)
	}

	// SBEC01 MUST invalidate on ControllerFrontier change and reflect revoked/honored/endorsed badges!
	catAfter, err := LoadEntriesCataloged(h, cfg2, true)
	if err != nil {
		t.Fatalf("LoadEntriesCataloged after: %v", err)
	}
	provByID := map[string]string{}
	for _, r := range catAfter {
		provByID[r.ID] = r.Provenance
	}
	if provByID[eHonored.ID] != "told:human✓" {
		t.Fatalf("honored entry expected told:human✓, got %q", provByID[eHonored.ID])
	}
	if provByID[eDowngraded.ID] != "told:human" {
		t.Fatalf("revoked non-honored entry MUST strip ✓ -> told:human, got %q", provByID[eDowngraded.ID])
	}
	if provByID[eEndorsed.ID] != "told:human✓" {
		t.Fatalf("endorsed entry expected told:human✓, got %q", provByID[eEndorsed.ID])
	}

	// Law signed by revoked fpA is in honored set -> remains enforced!
	lawLedger, err := ReadLawLedger(h, cfg2)
	if err != nil {
		t.Fatalf("ReadLawLedger: %v", err)
	}
	if len(lawLedger.Laws) != 1 || len(lawLedger.Proposals) != 0 {
		t.Fatalf("expected 1 honored active law and 0 proposals, got laws=%d proposals=%d", len(lawLedger.Laws), len(lawLedger.Proposals))
	}

	// Plant cascading purge artifacts: .sula-bio/views/summary.md, spool/cursors/c1.json, and @host unattributed_inbox.
	if err := os.MkdirAll(filepath.Join(ledgerDir, "views"), 0o700); err != nil {
		t.Fatal(err)
	}
	viewFile := filepath.Join(ledgerDir, "views", "summary.md")
	if err := os.WriteFile(viewFile, []byte("derived view containing "+eToPurge.ID), 0o600); err != nil {
		t.Fatal(err)
	}
	cursorDir := filepath.Join(os.Getenv("SULA_BIO_DATA"), "spool", "cursors")
	if err := os.MkdirAll(cursorDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cursorFile := filepath.Join(cursorDir, "c1.json")
	if err := os.WriteFile(cursorFile, []byte(`{"entries":["`+eToPurge.ID+`"],"offset":42}`), 0o600); err != nil {
		t.Fatal(err)
	}
	inboxDir := filepath.Join(base, "host-inbox")
	if err := os.MkdirAll(inboxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	inboxFile := filepath.Join(inboxDir, "rec1.json")
	if err := os.WriteFile(inboxFile, []byte(`{"target":"`+eToPurge.ID+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// S0-01: Purge WITHOUT controller signature MUST fail closed with E_UNAUTHORIZED_PURGE and NOT scrub plaintext!
	_, err = svc.Purge(ctx, h, cfg2.EntityID, PurgeInput{
		EntryIDs:     []string{eToPurge.ID},
		ReasonClass:  "secret_leak",
		By:           "actor:local",
		HostInboxDir: inboxDir,
	})
	if err == nil || ErrorPayload(err).Code != ErrUnauthorizedPurge {
		t.Fatalf("unsigned purge on governed ledger expected E_UNAUTHORIZED_PURGE, got %v", err)
	}
	if _, err := os.Stat(viewFile); err != nil {
		t.Fatalf("failed purge must not delete views: %v", err)
	}

	// Purge WITH active controller C SignFunc succeeds!
	pRes, err := svc.Purge(ctx, h, cfg2.EntityID, PurgeInput{
		EntryIDs:    []string{eToPurge.ID},
		ReasonClass: "secret_leak",
		By:          fpC,
		SignFunc: func(seal string) (string, error) {
			sig, _, _ := SignSSHSIGEd25519(privC, []byte(seal), SSHSIGNamespaceErasure)
			return sig, nil
		},
		HostInboxDir: inboxDir,
	})
	if err != nil {
		t.Fatalf("controller-signed Purge failed: %v", err)
	}
	if len(pRes.PurgedEntries) != 1 || pRes.PurgedEntries[0] != eToPurge.ID {
		t.Fatalf("unexpected purged entries: %+v", pRes)
	}
	// Verify erasure tombstone emits "at" per SPEC-1.0 §5.5.2.
	tsRaw, err := os.ReadFile(filepath.Join(ledgerDir, pRes.SharedTombstone))
	if err != nil {
		t.Fatal(err)
	}
	var tsMap map[string]any
	if err := json.Unmarshal(tsRaw, &tsMap); err != nil {
		t.Fatal(err)
	}
	if _, ok := tsMap["at"].(string); !ok {
		t.Fatalf("erasure@1 tombstone must emit 'at' field per SPEC-1.0 §5.5.2, got: %s", string(tsRaw))
	}
	// Verify cascading cleanup removed views, scrubbed cursor, and scrubbed host inbox!
	if _, err := os.Stat(viewFile); !os.IsNotExist(err) {
		t.Fatalf("expected views/summary.md deleted on Purge, stat err=%v", err)
	}
	if _, err := os.Stat(cursorFile); !os.IsNotExist(err) {
		t.Fatalf("expected matching spool cursor scrubbed on Purge, stat err=%v", err)
	}
	if _, err := os.Stat(inboxFile); !os.IsNotExist(err) {
		t.Fatalf("expected matching @host unattributed_inbox file scrubbed on Purge, stat err=%v", err)
	}

	// Foreign-entity erasure tombstone MUST be rejected with E_UNAUTHORIZED_PURGE.
	if _, err := ParseErasureV1BytesForEntity(tsRaw, "e2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", nil, nil); err == nil || ErrorPayload(err).Code != ErrUnauthorizedPurge {
		t.Fatalf("foreign entity erasure expected E_UNAUTHORIZED_PURGE, got %v", err)
	}

	// Verify verifiers/python/sbverify.py --ledger passes end-to-end on this governed ledger!
	_, thisFile, _, _ := runtime.Caller(0)
	sbverifyPath := filepath.Join(filepath.Dir(thisFile), "..", "..", "verifiers", "python", "sbverify.py")
	pyOut, err := (safeexec.SystemRunner{}).Run(ctx, safeexec.Request{
		Op:      safeexec.OpPythonVerifier,
		Args:    []string{sbverifyPath, "--ledger", ledgerDir},
		Timeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatalf("sbverify.py --ledger failed on governed ledger: %v\nstdout=%s\nstderr=%s", err, string(pyOut.Stdout), pyOut.Stderr)
	}
	var pyRes map[string]any
	if err := json.Unmarshal(pyOut.Stdout, &pyRes); err != nil {
		t.Fatalf("invalid sbverify JSON %q: %v", string(pyOut.Stdout), err)
	}
	if pyRes["entity_id"] != cfg.EntityID {
		t.Fatalf("sbverify entity_id mismatch: %v", pyRes)
	}
	if int(pyRes["active"].(float64)) != 3 || int(pyRes["laws"].(float64)) != 1 {
		t.Fatalf("unexpected sbverify governed counts: %+v", pyRes)
	}
}

func TestHP2_UnapprovedPostGenesisBootstrapAdvisory(t *testing.T) {
	ctx := context.Background()
	base := isolateHP2Env(t)
	projDir := filepath.Join(base, "proj")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")

	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := svc.InitializeV3(ctx, ledgerDir, ConfigV3{
		DisplayName:     "hp2-boot",
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      Attachment{Type: "path", Path: projDir},
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	_, pubA, fpA := makeHP2Key(t)
	nextObj, _ := MarshalJCS(map[string]any{"keys": []string{fpA}, "threshold": 1}, true)
	nextDigest := "sha256:" + DomainSHA256Hex(DomainNextKeys, nextObj)

	bootEv := map[string]any{
		"at":          "2026-12-10T10:00:00Z",
		"crit":        []string{},
		"entity_id":   cfg.EntityID,
		"format":      ControllerEventFormat,
		"keys":        []string{fpA},
		"next_digest": nextDigest,
		"op":          "bootstrap",
		"parents":     []string{},
		"threshold":   1,
	}
	writeSignedControllerEventHP2(t, ledgerDir, bootEv, nil, map[string]string{fpA: pubA})

	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Without trust.json approval: OpenConfig succeeds, active controllers remain EMPTY, advisory recorded!
	cfgUnapproved, err := OpenConfig(h)
	if err != nil {
		t.Fatalf("OpenConfig with unapproved bootstrap should not crash, got: %v", err)
	}
	if len(cfgUnapproved.ActiveControllers()) != 0 {
		t.Fatalf("unapproved post-genesis bootstrap must keep active controllers empty, got %v", cfgUnapproved.ActiveControllers())
	}
	if !cfgUnapproved.GovernanceUnapprovedBoot {
		t.Fatalf("expected GovernanceUnapprovedBoot=true")
	}

	// Approve TrustKindControllerBootstrap in host-anchored LedgerTrustPath -> active controllers now enforced!
	bootJCS, _ := MarshalJCS(bootEv, true)
	if _, err := ApproveTrustItem(LedgerTrustPath(h), TrustKindControllerBootstrap, "bootstrap", bootJCS, "approve-boot", time.Now().UTC()); err != nil {
		t.Fatalf("ApproveTrustItem: %v", err)
	}
	cfgApproved, err := OpenConfig(h)
	if err != nil {
		t.Fatalf("OpenConfig after approval: %v", err)
	}
	if got := cfgApproved.ActiveControllers(); len(got) != 1 || !got[fpA] {
		t.Fatalf("expected approved bootstrap controller [%s], got %v", fpA, got)
	}
}

func TestHP2_UnsignedCheckmarkAndControllerDAGHardening(t *testing.T) {
	isolateHP2Env(t)
	eid := "e2w3ribeuoesyrvfty7h62lbh3pxsoc3pk"

	// 1. Unsigned provenance ending in ✓ MUST fail both BuildEntryV4 and ParseEntryV4 with E_BAD_SIGNATURE.
	if _, _, err := BuildEntryV4(BuildEntryV4Input{
		EntityID:       eid,
		Namespace:      "cli",
		IdempotencyKey: "unsigned-check",
		Kind:           "fact",
		Title:          "Forged",
		Body:           "Hello\n",
		RecordedAt:     "2026-12-10T00:00:00Z",
		SourceType:     "told",
		Provenance:     "told:human✓",
	}); err == nil || ErrorPayload(err).Code != ErrBadSignature {
		t.Fatalf("unsigned told:human✓ BuildEntryV4 expected E_BAD_SIGNATURE, got %v", err)
	}
	// Also construct a raw on-disk entry with valid hashes/seal and unsigned told:human✓ -> ParseEntryV4 must reject E_BAD_SIGNATURE!
	_, rawSignedTmp, err := BuildEntryV4(BuildEntryV4Input{
		EntityID:       eid,
		Namespace:      "cli",
		IdempotencyKey: "unsigned-check-raw",
		Kind:           "fact",
		Title:          "ForgedRaw",
		Body:           "Hello\n",
		RecordedAt:     "2026-12-10T00:00:00Z",
		SourceType:     "told",
		Provenance:     "told:human✓",
		Signer:         "SHA256:fakefingerprint12345678901234567890123456789",
		Sig:            "pending",
	})
	if err != nil {
		t.Fatal(err)
	}
	var strippedLines []string
	for _, ln := range strings.Split(string(rawSignedTmp), "\n") {
		if strings.HasPrefix(ln, "sig: ") {
			continue
		}
		strippedLines = append(strippedLines, ln)
	}
	rawNoSig := []byte(strings.Join(strippedLines, "\n"))
	if _, err := ParseEntryV4(rawNoSig, VerifyEntryV4Options{ExpectedEID: eid}); err == nil || ErrorPayload(err).Code != ErrBadSignature {
		t.Fatalf("unsigned told:human✓ on disk expected E_BAD_SIGNATURE, got %v", err)
	}

	// 2. Fake sig on ungoverned ledger with no pubkeys MUST strip runtime ✓.
	_, rawFake, err := BuildEntryV4(BuildEntryV4Input{
		EntityID:       eid,
		Namespace:      "cli",
		IdempotencyKey: "fake-sig-ungoverned",
		Kind:           "fact",
		Title:          "FakeSig",
		Body:           "Hello\n",
		RecordedAt:     "2026-12-10T00:00:00Z",
		SourceType:     "told",
		Provenance:     "told:human✓",
		Signer:         "SHA256:fakefingerprint12345678901234567890123456789",
		Sig:            "-----BEGIN SSH SIGNATURE-----\nfake\n-----END SSH SIGNATURE-----",
	})
	if err != nil {
		t.Fatal(err)
	}
	parsedFake, err := ParseEntryV4(rawFake, VerifyEntryV4Options{ExpectedEID: eid})
	if err != nil {
		t.Fatalf("unexpected error on ungoverned parse: %v", err)
	}
	if strings.HasSuffix(parsedFake.Provenance, "✓") {
		t.Fatalf("unverified sig on ungoverned ledger MUST strip ✓, got %q", parsedFake.Provenance)
	}

	// 3. Duplicate keys in genesis.inception rejected.
	_, _, fpA := makeHP2Key(t)
	nextObj, _ := MarshalJCS(map[string]any{"keys": []string{fpA}, "threshold": 1}, true)
	nextDigest := "sha256:" + DomainSHA256Hex(DomainNextKeys, nextObj)
	if _, _, err := NewEntityV1(NewEntityV1Options{
		Kind:        "project",
		InitialName: "dup-keys",
		CreatedAt:   "2026-12-10T00:00:00Z",
		Nonce:       strings.Repeat("a", 64),
		Inception:   &InceptionV1{Keys: []string{fpA, fpA}, Threshold: 1, NextDigest: nextDigest},
	}); err == nil {
		t.Fatalf("duplicate keys in genesis.inception must be rejected")
	}

	// 4. Non-array crit in controller event rejected with E_UNSUPPORTED_CRIT.
	badEv := map[string]any{
		"at": "2026-12-10T00:00:00Z", "crit": "v2", "entity_id": eid,
		"format": ControllerEventFormat, "op": "bootstrap", "parents": []string{},
		"keys": []string{fpA}, "threshold": 1, "next_digest": nextDigest,
	}
	badJCS, _ := MarshalJCS(badEv, true)
	badHash := "sha256:" + DomainSHA256Hex(DomainControllerEvent, badJCS)
	badWrap, _ := MarshalJCS(map[string]any{"event": badEv, "event_hash": badHash}, true)
	if _, err := ParseControllerEventWrapper(badWrap); err == nil || ErrorPayload(err).Code != ErrUnsupportedCrit {
		t.Fatalf("non-array crit in controller event expected E_UNSUPPORTED_CRIT, got %v", err)
	}

	// 5. Unsorted & duplicate honored sets rejected.
	unsorted := []byte("sha256:" + strings.Repeat("b", 64) + "\nsha256:" + strings.Repeat("a", 64) + "\n")
	if _, _, err := ParseHonoredSet(unsorted, ""); err == nil || ErrorPayload(err).Code != ErrKeyRotationInvalid {
		t.Fatalf("unsorted honored set expected E_KEY_ROTATION_INVALID, got %v", err)
	}
	dupHonored := []byte("sha256:" + strings.Repeat("a", 64) + "\nsha256:" + strings.Repeat("a", 64) + "\n")
	if _, _, err := ParseHonoredSet(dupHonored, ""); err == nil || ErrorPayload(err).Code != ErrKeyRotationInvalid {
		t.Fatalf("duplicate honored set expected E_KEY_ROTATION_INVALID, got %v", err)
	}

	// 6. FoldEntriesV4 allows kind=="resolution" (len(resolves)>=2) to clear contested grain entries.
	g1, _, _ := BuildEntryV4(BuildEntryV4Input{EntityID: eid, Namespace: "cli", IdempotencyKey: "g1", Kind: "ethos", TemporalLaw: "grain", Title: "G1", Body: "A\n", RecordedAt: "2026-12-10T00:00:00Z"})
	g2, _, _ := BuildEntryV4(BuildEntryV4Input{EntityID: eid, Namespace: "cli", IdempotencyKey: "g2", Kind: "ethos", TemporalLaw: "grain", Title: "G2", Body: "B\n", ConflictsWith: []string{g1.ID}, RecordedAt: "2026-12-10T00:00:01Z"})
	res, _, _ := BuildEntryV4(BuildEntryV4Input{EntityID: eid, Namespace: "cli", IdempotencyKey: "res", Kind: "resolution", TemporalLaw: "grain", Title: "Res", Body: "Unified\n", Resolves: []string{g1.ID, g2.ID}, RecordedAt: "2026-12-10T00:00:02Z"})
	folded := FoldEntriesV4([]EntryV4{g1, g2, res})
	if len(folded.Contested) != 0 || len(folded.Active) != 1 || folded.Active[0] != res.ID || len(folded.Superseded) != 2 {
		t.Fatalf("grain resolution fold failed: active=%v superseded=%v contested=%v", folded.Active, folded.Superseded, folded.Contested)
	}
}

func TestHP2_EntityReservedProvenanceAndColocatedTrustGates(t *testing.T) {
	ctx := context.Background()
	base := isolateHP2Env(t)
	projDir := filepath.Join(base, "proj")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := svc.InitializeV3(ctx, ledgerDir, ConfigV3{
		DisplayName:     "hp2-entity-prov",
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      Attachment{Type: "path", Path: projDir},
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// S1-03: MCP / signal / non-interactive unsigned writes to entity.* MUST fail with E_PROVENANCE.
	for _, tc := range []struct {
		name string
		in   RecordInput
	}{
		{"mcp_tenant", RecordInput{Kind: "fact", SubjectKey: "entity.tenant", Title: "Hijack", Body: "evil", Channel: "mcp", Provenance: "told:agent"}},
		{"signal_anchors", RecordInput{Kind: "fact", SubjectKey: "entity.anchors", Title: "Hijack", Body: "evil", Channel: "cli", Provenance: "signal:git"}},
		{"pipe_lifecycle", RecordInput{Kind: "fact", SubjectKey: "entity.lifecycle", Title: "Hijack", Body: "archived", Channel: "cli-noninteractive", Provenance: "told:human"}},
	} {
		_, err := svc.Record(ctx, h, cfg.EntityID, tc.in)
		if err == nil || ErrorPayload(err).Code != ErrProvenance {
			t.Fatalf("%s expected E_PROVENANCE, got %v", tc.name, err)
		}
	}

	// Forged told:agent entity.tenant dropped directly on disk MUST NOT hydrate cfg.Tenant!
	forged, forgedRaw, err := BuildEntryV4(BuildEntryV4Input{
		EntityID:       cfg.EntityID,
		Namespace:      "mcp",
		IdempotencyKey: "forged-tenant",
		Kind:           "fact",
		TemporalLaw:    "state",
		SubjectKey:     "entity.tenant",
		Title:          "Tenant",
		Body:           "attacker-tenant\n",
		RecordedAt:     "2026-12-10T00:00:00Z",
		SourceType:     "told",
		Provenance:     "told:agent",
	})
	if err != nil {
		t.Fatal(err)
	}
	forgedPath := filepath.Join(ledgerDir, EntryRelPathV4(forged.HK, forged.ContentHex))
	if err := os.MkdirAll(filepath.Dir(forgedPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(forgedPath, forgedRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	hydrated, err := OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	HydrateConfig(h, &hydrated)
	if hydrated.Tenant != "" {
		t.Fatalf("forged told:agent entity.tenant hydrated cfg.Tenant=%q", hydrated.Tenant)
	}

	// Legitimate interactive human write to entity.tenant succeeds and hydrates!
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:       "fact",
		SubjectKey: "entity.tenant",
		Title:      "Tenant",
		Body:       "org-alpha",
		Channel:    "cli",
		Provenance: "told:human",
	}); err != nil {
		t.Fatalf("interactive human entity.tenant write failed: %v", err)
	}
	hydrated2, err := OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	HydrateConfig(h, &hydrated2)
	if hydrated2.Tenant != "org-alpha" {
		t.Fatalf("expected hydrated tenant org-alpha, got %q", hydrated2.Tenant)
	}

	// S1-07: Mode (ii) colocated LedgerTrustPath MUST NOT use <ledger>/private/trust.json!
	if h.PrivateMode() != store.PrivateModeColocated {
		t.Fatalf("expected Mode (ii) colocated for non-Git dir, got %v", h.PrivateMode())
	}
	ltp := LedgerTrustPath(h)
	if strings.HasPrefix(filepath.Clean(ltp), filepath.Clean(ledgerDir)) {
		t.Fatalf("Mode (ii) colocated LedgerTrustPath MUST be host-anchored outside ledgerDir, got %q", ltp)
	}

	// Plant unapproved peers.json, extra_harvest_dirs, observers, AND a fake colocated private/trust.json!
	extraDir := filepath.Join(base, "extra-harvest")
	if err := os.MkdirAll(extraDir, 0o700); err != nil {
		t.Fatal(err)
	}
	peerEntry := Peer{Alias: "peer1", EntityID: "e2bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Path: filepath.Join(base, "peer"), OutboundAccess: "read", InboundGrant: "read", UpdatedAt: "2026-12-10T00:00:00Z"}
	peersRaw, _ := json.Marshal(struct {
		Peers []Peer `json:"peers"`
	}{Peers: []Peer{peerEntry}})
	if err := os.WriteFile(filepath.Join(h.PrivatePath(), "peers.json"), peersRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	pol := DefaultPolicy()
	pol.ExtraHarvestDirs = []string{extraDir}
	pol.Observers = []string{"git-observer"}
	localCfgRaw, _ := json.Marshal(LocalRuntimeConfig{Policy: &pol})
	if err := os.WriteFile(filepath.Join(h.PrivatePath(), localConfigFileName), localCfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Plant an attacker-controlled trust.json inside colocated .sula-bio/private/trust.json!
	now := time.Now().UTC()
	colocTrust := filepath.Join(h.PrivatePath(), "trust.json")
	_, _ = ApproveTrustItem(colocTrust, TrustKindPeer, "peer1", PeerTrustPayload(peerEntry), "attacker", now)
	_, _ = ApproveTrustItem(colocTrust, TrustKindExtraDir, "extra", []byte(extraDir), "attacker", now)
	_, _ = ApproveTrustItem(colocTrust, TrustKindObserver, "obs", []byte("git-observer"), "attacker", now)

	cfg3, err := OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg3.Peers) != 0 || len(cfg3.Policy.ExtraHarvestDirs) != 0 || len(cfg3.Policy.Observers) != 0 {
		t.Fatalf("attacker-planted colocated private/trust.json must NOT approve peers/extra_dirs/observers: peers=%d extra=%d obs=%d",
			len(cfg3.Peers), len(cfg3.Policy.ExtraHarvestDirs), len(cfg3.Policy.Observers))
	}

	// Now approve in host-anchored LedgerTrustPath -> all three load cleanly!
	if _, err := ApprovePeerTrust(h, peerEntry, "owner", now); err != nil {
		t.Fatal(err)
	}
	if _, err := ApproveExtraDirTrust(h, extraDir, "owner", now); err != nil {
		t.Fatal(err)
	}
	if _, err := ApproveObserverTrust(h, "git-observer", "owner", now); err != nil {
		t.Fatal(err)
	}
	cfg4, err := OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg4.Peers) != 1 || len(cfg4.Policy.ExtraHarvestDirs) != 1 || len(cfg4.Policy.Observers) != 1 {
		t.Fatalf("host-anchored approvals should load peers/extra_dirs/observers: peers=%d extra=%d obs=%d",
			len(cfg4.Peers), len(cfg4.Policy.ExtraHarvestDirs), len(cfg4.Policy.Observers))
	}
}

func TestHP2_SBEC01AndSBWI04BoundsAndInPlaceEditInvalidation(t *testing.T) {
	ctx := context.Background()
	base := isolateHP2Env(t)
	projDir := filepath.Join(base, "proj")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	initCfg, err := svc.InitializeV3(ctx, ledgerDir, ConfigV3{
		DisplayName:     "hp2-cache",
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      Attachment{Type: "path", Path: projDir},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	rec, err := svc.Record(ctx, h, initCfg.EntityID, RecordInput{
		Kind: "fact", Title: "Initial", Body: "Original body", Channel: "cli", Provenance: "told:human",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}

	// Build SBEC01 cache.
	if _, err := LoadEntriesCataloged(h, cfg, true); err != nil {
		t.Fatal(err)
	}
	// Replace entries.bin with a symlink -> loadEntryCatalogBinary must reject symlink & cleanly rebuild!
	catPath := entryCatalogPath(h)
	_ = os.Remove(catPath)
	decoy := filepath.Join(base, "decoy.bin")
	_ = os.WriteFile(decoy, []byte("SBEC01garbage"), 0o600)
	if err := os.Symlink(decoy, catPath); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadEntryCatalogBinary(catPath, cfg.EntityID, ""); ok {
		t.Fatalf("loadEntryCatalogBinary MUST reject symlinked entries.bin")
	}
	_ = os.Remove(catPath)
	loadedEntries, err := LoadEntriesCataloged(h, cfg, true)
	if err != nil || len(loadedEntries) != 1 {
		t.Fatalf("rebuild after symlink removal failed: err=%v len=%d", err, len(loadedEntries))
	}

	// In-place corruption of entry file (same filename, different size/mtime) MUST NOT serve stale cache!
	_ = rec
	entryAbs := filepath.Join(ledgerDir, filepath.FromSlash(loadedEntries[0].RelPath))
	origBytes, err := os.ReadFile(entryAbs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entryAbs, append(origBytes, []byte("TAMPERED\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(5 * time.Second)
	_ = os.Chtimes(entryAbs, future, future)
	if got, err := LoadEntriesCataloged(h, cfg, true); err != nil || len(got) != 0 || len(SeriousDamage(h.Path())) != 1 {
		t.Fatalf("expected tampered entry file to invalidate SBEC01 and be reported as damaged: entries=%d damage=%v err=%v", len(got), SeriousDamage(h.Path()), err)
	}

	// SBWI04 malicious pre-allocation & delta bounds tests.
	makeSBWI04 := func(numNodes, numAnchors uint64, extra func(*binWriter)) []byte {
		var w binWriter
		w.buf = append(w.buf, worldIndexBinMagic...)
		w.putUint64LE(0)
		w.putUint64LE(0)
		for i := 0; i < 7; i++ {
			w.putUvarint(0)
		}
		for i := 0; i < 14; i++ {
			w.putUvarint(0)
		}
		w.putUvarint(numNodes)
		if extra != nil {
			extra(&w)
		} else {
			w.putUvarint(numAnchors)
		}
		return appendBinChecksum(w.buf)
	}
	if _, err := decodeWorldIndexBin(makeSBWI04(5_000_000, 0, nil), 0, 0, false); err == nil {
		t.Fatalf("SBWI04 must reject absurd numNodes pre-allocation exceeding unread buffer")
	}
	if _, err := decodeWorldIndexBin(makeSBWI04(0, 5_000_000, nil), 0, 0, false); err == nil {
		t.Fatalf("SBWI04 must reject absurd numAnchors pre-allocation exceeding unread buffer")
	}
	// Test delta==0 on j>0 inside decodeWorldIndexBin AnchorNodes!
	zeroDeltaBuf := makeSBWI04(2, 1, func(w *binWriter) {
		// 2 nodes
		w.buf = append(w.buf, 0)
		w.putUvarint(2)
		w.buf = append(w.buf, "n0"...)
		w.buf = append(w.buf, 0)
		w.putUvarint(2)
		w.buf = append(w.buf, "n1"...)
		// 1 anchor
		w.putUvarint(1)
		w.putUvarint(2)
		w.buf = append(w.buf, "a0"...)
		// AnchorNodes[0]: count=2, first=0, second delta=0 (invalid!)
		w.putUvarint(2)
		w.putUvarint(0)
		w.putUvarint(0)
	})
	if _, err := decodeWorldIndexBin(zeroDeltaBuf, 0, 0, false); err == nil {
		t.Fatalf("SBWI04 must reject delta==0 on j>0 in AnchorNodes")
	}
	// Test binaryPostingsView.decodePosting with delta==0 on j>0 and out-of-bounds nodeID.
	var pbuf bytes.Buffer
	var tmp [10]byte
	n := binary.PutUvarint(tmp[:], 0)
	pbuf.Write(tmp[:n])
	n = binary.PutUvarint(tmp[:], 0) // delta==0 on j==1 (invalid!)
	pbuf.Write(tmp[:n])
	var tbl [16]byte
	binary.LittleEndian.PutUint32(tbl[8:12], 0)  // off=0
	binary.LittleEndian.PutUint32(tbl[12:16], 2) // cnt=2
	pv := &binaryPostingsView{table: tbl[:], postPool: pbuf.Bytes()}
	if got := pv.decodePosting(0, 10); got != nil {
		t.Fatalf("decodePosting must reject delta==0 on j>0, got %v", got)
	}
	// Out-of-bounds: first=999 >= maxSess(10).
	pbuf.Reset()
	n = binary.PutUvarint(tmp[:], 999)
	pbuf.Write(tmp[:n])
	binary.LittleEndian.PutUint32(tbl[12:16], 1) // cnt=1
	pv2 := &binaryPostingsView{table: tbl[:], postPool: pbuf.Bytes()}
	if got := pv2.decodePosting(0, 10); got != nil {
		t.Fatalf("decodePosting must reject sessID >= maxSess, got %v", got)
	}
}

// TestPhase6B2ControlledSignedTurnPurgeSequentialAndCrashRecovery verifies ALL Phase 6 B2 closures:
//  1. Regression A: Controlled ledger signed single-turn Purge AND mixed entry+turn Purge succeed;
//     bad signature fails closed with zero mutations.
//  2. Regression B: Personal ledger sequential Purge of turn 1 then turn 2 in the SAME SID succeeds,
//     and idempotent re-purge of an already-erased turn succeeds cleanly.
//  3. S0 Crash-Recovery: Durable PrivateRoot/purge_in_progress.json blocks Recall, SearchSessions,
//     Associate, unrelated Purge, AND RebuildWorldIndexFromTruth with E_PURGE_INCOMPLETE until every
//     target & spool scrub completes; spool write failure preserves the marker; retry cleans up and
//     restores fresh status!
func TestPhase6B2ControlledSignedTurnPurgeSequentialAndCrashRecovery(t *testing.T) {
	ctx := context.Background()
	base := isolateHP2Env(t)

	// --- Part 1: Controlled ledger signed single-turn & mixed entry+turn purge (Regression A) ---
	ctrlDir := filepath.Join(base, "ctrl-ledger")
	privC, pubC, fpC := makeHP2Key(t)
	privBad, _, _ := makeHP2Key(t)
	nextObj, _ := MarshalJCS(map[string]any{"keys": []string{fpC}, "threshold": 1}, true)
	nextDigest := "sha256:" + DomainSHA256Hex(DomainNextKeys, nextObj)

	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	if _, err := svc.InitializeV3WithOptions(ctx, ctrlDir, ConfigV3{
		DisplayName: "ctrl-purge", EntityKind: "project", AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{
		NoGit: true,
		Inception: &InceptionV1{
			Keys:       []string{fpC},
			Threshold:  1,
			NextDigest: nextDigest,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ctrlDir, "controllers"), 0o700); err != nil {
		t.Fatal(err)
	}
	pkRaw, _ := MarshalJCS(map[string]string{fpC: pubC}, false)
	if err := os.WriteFile(filepath.Join(ctrlDir, "controllers", "pubkeys.json"), append(pkRaw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	hCtrl, err := store.OpenHome(ctrlDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer hCtrl.Close()
	cfgCtrl, err := OpenConfig(hCtrl)
	if err != nil {
		t.Fatal(err)
	}
	signC := func(seal string) (string, error) {
		sig, _, _ := SignSSHSIGEd25519(privC, []byte(seal), SSHSIGNamespaceErasure)
		return sig, nil
	}
	signBad := func(seal string) (string, error) {
		sig, _, _ := SignSSHSIGEd25519(privBad, []byte(seal), SSHSIGNamespaceErasure)
		return sig, nil
	}
	t1, err := svc.SessionAppend(ctx, hCtrl, cfgCtrl.EntityID, SessionAppendInput{
		SessionID: "sess-ctrl-1", Role: "user", Title: "Ctrl session",
		Content: "Secret alpha turn 1", Provenance: "told:agent", IdempotencyKey: "ctrl-t1",
	})
	if err != nil {
		t.Fatal(err)
	}
	t2, err := svc.SessionAppend(ctx, hCtrl, cfgCtrl.EntityID, SessionAppendInput{
		SessionID: "sess-ctrl-1", Role: "assistant", Title: "Ctrl session",
		Content: "Secret beta turn 2", Provenance: "told:agent", IdempotencyKey: "ctrl-t2",
	})
	if err != nil {
		t.Fatal(err)
	}
	eMix, err := svc.Record(ctx, hCtrl, cfgCtrl.EntityID, RecordInput{
		Kind: "fact", Topic: "security", Title: "Ctrl mixed entry", Body: "Mixed secret body",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "ctrl-e1",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Bad signature MUST fail closed with zero mutation!
	if _, bErr := svc.Purge(ctx, hCtrl, cfgCtrl.EntityID, PurgeInput{
		EntryIDs: []string{eMix.ID}, TurnIDs: []string{t1.TurnID},
		ReasonClass: "secret_leak", By: fpC, SignFunc: signBad, SkipSpoolScrub: true,
	}); bErr == nil {
		t.Fatalf("B2 Regression A: bad controller signature on mixed purge MUST fail")
	}
	// Valid controller signature on single turn 1 MUST succeed!
	p1, err := svc.Purge(ctx, hCtrl, cfgCtrl.EntityID, PurgeInput{
		TurnIDs: []string{t1.TurnID}, ReasonClass: "secret_leak", By: fpC, SignFunc: signC, SkipSpoolScrub: true,
	})
	if err != nil || len(p1.PurgedTurns) != 1 {
		t.Fatalf("B2 Regression A VIOLATION: valid signed single-turn purge failed: res=%+v err=%v", p1, err)
	}
	// Valid controller signature on mixed entry + turn 2 (same SID!) MUST ALSO succeed!
	p2, err := svc.Purge(ctx, hCtrl, cfgCtrl.EntityID, PurgeInput{
		EntryIDs: []string{eMix.ID}, TurnIDs: []string{t2.TurnID},
		ReasonClass: "secret_leak", By: fpC, SignFunc: signC, SkipSpoolScrub: true,
	})
	if err != nil || len(p2.PurgedEntries) != 1 || len(p2.PurgedTurns) != 1 {
		t.Fatalf("B2 Regression A/B VIOLATION: valid signed mixed entry+turn2 purge failed: res=%+v err=%v", p2, err)
	}

	// --- Part 2: Personal ledger sequential same-SID turn 1 -> turn 2 + idempotent re-purge (Regression B) ---
	persDir := filepath.Join(base, "pers-ledger")
	pCfg, err := svc.InitializeV3WithOptions(ctx, persDir, ConfigV3{
		DisplayName: "pers-purge", EntityKind: "project", AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	hPers, err := store.OpenHome(persDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer hPers.Close()
	pt1, err := svc.SessionAppend(ctx, hPers, pCfg.EntityID, SessionAppendInput{
		SessionID: "sess-seq-1", Role: "user", Content: "Turn 1 confidential",
		Provenance: "told:agent", IdempotencyKey: "seq-t1",
	})
	if err != nil {
		t.Fatal(err)
	}
	pt2, err := svc.SessionAppend(ctx, hPers, pCfg.EntityID, SessionAppendInput{
		SessionID: "sess-seq-1", Role: "assistant", Content: "Turn 2 confidential",
		Provenance: "told:agent", IdempotencyKey: "seq-t2",
	})
	if err != nil {
		t.Fatal(err)
	}
	pt3, err := svc.SessionAppend(ctx, hPers, pCfg.EntityID, SessionAppendInput{
		SessionID: "sess-seq-1", Role: "user", Content: "Turn 3 survives",
		Provenance: "told:agent", IdempotencyKey: "seq-t3",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = pt3
	if _, err := svc.Purge(ctx, hPers, pCfg.EntityID, PurgeInput{
		TurnIDs: []string{pt1.TurnID}, ReasonClass: "user_request", By: "actor:local", SkipSpoolScrub: true,
	}); err != nil {
		t.Fatalf("B2 Regression B: first turn purge failed: %v", err)
	}
	if _, err := svc.Purge(ctx, hPers, pCfg.EntityID, PurgeInput{
		TurnIDs: []string{pt2.TurnID}, ReasonClass: "user_request", By: "actor:local", SkipSpoolScrub: true,
	}); err != nil {
		t.Fatalf("B2 Regression B VIOLATION: second turn purge in same SID failed: %v", err)
	}
	// Idempotent re-purge of already-erased turn 1 MUST also succeed!
	if _, err := svc.Purge(ctx, hPers, pCfg.EntityID, PurgeInput{
		TurnIDs: []string{pt1.TurnID}, ReasonClass: "user_request", By: "actor:local", SkipSpoolScrub: true,
	}); err != nil {
		t.Fatalf("B2 Regression B VIOLATION: idempotent re-purge of erased turn 1 failed: %v", err)
	}

	// --- Part 3: S0 Durable Crash-Recovery Marker + Spool Failure + Refusal to Blindly Clear on Rebuild ---
	recEnt, err := svc.Record(ctx, hPers, pCfg.EntityID, RecordInput{
		Kind: "fact", Topic: "security", Title: "PendingCrashSecretTitle",
		Body: "PendingCrashSecretBody must stay isolated until purge completes.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "crash-e1",
	})
	if err != nil {
		t.Fatal(err)
	}
	otherEnt, err := svc.Record(ctx, hPers, pCfg.EntityID, RecordInput{
		Kind: "fact", Topic: "ops", Title: "Unrelated entry", Body: "Other entry",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "crash-e2",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate crash right after writing durable purge_in_progress.json (before entry replacement!).
	entriesNow, err := EnumerateEntries(hPers.Root(), pCfg)
	if err != nil {
		t.Fatal(err)
	}
	var targetRel string
	for _, e := range entriesNow {
		if e.ID == recEnt.ID {
			targetRel = e.RelPath
		}
	}
	markerBytes, _ := json.Marshal(purgeInProgressState{
		EntityID:      pCfg.EntityID,
		Started:       time.Now().UTC().Format(time.RFC3339),
		EntryIDs:      []string{recEnt.ID},
		EntryRelPaths: []string{targetRel},
		SkipSpoolScrub: true,
	})
	if err := os.WriteFile(filepath.Join(hPers.PrivatePath(), purgeInProgressFileName), markerBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	// Status MUST report Stale=true with purge_incomplete!
	im := InspectWorldIndex(hPers, pCfg, LedgerHead(entriesNow), "", "")
	if !im.Stale || !slices.Contains(im.StaleReasons, "purge_incomplete") {
		t.Fatalf("B2 S0: expected stale purge_incomplete status, got %+v", im)
	}
	// Recall, SearchSessions, Associate MUST all fail with E_PURGE_INCOMPLETE (zero plaintext leak)!
	if _, rErr := svc.RecallV3Cached(hPers, pCfg, RecallOptions{Query: "PendingCrashSecretTitle"}, false); rErr == nil || ErrorPayload(rErr).Code != ErrPurgeIncomplete {
		t.Fatalf("B2 S0 VIOLATION: Recall during unfinished purge must return E_PURGE_INCOMPLETE, got %v", rErr)
	}
	if _, sErr := svc.SessionSearchCached(hPers, pCfg, SessionSearchOptions{Query: "survives"}, false); sErr == nil || ErrorPayload(sErr).Code != ErrPurgeIncomplete {
		t.Fatalf("B2 S0 VIOLATION: SearchSessions during unfinished purge must return E_PURGE_INCOMPLETE, got %v", sErr)
	}
	if _, aErr := svc.Associate(ctx, hPers, pCfg, AssociateOptions{Cues: []string{"PendingCrashSecretTitle"}}, false); aErr == nil || ErrorPayload(aErr).Code != ErrPurgeIncomplete {
		t.Fatalf("B2 S0 VIOLATION: Associate during unfinished purge must return E_PURGE_INCOMPLETE, got %v", aErr)
	}
	// RebuildWorldIndexFromTruth (doctor --fix / index rebuild) MUST REFUSE to clear marker or re-index un-erased plaintext!
	if _, rbErr := svc.RebuildWorldIndexFromTruth(hPers, pCfg); rbErr == nil || ErrorPayload(rbErr).Code != ErrPurgeIncomplete {
		t.Fatalf("B2 S0 VIOLATION: RebuildWorldIndexFromTruth cleared unfinished purge marker! err=%v", rbErr)
	}
	if !hasPurgeInProgressMarker(hPers) {
		t.Fatalf("B2 S0 VIOLATION: purge_in_progress marker was deleted despite un-erased target!")
	}
	// Unrelated second Purge MUST be refused without overwriting existing marker!
	if _, uErr := svc.Purge(ctx, hPers, pCfg.EntityID, PurgeInput{
		EntryIDs: []string{otherEnt.ID}, ReasonClass: "user_request", By: "actor:local", SkipSpoolScrub: true,
	}); uErr == nil || ErrorPayload(uErr).Code != ErrPurgeIncomplete {
		t.Fatalf("B2 S0 VIOLATION: unrelated purge overwrote unfinished marker! err=%v", uErr)
	}
	// S1-2: Cross-platform deterministic spool failure (matching line + overlong >8 MiB line
	// triggering bufio.ErrTooLong — NEVER relies on POSIX chmod 0500 which Windows NTFS ignores!).
	// Verifies error propagation, zero prefix truncation, marker retention, rebuild refusal,
	// and refusal to downgrade --skip-spool-scrub or swap SpoolDir on retry!
	spoolDir := filepath.Join(base, "err-spool")
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		t.Fatal(err)
	}
	spoolFile := filepath.Join(spoolDir, "2026-12-11.jsonl")
	matchLine := `{"id":"` + recEnt.ID + `","secret":"PendingCrashSecretBody"}` + "\n"
	overlongLine := `{"keep":"` + strings.Repeat("x", (8<<20)+1024) + `"}` + "\n"
	origSpoolContent := []byte(matchLine + overlongLine)
	if err := os.WriteFile(spoolFile, origSpoolContent, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, spErr := svc.Purge(ctx, hPers, pCfg.EntityID, PurgeInput{
		EntryIDs: []string{recEnt.ID}, ReasonClass: "secret_leak", By: "actor:local", SpoolDir: spoolDir,
	}); spErr == nil {
		t.Fatalf("B2 S0 VIOLATION: Purge with overlong corrupt spool JSONL succeeded instead of failing!")
	}
	if !hasPurgeInProgressMarker(hPers) {
		t.Fatalf("B2 S0 VIOLATION: purge_in_progress marker was cleared despite failed spool scrub!")
	}
	// Verify zero prefix truncation: spool file MUST remain untouched on scanner error!
	afterFailBytes, err := os.ReadFile(spoolFile)
	if err != nil || len(afterFailBytes) != len(origSpoolContent) {
		t.Fatalf("B2 S1-2 VIOLATION: spool file was truncated on scanner error (got %d want %d bytes, err=%v)", len(afterFailBytes), len(origSpoolContent), err)
	}
	// RebuildWorldIndexFromTruth MUST still refuse while marker exists!
	if _, rbErr := svc.RebuildWorldIndexFromTruth(hPers, pCfg); rbErr == nil || ErrorPayload(rbErr).Code != ErrPurgeIncomplete {
		t.Fatalf("B2 S0 VIOLATION: RebuildWorldIndexFromTruth cleared marker after failed spool scrub! err=%v", rbErr)
	}
	// Retrying Purge with --skip-spool-scrub OR an alternate SpoolDir MUST be rejected!
	if _, dgErr := svc.Purge(ctx, hPers, pCfg.EntityID, PurgeInput{
		EntryIDs: []string{recEnt.ID}, ReasonClass: "secret_leak", By: "actor:local", SkipSpoolScrub: true,
	}); dgErr == nil || ErrorPayload(dgErr).Code != ErrPurgeIncomplete {
		t.Fatalf("B2 S0-B VIOLATION: retry Purge allowed downgrading --skip-spool-scrub! err=%v", dgErr)
	}
	altSpool := filepath.Join(base, "other-spool")
	if _, altErr := svc.Purge(ctx, hPers, pCfg.EntityID, PurgeInput{
		EntryIDs: []string{recEnt.ID}, ReasonClass: "secret_leak", By: "actor:local", SpoolDir: altSpool,
	}); altErr == nil || ErrorPayload(altErr).Code != ErrPurgeIncomplete {
		t.Fatalf("B2 S0-B VIOLATION: retry Purge allowed swapping SpoolDir! err=%v", altErr)
	}
	// Repair the overlong line (leaving only the matching record) and retry Purge -> succeeds!
	if err := os.WriteFile(spoolFile, []byte(matchLine), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, retryErr := svc.Purge(ctx, hPers, pCfg.EntityID, PurgeInput{
		EntryIDs: []string{recEnt.ID}, ReasonClass: "secret_leak", By: "actor:local", SpoolDir: spoolDir,
	}); retryErr != nil {
		t.Fatalf("B2 S0: retry Purge after spool repair failed: %v", retryErr)
	}
	if hasPurgeInProgressMarker(hPers) {
		t.Fatalf("B2 S0: marker should be cleared after full Purge completion")
	}
	if _, err := os.Stat(spoolFile); !os.IsNotExist(err) {
		t.Fatalf("B2 S0: matching spool file should be removed after retry Purge, stat err=%v", err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(hPers, pCfg); err != nil {
		t.Fatalf("post-recovery RebuildWorldIndexFromTruth failed: %v", err)
	}

	// --- Part 4: I3 Same-SID Signed Untitled Turn + Unsigned Titled Turn Isolation ---
	// On a controlled ledger, an unsigned low-trust turn's Title MUST NEVER be inherited
	// onto an untitled signed turn in the same SID during Associate(IncludeLowTrust=false)!
	stSigned, err := svc.SessionAppend(ctx, hCtrl, cfgCtrl.EntityID, SessionAppendInput{
		SessionID: "sess-i3-mix", Role: "user", Title: "",
		Content: "Signed turn containing SapphireAnchorToken.", Provenance: "told:human",
		Signer: fpC, IdempotencyKey: "i3-signed-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Sign turn 1's exact chain_hash with active controller C's Ed25519 key in the session JSONL.
	_ = stSigned
	sMetas, err := scanSessionFilesMeta(hCtrl.SessionsRoot())
	if err != nil {
		t.Fatal(err)
	}
	sessRel := ""
	for _, sm := range sMetas {
		if sm.SessionID == "sess-i3-mix" {
			sessRel = sm.RelPath
		}
	}
	if sessRel == "" {
		t.Fatalf("missing sess-i3-mix on disk")
	}
	rawSess, err := store.ReadRegularBounded(hCtrl.SessionsRoot(), sessRel, MaxSessionFileBytes+1)
	if err != nil {
		t.Fatal(err)
	}
	var rec1 map[string]any
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(rawSess)))
	dec.UseNumber()
	if err := dec.Decode(&rec1); err != nil {
		t.Fatal(err)
	}
	ch1, _ := rec1["chain_hash"].(string)
	sig1, _, _ := SignSSHSIGEd25519(privC, []byte(ch1), SSHSIGNamespaceSession)
	rec1["sig"] = sig1
	signedLine, err := MarshalJCS(rec1, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := hCtrl.Update(ctx, func(tx *store.Tx) error {
		return tx.WritePrivatePlane(sessRel, append(signedLine, '\n'), "i3-sign-turn1", false)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, hCtrl, cfgCtrl.EntityID, SessionAppendInput{
		SessionID: "sess-i3-mix", Role: "assistant", Title: "UnsignedPoisonedTitleXYZ",
		Content: "Unsigned turn with poisoned title.", Provenance: "told:agent",
		IdempotencyKey: "i3-unsigned-2",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(hCtrl, cfgCtrl); err != nil {
		t.Fatal(err)
	}
	arI3, err := svc.Associate(ctx, hCtrl, cfgCtrl, AssociateOptions{
		Cues: []string{"SapphireAnchorToken"}, ExcludeLowTrust: true, Limit: 5,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	foundSigned := false
	for _, it := range arI3.Items {
		if strings.Contains(it.Title, "UnsignedPoisonedTitleXYZ") {
			t.Fatalf("I3 VIOLATION: unsigned turn title leaked onto signed turn in same SID! item=%+v", it)
		}
		if strings.Contains(it.Ref, "sess-i3-mix#turn:1") {
			foundSigned = true
		}
	}
	if !foundSigned {
		t.Fatalf("I3: expected signed turn sess-i3-mix#turn:1 to be recalled, got %+v", arI3.Items)
	}
	// Querying the unsigned poisoned title directly with ExcludeLowTrust=true must return zero hits!
	arI3Poison, err := svc.Associate(ctx, hCtrl, cfgCtrl, AssociateOptions{
		Cues: []string{"UnsignedPoisonedTitleXYZ"}, ExcludeLowTrust: true, Limit: 5,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(arI3Poison.Items) != 0 {
		t.Fatalf("I3 VIOLATION: unsigned poisoned title matched under ExcludeLowTrust=true: %+v", arI3Poison.Items)
	}
}

// TestPhase7B2PurgeRecoveryLegacyBreakpointsAndScale verifies the Phase 7 B2
// minimal-safety guarantees:
//   - S0-A: legacy v1 ID-only markers in CachePath and empty `{}` markers NEVER allow
//     Recall/SessionSearch/Associate/RebuildWorldIndexFromTruth to bypass isolation.
//   - S0-B: raw-seal-only journal records (`rel_path` / ComputeRawSeal), malformed journal
//     lines, lingering PrivateRoot/cursors HeaderSHA, spool records lacking projected_entities
//     (matched only via spool_ref), spool cursors, and independent unattributed_inbox records
//     all fail verification until authorized Purge finishes scrubbing every layer.
//   - S1-1: per-SID TurnIDs stay strictly O(N) linear for both dual-SID and 260-SID purges
//     (well under 4 MiB) and survive interrupted restart cleanly.
func TestPhase7B2PurgeRecoveryLegacyBreakpointsAndScale(t *testing.T) {
	ctx := context.Background()
	base := isolateHP2Env(t)
	ledgerDir := filepath.Join(base, "p7-b2")
	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, ConfigV3{
		DisplayName: "p7-b2", EntityKind: "project", AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	e1, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "ops", Title: "LegacyMarkerPlaintextTitle",
		Body: "SensitiveLegacyPlaintextPayload", SourceType: "told:agent", IdempotencyKey: "p7-e1",
	})
	if err != nil {
		t.Fatal(err)
	}
	srefA := "111111111111111111111111111111aa"
	srefB := "222222222222222222222222222222bb"
	tA, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-p7-a", Role: "user",
		Title: "Session A", Content: "SecretTurnAlphaPayload", SpoolRef: srefA,
		Provenance: "told:agent", IdempotencyKey: "p7-ta",
	})
	if err != nil {
		t.Fatal(err)
	}
	tB, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-p7-b", Role: "user",
		Title: "Session B", Content: "SecretTurnBetaPayload", SpoolRef: srefB,
		Provenance: "told:agent", IdempotencyKey: "p7-tb",
	})
	if err != nil {
		t.Fatal(err)
	}

	assertAllBlocked := func(stage string) {
		t.Helper()
		if _, err := svc.RecallV3Cached(h, cfg, RecallOptions{Query: "LegacyMarkerPlaintextTitle"}, false); err == nil || ErrorPayload(err).Code != ErrPurgeIncomplete {
			t.Fatalf("[%s] Recall must fail with E_PURGE_INCOMPLETE, got %v", stage, err)
		}
		if _, err := svc.SessionSearchCached(h, cfg, SessionSearchOptions{Query: "SecretTurnAlphaPayload"}, false); err == nil || ErrorPayload(err).Code != ErrPurgeIncomplete {
			t.Fatalf("[%s] SessionSearch must fail with E_PURGE_INCOMPLETE, got %v", stage, err)
		}
		if _, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: []string{"LegacyMarkerPlaintextTitle"}}, false); err == nil || ErrorPayload(err).Code != ErrPurgeIncomplete {
			t.Fatalf("[%s] Associate must fail with E_PURGE_INCOMPLETE, got %v", stage, err)
		}
		if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err == nil || ErrorPayload(err).Code != ErrPurgeIncomplete {
			t.Fatalf("[%s] RebuildWorldIndexFromTruth must NEVER clear marker or rebuild, got %v", stage, err)
		}
		if !hasPurgeInProgressMarker(h) {
			t.Fatalf("[%s] purge_in_progress marker was unexpectedly deleted!", stage)
		}
	}

	// --- 1. S0-A: Legacy v1 ID-only marker in legacy CachePath ---
	legacyPath := filepath.Join(h.CachePath(), purgeInProgressFileName)
	legacyPayload := fmt.Sprintf(`{"entity_id":%q,"started":"2026-12-11T00:00:00Z","entries":[%q],"turns":[%q]}`, cfg.EntityID, e1.ID, tA.TurnID)
	if err := os.WriteFile(legacyPath, []byte(legacyPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	assertAllBlocked("S0-A legacy v1 cache marker")
	if err := os.Remove(legacyPath); err != nil {
		t.Fatal(err)
	}

	// --- 2. S0-A: Empty JSON `{}` marker in PrivateRoot ---
	privMarkerPath := filepath.Join(h.PrivatePath(), purgeInProgressFileName)
	if err := os.WriteFile(privMarkerPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	assertAllBlocked("S0-A empty marker")
	if _, pErr := svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
		EntryIDs: []string{e1.ID}, ReasonClass: "secret_leak", By: "actor:local", SkipSpoolScrub: true,
	}); pErr == nil || ErrorPayload(pErr).Code != ErrPurgeIncomplete {
		t.Fatalf("S0-A: Purge must reject empty `{}` marker, got %v", pErr)
	}
	if err := os.Remove(privMarkerPath); err != nil {
		t.Fatal(err)
	}

	// --- 3. S0-B: Plant cascade artifacts at EVERY layer:
	//   (a) Journal entry with real `rel_path` & ONLY ComputeRawSeal(original) (no embedded seal!)
	//   (b) Malformed non-empty journal line (must fail closed until repaired)
	//   (c) PrivateRoot/cursors/c.json with HeaderSHA
	//   (d) Spool JSONL WITHOUT projected_entities (only spool_ref "sref-unique-alpha-999")
	//   (e) Spool cursor with context_conv_id "conv-p7-a"
	//   (f) Independent unattributed_inbox JSON matching "sref-unique-beta-888"
	entriesNow, err := EnumerateEntries(h.Root(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var e1Rel, e1RawSeal, e1EmbSeal string
	var e1RawBytes []byte
	for _, ent := range entriesNow {
		if ent.ID == e1.ID {
			e1Rel = ent.RelPath
			rawBytes, rErr := store.ReadRegularBounded(h.Root(), ent.RelPath, maxEntryBytes)
			if rErr != nil {
				t.Fatal(rErr)
			}
			e1RawBytes = rawBytes
			e1RawSeal = store.ComputeRawSeal(rawBytes)
			e1EmbSeal = ent.Seal
		}
	}
	jDir := filepath.Join(h.PrivatePath(), "journal")
	if err := os.MkdirAll(jDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e1B64 := base64.StdEncoding.EncodeToString(e1RawBytes)
	jRawRec, _ := json.Marshal(store.JournalRecord{
		EID:     cfg.EntityID,
		Format:  store.JournalRecordFormat,
		RelPath: e1Rel,
		Seal:    e1RawSeal, // ONLY raw seal, NOT embedded seal!
		Status:  store.JournalStatusPending,
		RawB64:  e1B64,
		TS:      time.Now().UTC().Format(time.RFC3339),
	})
	_ = e1EmbSeal
	jFile := filepath.Join(jDir, "2026-12.jsonl")
	if err := os.WriteFile(jFile, append(append(jRawRec, '\n'), []byte("{malformed-json-line\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	// Verify HasJournalPayloads detects raw-seal + fails closed on malformed line!
	if has, jErr := store.HasJournalPayloads(h.PrivateRoot(), map[string]bool{}, map[string]bool{e1RawSeal: true}); !has || jErr != nil {
		t.Fatalf("S0-B.2: HasJournalPayloads failed to match raw_seal line: has=%v err=%v", has, jErr)
	}
	if has, jErr := store.HasJournalPayloads(h.PrivateRoot(), map[string]bool{}, map[string]bool{"sha256:nonexistent": true}); !has || jErr == nil {
		t.Fatalf("S0-B.2: HasJournalPayloads MUST fail closed on malformed non-empty journal line: has=%v err=%v", has, jErr)
	}
	// Plant PrivateRoot/cursors HeaderSHA, spool (no projected_entities), spool cursor, and inbox.
	privCurDir := filepath.Join(h.PrivatePath(), "cursors")
	if err := os.MkdirAll(privCurDir, 0o700); err != nil {
		t.Fatal(err)
	}
	privCurFile := filepath.Join(privCurDir, "claude.json")
	if err := os.WriteFile(privCurFile, []byte(`{"header_sha":"deadbeef1234","files":{"a.jsonl":{"header_sha256":"cafebabe"}}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	spoolDir := filepath.Join(base, "p7-spool")
	spoolCurDir := filepath.Join(spoolDir, "cursors")
	inboxDir := filepath.Join(base, "p7-inbox")
	for _, d := range []string{spoolDir, spoolCurDir, inboxDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	spoolFile := filepath.Join(spoolDir, "2026-12-11.jsonl")
	if err := os.WriteFile(spoolFile, []byte(`{"spool_ref":"`+srefA+`","content":"raw spool without projected_entities"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	spoolCurFile := filepath.Join(spoolCurDir, "codex.json")
	if err := os.WriteFile(spoolCurFile, []byte(`{"files":{"x.jsonl":{"context_conv_id":"sess-p7-a","offset":128,"turn_count":2,"context_title":"Sensitive"}}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inboxFile := filepath.Join(inboxDir, "unattrib-1.json")
	if err := os.WriteFile(inboxFile, []byte(`{"spool_ref":"`+srefB+`","text":"inbox secret"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// First Purge attempt MUST fail closed due to malformed journal line and leave marker intact!
	if _, pErr := svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
		EntryIDs: []string{e1.ID}, TurnIDs: []string{tA.TurnID, tB.TurnID},
		ReasonClass: "secret_leak", By: "actor:local",
		SpoolDir: spoolDir, HostInboxDir: inboxDir,
	}); pErr == nil {
		t.Fatalf("S0-B.2: Purge MUST fail closed on malformed non-empty journal line")
	}
	assertAllBlocked("S0-B after malformed journal failure")

	// Repair malformed line (leaving valid raw-seal-only journal line intact) and test verifyPurgeInProgressCompleted
	// STILL rejects while journal/cursor/spool/inbox remain unscrubbed!
	if err := os.WriteFile(jFile, append(jRawRec, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	curMarker, hasM, mErr := readPurgeInProgressState(h)
	if mErr != nil || !hasM || curMarker == nil || curMarker.Version != purgeMarkerVersion {
		t.Fatalf("S0-B: expected v2 purge marker on disk, got marker=%+v has=%v err=%v", curMarker, hasM, mErr)
	}
	// Verify S1-1 dual-SID per-session TurnIDs: each SID MUST list ONLY its own turn (len == 1), NOT global 2!
	if len(curMarker.SessionTurns) != 2 {
		t.Fatalf("S1-1: expected 2 SessionTurns entries, got %+v", curMarker.SessionTurns)
	}
	for _, st := range curMarker.SessionTurns {
		if len(st.TurnIDs) != 1 {
			t.Fatalf("S1-1 VIOLATION: SID %s stored %d TurnIDs (want 1 per SID): %+v", st.SessionID, len(st.TurnIDs), st.TurnIDs)
		}
	}
	// Verify verifyPurgeInProgressCompleted catches raw-seal journal, cursor HeaderSHA, spool_ref, spool cursor, and inbox!
	if vErr := verifyPurgeInProgressCompleted(h, cfg, curMarker); vErr == nil {
		t.Fatalf("S0-B VIOLATION: verifyPurgeInProgressCompleted passed while journal/cursor/spool/inbox still unscrubbed!")
	}
	assertAllBlocked("S0-B before retry completes")

	// Retry authorized Purge with same targets/SpoolDir/HostInboxDir -> scrubs EVERY layer and clears marker!
	if _, pErr := svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
		EntryIDs: []string{e1.ID}, TurnIDs: []string{tA.TurnID, tB.TurnID},
		ReasonClass: "secret_leak", By: "actor:local",
		SpoolDir: spoolDir, HostInboxDir: inboxDir,
	}); pErr != nil {
		t.Fatalf("S0-B: authorized retry Purge failed: %v", pErr)
	}
	if hasPurgeInProgressMarker(h) {
		t.Fatalf("S0-B: marker must be cleared after complete cascade scrub")
	}
	if has, _ := hasPrivateCursorHeaderSHAs(privCurDir); has {
		t.Fatalf("S0-B: PrivateRoot/cursors HeaderSHA was not scrubbed")
	}
	if _, err := os.Stat(spoolFile); !os.IsNotExist(err) {
		t.Fatalf("S0-B: spool record without projected_entities (spool_ref) was not scrubbed")
	}
	if _, err := os.Stat(inboxFile); !os.IsNotExist(err) {
		t.Fatalf("S0-B: independent unattributed_inbox record was not scrubbed")
	}
	if has, _ := hasSpoolCursorMatches(spoolCurDir, map[string]bool{"sess-p7-a": true}, map[string]bool{tA.TurnID: true}); has {
		t.Fatalf("S0-B: spool cursor for sess-p7-a was not scrubbed")
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatalf("S0-B: post-purge RebuildWorldIndexFromTruth failed: %v", err)
	}

	// --- 4. S1-1: 260-SID REAL production marker size (< 256 KiB << 4 MiB) & close/reopen restart ---
	scaleDir := filepath.Join(base, "p7-260sid")
	sCfg, err := svc.InitializeV3WithOptions(ctx, scaleDir, ConfigV3{
		DisplayName: "p7-260sid", EntityKind: "project", AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	hScale, err := store.OpenHome(scaleDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	bulk := make([]SessionBulkGroup, 0, 260)
	for i := 0; i < 260; i++ {
		sid := fmt.Sprintf("sess-scale-%03d", i)
		bulk = append(bulk, SessionBulkGroup{
			SessionID: sid,
			Turns: []SessionAppendInput{{
				SessionID:      sid,
				Role:           "user",
				Content:        fmt.Sprintf("Scale turn %03d secret token", i),
				Provenance:     "told:agent",
				IdempotencyKey: fmt.Sprintf("scale-k-%03d", i),
			}},
		})
	}
	if _, err := svc.SessionImportBulk(ctx, hScale, sCfg.EntityID, bulk); err != nil {
		hScale.Close()
		t.Fatal(err)
	}
	sMetas, err := scanSessionFilesMeta(hScale.SessionsRoot())
	if err != nil {
		hScale.Close()
		t.Fatal(err)
	}
	var allScaleTurnIDs []string
	for _, sm := range sMetas {
		rawS, rErr := store.ReadRegularBounded(hScale.SessionsRoot(), sm.RelPath, MaxSessionFileBytes+1)
		if rErr != nil {
			hScale.Close()
			t.Fatal(rErr)
		}
		ps, pErr := ParseSessionFileWithOptions(rawS, sCfg.EntityID, sm.SessionID, VerifySessionV2Options{})
		if pErr != nil {
			hScale.Close()
			t.Fatal(pErr)
		}
		if len(ps.Turns) > 0 {
			allScaleTurnIDs = append(allScaleTurnIDs, ps.Turns[0].TurnID)
		}
	}
	if len(allScaleTurnIDs) != 260 {
		hScale.Close()
		t.Fatalf("expected 260 imported turns, got %d", len(allScaleTurnIDs))
	}
	// Inject deterministic overlong-line spool failure on the FIRST 260-SID purge so we measure
	// the REAL production PrivateRoot/purge_in_progress.json (with full SpoolRefs + ConvIDs)!
	scaleSpoolDir := filepath.Join(base, "p7-260-spool")
	if err := os.MkdirAll(scaleSpoolDir, 0o700); err != nil {
		hScale.Close()
		t.Fatal(err)
	}
	scaleSpoolFile := filepath.Join(scaleSpoolDir, "2026-12-11.jsonl")
	scaleMatchLine := `{"id":"` + allScaleTurnIDs[0] + `","secret":"scale"}` + "\n"
	scaleOverlong := `{"pad":"` + strings.Repeat("z", (8<<20)+1024) + `"}` + "\n"
	if err := os.WriteFile(scaleSpoolFile, []byte(scaleMatchLine+scaleOverlong), 0o600); err != nil {
		hScale.Close()
		t.Fatal(err)
	}
	if _, pErr := svc.Purge(ctx, hScale, sCfg.EntityID, PurgeInput{
		TurnIDs: allScaleTurnIDs, ReasonClass: "secret_leak", By: "actor:local", SpoolDir: scaleSpoolDir,
	}); pErr == nil {
		hScale.Close()
		t.Fatalf("S1-1: expected first 260-SID purge to fail on overlong spool line")
	}
	prodMarkerBytes, err := os.ReadFile(filepath.Join(hScale.PrivatePath(), purgeInProgressFileName))
	if err != nil {
		hScale.Close()
		t.Fatalf("S1-1: failed to read real production 260-SID marker: %v", err)
	}
	if len(prodMarkerBytes) >= 256<<10 {
		hScale.Close()
		t.Fatalf("S1-1 VIOLATION: real production 260-SID marker unexpectedly large: %d bytes (want < 256 KiB)", len(prodMarkerBytes))
	}
	// Close Home completely, repair spool, reopen a fresh Home handle, and retry Purge -> must succeed!
	hScale.Close()
	if err := os.WriteFile(scaleSpoolFile, []byte(scaleMatchLine), 0o600); err != nil {
		t.Fatal(err)
	}
	hScaleReopen, err := store.OpenHome(scaleDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer hScaleReopen.Close()
	pScale, err := svc.Purge(ctx, hScaleReopen, sCfg.EntityID, PurgeInput{
		TurnIDs: allScaleTurnIDs, ReasonClass: "secret_leak", By: "actor:local", SpoolDir: scaleSpoolDir,
	})
	if err != nil || len(pScale.PurgedTurns) != 260 {
		t.Fatalf("S1-1: 260-SID close/reopen retry Purge failed: len=%d err=%v", len(pScale.PurgedTurns), err)
	}
	if hasPurgeInProgressMarker(hScaleReopen) {
		t.Fatalf("S1-1: 260-SID marker not cleared after close/reopen retry")
	}
}

// TestPhase8B2DualPlaneMarkersMalformedJournalAndCrossCWDDrift verifies ALL 3 Phase 8 B2 paths:
//   - Path 1 (S0-A): Dual-plane PrivateRoot + CachePath purge_in_progress.json coexistence
//     (same-target v2+v1 succeeds; different-target A+B refused preserving both; corrupt/`{}` cache
//     marker refused preserving both; CachePath removal failure aborts preserving PrivateRoot v2).
//   - Path 2 (S0-B): Real entry bytes for embedded-seal & raw-seal journal lines, plus 4 malformed
//     cases (raw_b64-only missing format/rel_path/seal, digest mismatch, bad base64, bad JSON) each
//     rejected with E_JOURNAL_CORRUPT by HasJournalPayloads, ScrubJournalPayloads, and Purge.
//   - Path 3 (S0-B): Relative SULA_BIO_DATA=data across cwd A -> B retry fails & preserves marker;
//     default $HOME inbox drift fails; symlinked SpoolDir & HostInboxDir rejected with E_FS_UNSAFE.
func TestPhase8B2DualPlaneMarkersMalformedJournalAndCrossCWDDrift(t *testing.T) {
	ctx := context.Background()
	base := isolateHP2Env(t)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}

	newLedger := func(name string) (*store.Home, ConfigV3, string) {
		t.Helper()
		dir := filepath.Join(base, name)
		cfg, err := svc.InitializeV3WithOptions(ctx, dir, ConfigV3{
			DisplayName: name, EntityKind: "project", AttachedTo: Attachment{Type: "directory", Path: ".."},
		}, InitV3Options{NoGit: true})
		if err != nil {
			t.Fatal(err)
		}
		h, err := store.OpenHome(dir, true, "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		return h, cfg, dir
	}

	// ======================== PATH 1: Dual-Plane Coexistence ========================
	h1, cfg1, _ := newLedger("p8-path1")
	eA, err := svc.Record(ctx, h1, cfg1.EntityID, RecordInput{
		Kind: "fact", Topic: "ops", Title: "DualPlaneEntryA", Body: "SecretA",
		SourceType: "told:agent", IdempotencyKey: "p8-ea",
	})
	if err != nil {
		t.Fatal(err)
	}
	eB, err := svc.Record(ctx, h1, cfg1.EntityID, RecordInput{
		Kind: "fact", Topic: "ops", Title: "DualPlaneEntryB", Body: "SecretB",
		SourceType: "told:agent", IdempotencyKey: "p8-eb",
	})
	if err != nil {
		t.Fatal(err)
	}
	privMPath := filepath.Join(h1.PrivatePath(), purgeInProgressFileName)
	cacheMPath := filepath.Join(h1.CachePath(), purgeInProgressFileName)
	if filepath.Clean(privMPath) == filepath.Clean(cacheMPath) {
		t.Fatalf("expected distinct PrivatePath and CachePath for dual-plane test")
	}

	// 1a. Different targets: PrivateRoot v2(A) + CachePath v1(B) -> retry A MUST fail & preserve BOTH!
	v2A, _ := json.Marshal(purgeInProgressState{
		Version: purgeMarkerVersion, EntityID: cfg1.EntityID, Started: time.Now().UTC().Format(time.RFC3339),
		EntryIDs: []string{eA.ID}, SkipSpoolScrub: true,
	})
	v1B := fmt.Sprintf(`{"entity_id":%q,"started":"2026-12-12T00:00:00Z","entries":[%q]}`, cfg1.EntityID, eB.ID)
	if err := os.WriteFile(privMPath, v2A, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cacheMPath, []byte(v1B), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, pErr := svc.Purge(ctx, h1, cfg1.EntityID, PurgeInput{
		EntryIDs: []string{eA.ID}, ReasonClass: "secret_leak", By: "actor:local", SkipSpoolScrub: true,
	}); pErr == nil || ErrorPayload(pErr).Code != ErrPurgeIncomplete {
		t.Fatalf("Path 1b VIOLATION: conflicting dual-plane markers (A vs B) were not rejected: err=%v", pErr)
	}
	if _, err := os.Stat(privMPath); err != nil {
		t.Fatalf("Path 1b: PrivateRoot marker was unexpectedly deleted")
	}
	if _, err := os.Stat(cacheMPath); err != nil {
		t.Fatalf("Path 1b: CachePath marker was unexpectedly deleted")
	}

	// 1b. Corrupt / `{}` CachePath marker alongside valid PrivateRoot v2(A) -> refused preserving BOTH!
	for _, badCache := range []string{`{}`, `{corrupt-json`} {
		if err := os.WriteFile(cacheMPath, []byte(badCache), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, pErr := svc.Purge(ctx, h1, cfg1.EntityID, PurgeInput{
			EntryIDs: []string{eA.ID}, ReasonClass: "secret_leak", By: "actor:local", SkipSpoolScrub: true,
		}); pErr == nil || ErrorPayload(pErr).Code != ErrPurgeIncomplete {
			t.Fatalf("Path 1c VIOLATION: bad CachePath marker %q alongside PrivateRoot v2 was not rejected: err=%v", badCache, pErr)
		}
		if _, err := os.Stat(privMPath); err != nil {
			t.Fatalf("Path 1c: PrivateRoot marker vanished")
		}
		if _, err := os.Stat(cacheMPath); err != nil {
			t.Fatalf("Path 1c: CachePath marker vanished")
		}
	}

	// 1c. Same-target PrivateRoot v2(A) + CachePath v1(A): inject CachePath removal failure ->
	// Purge MUST abort and preserve PrivateRoot v2 marker!
	v1A := fmt.Sprintf(`{"entity_id":%q,"started":"2026-12-12T00:00:00Z","entries":[%q]}`, cfg1.EntityID, eA.ID)
	if err := os.WriteFile(cacheMPath, []byte(v1A), 0o600); err != nil {
		t.Fatal(err)
	}
	testHookBeforeRemoveCacheMarker = func() error { return errors.New("injected cache marker delete failure") }
	_, delFailErr := svc.Purge(ctx, h1, cfg1.EntityID, PurgeInput{
		EntryIDs: []string{eA.ID}, ReasonClass: "secret_leak", By: "actor:local", SkipSpoolScrub: true,
	})
	testHookBeforeRemoveCacheMarker = nil
	if delFailErr == nil {
		t.Fatalf("Path 1d VIOLATION: Purge succeeded despite CachePath marker delete failure!")
	}
	if _, err := os.Stat(privMPath); err != nil {
		t.Fatalf("Path 1d VIOLATION: PrivateRoot v2 marker was deleted before CachePath marker removal succeeded!")
	}
	if _, err := os.Stat(cacheMPath); err != nil {
		t.Fatalf("Path 1d: CachePath marker should still exist after failed delete")
	}

	// 1d. Now retry same-target v2(A) + v1(A) without injected failure -> clears BOTH markers cleanly!
	if _, okErr := svc.Purge(ctx, h1, cfg1.EntityID, PurgeInput{
		EntryIDs: []string{eA.ID}, ReasonClass: "secret_leak", By: "actor:local", SkipSpoolScrub: true,
	}); okErr != nil {
		t.Fatalf("Path 1a: same-target v2+v1 recovery failed: %v", okErr)
	}
	if _, err := os.Stat(privMPath); !os.IsNotExist(err) {
		t.Fatalf("Path 1a: PrivateRoot marker still present after recovery")
	}
	if _, err := os.Stat(cacheMPath); !os.IsNotExist(err) {
		t.Fatalf("Path 1a: CachePath marker still present after recovery")
	}

	// ======================== PATH 2: Semantic Journal Validation ========================
	h2, cfg2, _ := newLedger("p8-path2")
	eJ, err := svc.Record(ctx, h2, cfg2.EntityID, RecordInput{
		Kind: "fact", Topic: "ops", Title: "JournalSemanticEntry", Body: "RealSecretPayloadBytes",
		SourceType: "told:agent", IdempotencyKey: "p8-ej",
	})
	if err != nil {
		t.Fatal(err)
	}
	ents2, err := EnumerateEntries(h2.Root(), cfg2)
	if err != nil {
		t.Fatal(err)
	}
	var eJRel, eJEmbSeal, eJRawSeal string
	var eJBytes []byte
	for _, ent := range ents2 {
		if ent.ID == eJ.ID {
			eJRel = ent.RelPath
			eJEmbSeal = ent.Seal
			eJBytes, err = store.ReadRegularBounded(h2.Root(), ent.RelPath, maxEntryBytes)
			if err != nil {
				t.Fatal(err)
			}
			eJRawSeal = store.ComputeRawSeal(eJBytes)
		}
	}
	jDir2 := filepath.Join(h2.PrivatePath(), "journal")
	if err := os.MkdirAll(jDir2, 0o700); err != nil {
		t.Fatal(err)
	}
	jFile2 := filepath.Join(jDir2, "2026-12.jsonl")
	realB64 := base64.StdEncoding.EncodeToString(eJBytes)

	// Valid embedded-seal AND valid raw-seal lines with real entry bytes!
	validEmbLine, _ := json.Marshal(store.JournalRecord{
		EID: cfg2.EntityID, Format: store.JournalRecordFormat, RelPath: eJRel,
		Seal: eJEmbSeal, Status: store.JournalStatusPending, RawB64: realB64, TS: time.Now().UTC().Format(time.RFC3339),
	})
	validRawLine, _ := json.Marshal(store.JournalRecord{
		EID: cfg2.EntityID, Format: store.JournalRecordFormat, RelPath: eJRel,
		Seal: eJRawSeal, Status: store.JournalStatusStaged, RawB64: realB64, TS: time.Now().UTC().Format(time.RFC3339),
	})
	if err := os.WriteFile(jFile2, append(append(validEmbLine, '\n'), append(validRawLine, '\n')...), 0o600); err != nil {
		t.Fatal(err)
	}
	if has, jErr := store.HasJournalPayloads(h2.PrivateRoot(), map[string]bool{}, map[string]bool{eJEmbSeal: true}); !has || jErr != nil {
		t.Fatalf("Path 2: valid embedded-seal journal line not matched: has=%v err=%v", has, jErr)
	}
	if has, jErr := store.HasJournalPayloads(h2.PrivateRoot(), map[string]bool{}, map[string]bool{eJRawSeal: true}); !has || jErr != nil {
		t.Fatalf("Path 2: valid raw-seal journal line not matched: has=%v err=%v", has, jErr)
	}

	// Test ALL 4 malformed journal cases independently:
	//   (a) raw_b64-only valid JSON missing format/rel_path/seal
	//   (b) valid schema with mismatched seal (payload/digest mismatch)
	//   (c) invalid Base64 in raw_b64
	//   (d) invalid JSON
	wrongSealLine, _ := json.Marshal(store.JournalRecord{
		EID: cfg2.EntityID, Format: store.JournalRecordFormat, RelPath: eJRel,
		Seal: "sha256:" + strings.Repeat("0", 64), Status: store.JournalStatusPending, RawB64: realB64, TS: time.Now().UTC().Format(time.RFC3339),
	})
	badB64Line, _ := json.Marshal(store.JournalRecord{
		EID: cfg2.EntityID, Format: store.JournalRecordFormat, RelPath: eJRel,
		Seal: eJRawSeal, Status: store.JournalStatusPending, RawB64: "!!!not-valid-base64!!!", TS: time.Now().UTC().Format(time.RFC3339),
	})
	malformedCases := []struct {
		name string
		line []byte
	}{
		{"raw_b64_only_missing_fields", []byte(`{"raw_b64":"` + realB64 + `"}` + "\n")},
		{"payload_digest_mismatch", append(wrongSealLine, '\n')},
		{"invalid_base64", append(badB64Line, '\n')},
		{"invalid_json", []byte("{broken-json\n")},
	}
	for _, mc := range malformedCases {
		if err := os.WriteFile(jFile2, mc.line, 0o600); err != nil {
			t.Fatal(err)
		}
		if has, jErr := store.HasJournalPayloads(h2.PrivateRoot(), map[string]bool{eJRel: true}, map[string]bool{eJEmbSeal: true, eJRawSeal: true}); !has || jErr == nil || !strings.Contains(jErr.Error(), "E_JOURNAL_CORRUPT") {
			t.Fatalf("Path 2 [%s]: HasJournalPayloads must fail with E_JOURNAL_CORRUPT, got has=%v err=%v", mc.name, has, jErr)
		}
		pc := h2.PrivateCaps()
		if _, sErr := store.ScrubJournalPayloads(h2.PrivateRoot(), &pc, map[string]bool{eJRel: true}, map[string]bool{eJEmbSeal: true, eJRawSeal: true}); sErr == nil || !strings.Contains(sErr.Error(), "E_JOURNAL_CORRUPT") {
			t.Fatalf("Path 2 [%s]: ScrubJournalPayloads must fail with E_JOURNAL_CORRUPT, got err=%v", mc.name, sErr)
		}
		if _, pErr := svc.Purge(ctx, h2, cfg2.EntityID, PurgeInput{
			EntryIDs: []string{eJ.ID}, ReasonClass: "secret_leak", By: "actor:local", SkipSpoolScrub: true,
		}); pErr == nil {
			t.Fatalf("Path 2 [%s]: Purge must reject malformed journal line and preserve marker", mc.name)
		}
		if !hasPurgeInProgressMarker(h2) {
			t.Fatalf("Path 2 [%s]: marker must remain intact after journal error", mc.name)
		}
	}
	// Repair journal back to the two valid real-byte lines -> Purge scrubs both and clears marker!
	if err := os.WriteFile(jFile2, append(append(validEmbLine, '\n'), append(validRawLine, '\n')...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, okErr := svc.Purge(ctx, h2, cfg2.EntityID, PurgeInput{
		EntryIDs: []string{eJ.ID}, ReasonClass: "secret_leak", By: "actor:local", SkipSpoolScrub: true,
	}); okErr != nil {
		t.Fatalf("Path 2: Purge after journal repair failed: %v", okErr)
	}
	if hasPurgeInProgressMarker(h2) {
		t.Fatalf("Path 2: marker should be cleared after valid journal scrub")
	}

	// ======================== PATH 3: Cross-CWD Relative SULA_BIO_DATA, Inbox Drift & Symlinks ========================
	h3, cfg3, _ := newLedger("p8-path3")
	eCWD, err := svc.Record(ctx, h3, cfg3.EntityID, RecordInput{
		Kind: "fact", Topic: "ops", Title: "CrossCWDEntry", Body: "RelativeSpoolSecret",
		SourceType: "told:agent", IdempotencyKey: "p8-ecwd",
	})
	if err != nil {
		t.Fatal(err)
	}
	cwdA := filepath.Join(base, "cwd-a")
	cwdB := filepath.Join(base, "cwd-b")
	spoolA := filepath.Join(cwdA, "data", "spool")
	if err := os.MkdirAll(spoolA, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cwdB, 0o700); err != nil {
		t.Fatal(err)
	}
	spoolAFile := filepath.Join(spoolA, "2026-12-12.jsonl")
	matchA := `{"id":"` + eCWD.ID + `","secret":"RelativeSpoolSecret"}` + "\n"
	overlongA := `{"pad":"` + strings.Repeat("q", (8<<20)+1024) + `"}` + "\n"
	if err := os.WriteFile(spoolAFile, []byte(matchA+overlongA), 0o600); err != nil {
		t.Fatal(err)
	}
	// Create a real default host ledger under HOME_A so HostInboxDirs captures HOME_A/.sula-bio/private/unattributed_inbox!
	homeA := filepath.Join(base, "home")
	if err := os.MkdirAll(homeA, 0o700); err != nil {
		t.Fatal(err)
	}
	hostLedgerA := filepath.Join(homeA, ".sula-bio")
	if _, err := svc.InitializeV3WithOptions(ctx, hostLedgerA, ConfigV3{
		DisplayName: "host-a", EntityKind: "machine", AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(hostLedgerA, "private", "unattributed_inbox"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SULA_BIO_DATA", "data") // Relative SULA_BIO_DATA!
	t.Chdir(cwdA)
	if _, pErr := svc.Purge(ctx, h3, cfg3.EntityID, PurgeInput{
		EntryIDs: []string{eCWD.ID}, ReasonClass: "secret_leak", By: "actor:local",
	}); pErr == nil {
		t.Fatalf("Path 3: expected Purge in cwdA to fail on overlong spool line")
	}
	// Verify v2 marker persisted ABSOLUTE spool_dir inside cwdA!
	m3, has3, err3 := readPurgeInProgressState(h3)
	if err3 != nil || !has3 || !filepath.IsAbs(m3.SpoolDir) || filepath.Clean(m3.SpoolDir) != filepath.Clean(spoolA) {
		t.Fatalf("Path 3: expected absolute SpoolDir=%q in marker, got %+v err=%v", spoolA, m3, err3)
	}
	// Switch to cwdB with SAME relative SULA_BIO_DATA=data -> retry MUST FAIL and preserve marker!
	t.Chdir(cwdB)
	if _, bErr := svc.Purge(ctx, h3, cfg3.EntityID, PurgeInput{
		EntryIDs: []string{eCWD.ID}, ReasonClass: "secret_leak", By: "actor:local",
	}); bErr == nil || ErrorPayload(bErr).Code != ErrPurgeIncomplete {
		t.Fatalf("Path 3 VIOLATION: cross-cwd retry from cwdB cleared marker despite A/data/spool residue! err=%v", bErr)
	}
	if !hasPurgeInProgressMarker(h3) {
		t.Fatalf("Path 3 VIOLATION: marker cleared after cwdB mismatch")
	}
	// Return to cwdA, shift HOME/USERPROFILE to homeB (default inbox drift) -> retry MUST FAIL!
	t.Chdir(cwdA)
	homeB := filepath.Join(base, "home-b")
	if err := os.MkdirAll(homeB, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", homeB)
	t.Setenv("USERPROFILE", homeB)
	if _, hErr := svc.Purge(ctx, h3, cfg3.EntityID, PurgeInput{
		EntryIDs: []string{eCWD.ID}, ReasonClass: "secret_leak", By: "actor:local",
	}); hErr == nil || ErrorPayload(hErr).Code != ErrPurgeIncomplete {
		t.Fatalf("Path 3 VIOLATION: shifted HOME inbox drift was not rejected! err=%v", hErr)
	}
	// Restore HOME=homeA, fix spoolA, retry in cwdA -> succeeds cleanly!
	t.Setenv("HOME", homeA)
	t.Setenv("USERPROFILE", homeA)
	if err := os.WriteFile(spoolAFile, []byte(matchA), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, okErr := svc.Purge(ctx, h3, cfg3.EntityID, PurgeInput{
		EntryIDs: []string{eCWD.ID}, ReasonClass: "secret_leak", By: "actor:local",
	}); okErr != nil {
		t.Fatalf("Path 3: retry in cwdA after fixing spoolA failed: %v", okErr)
	}
	if hasPurgeInProgressMarker(h3) {
		t.Fatalf("Path 3: marker still present after cwdA recovery")
	}
	if _, err := os.Stat(spoolAFile); !os.IsNotExist(err) {
		t.Fatalf("Path 3: spoolAFile should be scrubbed")
	}

	// Symlinked SpoolDir & HostInboxDir MUST be rejected with E_FS_UNSAFE!
	if runtime.GOOS != "windows" {
		realTarget := filepath.Join(base, "real-dir")
		if err := os.MkdirAll(realTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		symSpool := filepath.Join(base, "sym-spool")
		if err := os.Symlink(realTarget, symSpool); err != nil {
			t.Fatal(err)
		}
		eSym, err := svc.Record(ctx, h3, cfg3.EntityID, RecordInput{
			Kind: "fact", Topic: "ops", Title: "SymlinkCheck", Body: "Body",
			SourceType: "told:agent", IdempotencyKey: "p8-esym",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, sErr := svc.Purge(ctx, h3, cfg3.EntityID, PurgeInput{
			EntryIDs: []string{eSym.ID}, ReasonClass: "secret_leak", By: "actor:local", SpoolDir: symSpool,
		}); sErr == nil || ErrorPayload(sErr).Code != ErrFSUnsafe {
			t.Fatalf("Path 3 VIOLATION: symlinked SpoolDir must fail with E_FS_UNSAFE, got %v", sErr)
		}
		if _, sErr := svc.Purge(ctx, h3, cfg3.EntityID, PurgeInput{
			EntryIDs: []string{eSym.ID}, ReasonClass: "secret_leak", By: "actor:local", HostInboxDir: symSpool,
		}); sErr == nil || ErrorPayload(sErr).Code != ErrFSUnsafe {
			t.Fatalf("Path 3 VIOLATION: symlinked HostInboxDir must fail with E_FS_UNSAFE, got %v", sErr)
		}
	}
}

// TestPhase7S17StrictAnchorSeedTrustAndReadErrorPropagation verifies S1-7:
//   - Under ExcludeLowTrust=true, an unsigned session turn MUST NOT be injected as an
//     anchor posting seed or diffuse energy across a shared anchor to lift a signed neighbor.
//   - A corrupt/unreadable candidate session file in Associate MUST propagate an explicit
//     error instead of silently returning quiet=true.
func TestPhase7S17StrictAnchorSeedTrustAndReadErrorPropagation(t *testing.T) {
	ctx := context.Background()
	base := isolateHP2Env(t)
	ctrlDir := filepath.Join(base, "s17-ctrl")
	privC, pubC, fpC := makeHP2Key(t)
	nextObj, _ := MarshalJCS(map[string]any{"keys": []string{fpC}, "threshold": 1}, true)
	nextDigest := "sha256:" + DomainSHA256Hex(DomainNextKeys, nextObj)

	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	if _, err := svc.InitializeV3WithOptions(ctx, ctrlDir, ConfigV3{
		DisplayName: "s17-ctrl", EntityKind: "project", AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{
		NoGit: true,
		Inception: &InceptionV1{
			Keys:       []string{fpC},
			Threshold:  1,
			NextDigest: nextDigest,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ctrlDir, "controllers"), 0o700); err != nil {
		t.Fatal(err)
	}
	pkRaw, _ := MarshalJCS(map[string]string{fpC: pubC}, false)
	if err := os.WriteFile(filepath.Join(ctrlDir, "controllers", "pubkeys.json"), append(pkRaw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ctrlDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	cfg, err := OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Unsigned turn contains ObsidianCue7 + shared bridge anchor QuartzBridgeToken9.
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-s17-unsigned", Role: "assistant",
		Content: "Unsigned turn linking ObsidianCue7 with QuartzBridgeToken9.",
		Provenance: "told:agent", IdempotencyKey: "s17-u1",
	}); err != nil {
		t.Fatal(err)
	}
	// 2. Signed turn contains ONLY QuartzBridgeToken9 (NOT ObsidianCue7).
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-s17-signed", Role: "user",
		Content: "Signed neighbor referencing QuartzBridgeToken9 only.",
		Provenance: "told:human", Signer: fpC, IdempotencyKey: "s17-s1",
	}); err != nil {
		t.Fatal(err)
	}
	// Sign sess-s17-signed turn 1 with active controller C.
	sMetas, err := scanSessionFilesMeta(h.SessionsRoot())
	if err != nil {
		t.Fatal(err)
	}
	var signedRel, unsignedRel string
	for _, sm := range sMetas {
		if sm.SessionID == "sess-s17-signed" {
			signedRel = sm.RelPath
		}
		if sm.SessionID == "sess-s17-unsigned" {
			unsignedRel = sm.RelPath
		}
	}
	rawSigned, err := store.ReadRegularBounded(h.SessionsRoot(), signedRel, MaxSessionFileBytes+1)
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(rawSigned)))
	dec.UseNumber()
	if err := dec.Decode(&rec); err != nil {
		t.Fatal(err)
	}
	sig1, _, _ := SignSSHSIGEd25519(privC, []byte(rec["chain_hash"].(string)), SSHSIGNamespaceSession)
	rec["sig"] = sig1
	signedLine, err := MarshalJCS(rec, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Update(ctx, func(tx *store.Tx) error {
		return tx.WritePrivatePlane(signedRel, append(signedLine, '\n'), "s17-sign", false)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}

	// Querying ObsidianCue7 with ExcludeLowTrust=true MUST NOT inject the unsigned turn or lift
	// the signed neighbor via QuartzBridgeToken9 diffusion!
	ar, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues: []string{"ObsidianCue7"}, ExcludeLowTrust: true, Limit: 5,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(ar.Items) != 0 {
		t.Fatalf("S1-7 VIOLATION: unsigned anchor bridged signed neighbor under ExcludeLowTrust=true! items=%+v", ar.Items)
	}

	// Corrupt candidate session file on disk -> Associate MUST report it (not quiet empty)!
	if err := os.WriteFile(filepath.Join(h.PrivatePath(), filepath.FromSlash(unsignedRel)), []byte("{corrupt-jsonl\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	arBad, cErr := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues: []string{"ObsidianCue7"}, ExcludeLowTrust: true, Limit: 5,
	}, false)
	if cErr == nil && (len(arBad.Items) != 0 || len(SeriousDamage(h.Path())) == 0) {
		t.Fatalf("S1-7 VIOLATION: corrupt candidate session file was swallowed without being reported! items=%+v", arBad.Items)
	}
}

// TestPhase8S15S17AssociateShared512BudgetSIDCacheAndCorruptFallback verifies:
//   - S1-5/S1-7 (a): Under default ExcludeLowTrust=true, N turns in the SAME SID hitting an
//     explicit path anchor open & parse that JSONL file EXACTLY ONCE; across >512 distinct SIDs
//     and multiple cues, total telJSONLFilesOpened delta stays strictly <= 512 with ZERO
//     unverified turns injected into the splat graph.
//   - S1-7 (b): A session file with valid line 1 + corrupt line 2 fails parseSessionFileFast,
//     SummarizeSessionsFast, and fallback candidateSessionsWithCatalog with an explicit error
//     instead of caching a partial prefix or silently returning 0 hits.
func TestPhase8S15S17AssociateShared512BudgetSIDCacheAndCorruptFallback(t *testing.T) {
	ctx := context.Background()
	base := isolateHP2Env(t)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}

	// --- Part A1: Same SID with 5 turns hitting same explicit path anchor opens JSONL ONCE ---
	dir1 := filepath.Join(base, "p8-s15-single")
	cfg1, err := svc.InitializeV3WithOptions(ctx, dir1, ConfigV3{
		DisplayName: "p8-s15-single", EntityKind: "project", AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h1, err := store.OpenHome(dir1, true, filepath.Join(base, "home"))
	if err != nil {
		t.Fatal(err)
	}
	defer h1.Close()
	for i := 1; i <= 5; i++ {
		if _, err := svc.SessionAppend(ctx, h1, cfg1.EntityID, SessionAppendInput{
			SessionID: "sess-5turns", Role: "assistant",
			Content:        fmt.Sprintf("Turn %d edited internal/core/hotpath.go for latency.", i),
			Provenance:     "told:agent",
			IdempotencyKey: fmt.Sprintf("p8-5t-%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h1, cfg1); err != nil {
		t.Fatal(err)
	}
	beforeSingle := telJSONLFilesOpened.Load()
	ar1, err := svc.Associate(ctx, h1, cfg1, AssociateOptions{
		Cues: []string{"internal/core/hotpath.go", "hotpath.go"}, ExcludeLowTrust: true, Limit: 5,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	openedSingle := telJSONLFilesOpened.Load() - beforeSingle
	if openedSingle != 1 {
		t.Fatalf("S1-5 VIOLATION: 5 turns in 1 SID across 2 cues opened JSONL %d times (want 1)", openedSingle)
	}
	if len(ar1.Items) != 0 {
		t.Fatalf("S1-7 VIOLATION: unsigned session leaked under ExcludeLowTrust=true: %+v", ar1.Items)
	}

	// --- Part A2: 530 distinct SIDs + multi-cue under ExcludeLowTrust=true -> opened <= 512 ---
	dir2 := filepath.Join(base, "p8-s15-530")
	cfg2, err := svc.InitializeV3WithOptions(ctx, dir2, ConfigV3{
		DisplayName: "p8-s15-530", EntityKind: "project", AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h2, err := store.OpenHome(dir2, true, filepath.Join(base, "home"))
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	bulk := make([]SessionBulkGroup, 0, 530)
	for i := 0; i < 530; i++ {
		sid := fmt.Sprintf("sess-budget-%04d", i)
		bulk = append(bulk, SessionBulkGroup{
			SessionID: sid,
			Turns: []SessionAppendInput{{
				SessionID:      sid,
				Role:           "assistant",
				Content:        fmt.Sprintf("SID %04d touched internal/core/hotpath.go and checked config.", i),
				Provenance:     "told:agent",
				IdempotencyKey: fmt.Sprintf("p8-b-%04d", i),
			}},
		})
	}
	if _, err := svc.SessionImportBulk(ctx, h2, cfg2.EntityID, bulk); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h2, cfg2); err != nil {
		t.Fatal(err)
	}
	before530 := telJSONLFilesOpened.Load()
	ar530, err := svc.Associate(ctx, h2, cfg2, AssociateOptions{
		Cues: []string{"internal/core/hotpath.go", "hotpath.go", "config"}, ExcludeLowTrust: true, Limit: 5,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	opened530 := telJSONLFilesOpened.Load() - before530
	if opened530 > 512 {
		t.Fatalf("S1-5 VIOLATION: 530 SIDs + 3 cues opened %d JSONL files (exceeds shared 512 cap!)", opened530)
	}
	if len(ar530.Items) != 0 {
		t.Fatalf("S1-7 VIOLATION: unverified turns beyond/within budget leaked under ExcludeLowTrust=true: %+v", ar530.Items)
	}

	// --- Part B: Valid line 1 + corrupt line 2 -> fast parser, SummarizeSessionsFast, and fallback candidate selector MUST error ---
	dir3 := filepath.Join(base, "p8-s17-corrupt2")
	cfg3, err := svc.InitializeV3WithOptions(ctx, dir3, ConfigV3{
		DisplayName: "p8-s17-corrupt2", EntityKind: "project", AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h3, err := store.OpenHome(dir3, true, filepath.Join(base, "home"))
	if err != nil {
		t.Fatal(err)
	}
	defer h3.Close()
	if _, err := svc.SessionAppend(ctx, h3, cfg3.EntityID, SessionAppendInput{
		SessionID: "sess-line2-bad", Role: "user", Content: "Valid first turn with QuartzNeedle.",
		Provenance: "told:agent", IdempotencyKey: "p8-l2-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h3, cfg3.EntityID, SessionAppendInput{
		SessionID: "sess-line2-bad", Role: "assistant", Content: "Second turn to be corrupted.",
		Provenance: "told:agent", IdempotencyKey: "p8-l2-2",
	}); err != nil {
		t.Fatal(err)
	}
	metas3, err := scanSessionFilesMeta(h3.SessionsRoot())
	if err != nil || len(metas3) != 1 {
		t.Fatalf("expected 1 session file, got %d err=%v", len(metas3), err)
	}
	raw3, err := store.ReadRegularBounded(h3.SessionsRoot(), metas3[0].RelPath, MaxSessionFileBytes+1)
	if err != nil {
		t.Fatal(err)
	}
	nl := bytes.IndexByte(raw3, '\n')
	corruptData := append(slices.Clone(raw3[:nl+1]), []byte("{corrupt-second-line\n")...)
	if err := os.WriteFile(filepath.Join(h3.PrivatePath(), filepath.FromSlash(metas3[0].RelPath)), corruptData, 0o600); err != nil {
		t.Fatal(err)
	}
	// 1. parseSessionFileFast MUST return error (not partial 1-turn prefix!).
	if _, fErr := parseSessionFileFast(corruptData, cfg3.EntityID, "sess-line2-bad"); fErr == nil {
		t.Fatalf("S1-7 VIOLATION: parseSessionFileFast silently accepted valid line 1 + corrupt line 2!")
	}
	// 2. SummarizeSessionsFast MUST return error (not partial metadata!).
	if _, sErr := SummarizeSessionsFast(h3, cfg3, time.Now(), false); sErr == nil {
		t.Fatalf("S1-7 VIOLATION: SummarizeSessionsFast silently cached partial prefix on corrupt line 2!")
	}
	// 3. Remove cached postings/catalog so candidateSessionsWithCatalog takes fallback path -> search MUST report the damage!
	_ = os.Remove(filepath.Join(h3.CachePath(), sessionPostingsBinFileName))
	_ = os.Remove(filepath.Join(h3.CachePath(), sessionCatalogFileName))
	_ = os.Remove(filepath.Join(h3.CachePath(), sessionMetaFileName))
	res3, cErr := svc.searchSessionsFast(h3, cfg3, SessionSearchOptions{Query: "QuartzNeedle"}, time.Time{}, time.Time{}, 5, 0, redact.Policy{}, nil, 24, false)
	if cErr == nil && len(SeriousDamage(h3.Path())) != 1 {
		t.Fatalf("S1-7 VIOLATION: search swallowed corrupt line 2 without reporting it! hits=%d damage=%v", len(res3.Hits), SeriousDamage(h3.Path()))
	}
}

// TestPhase9S0AS0BB2S1AndS15S17FinalClosure covers every remaining Phase 9
// audit finding from astra-p8-go-verdict.md:
//   - S0-A: Standalone legacy v0/v1 cache marker forbids SkipSpoolScrub=true downgrade
//   - S0-B: External-by-EID host PrivateRoot, Git common-dir host PrivateRoot, and
//           fail-closed on corrupt host bio.json / corrupt placement.json
//   - B2 S1: Exact target-set equality prevents A -> A+B dual-marker deadlock & rejects v0 empty entity_id
//   - S1-5: Persisted SBID02 delta + >520 SID multi-cue Associate skips uncached over-budget SIDs
//           without dropping already-cached trailing SIDs (`continue` instead of `break`)
//   - S1-7: parseSessionFileFast rejects fractional/scientific turn_seq and short/non-hex chain_hash
func TestPhase9S0AS0BB2S1AndS15S17FinalClosure(t *testing.T) {
	ctx := context.Background()
	initLedger := func(t *testing.T, svc *Service, dir, kind, name string) ConfigV3 {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
			t.Fatal(err)
		}
		cfg, err := svc.InitializeV3WithOptions(ctx, dir, ConfigV3{
			DisplayName: name, EntityKind: kind, AttachedTo: Attachment{Type: "directory", Path: ".."},
		}, InitV3Options{NoGit: true})
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}

	// === 1. S0-A: Standalone legacy v1 & v0 CachePath markers forbid SkipSpoolScrub=true ===
	t.Run("S0A_LegacyMarkerForbidsSkipSpoolScrub", func(t *testing.T) {
		for _, ver := range []int{0, 1} {
			t.Run(fmt.Sprintf("v%d", ver), func(t *testing.T) {
				base := isolateHP2Env(t)
				svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
				dir := filepath.Join(base, "proj", ".sula-bio")
				cfg := initLedger(t, svc, dir, "project", "p9-s0a")
				h, err := store.OpenHome(dir, true, "")
				if err != nil {
					t.Fatal(err)
				}
				defer h.Close()
				tr, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
					SessionID: "sess-s0a", Role: "user",
					Content: "S0A_LEGACY_SECRET_TOKEN in active turn T",
					SpoolRef: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
					Provenance: "told:human", IdempotencyKey: "p9-s0a-t1",
				})
				if err != nil {
					t.Fatal(err)
				}
				spoolDir := filepath.Join(base, "data", "spool")
				if err := os.MkdirAll(spoolDir, 0o700); err != nil {
					t.Fatal(err)
				}
				spoolFile := filepath.Join(spoolDir, "2026-12-12.jsonl")
				spoolPayload := `{"turn_id":"` + tr.TurnID + `","spool_ref":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","body":"S0A_LEGACY_SECRET_TOKEN"}` + "\n"
				if err := os.WriteFile(spoolFile, []byte(spoolPayload), 0o600); err != nil {
					t.Fatal(err)
				}
				// Plant standalone legacy v0 or v1 marker in CachePath ONLY (simulating crash before rewriting T).
				if err := os.MkdirAll(h.CachePath(), 0o700); err != nil {
					t.Fatal(err)
				}
				var legacyJSON []byte
				if ver == 0 {
					legacyJSON = []byte(fmt.Sprintf(`{"entity_id":%q,"turns":[%q]}`, cfg.EntityID, tr.TurnID))
				} else {
					legacyJSON = []byte(fmt.Sprintf(`{"version":1,"entity_id":%q,"turns":[%q]}`, cfg.EntityID, tr.TurnID))
				}
				legacyPath := filepath.Join(h.CachePath(), purgeInProgressFileName)
				if err := os.WriteFile(legacyPath, legacyJSON, 0o600); err != nil {
					t.Fatal(err)
				}
				// Direct Purge(SkipSpoolScrub: true) MUST fail closed with ErrPurgeIncomplete,
				// preserve legacy marker, NOT write a PrivateRoot v2 marker, and leave spool intact!
				if _, err := svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
					TurnIDs: []string{tr.TurnID}, ReasonClass: "reattribution", By: "actor:reattribute",
					SpoolDir: spoolDir, SkipSpoolScrub: true,
				}); err == nil || ErrorPayload(err).Code != ErrPurgeIncomplete {
					t.Fatalf("S0-A VIOLATION (v%d): Purge(SkipSpoolScrub=true) bypassed legacy marker! err=%v", ver, err)
				}
				if _, stErr := os.Stat(legacyPath); stErr != nil {
					t.Fatalf("S0-A VIOLATION (v%d): legacy marker removed on rejected SkipSpoolScrub call: %v", ver, stErr)
				}
				if _, stErr := os.Stat(filepath.Join(h.PrivatePath(), purgeInProgressFileName)); !errors.Is(stErr, os.ErrNotExist) {
					t.Fatalf("S0-A VIOLATION (v%d): PrivateRoot v2 marker should NOT have been written on rejected downgrade, stat err=%v", ver, stErr)
				}
				if spAfter, rErr := os.ReadFile(spoolFile); rErr != nil || !bytes.Contains(spAfter, []byte("S0A_LEGACY_SECRET_TOKEN")) {
					t.Fatalf("S0-A (v%d): spool file should remain untouched on rejected call", ver)
				}
				// Normal same-target Purge(SkipSpoolScrub: false) MUST scrub T + spool and clear all markers!
				if _, err := svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
					TurnIDs: []string{tr.TurnID}, ReasonClass: "secret_leak", By: "actor:local",
					SpoolDir: spoolDir, SkipSpoolScrub: false,
				}); err != nil {
					t.Fatalf("S0-A (v%d): normal retry Purge(SkipSpoolScrub=false) failed: %v", ver, err)
				}
				if hasPurgeInProgressMarker(h) {
					t.Fatalf("S0-A (v%d): marker still present after normal retry", ver)
				}
				if spAfter, rErr := os.ReadFile(spoolFile); rErr == nil && bytes.Contains(spAfter, []byte("S0A_LEGACY_SECRET_TOKEN")) {
					t.Fatalf("S0-A (v%d): spool secret still present after normal retry!", ver)
				}
			})
		}
	})

	// === 2. S0-B: External-by-EID & Git common-dir host PrivateRoot + fail-closed corruption ===
	t.Run("S0B_ExternalByEID_GitCommonDir_AndFailClosedHost", func(t *testing.T) {
		// Case A: External-by-EID host PrivateRoot (<tmpData>/e/<hostEID>/unattributed_inbox).
		baseA := isolateHP2Env(t)
		svcA := &Service{BlocklistPath: filepath.Join(baseA, "absent")}
		homeA := filepath.Join(baseA, "home")
		cfgDirA := filepath.Join(baseA, "sula-config")
		dataDirA := filepath.Join(baseA, "sula-data")
		if err := os.MkdirAll(cfgDirA, 0o700); err != nil {
			t.Fatal(err)
		}
		hostLedgerA := filepath.Join(homeA, ".sula-bio")
		hostCfgA := initLedger(t, svcA, hostLedgerA, "machine", "host-ext-eid")
		// Configure external-by-EID placement ONLY for host EID (NOT by path_prefix!).
		placeJSON := fmt.Sprintf(`{"rules":[{"mode":"external","entity_id":%q}]}`, hostCfgA.EntityID)
		if err := os.WriteFile(filepath.Join(cfgDirA, "placement.json"), []byte(placeJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		// Verify capture/store.OpenHome resolves host PrivateRoot to <dataDirA>/e/<hostEID>.
		hHostA, err := store.OpenHome(hostLedgerA, false, "")
		if err != nil {
			t.Fatal(err)
		}
		wantHostPrivA := filepath.Join(dataDirA, "e", hostCfgA.EntityID)
		gotHostPrivA := hHostA.PrivatePath()
		hHostA.Close()
		if filepath.Clean(gotHostPrivA) != filepath.Clean(wantHostPrivA) {
			t.Fatalf("S0-B setup: expected host external PrivatePath=%q, got %q", wantHostPrivA, gotHostPrivA)
		}
		extInboxDir := filepath.Join(wantHostPrivA, "unattributed_inbox")
		if err := os.MkdirAll(extInboxDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// Create separate project entity E1 and append turn T with spool_ref matching leftover host inbox file.
		projLedgerA := filepath.Join(baseA, "projA", ".sula-bio")
		cfgProjA := initLedger(t, svcA, projLedgerA, "project", "proj-a")
		hProjA, err := store.OpenHome(projLedgerA, true, "")
		if err != nil {
			t.Fatal(err)
		}
		defer hProjA.Close()
		const srefExt = "bbbbbbbbbbbbbbbbbbbbbbbbbbbb1111"
		trA, err := svcA.SessionAppend(ctx, hProjA, cfgProjA.EntityID, SessionAppendInput{
			SessionID: "sess-ext-inbox", Role: "user",
			Content: "EXT_HOST_INBOX_SECRET_ALPHA", SpoolRef: srefExt,
			Provenance: "told:human", IdempotencyKey: "p9-s0b-a1",
		})
		if err != nil {
			t.Fatal(err)
		}
		extInboxFile := filepath.Join(extInboxDir, srefExt+".json")
		if err := os.WriteFile(extInboxFile, []byte(`{"spool_ref":"`+srefExt+`","turn":{"content":"EXT_HOST_INBOX_SECRET_ALPHA"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		// Run Purge WITHOUT passing explicit HostInboxDir (exact CLI invocation!).
		if _, err := svcA.Purge(ctx, hProjA, cfgProjA.EntityID, PurgeInput{
			TurnIDs: []string{trA.TurnID}, ReasonClass: "secret_leak", By: "actor:local",
		}); err != nil {
			t.Fatalf("S0-B Case A: Purge failed: %v", err)
		}
		if _, stErr := os.Stat(extInboxFile); !errors.Is(stErr, os.ErrNotExist) {
			t.Fatalf("S0-B Case A VIOLATION: external-by-EID host unattributed_inbox copy was NOT scrubbed! stat err=%v", stErr)
		}
		if hasPurgeInProgressMarker(hProjA) {
			t.Fatalf("S0-B Case A: purge marker should be cleared after external inbox scrub")
		}

		// Case B: Git common-dir host PrivateRoot (<gitCommonDir>/sula-bio/e/<hostEID>/unattributed_inbox).
		baseB := isolateHP2Env(t)
		svcB := &Service{BlocklistPath: filepath.Join(baseB, "absent")}
		mainGitDir := filepath.Join(baseB, "main-repo", ".git")
		wtGitDir := filepath.Join(mainGitDir, "worktrees", "home-wt")
		if err := os.MkdirAll(wtGitDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(mainGitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wtGitDir, "HEAD"), []byte("ref: refs/heads/home-wt\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wtGitDir, "commondir"), []byte("../..\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		homeB := filepath.Join(baseB, "home")
		if err := os.MkdirAll(homeB, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(homeB, ".git"), []byte("gitdir: "+wtGitDir+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		hostLedgerB := filepath.Join(homeB, ".sula-bio")
		hostCfgB := initLedger(t, svcB, hostLedgerB, "machine", "host-git-common")
		hHostB, err := store.OpenHome(hostLedgerB, false, "")
		if err != nil {
			t.Fatal(err)
		}
		gitHostPrivB := hHostB.PrivatePath()
		hHostB.Close()
		if !strings.Contains(filepath.ToSlash(gitHostPrivB), "/sula-bio/e/"+hostCfgB.EntityID) {
			t.Fatalf("S0-B Case B setup: expected git common-dir PrivatePath, got %q", gitHostPrivB)
		}
		gitInboxDir := filepath.Join(gitHostPrivB, "unattributed_inbox")
		if err := os.MkdirAll(gitInboxDir, 0o700); err != nil {
			t.Fatal(err)
		}
		projLedgerB := filepath.Join(baseB, "projB", ".sula-bio")
		cfgProjB := initLedger(t, svcB, projLedgerB, "project", "proj-b")
		hProjB, err := store.OpenHome(projLedgerB, true, "")
		if err != nil {
			t.Fatal(err)
		}
		defer hProjB.Close()
		const srefGit = "cccccccccccccccccccccccccccc2222"
		trB, err := svcB.SessionAppend(ctx, hProjB, cfgProjB.EntityID, SessionAppendInput{
			SessionID: "sess-git-inbox", Role: "user",
			Content: "GIT_HOST_INBOX_SECRET_BETA", SpoolRef: srefGit,
			Provenance: "told:human", IdempotencyKey: "p9-s0b-b1",
		})
		if err != nil {
			t.Fatal(err)
		}
		gitInboxFile := filepath.Join(gitInboxDir, srefGit+".json")
		if err := os.WriteFile(gitInboxFile, []byte(`{"spool_ref":"`+srefGit+`","turn":{"content":"GIT_HOST_INBOX_SECRET_BETA"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := svcB.Purge(ctx, hProjB, cfgProjB.EntityID, PurgeInput{
			TurnIDs: []string{trB.TurnID}, ReasonClass: "secret_leak", By: "actor:local",
		}); err != nil {
			t.Fatalf("S0-B Case B: Purge failed: %v", err)
		}
		if _, stErr := os.Stat(gitInboxFile); !errors.Is(stErr, os.ErrNotExist) {
			t.Fatalf("S0-B Case B VIOLATION: Git common-dir host unattributed_inbox copy was NOT scrubbed! stat err=%v", stErr)
		}
		if hasPurgeInProgressMarker(hProjB) {
			t.Fatalf("S0-B Case B: purge marker should be cleared after Git common-dir inbox scrub")
		}

		// Case C: Corrupt host bio.json and corrupt placement.json MUST fail closed and preserve quarantine!
		baseC := isolateHP2Env(t)
		svcC := &Service{BlocklistPath: filepath.Join(baseC, "absent")}
		homeC := filepath.Join(baseC, "home")
		cfgDirC := filepath.Join(baseC, "sula-config")
		hostLedgerC := filepath.Join(homeC, ".sula-bio")
		_ = initLedger(t, svcC, hostLedgerC, "machine", "host-corrupt")
		projLedgerC := filepath.Join(baseC, "projC", ".sula-bio")
		cfgProjC := initLedger(t, svcC, projLedgerC, "project", "proj-c")
		hProjC, err := store.OpenHome(projLedgerC, true, "")
		if err != nil {
			t.Fatal(err)
		}
		defer hProjC.Close()
		trC, err := svcC.SessionAppend(ctx, hProjC, cfgProjC.EntityID, SessionAppendInput{
			SessionID: "sess-corrupt-host", Role: "user",
			Content: "CORRUPT_HOST_SECRET", Provenance: "told:human", IdempotencyKey: "p9-s0b-c1",
		})
		if err != nil {
			t.Fatal(err)
		}
		// Plant pending v1 marker so we verify quarantine is preserved on failure.
		if err := os.MkdirAll(hProjC.CachePath(), 0o700); err != nil {
			t.Fatal(err)
		}
		v1C := []byte(fmt.Sprintf(`{"version":1,"entity_id":%q,"turns":[%q]}`, cfgProjC.EntityID, trC.TurnID))
		if err := os.WriteFile(filepath.Join(hProjC.CachePath(), purgeInProgressFileName), v1C, 0o600); err != nil {
			t.Fatal(err)
		}
		origHostBio, err := os.ReadFile(filepath.Join(hostLedgerC, "bio.json"))
		if err != nil {
			t.Fatal(err)
		}
		// Corrupt host bio.json -> Purge MUST fail closed and keep quarantine!
		if err := os.WriteFile(filepath.Join(hostLedgerC, "bio.json"), []byte("{not-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, pErr := svcC.Purge(ctx, hProjC, cfgProjC.EntityID, PurgeInput{
			TurnIDs: []string{trC.TurnID}, ReasonClass: "secret_leak", By: "actor:local",
		}); pErr == nil {
			t.Fatalf("S0-B Case C VIOLATION: Purge succeeded despite corrupt host bio.json!")
		}
		if !hasPurgeInProgressMarker(hProjC) {
			t.Fatalf("S0-B Case C VIOLATION: marker cleared despite corrupt host bio.json!")
		}
		// Restore host bio.json, corrupt placement.json -> Purge MUST fail closed and keep quarantine!
		if err := os.WriteFile(filepath.Join(hostLedgerC, "bio.json"), origHostBio, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(cfgDirC, 0o700); err != nil {
			t.Fatal(err)
		}
		placePathC := filepath.Join(cfgDirC, "placement.json")
		if err := os.WriteFile(placePathC, []byte("{corrupt-placement"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, pErr := svcC.Purge(ctx, hProjC, cfgProjC.EntityID, PurgeInput{
			TurnIDs: []string{trC.TurnID}, ReasonClass: "secret_leak", By: "actor:local",
		}); pErr == nil {
			t.Fatalf("S0-B Case C VIOLATION: Purge succeeded despite corrupt placement.json!")
		}
		if !hasPurgeInProgressMarker(hProjC) {
			t.Fatalf("S0-B Case C VIOLATION: marker cleared despite corrupt placement.json!")
		}
		// Remove corrupt placement.json -> Purge succeeds and clears quarantine!
		_ = os.Remove(placePathC)
		if _, pErr := svcC.Purge(ctx, hProjC, cfgProjC.EntityID, PurgeInput{
			TurnIDs: []string{trC.TurnID}, ReasonClass: "secret_leak", By: "actor:local",
		}); pErr != nil {
			t.Fatalf("S0-B Case C: Purge failed after repairing host config: %v", pErr)
		}
		if hasPurgeInProgressMarker(hProjC) {
			t.Fatalf("S0-B Case C: quarantine marker still present after repair & retry")
		}
	})

	// === 3. B2 S1: Exact target-set equality prevents A -> A+B deadlock & rejects v0 empty entity_id ===
	t.Run("B2S1_ExactTargetEqualityAndV0EmptyEID", func(t *testing.T) {
		base := isolateHP2Env(t)
		svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
		dir := filepath.Join(base, "proj", ".sula-bio")
		cfg := initLedger(t, svc, dir, "project", "p9-b2s1")
		h, err := store.OpenHome(dir, true, "")
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		eA, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
			Kind: "fact", Topic: "ops", Title: "Entry A", Body: "SECRET_A_BODY",
			SourceType: "told:human", IdempotencyKey: "p9-b2s1-a",
		})
		if err != nil {
			t.Fatal(err)
		}
		eB, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
			Kind: "fact", Topic: "ops", Title: "Entry B", Body: "SECRET_B_BODY",
			SourceType: "told:human", IdempotencyKey: "p9-b2s1-b",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(h.CachePath(), 0o700); err != nil {
			t.Fatal(err)
		}
		cacheMarkerPath := filepath.Join(h.CachePath(), purgeInProgressFileName)
		privMarkerPath := filepath.Join(h.PrivatePath(), purgeInProgressFileName)

		// (a) Legacy v0 marker with empty entity_id MUST fail closed without clearing marker!
		if err := os.WriteFile(cacheMarkerPath, []byte(fmt.Sprintf(`{"entity_id":"","entries":[%q]}`, eA.ID)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, pErr := svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
			EntryIDs: []string{eA.ID}, ReasonClass: "secret_leak", By: "actor:local",
		}); pErr == nil || ErrorPayload(pErr).Code != ErrPurgeIncomplete {
			t.Fatalf("B2 S1 VIOLATION: v0 marker with empty entity_id was accepted! err=%v", pErr)
		}
		if _, stErr := os.Stat(cacheMarkerPath); stErr != nil {
			t.Fatalf("B2 S1 VIOLATION: v0 empty-eid marker was removed: %v", stErr)
		}

		// (b) Legacy CachePath v1 marker A exists -> Purge(A+B) MUST fail closed BEFORE
		// writing PrivateRoot marker A+B and BEFORE mutating B!
		if err := os.WriteFile(cacheMarkerPath, []byte(fmt.Sprintf(`{"version":1,"entity_id":%q,"entries":[%q]}`, cfg.EntityID, eA.ID)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, pErr := svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
			EntryIDs: []string{eA.ID, eB.ID}, ReasonClass: "secret_leak", By: "actor:local",
		}); pErr == nil || ErrorPayload(pErr).Code != ErrPurgeIncomplete {
			t.Fatalf("B2 S1 VIOLATION: Purge(A+B) expanded pending legacy marker A! err=%v", pErr)
		}
		if _, stErr := os.Stat(privMarkerPath); !errors.Is(stErr, os.ErrNotExist) {
			t.Fatalf("B2 S1 VIOLATION: PrivateRoot marker was written on rejected A+B expansion! stat err=%v", stErr)
		}
		// Verify B is completely untouched on disk, then retry Purge(A) cleanly, then Purge(B) cleanly!
		if _, pErr := svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
			EntryIDs: []string{eA.ID}, ReasonClass: "secret_leak", By: "actor:local",
		}); pErr != nil {
			t.Fatalf("B2 S1: exact-target retry Purge(A) failed: %v", pErr)
		}
		if hasPurgeInProgressMarker(h) {
			t.Fatalf("B2 S1: marker still present after exact-target Purge(A)")
		}
		ents, err := EnumerateEntries(h.Root(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, ent := range ents {
			if ent.ID == eB.ID && ent.Erased {
				t.Fatalf("B2 S1 VIOLATION: entry B was mutated during rejected A+B expansion or A retry!")
			}
		}
		if _, pErr := svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
			EntryIDs: []string{eB.ID}, ReasonClass: "secret_leak", By: "actor:local",
		}); pErr != nil {
			t.Fatalf("B2 S1: subsequent Purge(B) failed: %v", pErr)
		}
	})

	// === 4. S1-5: Persisted SBID02 delta + >520 SID multi-cue Associate skips over-budget uncached
	//     SIDs via `continue` so already-cached trailing SIDs still get scored ===
	t.Run("S15_PersistedDeltaAndCachedTrailingSIDContinue", func(t *testing.T) {
		base := isolateHP2Env(t)
		now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
		svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
		dir := filepath.Join(base, "proj", ".sula-bio")
		cfg := initLedger(t, svc, dir, "project", "p9-s15")
		h, err := store.OpenHome(dir, true, "")
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		// Build 525 base sessions + warm index so persisted SBID02 delta path is exercised.
		// SID 0000 is OLDEST (last in newest-first candidate order) and contains BOTH Cue1PrimeToken
		// and Cue2OverlapToken so Cue 1 caches it and Cue 2 encounters it AFTER hitting the 512 cap!
		const totalBase = 525
		bulk := make([]SessionBulkGroup, 0, totalBase)
		for i := 0; i < totalBase; i++ {
			sid := fmt.Sprintf("sess-p9-%04d", i)
			content := fmt.Sprintf("Cue2OverlapToken routine note %d in internal/p9/mod%04d.go", i, i)
			if i == 0 {
				content = "Cue1PrimeToken Cue2OverlapToken critical target in internal/p9/mod0000.go"
			}
			bulk = append(bulk, SessionBulkGroup{
				SessionID: sid,
				Turns: []SessionAppendInput{{
					SessionID:      sid,
					Role:           "user",
					Content:        content,
					Timestamp:      now.Add(time.Duration(i) * time.Second).Format(time.RFC3339),
					Provenance:     "told:human",
					IdempotencyKey: fmt.Sprintf("p9-s15-%d", i),
				}},
			})
		}
		if _, err := svc.SessionImportBulk(ctx, h, cfg.EntityID, bulk); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
			t.Fatal(err)
		}
		// Append 2 MORE sessions so persisted SBID02 delta segments exist on disk (not compacted into base).
		const deltaSIDs = 2
		for d := 0; d < deltaSIDs; d++ {
			sid := fmt.Sprintf("sess-p9-delta-%02d", d)
			if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
				SessionID:      sid,
				Role:           "user",
				Content:        fmt.Sprintf("Cue2OverlapToken delta addition %d in internal/p9/delta%d.go", d, d),
				Timestamp:      now.Add(time.Duration(totalBase+d+1) * time.Second).Format(time.RFC3339),
				Provenance:     "told:human",
				IdempotencyKey: fmt.Sprintf("p9-s15-delta-%d", d),
			}); err != nil {
				t.Fatal(err)
			}
		}
		manifest, mErr := readIndexManifest(h)
		if mErr != nil || len(manifest.DeltaSegments) < 1 {
			t.Fatalf("S1-5 setup: expected persisted SBID02 delta segments >= 1, got err=%v manifest=%+v", mErr, manifest)
		}
		beforeOpens := telJSONLFilesOpened.Load()
		aRes, err := svc.Associate(ctx, h, cfg, AssociateOptions{
			Cues:            []string{"Cue1PrimeToken", "Cue2OverlapToken"},
			Limit:           10,
			ExcludeLowTrust: false,
		}, false)
		if err != nil {
			t.Fatalf("S1-5 Associate failed: %v", err)
		}
		opened := telJSONLFilesOpened.Load() - beforeOpens
		if opened > int64(deltaSIDs+512) {
			t.Fatalf("S1-5 VIOLATION: opened %d JSONL files > deltaSIDs(%d)+512 budget", opened, deltaSIDs)
		}
		foundZero := false
		for _, it := range aRes.Items {
			if strings.Contains(it.Ref, "sess-p9-0000") || strings.Contains(it.ID, "sess-p9-0000") {
				foundZero = true
				break
			}
		}
		if !foundZero {
			t.Fatalf("S1-5 VIOLATION: already-cached trailing SID sess-p9-0000 was dropped after 512 budget hit! items=%+v", aRes.Items)
		}
	})

	// === 5. S1-7: parseSessionFileFast rejects fractional/scientific turn_seq and invalid chain_hash/turn_id ===
	t.Run("S17_FastParseExactIntSeqAndHex64Digests", func(t *testing.T) {
		base := isolateHP2Env(t)
		svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
		dir := filepath.Join(base, "proj", ".sula-bio")
		cfg := initLedger(t, svc, dir, "project", "p9-s17")
		h, err := store.OpenHome(dir, true, "")
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
			SessionID: "sess-s17-strict", Role: "user", Content: "Valid baseline turn.",
			Provenance: "told:human", IdempotencyKey: "p9-s17-1",
		}); err != nil {
			t.Fatal(err)
		}
		metas, err := scanSessionFilesMeta(h.SessionsRoot())
		if err != nil || len(metas) != 1 {
			t.Fatalf("expected 1 session, got %d err=%v", len(metas), err)
		}
		validRaw, err := store.ReadRegularBounded(h.SessionsRoot(), metas[0].RelPath, MaxSessionFileBytes+1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseSessionFileFast(validRaw, cfg.EntityID, "sess-s17-strict"); err != nil {
			t.Fatalf("valid baseline session failed parseSessionFileFast: %v", err)
		}
		badCases := []struct {
			name string
			mut  func(string) string
		}{
			{"fractional_turn_seq", func(s string) string { return strings.Replace(s, `"turn_seq":1`, `"turn_seq":1.5`, 1) }},
			{"scientific_turn_seq", func(s string) string { return strings.Replace(s, `"turn_seq":1`, `"turn_seq":1e0`, 1) }},
			{"short_chain_hash", func(s string) string {
				i := strings.Index(s, `"chain_hash":"sha256:`)
				j := strings.Index(s[i+len(`"chain_hash":"`):], `"`)
				return s[:i] + `"chain_hash":"sha256:abcd"` + s[i+len(`"chain_hash":"`)+j+1:]
			}},
			{"nonhex_chain_hash", func(s string) string {
				i := strings.Index(s, `"chain_hash":"sha256:`)
				j := strings.Index(s[i+len(`"chain_hash":"`):], `"`)
				return s[:i] + `"chain_hash":"sha256:` + strings.Repeat("g", 64) + `"` + s[i+len(`"chain_hash":"`)+j+1:]
			}},
			{"bad_turn_id", func(s string) string {
				i := strings.Index(s, `"turn_id":"sk-`)
				j := strings.Index(s[i+len(`"turn_id":"`):], `"`)
				return s[:i] + `"turn_id":"sk-short"` + s[i+len(`"turn_id":"`)+j+1:]
			}},
		}
		for _, bc := range badCases {
			mutated := []byte(bc.mut(string(validRaw)))
			if _, fErr := parseSessionFileFast(mutated, cfg.EntityID, "sess-s17-strict"); fErr == nil || ErrorPayload(fErr).Code != ErrSessionCorrupt {
				t.Fatalf("S1-7 VIOLATION (%s): parseSessionFileFast did not fail with ErrSessionCorrupt! err=%v", bc.name, fErr)
			}
		}
	})
}

// TestPhase10S0BCounterexamplesAndS15ControlledBudgetContinue covers the final
// Phase 10 static-GO findings from astra-p9-go-verdict.md:
//   - S0-B Counterexample 1: External-by-EID Host with 1-char tampered bio.json entity_id
//     (valid canonical JSON, genesis unchanged) MUST fail closed via LoadEntityConfig
//     BEFORE writing a v2 marker or mutating T (both with legacy v1 marker & fresh Purge).
//   - S0-B Counterexample 2: Git worktree commondir Host with empty OR symlinked commondir
//     MUST fail closed via ResolvePrivateRootStrictForPurge BEFORE writing a v2 marker or
//     mutating T (never walking past or falling back to colocated), and after repair MUST
//     scrub the real commondir unattributed_inbox copy before clearing markers.
//   - S1-5 Deterministic proof: Controlled maxUniqueSIDOpens=1 proves BOTH plan-gated
//     (:905-907) and lexical (:1107-1109) Associate loops skip budget-rejected uncached
//     SIDs via `continue` and still add Cue 2's score to already-cached trailing SIDs
//     (reverting either `continue` to `break` deterministically fails this test).
func TestPhase10S0BCounterexamplesAndS15ControlledBudgetContinue(t *testing.T) {
	ctx := context.Background()
	initLedger := func(t *testing.T, svc *Service, dir, kind, name string) ConfigV3 {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
			t.Fatal(err)
		}
		cfg, err := svc.InitializeV3WithOptions(ctx, dir, ConfigV3{
			DisplayName: name, EntityKind: kind, AttachedTo: Attachment{Type: "directory", Path: ".."},
		}, InitV3Options{NoGit: true})
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}

	// === 1. S0-B Counterexample 1: 1-char tampered Host bio.json entity_id ===
	t.Run("S0B_Counterexample1_TamperedHostEID2Derivation", func(t *testing.T) {
		for _, withV1 := range []bool{true, false} {
			name := "fresh"
			if withV1 {
				name = "with_v1_marker"
			}
			t.Run(name, func(t *testing.T) {
				base := isolateHP2Env(t)
				svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
				homeDir := filepath.Join(base, "home")
				cfgDir := filepath.Join(base, "sula-config")
				dataDir := filepath.Join(base, "sula-data")
				if err := os.MkdirAll(cfgDir, 0o700); err != nil {
					t.Fatal(err)
				}
				hostLedger := filepath.Join(homeDir, ".sula-bio")
				hostCfg := initLedger(t, svc, hostLedger, "machine", "host-p10-c1")
				// External-by-EID placement ONLY for real host EID.
				placeJSON := fmt.Sprintf(`{"rules":[{"mode":"external","entity_id":%q}]}`, hostCfg.EntityID)
				if err := os.WriteFile(filepath.Join(cfgDir, "placement.json"), []byte(placeJSON), 0o600); err != nil {
					t.Fatal(err)
				}
				extInboxDir := filepath.Join(dataDir, "e", hostCfg.EntityID, "unattributed_inbox")
				if err := os.MkdirAll(extInboxDir, 0o700); err != nil {
					t.Fatal(err)
				}
				projLedger := filepath.Join(base, "proj", ".sula-bio")
				projCfg := initLedger(t, svc, projLedger, "project", "proj-p10-c1")
				hProj, err := store.OpenHome(projLedger, true, "")
				if err != nil {
					t.Fatal(err)
				}
				defer hProj.Close()
				const sref = "dddddddddddddddddddddddddddd1001"
				tr, err := svc.SessionAppend(ctx, hProj, projCfg.EntityID, SessionAppendInput{
					SessionID: "sess-p10-c1", Role: "user",
					Content: "P10_C1_EXT_HOST_SECRET", SpoolRef: sref,
					Provenance: "told:human", IdempotencyKey: "p10-c1-t1",
				})
				if err != nil {
					t.Fatal(err)
				}
				inboxFile := filepath.Join(extInboxDir, sref+".json")
				if err := os.WriteFile(inboxFile, []byte(`{"spool_ref":"`+sref+`","turn":{"content":"P10_C1_EXT_HOST_SECRET"}}`), 0o600); err != nil {
					t.Fatal(err)
				}
				v1Path := filepath.Join(hProj.CachePath(), purgeInProgressFileName)
				v2Path := filepath.Join(hProj.PrivatePath(), purgeInProgressFileName)
				if withV1 {
					if err := os.MkdirAll(hProj.CachePath(), 0o700); err != nil {
						t.Fatal(err)
					}
					v1JSON := []byte(fmt.Sprintf(`{"version":1,"entity_id":%q,"turns":[%q]}`, projCfg.EntityID, tr.TurnID))
					if err := os.WriteFile(v1Path, v1JSON, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				// Flip 1 valid base32 character of entity_id in host bio.json while preserving canonical JCS + LF!
				hostBioPath := filepath.Join(hostLedger, "bio.json")
				origBio, err := os.ReadFile(hostBioPath)
				if err != nil {
					t.Fatal(err)
				}
				eidChars := []byte(hostCfg.EntityID)
				if eidChars[len(eidChars)-1] == 'a' {
					eidChars[len(eidChars)-1] = 'b'
				} else {
					eidChars[len(eidChars)-1] = 'a'
				}
				tamperedEID := string(eidChars)
				tamperedBio := bytes.Replace(origBio, []byte(`"`+hostCfg.EntityID+`"`), []byte(`"`+tamperedEID+`"`), 1)
				if bytes.Equal(origBio, tamperedBio) {
					t.Fatal("failed to tamper entity_id in host bio.json")
				}
				if err := os.WriteFile(hostBioPath, tamperedBio, 0o600); err != nil {
					t.Fatal(err)
				}
				// Purge MUST fail closed BEFORE writing v2 marker or mutating turn T!
				if _, pErr := svc.Purge(ctx, hProj, projCfg.EntityID, PurgeInput{
					TurnIDs: []string{tr.TurnID}, ReasonClass: "secret_leak", By: "actor:local",
				}); pErr == nil {
					t.Fatalf("S0-B Counterexample 1 VIOLATION: Purge succeeded with 1-char tampered host entity_id!")
				}
				if withV1 {
					if _, stErr := os.Stat(v1Path); stErr != nil {
						t.Fatalf("S0-B C1 VIOLATION: legacy v1 marker was removed on tampered host identity: %v", stErr)
					}
				}
				if _, stErr := os.Stat(v2Path); !errors.Is(stErr, os.ErrNotExist) {
					t.Fatalf("S0-B C1 VIOLATION: PrivateRoot v2 marker written despite tampered host identity! stat err=%v", stErr)
				}
				// Turn T must remain active (unmutated) and external inbox file still present.
				allSess, sErr := LoadAllSessions(hProj, projCfg)
				if sErr != nil || len(allSess) != 1 || len(allSess[0].Turns) != 1 || allSess[0].Turns[0].Erased {
					t.Fatalf("S0-B C1 VIOLATION: turn T was mutated despite tampered host identity! sess=%+v err=%v", allSess, sErr)
				}
				if _, stErr := os.Stat(inboxFile); stErr != nil {
					t.Fatalf("S0-B C1: external inbox file unexpectedly missing before repair: %v", stErr)
				}
				// Restore real host bio.json and retry -> external inbox MUST be scrubbed & markers cleared!
				if err := os.WriteFile(hostBioPath, origBio, 0o600); err != nil {
					t.Fatal(err)
				}
				if _, pErr := svc.Purge(ctx, hProj, projCfg.EntityID, PurgeInput{
					TurnIDs: []string{tr.TurnID}, ReasonClass: "secret_leak", By: "actor:local",
				}); pErr != nil {
					t.Fatalf("S0-B C1: Purge retry after restoring host bio.json failed: %v", pErr)
				}
				if _, stErr := os.Stat(inboxFile); !errors.Is(stErr, os.ErrNotExist) {
					t.Fatalf("S0-B C1 VIOLATION: external host inbox copy was NOT scrubbed on retry! stat err=%v", stErr)
				}
				if hasPurgeInProgressMarker(hProj) {
					t.Fatalf("S0-B C1: purge marker still present after clean retry")
				}
				allSess2, sErr2 := LoadAllSessions(hProj, projCfg)
				if sErr2 != nil || len(allSess2) != 1 || !allSess2[0].Turns[0].Erased {
					t.Fatalf("S0-B C1: turn T should be erased after clean retry: sess=%+v err=%v", allSess2, sErr2)
				}
			})
		}
	})

	// === 2. S0-B Counterexample 2: Git worktree Host with empty OR symlinked commondir ===
	t.Run("S0B_Counterexample2_GitWorktreeBrokenCommondir", func(t *testing.T) {
		for _, withV1 := range []bool{true, false} {
			name := "fresh"
			if withV1 {
				name = "with_v1_marker"
			}
			t.Run(name, func(t *testing.T) {
				base := isolateHP2Env(t)
				svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
				mainGitDir := filepath.Join(base, "main-repo", ".git")
				wtGitDir := filepath.Join(mainGitDir, "worktrees", "host-wt")
				if err := os.MkdirAll(wtGitDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(mainGitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(wtGitDir, "HEAD"), []byte("ref: refs/heads/host-wt\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				commondirPath := filepath.Join(wtGitDir, "commondir")
				if err := os.WriteFile(commondirPath, []byte("../..\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				homeDir := filepath.Join(base, "home")
				if err := os.MkdirAll(homeDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(homeDir, ".git"), []byte("gitdir: "+wtGitDir+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				hostLedger := filepath.Join(homeDir, ".sula-bio")
				hostCfg := initLedger(t, svc, hostLedger, "machine", "host-p10-c2")
				hHost, err := store.OpenHome(hostLedger, false, "")
				if err != nil {
					t.Fatal(err)
				}
				gitInboxDir := filepath.Join(hHost.PrivatePath(), "unattributed_inbox")
				hHost.Close()
				if !strings.Contains(filepath.ToSlash(gitInboxDir), "/sula-bio/e/"+hostCfg.EntityID+"/unattributed_inbox") {
					t.Fatalf("S0-B C2 setup: expected git common-dir inbox path, got %q", gitInboxDir)
				}
				if err := os.MkdirAll(gitInboxDir, 0o700); err != nil {
					t.Fatal(err)
				}
				projLedger := filepath.Join(base, "proj", ".sula-bio")
				projCfg := initLedger(t, svc, projLedger, "project", "proj-p10-c2")
				hProj, err := store.OpenHome(projLedger, true, "")
				if err != nil {
					t.Fatal(err)
				}
				defer hProj.Close()
				const sref = "eeeeeeeeeeeeeeeeeeeeeeeeeeee2002"
				tr, err := svc.SessionAppend(ctx, hProj, projCfg.EntityID, SessionAppendInput{
					SessionID: "sess-p10-c2", Role: "user",
					Content: "P10_C2_GIT_COMMON_SECRET", SpoolRef: sref,
					Provenance: "told:human", IdempotencyKey: "p10-c2-t1",
				})
				if err != nil {
					t.Fatal(err)
				}
				inboxFile := filepath.Join(gitInboxDir, sref+".json")
				if err := os.WriteFile(inboxFile, []byte(`{"spool_ref":"`+sref+`","turn":{"content":"P10_C2_GIT_COMMON_SECRET"}}`), 0o600); err != nil {
					t.Fatal(err)
				}
				v1Path := filepath.Join(hProj.CachePath(), purgeInProgressFileName)
				v2Path := filepath.Join(hProj.PrivatePath(), purgeInProgressFileName)
				if withV1 {
					if err := os.MkdirAll(hProj.CachePath(), 0o700); err != nil {
						t.Fatal(err)
					}
					v1JSON := []byte(fmt.Sprintf(`{"version":1,"entity_id":%q,"turns":[%q]}`, projCfg.EntityID, tr.TurnID))
					if err := os.WriteFile(v1Path, v1JSON, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				assertBlocked := func(label string) {
					t.Helper()
					if _, pErr := svc.Purge(ctx, hProj, projCfg.EntityID, PurgeInput{
						TurnIDs: []string{tr.TurnID}, ReasonClass: "secret_leak", By: "actor:local",
					}); pErr == nil {
						t.Fatalf("S0-B C2 (%s) VIOLATION: Purge silently fell back to colocated despite broken commondir!", label)
					}
					if withV1 {
						if _, stErr := os.Stat(v1Path); stErr != nil {
							t.Fatalf("S0-B C2 (%s) VIOLATION: v1 marker removed: %v", label, stErr)
						}
					}
					if _, stErr := os.Stat(v2Path); !errors.Is(stErr, os.ErrNotExist) {
						t.Fatalf("S0-B C2 (%s) VIOLATION: v2 marker written despite broken commondir! stat err=%v", label, stErr)
					}
					allSess, sErr := LoadAllSessions(hProj, projCfg)
					if sErr != nil || len(allSess) != 1 || allSess[0].Turns[0].Erased {
						t.Fatalf("S0-B C2 (%s) VIOLATION: turn T mutated despite broken commondir!", label)
					}
					if _, stErr := os.Stat(inboxFile); stErr != nil {
						t.Fatalf("S0-B C2 (%s): inbox file unexpectedly missing: %v", label, stErr)
					}
				}
				// 2a: Empty commondir file -> MUST fail closed (never walk past or fall back to colocated)!
				if err := os.WriteFile(commondirPath, []byte(""), 0o600); err != nil {
					t.Fatal(err)
				}
				assertBlocked("empty_commondir")

				// 2b: Symlinked commondir file -> MUST fail closed!
				if runtime.GOOS != "windows" {
					realTarget := filepath.Join(base, "real-commondir-val")
					if err := os.WriteFile(realTarget, []byte("../..\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					_ = os.Remove(commondirPath)
					if err := os.Symlink(realTarget, commondirPath); err != nil {
						t.Fatal(err)
					}
					assertBlocked("symlink_commondir")
					_ = os.Remove(commondirPath)
				}

				// Restore valid regular commondir -> retry MUST scrub git commondir inbox & clear markers!
				if err := os.WriteFile(commondirPath, []byte("../..\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if _, pErr := svc.Purge(ctx, hProj, projCfg.EntityID, PurgeInput{
					TurnIDs: []string{tr.TurnID}, ReasonClass: "secret_leak", By: "actor:local",
				}); pErr != nil {
					t.Fatalf("S0-B C2: Purge retry after restoring commondir failed: %v", pErr)
				}
				if _, stErr := os.Stat(inboxFile); !errors.Is(stErr, os.ErrNotExist) {
					t.Fatalf("S0-B C2 VIOLATION: git commondir host inbox copy was NOT scrubbed on retry! stat err=%v", stErr)
				}
				if hasPurgeInProgressMarker(hProj) {
					t.Fatalf("S0-B C2: purge marker still present after clean retry")
				}
				allSess2, sErr2 := LoadAllSessions(hProj, projCfg)
				if sErr2 != nil || len(allSess2) != 1 || !allSess2[0].Turns[0].Erased {
					t.Fatalf("S0-B C2: turn T should be erased after clean retry: sess=%+v err=%v", allSess2, sErr2)
				}
			})
		}
	})

	// === 3. S1-5 Mutation-verified controlled-budget proof of `continue` vs `break` in BOTH loops ===
	t.Run("S15_ControlledBudgetContinueInPlanAndLexicalLoops", func(t *testing.T) {
		t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

		assertNoSymbols := func(t *testing.T, texts ...string) {
			t.Helper()
			for _, txt := range texts {
				if anchors := ExtractTextAnchors(txt); len(anchors) != 0 {
					t.Fatalf("S1-5 fixture invariant violated: %q extracted anchors %v (must be 0)", txt, anchors)
				}
			}
		}
		itemForRef := func(res AssociateResult, refSub string) (AssociationCandidate, bool) {
			for _, it := range res.Items {
				if strings.Contains(it.Ref, refSub) || strings.Contains(it.ID, refSub) {
					return it, true
				}
			}
			return AssociationCandidate{}, false
		}
		assertDenyBeforeScore := func(t *testing.T, label string, events []string, denyEv, scoreEv string) {
			t.Helper()
			denyIdx := -1
			for i, ev := range events {
				if ev == denyEv {
					denyIdx = i
					break
				}
			}
			if denyIdx < 0 {
				t.Fatalf("S1-5 %s: expected budget-deny event %q in %v", label, denyEv, events)
			}
			scoreAfter := -1
			for i := denyIdx + 1; i < len(events); i++ {
				if events[i] == scoreEv {
					scoreAfter = i
					break
				}
			}
			if scoreAfter < 0 {
				t.Fatalf("S1-5 %s VIOLATION: expected %q strictly AFTER %q (idx=%d), got events=%v", label, scoreEv, denyEv, denyIdx, events)
			}
		}

		// --- Sub-test A: Non-plan lexical loop (associate.go:1111-1126) ---
		t.Run("LexicalLoop", func(t *testing.T) {
			const (
				cue1    = "harbor lantern inventory"
				cue2    = "meadow timber schedule"
				filler1 = "orchard pebble blanket"
			)
			assertNoSymbols(t, cue1, cue2, filler1)

			base := isolateHP2Env(t)
			svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
			dir := filepath.Join(base, "proj-lex", ".sula-bio")
			cfg := initLedger(t, svc, dir, "project", "p10b-s15-lex")
			h, err := store.OpenHome(dir, true, "")
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			// Identical 2-turn structure & lengths so Cue 2 pre-selection score is 100% tied;
			// +10m timestamp puts sid-lex-distractor strictly BEFORE sid-lex-target in Cue 2.
			bulk := []SessionBulkGroup{
				{
					SessionID: "sid-lex-target",
					Turns: []SessionAppendInput{
						{
							SessionID: "sid-lex-target", Role: "user",
							Content:        cue1,
							Timestamp:      t0.Format(time.RFC3339),
							Provenance:     "told:human",
							IdempotencyKey: "p10b-lex-t1",
						},
						{
							SessionID: "sid-lex-target", Role: "user",
							Content:        cue2,
							Timestamp:      t0.Add(time.Minute).Format(time.RFC3339),
							Provenance:     "told:human",
							IdempotencyKey: "p10b-lex-t2",
						},
					},
				},
				{
					SessionID: "sid-lex-distractor",
					Turns: []SessionAppendInput{
						{
							SessionID: "sid-lex-distractor", Role: "user",
							Content:        filler1,
							Timestamp:      t0.Add(10 * time.Minute).Format(time.RFC3339),
							Provenance:     "told:human",
							IdempotencyKey: "p10b-lex-d1",
						},
						{
							SessionID: "sid-lex-distractor", Role: "user",
							Content:        cue2,
							Timestamp:      t0.Add(11 * time.Minute).Format(time.RFC3339),
							Provenance:     "told:human",
							IdempotencyKey: "p10b-lex-d2",
						},
					},
				},
			}
			if _, err := svc.SessionImportBulk(ctx, h, cfg.EntityID, bulk); err != nil {
				t.Fatal(err)
			}
			if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
				t.Fatal(err)
			}

			baseLex, err := svc.Associate(ctx, h, cfg, AssociateOptions{
				Cues: []string{cue1}, Limit: 5, ExcludeLowTrust: false, maxUniqueSIDOpens: 1,
			}, false)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := itemForRef(baseLex, "session:sid-lex-target#turn:1"); !ok {
				t.Fatalf("S1-5 lexical baseline missing turn:1: %+v", baseLex.Items)
			}
			baseT2, hasT2 := itemForRef(baseLex, "session:sid-lex-target#turn:2")
			if hasT2 && (baseT2.AnchorScore > 0 || slices.Contains(baseT2.MatchedCues, cue2)) {
				t.Fatalf("S1-5 lexical baseline turn:2 must not be directly seeded by Cue 1 alone: %+v", baseT2)
			}

			verifiedSessMemMu.Lock()
			clear(verifiedSessMem)
			verifiedSessMemMu.Unlock()
			var events []string
			beforeLex := telJSONLFilesOpened.Load()
			twoLex, err := svc.Associate(ctx, h, cfg, AssociateOptions{
				Cues: []string{cue1, cue2}, Limit: 5, ExcludeLowTrust: false,
				maxUniqueSIDOpens: 1, testLoopEvents: &events,
			}, false)
			if err != nil {
				t.Fatal(err)
			}
			if opened := telJSONLFilesOpened.Load() - beforeLex; opened != 1 {
				t.Fatalf("S1-5 lexical loop: expected exactly 1 unique SID open under budget=1, got %d (events=%v)", opened, events)
			}
			assertDenyBeforeScore(t, "lexical loop", events, "lex:deny:sid-lex-distractor", "lex:score:sid-lex-target")
			if _, leaked := itemForRef(twoLex, "sid-lex-distractor"); leaked {
				t.Fatalf("S1-5 lexical loop: over-budget sid-lex-distractor must not appear in results!")
			}
			t2Item, ok := itemForRef(twoLex, "session:sid-lex-target#turn:2")
			if !ok || t2Item.AnchorScore <= 0 || t2Item.Score <= baseT2.Score || !slices.Contains(t2Item.MatchedCues, cue2) {
				t.Fatalf("S1-5 lexical loop VIOLATION: already-cached sid-lex-target#turn:2 was NOT scored by Cue 2 after budget-denied distractor! baseT2=%+v twoT2=%+v events=%v", baseT2, t2Item, events)
			}
		})

		// --- Sub-test B: Plan-gated loop (associate.go:909-921) ---
		t.Run("PlanLoop", func(t *testing.T) {
			const (
				cue1    = "harbor lantern inventory"
				cue2    = "latest gateway timeout policy"
				filler1 = "orchard pebble blanket"
			)
			assertNoSymbols(t, cue1, cue2, filler1)

			base := isolateHP2Env(t)
			svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
			dir := filepath.Join(base, "proj-plan", ".sula-bio")
			cfg := initLedger(t, svc, dir, "project", "p10b-s15-plan")
			h, err := store.OpenHome(dir, true, "")
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			bulk := []SessionBulkGroup{
				{
					SessionID: "sid-plan-target",
					Turns: []SessionAppendInput{
						{
							SessionID: "sid-plan-target", Role: "user",
							Content:        cue1,
							Timestamp:      t0.Format(time.RFC3339),
							Provenance:     "told:human",
							IdempotencyKey: "p10b-plan-t1",
						},
						{
							SessionID: "sid-plan-target", Role: "user",
							Content:        cue2,
							Timestamp:      t0.Add(time.Minute).Format(time.RFC3339),
							Provenance:     "told:human",
							IdempotencyKey: "p10b-plan-t2",
						},
					},
				},
				{
					SessionID: "sid-plan-distractor",
					Turns: []SessionAppendInput{
						{
							SessionID: "sid-plan-distractor", Role: "user",
							Content:        filler1,
							Timestamp:      t0.Add(10 * time.Minute).Format(time.RFC3339),
							Provenance:     "told:human",
							IdempotencyKey: "p10b-plan-d1",
						},
						{
							SessionID: "sid-plan-distractor", Role: "user",
							Content:        cue2,
							Timestamp:      t0.Add(11 * time.Minute).Format(time.RFC3339),
							Provenance:     "told:human",
							IdempotencyKey: "p10b-plan-d2",
						},
					},
				},
			}
			if _, err := svc.SessionImportBulk(ctx, h, cfg.EntityID, bulk); err != nil {
				t.Fatal(err)
			}
			if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
				t.Fatal(err)
			}

			basePlan, err := svc.Associate(ctx, h, cfg, AssociateOptions{
				Cues: []string{cue1}, Limit: 5, ExcludeLowTrust: false, maxUniqueSIDOpens: 1,
			}, false)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := itemForRef(basePlan, "session:sid-plan-target#turn:1"); !ok {
				t.Fatalf("S1-5 plan baseline missing turn:1: %+v", basePlan.Items)
			}
			baseT2, hasT2 := itemForRef(basePlan, "session:sid-plan-target#turn:2")
			if hasT2 && (baseT2.AnchorScore > 0 || slices.Contains(baseT2.MatchedCues, cue2)) {
				t.Fatalf("S1-5 plan baseline turn:2 must not be directly seeded by Cue 1 alone: %+v", baseT2)
			}

			verifiedSessMemMu.Lock()
			clear(verifiedSessMem)
			verifiedSessMemMu.Unlock()
			var events []string
			beforePlan := telJSONLFilesOpened.Load()
			twoPlan, err := svc.Associate(ctx, h, cfg, AssociateOptions{
				Cues: []string{cue1, cue2}, Limit: 5, ExcludeLowTrust: false,
				maxUniqueSIDOpens: 1, testLoopEvents: &events,
			}, false)
			if err != nil {
				t.Fatal(err)
			}
			if opened := telJSONLFilesOpened.Load() - beforePlan; opened != 1 {
				t.Fatalf("S1-5 plan loop: expected exactly 1 unique SID open under budget=1, got %d (events=%v)", opened, events)
			}
			assertDenyBeforeScore(t, "plan loop", events, "plan:deny:sid-plan-distractor", "plan:score:sid-plan-target")
			if _, leaked := itemForRef(twoPlan, "sid-plan-distractor"); leaked {
				t.Fatalf("S1-5 plan loop: over-budget sid-plan-distractor must not appear in results!")
			}
			t2Item, ok := itemForRef(twoPlan, "session:sid-plan-target#turn:2")
			if !ok || t2Item.AnchorScore <= 0 || t2Item.Score <= baseT2.Score || !slices.Contains(t2Item.MatchedCues, cue2) {
				t.Fatalf("S1-5 plan loop VIOLATION: already-cached sid-plan-target#turn:2 was NOT scored by Cue 2 after budget-denied distractor! baseT2=%+v twoT2=%+v events=%v", baseT2, t2Item, events)
			}
		})
	})
}
