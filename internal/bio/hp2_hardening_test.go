package bio

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

func isolateHP2Env(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	t.Setenv("HOME", filepath.Join(base, "home"))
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
	if _, err := LoadEntriesCataloged(h, cfg, true); err == nil {
		t.Fatalf("expected tampered entry file to invalidate SBEC01 and fail verification")
	}

	// SBWI04 malicious pre-allocation & delta bounds tests.
	makeSBWI04 := func(numNodes, numAnchors uint64, extra func(*binWriter)) []byte {
		var w binWriter
		w.buf = append(w.buf, worldIndexBinMagic...)
		w.putUint64LE(0)
		w.putUint64LE(0)
		for i := 0; i < 6; i++ {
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
