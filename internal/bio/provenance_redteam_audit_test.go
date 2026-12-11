package bio

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

// TestRedTeamS02FakeSigProvenanceForgery proves that passing bogus signer/sig
// strings to Service.Record MUST NOT mint "told:agent✓" or "told:human✓".
func TestRedTeamS02FakeSigProvenanceForgery(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	proj := filepath.Join(base, "proj")
	os.MkdirAll(proj, 0o700)
	ledger := filepath.Join(proj, ".sula-bio")
	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := svc.InitializeV3(ctx, ledger, ConfigV3{
		DisplayName: "prov-redteam", EntityKind: "project",
		LocalAttachment: true, AttachedTo: Attachment{Type: "path", Path: proj},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledger, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Attack 1: MCP channel with bogus signer & sig MUST NOT forge told:agent✓!
	rec, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Channel:        "mcp",
		SourceType:     "told:agent",
		Title:          "Forged signed agent entry",
		Body:           "Attempting to mint told:agent✓ with garbage sig",
		IdempotencyKey: "fake-sig-mcp-01",
		Signer:         "SHA256:fakefingerprint1234567890123456789012345678901",
		Sig:            "NOT_A_VALID_SSHSIG",
	})
	if err == nil {
		entries, _ := EnumerateEntries(h.Root(), cfg)
		for _, e := range entries {
			if e.ID == rec.ID && strings.HasSuffix(e.Provenance, "✓") {
				t.Fatalf("S0-2a EXPLOITED (MCP): bogus sig minted provenance=%q!", e.Provenance)
			}
		}
		t.Fatalf("S0-2a EXPLOITED (MCP): invalid sig was accepted without error (id=%s)", rec.ID)
	}

	// Attack 2: Non-interactive pipe channel with bogus signer & sig MUST NOT forge told:human✓!
	rec2, err2 := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Channel:        "pipe",
		SourceType:     "told:human",
		Title:          "Forged human entry over pipe",
		Body:           "Attempting to mint told:human✓ with garbage sig",
		IdempotencyKey: "fake-sig-pipe-01",
		Signer:         "SHA256:fakefingerprint1234567890123456789012345678901",
		Sig:            "NOT_A_VALID_SSHSIG",
	})
	if err2 == nil {
		t.Fatalf("S0-2a EXPLOITED (pipe): bogus sig minted told:human✓ (id=%s)", rec2.ID)
	}
}

// TestRedTeamS04LawControllerSigBypass proves that on a controller-protected
// ledger, ReadLawLedger MUST NOT enforce a law event bearing a forged "sig": "FAKE".
func TestRedTeamS04LawControllerSigBypass(t *testing.T) {
	base := t.TempDir()
	proj := filepath.Join(base, "proj")
	ledger := filepath.Join(proj, ".sula-bio")
	os.MkdirAll(ledger, 0o700)

	_, privCtrl, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, pubCtrlLine, fpCtrl := SignSSHSIGEd25519(privCtrl, []byte("seed"), SSHSIGNamespaceLawEvent)
	_, _, fpCtrl2 := SignSSHSIGEd25519(privCtrl, []byte("seed2"), SSHSIGNamespaceLawEvent)
	// Use a distinct second controller fingerprint for partial-pubkey check.
	_, privCtrl2, _ := ed25519.GenerateKey(rand.Reader)
	_, _, fpCtrl2 = SignSSHSIGEd25519(privCtrl2, []byte("seed2"), SSHSIGNamespaceLawEvent)

	nextDig := DomainSHA256Digest(DomainNextKeys, []byte(`{"keys":["`+fpCtrl+`"],"threshold":1}`))
	ent, bioRaw, err := NewEntityV1(NewEntityV1Options{
		InitialName: "law-ctrl-redteam",
		Kind:        "project",
		Inception: &InceptionV1{
			Keys:       []string{fpCtrl, fpCtrl2},
			Threshold:  1,
			NextDigest: nextDig,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(ledger, "FORMAT"), []byte(FormatHeaderV1), 0o600)
	os.WriteFile(filepath.Join(ledger, "bio.json"), bioRaw, 0o600)

	// Write controllers/pubkeys.json containing fpCtrl's real public key.
	os.MkdirAll(filepath.Join(ledger, "controllers"), 0o700)
	pkJSON, _ := json.Marshal(map[string]string{fpCtrl: pubCtrlLine})
	os.WriteFile(filepath.Join(ledger, "controllers", "pubkeys.json"), pkJSON, 0o600)

	// Attacker drops a forged law event claiming by=fpCtrl with garbage sig!
	w, _, rawLaw, err := BuildLawEventV4(ent.EntityID, LawOp{
		Action: "add",
		Scope:  "core",
		Text:   "EVIL FORGED STANDING LAW",
		Why:    "forged",
		Actor:  fpCtrl,
		Sig:    "FAKE_GARBAGE_NOT_EVEN_SSHSIG",
	}, nil, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	lawPath := filepath.Join(ledger, filepath.FromSlash(w.RelPath))
	os.MkdirAll(filepath.Dir(lawPath), 0o700)
	os.WriteFile(lawPath, rawLaw, 0o600)

	h, err := store.OpenHome(ledger, false, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	cfg, err := OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}

	led, err := ReadLawLedger(h, cfg)
	if err == nil && len(led.Rules) > 0 {
		t.Fatalf("S0-4 EXPLOITED: ReadLawLedger enforced forged law with garbage sig! rules=%+v", led.Rules)
	}

	// Also test partial PubKeys in EvaluateLawsDAG: fpCtrl2 is NOT in opts.PubKeys -> MUST NOT enforce!
	w2, _, _, err := BuildLawEventV4(ent.EntityID, LawOp{
		Action: "add",
		Scope:  "core",
		Text:   "EVIL PARTIAL PUBKEY BYPASS",
		Why:    "forged",
		Actor:  fpCtrl2,
		Sig:    "FAKE_GARBAGE_2",
	}, nil, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	led2, err2 := EvaluateLawsDAG([]LawEventWrapper{w2}, LawsVerifyOptions{
		ExpectedEID: ent.EntityID,
		Controllers: map[string]bool{fpCtrl: true, fpCtrl2: true},
		PubKeys:     map[string]string{fpCtrl: pubCtrlLine},
	})
	if err2 == nil && len(led2.Rules) > 0 {
		t.Fatalf("S0-4 EXPLOITED (partial PubKeys): EvaluateLawsDAG enforced forged law when signer pubkey was missing!")
	}
}

// TestRedTeamS21CatalogBinaryBoundsCheck proves that a small crafted SBEC01
// entry_catalog.bin claiming count=1<<20 MUST be rejected without allocating
// hundreds of megabytes.
func TestRedTeamS21CatalogBinaryBoundsCheck(t *testing.T) {
	// Construct a tiny 300-byte file with valid SBEC01 magic, entity_id,
	// shard[0].present=1, count=1000000 (impossible for a 300-byte payload),
	// and a valid trailing SHA-256 checksum!
	var buf bytes.Buffer
	buf.Write(entryCatalogMagic[:])
	_ = binary.Write(&buf, binary.LittleEndian, int64(123456789))
	eid := "e2abcdefghijklmnopqrstuvwxyz234567"
	writeBinStr(&buf, eid)
	writeBinStr(&buf, "gov-test")
	buf.WriteByte(1) // shard 0 present
	_ = binary.Write(&buf, binary.LittleEndian, int64(999))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(1_000_000)) // bogus huge count
	sum := sha256.Sum256(buf.Bytes())
	buf.Write(sum[:])

	p := filepath.Join(t.TempDir(), "entry_catalog.bin")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	// Verify readBinStrSlice rejects impossible count immediately without allocating.
	var sr bytes.Buffer
	_ = binary.Write(&sr, binary.LittleEndian, uint32(65536))
	if _, err := readBinStrSlice(bytes.NewReader(sr.Bytes())); err == nil {
		t.Fatal("readBinStrSlice unexpectedly succeeded")
	}
	if _, ok := loadEntryCatalogBinary(p, eid, "gov-test"); ok {
		t.Fatal("loadEntryCatalogBinary unexpectedly accepted truncated huge-count catalog")
	}
	runtime.ReadMemStats(&after)
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 4<<20 {
		t.Fatalf("S2-1 EXPLOITED: 300-byte crafted catalog pre-allocated %d bytes (> 4 MiB)!", delta)
	}
}
