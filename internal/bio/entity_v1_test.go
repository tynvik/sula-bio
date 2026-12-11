package bio

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("rng hardware fault") }

func TestEntityV1LifecycleAndVerification(t *testing.T) {
	ent, raw, err := NewEntityV1(NewEntityV1Options{
		InitialName: "my-service",
		Kind:        "project",
		CreatedAt:   "2026-12-09T12:00:00Z",
		Nonce:       strings.Repeat("a1", 32),
		Anchors: &AnchorsV1{
			GitRootCommits: []string{strings.Repeat("1", 40)},
		},
		Inception: &InceptionV1{
			Keys:               []string{"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"},
			NextDigest:         "sha256:" + strings.Repeat("b", 64),
			RequireFIDOForLaws: false,
			Threshold:          1,
		},
		Extra:        map[string]any{"x-grease-1a2b": "keep-top"},
		GenesisExtra: map[string]any{"x-grease-3c4d": "keep-genesis"},
	})
	if err != nil {
		t.Fatalf("NewEntityV1: %v", err)
	}
	if !IsEID2(ent.EntityID) {
		t.Fatalf("invalid eid2: %q", ent.EntityID)
	}
	if ent.Extra["x-grease-1a2b"] != "keep-top" || ent.Genesis.Extra["x-grease-3c4d"] != "keep-genesis" {
		t.Fatalf("unknown fields not preserved: top=%v genesis=%v", ent.Extra, ent.Genesis.Extra)
	}

	// Re-parsing exact bytes succeeds.
	parsed, err := ParseEntityV1(raw)
	if err != nil {
		t.Fatalf("ParseEntityV1 valid: %v", err)
	}
	if parsed.EntityID != ent.EntityID {
		t.Fatalf("eid2 mismatch: %s vs %s", parsed.EntityID, ent.EntityID)
	}

	// Mutating whitespace breaks byte-exact immutability.
	spaced := bytes.Replace(raw, []byte(`":"`), []byte(`": "`), 1)
	if bytes.Equal(spaced, raw) {
		spaced = bytes.Replace(raw, []byte(`","`), []byte(`", "`), 1)
	}
	if _, err := ParseEntityV1(spaced); ErrorPayload(err).Code != ErrEntityIdentityInvalid {
		t.Fatalf("non-canonical bio.json: want %s, got %v", ErrEntityIdentityInvalid, err)
	}

	// Tampering entity_id fails eid2 verification.
	tampered := bytes.Replace(raw, []byte(ent.EntityID), []byte("e2"+strings.Repeat("a", 32)), 1)
	if _, err := ParseEntityV1(tampered); ErrorPayload(err).Code != ErrEntityIdentityInvalid {
		t.Fatalf("tampered eid2: want %s, got %v", ErrEntityIdentityInvalid, err)
	}

	// Unrecognized crit fails closed with E_UNSUPPORTED_CRIT.
	withCrit := bytes.Replace(raw, []byte(`"crit":[]`), []byte(`"crit":["future-ext@2"]`), 1)
	if _, err := ParseEntityV1(withCrit); ErrorPayload(err).Code != ErrUnsupportedCrit {
		t.Fatalf("unknown crit: want %s, got %v", ErrUnsupportedCrit, err)
	}

	// Carrier anchor copy-inheritance detection.
	sameLive := AnchorsV1{GitRootCommits: []string{strings.Repeat("1", 40)}}
	if err := CheckCarrierAnchors(*ent.Genesis.Anchors, sameLive); err != nil {
		t.Fatalf("matching anchor rejected: %v", err)
	}
	disjointLive := AnchorsV1{GitRootCommits: []string{strings.Repeat("2", 40)}}
	if err := CheckCarrierAnchors(*ent.Genesis.Anchors, disjointLive); ErrorPayload(err).Code != ErrIdentityCopied {
		t.Fatalf("disjoint anchor: want %s, got %v", ErrIdentityCopied, err)
	}
}

func TestCSPRNGFailClosed(t *testing.T) {
	orig := randReader
	randReader = failingReader{}
	defer func() { randReader = orig }()

	if _, err := cryptoRandHex(16); ErrorPayload(err).Code != ErrCryptoRNG {
		t.Fatalf("expected %s on CSPRNG error, got %v", ErrCryptoRNG, err)
	}
	if _, _, err := NewEntityV1(NewEntityV1Options{
		InitialName: "fail-rng",
		Kind:        "project",
		CreatedAt:   "2026-12-09T12:00:00Z",
	}); ErrorPayload(err).Code != ErrCryptoRNG {
		t.Fatalf("NewEntityV1 on CSPRNG error: want %s, got %v", ErrCryptoRNG, err)
	}
}
