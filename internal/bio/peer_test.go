package bio

import (
	"path/filepath"
	"testing"
)

func TestPeerValidationAndEffectiveAccess(t *testing.T) {
	selfID := "e2w3ribeuoesyrvfty7h62lbh3pxsoc3pk"
	otherID := "e2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	thirdID := "e2bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	now := "2026-12-04T12:00:00Z"

	// Backward-compatible empty peers array.
	if err := ValidatePeers(selfID, []Peer{}); err != nil {
		t.Fatalf("empty peers should validate: %v", err)
	}
	if err := ValidatePeers(selfID, nil); err == nil {
		t.Fatal("nil peers should fail validation")
	}

	// Valid peer.
	valid := Peer{
		Alias:          "legal",
		EntityID:       otherID,
		Path:           filepath.Join(t.TempDir(), "legal", ".sula-bio"),
		OutboundAccess: PeerAccessReadOnly,
		InboundGrant:   PeerAccessReadOnly,
		UpdatedAt:      now,
		Why:            "authorized",
	}
	if err := ValidatePeers(selfID, []Peer{valid}); err != nil {
		t.Fatalf("valid peer rejected: %v", err)
	}

	// Reserved & invalid aliases.
	for _, badAlias := range []string{"here", "host", "all", "*", "@legal", "LEGAL", "-bad", "bad_alias", "with space"} {
		p := valid
		p.Alias = badAlias
		if err := ValidatePeers(selfID, []Peer{p}); err == nil {
			t.Fatalf("expected alias %q to be rejected", badAlias)
		}
	}

	// Self-peering forbidden.
	selfPeer := valid
	selfPeer.EntityID = selfID
	if err := ValidatePeers(selfID, []Peer{selfPeer}); err == nil {
		t.Fatal("self-peering should be rejected")
	}

	// Duplicate entity_id or duplicate alias.
	p2 := valid
	p2.EntityID = thirdID
	if err := ValidatePeers(selfID, []Peer{valid, p2}); err == nil {
		t.Fatal("duplicate alias should be rejected")
	}
	p2.Alias = "other"
	p2.EntityID = otherID
	if err := ValidatePeers(selfID, []Peer{valid, p2}); err == nil {
		t.Fatal("duplicate entity_id should be rejected")
	}

	// Relative or uncleaned path rejected.
	for _, badPath := range []string{"relative/.sula-bio", "/tmp/a/../b/.sula-bio", ""} {
		p := valid
		p.Path = badPath
		if err := ValidatePeers(selfID, []Peer{p}); err == nil {
			t.Fatalf("expected path %q to be rejected", badPath)
		}
	}

	// Effective access min(outbound, inbound).
	cases := []struct {
		out, in, want string
	}{
		{"none", "readwrite", "none"},
		{"readwrite", "none", "none"},
		{"readonly", "readonly", "readonly"},
		{"readwrite", "readonly", "readonly"},
		{"readonly", "readwrite", "readonly"},
		{"readwrite", "readwrite", "readwrite"},
	}
	for _, tc := range cases {
		if got := EffectivePeerAccess(tc.out, tc.in); got != tc.want {
			t.Fatalf("EffectivePeerAccess(%s,%s) = %s, want %s", tc.out, tc.in, got, tc.want)
		}
	}
}
