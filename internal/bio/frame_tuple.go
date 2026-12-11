package bio

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"strings"
)

// Normative Standard 1.0 Domain Tags (SPEC-1.0 §2.3).
const (
	DomainGenesis         = "sula-bio/genesis@1"
	DomainIdemKey         = "sula-bio/idem-key@4"
	DomainContent         = "sula-bio/content@4"
	DomainOp              = "sula-bio/op@4"
	DomainEntry           = "sula-bio/entry@4"
	DomainErasure         = "sula-bio/erasure@1"
	DomainErasureNote     = "sula-bio/erasure-note@1"
	DomainLawEvent        = "sula-bio/law-event@4"
	DomainLawRev          = "sula-bio/law-rev@4"
	DomainTurnKey         = "sula-bio/turn-key@2"
	DomainTurnContent     = "sula-bio/turn-content@2"
	DomainSessionGenesis  = "sula-bio/session-genesis@2"
	DomainSessionTurn     = "sula-bio/session-turn@2"
	DomainControllerEvent = "sula-bio/controller-event@1"
	DomainNextKeys        = "sula-bio/next-keys@1"
	DomainHonoredSet      = "sula-bio/honored-set@1"
	DomainBundle          = "sula-bio/bundle@1"
	DomainRelease         = "sula-bio/release@1"
	DomainTrustItem       = "sula-bio/trust-item@1"
)

// Normative Standard 1.0 SSHSIG Namespaces (SPEC-1.0 §2.3).
const (
	SSHSIGNamespaceEntry      = "sula-bio-entry@4"
	SSHSIGNamespaceErasure    = "sula-bio-erasure@1"
	SSHSIGNamespaceLawEvent   = "sula-bio-law-event@4"
	SSHSIGNamespaceSession    = "sula-bio-session@2"
	SSHSIGNamespaceController = "sula-bio-controller@1"
	SSHSIGNamespaceBundle     = "sula-bio-bundle@1"
	SSHSIGNamespaceRelease    = "sula-bio-release@1"
)

var base32LowerNoPadEnc = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// FrameTuple encodes a sequence of byte slices with 8-byte big-endian unsigned
// length prefixes per SPEC-1.0 §2.2:
//
//	FrameTuple(p0..pk) = u64be(|p0|) || p0 || ... || u64be(|pk|) || pk
func FrameTuple(parts ...[]byte) []byte {
	total := 0
	for _, p := range parts {
		total += 8 + len(p)
	}
	out := make([]byte, 0, total)
	for _, p := range parts {
		out = binary.BigEndian.AppendUint64(out, uint64(len(p)))
		out = append(out, p...)
	}
	return out
}

// DomainFrame encodes F(tag, x1..xn) = FrameTuple(UTF8(tag), x1, ..., xn) per SPEC-1.0 §2.2.
func DomainFrame(tag string, parts ...[]byte) []byte {
	all := make([][]byte, 0, len(parts)+1)
	all = append(all, []byte(tag))
	all = append(all, parts...)
	return FrameTuple(all...)
}

// DomainSHA256 computes SHA-256(F(tag, parts...)).
func DomainSHA256(tag string, parts ...[]byte) [32]byte {
	return sha256.Sum256(DomainFrame(tag, parts...))
}

// DomainSHA256Hex computes lowercase 64-hex SHA-256(F(tag, parts...)).
func DomainSHA256Hex(tag string, parts ...[]byte) string {
	sum := DomainSHA256(tag, parts...)
	return hex.EncodeToString(sum[:])
}

// DomainSHA256Digest computes "sha256:<64hex>" of F(tag, parts...).
func DomainSHA256Digest(tag string, parts ...[]byte) string {
	return "sha256:" + DomainSHA256Hex(tag, parts...)
}

// FormatSHA256Digest formats a raw 32-byte SHA-256 sum as "sha256:<64hex>".
func FormatSHA256Digest(sum [32]byte) string {
	return "sha256:" + hex.EncodeToString(sum[:])
}

// IsSHA256Digest reports whether s strictly matches "sha256:[0-9a-f]{64}".
// Bare 64-hex strings without the algorithm prefix and uppercase hex are rejected.
func IsSHA256Digest(s string) bool {
	hexPart, ok := strings.CutPrefix(s, "sha256:")
	if !ok || len(hexPart) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ParseSHA256Digest validates and decodes a "sha256:<64hex>" digest string.
func ParseSHA256Digest(s string) ([32]byte, error) {
	var out [32]byte
	if !IsSHA256Digest(s) {
		return out, fail(ErrInvalidRequest, "expected algorithm-prefixed sha256:<64-lowercase-hex> digest")
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(s, "sha256:"))
	if err != nil || len(raw) != 32 {
		return out, fail(ErrInvalidRequest, "invalid sha256 digest hex")
	}
	copy(out[:], raw)
	return out, nil
}

// Base32LowerNoPad encodes data using RFC 4648 Section 6 lowercase alphabet
// (a-z, 2-7) with no '=' padding, per SPEC-1.0 §2.1.4.
func Base32LowerNoPad(data []byte) string {
	return base32LowerNoPadEnc.EncodeToString(data)
}
