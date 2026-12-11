package bio

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestFrameTupleAndDomainFrame(t *testing.T) {
	// Empty tuple = empty bytes.
	if got := FrameTuple(); len(got) != 0 {
		t.Fatalf("empty FrameTuple = %x, want empty", got)
	}
	// Single empty part = 8 zero bytes.
	if got := FrameTuple([]byte{}); !bytes.Equal(got, make([]byte, 8)) {
		t.Fatalf("single empty part = %x", got)
	}
	// Distinct boundaries cannot collide: ("ab","c") vs ("a","bc").
	f1 := FrameTuple([]byte("ab"), []byte("c"))
	f2 := FrameTuple([]byte("a"), []byte("bc"))
	if bytes.Equal(f1, f2) {
		t.Fatalf("FrameTuple collision between (ab,c) and (a,bc)")
	}
	wantF1, _ := hex.DecodeString("00000000000000026162000000000000000163")
	if !bytes.Equal(f1, wantF1) {
		t.Fatalf("f1 = %x, want %x", f1, wantF1)
	}

	// DomainFrame with 0 arguments equals u64be(|tag|) || tag.
	df0 := DomainFrame("tag")
	wantDF0, _ := hex.DecodeString("0000000000000003746167")
	if !bytes.Equal(df0, wantDF0) {
		t.Fatalf("DomainFrame(tag) = %x, want %x", df0, wantDF0)
	}

	// Digest validation & formatting.
	sum := DomainSHA256(DomainGenesis, []byte("{}"))
	dig := FormatSHA256Digest(sum)
	if !IsSHA256Digest(dig) {
		t.Fatalf("IsSHA256Digest(%q) = false", dig)
	}
	parsed, err := ParseSHA256Digest(dig)
	if err != nil || parsed != sum {
		t.Fatalf("ParseSHA256Digest mismatch: %v", err)
	}
	if IsSHA256Digest(hex.EncodeToString(sum[:])) {
		t.Fatalf("bare 64-hex must be rejected by IsSHA256Digest")
	}
	if IsSHA256Digest("sha256:" + "A" + hex.EncodeToString(sum[:])[1:]) {
		t.Fatalf("uppercase hex must be rejected by IsSHA256Digest")
	}

	// RFC 4648 lowercase unpadded base32 check ("foobar" -> "mzxw6ytboi").
	if got := Base32LowerNoPad([]byte("foobar")); got != "mzxw6ytboi" {
		t.Fatalf("Base32LowerNoPad(foobar) = %q, want mzxw6ytboi", got)
	}
}
