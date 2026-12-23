package bio

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// FuzzParseEntryV4Frontmatter fuzzes the Standard 1.0 entry@4 bijective
// Markdown + frontmatter parser, Restricted JCS round-trip canonical invariance
// (raw == JCS(parsed)), and NormalizeInvisibleUnicode idempotency.
func FuzzParseEntryV4Frontmatter(f *testing.F) {
	// Valid constructed entry@4 seed.
	if _, raw, err := BuildEntryV4(BuildEntryV4Input{
		EntityID:       "e2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Kind:           "decision",
		TemporalLaw:    "state",
		Topic:          "architecture",
		Title:          "Use immutable files",
		Body:           "One fact, one immutable file.\n",
		RecordedAt:     "2026-12-09T00:00:00Z",
		Namespace:      "cli",
		IdempotencyKey: "fuzz-seed-1",
		SaltOverride:   bytes.Repeat([]byte{0x42}, 16),
	}); err == nil {
		f.Add(raw)
	}

	// Curated positive and negative seeds covering JCS, Unicode, and malformed frontmatter.
	seeds := [][]byte{
		[]byte("---\nformat: \"sula-bio/entry@4\"\n---\n\nbody\n"),
		[]byte("---\nformat: \"sula-bio/entry@4\"\nformat: \"dup\"\n---\n\n"),
		[]byte("---\nnum: 1.5\n---\n\n"),
		[]byte("---\nnum: 9007199254740992\n---\n\n"),
		[]byte("\xef\xbb\xbf{\"a\":1}"),
		[]byte(`{"a":1,"b":"hello","c":[true,false,null,-9007199254740991,9007199254740991]}`),
		[]byte(`{"dup":1,"dup":2}`),
		[]byte(`{"float":1.0}`),
		[]byte(`{"exp":1e3}`),
		[]byte(`{"negzero":-0}`),
		[]byte("normal text \u202eTrojan\u200b\U000e0041\ufe0f"),
		[]byte("---\n"),
		[]byte("---\n\n---\n\n"),
		[]byte("\xff\xfe\xfd"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	// Load compact corpus samples from spec/vectors/{jcs,entry,unicode,grease}/vectors.json.
	for _, cat := range []string{"jcs", "entry", "unicode", "grease"} {
		vecPath := filepath.Join("..", "..", "spec", "vectors", cat, "vectors.json")
		raw, err := os.ReadFile(vecPath)
		if err != nil {
			continue
		}
		var vecs []struct {
			Input map[string]any `json:"input"`
		}
		if json.Unmarshal(raw, &vecs) != nil {
			continue
		}
		for _, v := range vecs {
			for _, key := range []string{"raw", "text", "markdown", "json"} {
				if s, ok := v.Input[key].(string); ok && len(s) > 0 && len(s) <= 8192 {
					f.Add([]byte(s))
				}
			}
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}

		// 1. entry@4 bijective Markdown + frontmatter parser must never panic.
		if rec, err := ParseEntryV4(data, VerifyEntryV4Options{}); err == nil {
			reformatted, err := FormatEntryV4(rec)
			if err != nil {
				t.Fatalf("FormatEntryV4 failed on validly parsed entry@4: %v", err)
			}
			rec2, err := ParseEntryV4(reformatted, VerifyEntryV4Options{})
			if err != nil {
				t.Fatalf("ParseEntryV4 round-trip failed: %v", err)
			}
			if rec2.Seal != rec.Seal || rec2.ContentDigest != rec.ContentDigest || rec2.OpDigest != rec.OpDigest {
				t.Fatalf("entry@4 round-trip digest mismatch: got (%s,%s,%s) want (%s,%s,%s)",
					rec2.Seal, rec2.ContentDigest, rec2.OpDigest, rec.Seal, rec.ContentDigest, rec.OpDigest)
			}
		}

		// 2. Restricted JCS strict parse & canonical round-trip invariant.
		for _, envMode := range []bool{false, true} {
			if val, err := ParseStrictJCS(data, envMode); err == nil {
				canon, err := MarshalJCS(val, envMode)
				if err != nil {
					t.Fatalf("MarshalJCS failed after ParseStrictJCS(env=%v): %v", envMode, err)
				}
				val2, err := VerifyCanonicalJCS(canon, envMode)
				if err != nil {
					t.Fatalf("VerifyCanonicalJCS failed on MarshalJCS output (env=%v): %v", envMode, err)
				}
				canon2, err := MarshalJCS(val2, envMode)
				if err != nil || !bytes.Equal(canon, canon2) {
					t.Fatalf("JCS canonicalization not idempotent (env=%v)", envMode)
				}
			}
			if _, err := VerifyCanonicalJCS(data, envMode); err == nil {
				val, err := ParseStrictJCS(data, envMode)
				if err != nil {
					t.Fatalf("VerifyCanonicalJCS succeeded but ParseStrictJCS failed: %v", err)
				}
				canon, err := MarshalJCS(val, envMode)
				if err != nil || !bytes.Equal(data, canon) {
					t.Fatalf("VerifyCanonicalJCS invariant raw == JCS(parsed) violated")
				}
			}
		}

		// 3. Invisible Unicode normalizer must never panic and must be idempotent.
		clean, tags := NormalizeInvisibleUnicode(string(data))
		clean2, tags2 := NormalizeInvisibleUnicode(clean)
		if clean != clean2 {
			t.Fatalf("NormalizeInvisibleUnicode is not idempotent")
		}
		if len(tags2) != 0 {
			t.Fatalf("normalized output still triggered invisible unicode tags: %v", tags2)
		}
		if _, hasWarn := DetectInvisibleUnicode(clean); hasWarn {
			t.Fatalf("normalized output still triggers W_INVISIBLE_UNICODE (initial tags=%v)", tags)
		}
	})
}
