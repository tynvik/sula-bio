package bio

import (
	"testing"
)

func TestRestrictedJCS(t *testing.T) {
	// Key ordering, HTML unescaped, UTF-8 verbatim, safe integer boundaries.
	obj := map[string]any{
		"z":    MaxSafeInt,
		"a":    MinSafeInt,
		"html": "<a>&b/c</a>",
		"utf8": "单晶体 🔬",
		"ctrl": "\b\t\n\f\r\x00\x1f\"\\",
		"arr":  []any{nil, true, false, int64(0)},
	}
	canon, err := MarshalJCS(obj, true)
	if err != nil {
		t.Fatalf("MarshalJCS: %v", err)
	}
	want := `{"a":-9007199254740991,"arr":[null,true,false,0],"ctrl":"\b\t\n\f\r\u0000\u001f\"\\","html":"<a>&b/c</a>","utf8":"单晶体 🔬","z":9007199254740991}`
	if string(canon) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", string(canon), want)
	}
	if _, err := VerifyCanonicalJCS(canon, true); err != nil {
		t.Fatalf("VerifyCanonicalJCS valid: %v", err)
	}

	// Non-ASCII content key sorting by UTF-16 code unit order (RFC 8785 §3.2.3):
	// U+1F600 (surrogates D83D DE00) MUST sort BEFORE U+E000 (BMP E000)!
	contentObj := map[string]any{
		"\uE000": "pua",
		"😀":      "emoji",
		"a":      "ascii",
	}
	cBytes, err := MarshalJCS(contentObj, false)
	if err != nil {
		t.Fatalf("MarshalJCS content: %v", err)
	}
	wantC := "{\"a\":\"ascii\",\"😀\":\"emoji\",\"\uE000\":\"pua\"}"
	if string(cBytes) != wantC {
		t.Fatalf("UTF-16 sort got %s, want %s", string(cBytes), wantC)
	}
	// Envelope mode rejects non-ASCII keys.
	if _, err := MarshalJCS(contentObj, true); ErrorPayload(err).Code != ErrCanonNonCanonical {
		t.Fatalf("non-ASCII key in envelope: got %v, want %s", err, ErrCanonNonCanonical)
	}

	// Forbidden floats, exponents, -0, out-of-range integers.
	floatCases := []string{
		`{"x":1.5}`,
		`{"x":1.0}`,
		`{"x":1e3}`,
		`{"x":1E-2}`,
		`{"x":-0}`,
		`{"x":-0.0}`,
		`{"x":9007199254740992}`,
		`{"x":-9007199254740992}`,
	}
	for _, raw := range floatCases {
		if _, err := ParseStrictJCS([]byte(raw), true); ErrorPayload(err).Code != ErrCanonFloatForbidden {
			t.Errorf("%s: want %s, got %v", raw, ErrCanonFloatForbidden, err)
		}
	}

	// Duplicate keys rejected at root and nested levels.
	for _, raw := range []string{`{"a":1,"a":2}`, `{"x":{"k":1,"k":1}}`} {
		if _, err := ParseStrictJCS([]byte(raw), true); ErrorPayload(err).Code != ErrCanonDuplicateKey {
			t.Errorf("%s: want %s, got %v", raw, ErrCanonDuplicateKey, err)
		}
	}

	// BOM, non-canonical whitespace, escaped non-ASCII, unpaired surrogates.
	nonCanonCases := [][]byte{
		append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"a":1}`)...),
		[]byte(`{"a": 1}`),
		[]byte(`{"b":1,"a":2}`),
		[]byte(`{"s":"\u00e9"}`),
		[]byte(`{"s":"\uD800"}`),
		[]byte(`{"s":"\uDC00"}`),
	}
	for _, raw := range nonCanonCases {
		if _, err := VerifyCanonicalJCS(raw, true); ErrorPayload(err).Code != ErrCanonNonCanonical {
			t.Errorf("%q: want %s, got %v", string(raw), ErrCanonNonCanonical, err)
		}
	}
}
