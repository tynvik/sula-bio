package bio

import (
	"slices"
	"testing"
)

func TestNormalizeInvisibleUnicode(t *testing.T) {
	// Clean text untouched.
	clean, tags := NormalizeInvisibleUnicode("Hello 单晶体 🚀")
	if clean != "Hello 单晶体 🚀" || len(tags) != 0 {
		t.Fatalf("clean text mutated: %q %v", clean, tags)
	}
	if _, warn := DetectInvisibleUnicode(clean); warn {
		t.Fatalf("false positive W_INVISIBLE_UNICODE on clean text")
	}

	// All 4 hazardous classes combined -> sorted deduplicated tags.
	raw := "a\U000E0041b\u202Ec\u200Bd\uFE0Fe\U000E0100f\uFEFFg\u061Ch"
	got, gotTags := NormalizeInvisibleUnicode(raw)
	want := "a[U+E0041]b[U+202E]c[U+200B]d[U+FE0F]e[U+E0100]f[U+FEFF]g[U+061C]h"
	if got != want {
		t.Fatalf("escaped = %q, want %q", got, want)
	}
	wantTags := []string{"bidi-controls", "unicode-tags", "variation-selectors", "zero-width"}
	if !slices.Equal(gotTags, wantTags) {
		t.Fatalf("tags = %v, want %v", gotTags, wantTags)
	}
	detTags, warn := DetectInvisibleUnicode(raw)
	if !warn || !slices.Equal(detTags, wantTags) {
		t.Fatalf("DetectInvisibleUnicode = (%v, %v), want (%v, true)", detTags, warn, wantTags)
	}
}

func TestNormalizeNFC(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"plain-ascii", "plain-ascii"},
		{"cafe\u0301", "caf\u00e9"},                             // Latin-1
		{"n\u0303 c\u0327 u\u0308", "\u00f1 \u00e7 \u00fc"},     // Latin-1 multiple
		{"\u1112\u1161\u11AB\u1100\u1173\u11AF", "한글"},          // Hangul Jamo L+V+T
		{"\u304B\u3099\u306F\u309A", "\u304C\u3071"},            // Hiragana dakuten/handakuten
		{"\u30AB\u3099\u30CF\u309A", "\u30AC\u30D1"},            // Katakana dakuten/handakuten
	}
	for _, tc := range cases {
		if got := NormalizeNFC(tc.in); got != tc.want {
			t.Errorf("NormalizeNFC(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if !IsNFC(tc.want) {
			t.Errorf("IsNFC(%q) = false", tc.want)
		}
	}
}
