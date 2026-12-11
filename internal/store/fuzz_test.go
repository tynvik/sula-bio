package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzParseURIsAndRelPaths fuzzes RFC 8089 file:// URI parsing (POSIX, Windows
// drive letters, UNC paths) and POSIX '/' relative path / traversal validation.
func FuzzParseURIsAndRelPaths(f *testing.F) {
	seeds := []string{
		"file:///Users/alice/repo",
		"file://localhost/home/bob/proj",
		"file:///home/bob/my%20repo",
		"file:///C:/Users/alice/repo",
		"file:///c:/Users/alice/my%20repo",
		"file://server/share/repo",
		"file://fileserver/share/dir/sub",
		"file://evil.example/etc/passwd",
		"file:///etc/passwd?foo=bar",
		"file:///etc/passwd#frag",
		"file://user@localhost/etc/passwd",
		"http://example.com/repo",
		"sula-bio://entity/@here/world",
		"entries/ab/k-0123.md",
		"a/b/c",
		`a\b\c`,
		"a/b/../../c",
		"../secret",
		"/etc/passwd",
		`C:\Windows\System32`,
		"C:relative",
		"./A:",
		"a/\x00/b",
		".",
		"./",
		"",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	// Seed from spec/vectors/paths/vectors.json.
	vecPath := filepath.Join("..", "..", "spec", "vectors", "paths", "vectors.json")
	if raw, err := os.ReadFile(vecPath); err == nil {
		var vecs []struct {
			Input map[string]any `json:"input"`
		}
		if json.Unmarshal(raw, &vecs) == nil {
			for _, v := range vecs {
				for _, k := range []string{"uri", "path", "raw"} {
					if s, ok := v.Input[k].(string); ok {
						f.Add(s)
					}
				}
			}
		}
	}

	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 4096 {
			return
		}

		// 1. RFC 8089 file:// URI parsing across both POSIX and Windows semantics.
		if p, err := ParseFileURIForOS(input, "posix"); err == nil {
			if !strings.HasPrefix(p, "/") {
				t.Fatalf("POSIX file URI %q parsed to non-absolute path %q", input, p)
			}
			if containsControlOrNul(p) {
				t.Fatalf("POSIX file URI %q parsed to path with control chars: %q", input, p)
			}
		}
		if p, err := ParseFileURIForOS(input, "windows"); err == nil {
			if !HasWindowsDrivePrefix(p) && !strings.HasPrefix(p, `\\`) {
				t.Fatalf("Windows file URI %q parsed to non-drive/non-UNC path %q", input, p)
			}
			if containsControlOrNul(p) {
				t.Fatalf("Windows file URI %q parsed to path with control chars: %q", input, p)
			}
		}

		// 2. Relative path and traversal validation invariants.
		for _, canonical := range []bool{false, true} {
			norm, err := NormalizeRelAnchor(input, canonical)
			if err != nil {
				continue
			}
			if norm == "" || strings.HasPrefix(norm, "/") || strings.ContainsRune(norm, '\\') || HasWindowsDrivePrefix(norm) {
				t.Fatalf("NormalizeRelAnchor(%q, %v) returned unsafe path %q", input, canonical, norm)
			}
			for _, seg := range strings.Split(norm, "/") {
				if seg == "" || seg == "." || seg == ".." {
					t.Fatalf("NormalizeRelAnchor(%q, %v) returned unnormalized segment %q in %q", input, canonical, seg, norm)
				}
			}
			if !CleanSlashRel(norm) {
				t.Fatalf("NormalizeRelAnchor(%q, %v) output %q failed CleanSlashRel", input, canonical, norm)
			}
			if norm2, err2 := ValidateCanonicalRelPath(norm); err2 != nil || norm2 != norm {
				t.Fatalf("ValidateCanonicalRelPath not idempotent on %q: got (%q, %v)", norm, norm2, err2)
			}
		}
	})
}
