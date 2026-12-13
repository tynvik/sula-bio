package store

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// CanonicalPath resolves symlinks and OS-level canonical casing/normalization
// (e.g. macOS F_GETPATH for APFS/HFS+ case & Unicode NFD/NFC) along the longest
// existing prefix of p.
func CanonicalPath(p string) string {
	if strings.TrimSpace(p) == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return canonicalOSPath(filepath.Clean(resolved))
	}
	var tail []string
	cur := abs
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			base := canonicalOSPath(filepath.Clean(resolved))
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, base)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

// SamePath reports whether a and b refer to the same filesystem path, handling
// symlinks, case-insensitive filesystems, and macOS Unicode NFD/NFC differences
// using pure stdlib kernel identity (os.SameFile + CanonicalPath).
func SamePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ca := CanonicalPath(a)
	cb := CanonicalPath(b)
	if ca == cb {
		return true
	}
	stA, errA := os.Stat(ca)
	stB, errB := os.Stat(cb)
	if errA == nil && errB == nil && os.SameFile(stA, stB) {
		return true
	}
	return false
}

// IsLexicalSameOrDescendant performs a pure lexical containment check WITHOUT
// calling filepath.EvalSymlinks or os.Stat (S1-4), ensuring unresolved paths
// stay strictly within ancestor before symlink resolution is evaluated separately.
func IsLexicalSameOrDescendant(ancestor, target string) bool {
	if strings.TrimSpace(ancestor) == "" || strings.TrimSpace(target) == "" {
		return false
	}
	a := filepath.Clean(ancestor)
	t := filepath.Clean(target)
	if runtime.GOOS == "windows" {
		la := strings.ToLower(a)
		lt := strings.ToLower(t)
		if la == lt {
			return true
		}
		sep := string(filepath.Separator)
		if !strings.HasSuffix(la, sep) {
			la += sep
		}
		return strings.HasPrefix(lt, la)
	}
	rel, err := filepath.Rel(a, t)
	if err == nil && (rel == "." || filepath.IsLocal(rel)) {
		return true
	}
	// On case-insensitive macOS mounts, allow case-folded lexical match ONLY when
	// the parent mount is demonstrably case-insensitive (never on case-sensitive Linux!).
	if runtime.GOOS == "darwin" && dirIsCaseInsensitive(a) {
		la := strings.ToLower(a)
		lt := strings.ToLower(t)
		if la == lt {
			return true
		}
		if !strings.HasSuffix(la, "/") {
			la += "/"
		}
		return strings.HasPrefix(lt, la)
	}
	return false
}

// IsSameOrDescendant reports whether target is ancestor itself or a path inside
// ancestor. It handles case-insensitive filesystems and Unicode NFD/NFC forms
// by verifying existing ancestor directories with os.SameFile when byte-level
// filepath.Rel does not match.
func IsSameOrDescendant(ancestor, target string) bool {
	if ancestor == "" || target == "" {
		return false
	}
	ca := CanonicalPath(ancestor)
	ct := CanonicalPath(target)
	if rel, err := filepath.Rel(ca, ct); err == nil && (rel == "." || filepath.IsLocal(rel)) {
		return true
	}
	// If ancestor exists on disk, walk target upward (from its longest existing
	// directory) and test kernel identity via os.SameFile.
	if stAnc, err := os.Stat(ca); err == nil {
		cur := ct
		for depth := 0; depth < 64; depth++ {
			if stCur, sErr := os.Stat(cur); sErr == nil && os.SameFile(stAnc, stCur) {
				return true
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
		return false
	}
	// Ancestor itself does not exist yet (e.g. during init before creating .sula-bio):
	// compare longest existing parents with os.SameFile and case-fold remaining
	// components if the existing parent mount is case-insensitive.
	aExist, aTail := splitExistingPrefix(ca)
	tExist, tTail := splitExistingPrefix(ct)
	if aExist == "" || tExist == "" {
		return false
	}
	stA, errA := os.Stat(aExist)
	stT, errT := os.Stat(tExist)
	if errA != nil || errT != nil || !os.SameFile(stA, stT) {
		// tExist may be deeper inside aExist (unreachable if aTail != nil, unless case differs).
		return false
	}
	if len(tTail) < len(aTail) {
		return false
	}
	fold := dirIsCaseInsensitive(aExist)
	for i := range aTail {
		if fold {
			if !strings.EqualFold(aTail[i], tTail[i]) {
				return false
			}
		} else if aTail[i] != tTail[i] {
			return false
		}
	}
	return true
}

func splitExistingPrefix(cleanAbs string) (string, []string) {
	cur := cleanAbs
	var rev []string
	for depth := 0; depth < 64; depth++ {
		if _, err := os.Stat(cur); err == nil {
			tail := make([]string, len(rev))
			for i := range rev {
				tail[i] = rev[len(rev)-1-i]
			}
			return cur, tail
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", nil
		}
		rev = append(rev, filepath.Base(cur))
		cur = parent
	}
	return "", nil
}

func dirIsCaseInsensitive(dir string) bool {
	root, err := OpenDirPinned(dir)
	if err != nil {
		return false
	}
	defer root.Close()
	caps, err := InspectCaps(root)
	if err != nil {
		return false
	}
	if caps.CaseSensitive != nil {
		return !*caps.CaseSensitive
	}
	return runtime.GOOS == "windows"
}
