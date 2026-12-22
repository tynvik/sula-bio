package store

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func stripWindowsExtendedPrefix(p string) string {
	if strings.HasPrefix(p, `\\?\UNC\`) || strings.HasPrefix(p, `\\?\unc\`) {
		return `\\` + p[len(`\\?\UNC\`):]
	}
	if strings.HasPrefix(p, `\\?\`) && len(p) > 4 {
		return p[4:]
	}
	return p
}

// LexicalPath returns a clean absolute-style path without issuing any
// filesystem syscalls (no Stat, Lstat, Open, EvalSymlinks, or F_GETPATH).
func LexicalPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = stripWindowsExtendedPrefix(p)
	if filepath.IsAbs(p) || HasWindowsDrivePrefix(p) {
		return filepath.Clean(p)
	}
	if abs, err := filepath.Abs(p); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(p)
}

// LexicalAncestorPathHashes computes ordered path-match hashes walking upward
// purely lexically (zero syscalls), stopping at userHome (included at depth 0
// only) and filesystem root. Safe for macOS TCC-protected and unmounted volume paths.
func LexicalAncestorPathHashes(p, userHome string) []string {
	lex := LexicalPath(p)
	if lex == "" {
		return nil
	}
	lexHome := ""
	if strings.TrimSpace(userHome) != "" {
		lexHome = LexicalPath(userHome)
	}
	seen := make(map[string]bool, 8)
	var out []string
	cur := lex
	for depth := 0; depth < 32; depth++ {
		if depth > 0 && lexHome != "" && lexicalPathEqual(cur, lexHome) {
			break
		}
		if h := PathMatchHashFromCanon(cur); h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
		if depth == 0 && lexHome != "" && lexicalPathEqual(cur, lexHome) {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return out
}

func lexicalPathEqual(a, b string) bool {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

// LexicalPathHasPrefix reports purely lexically (zero syscalls) whether child
// equals base or is a path-segment descendant of base.
func LexicalPathHasPrefix(base, child string) bool {
	return lexicalPathHasPrefixForOS(runtime.GOOS, base, child)
}

func lexicalPathHasPrefixForOS(goos, base, child string) bool {
	b := filepath.Clean(stripWindowsExtendedPrefix(strings.TrimSpace(base)))
	c := filepath.Clean(stripWindowsExtendedPrefix(strings.TrimSpace(child)))
	if b == "" || c == "" || b == "." || c == "." {
		return false
	}
	if goos == "windows" || goos == "darwin" {
		b = strings.ToLower(b)
		c = strings.ToLower(c)
	}
	if b == c {
		return true
	}
	if strings.HasSuffix(b, string(filepath.Separator)) || strings.HasSuffix(b, "/") {
		return strings.HasPrefix(c, b)
	}
	return strings.HasPrefix(c, b+"/") || strings.HasPrefix(c, b+string(filepath.Separator))
}

var darwinTCCSubtrees = []string{
	"Documents",
	"Desktop",
	"Downloads",
	".Trash",
	"Library/Mail",
	"Library/Messages",
	"Library/Safari",
	"Library/Calendars",
	"Library/Contacts",
	"Library/Reminders",
	"Library/Mobile Documents",
	"Library/CloudStorage",
}

// IsDarwinRestrictedOrExternalPath reports purely lexically (zero syscalls)
// whether p falls under a macOS TCC-protected user subtree or external/network
// volume (/Volumes/*, /Network/*) where a headless background process invoking
// stat/open/EvalSymlinks could block indefinitely inside the kernel __open call.
func IsDarwinRestrictedOrExternalPath(p, userHome string) bool {
	return IsDarwinRestrictedOrExternalPathForOS(runtime.GOOS, p, userHome)
}

// IsDarwinRestrictedOrExternalPathForOS is the testable OS-parameterized variant
// of IsDarwinRestrictedOrExternalPath.
func IsDarwinRestrictedOrExternalPathForOS(goos, p, userHome string) bool {
	if goos != "darwin" {
		return false
	}
	clean := filepath.Clean(stripWindowsExtendedPrefix(strings.TrimSpace(p)))
	if clean == "" || clean == "." {
		return false
	}
	for _, root := range []string{"/Volumes", "/Network", "/System/Volumes/Data/Volumes"} {
		if lexicalPathHasPrefixForOS("darwin", root, clean) {
			return true
		}
	}
	uh := filepath.Clean(stripWindowsExtendedPrefix(strings.TrimSpace(userHome)))
	if uh != "" && uh != "." && uh != "/" {
		for _, sub := range darwinTCCSubtrees {
			target := filepath.Join(uh, sub)
			if lexicalPathHasPrefixForOS("darwin", target, clean) {
				return true
			}
		}
	}
	return false
}

// CanonicalPath resolves symlinks and OS-level canonical casing/normalization
// (e.g. macOS F_GETPATH for APFS/HFS+ case & Unicode NFD/NFC) along the longest
// existing prefix of p.
func CanonicalPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = stripWindowsExtendedPrefix(p)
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
			return canonicalOSPath(abs)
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

// PathMatchHashFromCanon computes the canonical 32-hex path-match hash for an
// already-canonicalized absolute path.
func PathMatchHashFromCanon(canon string) string {
	canon = strings.TrimSpace(canon)
	if canon == "" {
		return ""
	}
	canon = filepath.Clean(stripWindowsExtendedPrefix(canon))
	if runtime.GOOS == "windows" {
		canon = strings.ToLower(canon)
	}
	sum := sha256.Sum256([]byte("sula-bio:path-match@1:" + canon))
	return hex.EncodeToString(sum[:16])
}

// PathMatchHash canonicalizes p via CanonicalPath (including deepest-existing-ancestor
// symlink resolution for deleted paths) and returns its 32-hex path-match hash.
func PathMatchHash(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	return PathMatchHashFromCanon(CanonicalPath(p))
}

// AncestorCanonPaths returns the ordered canonical ancestor paths starting at
// depth 0 = CanonicalPath(p) and walking upward to /, stopping at:
//   - $HOME (included ONLY at depth 0 for exact-anchor $HOME checks; never included as a tree ancestor)
//   - volume/mount boundary (when an existing ancestor's filesystem device differs)
//   - an embedded .sula-bio/ directory (inclusive: the directory owning .sula-bio/ is included, then walk stops)
func AncestorCanonPaths(p, userHome string) []string {
	p = strings.TrimSpace(p)
	if p == "" {
		return nil
	}
	canon := filepath.Clean(CanonicalPath(p))
	if canon == "" {
		return nil
	}
	canonHome := ""
	if strings.TrimSpace(userHome) != "" {
		canonHome = filepath.Clean(CanonicalPath(userHome))
	}

	var out []string
	var baseDev uint64
	hasBaseDev := false
	cur := canon
	for depth := 0; depth < 32; depth++ {
		if depth > 0 && canonHome != "" && SamePath(cur, canonHome) {
			break
		}
		if st, err := os.Stat(cur); err == nil {
			if dev, ok := FileDev(st); ok {
				if !hasBaseDev {
					baseDev = dev
					hasBaseDev = true
				} else if dev != baseDev {
					break
				}
			}
		}
		out = append(out, cur)
		if depth == 0 && canonHome != "" && SamePath(cur, canonHome) {
			break
		}
		if st, err := os.Lstat(filepath.Join(cur, ".sula-bio")); err == nil && st.IsDir() {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return out
}

// AncestorPathHashes returns the ordered, deduplicated path-match hashes for
// AncestorCanonPaths(p, userHome).
func AncestorPathHashes(p, userHome string) []string {
	anc := AncestorCanonPaths(p, userHome)
	if len(anc) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(anc))
	out := make([]string, 0, len(anc))
	for _, a := range anc {
		h := PathMatchHashFromCanon(a)
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

// DeepestExistingDir finds the deepest existing directory at or above p,
// bounded by 32 levels and stopping before crossing userHome (unless p itself
// is userHome) or filesystem root. targetExists reports whether p itself (or
// its immediate parent if p is an existing regular file) existed on disk.
func DeepestExistingDir(p, userHome string) (dir string, targetExists bool) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", false
	}
	canon := filepath.Clean(CanonicalPath(p))
	if st, err := os.Stat(canon); err == nil {
		if st.IsDir() {
			return canon, true
		}
		return filepath.Dir(canon), true
	}
	canonHome := ""
	if strings.TrimSpace(userHome) != "" {
		canonHome = filepath.Clean(CanonicalPath(userHome))
	}
	cur := filepath.Dir(canon)
	for depth := 0; depth < 32; depth++ {
		if canonHome != "" && SamePath(cur, canonHome) {
			return "", false
		}
		if st, err := os.Stat(cur); err == nil && st.IsDir() {
			return cur, false
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", false
		}
		cur = parent
	}
	return "", false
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
