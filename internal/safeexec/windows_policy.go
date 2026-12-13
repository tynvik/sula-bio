package safeexec

import (
	"fmt"
	"strings"
)

// validateTrustedWindowsExePath enforces strict S0-3 Windows executable trust
// boundaries as a pure, cross-platform testable path check:
//   - Rejects empty, relative, drive-relative (C:foo), UNC (\\host\share),
//     device namespace (\\?\, \\.\), ADS colons, traversal (..), non-.exe
//     script shims (.bat/.cmd/.ps1/.vbs/.com), and Microsoft Store WindowsApps aliases.
//   - Rejects any path inside forbiddenDirs (TEMP, TMP, CWD, user-writable dirs).
//   - Requires BOTH candidate and symlink/reparse-resolved target to reside
//     strictly inside one of the tool-specific trustedRoots.
func validateTrustedWindowsExePath(candidate, resolved string, trustedRoots, forbiddenDirs []string) error {
	for _, p := range []string{candidate, resolved} {
		if err := checkWindowsExeShape(p); err != nil {
			return err
		}
		for _, forbid := range forbiddenDirs {
			if isWindowsPathUnder(p, forbid) {
				return fmt.Errorf("executable path %q is inside forbidden directory %q", p, forbid)
			}
		}
		underTrusted := false
		for _, root := range trustedRoots {
			if isWindowsPathUnder(p, root) {
				underTrusted = true
				break
			}
		}
		if !underTrusted {
			return fmt.Errorf("executable path %q is outside trusted Windows roots", p)
		}
	}
	return nil
}

func checkWindowsExeShape(p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return fmt.Errorf("empty Windows executable path")
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return fmt.Errorf("control byte in Windows executable path")
	}
	// Reject UNC and Win32 device namespaces (\\, //, \\?\, \\.\).
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") {
		return fmt.Errorf("UNC or device namespace executable rejected: %q", p)
	}
	// Require true drive-rooted absolute path: `[A-Za-z]:\` or `[A-Za-z]:/`.
	if len(p) < 4 || !isASCIIAlphaByte(p[0]) || p[1] != ':' || (p[2] != '\\' && p[2] != '/') {
		return fmt.Errorf("Windows executable must be drive-rooted absolute path: %q", p)
	}
	norm := strings.ReplaceAll(p, "/", `\`)
	lower := strings.ToLower(norm)
	if !strings.HasSuffix(lower, ".exe") {
		return fmt.Errorf("only .exe executables are permitted on Windows: %q", p)
	}
	if strings.Contains(lower, `\microsoft\windowsapps\`) {
		return fmt.Errorf("WindowsApps execution alias rejected: %q", p)
	}
	// Reject ADS colons or traversal in segments after drive root.
	rest := norm[3:]
	for _, seg := range strings.Split(rest, `\`) {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid segment in Windows executable path: %q", p)
		}
		if strings.ContainsRune(seg, ':') {
			return fmt.Errorf("ADS colon rejected in Windows executable path: %q", p)
		}
	}
	return nil
}

func isWindowsPathUnder(p, root string) bool {
	p = normalizeWinPathForCompare(p)
	root = normalizeWinPathForCompare(root)
	if p == "" || root == "" {
		return false
	}
	if p == root {
		return false // executable file must be strictly inside directory root
	}
	if strings.HasSuffix(root, `\`) {
		return strings.HasPrefix(p, root)
	}
	return strings.HasPrefix(p, root+`\`)
}

func normalizeWinPathForCompare(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "/", `\`)
	for strings.Contains(p, `\\`) {
		p = strings.ReplaceAll(p, `\\`, `\`)
	}
	if len(p) > 3 {
		p = strings.TrimRight(p, `\`)
	}
	return strings.ToLower(p)
}

func isASCIIAlphaByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

type winACEGrant struct {
	SID      string
	Writable bool
}

// validateExplicitWindowsExePath validates an explicit SULA_BIO_PYTHON path
// (system drive, drive-rooted .exe, no traversal/ADS/UNC, outside forbidden dirs).
func validateExplicitWindowsExePath(candidate, resolved, sysDrive string, forbiddenDirs []string) error {
	for _, p := range []string{candidate, resolved} {
		if err := checkWindowsExeShape(p); err != nil {
			return err
		}
		if sysDrive != "" && !strings.EqualFold(p[:2], sysDrive) {
			return fmt.Errorf("executable %q is outside system drive %s", p, sysDrive)
		}
		for _, forbid := range forbiddenDirs {
			if isWindowsPathUnder(p, forbid) {
				return fmt.Errorf("executable path %q is inside forbidden directory %q", p, forbid)
			}
		}
	}
	return nil
}

const (
	winSIDLocalSystem      = "S-1-5-18"
	winSIDAdministrators   = "S-1-5-32-544"
	winSIDTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
)

func isTrustedWindowsAdminSID(sid string) bool {
	s := strings.ToUpper(strings.TrimSpace(sid))
	return s == winSIDLocalSystem || s == winSIDAdministrators || s == winSIDTrustedInstaller
}

// validateWindowsACLPolicy enforces strict whitelist-based S0-3 owner & DACL
// protection on Windows executables and every ancestor directory up to the system
// drive root:
//   - Owner SID MUST be one of the exact 3 privileged system/admin SIDs
//     (LocalSystem, BUILTIN\Administrators, or exact NT SERVICE\TrustedInstaller —
//     NEVER an arbitrary S-1-5-80-* service SID).
//   - Any effective ALLOW ACE granting write/delete/delete-child/modify/write-DAC/
//     write-owner rights to ANY trustee outside those exact 3 privileged SIDs
//     (including custom local users, custom groups, Everyone, Authenticated Users,
//     Builtin Users, or arbitrary services) is rejected fail-closed.
func validateWindowsACLPolicy(pathLabel, ownerSID string, grants []winACEGrant) error {
	if !isTrustedWindowsAdminSID(ownerSID) {
		return fmt.Errorf("untrusted owner SID %q on %q", ownerSID, pathLabel)
	}
	for _, g := range grants {
		if !g.Writable {
			continue
		}
		if !isTrustedWindowsAdminSID(g.SID) {
			return fmt.Errorf("non-admin writable ACE (%s) rejected on %q", strings.TrimSpace(g.SID), pathLabel)
		}
	}
	return nil
}
