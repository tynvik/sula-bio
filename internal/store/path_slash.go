package store

import (
	"net"
	"net/url"
	"path"
	"runtime"
	"strings"
	"time"
)

const (
	// RacyCleanWindow is the Git-style racy-clean safety window (3 seconds)
	// required for FAT32/exFAT 2-second mtime resolution (SPEC-1.0 §3.3).
	RacyCleanWindow = 3 * time.Second

	// WarnFSNoPOSIXPerms is emitted when a personal-mode ledger operates on
	// a filesystem without POSIX permissions (e.g., FAT32, exFAT).
	WarnFSNoPOSIXPerms = "W_FS_NO_POSIX_PERMS"
)

// HasWindowsDrivePrefix reports whether p begins with an ASCII Windows drive
// designator such as "C:" or "d:".
func HasWindowsDrivePrefix(p string) bool {
	if len(p) < 2 || p[1] != ':' {
		return false
	}
	c := p[0]
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func containsControlOrNul(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func isWin32ReservedDeviceName(seg string) bool {
	base := seg
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	base = strings.TrimRight(base, " ")
	switch strings.ToUpper(base) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}

func isValidWindowsUNCHost(host string) bool {
	if host == "" || host == "." || host == "?" || host == ".." {
		return false
	}
	// Bracketed IPv6 literal, e.g. [::1] or [fe80::1].
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		inner := host[1 : len(host)-1]
		ip := net.ParseIP(inner)
		return ip != nil && strings.Contains(inner, ":")
	}
	// Reject any port suffix or colon outside bracketed IPv6, plus slashes/wildcards/percent/etc.
	if strings.ContainsAny(host, `:/\?*% <>"|`) {
		return false
	}
	// Raw IPv4 address.
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return true
	}
	// Standard DNS / NetBIOS hostname: 1..253 chars, dot-separated labels of 1..63 ASCII [A-Za-z0-9-],
	// each label starting and ending with alphanumeric.
	if len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			alnum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
			if i == 0 || i == len(lbl)-1 {
				if !alnum {
					return false
				}
			} else if !alnum && c != '-' {
				return false
			}
		}
	}
	return true
}

// NormalizeRelAnchor validates and normalizes a relative anchor or ledger path
// using POSIX forward slashes '/'. When canonical is true, any backslash '\'
// is rejected with E_FS_UNSAFE; when canonical is false (input mode), '\' is
// converted to '/' before segment validation.
// Absolute paths, Windows drive prefixes, colons (NTFS ADS), NUL/control
// characters, empty paths, trailing dots/spaces, Win32 reserved device names,
// and any ".." segment (including embedded traversals like "a/b/../../c") are
// rejected with E_FS_UNSAFE.
func NormalizeRelAnchor(raw string, canonical bool) (string, error) {
	if raw == "" || containsControlOrNul(raw) {
		return "", &Error{Code: "E_FS_UNSAFE", Message: "empty or control-character relative path"}
	}
	if canonical && strings.ContainsRune(raw, '\\') {
		return "", &Error{Code: "E_FS_UNSAFE", Message: "backslash forbidden in canonical relative path"}
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "\\") || HasWindowsDrivePrefix(raw) {
		return "", &Error{Code: "E_FS_UNSAFE", Message: "absolute path forbidden where relative path is required"}
	}
	slashed := strings.ReplaceAll(raw, "\\", "/")
	rawParts := strings.Split(slashed, "/")
	parts := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", &Error{Code: "E_FS_UNSAFE", Message: "parent directory traversal forbidden"}
		}
		if strings.ContainsRune(seg, ':') {
			return "", &Error{Code: "E_FS_UNSAFE", Message: "colon forbidden in relative path segment"}
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return "", &Error{Code: "E_FS_UNSAFE", Message: "trailing dot or space forbidden in relative path segment"}
		}
		if isWin32ReservedDeviceName(seg) {
			return "", &Error{Code: "E_FS_UNSAFE", Message: "Win32 reserved device name forbidden in relative path segment"}
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return "", &Error{Code: "E_FS_UNSAFE", Message: "relative path resolves to empty"}
	}
	if HasWindowsDrivePrefix(parts[0]) {
		return "", &Error{Code: "E_FS_UNSAFE", Message: "Windows drive prefix forbidden in relative path"}
	}
	return strings.Join(parts, "/"), nil
}

// NormalizeRelPath normalizes a user-supplied relative path (converting '\' to '/').
func NormalizeRelPath(raw string) (string, error) {
	return NormalizeRelAnchor(raw, false)
}

// ValidateCanonicalRelPath validates a canonical shared-plane relative path,
// rejecting any backslash '\', absolute prefix, or traversal segment.
func ValidateCanonicalRelPath(raw string) (string, error) {
	return NormalizeRelAnchor(raw, true)
}

// CleanSlashRel reports whether rel is already a clean, canonical POSIX '/'
// relative path suitable for os.Root operations across all operating systems.
func CleanSlashRel(rel string) bool {
	norm, err := ValidateCanonicalRelPath(rel)
	return err == nil && norm == rel
}

// JoinSlash joins internal ledger path segments with POSIX '/' regardless of
// host operating system.
func JoinSlash(elem ...string) string {
	return path.Join(elem...)
}

// ParseFileURIForOS parses an RFC 8089 file:// URI for targetOS ("windows" or
// "posix"; empty defaults to runtime.GOOS).
//
// On Windows:
//   - file:///C:/Users/alice/repo -> C:\Users\alice\repo
//   - file://server/share/repo    -> \\server\share\repo
//   - drive-less file:///Users/... -> E_INVALID_URI
//
// On POSIX:
//   - file:///Users/alice/repo or file://localhost/Users/alice/repo -> /Users/alice/repo
//   - non-localhost remote authority -> E_INVALID_URI
func ParseFileURIForOS(rawURI, targetOS string) (string, error) {
	rawURI = strings.TrimSpace(rawURI)
	if rawURI == "" || containsControlOrNul(rawURI) {
		return "", &Error{Code: "E_INVALID_URI", Message: "empty or control-character file URI"}
	}
	u, err := url.Parse(rawURI)
	if err != nil {
		return "", &Error{Code: "E_INVALID_URI", Message: "malformed file URI: " + err.Error()}
	}
	if !strings.EqualFold(u.Scheme, "file") {
		return "", &Error{Code: "E_INVALID_URI", Message: "non-file URI scheme rejected"}
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", &Error{Code: "E_INVALID_URI", Message: "unexpected userinfo, query, or fragment in file URI"}
	}
	p := u.Path
	if containsControlOrNul(p) || containsControlOrNul(u.Host) {
		return "", &Error{Code: "E_INVALID_URI", Message: "control character or NUL in decoded file URI"}
	}

	if targetOS == "" {
		if runtime.GOOS == "windows" {
			targetOS = "windows"
		} else {
			targetOS = "posix"
		}
	}

	if strings.EqualFold(targetOS, "windows") {
		if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
			if !isValidWindowsUNCHost(u.Host) {
				return "", &Error{Code: "E_INVALID_URI", Message: "invalid UNC authority in file URI"}
			}
			if !strings.HasPrefix(p, "/") || len(p) < 2 {
				return "", &Error{Code: "E_INVALID_URI", Message: "UNC file URI requires share path"}
			}
			// Reject drive-letter paths attached to a non-localhost authority (e.g. file://remote/C:/...).
			share, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
			if share == "" || strings.ContainsRune(share, ':') {
				return "", &Error{Code: "E_INVALID_URI", Message: "invalid UNC share name in file URI"}
			}
			unc := `\\` + u.Host + strings.ReplaceAll(p, "/", `\`)
			if err := ValidateWindowsPathSegments(unc); err != nil {
				return "", &Error{Code: "E_INVALID_URI", Message: err.Error()}
			}
			return unc, nil
		}
		// Local Windows file URI must have /<Drive>:/...
		if len(p) < 4 || p[0] != '/' || !HasWindowsDrivePrefix(p[1:3]) || p[3] != '/' {
			return "", &Error{Code: "E_INVALID_URI", Message: "Windows local file URI requires /<Drive>:/ prefix"}
		}
		localWin := strings.ReplaceAll(p[1:], "/", `\`)
		if err := ValidateWindowsPathSegments(localWin); err != nil {
			return "", &Error{Code: "E_INVALID_URI", Message: err.Error()}
		}
		return localWin, nil
	}

	// POSIX target.
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return "", &Error{Code: "E_INVALID_URI", Message: "remote authority rejected on POSIX file URI"}
	}
	if !strings.HasPrefix(p, "/") {
		return "", &Error{Code: "E_INVALID_URI", Message: "POSIX file URI path must be absolute"}
	}
	return p, nil
}

// FileURIToPath parses an RFC 8089 file:// URI for the current operating system.
func FileURIToPath(rawURI string) (string, error) {
	return ParseFileURIForOS(rawURI, "")
}

// PathToFileURI encodes an absolute POSIX or Windows path (including UNC paths)
// into an RFC 8089 file:// URI.
func PathToFileURI(p string) string {
	if strings.HasPrefix(p, `\\`) {
		rest := strings.TrimPrefix(p, `\\`)
		host, tail, ok := strings.Cut(rest, `\`)
		if !ok {
			return (&url.URL{Scheme: "file", Host: host, Path: "/"}).String()
		}
		return (&url.URL{Scheme: "file", Host: host, Path: "/" + strings.ReplaceAll(tail, `\`, "/")}).String()
	}
	if HasWindowsDrivePrefix(p) {
		return (&url.URL{Scheme: "file", Path: "/" + strings.ReplaceAll(p, `\`, "/")}).String()
	}
	return (&url.URL{Scheme: "file", Path: strings.ReplaceAll(p, `\`, "/")}).String()
}

// CheckFileSafety validates inode safety invariants (no symlink, no hardlink,
// no root escape) per SPEC-1.0 §3.3.
func CheckFileSafety(isSymlink bool, nlink uint64, escapesRoot bool) error {
	if isSymlink {
		return &Error{Code: "E_FS_UNSAFE", Message: "symbolic link rejected under pinned root"}
	}
	if nlink > 1 {
		return &Error{Code: "E_FS_UNSAFE", Message: "hard-linked file (nlink > 1) rejected under pinned root"}
	}
	if escapesRoot {
		return &Error{Code: "E_FS_UNSAFE", Message: "path escapes pinned root"}
	}
	return nil
}

// NeedsRacyRecheck implements the Git-style racy-clean boundary check
// (SPEC-1.0 §3.3): any file whose mtime >= cacheBuiltAt - window must be
// re-verified instead of trusted by mtime alone.
func NeedsRacyRecheck(mtime, cacheBuiltAt time.Time, window time.Duration) bool {
	if window <= 0 {
		window = RacyCleanWindow
	}
	return !mtime.Before(cacheBuiltAt.Add(-window))
}

// NeedsRacyRecheckForCaps evaluates the racy-clean boundary using a 3-second
// safety window for FAT/exFAT/non-POSIX mounts (2-second mtime resolution).
func NeedsRacyRecheckForCaps(mtime, cacheBuiltAt time.Time, caps FSCaps) bool {
	return NeedsRacyRecheck(mtime, cacheBuiltAt, caps.RacyWindow())
}

// RacyWindow returns the appropriate racy-clean mtime safety window for c.
func (c FSCaps) RacyWindow() time.Duration {
	if c.LocalTimeMtime || c.PermClass == PermAuthoritativeNonPOSIX {
		return RacyCleanWindow
	}
	low := strings.ToLower(c.FSType)
	if low == "vfat" || low == "fat" || low == "fat32" || low == "exfat" || low == "msdos" {
		return RacyCleanWindow
	}
	return RacyCleanWindow
}

// POSIXPermPolicyResult captures the personal-vs-system POSIX permission decision.
type POSIXPermPolicyResult struct {
	Writable bool   `json:"writable"`
	Warning  string `json:"warning"`
}

// EvaluatePOSIXPermPolicy implements SPEC-1.0 §3.3 item 4:
//   - When permClass is "unsupported" (FAT32, exFAT, SMB/FUSE without POSIX ACLs):
//     - mode == "system"   -> fail closed with E_FS_NO_POSIX_PERMS
//     - mode == "personal" -> writable with warning W_FS_NO_POSIX_PERMS
//   - Otherwise -> writable with no warning.
func EvaluatePOSIXPermPolicy(permClass, mode string) (POSIXPermPolicyResult, error) {
	if permClass == "unsupported" || permClass == "non-posix" {
		if mode == ModeSystem {
			return POSIXPermPolicyResult{}, &Error{
				Code:    "E_FS_NO_POSIX_PERMS",
				Message: "filesystem does not support POSIX permissions required for --system shared mode",
			}
		}
		return POSIXPermPolicyResult{Writable: true, Warning: WarnFSNoPOSIXPerms}, nil
	}
	return POSIXPermPolicyResult{Writable: true, Warning: ""}, nil
}

// PermWarning returns W_FS_NO_POSIX_PERMS when a personal-mode ledger operates
// on a filesystem lacking POSIX permissions, or "" otherwise.
func (c FSCaps) PermWarning(mode string) string {
	if mode == ModeSystem {
		return ""
	}
	if c.PermClass == PermAuthoritativeNonPOSIX || (c.PermClass == PermDynamicVFS && c.Probed && !c.POSIXPerms) {
		return WarnFSNoPOSIXPerms
	}
	return ""
}

// IsWindowsAbsolutePath reports whether p is a true Windows absolute path
// (`C:\...`, `C:/...`, or valid UNC `\\host\share\...`), explicitly rejecting
// drive-relative paths (`C:foo`), Win32 device namespaces (`\\?\`, `\\.\`),
// and control/NUL characters.
func IsWindowsAbsolutePath(p string) bool {
	if p == "" || containsControlOrNul(p) {
		return false
	}
	// Reject Win32 device namespaces (\\?\, \\.\, //?/, //./).
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`) ||
		strings.HasPrefix(p, `//?/`) || strings.HasPrefix(p, `//./`) {
		return false
	}
	// Drive-rooted absolute path: requires separator immediately after `X:`.
	if len(p) >= 3 && HasWindowsDrivePrefix(p[:2]) && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	// Valid UNC path: \\host\share or //host/share.
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `//`) {
		rest := strings.ReplaceAll(p[2:], `\`, `/`)
		parts := strings.Split(rest, "/")
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			return false
		}
		if !isValidWindowsUNCHost(parts[0]) || strings.ContainsRune(parts[1], ':') {
			return false
		}
		return true
	}
	return false
}

// ValidateWindowsPathSegments validates every path segment after the Windows
// drive root or UNC share, rejecting ADS colons, reserved DOS device names,
// trailing dots/spaces, control/NUL bytes, and `..` traversal.
func ValidateWindowsPathSegments(p string) error {
	if p == "" || containsControlOrNul(p) {
		return &Error{Code: "E_FS_UNSAFE", Message: "empty or control-byte Windows path"}
	}
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`) ||
		strings.HasPrefix(p, `//?/`) || strings.HasPrefix(p, `//./`) {
		return &Error{Code: "E_FS_UNSAFE", Message: "Windows device namespace path rejected"}
	}
	rest := ""
	switch {
	case len(p) >= 3 && HasWindowsDrivePrefix(p[:2]) && (p[2] == '\\' || p[2] == '/'):
		rest = p[3:]
	case strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `//`):
		norm := strings.ReplaceAll(p[2:], `\`, `/`)
		parts := strings.SplitN(norm, "/", 3)
		if len(parts) < 2 || !isValidWindowsUNCHost(parts[0]) || parts[1] == "" || strings.ContainsRune(parts[1], ':') {
			return &Error{Code: "E_FS_UNSAFE", Message: "invalid UNC share in Windows path"}
		}
		if len(parts) == 3 {
			rest = parts[2]
		}
	default:
		return &Error{Code: "E_FS_UNSAFE", Message: "Windows path must be drive-rooted or UNC absolute"}
	}
	for _, seg := range strings.Split(strings.ReplaceAll(rest, `\`, `/`), "/") {
		if seg == "" {
			continue
		}
		if seg == "." || seg == ".." {
			return &Error{Code: "E_FS_UNSAFE", Message: "relative traversal segment rejected in Windows path"}
		}
		if strings.ContainsRune(seg, ':') {
			return &Error{Code: "E_FS_UNSAFE", Message: "alternate data stream or colon rejected in Windows path segment"}
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return &Error{Code: "E_FS_UNSAFE", Message: "trailing dot or space rejected in Windows path segment"}
		}
		if isWindowsReservedDeviceName(seg) {
			return &Error{Code: "E_FS_UNSAFE", Message: "reserved Windows device name rejected in path segment"}
		}
	}
	return nil
}

func isWindowsReservedDeviceName(seg string) bool {
	base := seg
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	switch strings.ToUpper(base) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	}
	return false
}
