package route

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	HostLinksFormat = "sula-bio/links@1"
	HostLinksFile   = "links.json"

	LinkScopeTree  = "tree"
	LinkScopeExact = "exact"
)

// HostLink is one entry in $SULA_BIO_CONFIG/links.json (0600).
// To == nil represents ∅ (explicitly or presumed ownerless/unattributed).
type HostLink struct {
	At        string  `json:"at"`
	Hash      string  `json:"hash"`
	Scope     string  `json:"scope"`              // "tree" | "exact"
	To        *string `json:"to"`                 // nil => ∅ (none); "@host" or 32-hex eid2
	Home      string  `json:"home,omitempty"`     // canonical ledger/.sula-bio path when To != nil
	Presumed  bool    `json:"presumed"`           // true for seeded OS defaults
	UpdatedAt string  `json:"updated_at"`         // RFC3339
}

// HostLinksStore is the on-disk schema of $SULA_BIO_CONFIG/links.json.
type HostLinksStore struct {
	Format         string     `json:"format"`
	DefaultsSeeded bool       `json:"defaults_seeded,omitempty"`
	Links          []HostLink `json:"links"`
}

// HostLinksPath returns $SULA_BIO_CONFIG/links.json (or default config dir).
func HostLinksPath(hostConfigDir, userHome string) string {
	dir := strings.TrimSpace(hostConfigDir)
	if dir == "" {
		dir = store.DefaultConfigDir(userHome)
	}
	if dir == "" {
		return ""
	}
	return filepath.Join(filepath.Clean(dir), HostLinksFile)
}

// DefaultPresumedHostLinks builds the canonical presumed ∅ defaults as data:
//   - Canonicalized os.TempDir(), plus /tmp and /var/tmp on Unix when existing (scope: "tree")
//   - Canonicalized userHome ($HOME) (scope: "exact", NEVER "tree")
func DefaultPresumedHostLinks(userHome string) []HostLink {
	nowStr := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
	seen := make(map[string]bool)
	var out []HostLink
	add := func(rawPath, scope string) {
		rawPath = strings.TrimSpace(rawPath)
		if rawPath == "" {
			return
		}
		canon := filepath.Clean(store.CanonicalPath(rawPath))
		if canon == "" {
			return
		}
		h := store.PathMatchHashFromCanon(canon)
		if h == "" || seen[h+"|"+scope] {
			return
		}
		seen[h+"|"+scope] = true
		out = append(out, HostLink{
			At:        canon,
			Hash:      h,
			Scope:     scope,
			To:        nil,
			Presumed:  true,
			UpdatedAt: nowStr,
		})
	}

	if tmp := strings.TrimSpace(os.TempDir()); tmp != "" {
		add(tmp, LinkScopeTree)
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{"/tmp", "/var/tmp"} {
			if st, err := os.Stat(p); err == nil && st.IsDir() {
				add(p, LinkScopeTree)
			}
		}
	}
	if strings.TrimSpace(userHome) == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			userHome = uh
		}
	}
	if strings.TrimSpace(userHome) != "" {
		add(userHome, LinkScopeExact)
	}
	sortHostLinks(out)
	return out
}

func sortHostLinks(links []HostLink) {
	slices.SortFunc(links, func(a, b HostLink) int {
		if n := strings.Compare(a.At, b.At); n != 0 {
			return n
		}
		return strings.Compare(a.Scope, b.Scope)
	})
}

// HostLinksDigest returns a deterministic 24-hex digest of links for epoch gating.
func HostLinksDigest(st HostLinksStore) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%t\n", HostLinksFormat, st.DefaultsSeeded)
	sorted := slices.Clone(st.Links)
	sortHostLinks(sorted)
	for _, l := range sorted {
		to := "<none>"
		if l.To != nil {
			to = *l.To
		}
		_, _ = fmt.Fprintf(h, "%s|%s|%s|%s|%s|%t\n", l.Hash, l.At, l.Scope, to, l.Home, l.Presumed)
	}
	return hex.EncodeToString(h.Sum(nil)[:12])
}

// ReadHostLinks reads $SULA_BIO_CONFIG/links.json strictly read-only (ZERO writes).
// If links.json does not exist yet, synthesizes the in-memory presumed defaults.
func ReadHostLinks(hostConfigDir, userHome string) (HostLinksStore, string, error) {
	p := HostLinksPath(hostConfigDir, userHome)
	if p == "" {
		st := HostLinksStore{
			Format:         HostLinksFormat,
			DefaultsSeeded: true,
			Links:          DefaultPresumedHostLinks(userHome),
		}
		return st, HostLinksDigest(st), nil
	}
	dir := filepath.Dir(p)
	root, err := store.OpenDirPinned(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			st := HostLinksStore{
				Format:         HostLinksFormat,
				DefaultsSeeded: true,
				Links:          DefaultPresumedHostLinks(userHome),
			}
			return st, HostLinksDigest(st), nil
		}
		return HostLinksStore{}, "", err
	}
	defer root.Close()

	info, err := root.Lstat(HostLinksFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			st := HostLinksStore{
				Format:         HostLinksFormat,
				DefaultsSeeded: true,
				Links:          DefaultPresumedHostLinks(userHome),
			}
			return st, HostLinksDigest(st), nil
		}
		return HostLinksStore{}, "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return HostLinksStore{}, "", routeError("E_PERMISSION_MISMATCH", "links.json must be a regular non-symlink file")
	}
	if nlink, ok := store.FileNlink(info); ok && nlink > 1 {
		return HostLinksStore{}, "", routeError("E_PERMISSION_MISMATCH", "links.json must not be hard-linked")
	}
	caps, _ := store.InspectCaps(root)
	if err := store.VerifyPermissionsForCaps(info, 0o600, -1, caps); err != nil {
		return HostLinksStore{}, "", routeError("E_PERMISSION_MISMATCH", "links.json requires mode 0600 owned by current user: "+err.Error())
	}

	raw, err := store.ReadRegularBounded(root, HostLinksFile, 2<<20)
	if err != nil {
		return HostLinksStore{}, "", err
	}
	var parsed HostLinksStore
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&parsed); err != nil {
		return HostLinksStore{}, "", routeError("E_INVALID_REQUEST", "invalid links.json: "+err.Error())
	}
	if parsed.Format != HostLinksFormat {
		return HostLinksStore{}, "", routeError("E_INVALID_REQUEST", fmt.Sprintf("unsupported links.json format %q", parsed.Format))
	}
	for i := range parsed.Links {
		if parsed.Links[i].At != "" && parsed.Links[i].Hash == "" {
			parsed.Links[i].Hash = store.PathMatchHash(parsed.Links[i].At)
		}
		if parsed.Links[i].Scope == "" {
			parsed.Links[i].Scope = LinkScopeTree
		}
	}
	return parsed, HostLinksDigest(parsed), nil
}

// WriteHostLinks atomically writes $SULA_BIO_CONFIG/links.json with mode 0600.
func WriteHostLinks(hostConfigDir, userHome string, st HostLinksStore) error {
	p := HostLinksPath(hostConfigDir, userHome)
	if p == "" {
		return routeError("E_INVALID_REQUEST", "cannot resolve $SULA_BIO_CONFIG directory for links.json")
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if existing, err := os.Lstat(p); err == nil {
		if existing.Mode()&os.ModeSymlink != 0 || !existing.Mode().IsRegular() {
			return routeError("E_PERMISSION_MISMATCH", "links.json target is not a regular file")
		}
	}
	st.Format = HostLinksFormat
	sortHostLinks(st.Links)
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return store.WriteFileAtomic(p, raw, 0o600)
}

// EnsureDefaultHostLinks seeds $SULA_BIO_CONFIG/links.json with presumed ∅
// defaults if and only if links.json does not exist yet. Never overwrites user
// edits or re-inserts deleted defaults once defaults_seeded is persisted.
func EnsureDefaultHostLinks(hostConfigDir, userHome string) error {
	p := HostLinksPath(hostConfigDir, userHome)
	if p == "" {
		return nil
	}
	if _, err := os.Lstat(p); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	st := HostLinksStore{
		Format:         HostLinksFormat,
		DefaultsSeeded: true,
		Links:          DefaultPresumedHostLinks(userHome),
	}
	return WriteHostLinks(hostConfigDir, userHome, st)
}

// ValidateHostLink enforces path, scope, and permission guards on a HostLink:
//   - Rejects scope == "tree" on /, $HOME, or filesystem volume roots (E_INVALID_REQUEST).
//   - Rejects non-∅ (to != nil) links if the nearest existing ancestor of at is
//     group-writable or world-writable on Unix (mode & 0o022 != 0, e.g. /tmp, /var/tmp)
//     (E_PERMISSION_MISMATCH). ∅ links ARE permitted anywhere.
func ValidateHostLink(at, scope string, to *string, home, userHome string) (HostLink, error) {
	at = strings.TrimSpace(at)
	if at == "" {
		return HostLink{}, routeError("E_INVALID_REQUEST", "link path must not be empty")
	}
	if scope != LinkScopeTree && scope != LinkScopeExact {
		return HostLink{}, routeError("E_INVALID_REQUEST", fmt.Sprintf("invalid link scope %q (must be tree or exact)", scope))
	}
	if !filepath.IsAbs(at) && !store.HasWindowsDrivePrefix(at) {
		abs, err := filepath.Abs(at)
		if err != nil {
			return HostLink{}, routeError("E_INVALID_REQUEST", "invalid link path: "+err.Error())
		}
		at = abs
	}
	canonAt := filepath.Clean(store.CanonicalPath(at))
	if canonAt == "" {
		return HostLink{}, routeError("E_INVALID_REQUEST", "cannot canonicalize link path")
	}

	if strings.TrimSpace(userHome) == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			userHome = uh
		}
	}

	if scope == LinkScopeTree {
		// Reject filesystem root (/, C:\, \\server\share).
		if canonAt == filepath.Dir(canonAt) {
			return HostLink{}, routeError("E_INVALID_REQUEST", "scope=tree link is forbidden on filesystem root")
		}
		// Reject $HOME.
		if userHome != "" && store.SamePath(canonAt, userHome) {
			return HostLink{}, routeError("E_INVALID_REQUEST", "scope=tree link is forbidden on $HOME (use --exact)")
		}
		// Reject non-∅ tree links on distinct volume/mount roots (e.g. /Volumes/X, /mnt/X).
		// (Allow ∅ tree links on /tmp even when /tmp is a tmpfs mountpoint.)
		if to != nil {
			parent := filepath.Dir(canonAt)
			if stCur, err1 := os.Stat(canonAt); err1 == nil {
				if stPar, err2 := os.Stat(parent); err2 == nil {
					if d1, ok1 := store.FileDev(stCur); ok1 {
						if d2, ok2 := store.FileDev(stPar); ok2 && d1 != d2 {
							return HostLink{}, routeError("E_INVALID_REQUEST", "scope=tree link is forbidden on filesystem volume root")
						}
					}
				}
			}
		}
	}

	var cleanTo *string
	cleanHome := ""
	if to != nil && strings.TrimSpace(*to) != "" {
		t := strings.TrimSpace(*to)
		if t != "@host" && !bio.IsEntityID(t) {
			return HostLink{}, routeError("E_INVALID_REQUEST", fmt.Sprintf("invalid link target %q (must be 32-hex entity_id, @host, or none)", t))
		}
		cleanTo = &t
		if strings.TrimSpace(home) != "" {
			cleanHome = filepath.Clean(store.CanonicalPath(home))
		}
		// Guard: reject non-∅ links if nearest existing ancestor is group/world-writable on Unix.
		if runtime.GOOS != "windows" {
			ancDir := nearestExistingAncestorForPermCheck(canonAt)
			if ancDir != "" {
				if st, err := os.Stat(ancDir); err == nil {
					if st.Mode().Perm()&0o022 != 0 {
						return HostLink{}, routeError("E_PERMISSION_MISMATCH",
							fmt.Sprintf("refusing non-null link under group/world-writable directory %q (mode %04o)", ancDir, st.Mode().Perm()))
					}
				}
			}
		}
	}

	return HostLink{
		At:        canonAt,
		Hash:      store.PathMatchHashFromCanon(canonAt),
		Scope:     scope,
		To:        cleanTo,
		Home:      cleanHome,
		Presumed:  false,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func nearestExistingAncestorForPermCheck(canonAt string) string {
	cur := canonAt
	for depth := 0; depth < 64; depth++ {
		if st, err := os.Stat(cur); err == nil {
			if st.IsDir() {
				return cur
			}
			return filepath.Dir(cur)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return cur
		}
		cur = parent
	}
	return ""
}

// UpsertHostLink validates and inserts/replaces a link in $SULA_BIO_CONFIG/links.json.
func UpsertHostLink(hostConfigDir, userHome, at, scope string, to *string, home string) (HostLink, error) {
	link, err := ValidateHostLink(at, scope, to, home, userHome)
	if err != nil {
		return HostLink{}, err
	}
	st, _, err := ReadHostLinks(hostConfigDir, userHome)
	if err != nil {
		return HostLink{}, err
	}
	st.DefaultsSeeded = true
	replaced := false
	for i := range st.Links {
		if st.Links[i].Hash == link.Hash && st.Links[i].Scope == link.Scope {
			st.Links[i] = link
			replaced = true
			break
		}
	}
	if !replaced {
		// Also replace any link at the exact same anchor hash even if scope changed.
		for i := range st.Links {
			if st.Links[i].Hash == link.Hash {
				st.Links[i] = link
				replaced = true
				break
			}
		}
	}
	if !replaced {
		st.Links = append(st.Links, link)
	}
	if err := WriteHostLinks(hostConfigDir, userHome, st); err != nil {
		return HostLink{}, err
	}
	return link, nil
}

// RemoveHostLink removes any host link matching path at from $SULA_BIO_CONFIG/links.json.
func RemoveHostLink(hostConfigDir, userHome, at string) (bool, error) {
	canonAt := filepath.Clean(store.CanonicalPath(at))
	h := store.PathMatchHashFromCanon(canonAt)
	if h == "" {
		return false, routeError("E_INVALID_REQUEST", "invalid link path")
	}
	st, _, err := ReadHostLinks(hostConfigDir, userHome)
	if err != nil {
		return false, err
	}
	st.DefaultsSeeded = true
	kept := make([]HostLink, 0, len(st.Links))
	removed := false
	for _, l := range st.Links {
		if l.Hash == h || store.SamePath(l.At, canonAt) {
			removed = true
			continue
		}
		kept = append(kept, l)
	}
	if !removed {
		return false, nil
	}
	st.Links = kept
	if err := WriteHostLinks(hostConfigDir, userHome, st); err != nil {
		return false, err
	}
	return true, nil
}

// PurgeHostLinksForEntity removes every entry in $SULA_BIO_CONFIG/links.json
// referencing entityID (either via to == entityID or matching home path).
func PurgeHostLinksForEntity(hostConfigDir, userHome, entityID, ledgerHome string) (int, error) {
	p := HostLinksPath(hostConfigDir, userHome)
	if p == "" {
		return 0, nil
	}
	if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	st, _, err := ReadHostLinks(hostConfigDir, userHome)
	if err != nil {
		return 0, err
	}
	canonHome := ""
	if strings.TrimSpace(ledgerHome) != "" {
		canonHome = filepath.Clean(store.CanonicalPath(ledgerHome))
	}
	kept := make([]HostLink, 0, len(st.Links))
	removed := 0
	for _, l := range st.Links {
		matchID := entityID != "" && l.To != nil && *l.To == entityID
		matchHome := canonHome != "" && l.Home != "" && store.SamePath(l.Home, canonHome)
		if matchID || matchHome {
			removed++
			continue
		}
		kept = append(kept, l)
	}
	if removed == 0 {
		return 0, nil
	}
	st.Links = kept
	if err := WriteHostLinks(hostConfigDir, userHome, st); err != nil {
		return 0, err
	}
	return removed, nil
}
