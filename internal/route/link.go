package route

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	WorkspaceLinkFormat = "sula-bio/link@1"
	WorkspaceLinkFile   = ".sula-bio-link"
)

// WorkspaceLink is a controlled 0600 pointer file placed inside an external
// workspace (such as a dedicated agent workspace directory) to bind a private ledger as @here
// without registering it into the global registry.json.
type WorkspaceLink struct {
	Format   string `json:"format"`
	Home     string `json:"home"`
	EntityID string `json:"entity_id"`
}

// ReadWorkspaceLink strictly validates and reads <dir>/.sula-bio-link.
// It rejects symlinks, hard-linked files, wrong owners, and any mode other than 0600.
func ReadWorkspaceLink(dir string) (WorkspaceLink, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return WorkspaceLink{}, err
	}
	root, err := store.OpenDirPinned(absDir)
	if err != nil {
		return WorkspaceLink{}, err
	}
	defer root.Close()

	caps, _ := store.InspectCaps(root)
	info, err := root.Lstat(WorkspaceLinkFile)
	if err != nil {
		return WorkspaceLink{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return WorkspaceLink{}, routeError("E_PERMISSION_MISMATCH", ".sula-bio-link must be a regular file (symlinks are forbidden)")
	}
	if nlink, ok := store.FileNlink(info); ok && nlink > 1 {
		return WorkspaceLink{}, routeError("E_PERMISSION_MISMATCH", ".sula-bio-link must not be hard-linked")
	}
	if err := store.VerifyPermissionsForCaps(info, 0o600, -1, caps); err != nil {
		return WorkspaceLink{}, routeError("E_PERMISSION_MISMATCH", ".sula-bio-link requires mode 0600 owned by current user: "+err.Error())
	}

	raw, err := store.ReadRegularBounded(root, WorkspaceLinkFile, 64<<10)
	if err != nil {
		return WorkspaceLink{}, err
	}
	var link WorkspaceLink
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&link); err != nil {
		return WorkspaceLink{}, routeError("E_INVALID_REQUEST", "invalid .sula-bio-link JSON: "+err.Error())
	}
	if link.Format != WorkspaceLinkFormat {
		return WorkspaceLink{}, routeError("E_INVALID_REQUEST", fmt.Sprintf("unsupported .sula-bio-link format %q", link.Format))
	}
	if !filepath.IsAbs(link.Home) || filepath.Clean(link.Home) != link.Home {
		return WorkspaceLink{}, routeError("E_INVALID_REQUEST", ".sula-bio-link home must be a normalized absolute path")
	}
	if !bio.IsEntityID(link.EntityID) {
		return WorkspaceLink{}, routeError("E_INVALID_REQUEST", ".sula-bio-link entity_id must be 32-char lowercase hex")
	}
	return link, nil
}

// VerifyWorkspaceLink reads <dir>/.sula-bio-link, opens the referenced ledger
// read-only, checks permissions, and verifies entity_id matches bio.json.
func VerifyWorkspaceLink(dir, userHome string) (WorkspaceLink, bio.ConfigV3, error) {
	link, err := ReadWorkspaceLink(dir)
	if err != nil {
		return WorkspaceLink{}, bio.ConfigV3{}, err
	}
	h, err := store.OpenHome(link.Home, false, userHome)
	if err != nil {
		return link, bio.ConfigV3{}, routeError("E_ENTITY_OFFLINE", "linked ledger unavailable: "+err.Error())
	}
	defer h.Close()
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return link, bio.ConfigV3{}, err
	}
	if err := bio.VerifyPeerHomePermissions(h, cfg); err != nil {
		return link, cfg, routeError("E_PERMISSION_MISMATCH", "linked ledger permissions invalid: "+err.Error())
	}
	if cfg.EntityID != link.EntityID {
		return link, cfg, routeError("E_ENTITY_CHANGED", fmt.Sprintf(".sula-bio-link entity_id mismatch: link has %s, ledger has %s", link.EntityID, cfg.EntityID))
	}
	return link, cfg, nil
}

// WriteWorkspaceLink validates ledgerHome and atomically writes a 0600
// .sula-bio-link pointer file inside workspace.
func WriteWorkspaceLink(workspace, ledgerHome, userHome string) (WorkspaceLink, string, error) {
	absWS, err := filepath.Abs(workspace)
	if err != nil {
		return WorkspaceLink{}, "", err
	}
	st, err := os.Stat(absWS)
	if err != nil {
		return WorkspaceLink{}, "", err
	}
	if !st.IsDir() {
		return WorkspaceLink{}, "", routeError("E_INVALID_REQUEST", "workspace must be an existing directory")
	}
	absHome, err := filepath.Abs(ledgerHome)
	if err != nil {
		return WorkspaceLink{}, "", err
	}
	absHome = filepath.Clean(absHome)
	h, err := store.OpenHome(absHome, false, userHome)
	if err != nil {
		return WorkspaceLink{}, "", err
	}
	cfg, err := bio.OpenConfig(h)
	h.Close()
	if err != nil {
		return WorkspaceLink{}, "", err
	}
	link := WorkspaceLink{
		Format:   WorkspaceLinkFormat,
		Home:     absHome,
		EntityID: cfg.EntityID,
	}
	raw, err := json.MarshalIndent(link, "", "  ")
	if err != nil {
		return WorkspaceLink{}, "", err
	}
	raw = append(raw, '\n')
	linkPath := filepath.Join(absWS, WorkspaceLinkFile)
	if existing, err := os.Lstat(linkPath); err == nil {
		if existing.Mode()&os.ModeSymlink != 0 || !existing.Mode().IsRegular() {
			return WorkspaceLink{}, "", routeError("E_PERMISSION_MISMATCH", ".sula-bio-link target is not a regular file")
		}
	}
	if err := store.WriteFileAtomic(linkPath, raw, 0o600); err != nil {
		return WorkspaceLink{}, "", err
	}
	return link, linkPath, nil
}

// RemoveWorkspaceLink removes <workspace>/.sula-bio-link if present.
func RemoveWorkspaceLink(workspace string) (string, bool, error) {
	absWS, err := filepath.Abs(workspace)
	if err != nil {
		return "", false, err
	}
	linkPath := filepath.Join(absWS, WorkspaceLinkFile)
	info, err := os.Lstat(linkPath)
	if errors.Is(err, os.ErrNotExist) {
		return linkPath, false, nil
	}
	if err != nil {
		return linkPath, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return linkPath, false, routeError("E_PERMISSION_MISMATCH", ".sula-bio-link is not a regular file")
	}
	if err := os.Remove(linkPath); err != nil {
		return linkPath, false, err
	}
	return linkPath, true, nil
}

// FindWorkspaceLink walks up from workspace (up to 5 levels, stopping at
// userHome, filesystem root, mount boundary, or an embedded .sula-bio/ ledger)
// and returns the directory containing the closest .sula-bio-link file.
func FindWorkspaceLink(workspace, userHome string) (linkDir string, linkPath string, found bool) {
	absWS, err := filepath.Abs(workspace)
	if err != nil {
		return "", "", false
	}
	base, err := os.Stat(absWS)
	if err != nil {
		return "", "", false
	}
	device, hasDev := store.FileDev(base)
	cur := absWS
	for depth := 0; depth < 5; depth++ {
		if store.SamePath(cur, userHome) || cur == filepath.Dir(cur) {
			break
		}
		st, err := os.Stat(cur)
		if err != nil {
			break
		}
		if d, ok := store.FileDev(st); hasDev && ok && d != device {
			break
		}
		// Embedded .sula-bio/ takes precedence over any ancestor .sula-bio-link.
		if h, err := store.OpenHome(filepath.Join(cur, ".sula-bio"), false, userHome); err == nil {
			cfg, err := bio.OpenConfig(h)
			h.Close()
			if err == nil && cfg.LocalAttachment {
				return "", "", false
			}
		}
		candidate := filepath.Join(cur, WorkspaceLinkFile)
		if _, err := os.Lstat(candidate); err == nil {
			return cur, candidate, true
		}
		cur = filepath.Dir(cur)
	}
	return "", "", false
}
