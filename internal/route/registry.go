package route

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

type Registration struct {
	Path     string `json:"path"`
	EntityID string `json:"entity_id"`
}

func readRegistry(config string) (map[string]Registration, error) {
	dir := filepath.Join(config, "sula-bio")
	root, err := store.OpenDirPinned(dir)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Registration{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	caps, _ := store.InspectCaps(root)
	st, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	if err := store.VerifyPermissionsForCaps(st, 0o700, -1, caps); err != nil {
		return nil, err
	}
	info, err := root.Lstat("registry.json")
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Registration{}, nil
	}
	if err != nil {
		return nil, err
	}
	nlink, hasNlink := store.FileNlink(info)
	if !info.Mode().IsRegular() || store.VerifyPermissionsForCaps(info, 0o600, -1, caps) != nil || (hasNlink && nlink > 1) {
		return nil, errors.New("invalid registry file")
	}
	data, err := store.ReadRegularBounded(root, "registry.json", 1<<20)
	if err != nil {
		return nil, err
	}
	var records map[string]Registration
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, err
	}
	if records == nil {
		return nil, errors.New("invalid registry object")
	}
	for alias, r := range records {
		if !aliasPattern.MatchString(alias) || !filepath.IsAbs(r.Path) || !bio.IsEntityID(r.EntityID) {
			return nil, errors.New("invalid registry entry")
		}
	}
	return records, nil
}

func UpdateRegistration(config, alias string, record *Registration) error {
	if !aliasPattern.MatchString(alias) {
		return errors.New("invalid alias")
	}
	if record != nil && (!filepath.IsAbs(record.Path) || !bio.IsEntityID(record.EntityID)) {
		return errors.New("invalid registry identity")
	}
	dir := filepath.Join(config, "sula-bio")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	root, err := store.OpenDirPinned(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	caps, _ := store.InspectCaps(root)
	st, err := root.Stat(".")
	if err != nil {
		return err
	}
	if err := store.VerifyPermissionsForCaps(st, 0o700, -1, caps); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dl, acquired, err := store.AcquireDirLock(ctx, root, &caps, 0o600, -1, false)
	if err != nil {
		return err
	}
	if !acquired {
		return errors.New("registry lock busy")
	}
	defer dl.Release()
	records, err := readRegistry(config)
	if err != nil {
		return err
	}
	if record == nil {
		delete(records, alias)
	} else {
		records[alias] = *record
	}
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteFileAtomic(filepath.Join(dir, "registry.json"), append(data, '\n'), 0600)
}

type RebindOptions struct {
	Entity      string
	Alias       string
	NewHome     string
	Subject     string
	Role        string
	Why         string
	TrustGit    *bool
	ReadRefresh *bool
	Service     *bio.Service
}

func (s *Session) Rebind(ctx context.Context, options RebindOptions) (BoundEntity, error) {
	if strings.TrimSpace(options.Why) == "" {
		return BoundEntity{}, errors.New("rebind requires --why")
	}
	index, err := s.resolve(options.Entity)
	if err != nil {
		return BoundEntity{}, err
	}
	if s.entries[index].isPeer {
		return s.entries[index].BoundEntity, routeError("E_PEER_READONLY", "cannot rebind a peer entity; operate on its ledger directly")
	}
	bound := s.entries[index].BoundEntity
	beforeHome := bound.RootPath
	path := bound.RootPath
	if options.NewHome != "" {
		path, err = filepath.Abs(options.NewHome)
		if err != nil {
			return bound, err
		}
	}
	before, err := store.OpenHome(path, false, s.opts.UserHome)
	if err != nil {
		return bound, err
	}
	cfg, err := bio.OpenConfig(before)
	before.Close()
	if err != nil || cfg.EntityID != bound.EntityID || cfg.SchemaVersion != bio.CurrentSchema {
		return bound, routeError("E_ENTITY_CHANGED", "rebind destination does not contain this entity's v0.3 ledger")
	}
	alias := options.Alias
	if alias == "" && aliasPattern.MatchString(bound.Handle) {
		alias = bound.Handle
	}
	if options.NewHome != "" && alias == "" {
		return bound, errors.New("rebind to a new path requires an alias")
	}
	if alias != "" && !aliasPattern.MatchString(alias) {
		return bound, errors.New("invalid alias")
	}
	h, err := store.OpenHome(path, true, s.opts.UserHome)
	if err != nil {
		return bound, err
	}
	defer h.Close()
	svc := options.Service
	if svc == nil {
		svc = &bio.Service{}
	}
	shouldAudit := cfg.RoleKind != "backup_readonly" || (options.Role != "" && options.Role != "backup_readonly")
	if shouldAudit {
		err = h.Update(ctx, func(tx *store.Tx) error {
			current, err := bio.OpenConfig(h)
			if err != nil || current.EntityID != bound.EntityID {
				return routeError("E_ENTITY_CHANGED", "entity changed during rebind")
			}
			beforeRole := current.RoleKind
			beforeSubject := formatAttachment(current.AttachedTo)
			beforeTrusted := current.Policy.TrustedGit
			beforeRefresh := current.Policy.ReadRefresh
			if options.Role != "" {
				current.RoleKind = options.Role
			}
			if options.TrustGit != nil {
				current.Policy.TrustedGit = *options.TrustGit
			}
			if options.ReadRefresh != nil {
				current.Policy.ReadRefresh = *options.ReadRefresh
			}
			if options.Subject != "" {
				attType := "path"
				if current.EntityKind == "volume" || current.AttachedTo.Type == "volume" {
					attType = "volume"
				}
				storedPath := options.Subject
				if attType == "path" && current.LocalAttachment && filepath.Clean(options.Subject) == ".." {
					storedPath = ".."
				} else {
					absolute, err := filepath.Abs(options.Subject)
					if err != nil {
						return err
					}
					if attType == "path" && current.LocalAttachment && store.SamePath(absolute, filepath.Dir(path)) {
						storedPath = ".."
					} else {
						storedPath = absolute
					}
				}
				current.AttachedTo = bio.Attachment{Type: attType, Path: storedPath, VolumeUUID: current.AttachedTo.VolumeUUID, FSType: current.AttachedTo.FSType}
			}
			// Standard 1.0 bio.json (entity@1) is forever immutable; persist local runtime overrides
			// (role_kind, attached_to, policy) to PrivateRoot/local_config.json.
			if err := bio.SaveLocalConfig(h, current); err != nil {
				return err
			}
			if beforeRole != "backup_readonly" || current.RoleKind != "backup_readonly" {
				afterSubject := formatAttachment(current.AttachedTo)
				var body strings.Builder
				fmt.Fprintf(&body, "why: %s\n", strings.TrimSpace(options.Why))
				fmt.Fprintf(&body, "home: %s -> %s\n", beforeHome, path)
				fmt.Fprintf(&body, "role: %s -> %s\n", beforeRole, current.RoleKind)
				fmt.Fprintf(&body, "subject: %s -> %s\n", beforeSubject, afterSubject)
				if beforeTrusted != current.Policy.TrustedGit {
					fmt.Fprintf(&body, "trusted_git: %t -> %t\n", beforeTrusted, current.Policy.TrustedGit)
				}
				if beforeRefresh != current.Policy.ReadRefresh {
					fmt.Fprintf(&body, "read_refresh: %t -> %t\n", beforeRefresh, current.Policy.ReadRefresh)
				}
				if alias != "" {
					fmt.Fprintf(&body, "alias: %s\n", alias)
				}
				if _, err := svc.RecordAuditInTx(h, tx, current, bio.RecordInput{
					Kind:  "event",
					Topic: "operations",
					Title: "Rebound entity " + current.DisplayName,
					Body:  body.String(),
					Tags:  []string{"rebind"},
				}); err != nil {
					return err
				}
			}
			bound.RoleKind = current.RoleKind
			return nil
		})
		if err != nil {
			return bound, err
		}
	}
	if alias != "" {
		if err := UpdateRegistration(s.opts.UserConfig, alias, &Registration{Path: path, EntityID: cfg.EntityID}); err != nil {
			return bound, err
		}
	}
	bound.RootPath = path
	return bound, nil
}

func formatAttachment(a bio.Attachment) string {
	if a.Type == "proxy" || a.Path == "" {
		return a.Type
	}
	return a.Type + ":" + a.Path
}
