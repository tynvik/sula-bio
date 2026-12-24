package bio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

const ManagedGitignore = store.SharedGitignore

const ManagedGitattributes = store.SharedGitattributes

const ManagedIgnore = store.SharedIgnore

// ManagedGitignoreFor returns the managed .gitignore contents for Standard 1.0.
func ManagedGitignoreFor(_ Config) string {
	return ManagedGitignore
}

// InitV3Options configures Git initialization and optional Standard 1.0 genesis fields.
type InitV3Options struct {
	NoGit        bool
	OwnGit       bool
	Anchors      *AnchorsV1
	ForkedFrom   *ForkedFromV1
	Inception    *InceptionV1
	MigratedFrom string
	Tenant       string
	Nonce        string
}

// InitOptions aliases InitV3Options for Standard 1.0 callers.
type InitOptions = InitV3Options

func materializeLedgerV1(path string, rawBio []byte, mode, group string) error {
	cfg := Config{Mode: mode, Group: group}
	gid, err := configGID(cfg)
	if err != nil {
		return err
	}
	perms := store.PermsForMode(mode)
	if err := store.EnsureDirGroup(path, perms.Dir, gid); err != nil {
		return err
	}
	if err := store.WriteFileAtomic(filepath.Join(path, FormatFileName), []byte(FormatHeaderV1), perms.File); err != nil {
		return err
	}
	if err := store.WriteFileAtomic(filepath.Join(path, "bio.json"), rawBio, perms.File); err != nil {
		return err
	}
	if err := store.SeedSharedPlaneHygiene(path, perms.File); err != nil {
		return err
	}
	for _, dir := range []string{
		"entries",
		"laws/events",
		"erasures",
		"signals",
		"proposals/items",
		"proposals/decisions",
		"views",
	} {
		if err := store.EnsureDirGroup(filepath.Join(path, filepath.FromSlash(dir)), perms.Dir, gid); err != nil {
			return err
		}
	}
	return nil
}

// Initialize creates a new Standard 1.0 ledger (.sula-bio/FORMAT + immutable
// sula-bio/entity@1 bio.json) in an empty directory and atomically activates it.
func (s *Service) Initialize(ctx context.Context, path string, cfg Config, opts InitOptions) (Config, error) {
	return s.InitializeV3WithOptions(ctx, path, cfg, opts)
}

// InitializeV3 creates a new Standard 1.0 ledger in an empty directory.
func (s *Service) InitializeV3(ctx context.Context, path string, cfg Config, noGit bool) (Config, error) {
	return s.InitializeV3WithOptions(ctx, path, cfg, InitV3Options{NoGit: noGit})
}

// InitializeV3WithOptions creates a new Standard 1.0 ledger with explicit Git
// and genesis options.
func (s *Service) InitializeV3WithOptions(ctx context.Context, path string, cfg Config, opts InitV3Options) (Config, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return cfg, err
	}
	dstExistedEmpty := false
	if existing, err := store.OpenDirPinned(abs); err == nil {
		old, loadErr := LoadEntityConfig(existing)
		if loadErr == nil {
			existing.Close()
			if cfg.ForkedFrom != nil || opts.ForkedFrom != nil {
				return old, fail(ErrInvalidRequest, "fork destination is not empty")
			}
			return old, nil
		}
		if ErrorPayload(loadErr).Code == ErrFormatTooOld {
			// Check whether directory is actually non-empty (e.g. legacy bio.json without FORMAT).
			if _, bErr := existing.Lstat("bio.json"); bErr == nil {
				existing.Close()
				return cfg, loadErr
			}
		}
		d, err := existing.Open(".")
		existing.Close()
		if err != nil {
			return cfg, err
		}
		files, _ := d.ReadDir(1)
		d.Close()
		if len(files) > 0 {
			return cfg, fail(ErrInvalidRequest, "initialization requires an empty directory")
		}
		dstExistedEmpty = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return cfg, err
	}

	kind := cfg.EntityKind
	if kind == "" {
		kind = "machine"
	}
	if kind == "git-branch" {
		kind = "project"
	}
	name := strings.TrimSpace(cfg.DisplayName)
	if name == "" {
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			name = h
		} else {
			name = kind
		}
	}
	p, err := s.PolicyForPath(abs)
	if err != nil {
		return cfg, err
	}
	name = strings.TrimSpace(p.Redact(name).Text)
	if name == "" {
		name = kind
	}

	createdAt := cfg.CreatedAt
	if createdAt == "" {
		createdAt = s.now().Format("2006-01-02T15:04:05Z")
	}
	anchors := opts.Anchors
	if anchors == nil && !cfg.Anchors.Empty() {
		a := cfg.Anchors
		anchors = &a
	}
	forkedFrom := opts.ForkedFrom
	if forkedFrom == nil {
		forkedFrom = cfg.ForkedFrom
	}
	if forkedFrom != nil && forkedFrom.Why != "" {
		fCopy := *forkedFrom
		fCopy.Why = p.Redact(fCopy.Why).Text
		forkedFrom = &fCopy
	}

	mode := cfg.Mode
	if mode == "" {
		mode = store.ModePersonal
	}
	group := cfg.Group
	if mode == store.ModeSystem && group == "" {
		group = store.DefaultSystemGroup()
	}

	ent, rawBio, err := NewEntityV1(NewEntityV1Options{
		InitialName:  name,
		Kind:         kind,
		CreatedAt:    createdAt,
		Nonce:        opts.Nonce,
		Anchors:      anchors,
		ForkedFrom:   forkedFrom,
		Inception:    opts.Inception,
		MigratedFrom: opts.MigratedFrom,
	})
	if err != nil {
		return cfg, err
	}

	parent, err := store.OpenDirPinned(filepath.Dir(abs))
	if err != nil {
		return cfg, err
	}
	defer parent.Close()
	caps, err := store.InspectCaps(parent)
	if err != nil {
		return cfg, err
	}
	if caps.ReadOnly {
		fsName := caps.FSType
		if fsName == "" {
			fsName = "filesystem"
		}
		return cfg, fail(ErrFSReadOnly, fmt.Sprintf("initialization target (%s) is read-only; use: sula-bio --home <local-home> init --role-kind local_proxy --subject <path>", fsName))
	}
	if mode == store.ModeSystem && caps.PermClass == store.PermAuthoritativeNonPOSIX {
		return cfg, fail(ErrFSNoPOSIXPerms, fmt.Sprintf("system shared mode requires POSIX permissions (%s is non-POSIX)", caps.FSType))
	}

	randSuffix, err := cryptoRandHex(16)
	if err != nil {
		return cfg, err
	}
	stage := ".sula-init-" + randSuffix
	if err := parent.Mkdir(stage, 0o700); err != nil {
		if errors.Is(err, os.ErrPermission) {
			return cfg, fail(ErrFSReadOnly, fmt.Sprintf("initialization target (%s) is not writable: %v", caps.FSType, err))
		}
		return cfg, err
	}
	staged := filepath.Join(filepath.Dir(abs), stage)
	defer os.RemoveAll(staged)

	if err := materializeLedgerV1(staged, rawBio, mode, group); err != nil {
		return cfg, err
	}

	runGitInit := !opts.NoGit
	// A nested repository makes the parent refuse or skip the whole ledger, so its
	// records would silently miss every commit. Only --own-git asks for one.
	if runGitInit && !opts.OwnGit {
		if _, inGit := safeexec.FindParentGitRoot(filepath.Dir(abs)); inGit {
			runGitInit = false
		}
	}
	if runGitInit {
		if err := store.InitGit(staged); err != nil && opts.OwnGit {
			return cfg, err
		}
	}
	if err := renameStagedDir(parent, stage, filepath.Base(abs), dstExistedEmpty); err != nil {
		return cfg, err
	}
	if err := store.SyncDir(parent, &caps); err != nil {
		return cfg, &store.CommitUnknownError{EntityID: ent.EntityID, OpKey: "init", Cause: err}
	}

	h, err := store.OpenHome(abs, false, "")
	if err != nil {
		return cfg, err
	}
	defer h.Close()

	// Persist machine-local runtime settings (role_kind, attached_to, policy) in
	// PrivateRoot/local_config.json without ever modifying immutable bio.json.
	if cfg.RoleKind == "" {
		cfg.RoleKind = "primary"
	}
	if cfg.AttachedTo.Type == "" {
		if filepath.Base(abs) == ".sula-bio" && kind != "machine" && kind != "server" {
			cfg.LocalAttachment = true
			cfg.AttachedTo = Attachment{Type: "path", Path: ".."}
		} else {
			cfg.AttachedTo = Attachment{Type: "proxy"}
		}
	} else if cfg.AttachedTo.Type == "proxy" {
		// Preserve explicit cfg.LocalAttachment if caller set it (e.g. local proxy fixture).
	} else if filepath.Base(abs) == ".sula-bio" && kind != "machine" && kind != "server" {
		cfg.LocalAttachment = true
	}
	wantLocal := cfg.RoleKind != "primary" ||
		cfg.AttachedTo.Type != "" ||
		cfg.Policy.TrustedGit || cfg.Policy.ReadRefresh || len(cfg.Policy.ExtraHarvestDirs) > 0 ||
		cfg.Policy.AutoHarvest != nil || cfg.Policy.HarvestCooldownSec > 0 ||
		filepath.Base(abs) != ".sula-bio"
	if wantLocal {
		defPol := DefaultPolicy()
		if cfg.Policy.RefreshCooldown == 0 {
			cfg.Policy.RefreshCooldown = defPol.RefreshCooldown
		}
		if cfg.Policy.GuardRate == 0 {
			cfg.Policy.GuardRate = defPol.GuardRate
		}
		if cfg.Policy.GuardCap == 0 {
			cfg.Policy.GuardCap = defPol.GuardCap
		}
		if !cfg.Policy.GuardEnabled && cfg.Policy.FieldOverrides == nil && cfg.Policy.RefreshCooldown == defPol.RefreshCooldown {
			cfg.Policy.GuardEnabled = defPol.GuardEnabled
		}
		if !cfg.LocalAttachment && cfg.RoleKind != "backup_readonly" && !cfg.Policy.ReadRefresh {
			cfg.Policy.ReadRefresh = true
		}
		if hw, wErr := store.OpenHome(abs, true, ""); wErr == nil {
			_ = SaveLocalConfig(hw, cfg)
			_ = hw.Close()
		}
	}

	if hw, wErr := store.OpenHome(abs, true, ""); wErr == nil {
		_ = SaveIdentityCopy(ctx, hw)
		_ = hw.Close()
	}

	// If initial tenant was requested, record it as a Standard 1.0 state entry (never in bio.json).
	tenant := strings.TrimSpace(opts.Tenant)
	if tenant == "" {
		tenant = strings.TrimSpace(cfg.Tenant)
	}
	if tenant != "" {
		hw, wErr := store.OpenHome(abs, true, "")
		if wErr != nil {
			return cfg, wErr
		}
		_, rErr := s.Record(ctx, hw, ent.EntityID, RecordInput{
			Kind:           "fact",
			TemporalLaw:    "state",
			Topic:          "entity",
			Title:          "Entity tenant: " + tenant,
			Body:           "tenant: " + tenant + "\n",
			SubjectKey:     "entity.tenant",
			SourceType:     "told:human",
			IdempotencyKey: "entity-tenant-init",
			Channel:        "cli",
		})
		_ = hw.Close()
		if rErr != nil {
			return cfg, rErr
		}
	}

	opened, err := OpenConfig(h)
	if err != nil {
		return cfg, err
	}
	return opened, nil
}

// renameStagedDir atomically renames stage to dstBase. On FAT32/exFAT/SMB/Windows,
// renaming a directory onto an already-existing empty directory fails with
// EEXIST/EACCES/ENOTEMPTY, so an already-verified empty target is removed first.
func renameStagedDir(parent *os.Root, stage, dstBase string, dstExistedEmpty bool) error {
	if dstExistedEmpty {
		if err := parent.Remove(dstBase); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	err := parent.Rename(stage, dstBase)
	if err == nil {
		return nil
	}
	if st, sErr := parent.Lstat(dstBase); sErr == nil && st.IsDir() {
		if f, oErr := parent.Open(dstBase); oErr == nil {
			entries, rErr := f.ReadDir(1)
			_ = f.Close()
			if len(entries) == 0 && (rErr == nil || errors.Is(rErr, io.EOF)) {
				if rmErr := parent.Remove(dstBase); rmErr == nil {
					return parent.Rename(stage, dstBase)
				}
			}
		}
	}
	return err
}

// InitEntity1 initializes a Standard 1.0 ledger at ledgerDir containing
// .sula-bio/FORMAT, byte-immutable bio.json (sula-bio/entity@1), and the three
// Shared Plane hygiene files (.gitignore, .gitattributes, .ignore) per SPEC-1.0 §3.2 & §4.
func InitEntity1(ledgerDir string, opts NewEntityV1Options) (EntityV1, error) {
	abs, err := filepath.Abs(ledgerDir)
	if err != nil {
		return EntityV1{}, err
	}
	ent, rawBio, err := NewEntityV1(opts)
	if err != nil {
		return EntityV1{}, err
	}
	if err := materializeLedgerV1(abs, rawBio, store.ModePersonal, ""); err != nil {
		return EntityV1{}, err
	}
	return ent, nil
}
