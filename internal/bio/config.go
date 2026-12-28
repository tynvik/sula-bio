package bio

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// ConfigFormat is the Standard 1.0 immutable entity format identifier.
	ConfigFormat = EntityV1Format
	// CurrentSchema is the Standard 1.0 schema identifier for status/doctor displays.
	CurrentSchema = "1.0"
)

// Attachment is a runtime-only carrier attachment view derived from the opened
// ledger path (never persisted in immutable Standard 1.0 bio.json).
type Attachment struct {
	Type       string `json:"type"`
	Path       string `json:"path,omitempty"`
	VolumeUUID string `json:"volume_uuid,omitempty"`
	FSType     string `json:"fstype,omitempty"`
}

// Policy holds runtime-only local policy defaults / PrivateRoot trust settings
// (never persisted in immutable Standard 1.0 bio.json).
type Policy struct {
	TrustedGit          bool              `json:"trusted_git,omitempty"`
	ReadRefresh         bool              `json:"read_refresh,omitempty"`
	RefreshCooldown     int               `json:"refresh_cooldown_sec,omitempty"`
	GuardEnabled        bool              `json:"guard_enabled,omitempty"`
	GuardRate           int               `json:"guard_rate_per_hour,omitempty"`
	GuardCap            int               `json:"guard_pending_cap,omitempty"`
	AutoHarvest         *bool             `json:"auto_harvest,omitempty"`
	HarvestCooldownSec  int               `json:"harvest_cooldown_sec,omitempty"`
	ExtraHarvestDirs    []string          `json:"extra_harvest_dirs,omitempty"`
	Observers           []string          `json:"observers,omitempty"`
	DefaultHarvestScope string            `json:"default_harvest_scope,omitempty"`
	FieldOverrides      map[string]string `json:"field_overrides,omitempty"`
}

// DefaultPolicy returns safe Standard 1.0 runtime defaults (read purity enabled).
func DefaultPolicy() Policy {
	return Policy{
		ReadRefresh:     false,
		RefreshCooldown: 300,
		GuardEnabled:    true,
		GuardRate:       30,
		GuardCap:        200,
		FieldOverrides:  map[string]string{},
	}
}

// Config is the hydrated runtime view of an opened Standard 1.0 entity ledger.
// Canonical on-disk identity is strictly .sula-bio/FORMAT + byte-immutable
// .sula-bio/bio.json (sula-bio/entity@1); mutable entity attributes derive from
// active state-law entry@4 records with reserved entity.* subject_keys, peers
// live in PrivateRoot(eid)/peers.json, and topics derive dynamically from entries.
type Config struct {
	Format                   string            `json:"format"`
	SchemaVersion            string            `json:"schema_version"`
	FormatAccess             FormatAccess      `json:"format_access"`
	Entity                   EntityV1          `json:"entity"`
	EntityID                 string            `json:"entity_id"`
	EntityKind               string            `json:"entity_kind"`
	DisplayName              string            `json:"display_name"`
	Lifecycle                string            `json:"lifecycle"` // "active" | "retired"
	SucceededBy              string            `json:"succeeded_by,omitempty"`
	Tenant                   string            `json:"tenant,omitempty"`
	Anchors                  AnchorsV1         `json:"anchors,omitempty"`
	RoleKind                 string            `json:"role_kind"` // "primary" | "local_proxy" | "backup_readonly"
	Mode                     string            `json:"mode"`
	Group                    string            `json:"group,omitempty"`
	CreatedAt                string            `json:"created_at"`
	LocalAttachment          bool              `json:"local_attachment"`
	AttachedTo               Attachment        `json:"attached_to"`
	Policy                   Policy            `json:"policy"`
	Topics                   []string          `json:"topics,omitempty"`
	Attributes               map[string]string `json:"attributes,omitempty"`
	ForkedFrom               *ForkedFromV1     `json:"forked_from,omitempty"`
	Peers                    []Peer            `json:"peers,omitempty"`
	UnapprovedPeers          []Peer            `json:"-"`
	IdentityCopied           bool              `json:"identity_copied,omitempty"`
	IdentityCopiedWarning    string            `json:"identity_copied_warning,omitempty"`
	Hidden                   bool              `json:"hidden,omitempty"`
	Governance               *ControllerState  `json:"-"`
	GovernanceErr            error             `json:"-"`
	GovernanceUnapprovedBoot bool              `json:"-"`
	TrustDiagnostics         []string          `json:"-"`
}

// ConfigV3 is kept as a type alias to Config during cross-package cutover so
// there is a single unified Standard 1.0 runtime type with zero split-brain.
type ConfigV3 = Config

func oneOf(value string, allowed ...string) bool { return slices.Contains(allowed, value) }

func singleLine(value string, maxBytes int) bool {
	return utf8.ValidString(value) && strings.TrimSpace(value) != "" && len(value) <= maxBytes && !strings.ContainsAny(value, "\n\r\x00")
}

// liveCarrierAnchorsHook allows deterministic copy-inheritance tests without spawning git.
var liveCarrierAnchorsHook func(entityRoot string) AnchorsV1

// ActiveControllers returns the authoritative set of active controller SSH fingerprints
// derived from folded controller governance (genesis.inception + controllers/events/ DAG),
// or nil when zero active controllers are enabled.
func (cfg Config) ActiveControllers() map[string]bool {
	if cfg.Governance != nil {
		if !cfg.Governance.Enabled || len(cfg.Governance.ActiveKeys) == 0 {
			return nil
		}
		out := make(map[string]bool, len(cfg.Governance.ActiveKeys))
		for _, k := range cfg.Governance.ActiveKeys {
			out[k] = true
		}
		return out
	}
	if cfg.Entity.Genesis.Inception == nil || len(cfg.Entity.Genesis.Inception.Keys) == 0 {
		return nil
	}
	out := make(map[string]bool, len(cfg.Entity.Genesis.Inception.Keys))
	for _, k := range cfg.Entity.Genesis.Inception.Keys {
		out[k] = true
	}
	return out
}

// RequireFIDOForLaws reports whether active controller governance enforces hardware FIDO keys for laws.
func (cfg Config) RequireFIDOForLaws() bool {
	if cfg.Governance != nil {
		return cfg.Governance.Enabled && cfg.Governance.RequireFIDOForLaws
	}
	return cfg.Entity.Genesis.Inception != nil && cfg.Entity.Genesis.Inception.RequireFIDOForLaws
}

// ControllerPubKeys returns the validated map of known controller fingerprints to SSH public key lines.
func (cfg Config) ControllerPubKeys() map[string]string {
	if cfg.Governance != nil && len(cfg.Governance.PubKeys) > 0 {
		out := make(map[string]string, len(cfg.Governance.PubKeys))
		for k, v := range cfg.Governance.PubKeys {
			out[k] = v
		}
		return out
	}
	return nil
}

// ControllerRevoked returns the map of revoked controller keys and their verified honored sets.
func (cfg Config) ControllerRevoked() map[string]RevokedKeyRecord {
	if cfg.Governance != nil && len(cfg.Governance.Revoked) > 0 {
		return cfg.Governance.Revoked
	}
	return nil
}

// ControllerEndorsements returns the map of active-controller-endorsed record seals.
func (cfg Config) ControllerEndorsements() map[string]EndorsementRecord {
	if cfg.Governance != nil && len(cfg.Governance.Endorsements) > 0 {
		return cfg.Governance.Endorsements
	}
	return nil
}

// ControllerFrontierDigest returns a deterministic digest over the folded controller governance
// state for cache invalidation (e.g., SBEC01).
func (cfg Config) ControllerFrontierDigest() string {
	if cfg.Governance != nil {
		return cfg.Governance.FrontierDigest()
	}
	st := emptyControllerState()
	if cfg.Entity.Genesis.Inception != nil {
		inc := cfg.Entity.Genesis.Inception
		st.Enabled = true
		st.Source = "inception"
		st.ActiveKeys = slices.Clone(inc.Keys)
		st.Threshold = inc.Threshold
		st.NextDigest = inc.NextDigest
		st.RequireFIDOForLaws = inc.RequireFIDOForLaws
	}
	return st.FrontierDigest()
}

// ResolveSubjectPath returns the runtime subject directory for this ledger.
func (cfg Config) ResolveSubjectPath(ledgerRoot string) string {
	p := cfg.AttachedTo.Path
	if p == "" {
		if ledgerRoot != "" && filepath.Base(filepath.Clean(ledgerRoot)) == ".sula-bio" {
			return filepath.Dir(filepath.Clean(ledgerRoot))
		}
		return ""
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	if ledgerRoot == "" {
		return ""
	}
	return filepath.Clean(filepath.Join(ledgerRoot, p))
}

func (cfg Config) EffectiveAutoHarvest() bool {
	if cfg.Policy.AutoHarvest != nil {
		return *cfg.Policy.AutoHarvest
	}
	return cfg.LocalAttachment
}

func (cfg Config) EffectiveHarvestCooldown() time.Duration {
	if cfg.Policy.HarvestCooldownSec > 0 {
		return time.Duration(cfg.Policy.HarvestCooldownSec) * time.Second
	}
	return 15 * time.Second
}

// LoadEntityConfig validates .sula-bio/FORMAT FIRST, then parses and verifies
// the byte-immutable .sula-bio/bio.json (sula-bio/entity@1).
func LoadEntityConfig(root *os.Root) (Config, error) {
	access, err := CheckFormatRoot(root)
	if err != nil {
		return Config{}, err
	}
	raw, err := store.ReadRegularBounded(root, "bio.json", 1<<20)
	if err != nil {
		return Config{}, err
	}
	ent, err := ParseEntityV1(raw)
	if err != nil {
		return Config{}, err
	}
	var anchors AnchorsV1
	if ent.Genesis.Anchors != nil {
		anchors = *ent.Genesis.Anchors
		anchors.GitRootCommits = slices.Clone(anchors.GitRootCommits)
	}
	localAtt := ent.Genesis.Kind != "machine" && ent.Genesis.Kind != "server"
	att := Attachment{Type: "proxy"}
	if localAtt {
		att = Attachment{Type: "path", Path: ".."}
	}
	cfg := Config{
		Format:          EntityV1Format,
		SchemaVersion:   CurrentSchema,
		FormatAccess:    access,
		Entity:          ent,
		EntityID:        ent.EntityID,
		EntityKind:      ent.Genesis.Kind,
		DisplayName:     ent.Genesis.InitialName,
		Lifecycle:       "active",
		Anchors:         anchors,
		RoleKind:        "primary",
		Mode:            store.ModePersonal,
		CreatedAt:       ent.Genesis.CreatedAt,
		LocalAttachment: localAtt,
		AttachedTo:      att,
		Policy:          DefaultPolicy(),
		Topics:          []string{"architecture", "operations", "security", "storage", "networking", "release", "runtime", "unsorted"},
		Attributes:      map[string]string{},
		ForkedFrom:      ent.Genesis.ForkedFrom,
		Peers:           []Peer{},
	}
	return cfg, nil
}

// LoadConfigV3 aliases LoadEntityConfig (strictly Standard 1.0 FORMAT + entity@1).
func LoadConfigV3(root *os.Root) (Config, error) {
	return LoadEntityConfig(root)
}

// LocalRuntimeConfig stores machine-local, non-canonical runtime preferences
// (role_kind, attached_to override, policy) in PrivateRoot(eid)/local_config.json
// so .sula-bio/bio.json (sula-bio/entity@1) remains forever byte-immutable.
type LocalRuntimeConfig struct {
	RoleKind        string      `json:"role_kind,omitempty"`
	LocalAttachment *bool       `json:"local_attachment,omitempty"`
	AttachedTo      *Attachment `json:"attached_to,omitempty"`
	Policy          *Policy     `json:"policy,omitempty"`
	Observer        string      `json:"observer,omitempty"`
	Observers       []string    `json:"observers,omitempty"`
}

const localConfigFileName = "local_config.json"

func loadLocalRuntimeConfig(pr *os.Root) (LocalRuntimeConfig, bool) {
	if pr == nil {
		return LocalRuntimeConfig{}, false
	}
	raw, err := store.ReadRegularBounded(pr, localConfigFileName, 1<<20)
	if err != nil {
		return LocalRuntimeConfig{}, false
	}
	var lc LocalRuntimeConfig
	if json.Unmarshal(raw, &lc) != nil {
		return LocalRuntimeConfig{}, false
	}
	return lc, true
}

// SaveLocalConfig persists machine-local runtime overrides (role_kind, attached_to,
// policy) to PrivateRoot(eid)/local_config.json without ever modifying bio.json.
func SaveLocalConfig(h *store.Home, cfg Config) error {
	if h == nil || h.PrivatePath() == "" {
		return fail(ErrInvalidRequest, "home private root is required")
	}
	la := cfg.LocalAttachment
	att := cfg.AttachedTo
	pol := cfg.Policy
	lc := LocalRuntimeConfig{
		RoleKind:        cfg.RoleKind,
		LocalAttachment: &la,
		AttachedTo:      &att,
		Policy:          &pol,
	}
	raw, err := json.MarshalIndent(lc, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.MkdirAll(h.PrivatePath(), 0o700); err != nil {
		return err
	}
	dst := filepath.Join(h.PrivatePath(), localConfigFileName)
	tmp, err := os.CreateTemp(h.PrivatePath(), ".tmp-local-cfg-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	_ = tmp.Chmod(0o600)
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// OpenConfig opens a Standard 1.0 Config from a store.Home in O(1):
//   - Enforces .sula-bio/FORMAT gate BEFORE reading bio.json
//   - Verifies byte-immutable bio.json (sula-bio/entity@1 + eid2)
//   - Applies machine-local overrides from PrivateRoot(eid)/local_config.json
//   - Loads private peers from PrivateRoot(eid)/peers.json
//   - Runs Copy-Inheritance Detection (E_IDENTITY_COPIED warning on read).
//
// Mutable entity.* state-entry hydration is performed by HydrateConfigFromEntries
// once entries are loaded (via SBEC01 catalog or EnumerateEntries) so OpenConfig
// and CheckWriteIdentity stay strictly O(1) even on 100,000-entry ledgers.
func OpenConfig(h *store.Home) (Config, error) {
	cfg, err := LoadEntityConfig(h.Root())
	if err != nil {
		return Config{}, err
	}
	cfg.Mode = h.Mode()
	if cfg.Mode == "" {
		cfg.Mode = store.ModePersonal
	}
	if h.EntityRoot() != "" && filepath.Base(filepath.Clean(h.Path())) == ".sula-bio" && cfg.EntityKind != "machine" && cfg.EntityKind != "server" {
		cfg.LocalAttachment = true
		cfg.AttachedTo = Attachment{Type: "path", Path: ".."}
	} else if !cfg.LocalAttachment {
		cfg.AttachedTo = Attachment{Type: "proxy"}
	}
	trustPaths := TrustPathsForHome(h)
	if pr := h.PrivateRoot(); pr != nil {
		if lc, ok := loadLocalRuntimeConfig(pr); ok {
			if lc.RoleKind != "" {
				cfg.RoleKind = lc.RoleKind
			}
			if lc.LocalAttachment != nil {
				cfg.LocalAttachment = *lc.LocalAttachment
			}
			if lc.AttachedTo != nil && lc.AttachedTo.Type != "" {
				cfg.AttachedTo = *lc.AttachedTo
			}
			if lc.Policy != nil {
				pol := *lc.Policy
				if len(pol.ExtraHarvestDirs) > 0 {
					var approvedDirs []string
					for _, dir := range pol.ExtraHarvestDirs {
						clean := filepath.Clean(strings.TrimSpace(dir))
						if clean != "" && (IsTrustApproved(TrustKindExtraDir, []byte(clean), trustPaths...) || IsTrustApproved(TrustKindExtraDir, []byte(dir), trustPaths...)) {
							approvedDirs = append(approvedDirs, dir)
						} else {
							cfg.TrustDiagnostics = append(cfg.TrustDiagnostics, "W_TRUST_UNAPPROVED: extra_harvest_dir "+dir+" ignored (not approved in trust.json)")
						}
					}
					pol.ExtraHarvestDirs = approvedDirs
				}
				var allObs []string
				allObs = append(allObs, pol.Observers...)
				allObs = append(allObs, lc.Observers...)
				if strings.TrimSpace(lc.Observer) != "" {
					allObs = append(allObs, strings.TrimSpace(lc.Observer))
				}
				if len(allObs) > 0 {
					var approvedObs []string
					for _, obs := range allObs {
						o := strings.TrimSpace(obs)
						if o != "" && IsTrustApproved(TrustKindObserver, []byte(o), trustPaths...) {
							approvedObs = append(approvedObs, o)
						} else if o != "" {
							cfg.TrustDiagnostics = append(cfg.TrustDiagnostics, "W_TRUST_UNAPPROVED: observer "+o+" ignored (not approved in trust.json)")
						}
					}
					pol.Observers = approvedObs
				}
				cfg.Policy = pol
			} else if strings.TrimSpace(lc.Observer) != "" || len(lc.Observers) > 0 {
				var allObs []string
				allObs = append(allObs, lc.Observers...)
				if strings.TrimSpace(lc.Observer) != "" {
					allObs = append(allObs, strings.TrimSpace(lc.Observer))
				}
				var approvedObs []string
				for _, obs := range allObs {
					o := strings.TrimSpace(obs)
					if o != "" && IsTrustApproved(TrustKindObserver, []byte(o), trustPaths...) {
						approvedObs = append(approvedObs, o)
					} else if o != "" {
						cfg.TrustDiagnostics = append(cfg.TrustDiagnostics, "W_TRUST_UNAPPROVED: observer "+o+" ignored (not approved in trust.json)")
					}
				}
				cfg.Policy.Observers = approvedObs
			}
		}
		if peers, unapproved, diags, pErr := loadPrivatePeersTrusted(pr, trustPaths); pErr == nil {
			cfg.Peers = peers
			cfg.UnapprovedPeers = unapproved
			cfg.TrustDiagnostics = append(cfg.TrustDiagnostics, diags...)
		}
		cfg.Hidden = IsHidden(h)
	}
	// Evaluate authoritative controller governance DAG (genesis.inception + controllers/events/ + honored/ + pubkeys.json).
	if govState, govErr := EvaluateControllers(h, cfg); govErr == nil {
		cfg.Governance = &govState
	} else if ErrorPayload(govErr).Code == ErrTrustUnapproved && cfg.Entity.Genesis.Inception == nil {
		// Unapproved post-genesis controllers/events/ bootstrap without trust.json approval:
		// keep active controllers empty/unbootstrapped and surface advisory in doctor.
		empty := emptyControllerState()
		cfg.Governance = &empty
		cfg.GovernanceUnapprovedBoot = true
		cfg.GovernanceErr = govErr
		cfg.TrustDiagnostics = append(cfg.TrustDiagnostics, "W_TRUST_UNAPPROVED: unapproved post-genesis controllers/events/ bootstrap ignored; approve in trust.json to enable")
	} else {
		cfg.GovernanceErr = govErr
		// Keep inception keys seeded (if any) so fail-closed checks still see them.
		fallback := emptyControllerState()
		if cfg.Entity.Genesis.Inception != nil {
			inc := cfg.Entity.Genesis.Inception
			fallback.Enabled = true
			fallback.Source = "inception"
			fallback.ActiveKeys = slices.Clone(inc.Keys)
			fallback.Threshold = inc.Threshold
			fallback.NextDigest = inc.NextDigest
			fallback.RequireFIDOForLaws = inc.RequireFIDOForLaws
		}
		if pks := loadControllerPubKeys(h.Root()); len(pks) > 0 {
			fallback.PubKeys = pks
		}
		cfg.Governance = &fallback
	}
	// Copy-Inheritance Detection (SPEC-1.0 §4.2): warn on read when live anchors are disjoint.
	if !cfg.Anchors.Empty() {
		live := ObserveLiveCarrierAnchors(h)
		if copyErr := CheckCarrierAnchors(cfg.Anchors, live); copyErr != nil {
			cfg.IdentityCopied = true
			cfg.IdentityCopiedWarning = copyErr.Error()
		}
	}
	return cfg, nil
}

type entriesFinger struct {
	digest [32]byte // SHA-256(top mtime + sorted (hex2, mtimeNano))
	newest int64
	ok     bool // always false on LocalTimeMtime or PermAuthoritativeNonPOSIX
}

func entriesTreeFinger(h *store.Home) entriesFinger {
	if h == nil || h.Root() == nil {
		return entriesFinger{}
	}
	caps := h.Caps()
	if caps.LocalTimeMtime || caps.PermClass == store.PermAuthoritativeNonPOSIX {
		return entriesFinger{}
	}
	root := h.Root()
	topSt, err := root.Lstat("entries")
	if err != nil || !topSt.IsDir() {
		return entriesFinger{}
	}
	dir, err := root.Open("entries")
	if err != nil {
		return entriesFinger{}
	}
	items, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		return entriesFinger{}
	}
	type shardPair struct {
		name  string
		mtime int64
	}
	topMtime := topSt.ModTime().UnixNano()
	newest := topMtime
	shards := make([]shardPair, 0, len(items))
	for _, it := range items {
		name := it.Name()
		if store.ClassifyEntryName(name) != store.EntryNormal {
			continue
		}
		if !shardName.MatchString(name) || !it.IsDir() {
			// Stray .md or unexpected file: disable memory hit so full validation runs.
			if strings.HasSuffix(name, ".md") {
				return entriesFinger{}
			}
			continue
		}
		info, iErr := it.Info()
		if iErr != nil {
			return entriesFinger{}
		}
		mt := info.ModTime().UnixNano()
		if mt > newest {
			newest = mt
		}
		shards = append(shards, shardPair{name: name, mtime: mt})
	}
	slices.SortFunc(shards, func(a, b shardPair) int {
		return strings.Compare(a.name, b.name)
	})
	hasher := sha256.New()
	hasher.Write([]byte("sula-bio/entries-tree-finger/v1\x00"))
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], uint64(topMtime))
	hasher.Write(buf[:])
	binary.LittleEndian.PutUint64(buf[:], uint64(len(shards)))
	hasher.Write(buf[:])
	for _, sp := range shards {
		hasher.Write([]byte(sp.name))
		binary.LittleEndian.PutUint64(buf[:], uint64(sp.mtime))
		hasher.Write(buf[:])
	}
	var sum [32]byte
	hasher.Sum(sum[:0])
	return entriesFinger{
		digest: sum,
		newest: newest,
		ok:     true,
	}
}

// ResetRuntimeCaches clears process-local read caches (entry catalog, hydration,
// quantize, world/splat graph, verified session, and recall index caches) for
// deterministic cold-start testing.
func ResetRuntimeCaches() {
	entryCatMemMu.Lock()
	clear(entryCatMem)
	entryCatMemMu.Unlock()

	hydrateMemMu.Lock()
	clear(hydrateMem)
	hydrateMemMu.Unlock()

	quantizeMemMu.Lock()
	clear(quantizeMem)
	quantizeMemMu.Unlock()

	worldIdxMemMu.Lock()
	clear(worldIdxMem)
	worldIdxMemMu.Unlock()

	splatGraphMemMu.Lock()
	clear(splatGraphMem)
	splatGraphMemMu.Unlock()

	verifiedSessMemMu.Lock()
	clear(verifiedSessMem)
	verifiedSessMemMu.Unlock()

	recallIdxCacheMu.Lock()
	clear(recallIdxCache)
	recallIdxCacheMu.Unlock()

	recallCardsCacheMu.Lock()
	clear(recallCardsCache)
	recallCardsCacheMu.Unlock()

	sessMetaMemMu.Lock()
	clear(sessMetaMem)
	sessMetaMemMu.Unlock()
}

// HydrateConfigLoaded loads the ledger read-only once (never writing to disk),
// folds entity.* state attributes into cfg from led.Fold(), and returns led for
// downstream reuse (e.g. WorldFromLedger).
func HydrateConfigLoaded(ctx context.Context, h *store.Home, cfg *Config) (*LoadedLedger, error) {
	if h == nil || cfg == nil {
		return nil, nil
	}
	// P1-1: Capture entriesTreeFinger and catalog fileFinger BEFORE load/fold, and
	// populate hydrateMem ONLY if the post-load fingerprint matches identically and
	// the pre-load newest mtime is >= 3s old (eliminates stale-tenant-under-fresh-digest race).
	catPath := entryCatalogPath(h)
	var beforeFinger entriesFinger
	var beforeFF fileFinger
	var beforeFFOK bool
	if catPath != "" {
		beforeFinger = entriesTreeFinger(h)
		if beforeFinger.ok && time.Since(time.Unix(0, beforeFinger.newest)) >= 3*time.Second {
			beforeFF, beforeFFOK = statFileFinger(catPath)
		}
	}
	led, err := LoadLedger(ctx, h, *cfg)
	if err != nil {
		return nil, err
	}
	if len(led.Entries()) > 0 {
		hydrateConfigFromFold(cfg, led.Fold())
		if catPath != "" && beforeFinger.ok && beforeFFOK && led.AccessError() == nil {
			afterFinger := entriesTreeFinger(h)
			if afterFinger.ok && afterFinger.digest == beforeFinger.digest && afterFinger.newest == beforeFinger.newest {
				if afterFF, ok := statFileFinger(catPath); ok && afterFF == beforeFF {
					hydrateMemMu.Lock()
					if len(hydrateMem) >= 8 {
						clear(hydrateMem)
					}
					hydrateMem[catPath] = struct {
						fingerDigest [32]byte
						catFF        fileFinger
						govDigest    string
						name         string
						lifecycle    string
						succeededBy  string
						tenant       string
						anchors      AnchorsV1
						topics       []string
					}{
						fingerDigest: beforeFinger.digest,
						catFF:        beforeFF,
						govDigest:    led.GovDigest(),
						name:         cfg.DisplayName,
						lifecycle:    cfg.Lifecycle,
						succeededBy:  cfg.SucceededBy,
						tenant:       cfg.Tenant,
						anchors:      cfg.Anchors,
						topics:       slices.Clone(cfg.Topics),
					}
					hydrateMemMu.Unlock()
				}
			}
		}
	}
	led.setConfig(*cfg)
	return led, nil
}

// HydrateConfigCheckedCtx hydrates entity.* state attributes into cfg using the
// verified sub-shard + governance-digest memory cache when safe, respecting ctx
// cancellation/timeouts and returning any ledger load error instead of swallowing it.
func HydrateConfigCheckedCtx(ctx context.Context, h *store.Home, cfg *Config) error {
	if h == nil || cfg == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	govDigest, err := EntryGovDigest(h, *cfg)
	if err != nil {
		return err
	}
	catPath := entryCatalogPath(h)
	finger := entriesTreeFinger(h)
	if catPath != "" && finger.ok && time.Since(time.Unix(0, finger.newest)) >= 3*time.Second {
		if ff, ok := statFileFinger(catPath); ok {
			hydrateMemMu.RLock()
			if hit, exists := hydrateMem[catPath]; exists &&
				hit.fingerDigest == finger.digest &&
				hit.catFF == ff &&
				hit.govDigest == govDigest {
				if hit.name != "" {
					cfg.DisplayName = hit.name
				}
				if hit.lifecycle != "" {
					cfg.Lifecycle = hit.lifecycle
				}
				if hit.succeededBy != "" {
					cfg.SucceededBy = hit.succeededBy
				}
				if hit.tenant != "" {
					cfg.Tenant = hit.tenant
				}
				if !hit.anchors.Empty() {
					cfg.Anchors = hit.anchors
				}
				if len(hit.topics) > 0 {
					cfg.Topics = slices.Clone(hit.topics)
				}
				hydrateMemMu.RUnlock()
				return nil
			}
			hydrateMemMu.RUnlock()
		}
	}
	led, err := HydrateConfigLoaded(ctx, h, cfg)
	if err == nil {
		// cfg holds what the healthy records say; the error tells callers that
		// decide access across ledgers not to rely on it.
		err = led.AccessError()
	}
	return err
}

// HydrateConfigChecked hydrates entity.* state attributes into cfg using
// context.Background(), returning any ledger load error instead of swallowing it.
func HydrateConfigChecked(h *store.Home, cfg *Config) error {
	return HydrateConfigCheckedCtx(context.Background(), h, cfg)
}

// HydrateConfig loads entries read-only via the SBEC01 incremental catalog
// (zero disk writes) and folds entity.* state attributes (name, tenant,
// lifecycle, anchors) into cfg. Retained as error-ignoring compatibility wrapper;
// security boundaries MUST use HydrateConfigChecked or HydrateConfigLoaded.
func HydrateConfig(h *store.Home, cfg *Config) {
	_ = HydrateConfigChecked(h, cfg)
}

// HydrateConfigFromEntries folds active state-law entry@4 records with reserved
// subject_keys (entity.name, entity.lifecycle, entity.tenant, entity.anchors)
// and computes dynamic topic names from active entries.
func HydrateConfigFromEntries(cfg *Config, entries []EntryV4) {
	hydrateConfigFromFold(cfg, FoldEntriesV4(entries))
}

func hydrateConfigFromFold(cfg *Config, fold FoldResult) {
	topicSet := make(map[string]bool, len(cfg.Topics)+4)
	for _, t := range cfg.Topics {
		topicSet[t] = true
	}
	// Sort active entries deterministically by recorded_at ascending so latest wins if unlinked.
	active := slices.Clone(fold.ActiveEntries)
	slices.SortFunc(active, func(a, b EntryV4) int {
		if n := strings.Compare(a.RecordedAt, b.RecordedAt); n != 0 {
			return n
		}
		return strings.Compare(a.ID, b.ID)
	})

	for _, e := range active {
		if e.Topic != "" {
			topicSet[e.Topic] = true
		}
		if e.EffectiveTemporalLaw() != "state" {
			continue
		}
		if isReservedEntitySubjectKey(e.SubjectKey) && e.KeyBy != "" && e.KeyBy != "given" {
			// P1-6 / R6 strict allowlist: reserved entity.* governance attributes may ONLY
			// be hydrated from explicit "given" (or legacy empty KeyBy) entries, never from
			// "canon", "infer@1", or any other derived KeyBy value.
			continue
		}
		switch e.SubjectKey {
		case "entity.name":
			if !isHumanEntityGovernanceProvenance(e.Provenance) {
				continue
			}
			if v := extractEntityAttrValue(e, "name"); v != "" && singleLine(v, 128) {
				cfg.DisplayName = v
			}
		case "entity.lifecycle":
			if !isHumanEntityGovernanceProvenance(e.Provenance) {
				continue
			}
			if v := strings.ToLower(extractEntityAttrValue(e, "lifecycle")); v == "active" || v == "retired" {
				cfg.Lifecycle = v
			} else if strings.Contains(strings.ToLower(e.Title+" "+e.Body), "retired") {
				cfg.Lifecycle = "retired"
			}
			if sb := extractEntityAttrValue(e, "succeeded_by"); IsEID2(sb) {
				cfg.SucceededBy = sb
			}
		case "entity.succeeded_by":
			if !isHumanEntityGovernanceProvenance(e.Provenance) {
				continue
			}
			if sb := extractEntityAttrValue(e, "succeeded_by"); IsEID2(sb) {
				cfg.SucceededBy = sb
			}
		case "entity.tenant":
			if !isHumanEntityGovernanceProvenance(e.Provenance) {
				continue
			}
			if v := extractEntityAttrValue(e, "tenant"); v != "" && singleLine(v, 128) {
				cfg.Tenant = v
			}
		case "entity.anchors":
			if !isHumanEntityGovernanceProvenance(e.Provenance) {
				continue
			}
			mergeEntityAnchorsEntry(&cfg.Anchors, e)
		}
	}
	cfg.Topics = sortedSetKeys(topicSet)
}

func extractEntityAttrValue(e EntryV4, metaKey string) string {
	if e.ContentMeta != nil {
		if s, ok := e.ContentMeta[metaKey].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
		if s, ok := e.ContentMeta["value"].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	if e.Envelope != nil {
		if s, ok := e.Envelope[metaKey].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	for line := range strings.SplitSeq(e.Body, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if v, ok := strings.CutPrefix(t, metaKey+":"); ok {
			return strings.TrimSpace(v)
		}
		if metaKey != "succeeded_by" {
			return t
		}
	}
	if metaKey != "succeeded_by" && strings.TrimSpace(e.Title) != "" {
		return strings.TrimSpace(e.Title)
	}
	return ""
}

func mergeEntityAnchorsEntry(dst *AnchorsV1, e EntryV4) {
	if e.ContentMeta != nil {
		if commits, ok := e.ContentMeta["git_root_commits"].([]any); ok {
			for _, c := range commits {
				if s, ok := c.(string); ok && gitCommitHexPattern.MatchString(s) && !slices.Contains(dst.GitRootCommits, s) {
					dst.GitRootCommits = append(dst.GitRootCommits, s)
				}
			}
		}
		if v, ok := e.ContentMeta["volume_uuid"].(string); ok && v != "" {
			dst.VolumeUUID = v
		}
		if s, ok := e.ContentMeta["hardware_serial"].(string); ok && s != "" {
			dst.HardwareSerial = s
		}
	}
	for line := range strings.SplitSeq(e.Body, "\n") {
		t := strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(t, "git_root_commit:"); ok {
			v = strings.TrimSpace(v)
			if gitCommitHexPattern.MatchString(v) && !slices.Contains(dst.GitRootCommits, v) {
				dst.GitRootCommits = append(dst.GitRootCommits, v)
			}
		} else if v, ok := strings.CutPrefix(t, "volume_uuid:"); ok {
			if v = strings.TrimSpace(v); v != "" {
				dst.VolumeUUID = v
			}
		} else if v, ok := strings.CutPrefix(t, "hardware_serial:"); ok {
			if v = strings.TrimSpace(v); v != "" {
				dst.HardwareSerial = v
			}
		}
	}
}

// ObserveLiveCarrierAnchors inspects live carrier anchors for copy-inheritance
// detection (SPEC-1.0 §4.2). Only called when the entity declares non-empty anchors.
func ObserveLiveCarrierAnchors(h *store.Home) AnchorsV1 {
	if h == nil {
		return AnchorsV1{}
	}
	if liveCarrierAnchorsHook != nil {
		return liveCarrierAnchorsHook(h.EntityRoot())
	}
	var live AnchorsV1
	gs := h.GitState()
	if gs.IsGit && gs.RepoRoot != "" {
		runner := safeexec.SystemRunner{}
		out, err := runner.Run(context.Background(), safeexec.Request{
			Op:      safeexec.OpGitRootCommits,
			WorkDir: gs.RepoRoot,
			Timeout: 2 * time.Second,
		})
		if err == nil {
			for line := range strings.SplitSeq(strings.TrimSpace(string(out.Stdout)), "\n") {
				c := strings.TrimSpace(line)
				if gitCommitHexPattern.MatchString(c) {
					live.GitRootCommits = append(live.GitRootCommits, c)
				}
			}
		}
	}
	return live
}

func configGID(cfg Config) (int, error) {
	if cfg.Mode == "" || cfg.Mode == store.ModePersonal {
		return -1, nil
	}
	if cfg.Group == "" {
		return -1, nil
	}
	g, err := user.LookupGroup(cfg.Group)
	if err != nil {
		return -1, err
	}
	return strconv.Atoi(g.Gid)
}

// CheckWriteIdentity enforces all Standard 1.0 pre-write gates:
//   - FORMAT gate (E_FORMAT_TOO_OLD / E_FORMAT_TOO_NEW / E_FORMAT_INVALID / E_FORMAT_READONLY_DOWNGRADE)
//   - Immutable bio.json + eid2 identity check (E_ENTITY_IDENTITY_INVALID / E_ENTITY_CHANGED)
//   - Read-only role gate (E_ENTITY_READONLY_ROLE)
//   - Copy-inheritance fail-closed gate (E_IDENTITY_COPIED).
func CheckWriteIdentity(h *store.Home, expected string) (Config, error) {
	cfg, err := OpenConfig(h)
	if err != nil {
		return cfg, err
	}
	if err := CheckFormatWrite(cfg.FormatAccess); err != nil {
		return cfg, err
	}
	if expected != "" && cfg.EntityID != expected {
		return cfg, fail(ErrEntityChanged, "entity identity changed")
	}
	if cfg.RoleKind == "backup_readonly" {
		return cfg, fail(ErrEntityReadOnlyRole, "backup is read-only")
	}
	if cfg.IdentityCopied {
		return cfg, fail(ErrIdentityCopied, cfg.IdentityCopiedWarning)
	}
	return cfg, nil
}

// TopicCount pairs an active topic slug with its count of active entries.
type TopicCount struct {
	Topic string `json:"topic"`
	Count int    `json:"count"`
}

// DeriveTopics computes dynamic topic counts from active entries (SPEC-1.0 §4.2).
func DeriveTopics(entries []EntryV4) []TopicCount {
	fold := FoldEntriesV4(entries)
	counts := make(map[string]int)
	for _, e := range fold.ActiveEntries {
		if e.Topic != "" {
			counts[e.Topic]++
		}
	}
	keys := sortedMapKeys(counts)
	out := make([]TopicCount, 0, len(keys))
	for _, k := range keys {
		out = append(out, TopicCount{Topic: k, Count: counts[k]})
	}
	return out
}

// isHumanEntityGovernanceProvenance reports whether prov is authorized to set
// or hydrate reserved entity.* governance attributes (told:human or verified told:human✓).
func isHumanEntityGovernanceProvenance(prov string) bool {
	return prov == "told:human" || prov == "told:human✓"
}

// isReservedEntitySubjectKey reports whether sk is a reserved entity.* governance key.
func isReservedEntitySubjectKey(sk string) bool {
	return strings.HasPrefix(strings.TrimSpace(sk), "entity.")
}

// loadPrivatePeers loads PrivateRoot(eid)/peers.json if present (unfiltered internal helper).
func loadPrivatePeers(privateRoot *os.Root) ([]Peer, error) {
	peers, _, err := loadPrivatePeersRaw(privateRoot)
	return peers, err
}

func loadPrivatePeersRaw(privateRoot *os.Root) ([]Peer, []byte, error) {
	if privateRoot == nil {
		return []Peer{}, nil, nil
	}
	raw, err := store.ReadRegularBounded(privateRoot, "peers.json", 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return []Peer{}, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var doc struct {
		Format string `json:"format,omitempty"`
		Peers  []Peer `json:"peers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, err
	}
	if doc.Peers == nil {
		return []Peer{}, raw, nil
	}
	return doc.Peers, raw, nil
}

// loadPrivatePeersTrusted loads PrivateRoot(eid)/peers.json and retains only
// peers approved under KindPeer in the merged host + ledger trust.json files.
func loadPrivatePeersTrusted(privateRoot *os.Root, trustPaths []string) ([]Peer, []Peer, []string, error) {
	all, raw, err := loadPrivatePeersRaw(privateRoot)
	if err != nil || len(all) == 0 {
		return []Peer{}, nil, nil, err
	}
	approved := make([]Peer, 0, len(all))
	var unapproved []Peer
	var diags []string
	for _, p := range all {
		if isPeerApproved(p, raw, trustPaths) {
			approved = append(approved, p)
		} else {
			unapproved = append(unapproved, p)
			label := p.Alias
			if label == "" {
				label = p.EntityID
			}
			diags = append(diags, "W_TRUST_UNAPPROVED: peer "+label+" ignored (not approved in trust.json)")
		}
	}
	return approved, unapproved, diags, nil
}
