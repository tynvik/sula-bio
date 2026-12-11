package bio

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	PeerAccessNone      = "none"
	PeerAccessReadOnly  = "readonly"
	PeerAccessReadWrite = "readwrite"
)

var peerAliasPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// Peer declares an explicit, target-verified peer relationship in bio.json.
type Peer struct {
	Alias          string `json:"alias,omitempty"`
	EntityID       string `json:"entity_id"`
	Path           string `json:"path"`
	OutboundAccess string `json:"outbound_access"`
	InboundGrant   string `json:"inbound_grant"`
	UpdatedAt      string `json:"updated_at"`
	Note           string `json:"note,omitempty"`
	Why            string `json:"why,omitempty"`
}

// ValidPeerAlias reports whether alias is a safe bare peer handle (no '@',
// no reserved words here/host/all/*, lowercase kebab identifier).
func ValidPeerAlias(alias string) bool {
	if !peerAliasPattern.MatchString(alias) {
		return false
	}
	return !slices.Contains([]string{"here", "host", "all"}, alias)
}

// ValidPeerAccess reports whether access is one of none, readonly, or readwrite.
func ValidPeerAccess(access string) bool {
	return access == PeerAccessNone || access == PeerAccessReadOnly || access == PeerAccessReadWrite
}

func peerAccessRank(access string) int {
	switch access {
	case PeerAccessReadOnly:
		return 1
	case PeerAccessReadWrite:
		return 2
	default:
		return 0
	}
}

// EffectivePeerAccess returns min(outbound, inbound) where none < readonly < readwrite.
func EffectivePeerAccess(outbound, inbound string) string {
	r := min(peerAccessRank(outbound), peerAccessRank(inbound))
	switch r {
	case 1:
		return PeerAccessReadOnly
	case 2:
		return PeerAccessReadWrite
	default:
		return PeerAccessNone
	}
}

// ValidatePeers verifies every peer entry in bio.json.
func ValidatePeers(selfEntityID string, peers []Peer) error {
	if peers == nil {
		return errors.New("peers must be an array")
	}
	if len(peers) > 64 {
		return errors.New("too many peers configured")
	}
	seenID := make(map[string]bool, len(peers))
	seenAlias := make(map[string]bool, len(peers))
	for _, p := range peers {
		if !IsEntityID(p.EntityID) {
			return errors.New("invalid peer entity_id")
		}
		if selfEntityID != "" && p.EntityID == selfEntityID {
			return errors.New("peer entity_id cannot reference self")
		}
		if seenID[p.EntityID] {
			return errors.New("duplicate peer entity_id")
		}
		seenID[p.EntityID] = true

		if !filepath.IsAbs(p.Path) || !singleLine(p.Path, 4096) || filepath.Clean(p.Path) != p.Path {
			return errors.New("peer path must be a normalized absolute path")
		}
		if p.Alias != "" {
			if !ValidPeerAlias(p.Alias) {
				return fmt.Errorf("invalid peer alias %q", p.Alias)
			}
			if seenAlias[p.Alias] {
				return fmt.Errorf("duplicate peer alias %q", p.Alias)
			}
			seenAlias[p.Alias] = true
		}
		if !ValidPeerAccess(p.OutboundAccess) {
			return fmt.Errorf("invalid peer outbound_access %q", p.OutboundAccess)
		}
		if !ValidPeerAccess(p.InboundGrant) {
			return fmt.Errorf("invalid peer inbound_grant %q", p.InboundGrant)
		}
		if _, err := time.Parse(time.RFC3339Nano, p.UpdatedAt); err != nil || !strings.HasSuffix(p.UpdatedAt, "Z") {
			return errors.New("invalid peer updated_at timestamp")
		}
		if p.Note != "" && !singleLine(p.Note, 512) {
			return errors.New("invalid peer note")
		}
		if p.Why != "" && !singleLine(p.Why, 512) {
			return errors.New("invalid peer why")
		}
	}
	return nil
}

// VerifyPeerHomePermissions enforces strict ownership and non-world/group-writable
// permissions on a peer ledger directory and its bio.json.
func VerifyPeerHomePermissions(h *store.Home, cfg ConfigV3) error {
	stDir, err := h.Root().Lstat(".")
	if err != nil {
		return err
	}
	stBio, err := h.Root().Lstat("bio.json")
	if err != nil {
		return err
	}
	if !stBio.Mode().IsRegular() {
		return errors.New("peer bio.json is not a regular file")
	}
	caps := h.Caps()
	if cfg.Mode == store.ModePersonal {
		if cfg.LocalAttachment {
			if err := store.VerifyProjectTruthPermissionsForCaps(stDir, caps); err != nil {
				return err
			}
			return store.VerifyProjectTruthPermissionsForCaps(stBio, caps)
		}
		if err := store.VerifyPermissionsForCaps(stDir, 0o700, -1, caps); err != nil {
			return err
		}
		return store.VerifyPermissionsForCaps(stBio, 0o600, -1, caps)
	}
	perms := store.PermsForMode(cfg.Mode)
	if err := store.VerifyPermissionsForCaps(stDir, perms.Dir, h.GID(), caps); err != nil {
		return err
	}
	return store.VerifyPermissionsForCaps(stBio, perms.File, h.GID(), caps)
}

// FindPeerInboundGrant returns the inbound_grant granted by targetCfg to callerEntityID.
func FindPeerInboundGrant(targetCfg ConfigV3, callerEntityID string) string {
	for _, entry := range targetCfg.Peers {
		if entry.EntityID == callerEntityID {
			if ValidPeerAccess(entry.InboundGrant) {
				return entry.InboundGrant
			}
			return PeerAccessNone
		}
	}
	return PeerAccessNone
}

// PeerInspection describes the live target-verified state of one configured peer.
type PeerInspection struct {
	Alias           string `json:"alias,omitempty"`
	EntityID        string `json:"entity_id"`
	DisplayName     string `json:"display_name,omitempty"`
	Path            string `json:"path"`
	OutboundAccess  string `json:"outbound_access"`
	InboundGrant    string `json:"inbound_grant"`
	TargetInbound   string `json:"target_inbound_grant,omitempty"`
	EffectiveAccess string `json:"effective_access"`
	Status          string `json:"status"` // active:readonly | active:readwrite | grant-only | unauthorized | entity_mismatch | unreachable
	UpdatedAt       string `json:"updated_at"`
	Why             string `json:"why,omitempty"`
	Note            string `json:"note,omitempty"`
	Error           string `json:"error,omitempty"`
}

// InspectPeer opens the peer ledger read-only and verifies identity, permissions,
// and reciprocal inbound_grant.
func InspectPeer(callerCfg ConfigV3, p Peer, userHome string) PeerInspection {
	out := PeerInspection{
		Alias:           p.Alias,
		EntityID:        p.EntityID,
		Path:            p.Path,
		OutboundAccess:  p.OutboundAccess,
		InboundGrant:    p.InboundGrant,
		EffectiveAccess: PeerAccessNone,
		UpdatedAt:       p.UpdatedAt,
		Why:             p.Why,
		Note:            p.Note,
	}
	h, err := store.OpenHome(p.Path, false, userHome)
	if err != nil {
		out.Status = "unreachable"
		out.Error = err.Error()
		return out
	}
	defer h.Close()
	targetCfg, err := OpenConfig(h)
	if err != nil {
		out.Status = "unreachable"
		out.Error = err.Error()
		return out
	}
	if err := VerifyPeerHomePermissions(h, targetCfg); err != nil {
		out.Status = "unreachable"
		out.Error = err.Error()
		return out
	}
	if targetCfg.EntityID != p.EntityID {
		out.Status = "entity_mismatch"
		out.Error = fmt.Sprintf("expected entity_id %s, found %s", p.EntityID, targetCfg.EntityID)
		return out
	}
	out.DisplayName = targetCfg.DisplayName
	grant := FindPeerInboundGrant(targetCfg, callerCfg.EntityID)
	out.TargetInbound = grant
	if p.OutboundAccess == PeerAccessNone {
		out.Status = "grant-only"
		return out
	}
	eff := EffectivePeerAccess(p.OutboundAccess, grant)
	out.EffectiveAccess = eff
	switch eff {
	case PeerAccessReadWrite:
		out.Status = "active:readwrite"
	case PeerAccessReadOnly:
		out.Status = "active:readonly"
	default:
		out.Status = "unauthorized"
		out.Error = "target ledger does not grant inbound access to caller"
	}
	return out
}

// ListPeers inspects every peer declared in cfg.
func (s *Service) ListPeers(cfg ConfigV3, userHome string) []PeerInspection {
	out := make([]PeerInspection, 0, len(cfg.Peers))
	for _, p := range cfg.Peers {
		out = append(out, InspectPeer(cfg, p, userHome))
	}
	return out
}

// PeerLinkOptions configures sula-bio peer link.
type PeerLinkOptions struct {
	FromPath    string
	AsAlias     string
	ToPath      string
	BackAsAlias string
	Access      string
	Why         string
	Note        string
	UserHome    string
}

// PeerEndpointSummary summarizes one side of a peer link result.
type PeerEndpointSummary struct {
	Path           string `json:"path"`
	EntityID       string `json:"entity_id"`
	DisplayName    string `json:"display_name"`
	AliasForPeer   string `json:"alias_for_peer,omitempty"`
	OutboundAccess string `json:"outbound_access"`
	InboundGrant   string `json:"inbound_grant"`
}

// PeerLinkResult reports the outcome of LinkPeers.
type PeerLinkResult struct {
	Mode   string              `json:"mode"` // bilateral | unilateral
	Access string              `json:"access"`
	From   PeerEndpointSummary `json:"from"`
	To     PeerEndpointSummary `json:"to"`
}

// LinkPeers atomically updates bio.json in both ledgers under lexicographically
// ordered exclusive file locks to prevent deadlocks.
func (s *Service) LinkPeers(ctx context.Context, opts PeerLinkOptions) (PeerLinkResult, error) {
	access := strings.TrimSpace(opts.Access)
	if access == "" {
		access = PeerAccessReadOnly
	}
	if access != PeerAccessReadOnly && access != PeerAccessReadWrite {
		return PeerLinkResult{}, fail("E_INVALID_REQUEST", "access must be readonly or readwrite")
	}
	asAlias := strings.TrimSpace(opts.AsAlias)
	if !ValidPeerAlias(asAlias) {
		return PeerLinkResult{}, fail("E_INVALID_REQUEST", fmt.Sprintf("invalid --as alias %q", opts.AsAlias))
	}
	backAs := strings.TrimSpace(opts.BackAsAlias)
	bilateral := backAs != ""
	if bilateral && !ValidPeerAlias(backAs) {
		return PeerLinkResult{}, fail("E_INVALID_REQUEST", fmt.Sprintf("invalid --back-as alias %q", opts.BackAsAlias))
	}
	why := strings.TrimSpace(opts.Why)
	if why != "" && !singleLine(why, 512) {
		return PeerLinkResult{}, fail("E_INVALID_REQUEST", "--why must be a single line (<= 512 bytes)")
	}
	note := strings.TrimSpace(opts.Note)
	if note != "" && !singleLine(note, 512) {
		return PeerLinkResult{}, fail("E_INVALID_REQUEST", "--note must be a single line (<= 512 bytes)")
	}
	fromAbs, err := filepath.Abs(strings.TrimSpace(opts.FromPath))
	if err != nil {
		return PeerLinkResult{}, err
	}
	toAbs, err := filepath.Abs(strings.TrimSpace(opts.ToPath))
	if err != nil {
		return PeerLinkResult{}, err
	}
	fromAbs = filepath.Clean(fromAbs)
	toAbs = filepath.Clean(toAbs)
	if fromAbs == toAbs {
		return PeerLinkResult{}, fail("E_INVALID_REQUEST", "--from and --to must refer to distinct ledgers")
	}

	hFrom, err := store.OpenHome(fromAbs, true, opts.UserHome)
	if err != nil {
		return PeerLinkResult{}, err
	}
	defer hFrom.Close()
	hTo, err := store.OpenHome(toAbs, true, opts.UserHome)
	if err != nil {
		return PeerLinkResult{}, err
	}
	defer hTo.Close()

	now := time.Now().UTC()
	if s != nil && s.Clock != nil {
		now = s.Clock().UTC()
	}
	stamp := now.Format(time.RFC3339)

	var res PeerLinkResult
	applyBoth := func(txFrom, txTo *store.Tx) error {
		cfgFrom, err := OpenConfig(hFrom)
		if err != nil {
			return err
		}
		cfgTo, err := OpenConfig(hTo)
		if err != nil {
			return err
		}
		if err := CheckFormatWrite(cfgFrom.FormatAccess); err != nil {
			return err
		}
		if err := CheckFormatWrite(cfgTo.FormatAccess); err != nil {
			return err
		}
		if cfgFrom.RoleKind == "backup_readonly" || cfgTo.RoleKind == "backup_readonly" {
			return fail(ErrEntityReadOnlyRole, "cannot link backup_readonly ledger")
		}
		if cfgFrom.EntityID == cfgTo.EntityID {
			return fail(ErrInvalidRequest, "cannot link an entity to itself")
		}

		// Snapshot original private peers.json bytes for rollback if the second replace fails.
		var origFrom []byte
		if prFrom := hFrom.PrivateRoot(); prFrom != nil {
			origFrom, _ = store.ReadRegularBounded(prFrom, "peers.json", 1<<20)
		}

		// Build updated peer record in From (referencing To).
		fromPeer := findExistingPeer(cfgFrom.Peers, cfgTo.EntityID)
		fromPeer.EntityID = cfgTo.EntityID
		fromPeer.Path = hTo.Path()
		fromPeer.Alias = asAlias
		fromPeer.OutboundAccess = access
		if bilateral {
			fromPeer.InboundGrant = access
		} else if !ValidPeerAccess(fromPeer.InboundGrant) {
			fromPeer.InboundGrant = PeerAccessNone
		}
		fromPeer.UpdatedAt = stamp
		if why != "" {
			fromPeer.Why = why
		}
		if note != "" {
			fromPeer.Note = note
		}
		if err := upsertPeer(&cfgFrom, fromPeer); err != nil {
			return err
		}

		// Build updated peer record in To (referencing From).
		toPeer := findExistingPeer(cfgTo.Peers, cfgFrom.EntityID)
		toPeer.EntityID = cfgFrom.EntityID
		toPeer.Path = hFrom.Path()
		toPeer.InboundGrant = access
		if bilateral {
			toPeer.Alias = backAs
			toPeer.OutboundAccess = access
		} else if !ValidPeerAccess(toPeer.OutboundAccess) {
			toPeer.OutboundAccess = PeerAccessNone
		}
		toPeer.UpdatedAt = stamp
		if why != "" {
			toPeer.Why = why
		}
		if note != "" {
			toPeer.Note = note
		}
		if err := upsertPeer(&cfgTo, toPeer); err != nil {
			return err
		}

		if err := ValidatePeers(cfgFrom.EntityID, cfgFrom.Peers); err != nil {
			return fail(ErrInvalidRequest, "from ledger peers invalid: "+err.Error())
		}
		if err := ValidatePeers(cfgTo.EntityID, cfgTo.Peers); err != nil {
			return fail(ErrInvalidRequest, "to ledger peers invalid: "+err.Error())
		}

		dataFrom, err := marshalPrivatePeers(cfgFrom.Peers)
		if err != nil {
			return err
		}
		dataTo, err := marshalPrivatePeers(cfgTo.Peers)
		if err != nil {
			return err
		}

		if err := txFrom.Replace("peers.json", dataFrom, "peer-link"); err != nil {
			return err
		}
		if err := txTo.Replace("peers.json", dataTo, "peer-link"); err != nil {
			if len(origFrom) > 0 {
				_ = txFrom.Replace("peers.json", origFrom, "peer-link-rollback")
			}
			return err
		}
		if _, err := ApprovePeerTrust(hFrom, fromPeer, "peer link", now); err != nil {
			return err
		}
		if _, err := ApprovePeerTrust(hTo, toPeer, "peer link", now); err != nil {
			return err
		}

		mode := "unilateral"
		if bilateral {
			mode = "bilateral"
		}
		res = PeerLinkResult{
			Mode:   mode,
			Access: access,
			From: PeerEndpointSummary{
				Path:           hFrom.Path(),
				EntityID:       cfgFrom.EntityID,
				DisplayName:    cfgFrom.DisplayName,
				AliasForPeer:   fromPeer.Alias,
				OutboundAccess: fromPeer.OutboundAccess,
				InboundGrant:   fromPeer.InboundGrant,
			},
			To: PeerEndpointSummary{
				Path:           hTo.Path(),
				EntityID:       cfgTo.EntityID,
				DisplayName:    cfgTo.DisplayName,
				AliasForPeer:   toPeer.Alias,
				OutboundAccess: toPeer.OutboundAccess,
				InboundGrant:   toPeer.InboundGrant,
			},
		}
		return nil
	}

	// Acquire locks in deterministic lexicographical path order to prevent deadlocks.
	if hFrom.Path() < hTo.Path() {
		err = hFrom.Update(ctx, func(txFrom *store.Tx) error {
			return hTo.Update(ctx, func(txTo *store.Tx) error {
				return applyBoth(txFrom, txTo)
			})
		})
	} else {
		err = hTo.Update(ctx, func(txTo *store.Tx) error {
			return hFrom.Update(ctx, func(txFrom *store.Tx) error {
				return applyBoth(txFrom, txTo)
			})
		})
	}
	return res, err
}

func findExistingPeer(peers []Peer, entityID string) Peer {
	for _, p := range peers {
		if p.EntityID == entityID {
			return p
		}
	}
	return Peer{
		EntityID:       entityID,
		OutboundAccess: PeerAccessNone,
		InboundGrant:   PeerAccessNone,
	}
}

func upsertPeer(cfg *ConfigV3, next Peer) error {
	if next.Alias != "" {
		for _, p := range cfg.Peers {
			if p.EntityID != next.EntityID && p.Alias == next.Alias {
				return fail("E_INVALID_REQUEST", fmt.Sprintf("peer alias %q is already assigned to entity %s", next.Alias, p.EntityID))
			}
		}
	}
	for i := range cfg.Peers {
		if cfg.Peers[i].EntityID == next.EntityID {
			cfg.Peers[i] = next
			return nil
		}
	}
	cfg.Peers = append(cfg.Peers, next)
	return nil
}

// PeerRevokeResult reports the outcome of a single-side peer revocation.
type PeerRevokeResult struct {
	EntityID       string `json:"entity_id"`
	TargetEntityID string `json:"target_entity_id"`
	TargetAlias    string `json:"target_alias,omitempty"`
	Direction      string `json:"direction"`
	Removed        bool   `json:"removed"`
}

// RevokePeer unilaterally revokes inbound_grant and/or outbound_access for target
// (matched by alias or entity_id) in the local ledger without requiring peer cooperation.
func (s *Service) RevokePeer(ctx context.Context, h *store.Home, expectedEntityID, target, direction string) (PeerRevokeResult, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return PeerRevokeResult{}, fail("E_INVALID_REQUEST", "peer revoke requires --target")
	}
	targetID := strings.TrimPrefix(target, "@id:")
	if direction == "" {
		direction = "both"
	}
	if !slices.Contains([]string{"both", "inbound", "outbound"}, direction) {
		return PeerRevokeResult{}, fail("E_INVALID_REQUEST", "direction must be both, inbound, or outbound")
	}
	now := time.Now().UTC()
	if s != nil && s.Clock != nil {
		now = s.Clock().UTC()
	}
	stamp := now.Format(time.RFC3339)

	var res PeerRevokeResult
	err := h.Update(ctx, func(tx *store.Tx) error {
		cfg, err := CheckWriteIdentity(h, expectedEntityID)
		if err != nil {
			return err
		}
		idx := -1
		for i, p := range cfg.Peers {
			if (p.Alias != "" && p.Alias == target) || p.EntityID == targetID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fail("E_ENTITY_NOT_FOUND", fmt.Sprintf("no peer matching %q", target))
		}
		p := cfg.Peers[idx]
		res = PeerRevokeResult{
			EntityID:       cfg.EntityID,
			TargetEntityID: p.EntityID,
			TargetAlias:    p.Alias,
			Direction:      direction,
		}
		switch direction {
		case "both":
			cfg.Peers = slices.Delete(cfg.Peers, idx, idx+1)
			res.Removed = true
		case "inbound":
			p.InboundGrant = PeerAccessNone
			p.UpdatedAt = stamp
			if p.OutboundAccess == PeerAccessNone {
				cfg.Peers = slices.Delete(cfg.Peers, idx, idx+1)
				res.Removed = true
			} else {
				cfg.Peers[idx] = p
			}
		case "outbound":
			p.OutboundAccess = PeerAccessNone
			p.Alias = ""
			p.UpdatedAt = stamp
			if p.InboundGrant == PeerAccessNone {
				cfg.Peers = slices.Delete(cfg.Peers, idx, idx+1)
				res.Removed = true
			} else {
				cfg.Peers[idx] = p
			}
		}
		if cfg.Peers == nil {
			cfg.Peers = []Peer{}
		}
		if err := ValidatePeers(cfg.EntityID, cfg.Peers); err != nil {
			return err
		}
		data, err := marshalPrivatePeers(cfg.Peers)
		if err != nil {
			return err
		}
		if err := tx.Replace("peers.json", data, "peer-revoke"); err != nil {
			return err
		}
		if tp := LedgerTrustPath(h); tp != "" {
			oldName := p.EntityID
			if p.Alias != "" {
				oldName = p.Alias + ":" + p.EntityID
			}
			_, _ = RevokeTrustItem(tp, TrustKindPeer, oldName)
			_, _ = RevokeTrustItem(tp, TrustKindPeer, p.EntityID)
			if !res.Removed {
				for _, kept := range cfg.Peers {
					if kept.EntityID == p.EntityID {
						_, _ = ApprovePeerTrust(h, kept, "peer revoke partial", now)
						break
					}
				}
			}
		}
		return nil
	})
	return res, err
}

func marshalPrivatePeers(peers []Peer) ([]byte, error) {
	if peers == nil {
		peers = []Peer{}
	}
	return marshalJSONPretty(struct {
		Format string `json:"format"`
		Peers  []Peer `json:"peers"`
	}{
		Format: "sula-bio/peers@1",
		Peers:  peers,
	})
}
