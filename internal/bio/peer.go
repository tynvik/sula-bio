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

	PeerScopeFull      = "full"
	PeerScopeStateOnly = "state-only"

	// MaxPeers is the v1.2.0 hard peer count ceiling.
	MaxPeers = 128
	// LegacyMaxPeers is the v1.1.7 peer count ceiling; exceeding it requires
	// explicit opt-in (--allow-over-64-peers) so operators acknowledge the
	// downgrade constraint (R12).
	LegacyMaxPeers = 64
)

var peerAliasPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// Peer declares an explicit, target-verified peer relationship in PrivateRoot(eid)/peers.json.
type Peer struct {
	Alias                string   `json:"alias,omitempty"`
	EntityID             string   `json:"entity_id"`
	Path                 string   `json:"path"`
	OutboundAccess       string   `json:"outbound_access"`
	InboundGrant         string   `json:"inbound_grant"`
	ScopeMode            string   `json:"scope_mode,omitempty"`             // "" | "full" | "state-only"
	AllowTopics          []string `json:"allow_topics,omitempty"`           // optional topic allowlist
	AllowSubjectPrefixes []string `json:"allow_subject_prefixes,omitempty"` // optional subject_key prefix allowlist
	AllowSessions        *bool    `json:"allow_sessions,omitempty"`         // nil: true when unscoped, false when scoped
	UpdatedAt            string   `json:"updated_at"`
	Note                 string   `json:"note,omitempty"`
	Why                  string   `json:"why,omitempty"`
}

// PeerScope is the effective bilateral scope computed as the intersection of
// caller outbound scope and target inbound scope.
type PeerScope struct {
	ScopeMode            string   `json:"scope_mode"`
	AllowTopics          []string `json:"allow_topics,omitempty"`
	AllowSubjectPrefixes []string `json:"allow_subject_prefixes,omitempty"`
	AllowSessions        bool     `json:"allow_sessions"`
	Restricted           bool     `json:"restricted,omitempty"`
	EmptyIntersection    bool     `json:"empty_intersection,omitempty"`
}

// ValidPeerScopeMode reports whether mode is empty, "full", or "state-only".
func ValidPeerScopeMode(mode string) bool {
	return mode == "" || mode == PeerScopeFull || mode == PeerScopeStateOnly
}

func normalizePeerStringList(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]bool, len(items))
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// SubjectPrefixMatches performs a segment-boundary-safe prefix match so
// "state.alpha" matches "state.alpha" and "state.alpha.future" without matching
// "state.alphabet", while prefixes ending in a separator (e.g. "progress.")
// match any key with that prefix.
func SubjectPrefixMatches(key, prefix string) bool {
	if prefix == "" {
		return true
	}
	if key == "" {
		return false
	}
	if key == prefix {
		return true
	}
	if !strings.HasPrefix(key, prefix) {
		return false
	}
	last := prefix[len(prefix)-1]
	if last == '.' || last == '/' || last == '_' || last == ':' || last == '-' {
		return true
	}
	next := key[len(prefix)]
	return next == '.' || next == '/' || next == '_' || next == ':' || next == '-'
}

// NormalizedScope derives the effective single-side PeerScope from a Peer record.
// Unscoped legacy peers default to full read access with sessions allowed.
// Any scoped peer (state-only, allow_topics, or allow_subject_prefixes) defaults
// AllowSessions to false unless explicitly set true.
func (p Peer) NormalizedScope() PeerScope {
	mode := strings.TrimSpace(p.ScopeMode)
	if mode == "" {
		mode = PeerScopeFull
	}
	topics := normalizePeerStringList(p.AllowTopics)
	prefixes := normalizePeerStringList(p.AllowSubjectPrefixes)
	isScoped := mode == PeerScopeStateOnly || len(topics) > 0 || len(prefixes) > 0
	allowSess := !isScoped
	if p.AllowSessions != nil {
		allowSess = *p.AllowSessions
	}
	restricted := isScoped || !allowSess
	return PeerScope{
		ScopeMode:            mode,
		AllowTopics:          topics,
		AllowSubjectPrefixes: prefixes,
		AllowSessions:        allowSess,
		Restricted:           restricted,
	}
}

// IntersectPeerScopes computes the strict bilateral intersection of two PeerScopes.
func IntersectPeerScopes(a, b PeerScope) PeerScope {
	mode := PeerScopeFull
	if a.ScopeMode == PeerScopeStateOnly || b.ScopeMode == PeerScopeStateOnly {
		mode = PeerScopeStateOnly
	}
	allowSess := a.AllowSessions && b.AllowSessions
	empty := a.EmptyIntersection || b.EmptyIntersection

	var topics []string
	switch {
	case len(a.AllowTopics) == 0 && len(b.AllowTopics) == 0:
		topics = nil
	case len(a.AllowTopics) == 0:
		topics = slices.Clone(b.AllowTopics)
	case len(b.AllowTopics) == 0:
		topics = slices.Clone(a.AllowTopics)
	default:
		bSet := make(map[string]bool, len(b.AllowTopics))
		for _, t := range b.AllowTopics {
			bSet[t] = true
		}
		for _, t := range a.AllowTopics {
			if bSet[t] {
				topics = append(topics, t)
			}
		}
		slices.Sort(topics)
		if len(topics) == 0 {
			empty = true
		}
	}

	var prefixes []string
	switch {
	case len(a.AllowSubjectPrefixes) == 0 && len(b.AllowSubjectPrefixes) == 0:
		prefixes = nil
	case len(a.AllowSubjectPrefixes) == 0:
		prefixes = slices.Clone(b.AllowSubjectPrefixes)
	case len(b.AllowSubjectPrefixes) == 0:
		prefixes = slices.Clone(a.AllowSubjectPrefixes)
	default:
		seen := map[string]bool{}
		add := func(s string) {
			if !seen[s] {
				seen[s] = true
				prefixes = append(prefixes, s)
			}
		}
		for _, pa := range a.AllowSubjectPrefixes {
			for _, pb := range b.AllowSubjectPrefixes {
				switch {
				case pa == pb:
					add(pa)
				case SubjectPrefixMatches(pa, pb):
					add(pa)
				case SubjectPrefixMatches(pb, pa):
					add(pb)
				}
			}
		}
		slices.Sort(prefixes)
		if len(prefixes) == 0 {
			empty = true
		}
	}

	if empty {
		allowSess = false
	}
	restricted := mode == PeerScopeStateOnly || len(topics) > 0 || len(prefixes) > 0 || !allowSess || empty
	return PeerScope{
		ScopeMode:            mode,
		AllowTopics:          topics,
		AllowSubjectPrefixes: prefixes,
		AllowSessions:        allowSess,
		Restricted:           restricted,
		EmptyIntersection:    empty,
	}
}

// IsRestricted reports whether any scope restriction is active.
func (s *PeerScope) IsRestricted() bool {
	return s != nil && s.Restricted
}

// SessionsAllowed reports whether session transcripts/hints/hits may be read.
// state-only scopes strictly forbid session reads even if AllowSessions was set.
func (s *PeerScope) SessionsAllowed() bool {
	if s == nil {
		return true
	}
	return !s.EmptyIntersection && s.AllowSessions && !s.StateOnly()
}

// StateOnly reports whether grain history is filtered out.
func (s *PeerScope) StateOnly() bool {
	return s != nil && s.ScopeMode == PeerScopeStateOnly
}

// AllowsTopic reports whether entries in topic are permitted.
func (s *PeerScope) AllowsTopic(topic string) bool {
	if s == nil {
		return true
	}
	if s.EmptyIntersection {
		return false
	}
	if len(s.AllowTopics) == 0 {
		return true
	}
	return slices.Contains(s.AllowTopics, topic)
}

// AllowsLawScope reports whether standing laws in scope are permitted.
func (s *PeerScope) AllowsLawScope(scope string) bool {
	if s == nil {
		return true
	}
	if s.EmptyIntersection {
		return false
	}
	if len(s.AllowTopics) == 0 {
		return true
	}
	if scope == "" {
		scope = "core"
	}
	return slices.Contains(s.AllowTopics, scope)
}

// AllowsSubjectKey reports whether a subject_key (and optional key_given) matches
// the allowed subject prefix list (or true if no prefix list is set).
func (s *PeerScope) AllowsSubjectKey(subjectKey, keyGiven string) bool {
	if s == nil {
		return true
	}
	if s.EmptyIntersection {
		return false
	}
	if len(s.AllowSubjectPrefixes) == 0 {
		return true
	}
	for _, pref := range s.AllowSubjectPrefixes {
		if (subjectKey != "" && SubjectPrefixMatches(subjectKey, pref)) ||
			(keyGiven != "" && SubjectPrefixMatches(keyGiven, pref)) {
			return true
		}
	}
	return false
}

// AllowsEntry reports whether an entry (with optional amend-remapped subject key)
// falls inside the effective PeerScope. Unknown temporal_law fails closed under state-only.
func (s *PeerScope) AllowsEntry(e EntryV4, effectiveKey string) bool {
	if s == nil {
		return true
	}
	if s.EmptyIntersection {
		return false
	}
	if s.StateOnly() && e.EffectiveTemporalLaw() != "state" {
		return false
	}
	if !s.AllowsTopic(e.Topic) {
		return false
	}
	sk := effectiveKey
	if sk == "" {
		sk = e.SubjectKey
	}
	return s.AllowsSubjectKey(sk, "")
}

// ScopedConflictGroup is a post-fold conflict group filtered through PeerScope.
// When any active member of the original conflict group is outside PeerScope,
// CounterpartHidden is set true and out-of-scope IDs are omitted.
type ScopedConflictGroup struct {
	Reason            EntryConflictReason
	Key               string
	VisibleEntryIDs   []string
	CounterpartHidden bool
}

// ScopedFold enforces the R3 fold-before-filter invariant at the type level:
// it can ONLY be constructed from an already-completed global FoldResult via
// ScopeFold, ensuring superseded or contested state is computed over the full
// ledger before any PeerScope visibility filtering is applied.
type ScopedFold struct {
	fold           FoldResult
	amend          AmendOverlay
	scope          *PeerScope
	byID           map[string]EntryV4
	active         []EntryV4
	activeSet      map[string]bool
	foldedCount    int
	conflictGroups []ScopedConflictGroup
	warnings       []string
	ledgerHead     string
}

// ScopeFold applies PeerScope visibility filtering AFTER global FoldEntriesV4.
// Filtering predicates check scope != nil (never relying solely on IsRestricted()).
func ScopeFold(fold FoldResult, amend AmendOverlay, scope *PeerScope) ScopedFold {
	byID := make(map[string]EntryV4, len(fold.Canonical))
	for _, e := range fold.Canonical {
		if _, exists := byID[e.ID]; !exists {
			byID[e.ID] = e
		}
	}
	allows := func(e EntryV4) bool {
		if scope == nil {
			return true
		}
		return scope.AllowsEntry(e, EffectiveSubjectKey(e, amend))
	}

	var active []EntryV4
	if scope == nil {
		active = fold.ActiveEntries
	} else {
		active = make([]EntryV4, 0, len(fold.ActiveEntries))
		for _, e := range fold.ActiveEntries {
			if !allows(e) {
				continue
			}
			active = append(active, e)
		}
	}

	foldedCount := 0
	if scope == nil {
		foldedCount = len(fold.Superseded)
	} else {
		for _, id := range fold.Superseded {
			if e, ok := byID[id]; ok && allows(e) {
				foldedCount++
			}
		}
	}

	var cGroups []ScopedConflictGroup
	for _, grp := range fold.ConflictGroups {
		var vis []string
		hidden := false
		for _, id := range grp.EntryIDs {
			if !fold.ContestedSet[id] {
				continue
			}
			e, ok := byID[id]
			if !ok {
				continue
			}
			if allows(e) {
				vis = append(vis, id)
			} else {
				hidden = true
			}
		}
		if len(vis) == 0 {
			continue
		}
		key := grp.Key
		if scope != nil {
			// R4: Never leak out-of-scope parent IDs, pre-amend subject keys, or hidden counterpart keys.
			if hidden {
				key = ""
			} else if grp.Reason == ConflictSupersedeFork {
				if parent, ok := byID[grp.Key]; !ok || !allows(parent) {
					key = ""
				}
			} else if grp.Reason == ConflictSubjectKey {
				key = EffectiveSubjectKey(byID[vis[0]], amend)
			}
		}
		cGroups = append(cGroups, ScopedConflictGroup{
			Reason:            grp.Reason,
			Key:               key,
			VisibleEntryIDs:   vis,
			CounterpartHidden: hidden,
		})
	}

	// R4: Warnings (especially WarnInvisibleUnicode) MUST ONLY be derived from
	// entries allowed by scope so out-of-scope grain/private entries never leak.
	var warnings []string
	if scope == nil {
		warnings = append(warnings, fold.Warnings...)
	}
	for _, e := range fold.Canonical {
		if !allows(e) {
			continue
		}
		if len(e.InvisibleTags) > 0 {
			warnings = append(warnings, WarnInvisibleUnicode)
			break
		}
	}
	warnings = unique(warnings)

	// Scoped LedgerHead: when scope != nil, derive head strictly from visible
	// canonical entries so out-of-scope writes are not observable via LedgerHead.
	var lHead string
	if scope == nil {
		lHead = LedgerHead(fold.Canonical)
	} else {
		visCanon := make([]EntryV4, 0, len(active))
		for _, e := range fold.Canonical {
			if allows(e) {
				visCanon = append(visCanon, e)
			}
		}
		lHead = LedgerHead(visCanon)
	}

	return ScopedFold{
		fold:           fold,
		amend:          amend,
		scope:          scope,
		byID:           byID,
		active:         active,
		foldedCount:    foldedCount,
		conflictGroups: cGroups,
		warnings:       warnings,
		ledgerHead:     lHead,
	}
}

func (sf ScopedFold) ActiveEntries() []EntryV4              { return sf.active }
func (sf ScopedFold) ActiveCount() int                      { return len(sf.active) }
func (sf ScopedFold) FoldedCount() int                      { return sf.foldedCount }
func (sf ScopedFold) ConflictGroups() []ScopedConflictGroup { return sf.conflictGroups }
func (sf ScopedFold) Warnings() []string                    { return sf.warnings }
func (sf ScopedFold) LedgerHead() string                    { return sf.ledgerHead }
func (sf ScopedFold) ContestedSet() map[string]bool         { return sf.fold.ContestedSet }
func (sf ScopedFold) SupersededSet() map[string]bool        { return sf.fold.SupersededSet }
func (sf ScopedFold) Canonical() []EntryV4                  { return sf.fold.Canonical }
func (sf ScopedFold) EntryByID(id string) (EntryV4, bool)   { e, ok := sf.byID[id]; return e, ok }
func (sf ScopedFold) Scope() *PeerScope                     { return sf.scope }
func (sf ScopedFold) Amend() AmendOverlay                   { return sf.amend }
func (sf ScopedFold) Fold() FoldResult                      { return sf.fold }
func (sf ScopedFold) Allows(e EntryV4) bool {
	if sf.scope == nil {
		return true
	}
	return sf.scope.AllowsEntry(e, EffectiveSubjectKey(e, sf.amend))
}

// FilterEvidenceRefs strips out-of-scope entry: references and (when sessions
// are forbidden, including state-only) session: references (R4).
func (sf ScopedFold) FilterEvidenceRefs(refs []string) []string {
	if len(refs) == 0 || sf.scope == nil {
		return refs
	}
	allowSess := sf.scope.SessionsAllowed()
	var out []string
	for _, ref := range refs {
		if strings.HasPrefix(ref, "session:") {
			if !allowSess {
				continue
			}
			out = append(out, ref)
			continue
		}
		if targetID, ok := strings.CutPrefix(ref, "entry:"); ok {
			e, exists := sf.byID[targetID]
			if !exists || !sf.Allows(e) {
				continue
			}
			out = append(out, ref)
			continue
		}
		if e, exists := sf.byID[ref]; exists && !sf.Allows(e) {
			continue
		}
		out = append(out, ref)
	}
	return out
}

// VisibleRevisions counts ancestry revisions strictly within PeerScope so
// out-of-scope superseded ancestors never leak through revision counts (R4).
func (sf ScopedFold) VisibleRevisions(id string) int {
	if sf.scope == nil {
		return countRevisions(id, sf.byID)
	}
	visited := map[string]bool{id: true}
	queue := []string{id}
	for len(queue) > 0 && len(visited) < 256 {
		cur := queue[0]
		queue = queue[1:]
		e, ok := sf.byID[cur]
		if !ok {
			continue
		}
		for _, parent := range e.Parents() {
			if parent == "" || visited[parent] {
				continue
			}
			pe, pOK := sf.byID[parent]
			if !pOK || !sf.Allows(pe) {
				continue
			}
			visited[parent] = true
			queue = append(queue, parent)
		}
	}
	return len(visited)
}

// FormatScopeSummary returns a concise human-readable summary of a PeerScope.
func (s *PeerScope) FormatScopeSummary() string {
	if s == nil || !s.Restricted {
		return "full"
	}
	parts := []string{s.ScopeMode}
	if s.EmptyIntersection {
		parts = append(parts, "empty-intersection")
	}
	if len(s.AllowTopics) > 0 {
		parts = append(parts, "topics="+strings.Join(s.AllowTopics, ","))
	}
	if len(s.AllowSubjectPrefixes) > 0 {
		parts = append(parts, "prefix="+strings.Join(s.AllowSubjectPrefixes, ","))
	}
	if !s.AllowSessions {
		parts = append(parts, "sessions=off")
	} else {
		parts = append(parts, "sessions=on")
	}
	return strings.Join(parts, " ")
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

// ValidatePeers verifies every peer entry in bio.json / peers.json (up to MaxPeers=128).
func ValidatePeers(selfEntityID string, peers []Peer) error {
	if peers == nil {
		return errors.New("peers must be an array")
	}
	if len(peers) > MaxPeers {
		return fmt.Errorf("too many peers configured (%d > %d)", len(peers), MaxPeers)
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
		if !ValidPeerScopeMode(p.ScopeMode) {
			return fmt.Errorf("invalid peer scope_mode %q", p.ScopeMode)
		}
		if len(p.AllowTopics) > 64 {
			return errors.New("too many peer allow_topics")
		}
		for _, t := range p.AllowTopics {
			if t != "core" && !IsTopic(t) {
				return fmt.Errorf("invalid peer allow_topic %q", t)
			}
		}
		if len(p.AllowSubjectPrefixes) > 64 {
			return errors.New("too many peer allow_subject_prefixes")
		}
		for _, pref := range p.AllowSubjectPrefixes {
			if strings.TrimSpace(pref) == "" || !singleLine(pref, 128) {
				return fmt.Errorf("invalid peer allow_subject_prefix %q", pref)
			}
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

// ValidatePeersForSave enforces ValidatePeers plus the R12 downgrade safety
// gate: exceeding LegacyMaxPeers (64) requires explicit allowOver64 opt-in.
func ValidatePeersForSave(selfEntityID string, peers []Peer, allowOver64 bool) error {
	if err := ValidatePeers(selfEntityID, peers); err != nil {
		return err
	}
	if len(peers) > LegacyMaxPeers && !allowOver64 {
		return fmt.Errorf("saving %d peers exceeds v1.1.7 limit (%d); pass --allow-over-64-peers to acknowledge downgrade incompatibility", len(peers), LegacyMaxPeers)
	}
	return nil
}

// ExportLegacyPeers returns at most the first LegacyMaxPeers (64) peers sorted
// deterministically by (alias, entity_id) for safe downgrade to v1.1.7 (R12).
func ExportLegacyPeers(peers []Peer) []Peer {
	cp := slices.Clone(peers)
	slices.SortFunc(cp, func(a, b Peer) int {
		if n := strings.Compare(a.Alias, b.Alias); n != 0 {
			return n
		}
		return strings.Compare(a.EntityID, b.EntityID)
	})
	if len(cp) > LegacyMaxPeers {
		cp = cp[:LegacyMaxPeers]
	}
	return cp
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

// FindPeerEntry returns the target ledger's Peer entry matching callerEntityID, if any.
func FindPeerEntry(targetCfg ConfigV3, callerEntityID string) (Peer, bool) {
	for _, entry := range targetCfg.Peers {
		if entry.EntityID == callerEntityID {
			return entry, true
		}
	}
	return Peer{}, false
}

// FindPeerInboundGrant returns the inbound_grant granted by targetCfg to callerEntityID.
func FindPeerInboundGrant(targetCfg ConfigV3, callerEntityID string) string {
	entry, ok := FindPeerEntry(targetCfg, callerEntityID)
	if !ok {
		return PeerAccessNone
	}
	if ValidPeerAccess(entry.InboundGrant) {
		return entry.InboundGrant
	}
	return PeerAccessNone
}

// PeerInspection describes the live target-verified state of one configured peer.
type PeerInspection struct {
	Alias           string     `json:"alias,omitempty"`
	EntityID        string     `json:"entity_id"`
	DisplayName     string     `json:"display_name,omitempty"`
	Path            string     `json:"path"`
	OutboundAccess  string     `json:"outbound_access"`
	InboundGrant    string     `json:"inbound_grant"`
	TargetInbound   string     `json:"target_inbound_grant,omitempty"`
	EffectiveAccess string     `json:"effective_access"`
	EffectiveScope  *PeerScope `json:"effective_scope,omitempty"`
	Status          string     `json:"status"` // active:readonly | active:readwrite | grant-only | unauthorized | entity_mismatch | unreachable
	UpdatedAt       string     `json:"updated_at"`
	Why             string     `json:"why,omitempty"`
	Note            string     `json:"note,omitempty"`
	Error           string     `json:"error,omitempty"`
}

// InspectPeer opens the peer ledger read-only and verifies identity, permissions,
// reciprocal inbound_grant, and bilateral effective scope.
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
	targetEntry, hasTargetEntry := FindPeerEntry(targetCfg, callerCfg.EntityID)
	grant := PeerAccessNone
	if hasTargetEntry && ValidPeerAccess(targetEntry.InboundGrant) {
		grant = targetEntry.InboundGrant
	}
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
		return out
	}
	effScope := IntersectPeerScopes(p.NormalizedScope(), targetEntry.NormalizedScope())
	out.EffectiveScope = &effScope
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
	FromPath             string
	AsAlias              string
	ToPath               string
	BackAsAlias          string
	Access               string
	ScopeMode            string
	AllowTopics          []string
	AllowSubjectPrefixes []string
	AllowSessions        *bool
	Why                  string
	Note                 string
	UserHome             string
	AllowOver64Peers     bool
}

// PeerEndpointSummary summarizes one side of a peer link result.
type PeerEndpointSummary struct {
	Path           string     `json:"path"`
	EntityID       string     `json:"entity_id"`
	DisplayName    string     `json:"display_name"`
	AliasForPeer   string     `json:"alias_for_peer,omitempty"`
	OutboundAccess string     `json:"outbound_access"`
	InboundGrant   string     `json:"inbound_grant"`
	Scope          *PeerScope `json:"scope,omitempty"`
}

// PeerLinkResult reports the outcome of LinkPeers.
type PeerLinkResult struct {
	Mode           string              `json:"mode"` // bilateral | unilateral
	Access         string              `json:"access"`
	EffectiveScope *PeerScope          `json:"effective_scope,omitempty"`
	From           PeerEndpointSummary `json:"from"`
	To             PeerEndpointSummary `json:"to"`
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
	scopeMode := strings.TrimSpace(opts.ScopeMode)
	if !ValidPeerScopeMode(scopeMode) {
		return PeerLinkResult{}, fail("E_INVALID_REQUEST", fmt.Sprintf("invalid --scope %q (must be full or state-only)", opts.ScopeMode))
	}
	allowTopics := normalizePeerStringList(opts.AllowTopics)
	for _, t := range allowTopics {
		if t != "core" && !IsTopic(t) {
			return PeerLinkResult{}, fail("E_INVALID_REQUEST", fmt.Sprintf("invalid --allow-topic %q", t))
		}
	}
	allowPrefixes := normalizePeerStringList(opts.AllowSubjectPrefixes)
	for _, pref := range allowPrefixes {
		if !singleLine(pref, 128) {
			return PeerLinkResult{}, fail("E_INVALID_REQUEST", fmt.Sprintf("invalid --allow-subject-prefix %q", pref))
		}
	}
	hasScopeInput := scopeMode != "" || len(allowTopics) > 0 || len(allowPrefixes) > 0 || opts.AllowSessions != nil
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
		if hasScopeInput {
			fromPeer.ScopeMode = scopeMode
			fromPeer.AllowTopics = allowTopics
			fromPeer.AllowSubjectPrefixes = allowPrefixes
			if opts.AllowSessions != nil {
				v := *opts.AllowSessions
				fromPeer.AllowSessions = &v
			} else {
				fromPeer.AllowSessions = nil
			}
		}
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
		if hasScopeInput {
			toPeer.ScopeMode = scopeMode
			toPeer.AllowTopics = allowTopics
			toPeer.AllowSubjectPrefixes = allowPrefixes
			if opts.AllowSessions != nil {
				v := *opts.AllowSessions
				toPeer.AllowSessions = &v
			} else {
				toPeer.AllowSessions = nil
			}
		}
		if why != "" {
			toPeer.Why = why
		}
		if note != "" {
			toPeer.Note = note
		}
		if err := upsertPeer(&cfgTo, toPeer); err != nil {
			return err
		}

		if err := ValidatePeersForSave(cfgFrom.EntityID, cfgFrom.Peers, opts.AllowOver64Peers); err != nil {
			return fail(ErrInvalidRequest, "from ledger peers invalid: "+err.Error())
		}
		if err := ValidatePeersForSave(cfgTo.EntityID, cfgTo.Peers, opts.AllowOver64Peers); err != nil {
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
		fromScope := fromPeer.NormalizedScope()
		toScope := toPeer.NormalizedScope()
		effScope := IntersectPeerScopes(fromScope, toScope)
		res = PeerLinkResult{
			Mode:           mode,
			Access:         access,
			EffectiveScope: &effScope,
			From: PeerEndpointSummary{
				Path:           hFrom.Path(),
				EntityID:       cfgFrom.EntityID,
				DisplayName:    cfgFrom.DisplayName,
				AliasForPeer:   fromPeer.Alias,
				OutboundAccess: fromPeer.OutboundAccess,
				InboundGrant:   fromPeer.InboundGrant,
				Scope:          &fromScope,
			},
			To: PeerEndpointSummary{
				Path:           hTo.Path(),
				EntityID:       cfgTo.EntityID,
				DisplayName:    cfgTo.DisplayName,
				AliasForPeer:   toPeer.Alias,
				OutboundAccess: toPeer.OutboundAccess,
				InboundGrant:   toPeer.InboundGrant,
				Scope:          &toScope,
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
