package bio

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// LawEventV4Format is the Standard 1.0 content-addressed standing-law event format (SPEC-1.0 §6).
	LawEventV4Format = "sula-bio/law-event@4"

	// EmptyLawsHead is the deterministic head digest when zero law events exist.
	EmptyLawsHead = "ld4:00000000000000000000000000000000"

	MaxLawsBytes = 32 << 20
	maxLawEvent  = 1 << 20
)

var (
	lawIDV4Pattern = regexp.MustCompile(`^L-[a-z2-7]{10}$`)
	lawIDAnyRe     = regexp.MustCompile(`^L-[A-Za-z0-9_-]{4,32}$`)
)

// IsLawID reports whether id matches Standard 1.0 content-derived law ID grammar
// (or a legacy/test L-... ID accepted by external vectors).
func IsLawID(id string) bool {
	return lawIDV4Pattern.MatchString(id) || lawIDAnyRe.MatchString(id)
}

// DeriveLawIDV4 derives the content-addressed law_id for an "add" event:
//
//	law_id = "L-" || base32_lower_nopad(hex_decode(event_hash))[:10]
func DeriveLawIDV4(eventHash string) (string, error) {
	hexPart := strings.TrimPrefix(eventHash, "sha256:")
	raw, err := hex.DecodeString(hexPart)
	if err != nil || len(raw) != 32 {
		return "", fail(ErrLawsCorrupt, "invalid law event_hash hex")
	}
	return "L-" + Base32LowerNoPad(raw)[:10], nil
}

// ComputeLawExpectRev computes the per-law CAS token over sorted Fr(L):
//
//	expect_rev = "lr4:" || hex(SHA-256(F("sula-bio/law-rev@4", sort(Fr(L))...)))[:16]
func ComputeLawExpectRev(frontier []string) string {
	sorted := slices.Clone(frontier)
	slices.Sort(sorted)
	parts := make([][]byte, len(sorted))
	for i, h := range sorted {
		parts[i] = []byte(h)
	}
	return "lr4:" + DomainSHA256Hex(DomainLawRev, parts...)[:16]
}

// LawEventRelPath returns .sula-bio-relative path:
// laws/events/<event_hash_hex[0:2]>/<event_hash_hex>.json
func LawEventRelPath(eventHash string) string {
	h := strings.TrimPrefix(eventHash, "sha256:")
	return path.Join("laws", "events", h[:2], h+".json")
}

// LawEventWrapper is the on-disk Restricted JCS JSON object for one law-event@4 file.
type LawEventWrapper struct {
	Event     map[string]any `json:"event"`
	EventHash string         `json:"event_hash"`
	Sig       string         `json:"sig,omitempty"`
	RelPath   string         `json:"-"`
}

// LawVariant describes one active/non-retracted frontier variant of a law.
type LawVariant struct {
	EventHash  string   `json:"event_hash"`
	Op         string   `json:"op"`
	Scope      string   `json:"scope"`
	Text       string   `json:"text"`
	Why        string   `json:"why,omitempty"`
	By         string   `json:"by,omitempty"`
	At         string   `json:"at,omitempty"`
	SourceRefs []string `json:"source_refs,omitempty"`
}

// EvaluatedLaw captures the OR-Set Add-Wins state of one standing law ID.
type EvaluatedLaw struct {
	LawID     string       `json:"law_id"`
	Status    string       `json:"status"` // "active" | "retracted" | "contested"
	Frontier  []string     `json:"frontier"`
	ExpectRev string       `json:"expect_rev"`
	Texts     []string     `json:"texts"`
	Variants  []LawVariant `json:"variants,omitempty"`
}

// StandingLaw is one enforceable standing law rule (for contested laws, each
// non-retracted variant appears as an enforced StandingLaw with Contested=true).
type StandingLaw struct {
	ID         string   `json:"law_id"`
	Scope      string   `json:"scope"`
	Text       string   `json:"text"`
	ExpectRev  string   `json:"expect_rev,omitempty"`
	EventHash  string   `json:"event_hash,omitempty"`
	Contested  bool     `json:"contested,omitempty"`
	Variants   int      `json:"variants,omitempty"`
	SourceRefs []string `json:"source_refs,omitempty"`
	UpdatedAt  string   `json:"updated_at,omitempty"`
}

// LawOp configures a standing law DAG mutation (add, edit, retract, resolve).
type LawOp struct {
	Action               string   `json:"action"` // "add" | "edit" | "retract" | "resolve" (alias "remove" -> "retract")
	ExpectRev            string   `json:"expect_rev,omitempty"`
	ExpectHead           string   `json:"expect_head,omitempty"` // legacy alias accepted as ExpectRev when lr4:...
	OpID                 string   `json:"op_id,omitempty"`       // optional client idempotency note
	LawID                string   `json:"law_id,omitempty"`
	Scope                string   `json:"scope,omitempty"`
	Text                 string   `json:"text,omitempty"`
	Why                  string   `json:"why,omitempty"`
	Outcome              string   `json:"outcome,omitempty"` // for resolve: "active"|"keep"|"retract"
	Parents              []string `json:"parents,omitempty"` // optional explicit parents (must cover Fr(L) for resolve)
	Actor                string   `json:"actor,omitempty"`
	SourceRefs           []string `json:"source_refs,omitempty"`
	Nonce                string   `json:"nonce,omitempty"` // optional 32-hex override for deterministic tests
	Sig                  string   `json:"sig,omitempty"`   // optional SSHSIG over event_hash
	ExpectGovDigest      string   `json:"expect_gov_digest,omitempty"`
	RequireActiveSources bool     `json:"require_active_sources,omitempty"`
	RequireActiveEntries []string `json:"require_active_entries,omitempty"`
	RequireHumanOrigin   bool     `json:"require_human_origin,omitempty"` // v1.1 C3: enforce human-origin provenance chain
}

// LawsVerifyOptions configures controller signature gating during DAG evaluation.
type LawsVerifyOptions struct {
	ExpectedEID  string
	Controllers  map[string]bool
	PubKeys      map[string]string
	RequireFIDO  bool
	Revoked      map[string]RevokedKeyRecord
	Endorsements map[string]EndorsementRecord
}

// LawLedger is the evaluated Standard 1.0 standing-laws DAG state.
type LawLedger struct {
	Head          string                  `json:"head"`
	DAGHeads      []string                `json:"dag_heads,omitempty"`
	Events        []LawEventWrapper       `json:"events,omitempty"`
	Laws          map[string]EvaluatedLaw `json:"laws"`
	Rules         []StandingLaw           `json:"rules"`
	Proposals     []string                `json:"proposals"`
	AuditOrder    []string                `json:"audit_order"`
	Warnings      []string                `json:"warnings"`
	InvisibleHits []string                `json:"invisible_unicode_events,omitempty"`
}

// ParseLawEventWrapper strictly parses one law-event@4 JSON file.
func ParseLawEventWrapper(raw []byte) (LawEventWrapper, error) {
	if len(raw) > maxLawEvent {
		return LawEventWrapper{}, fail(ErrBudget, "law event exceeds 1 MiB limit")
	}
	val, err := ParseStrictJCS(raw, true)
	if err != nil {
		return LawEventWrapper{}, err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return LawEventWrapper{}, fail(ErrLawsCorrupt, "law event wrapper must be a JSON object")
	}
	ev, ok := obj["event"].(map[string]any)
	if !ok {
		return LawEventWrapper{}, fail(ErrLawsCorrupt, "law event wrapper missing event object")
	}
	eh, _ := obj["event_hash"].(string)
	sig, _ := obj["sig"].(string)
	return LawEventWrapper{
		Event:     ev,
		EventHash: eh,
		Sig:       sig,
	}, nil
}

// EvaluateLawsDAG verifies every event wrapper, enforces controller signature
// gating (SPEC-1.0 §6.5), detects cycles (E_LAWS_CYCLE) and dangling parents
// (W_LAWS_DANGLING_PARENT), computes deterministic topological+hash AuditOrder,
// and evaluates per-law frontiers Fr(L) under fail-safe OR-Set Add-Wins.
func EvaluateLawsDAG(wrappers []LawEventWrapper, opts LawsVerifyOptions) (LawLedger, error) {
	type dagNode struct {
		ev      map[string]any
		lid     string
		op      string
		parents []string
		enf     bool
	}
	nodes := make(map[string]*dagNode, len(wrappers))
	warnSet := make(map[string]bool)
	var proposals []string
	var invisibleHits []string

	for _, w := range wrappers {
		ev := w.Event
		eh := w.EventHash
		if ev == nil || stringField(ev, "format") != LawEventV4Format || !IsSHA256Digest(eh) {
			return LawLedger{}, fail(ErrLawsCorrupt, "invalid law-event@4 format or event_hash")
		}
		if opts.ExpectedEID != "" {
			if eid := stringField(ev, "entity_id"); eid != "" && eid != opts.ExpectedEID {
				return LawLedger{}, fail(ErrLawsCorrupt, fmt.Sprintf("law event entity_id %q does not match %q", eid, opts.ExpectedEID))
			}
		}
		if rawCrit, has := ev["crit"]; has {
			arr, ok := rawCrit.([]any)
			if !ok {
				return LawLedger{}, fail(ErrLawsCorrupt, "law event crit must be an array")
			}
			if len(arr) > 0 {
				var crit []string
				for _, item := range arr {
					if s, ok := item.(string); ok {
						crit = append(crit, s)
					}
				}
				return LawLedger{}, detail(ErrUnsupportedCrit, "unsupported critical extension in law-event@4", "crit", crit)
			}
		}
		evJCS, err := MarshalJCS(ev, true)
		if err != nil {
			return LawLedger{}, err
		}
		wantHash := "sha256:" + DomainSHA256Hex(DomainLawEvent, evJCS)
		if eh != wantHash {
			return LawLedger{}, fail(ErrLawsCorrupt, "law event_hash verification failed")
		}

		op := stringField(ev, "op")
		var lid string
		switch op {
		case "add":
			if _, hasLID := ev["law_id"]; hasLID {
				return LawLedger{}, fail(ErrLawsCorrupt, "add law event must not contain law_id")
			}
			nonce := stringField(ev, "nonce")
			text := stringField(ev, "text")
			if !hex32.MatchString(nonce) || text == "" {
				return LawLedger{}, fail(ErrLawsCorrupt, "add law event requires 32-hex nonce and non-empty text")
			}
			lid, err = DeriveLawIDV4(eh)
			if err != nil {
				return LawLedger{}, err
			}
		case "edit", "retract", "resolve":
			lid = stringField(ev, "law_id")
			if !strings.HasPrefix(lid, "L-") || len(lid) < 4 {
				return LawLedger{}, fail(ErrLawsCorrupt, fmt.Sprintf("%s law event requires valid L-... law_id", op))
			}
		default:
			return LawLedger{}, fail(ErrLawsCorrupt, fmt.Sprintf("unknown law op %q", op))
		}

		// Scan text/why for unescaped invisible Unicode (SPEC-1.0 §2.5.4).
		if _, found := DetectInvisibleUnicode(stringField(ev, "text")); found {
			warnSet[WarnInvisibleUnicode] = true
			invisibleHits = append(invisibleHits, eh)
		} else if _, found := DetectInvisibleUnicode(stringField(ev, "why")); found {
			warnSet[WarnInvisibleUnicode] = true
			invisibleHits = append(invisibleHits, eh)
		}

		// Controller signature gate (SPEC-1.0 §6.5 & §8.3) — fail closed whenever controllers are active.
		enf := true
		if len(opts.Controllers) > 0 {
			by := stringField(ev, "by")
			_, endorsed := opts.Endorsements[eh]
			if endorsed {
				enf = true
			} else if w.Sig == "" {
				enf = false
			} else if opts.Controllers[by] {
				pk := opts.PubKeys[by]
				if opts.RequireFIDO && !IsFIDOSSHPubKey(pk) {
					return LawLedger{}, fail(ErrBadSignature, "require_fido_for_laws rejects non-FIDO key")
				}
				if pk == "" {
					return LawLedger{}, fail(ErrBadSignature, fmt.Sprintf("missing public key for controller %s", by))
				}
				if err := VerifySSHSIG(w.Sig, []byte(eh), SSHSIGNamespaceLawEvent, pk); err != nil {
					return LawLedger{}, err
				}
			} else if rev, isRev := opts.Revoked[by]; isRev && rev.HonoredSet[eh] {
				pk := opts.PubKeys[by]
				if opts.RequireFIDO && !IsFIDOSSHPubKey(pk) {
					return LawLedger{}, fail(ErrBadSignature, "require_fido_for_laws rejects non-FIDO key")
				}
				if pk == "" {
					return LawLedger{}, fail(ErrBadSignature, fmt.Sprintf("missing public key for revoked honored controller %s", by))
				}
				if err := VerifySSHSIG(w.Sig, []byte(eh), SSHSIGNamespaceLawEvent, pk); err != nil {
					return LawLedger{}, err
				}
			} else {
				enf = false
			}
		} else if w.Sig != "" && len(opts.PubKeys) > 0 {
			by := stringField(ev, "by")
			if pk := opts.PubKeys[by]; pk != "" {
				if err := VerifySSHSIG(w.Sig, []byte(eh), SSHSIGNamespaceLawEvent, pk); err != nil {
					return LawLedger{}, err
				}
			}
		}

		parents := stringSliceField(ev, "parents")
		nodes[eh] = &dagNode{
			ev:      ev,
			lid:     lid,
			op:      op,
			parents: parents,
			enf:     enf,
		}
		if !enf {
			proposals = append(proposals, eh)
		}
	}

	// Build DAG edges and run Kahn's topological sort with ascending ASCII event_hash tie-break.
	indeg := make(map[string]int, len(nodes))
	children := make(map[string][]string, len(nodes))
	for u := range nodes {
		indeg[u] = 0
	}
	for u, n := range nodes {
		for _, p := range n.parents {
			if _, ok := nodes[p]; !ok {
				warnSet[WarnLawsDanglingParent] = true
				continue
			}
			indeg[u]++
			children[p] = append(children[p], u)
		}
	}

	ready := make([]string, 0)
	for u, d := range indeg {
		if d == 0 {
			ready = append(ready, u)
		}
	}
	slices.Sort(ready)

	audit := make([]string, 0, len(nodes))
	anc := make(map[string]map[string]bool, len(nodes))
	for len(ready) > 0 {
		u := ready[0]
		ready = ready[1:]
		audit = append(audit, u)
		a := make(map[string]bool)
		for _, p := range nodes[u].parents {
			if _, ok := nodes[p]; !ok {
				continue
			}
			a[p] = true
			for gp := range anc[p] {
				a[gp] = true
			}
		}
		anc[u] = a
		for _, v := range children[u] {
			indeg[v]--
			if indeg[v] == 0 {
				ready = append(ready, v)
				slices.Sort(ready)
			}
		}
	}
	if len(audit) != len(nodes) {
		return LawLedger{}, fail(ErrLawsCycle, "directed cycle detected in laws/events DAG")
	}

	// Compute global DAG heads (maximal nodes across all events in DAG).
	var dagHeads []string
	for u := range nodes {
		if len(children[u]) == 0 {
			dagHeads = append(dagHeads, u)
		}
	}
	slices.Sort(dagHeads)

	headDigest := EmptyLawsHead
	if len(dagHeads) > 0 {
		parts := make([][]byte, len(dagHeads))
		for i, h := range dagHeads {
			parts[i] = []byte(h)
		}
		headDigest = "ld4:" + DomainSHA256Hex(DomainLawRev, parts...)[:32]
	}

	// Group enforceable events by law_id and compute per-law frontier Fr(L) & OR-Set Add-Wins.
	byLaw := make(map[string][]string)
	for u, n := range nodes {
		if n.enf {
			byLaw[n.lid] = append(byLaw[n.lid], u)
		}
	}
	lawIDs := sortedMapKeys(byLaw)
	lawsMap := make(map[string]EvaluatedLaw, len(lawIDs))
	var rules []StandingLaw

	for _, lid := range lawIDs {
		evs := byLaw[lid]
		var fr []string
		for _, u := range evs {
			isAnc := false
			for _, v := range evs {
				if v != u && anc[v][u] {
					isAnc = true
					break
				}
			}
			if !isAnc {
				fr = append(fr, u)
			}
		}
		slices.Sort(fr)
		expectRev := ComputeLawExpectRev(fr)

		var nr []string
		for _, u := range fr {
			n := nodes[u]
			isRetract := n.op == "retract" || (n.op == "resolve" && stringField(n.ev, "outcome") == "retract")
			if !isRetract {
				nr = append(nr, u)
			}
		}

		status := "active"
		if len(nr) == 0 {
			status = "retracted"
		} else if len(fr) >= 2 {
			status = "contested"
		}

		texts := make([]string, 0, len(nr))
		variants := make([]LawVariant, 0, len(nr))
		for _, u := range nr {
			ev := nodes[u].ev
			txt := stringField(ev, "text")
			scope := stringField(ev, "scope")
			if scope == "" {
				scope = "core"
			}
			at := stringField(ev, "at")
			if at == "" {
				at = stringField(ev, "recorded_at")
			}
			srefs := stringSliceField(ev, "source_refs")
			texts = append(texts, txt)
			variants = append(variants, LawVariant{
				EventHash:  u,
				Op:         nodes[u].op,
				Scope:      scope,
				Text:       txt,
				Why:        stringField(ev, "why"),
				By:         stringField(ev, "by"),
				At:         at,
				SourceRefs: srefs,
			})
			rules = append(rules, StandingLaw{
				ID:         lid,
				Scope:      scope,
				Text:       txt,
				ExpectRev:  expectRev,
				EventHash:  u,
				Contested:  status == "contested",
				Variants:   len(nr),
				SourceRefs: srefs,
				UpdatedAt:  at,
			})
		}

		lawsMap[lid] = EvaluatedLaw{
			LawID:     lid,
			Status:    status,
			Frontier:  fr,
			ExpectRev: expectRev,
			Texts:     texts,
			Variants:  variants,
		}
	}

	slices.Sort(proposals)
	slices.Sort(invisibleHits)
	return LawLedger{
		Head:          headDigest,
		DAGHeads:      dagHeads,
		Events:        wrappers,
		Laws:          lawsMap,
		Rules:         rules,
		Proposals:     proposals,
		AuditOrder:    audit,
		Warnings:      sortedSetKeys(warnSet),
		InvisibleHits: invisibleHits,
	}, nil
}

// CheckLawCAS enforces per-law CAS semantics (SPEC-1.0 §6.4):
//   - If |Fr(L)| >= 2, returns E_LAWS_CONTESTED with all active variants and a ready-to-use resolve template.
//   - If expect_rev != current expect_rev, returns E_EXPECT_REV with current_rev.
func CheckLawCAS(ledger LawLedger, lawID, expectRev string) error {
	lr, ok := ledger.Laws[lawID]
	if !ok {
		return fail(ErrInvalidRequest, fmt.Sprintf("law %q does not exist", lawID))
	}
	if len(lr.Frontier) >= 2 {
		e := fail(ErrLawsContested, fmt.Sprintf("law %s has %d concurrent frontier variants; use resolve covering all frontier hashes", lawID, len(lr.Frontier)))
		e.Detail = map[string]any{
			"law_id":     lawID,
			"frontier":   lr.Frontier,
			"expect_rev": lr.ExpectRev,
			"variants":   lr.Variants,
			"resolve_template": map[string]any{
				"action":  "resolve",
				"law_id":  lawID,
				"parents": lr.Frontier,
				"outcome": "active",
				"text":    "<merged-law-text>",
				"why":     "<resolution-rationale>",
			},
		}
		return e
	}
	if expectRev != lr.ExpectRev {
		e := fail(ErrExpectRev, fmt.Sprintf("law %s expect_rev mismatch (got %q, want %q)", lawID, expectRev, lr.ExpectRev))
		e.Detail = map[string]any{
			"law_id":      lawID,
			"current_rev": lr.ExpectRev,
			"frontier":    lr.Frontier,
		}
		return e
	}
	return nil
}

// ReadLawLedger loads and evaluates all laws/events/<2hex>/<hash>.json files from h.
func ReadLawLedger(h *store.Home, cfg Config) (LawLedger, error) {
	if cfg.GovernanceErr != nil && !cfg.GovernanceUnapprovedBoot {
		return LawLedger{}, cfg.GovernanceErr
	}
	wrappers, err := loadLawEventWrappers(h.Root())
	if err != nil {
		return LawLedger{}, err
	}
	return evaluateLawWrappers(h, cfg, wrappers)
}

func evaluateLawWrappers(h *store.Home, cfg Config, wrappers []LawEventWrapper) (LawLedger, error) {
	pubkeys := mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(h.Root()))
	opts := LawsVerifyOptions{
		ExpectedEID:  cfg.EntityID,
		Controllers:  cfg.ActiveControllers(),
		PubKeys:      pubkeys,
		RequireFIDO:  cfg.RequireFIDOForLaws(),
		Revoked:      cfg.ControllerRevoked(),
		Endorsements: cfg.ControllerEndorsements(),
	}
	return EvaluateLawsDAG(wrappers, opts)
}

func mergePubKeyMaps(a, b map[string]string) map[string]string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := make(map[string]string, len(a)+len(b))
	for k, v := range a {
		if k != "" && v != "" {
			out[k] = v
		}
	}
	for k, v := range b {
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return out
}

func loadControllerPubKeys(root *os.Root) map[string]string {
	if root == nil {
		return nil
	}
	raw, err := store.ReadRegularBounded(root, "controllers/pubkeys.json", 1<<20)
	if err != nil {
		return nil
	}
	var rawMap map[string]string
	if json.Unmarshal(raw, &rawMap) != nil {
		return nil
	}
	out := make(map[string]string, len(rawMap))
	for fp, line := range rawMap {
		if derivedFP, _, _, err := SSHKeyFingerprint(line); err == nil && derivedFP == fp {
			out[fp] = line
		}
	}
	return out
}

// ReadLawsForWrite loads the standing-laws DAG, returning an empty LawLedger if
// laws/events does not yet exist. It fails on any damaged event, because a new
// event must name every current head as its parent.
func ReadLawsForWrite(h *store.Home, cfg Config) (LawLedger, error) {
	ledger, err := ReadLawLedger(h, cfg)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return LawLedger{Head: EmptyLawsHead, Laws: map[string]EvaluatedLaw{}}, nil
		}
		return LawLedger{}, err
	}
	noteDamage(h, "laws", nil)
	return ledger, nil
}

// ReadLawsTolerant is the read-side loader: a damaged event file is left out
// and reported through SeriousDamage while every healthy law stays in force.
func ReadLawsTolerant(h *store.Home, cfg Config) (LawLedger, error) {
	ledger, err := ReadLawsForWrite(h, cfg)
	if err == nil || !isolatableErr(err) || (cfg.GovernanceErr != nil && !cfg.GovernanceUnapprovedBoot) {
		return ledger, err
	}
	healthy, damage, sErr := ScanLawEvents(h.Root(), cfg.EntityID)
	if sErr != nil || len(damage) == 0 {
		return LawLedger{}, err
	}
	ledger, err = evaluateLawWrappers(h, cfg, healthy)
	if err != nil {
		return LawLedger{}, err
	}
	noteDamage(h, "laws", damage)
	return ledger, nil
}

// ScanLawEvents checks every law event file on its own and separates healthy
// events from damaged files.
func ScanLawEvents(root *os.Root, entityID string) ([]LawEventWrapper, []DamagedRecord, error) {
	rels, err := lawEventFiles(root)
	if err != nil {
		return nil, nil, err
	}
	var healthy []LawEventWrapper
	var damage []DamagedRecord
	for _, rel := range rels {
		raw, err := store.ReadRegularBounded(root, rel, maxLawEvent)
		if err == nil {
			var w LawEventWrapper
			if w, err = verifyLawEventFile(rel, raw, entityID); err == nil {
				healthy = append(healthy, w)
				continue
			}
		}
		if !isolatableErr(err) {
			return nil, nil, withRecordPath(err, rel)
		}
		p := ErrorPayload(err)
		damage = append(damage, DamagedRecord{Plane: "laws", RelPath: rel, Code: p.Code, Reason: p.Message})
	}
	return healthy, damage, nil
}

func verifyLawEventFile(rel string, raw []byte, entityID string) (LawEventWrapper, error) {
	w, err := ParseLawEventWrapper(raw)
	if err != nil {
		return LawEventWrapper{}, err
	}
	if _, err := EvaluateLawsDAG([]LawEventWrapper{w}, LawsVerifyOptions{ExpectedEID: entityID}); err != nil {
		return LawEventWrapper{}, err
	}
	if LawEventRelPath(w.EventHash) != rel {
		return LawEventWrapper{}, fail(ErrLawsCorrupt, "filename does not match law event hash")
	}
	w.RelPath = rel
	return w, nil
}

func loadLawEventWrappers(root *os.Root) ([]LawEventWrapper, error) {
	rels, err := lawEventFiles(root)
	if err != nil {
		return nil, err
	}
	var out []LawEventWrapper
	for _, rel := range rels {
		raw, err := store.ReadRegularBounded(root, rel, maxLawEvent)
		if err != nil {
			return nil, err
		}
		w, err := ParseLawEventWrapper(raw)
		if err != nil {
			return nil, withRecordPath(err, rel)
		}
		w.RelPath = rel
		out = append(out, w)
	}
	return out, nil
}

func lawEventFiles(root *os.Root) ([]string, error) {
	evRoot, err := root.Open("laws/events")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	shards, err := evRoot.ReadDir(-1)
	_ = evRoot.Close()
	if err != nil {
		return nil, err
	}
	var shardNames []string
	for _, sh := range shards {
		if sh.IsDir() && shardName.MatchString(sh.Name()) && store.ClassifyEntryName(sh.Name()) == store.EntryNormal {
			shardNames = append(shardNames, sh.Name())
		}
	}
	slices.Sort(shardNames)

	var out []string
	for _, sh := range shardNames {
		files, err := readShard(root, path.Join("laws", "events", sh))
		if err != nil {
			return nil, err
		}
		var names []string
		for _, f := range files {
			if !f.IsDir() && strings.HasSuffix(f.Name(), ".json") && store.ClassifyEntryName(f.Name()) == store.EntryNormal {
				names = append(names, path.Join("laws", "events", sh, f.Name()))
			}
		}
		slices.Sort(names)
		out = append(out, names...)
	}
	return out, nil
}

// BuildLawEventV4 constructs a Restricted JCS law-event@4 wrapper and its canonical bytes.
func BuildLawEventV4(entityID string, op LawOp, parents []string, now time.Time) (LawEventWrapper, string, []byte, error) {
	action := op.Action
	if action == "remove" {
		action = "retract"
	}
	if !oneOf(action, "add", "edit", "retract", "resolve") {
		return LawEventWrapper{}, "", nil, fail(ErrInvalidRequest, fmt.Sprintf("invalid law action %q", op.Action))
	}
	by := strings.TrimSpace(op.Actor)
	if by == "" {
		by = defaultActor()
	}
	cleanText, _ := NormalizeInvisibleUnicode(strings.TrimSpace(op.Text))
	cleanWhy, _ := NormalizeInvisibleUnicode(strings.TrimSpace(op.Why))
	scope := strings.TrimSpace(op.Scope)
	if scope == "" {
		scope = "core"
	}
	if !IsTopic(scope) {
		return LawEventWrapper{}, "", nil, fail(ErrInvalidRequest, fmt.Sprintf("invalid law scope %q", scope))
	}

	sortedParents := slices.Clone(parents)
	slices.Sort(sortedParents)
	sortedParents = slices.Compact(sortedParents)
	if sortedParents == nil {
		sortedParents = []string{}
	}

	ev := map[string]any{
		"at":        now.UTC().Format(time.RFC3339),
		"by":        by,
		"crit":      []any{},
		"entity_id": entityID,
		"format":    LawEventV4Format,
		"op":        action,
		"parents":   toAnySlice(sortedParents),
		"scope":     scope,
	}
	if cleanWhy != "" {
		ev["why"] = cleanWhy
	}
	if op.OpID != "" {
		if err := validateLawOpID(op.OpID); err != nil {
			return LawEventWrapper{}, "", nil, err
		}
		ev["op_id"] = op.OpID
	}
	if len(op.SourceRefs) > 0 {
		srefs := slices.Clone(op.SourceRefs)
		slices.Sort(srefs)
		srefs = slices.Compact(srefs)
		ev["source_refs"] = toAnySlice(srefs)
	}

	switch action {
	case "add":
		if !singleLine(cleanText, 64<<10) {
			return LawEventWrapper{}, "", nil, fail(ErrInvalidRequest, "add law requires non-empty single-line text")
		}
		nonce := op.Nonce
		if nonce == "" {
			var err error
			nonce, err = cryptoRandHex(16)
			if err != nil {
				return LawEventWrapper{}, "", nil, err
			}
		}
		if !hex32.MatchString(nonce) {
			return LawEventWrapper{}, "", nil, fail(ErrInvalidRequest, "law add nonce must be 32 lowercase hex chars")
		}
		ev["nonce"] = nonce
		ev["text"] = cleanText
	case "edit":
		if !IsLawID(op.LawID) {
			return LawEventWrapper{}, "", nil, fail(ErrInvalidRequest, "edit law requires valid law_id")
		}
		if !singleLine(cleanText, 64<<10) {
			return LawEventWrapper{}, "", nil, fail(ErrInvalidRequest, "edit law requires non-empty single-line text")
		}
		ev["law_id"] = op.LawID
		ev["text"] = cleanText
	case "retract":
		if !IsLawID(op.LawID) {
			return LawEventWrapper{}, "", nil, fail(ErrInvalidRequest, "retract law requires valid law_id")
		}
		ev["law_id"] = op.LawID
	case "resolve":
		if !IsLawID(op.LawID) {
			return LawEventWrapper{}, "", nil, fail(ErrInvalidRequest, "resolve law requires valid law_id")
		}
		outcome := strings.TrimSpace(op.Outcome)
		if outcome == "" {
			if cleanText == "" {
				outcome = "retract"
			} else {
				outcome = "active"
			}
		}
		if !oneOf(outcome, "active", "keep", "retract") {
			return LawEventWrapper{}, "", nil, fail(ErrInvalidRequest, "resolve outcome must be active, keep, or retract")
		}
		if outcome != "retract" && !singleLine(cleanText, 64<<10) {
			return LawEventWrapper{}, "", nil, fail(ErrInvalidRequest, "resolve(active) requires non-empty text")
		}
		ev["law_id"] = op.LawID
		ev["outcome"] = outcome
		if cleanText != "" {
			ev["text"] = cleanText
		}
	}

	evJCS, err := MarshalJCS(ev, true)
	if err != nil {
		return LawEventWrapper{}, "", nil, err
	}
	eh := "sha256:" + DomainSHA256Hex(DomainLawEvent, evJCS)
	lawID := op.LawID
	if action == "add" {
		lawID, err = DeriveLawIDV4(eh)
		if err != nil {
			return LawEventWrapper{}, "", nil, err
		}
	}

	wrapperObj := map[string]any{
		"event":      ev,
		"event_hash": eh,
	}
	if op.Sig != "" {
		wrapperObj["sig"] = op.Sig
	}
	raw, err := MarshalJCS(wrapperObj, true)
	if err != nil {
		return LawEventWrapper{}, "", nil, err
	}
	raw = append(raw, '\n')

	w := LawEventWrapper{
		Event:     ev,
		EventHash: eh,
		Sig:       op.Sig,
		RelPath:   LawEventRelPath(eh),
	}
	return w, lawID, raw, nil
}

// ApplyLaw appends a new content-addressed law-event@4 file to
// .sula-bio/laws/events/<2hex>/<hash>.json under Hybrid Lock v2 + WAL journal.
func (s *Service) ApplyLaw(ctx context.Context, h *store.Home, expected string, op LawOp) (Receipt, error) {
	if _, err := CheckWriteIdentity(h, expected); err != nil {
		return Receipt{}, err
	}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return Receipt{}, err
	}
	action := op.Action
	if action == "remove" {
		action = "retract"
	}
	if !oneOf(action, "add", "edit", "retract", "resolve") {
		return Receipt{}, fail(ErrInvalidRequest, fmt.Sprintf("unsupported law action %q (use add|edit|retract|resolve)", op.Action))
	}

	cleaned := Receipt{EntityID: expected}
	clean := func(v string) string {
		r := policy.Redact(v)
		cleaned.RedactionCount += r.Count
		cleaned.Redactions = append(cleaned.Redactions, r.Hits...)
		return r.Text
	}
	if op.Actor == "" {
		op.Actor = defaultActor()
	}
	op.Action = action
	// Validate raw op_id BEFORE any whitespace stripping so explicit whitespace
	// (e.g. "   " or " op-1 ") is rejected rather than silently discarded (T1).
	if op.OpID != "" {
		if err := validateLawOpID(op.OpID); err != nil {
			return Receipt{}, err
		}
		if policy.Redact(op.OpID).Count > 0 {
			return Receipt{}, fail(ErrInvalidRequest, "op_id must not contain secret values")
		}
	}
	op.Text = clean(op.Text)
	op.Why = clean(op.Why)
	op.Actor = clean(op.Actor)
	if len(op.SourceRefs) > 0 {
		op.SourceRefs = slices.Clone(op.SourceRefs)
		for i, ref := range op.SourceRefs {
			op.SourceRefs[i] = clean(ref)
		}
		op.SourceRefs = unique(op.SourceRefs)
	}

	expectRev := op.ExpectRev
	if expectRev == "" && strings.HasPrefix(op.ExpectHead, "lr4:") {
		expectRev = op.ExpectHead
	}

	// Pre-compute normalized semantic parameters for strict op_id replay verification (T1).
	normScope := strings.TrimSpace(op.Scope)
	if normScope == "" {
		normScope = "core"
	}
	normText, _ := NormalizeInvisibleUnicode(strings.TrimSpace(op.Text))
	normWhy, _ := NormalizeInvisibleUnicode(strings.TrimSpace(op.Why))
	normSourceRefs := slices.Clone(op.SourceRefs)
	slices.Sort(normSourceRefs)
	normSourceRefs = slices.Compact(normSourceRefs)
	normOutcome := strings.TrimSpace(op.Outcome)
	if action == "resolve" && normOutcome == "" {
		if normText == "" {
			normOutcome = "retract"
		} else {
			normOutcome = "active"
		}
	}
	normResolveParents := slices.Clone(op.Parents)
	slices.Sort(normResolveParents)
	normResolveParents = slices.Compact(normResolveParents)

	var receipt Receipt
	err = h.Update(ctx, func(tx *store.Tx) error {
		cfg, err := CheckWriteIdentity(h, expected)
		if err != nil {
			return err
		}
		ledger, err := ReadLawsForWrite(h, cfg)
		if err != nil {
			return err
		}

		// Strict op_id idempotency check (T1): compare full normalized semantic payload
		// (op, law_id, scope, text, why, sorted source_refs, outcome, explicit resolve parents).
		if op.OpID != "" {
			for _, existing := range ledger.Events {
				if stringField(existing.Event, "op_id") == op.OpID {
					exOp := stringField(existing.Event, "op")
					lid := stringField(existing.Event, "law_id")
					if exOp == "add" {
						lid, _ = DeriveLawIDV4(existing.EventHash)
					}
					if !lawOpMatchesExistingEvent(existing.Event, action, op.LawID, normScope, normText, normWhy, normSourceRefs, normOutcome, normResolveParents) {
						return detail(ErrIdempotencyConflict, "op_id was used for a different law operation", "id", lid)
					}
					receipt = cleaned
					receipt.ID = lid
					receipt.Head = ledger.Head
					if lr, ok := ledger.Laws[lid]; ok {
						receipt.ExpectRev = lr.ExpectRev
					}
					receipt.Replayed = true
					return nil
				}
			}
		}

		// S1-4: Enforce optional atomic governance-generation and active-source preconditions
		// inside h.Update write lock (after idempotent op_id replay check, before publish).
		reqSpecs := slices.Clone(op.RequireActiveEntries)
		if op.RequireActiveSources {
			for _, ref := range normSourceRefs {
				if strings.HasPrefix(ref, "entry:") {
					reqSpecs = append(reqSpecs, ref)
				}
			}
		}
		if err := verifyWritePreconditionsInTx(h, cfg, "", op.ExpectGovDigest, reqSpecs); err != nil {
			return err
		}

		// v1.1 C3: Human-sovereign law provenance check (立法权归人).
		var humanCheck *LawProvenanceCheck
		if action == "add" {
			curEntries, _ := LoadEntriesCataloged(h, cfg, false)
			chk := CheckLawHumanOrigin(h, cfg, normSourceRefs, curEntries)
			humanCheck = &chk
			if op.RequireHumanOrigin && !chk.HumanGrounded {
				return fail(ErrProvenance, chk.Reason)
			}
		}

		// Enforce per-law CAS rules (SPEC-1.0 §6.4).
		var parents []string
		switch action {
		case "add":
			// Add requires NO CAS token; parents = all current DAG heads.
			parents = slices.Clone(ledger.DAGHeads)
		case "edit", "retract":
			if err := CheckLawCAS(ledger, op.LawID, expectRev); err != nil {
				return err
			}
			parents = slices.Clone(ledger.DAGHeads)
		case "resolve":
			lr, ok := ledger.Laws[op.LawID]
			if !ok {
				return fail(ErrInvalidRequest, fmt.Sprintf("law %q does not exist", op.LawID))
			}
			if len(op.Parents) > 0 {
				for _, f := range lr.Frontier {
					if !slices.Contains(op.Parents, f) {
						return fail(ErrExpectRev, fmt.Sprintf("resolve parents must include all frontier hashes of %s (missing %s)", op.LawID, f))
					}
				}
				parents = slices.Clone(op.Parents)
			} else {
				// Automatically include all current DAG heads (superset of Fr(L)).
				parents = slices.Clone(ledger.DAGHeads)
				for _, f := range lr.Frontier {
					if !slices.Contains(parents, f) {
						parents = append(parents, f)
					}
				}
			}
		}

		w, lawID, raw, err := BuildLawEventV4(cfg.EntityID, op, parents, s.now())
		if err != nil {
			return err
		}
		if err := tx.EnsureDir("laws"); err != nil {
			return err
		}
		if err := tx.EnsureDir("laws/events"); err != nil {
			return err
		}
		shard := path.Dir(w.RelPath)
		if err := tx.EnsureDir(shard); err != nil {
			return err
		}
		if err := tx.PublishNew(w.RelPath, raw, op.OpID); err != nil && !errors.Is(err, store.ErrAlreadyExists) {
			return err
		}

		// Re-evaluate DAG to compute updated head & expect_rev.
		updatedWrappers := append(slices.Clone(ledger.Events), w)
		pubkeys := mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(h.Root()))
		updated, err := EvaluateLawsDAG(updatedWrappers, LawsVerifyOptions{
			ExpectedEID:  cfg.EntityID,
			Controllers:  cfg.ActiveControllers(),
			PubKeys:      pubkeys,
			RequireFIDO:  cfg.RequireFIDOForLaws(),
			Revoked:      cfg.ControllerRevoked(),
			Endorsements: cfg.ControllerEndorsements(),
		})
		if err != nil {
			return err
		}

		receipt = cleaned
		receipt.ID = lawID
		receipt.Head = updated.Head
		if lr, ok := updated.Laws[lawID]; ok {
			receipt.ExpectRev = lr.ExpectRev
		}
		if humanCheck != nil {
			hg := humanCheck.HumanGrounded
			receipt.HumanGrounded = &hg
			if !hg {
				receipt.Warnings = append(receipt.Warnings, "W_LAW_NO_HUMAN_ORIGIN")
				receipt.Guidance = append(receipt.Guidance, humanCheck.Reason)
			}
		}

		// Best-effort fenced refresh of gitignored derived view .sula-bio/views/laws.md (B1).
		rendered, _ := RenderLawsV4(updated, nil, 0)
		_ = tx.WriteDerivedFile("views/laws.md", []byte(rendered))
		if rErr := s.RefreshIndexAfterWrite(ctx, h, tx, cfg, IndexChangeSet{
			PreLawsHead: ledger.Head,
			LawsChanged: true,
			LawsHead:    updated.Head,
			LawsCount:   len(updated.Rules),
		}); rErr != nil {
			receipt.Guidance = append(receipt.Guidance, "derived index refresh warning (truth committed): "+rErr.Error())
		}
		return nil
	})
	return receipt, err
}

func validateLawOpID(opID string) error {
	if !utf8.ValidString(opID) {
		return fail(ErrInvalidRequest, "op_id must be valid UTF-8")
	}
	if len(opID) > 128 {
		return fail(ErrInvalidRequest, "op_id exceeds 128 bytes")
	}
	if strings.TrimSpace(opID) != opID {
		return fail(ErrInvalidRequest, "op_id must not contain leading, trailing, or all-whitespace characters")
	}
	if _, tags := NormalizeInvisibleUnicode(opID); len(tags) > 0 {
		return fail(ErrInvalidRequest, "op_id must not contain invisible or bidi format characters")
	}
	for _, r := range opID {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return fail(ErrInvalidRequest, "op_id must contain only printable non-whitespace UTF-8 characters")
		}
	}
	return nil
}

func lawOpMatchesExistingEvent(
	ev map[string]any,
	action, lawID, normScope, normText, normWhy string,
	normSourceRefs []string,
	normOutcome string,
	normResolveParents []string,
) bool {
	if stringField(ev, "op") != action {
		return false
	}
	if action != "add" && stringField(ev, "law_id") != lawID {
		return false
	}
	exScope := strings.TrimSpace(stringField(ev, "scope"))
	if exScope == "" {
		exScope = "core"
	}
	if exScope != normScope {
		return false
	}
	exText, _ := NormalizeInvisibleUnicode(strings.TrimSpace(stringField(ev, "text")))
	if exText != normText {
		return false
	}
	exWhy, _ := NormalizeInvisibleUnicode(strings.TrimSpace(stringField(ev, "why")))
	if exWhy != normWhy {
		return false
	}
	exRefs := stringSliceField(ev, "source_refs")
	slices.Sort(exRefs)
	exRefs = slices.Compact(exRefs)
	if !slices.Equal(exRefs, normSourceRefs) {
		return false
	}
	if action == "resolve" {
		exOutcome := strings.TrimSpace(stringField(ev, "outcome"))
		if exOutcome != normOutcome {
			return false
		}
		if len(normResolveParents) > 0 {
			exParents := stringSliceField(ev, "parents")
			slices.Sort(exParents)
			exParents = slices.Compact(exParents)
			if !slices.Equal(exParents, normResolveParents) {
				return false
			}
		}
	}
	return true
}

// RenderLawsV4 renders the gitignored derived Markdown view (.sula-bio/views/laws.md).
func RenderLawsV4(ledger LawLedger, scopes []string, budget int) (string, string) {
	groups := map[string][]StandingLaw{"core": {}}
	for _, rule := range ledger.Rules {
		sc := rule.Scope
		if sc == "" {
			sc = "core"
		}
		groups[sc] = append(groups[sc], rule)
	}
	fallback := ""
	selected := map[string]bool{"core": true}
	for _, scope := range scopes {
		if _, ok := groups[scope]; !ok {
			fallback = "unknown-scope"
		}
		selected[scope] = true
	}
	order := []string{}
	for scope := range groups {
		if scope != "core" && (len(scopes) == 0 || selected[scope] || fallback != "") {
			order = append(order, scope)
		}
	}
	slices.Sort(order)
	order = append([]string{"core"}, order...)

	var b strings.Builder
	fmt.Fprintf(&b, "<!-- sula-bio:laws v4 head=%s (derived view; canonical truth in laws/events/) -->\n# Standing Laws\n", ledger.Head)
	for _, scope := range order {
		fmt.Fprintf(&b, "\n## %s\n\n", scope)
		for _, rule := range groups[scope] {
			txt, _ := NormalizeInvisibleUnicode(rule.Text)
			if rule.Contested {
				fmt.Fprintf(&b, "- ⚠ [CONTESTED %d variants] %s [law:%s rev:%s]", rule.Variants, txt, rule.ID, rule.ExpectRev)
			} else {
				fmt.Fprintf(&b, "- %s [law:%s rev:%s]", txt, rule.ID, rule.ExpectRev)
			}
			for _, ref := range rule.SourceRefs {
				fmt.Fprintf(&b, " [src:%s]", ref)
			}
			b.WriteByte('\n')
		}
	}
	return LimitUTF8(b.String(), budget), fallback
}

// RenderLawsV3 aliases RenderLawsV4 for callers rendering laws views.
func RenderLawsV3(ledger LawLedger, scopes []string, budget int) (string, string) {
	return RenderLawsV4(ledger, scopes, budget)
}

func LimitUTF8(s string, budget int) string {
	if budget <= 0 || len(s) <= budget {
		return s
	}
	for budget > 0 && !utf8.RuneStart(s[budget]) {
		budget--
	}
	return s[:budget]
}
