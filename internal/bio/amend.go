package bio

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

// AmendSpec represents one append-only attribute amendment (`kind: "amend"`).
// Supports both full key "target" and compact echo shorthand "t".
type AmendSpec struct {
	Target  string   `json:"target,omitempty"`
	ShortT  string   `json:"t,omitempty"`
	Key     string   `json:"key,omitempty"`
	Alias   []string `json:"alias,omitempty"`
	Shape   []string `json:"shape,omitempty"`
	Fold    string   `json:"fold,omitempty"`    // "yes:<id>" | "no:<id>"
	Verdict string   `json:"verdict,omitempty"` // "real" | "stale-law" | "false"
	At      string   `json:"at,omitempty"`
}

// EffectiveTarget returns Target, falling back to shorthand T.
func (a AmendSpec) EffectiveTarget() string {
	if s := strings.TrimSpace(a.Target); s != "" {
		return s
	}
	return strings.TrimSpace(a.ShortT)
}

// ParseAmendSpecs decodes the optional `amend` parameter on bio_record,
// accepting either a single JSON object or an array of objects.
func ParseAmendSpecs(raw json.RawMessage) ([]AmendSpec, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []AmendSpec
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fail(ErrInvalidRequest, "invalid amend array: "+err.Error())
		}
		return list, nil
	}
	var single AmendSpec
	if err := json.Unmarshal(raw, &single); err != nil {
		return nil, fail(ErrInvalidRequest, "invalid amend object: "+err.Error())
	}
	return []AmendSpec{single}, nil
}

// ValidateAmendSpec validates one AmendSpec before persisting.
func ValidateAmendSpec(a AmendSpec) error {
	target := a.EffectiveTarget()
	if target == "" && len(a.Alias) == 0 {
		return fail(ErrInvalidRequest, "amend requires target (or alias list)")
	}
	if target != "" && !singleLine(target, 160) {
		return fail(ErrInvalidRequest, "invalid amend target")
	}
	hasField := false
	if strings.TrimSpace(a.Key) != "" {
		hasField = true
		k := strings.TrimSpace(a.Key)
		if !subjectPattern.MatchString(k) {
			return fail(ErrInvalidRequest, fmt.Sprintf("invalid amend key %q", k))
		}
	}
	if len(a.Alias) > 0 {
		hasField = true
		for _, al := range a.Alias {
			if strings.TrimSpace(al) == "" || !singleLine(al, 128) {
				return fail(ErrInvalidRequest, fmt.Sprintf("invalid amend alias %q", al))
			}
		}
	}
	if len(a.Shape) > 0 {
		hasField = true
		if _, _, err := ParseShapeSlugs(a.Shape); err != nil {
			return err
		}
	}
	if f := strings.TrimSpace(a.Fold); f != "" {
		hasField = true
		if !strings.HasPrefix(f, "yes:") && !strings.HasPrefix(f, "no:") {
			return fail(ErrInvalidRequest, fmt.Sprintf("amend fold must be \"yes:<id>\" or \"no:<id>\", got %q", f))
		}
		other := strings.TrimSpace(f[strings.IndexByte(f, ':')+1:])
		if other == "" {
			return fail(ErrInvalidRequest, "amend fold target id is empty")
		}
	}
	if v := strings.TrimSpace(a.Verdict); v != "" {
		hasField = true
		if !oneOf(v, "real", "stale-law", "false") {
			return fail(ErrInvalidRequest, fmt.Sprintf("amend verdict must be real|stale-law|false, got %q", v))
		}
	}
	if !hasField {
		return fail(ErrInvalidRequest, "amend must specify at least one of key, alias, shape, fold, or verdict")
	}
	return nil
}

// FoldDecision stores explicit yes/no fold overrides applied via amend.
type FoldDecision struct {
	Yes []string `json:"yes,omitempty"`
	No  []string `json:"no,omitempty"`
}

// AmendConflict records conflicting agent amendments on the same (target, field).
type AmendConflict struct {
	Target   string   `json:"target"`
	Field    string   `json:"field"`
	Values   []string `json:"values"`
	Actors   []string `json:"actors"`
	EntryIDs []string `json:"entry_ids"`
}

// AmendHistoryItem records one applied amend event in chronological order.
type AmendHistoryItem struct {
	EntryID string `json:"entry_id"`
	Target  string `json:"target"`
	Field   string `json:"field"`
	Value   string `json:"value"`
	IsHuman bool   `json:"is_human"`
	Actor   string `json:"actor"`
	At      string `json:"at"`
}

// AmendOverlay holds the folded, authority-resolved result of all `kind: "amend"` records.
type AmendOverlay struct {
	KeyByTarget          map[string]string       // target entry ID -> effective subject_key
	KeyAmendIDByTarget   map[string]string       // target entry ID -> winning amend entry ID (P1-2)
	KeyHumanSet          map[string]bool         // target entry ID -> key set by human/owner
	ShapeByTarget        map[string]ShapeCode    // target entry ID -> effective ShapeCode
	ShapeSlugs           map[string][]string     // target entry ID -> effective shape slugs
	AliasGroups          [][]string              // each group declares mutually equivalent keys
	FoldByTarget         map[string]FoldDecision // target entry ID -> explicit fold overrides
	VerdictByTarget      map[string]string       // target ID -> authoritative human verdict (real | stale-law | false)
	AgentVerdictByTarget map[string]string       // target ID -> non-authoritative agent verdict advisory (never dismisses tensions)
	Conflicts            []AmendConflict         // conflicting agent amends ("注释争议")
	History              []AmendHistoryItem      // full chronological audit trail
}

// humanTrustTier classifies entry provenance under controller governance:
//   - 2: cryptographically verified human signature ("told:human✓")
//   - 1: unsigned human direct write ("told:human") on an ungoverned/personal ledger (no active controllers)
//   - 0: agent, inferred, observed, imported, or unsigned "told:human" when active controllers are configured
func humanTrustTier(e EntryV4, hasActiveControllers bool) int {
	if e.Provenance == "told:human✓" {
		return 2
	}
	if !hasActiveControllers && (e.Provenance == "told:human" || (e.Provenance == "" && e.SourceType == "told:human")) {
		return 1
	}
	return 0
}

func isHumanAmendEntry(e EntryV4, hasActiveControllers bool) bool {
	return humanTrustTier(e, hasActiveControllers) >= 1
}

func amendActorIdentity(e EntryV4) string {
	if e.Lineage != nil {
		if e.Lineage.Model != "" {
			return e.Lineage.Role + ":" + e.Lineage.Model
		}
		if e.Lineage.Role != "" {
			return e.Lineage.Role
		}
	}
	if e.Model != "" {
		return e.ActorRole + ":" + e.Model
	}
	if e.Signer != "" {
		return e.Signer
	}
	if e.Actor != "" {
		return e.Actor
	}
	return e.Provenance
}

// ApplyAmendments deterministically replays all non-erased `kind: "amend"` records
// in chronological order assuming no active controllers (personal/ungoverned ledger).
// Callers holding ConfigV3 should use ApplyAmendmentsForConfig.
func ApplyAmendments(entries []EntryV4) AmendOverlay {
	return ApplyAmendmentsWithGovernance(entries, false)
}

// ApplyAmendmentsForConfig replays `kind: "amend"` records enforcing controller-signature
// authority whenever the ledger has active controllers configured.
func ApplyAmendmentsForConfig(cfg ConfigV3, entries []EntryV4) AmendOverlay {
	return ApplyAmendmentsWithGovernance(entries, len(cfg.ActiveControllers()) > 0)
}

// ApplyAmendmentsWithGovernance deterministically replays all non-erased `kind: "amend"` records
// in chronological order with strict channel-stamped provenance authority (human > agent)
// and agent conflict detection.
func ApplyAmendmentsWithGovernance(entries []EntryV4, hasActiveControllers bool) AmendOverlay {
	ov := AmendOverlay{
		KeyByTarget:          make(map[string]string),
		KeyAmendIDByTarget:   make(map[string]string),
		KeyHumanSet:          make(map[string]bool),
		ShapeByTarget:        make(map[string]ShapeCode),
		ShapeSlugs:           make(map[string][]string),
		FoldByTarget:         make(map[string]FoldDecision),
		VerdictByTarget:      make(map[string]string),
		AgentVerdictByTarget: make(map[string]string),
	}

	// Start with base entry fields so amendments overlay cleanly.
	for _, e := range entries {
		if e.Erased || e.Kind == "amend" {
			continue
		}
		if len(e.Shape) > 0 {
			sc := CompileShapeSlugsLossy(e.Shape)
			if !sc.IsEmpty() {
				ov.ShapeByTarget[e.ID] = sc
				ov.ShapeSlugs[e.ID] = sc.AllSlugs()
			}
		}
	}

	var amends []EntryV4
	for _, e := range entries {
		if !e.Erased && e.Kind == "amend" {
			amends = append(amends, e)
		}
	}
	if len(amends) == 0 {
		return ov
	}

	// Deterministic chronological order (at / recorded_at ascending, then ID ascending).
	slices.SortFunc(amends, func(a, b EntryV4) int {
		ta := a.AmendAt
		if ta == "" {
			ta = a.RecordedAt
		}
		tb := b.AmendAt
		if tb == "" {
			tb = b.RecordedAt
		}
		if n := strings.Compare(ta, tb); n != 0 {
			return n
		}
		return strings.Compare(a.ID, b.ID)
	})

	type fieldKey struct {
		target string
		field  string
	}
	type agentClaim struct {
		val     string
		actor   string
		entryID string
	}
	humanLocked := make(map[fieldKey]bool)
	agentClaims := make(map[fieldKey][]agentClaim)

	recordClaim := func(target, field, val string, isHuman bool, actor, eid, at string) bool {
		fk := fieldKey{target: target, field: field}
		ov.History = append(ov.History, AmendHistoryItem{
			EntryID: eid, Target: target, Field: field, Value: val,
			IsHuman: isHuman, Actor: actor, At: at,
		})
		if isHuman {
			humanLocked[fk] = true
			return true
		}
		if humanLocked[fk] {
			// Human/owner amend takes strict precedence over subsequent agent amends.
			return false
		}
		agentClaims[fk] = append(agentClaims[fk], agentClaim{val: val, actor: actor, entryID: eid})
		return true
	}

	for _, a := range amends {
		target := strings.TrimSpace(a.AmendTarget)
		if target == "" {
			target = strings.TrimSpace(a.Annotates)
		}
		isHuman := isHumanAmendEntry(a, hasActiveControllers)
		actor := amendActorIdentity(a)
		at := a.AmendAt
		if at == "" {
			at = a.RecordedAt
		}

		if a.AmendKey != "" && target != "" {
			// P1-13 / R6: Protected keys (entity.* and concept.alias.*) may never be assigned via amend.key.
			if !isProtectedSlotKey(a.AmendKey) {
				if recordClaim(target, "key", a.AmendKey, isHuman, actor, a.ID, at) {
					ov.KeyByTarget[target] = a.AmendKey
					ov.KeyAmendIDByTarget[target] = a.ID
					if isHuman {
						ov.KeyHumanSet[target] = true
					}
				}
			}
		}
		if len(a.AmendAlias) > 0 {
			group := make([]string, 0, len(a.AmendAlias)+1)
			hasProtected := false
			if target != "" && !IsEntryID(target) && !IsLawID(target) {
				if isProtectedSlotKey(target) || isProtectedSlotKey(NormalizeSlotKey(target)) {
					hasProtected = true
				}
				group = append(group, target)
			}
			for _, al := range a.AmendAlias {
				if t := strings.TrimSpace(al); t != "" {
					if isProtectedSlotKey(t) || isProtectedSlotKey(NormalizeSlotKey(t)) {
						hasProtected = true
					}
					group = append(group, t)
				}
			}
			if !hasProtected && len(group) >= 2 {
				ov.AliasGroups = append(ov.AliasGroups, group)
			}
			ov.History = append(ov.History, AmendHistoryItem{
				EntryID: a.ID, Target: target, Field: "alias",
				Value: strings.Join(group, "="), IsHuman: isHuman, Actor: actor, At: at,
			})
		}
		if len(a.Shape) > 0 && target != "" {
			sc := CompileShapeSlugsLossy(a.Shape)
			valStr := strings.Join(sc.AllSlugs(), ",")
			if recordClaim(target, "shape", valStr, isHuman, actor, a.ID, at) {
				ov.ShapeByTarget[target] = sc
				ov.ShapeSlugs[target] = sc.AllSlugs()
			}
		}
		if a.AmendFold != "" && target != "" {
			if recordClaim(target, "fold", a.AmendFold, isHuman, actor, a.ID, at) {
				fd := ov.FoldByTarget[target]
				if other, ok := strings.CutPrefix(a.AmendFold, "yes:"); ok {
					other = strings.TrimSpace(other)
					if other != "" && !slices.Contains(fd.Yes, other) {
						fd.Yes = append(fd.Yes, other)
					}
					fd.No = slices.DeleteFunc(fd.No, func(x string) bool { return x == other })
				} else if other, ok := strings.CutPrefix(a.AmendFold, "no:"); ok {
					other = strings.TrimSpace(other)
					if other != "" && !slices.Contains(fd.No, other) {
						fd.No = append(fd.No, other)
					}
					fd.Yes = slices.DeleteFunc(fd.Yes, func(x string) bool { return x == other })
				}
				ov.FoldByTarget[target] = fd
			}
		}
		if a.AmendVerdict != "" && target != "" {
			if isHuman {
				if recordClaim(target, "verdict", a.AmendVerdict, true, actor, a.ID, at) {
					ov.VerdictByTarget[target] = a.AmendVerdict
					delete(ov.AgentVerdictByTarget, target)
				}
			} else {
				// Non-human verdicts are recorded strictly as pending advisory notes and
				// MUST NEVER populate authoritative VerdictByTarget or dismiss tensions.
				if recordClaim(target, "verdict", a.AmendVerdict, false, actor, a.ID, at) {
					ov.AgentVerdictByTarget[target] = a.AmendVerdict
				}
			}
		}
	}

	// Detect conflicting agent amends when not resolved by a human amend.
	var fks []fieldKey
	for fk := range agentClaims {
		if humanLocked[fk] {
			continue
		}
		fks = append(fks, fk)
	}
	slices.SortFunc(fks, func(a, b fieldKey) int {
		if a.target != b.target {
			return strings.Compare(a.target, b.target)
		}
		return strings.Compare(a.field, b.field)
	})
	for _, fk := range fks {
		claims := agentClaims[fk]
		if len(claims) < 2 {
			continue
		}
		valSet := map[string]bool{}
		actorSet := map[string]bool{}
		var eids []string
		for _, c := range claims {
			valSet[c.val] = true
			if c.actor != "" {
				actorSet[c.actor] = true
			}
			eids = append(eids, c.entryID)
		}
		if len(valSet) >= 2 && (len(actorSet) >= 2 || len(claims) >= 2) {
			// Require distinct agents/models when actor identities are populated.
			if len(actorSet) == 1 {
				continue
			}
			ov.Conflicts = append(ov.Conflicts, AmendConflict{
				Target:   fk.target,
				Field:    fk.field,
				Values:   sortedSetKeys(valSet),
				Actors:   sortedSetKeys(actorSet),
				EntryIDs: eids,
			})
		}
	}
	return ov
}

// RecordAmend persists an append-only `kind: "amend"` entry@4 record without
// modifying the target entry's bytes on disk.
func (s *Service) RecordAmend(ctx context.Context, h *store.Home, expected string, spec AmendSpec, meta RecordInput) (Receipt, error) {
	if err := ValidateAmendSpec(spec); err != nil {
		return Receipt{}, err
	}
	target := spec.EffectiveTarget()
	var parts []string
	if spec.Key != "" {
		parts = append(parts, "key="+strings.TrimSpace(spec.Key))
	}
	if len(spec.Alias) > 0 {
		parts = append(parts, "alias="+strings.Join(spec.Alias, ","))
	}
	if len(spec.Shape) > 0 {
		canonSlugs, _, err := ParseShapeSlugs(spec.Shape)
		if err != nil {
			return Receipt{}, err
		}
		spec.Shape = canonSlugs
		parts = append(parts, "shape="+strings.Join(canonSlugs, ","))
	}
	if spec.Fold != "" {
		parts = append(parts, "fold="+strings.TrimSpace(spec.Fold))
	}
	if spec.Verdict != "" {
		parts = append(parts, "verdict="+strings.TrimSpace(spec.Verdict))
	}
	shortTarget := target
	if len(shortTarget) > 16 {
		shortTarget = shortTarget[:16]
	}
	title := strings.TrimSpace(meta.Title)
	if title == "" {
		title = fmt.Sprintf("amend %s (%s)", shortTarget, strings.Join(parts, " "))
		title = LimitUTF8(title, 200)
	}
	body := strings.TrimSpace(meta.Body)
	if body == "" {
		body = fmt.Sprintf("Amend target=%s: %s", target, strings.Join(parts, "; "))
	}
	at := strings.TrimSpace(spec.At)
	if at == "" {
		at = s.now().UTC().Format(time.RFC3339Nano)
	}
	if strings.TrimSpace(meta.ReviewAt) != "" {
		return Receipt{}, fail(ErrInvalidInput, "amend entries cannot carry review_at")
	}
	req := meta
	req.Kind = "amend"
	req.TemporalLaw = "grain"
	if req.Topic == "" {
		req.Topic = "amendments"
	}
	req.Title = title
	req.Body = body
	req.Shape = spec.Shape
	req.AmendTarget = target
	req.AmendKey = strings.TrimSpace(spec.Key)
	req.AmendAlias = spec.Alias
	req.AmendFold = strings.TrimSpace(spec.Fold)
	req.AmendVerdict = strings.TrimSpace(spec.Verdict)
	req.AmendAt = at
	if req.SourceType == "" {
		if req.Channel == "mcp" {
			req.SourceType = "told:agent"
		} else {
			req.SourceType = "told:human"
		}
	}
	return s.Record(ctx, h, expected, req)
}

// EVICandidate represents one low-tax hitchhike prompt candidate on an object
// already present in the current read response.
type EVICandidate struct {
	Kind       string // "unkeyed-slot" | "unshaped-entry" | "fresh-tail" | "ore-vein" | "slot-split"
	ObjectID   string
	EVI        float64
	PromptLine string // single-line <= 30 tokens starting with "↳ "
}

// EstimateConservativeTokens computes the v1.1 conservative token estimate:
// each non-ASCII/CJK rune counts as 1.0 token, each ASCII byte as 1/3.5 token.
func EstimateConservativeTokens(text string) int {
	if text == "" {
		return 0
	}
	asciiBytes := 0
	nonASCIIRunes := 0
	for _, r := range text {
		if r < 128 {
			asciiBytes++
		} else {
			nonASCIIRunes++
		}
	}
	return int(float64(nonASCIIRunes) + float64(asciiBytes)/3.5 + 0.999)
}

// SelectTopEVIPrompt selects the highest-EVI hitchhike prompt fitting strictly
// within maxTokens (default 30 tokens), deterministically breaking ties by ObjectID.
func SelectTopEVIPrompt(cands []EVICandidate, maxTokens int) string {
	if len(cands) == 0 {
		return ""
	}
	if maxTokens <= 0 {
		maxTokens = 30
	}
	sorted := slices.Clone(cands)
	slices.SortFunc(sorted, func(a, b EVICandidate) int {
		if a.EVI != b.EVI {
			if a.EVI > b.EVI {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ObjectID, b.ObjectID)
	})
	for _, c := range sorted {
		line := strings.TrimSpace(strings.ReplaceAll(c.PromptLine, "\n", " "))
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "↳ ") {
			line = "↳ " + line
		}
		if EstimateConservativeTokens(line) <= maxTokens {
			return line
		}
	}
	return ""
}

// FormatRecordEcho formats the compact single-line write echo + optional amend correction hint.
func FormatRecordEcho(entry EntryV4, foldedPrevTitle, foldedPrevID string, keyConf float64, altKeys []string, weakShapes []string) string {
	shortID := entry.ID
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	var line strings.Builder
	fmt.Fprintf(&line, "ok %s %s", shortID, entry.Kind)
	if entry.SubjectKey != "" {
		switch entry.KeyBy {
		case "infer@1":
			fmt.Fprintf(&line, " key=%s(infer %.2f)", entry.SubjectKey, keyConf)
		case "canon":
			fmt.Fprintf(&line, " key=%s(canon<-%s)", entry.SubjectKey, entry.KeyGiven)
		default:
			fmt.Fprintf(&line, " key=%s", entry.SubjectKey)
		}
	}
	if foldedPrevID != "" {
		pShort := foldedPrevID
		if len(pShort) > 12 {
			pShort = pShort[:12]
		}
		if foldedPrevTitle != "" {
			fmt.Fprintf(&line, " ⊃%s %q", pShort, truncateRunes(foldedPrevTitle, 24))
		} else {
			fmt.Fprintf(&line, " ⊃%s", pShort)
		}
	}
	if len(entry.Shape) > 0 {
		fmt.Fprintf(&line, " shape=%s", strings.Join(entry.Shape, "+"))
	} else if len(weakShapes) > 0 {
		fmt.Fprintf(&line, " shape≈%s?", strings.Join(weakShapes, "+"))
	}

	// Second line: compact copy-pasteable amend hint when inferred or weak suggestions exist.
	var hint string
	if entry.KeyBy == "infer@1" {
		if len(altKeys) > 0 {
			hint = fmt.Sprintf("↳ wrong key? bio_record{amend:[{t:%q,key:%q}]} (alt: %s)", shortID, altKeys[0], strings.Join(altKeys, ", "))
		} else {
			hint = fmt.Sprintf("↳ wrong key? bio_record{amend:[{t:%q,key:\"<key>\"}]}", shortID)
		}
	} else if len(entry.Shape) == 0 && len(weakShapes) > 0 {
		hint = fmt.Sprintf("↳ confirm shape: bio_record{amend:[{t:%q,shape:[%q]}]}", shortID, weakShapes[0])
	}
	if hint != "" {
		return line.String() + "\n" + hint
	}
	return line.String()
}
