package bio

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// ControllerEventFormat is the normative Standard 1.0 controller DAG event format (SPEC-1.0 §8.2).
	ControllerEventFormat = "sula-bio/controller-event@1"
)

// ControllerEventWrapper is the immutable JSON artifact stored at
// .sula-bio/controllers/events/<2hex>/<event_hash_hex>.json.
type ControllerEventWrapper struct {
	Event     map[string]any    `json:"event"`
	EventHash string            `json:"event_hash"`
	Sigs      map[string]string `json:"sigs,omitempty"` // map["SHA256:<fp>"] -> SSHSIG armor
	Sig       string            `json:"sig,omitempty"`  // optional single-signer shorthand
}

// RevokedKeyRecord captures the clockless honored-set revocation of one controller key.
type RevokedKeyRecord struct {
	Key         string          `json:"key"`
	HonorRoot   string          `json:"honor_root"`
	HonorCount  int             `json:"honor_count"`
	ReasonClass string          `json:"reason_class"`
	HonoredFile string          `json:"honored_file"`
	HonoredSet  map[string]bool `json:"-"`
	EventHash   string          `json:"event_hash"`
}

// EndorsementRecord records controller co-signatures restoring/elevating a record seal.
type EndorsementRecord struct {
	TargetSeal string   `json:"target_seal"`
	Signers    []string `json:"signers"`
	EventHash  string   `json:"event_hash"`
}

// ControllerState is the deterministically folded governance state of a ledger.
type ControllerState struct {
	Enabled            bool                         `json:"enabled"`
	Source             string                       `json:"source"` // "none" | "inception" | "bootstrap"
	ActiveKeys         []string                     `json:"active_keys"`
	Threshold          int                          `json:"threshold"`
	NextDigest         string                       `json:"next_digest,omitempty"`
	RequireFIDOForLaws bool                         `json:"require_fido_for_laws,omitempty"`
	PubKeys            map[string]string            `json:"pubkeys,omitempty"` // fp -> authorized_keys line
	Frontier           []string                     `json:"frontier,omitempty"`
	Revoked            map[string]RevokedKeyRecord  `json:"revoked,omitempty"`
	Endorsements       map[string]EndorsementRecord `json:"endorsements,omitempty"`
	EventCount         int                          `json:"event_count"`
	AuditOrder         []string                     `json:"audit_order,omitempty"`
	Warnings           []string                     `json:"warnings,omitempty"`
}

// FrontierDigest returns a deterministic SHA-256 commitment over the full folded
// governance state (active keys, threshold, FIDO requirement, pubkeys, frontier,
// revocations, and endorsements) for cache invalidation (e.g. SBEC01).
func (s ControllerState) FrontierDigest() string {
	var b strings.Builder
	fmt.Fprintf(&b, "en=%v|src=%s|thr=%d|fido=%v|nd=%s\n", s.Enabled, s.Source, s.Threshold, s.RequireFIDOForLaws, s.NextDigest)
	ak := slices.Clone(s.ActiveKeys)
	slices.Sort(ak)
	for _, k := range ak {
		b.WriteString("k:")
		b.WriteString(k)
		b.WriteByte('\n')
	}
	fr := slices.Clone(s.Frontier)
	slices.Sort(fr)
	for _, f := range fr {
		b.WriteString("f:")
		b.WriteString(f)
		b.WriteByte('\n')
	}
	pks := sortedMapKeys(s.PubKeys)
	for _, fp := range pks {
		b.WriteString("pk:")
		b.WriteString(fp)
		b.WriteByte('=')
		b.WriteString(s.PubKeys[fp])
		b.WriteByte('\n')
	}
	revs := sortedMapKeys(s.Revoked)
	for _, k := range revs {
		r := s.Revoked[k]
		fmt.Fprintf(&b, "rev:%s=%s:%d:%s\n", k, r.HonorRoot, r.HonorCount, r.EventHash)
	}
	ends := sortedMapKeys(s.Endorsements)
	for _, seal := range ends {
		e := s.Endorsements[seal]
		fmt.Fprintf(&b, "end:%s=%s\n", seal, e.EventHash)
	}
	return DomainSHA256Digest(DomainControllerEvent, []byte(b.String()))
}

// FingerprintSlug converts an OpenSSH SHA-256 fingerprint ("SHA256:<base64>")
// into a deterministic, cross-platform safe filename stem for honored/<fp_slug>.txt.
func FingerprintSlug(fp string) string {
	trimmed := strings.TrimSpace(fp)
	body := strings.TrimPrefix(trimmed, "SHA256:")
	repl := strings.NewReplacer("/", "_", "+", "-", ":", "_", "=", "")
	slug := repl.Replace(body)
	if slug == "" {
		return "unknown"
	}
	return "sha256-" + slug
}

// ComputeNextDigest computes the normative KERI pre-rotation commitment (SPEC-1.0 §2.3 & §8.2):
//
//	"sha256:" || hex(SHA-256(F("sula-bio/next-keys@1", JCS(next_keys_obj))))
func ComputeNextDigest(keys []string, threshold int) (string, error) {
	if err := validateControllerKeyList(keys); err != nil {
		return "", err
	}
	if threshold < 1 || threshold > len(keys) {
		return "", &Error{Code: ErrKeyRotationInvalid, Message: "invalid next keys or threshold"}
	}
	obj := map[string]any{
		"keys":      toAnySlice(keys),
		"threshold": int64(threshold),
	}
	return ComputeNextDigestMap(obj)
}

// ComputeNextDigestMap computes the normative KERI pre-rotation commitment for an arbitrary new_keys_obj map.
func ComputeNextDigestMap(newKeysObj map[string]any) (string, error) {
	jcsBytes, err := MarshalJCS(newKeysObj, true)
	if err != nil {
		return "", err
	}
	return DomainSHA256Digest(DomainNextKeys, jcsBytes), nil
}

// ComputeHonorRoot computes the normative clockless revocation honored-set root (SPEC-1.0 §2.3 & §8.3):
//
//	"sha256:" || hex(SHA-256(F("sula-bio/honored-set@1", raw_honored_txt_bytes)))
func ComputeHonorRoot(rawHonoredTxt []byte) string {
	return DomainSHA256Digest(DomainHonoredSet, rawHonoredTxt)
}

// ComputeControllerEventHash computes the normative controller event hash (SPEC-1.0 §2.3 & §8.2):
//
//	"sha256:" || hex(SHA-256(F("sula-bio/controller-event@1", JCS(ctrl_event))))
func ComputeControllerEventHash(ev map[string]any) (string, error) {
	jcsBytes, err := MarshalJCS(ev, true)
	if err != nil {
		return "", err
	}
	return DomainSHA256Digest(DomainControllerEvent, jcsBytes), nil
}

// validateControllerKeyList enforces non-empty, valid SHA256:<fp> syntax, and no duplicates.
func validateControllerKeyList(keys []string) error {
	if len(keys) == 0 {
		return &Error{Code: ErrKeyRotationInvalid, Message: "controller keys must be non-empty"}
	}
	seen := make(map[string]bool, len(keys))
	for _, k := range keys {
		if !sshFingerprintRe.MatchString(k) {
			return &Error{Code: ErrKeyRotationInvalid, Message: fmt.Sprintf("invalid controller key fingerprint %q", k)}
		}
		if seen[k] {
			return &Error{Code: ErrKeyRotationInvalid, Message: fmt.Sprintf("duplicate controller key fingerprint %q", k)}
		}
		seen[k] = true
	}
	return nil
}

// ParseHonoredSet validates and parses an honored/<fp_slug>.txt file per SPEC-1.0 §8.3:
//   - empty file (0 bytes) is valid (0 seals)
//   - non-empty file MUST be LF-terminated with no CR bytes, no blank lines
//   - every line MUST strictly match ^sha256:[0-9a-f]{64}$
//   - lines MUST be in strictly ascending lexicographical order (no duplicates)
//   - ComputeHonorRoot(raw) MUST equal honorRoot (when honorRoot != "").
func ParseHonoredSet(raw []byte, honorRoot string) (map[string]bool, int, error) {
	if honorRoot != "" {
		gotRoot := ComputeHonorRoot(raw)
		if !IsSHA256Digest(honorRoot) || gotRoot != honorRoot {
			return nil, 0, &Error{
				Code:    ErrKeyRotationInvalid,
				Message: fmt.Sprintf("honored set digest %s does not match honor_root %s", gotRoot, honorRoot),
			}
		}
	}
	honored := make(map[string]bool)
	if len(raw) == 0 {
		return honored, 0, nil
	}
	if bytes.ContainsRune(raw, '\r') || raw[len(raw)-1] != '\n' {
		return nil, 0, &Error{Code: ErrKeyRotationInvalid, Message: "honored set must use LF line endings and end with LF"}
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	prev := ""
	for i, line := range lines {
		if !IsSHA256Digest(line) {
			return nil, 0, &Error{Code: ErrKeyRotationInvalid, Message: fmt.Sprintf("invalid honored seal on line %d: %q", i+1, line)}
		}
		if i > 0 && line <= prev {
			return nil, 0, &Error{Code: ErrKeyRotationInvalid, Message: fmt.Sprintf("honored set must be strictly sorted and deduplicated (line %d: %q after %q)", i+1, line, prev)}
		}
		prev = line
		honored[line] = true
	}
	return honored, len(lines), nil
}

// VerifyRotate validates a threshold KERI pre-rotation step against activeKeys,
// threshold, validSigners, prevNextDigest, and newKeysObj.
func VerifyRotate(activeKeys []string, threshold int, validSigners []string, prevNextDigest string, newKeysObj map[string]any) error {
	if threshold < 1 || len(activeKeys) == 0 {
		return &Error{Code: ErrKeyRotationInvalid, Message: "invalid active controller set or threshold"}
	}
	activeSet := make(map[string]bool, len(activeKeys))
	for _, k := range activeKeys {
		activeSet[k] = true
	}
	matched := make(map[string]bool)
	for _, s := range validSigners {
		if activeSet[s] {
			matched[s] = true
		}
	}
	if len(matched) < threshold {
		return &Error{
			Code:    ErrKeyRotationInvalid,
			Message: fmt.Sprintf("rotation requires >= %d active controller signatures, got %d", threshold, len(matched)),
		}
	}
	if newKeysRaw, has := newKeysObj["keys"]; has {
		if nk := ctrlSliceStringFromAny(newKeysRaw); len(nk) > 0 {
			if err := validateControllerKeyList(nk); err != nil {
				return err
			}
		}
	}
	gotDigest, err := ComputeNextDigestMap(newKeysObj)
	if err != nil {
		return &Error{Code: ErrKeyRotationInvalid, Message: "invalid new_keys_obj: " + err.Error()}
	}
	if !IsSHA256Digest(prevNextDigest) || gotDigest != prevNextDigest {
		return &Error{
			Code:    ErrKeyRotationInvalid,
			Message: fmt.Sprintf("new keys digest %s does not match committed next_digest %s", gotDigest, prevNextDigest),
		}
	}
	return nil
}

// VerifyRevokeStatus verifies the clockless honored-set file commitment and returns
// "verified" if targetSeal is in honoredTxt or endorsed is true, or "downgraded" otherwise.
// Returns E_KEY_ROTATION_INVALID if honoredTxt is malformed or does not match honorRoot.
func VerifyRevokeStatus(honoredTxt []byte, honorRoot, targetSeal string, endorsed bool) (string, error) {
	honored, _, err := ParseHonoredSet(honoredTxt, honorRoot)
	if err != nil {
		return "", err
	}
	if endorsed || honored[targetSeal] {
		return "verified", nil
	}
	return "downgraded", nil
}

// FormatHonoredSet formats a deduplicated, sorted, LF-terminated honored/<fp_slug>.txt
// file along with its honor_root and exact line count.
func FormatHonoredSet(seals []string) (raw []byte, honorRoot string, count int, err error) {
	uniq := make(map[string]bool, len(seals))
	sorted := make([]string, 0, len(seals))
	for _, s := range seals {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !IsSHA256Digest(s) {
			return nil, "", 0, &Error{Code: ErrInvalidRequest, Message: fmt.Sprintf("invalid seal in honored set: %q", s)}
		}
		if !uniq[s] {
			uniq[s] = true
			sorted = append(sorted, s)
		}
	}
	slices.Sort(sorted)
	var b strings.Builder
	for _, s := range sorted {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	raw = []byte(b.String())
	return raw, ComputeHonorRoot(raw), len(sorted), nil
}

// VerifyRecordTrust evaluates the trust status of a record signed by signerFP with seal,
// given the folded ControllerState and whether the raw SSHSIG signature verified cryptographically.
// Returns "verified" (✓), "downgraded" (revoked outside honored set and not endorsed), or "unsigned".
func VerifyRecordTrust(state ControllerState, signerFP, seal string, sigValid bool) string {
	// Even if original key was revoked or unsigned, a valid active controller endorsement restores ✓.
	if _, endorsed := state.Endorsements[seal]; endorsed {
		return "verified"
	}
	if !sigValid || signerFP == "" {
		return "unsigned"
	}
	if slices.Contains(state.ActiveKeys, signerFP) {
		return "verified"
	}
	if rev, ok := state.Revoked[signerFP]; ok {
		if rev.HonoredSet[seal] {
			return "verified"
		}
		return "downgraded"
	}
	return "unsigned"
}

// EvaluateControllers reads genesis.inception (if present) and all immutable events in
// .sula-bio/controllers/events/<2hex>/<hash>.json + honored/<fp_slug>.txt + pubkeys.json,
// returning the deterministically folded ControllerState.
func EvaluateControllers(h *store.Home, cfg Config, extraTrustPaths ...string) (ControllerState, error) {
	if h == nil || h.Root() == nil {
		return EvaluateControllersFromFiles(cfg, nil, nil, nil, extraTrustPaths)
	}
	pks := loadControllerPubKeys(h.Root())
	evFiles, err := readControllerEventFilesFromRoot(h.Root())
	if err != nil {
		return emptyControllerState(), err
	}
	honoredFiles, err := readHonoredFilesFromRoot(h.Root())
	if err != nil {
		return emptyControllerState(), err
	}
	trustPaths := TrustPathsForHome(h, extraTrustPaths...)
	return EvaluateControllersFromFiles(cfg, pks, evFiles, honoredFiles, trustPaths)
}

func emptyControllerState() ControllerState {
	return ControllerState{
		Source:       "none",
		ActiveKeys:   []string{},
		PubKeys:      map[string]string{},
		Revoked:      map[string]RevokedKeyRecord{},
		Endorsements: map[string]EndorsementRecord{},
	}
}

// EvaluateControllersFromFiles evaluates the complete controller governance DAG
// purely in memory over cfg, pubkeys, eventFiles (relpath -> raw bytes), and
// honoredFiles (relpath -> raw bytes). Used by both EvaluateControllers and
// bundle@1 pre-flight verification.
func EvaluateControllersFromFiles(
	cfg Config,
	initPubKeys map[string]string,
	eventFiles map[string][]byte,
	honoredFiles map[string][]byte,
	trustPaths []string,
) (ControllerState, error) {
	state := emptyControllerState()

	// 1. Seed from immutable bio.json genesis.inception if present.
	if cfg.Entity.Genesis.Inception != nil {
		inc := cfg.Entity.Genesis.Inception
		if err := validateControllerKeyList(inc.Keys); err != nil {
			return state, err
		}
		state.Enabled = true
		state.Source = "inception"
		state.ActiveKeys = slices.Clone(inc.Keys)
		state.Threshold = inc.Threshold
		state.NextDigest = inc.NextDigest
		state.RequireFIDOForLaws = inc.RequireFIDOForLaws
	}

	// 2. Load known validated pubkeys.
	for fp, line := range initPubKeys {
		if derivedFP, _, _, err := SSHKeyFingerprint(line); err == nil && derivedFP == fp {
			state.PubKeys[fp] = line
		}
	}

	if len(eventFiles) == 0 {
		return state, nil
	}

	// 3. Parse every controller event file strictly, enforcing shard/filename binding & uniqueness.
	type node struct {
		w       ControllerEventWrapper
		raw     []byte
		parents []string
	}
	relPaths := sortedMapKeys(eventFiles)
	nodes := make(map[string]node, len(relPaths))
	for _, rel := range relPaths {
		raw := eventFiles[rel]
		w, err := ParseControllerEventWrapper(raw)
		if err != nil {
			return state, err
		}
		if w.Event == nil || ctrlStringFromAny(w.Event["format"]) != ControllerEventFormat {
			return state, &Error{Code: ErrKeyRotationInvalid, Message: "invalid controller event format"}
		}
		if cfg.EntityID != "" && ctrlStringFromAny(w.Event["entity_id"]) != cfg.EntityID {
			return state, &Error{Code: ErrKeyRotationInvalid, Message: "controller event entity_id mismatch"}
		}
		// Reject any non-array or non-empty crit with E_UNSUPPORTED_CRIT (S2-04).
		if rawCrit, hasCrit := w.Event["crit"]; hasCrit {
			critArr, ok := rawCrit.([]any)
			if !ok || len(critArr) > 0 {
				return state, &Error{Code: ErrUnsupportedCrit, Message: "unsupported or non-array crit in controller event"}
			}
		}
		wantHash, err := ComputeControllerEventHash(w.Event)
		if err != nil || w.EventHash != wantHash {
			return state, &Error{Code: ErrKeyRotationInvalid, Message: "controller event hash mismatch"}
		}
		// Verify shard & filename binding: controllers/events/<hash[:2]>/<hash>.json
		hexPart := strings.TrimPrefix(w.EventHash, "sha256:")
		wantRel := path.Join("controllers", "events", hexPart[:2], hexPart+".json")
		if rel != wantRel {
			return state, &Error{
				Code:    ErrKeyRotationInvalid,
				Message: fmt.Sprintf("controller event path %q does not match event_hash path %q", rel, wantRel),
			}
		}
		if _, dup := nodes[w.EventHash]; dup {
			return state, &Error{Code: ErrKeyRotationInvalid, Message: fmt.Sprintf("duplicate controller event %s", w.EventHash)}
		}
		// Register embedded pubkeys if provided in event.
		if pkm, ok := w.Event["pubkeys"].(map[string]any); ok {
			for fp, v := range pkm {
				if line, ok := v.(string); ok {
					if derivedFP, _, _, err := SSHKeyFingerprint(line); err == nil && derivedFP == fp {
						state.PubKeys[fp] = line
					}
				}
			}
		}
		parents := ctrlSliceStringFromAny(w.Event["parents"])
		nodes[w.EventHash] = node{w: w, raw: raw, parents: parents}
	}

	// Deterministic Kahn topological order (lexicographical tie-breaking by event_hash).
	indeg := make(map[string]int, len(nodes))
	children := make(map[string][]string, len(nodes))
	for eh := range nodes {
		indeg[eh] = 0
	}
	for eh, n := range nodes {
		for _, p := range n.parents {
			if _, ok := nodes[p]; !ok {
				state.Warnings = append(state.Warnings, "W_CONTROLLER_DANGLING_PARENT")
				continue
			}
			indeg[eh]++
			children[p] = append(children[p], eh)
		}
	}
	var ready []string
	for eh, d := range indeg {
		if d == 0 {
			ready = append(ready, eh)
		}
	}
	slices.Sort(ready)

	var order []string
	anc := make(map[string]map[string]bool, len(nodes))
	for len(ready) > 0 {
		u := ready[0]
		ready = ready[1:]
		order = append(order, u)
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
	if len(order) != len(nodes) {
		return state, &Error{Code: ErrKeyRotationInvalid, Message: "cycle detected in controllers/events DAG"}
	}
	// Reject forked / backdated controller governance histories.
	for i := 0; i < len(order); i++ {
		u := order[i]
		opU := ctrlStringFromAny(nodes[u].w.Event["op"])
		isGovU := opU == "bootstrap" || opU == "rotate" || opU == "revoke"
		for j := i + 1; j < len(order); j++ {
			v := order[j]
			opV := ctrlStringFromAny(nodes[v].w.Event["op"])
			isGovV := opV == "bootstrap" || opV == "rotate" || opV == "revoke"
			if !isGovU && !isGovV {
				continue
			}
			if !anc[v][u] && !anc[u][v] {
				return state, &Error{
					Code:    ErrKeyRotationInvalid,
					Message: fmt.Sprintf("forked or backdated controller governance DAG between %s (%s) and %s (%s)", u, opU, v, opV),
				}
			}
		}
	}

	// Fold events in topological order.
	for _, eh := range order {
		n := nodes[eh]
		ev := n.w.Event
		op := ctrlStringFromAny(ev["op"])
		switch op {
		case "bootstrap":
			if state.Enabled {
				return state, &Error{Code: ErrKeyRotationInvalid, Message: "bootstrap forbidden when controllers are already enabled"}
			}
			jcsEv, err := MarshalJCS(ev, true)
			if err != nil {
				return state, err
			}
			if !IsTrustApproved(TrustKindControllerBootstrap, jcsEv, trustPaths...) && !IsTrustApproved(TrustKindControllerBootstrap, n.raw, trustPaths...) {
				return state, &Error{
					Code:    ErrTrustUnapproved,
					Message: "controller bootstrap event is not approved in trust.json",
					Detail:  map[string]any{"event_hash": eh, "digest": ComputeTrustItemDigest(TrustKindControllerBootstrap, jcsEv)},
				}
			}
			keys := ctrlSliceStringFromAny(ev["keys"])
			thr := ctrlIntFromAny(ev["threshold"])
			nextDig := ctrlStringFromAny(ev["next_digest"])
			if err := validateControllerKeyList(keys); err != nil {
				return state, err
			}
			if thr < 1 || thr > len(keys) || !IsSHA256Digest(nextDig) {
				return state, &Error{Code: ErrKeyRotationInvalid, Message: "invalid bootstrap parameters"}
			}
			state.Enabled = true
			state.Source = "bootstrap"
			state.ActiveKeys = keys
			state.Threshold = thr
			state.NextDigest = nextDig
			if rf, ok := ev["require_fido_for_laws"].(bool); ok {
				state.RequireFIDOForLaws = rf
			}

		case "rotate":
			if !state.Enabled {
				return state, &Error{Code: ErrKeyRotationInvalid, Message: "cannot rotate before inception or bootstrap"}
			}
			validSigners, err := VerifyControllerSigs(n.w, state.ActiveKeys, state.PubKeys)
			if err != nil {
				return state, err
			}
			newKeys := ctrlSliceStringFromAny(ev["keys"])
			newThr := ctrlIntFromAny(ev["threshold"])
			newNextDig := ctrlStringFromAny(ev["next_digest"])
			if err := validateControllerKeyList(newKeys); err != nil {
				return state, err
			}
			if newThr < 1 || newThr > len(newKeys) || !IsSHA256Digest(newNextDig) {
				return state, &Error{Code: ErrKeyRotationInvalid, Message: "invalid rotate keys/threshold/next_digest"}
			}
			newKeysObj := map[string]any{
				"keys":      toAnySlice(newKeys),
				"threshold": int64(newThr),
			}
			if err := VerifyRotate(state.ActiveKeys, state.Threshold, validSigners, state.NextDigest, newKeysObj); err != nil {
				return state, err
			}
			state.ActiveKeys = newKeys
			state.Threshold = newThr
			state.NextDigest = newNextDig
			if rf, ok := ev["require_fido_for_laws"].(bool); ok {
				state.RequireFIDOForLaws = rf
			}

		case "revoke":
			if !state.Enabled {
				return state, &Error{Code: ErrKeyRotationInvalid, Message: "cannot revoke before inception or bootstrap"}
			}
			targetKey := ctrlStringFromAny(ev["key"])
			honorRoot := ctrlStringFromAny(ev["honor_root"])
			honorCount := ctrlIntFromAny(ev["honor_count"])
			reason := ctrlStringFromAny(ev["reason_class"])
			if targetKey == "" || !IsSHA256Digest(honorRoot) || honorCount < 0 {
				return state, &Error{Code: ErrKeyRotationInvalid, Message: "invalid revoke event fields"}
			}
			if reason != "departure" && reason != "compromise" && reason != "rotation" {
				return state, &Error{Code: ErrKeyRotationInvalid, Message: fmt.Sprintf("invalid revoke reason_class %q", reason)}
			}
			if !slices.Contains(state.ActiveKeys, targetKey) {
				return state, &Error{Code: ErrKeyRotationInvalid, Message: fmt.Sprintf("revoke target key %s is not an active controller", targetKey)}
			}
			remaining := make([]string, 0, len(state.ActiveKeys))
			for _, k := range state.ActiveKeys {
				if k != targetKey {
					remaining = append(remaining, k)
				}
			}
			if len(remaining) < state.Threshold {
				return state, &Error{
					Code:    ErrKeyRotationInvalid,
					Message: fmt.Sprintf("revoke would leave %d remaining active controllers below threshold %d; use pre-rotated rotate instead", len(remaining), state.Threshold),
				}
			}
			validSigners, err := VerifyControllerSigs(n.w, remaining, state.PubKeys)
			if err != nil {
				return state, err
			}
			if len(validSigners) < state.Threshold {
				return state, &Error{
					Code:    ErrKeyRotationInvalid,
					Message: fmt.Sprintf("revoke requires >= %d remaining active controller signatures, got %d", state.Threshold, len(validSigners)),
				}
			}
			honoredRel := path.Join("controllers", "honored", FingerprintSlug(targetKey)+".txt")
			rawHonored, exists := honoredFiles[honoredRel]
			if !exists {
				return state, &Error{
					Code:    ErrKeyRotationInvalid,
					Message: fmt.Sprintf("missing honored set file %s", honoredRel),
				}
			}
			honoredMap, lineCount, hErr := ParseHonoredSet(rawHonored, honorRoot)
			if hErr != nil {
				return state, hErr
			}
			if lineCount != honorCount {
				return state, &Error{
					Code:    ErrKeyRotationInvalid,
					Message: fmt.Sprintf("honored set line count %d != honor_count %d", lineCount, honorCount),
				}
			}
			state.ActiveKeys = remaining
			state.Revoked[targetKey] = RevokedKeyRecord{
				Key:         targetKey,
				HonorRoot:   honorRoot,
				HonorCount:  honorCount,
				ReasonClass: reason,
				HonoredFile: honoredRel,
				HonoredSet:  honoredMap,
				EventHash:   eh,
			}

		case "endorse":
			if !state.Enabled {
				return state, &Error{Code: ErrKeyRotationInvalid, Message: "cannot endorse before inception or bootstrap"}
			}
			targetSeal := ctrlStringFromAny(ev["target_seal"])
			if !IsSHA256Digest(targetSeal) {
				return state, &Error{Code: ErrKeyRotationInvalid, Message: "endorse requires valid target_seal"}
			}
			validSigners, err := VerifyControllerSigs(n.w, state.ActiveKeys, state.PubKeys)
			if err != nil {
				return state, err
			}
			if len(validSigners) < state.Threshold {
				return state, &Error{
					Code:    ErrBadSignature,
					Message: fmt.Sprintf("endorse requires >= %d active controller signatures, got %d", state.Threshold, len(validSigners)),
				}
			}
			slices.Sort(validSigners)
			state.Endorsements[targetSeal] = EndorsementRecord{
				TargetSeal: targetSeal,
				Signers:    validSigners,
				EventHash:  eh,
			}

		default:
			return state, &Error{Code: ErrKeyRotationInvalid, Message: fmt.Sprintf("unknown controller op %q", op)}
		}
	}

	// Compute DAG frontier (events with no child events).
	hasChild := make(map[string]bool)
	for _, n := range nodes {
		for _, p := range n.parents {
			hasChild[p] = true
		}
	}
	var frontier []string
	for eh := range nodes {
		if !hasChild[eh] {
			frontier = append(frontier, eh)
		}
	}
	slices.Sort(frontier)
	state.Frontier = frontier
	state.EventCount = len(order)
	state.AuditOrder = order
	return state, nil
}

// ParseControllerEventWrapper strictly parses one controller-event@1 JSON file.
func ParseControllerEventWrapper(raw []byte) (ControllerEventWrapper, error) {
	val, err := ParseStrictJCS(raw, true)
	if err != nil {
		return ControllerEventWrapper{}, err
	}
	m, ok := val.(map[string]any)
	if !ok {
		return ControllerEventWrapper{}, &Error{Code: ErrKeyRotationInvalid, Message: "controller event must be JSON object"}
	}
	var w ControllerEventWrapper
	w.Event, _ = m["event"].(map[string]any)
	w.EventHash, _ = m["event_hash"].(string)
	w.Sig, _ = m["sig"].(string)
	if w.Event != nil {
		if rawCrit, exists := w.Event["crit"]; exists {
			arr, ok := rawCrit.([]any)
			if !ok || len(arr) > 0 {
				return ControllerEventWrapper{}, &Error{Code: ErrUnsupportedCrit, Message: "unsupported or non-array crit extension in controller event"}
			}
		}
	}
	if sm, ok := m["sigs"].(map[string]any); ok {
		w.Sigs = make(map[string]string, len(sm))
		for k, v := range sm {
			if s, ok := v.(string); ok {
				w.Sigs[k] = s
			}
		}
	}
	return w, nil
}

// VerifyControllerSigs verifies SSHSIG signatures on w under namespace sula-bio-controller@1
// against allowedKeys and pubkeys, returning the sorted list of verified signer fingerprints.
func VerifyControllerSigs(w ControllerEventWrapper, allowedKeys []string, pubkeys map[string]string) ([]string, error) {
	allowedSet := make(map[string]bool, len(allowedKeys))
	for _, k := range allowedKeys {
		allowedSet[k] = true
	}
	sigs := make(map[string]string)
	for fp, s := range w.Sigs {
		sigs[fp] = s
	}
	if w.Sig != "" {
		if by := ctrlStringFromAny(w.Event["by"]); by != "" {
			sigs[by] = w.Sig
		}
	}
	var valid []string
	for fp, sigArmor := range sigs {
		if !allowedSet[fp] {
			continue
		}
		pk, ok := pubkeys[fp]
		if !ok || pk == "" {
			return nil, &Error{Code: ErrBadSignature, Message: fmt.Sprintf("missing public key for controller %s", fp)}
		}
		if err := VerifySSHSIG(sigArmor, []byte(w.EventHash), SSHSIGNamespaceController, pk); err != nil {
			return nil, err
		}
		valid = append(valid, fp)
	}
	slices.Sort(valid)
	return valid, nil
}

// ReadControllerFilesFromRoot loads all raw controller event files, honored files,
// and pubkeys from a pinned ledger SharedRoot.
func ReadControllerFilesFromRoot(root *os.Root) (pubkeys map[string]string, events map[string][]byte, honored map[string][]byte, err error) {
	if root == nil {
		return map[string]string{}, map[string][]byte{}, map[string][]byte{}, nil
	}
	pubkeys = loadControllerPubKeys(root)
	if pubkeys == nil {
		pubkeys = map[string]string{}
	}
	events, err = readControllerEventFilesFromRoot(root)
	if err != nil {
		return nil, nil, nil, err
	}
	honored, err = readHonoredFilesFromRoot(root)
	if err != nil {
		return nil, nil, nil, err
	}
	return pubkeys, events, honored, nil
}

func readControllerEventFilesFromRoot(root *os.Root) (map[string][]byte, error) {
	out := make(map[string][]byte)
	entries, err := fs.ReadDir(root.FS(), "controllers/events")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return nil, err
	}
	for _, shard := range entries {
		if store.ClassifyEntryName(shard.Name()) != store.EntryNormal {
			continue
		}
		if !shard.IsDir() || !shardName.MatchString(shard.Name()) {
			return nil, &Error{Code: ErrKeyRotationInvalid, Message: fmt.Sprintf("invalid controllers/events entry %q", shard.Name())}
		}
		sub := path.Join("controllers", "events", shard.Name())
		files, err := fs.ReadDir(root.FS(), sub)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			if store.ClassifyEntryName(f.Name()) != store.EntryNormal {
				continue
			}
			if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
				return nil, &Error{Code: ErrKeyRotationInvalid, Message: fmt.Sprintf("invalid controller event file %s/%s", sub, f.Name())}
			}
			rel := path.Join(sub, f.Name())
			raw, err := store.ReadRegularBounded(root, rel, 1<<20)
			if err != nil {
				return nil, err
			}
			out[rel] = raw
		}
	}
	return out, nil
}

func readHonoredFilesFromRoot(root *os.Root) (map[string][]byte, error) {
	out := make(map[string][]byte)
	files, err := fs.ReadDir(root.FS(), "controllers/honored")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return nil, err
	}
	for _, f := range files {
		if store.ClassifyEntryName(f.Name()) != store.EntryNormal {
			continue
		}
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".txt") {
			continue
		}
		rel := path.Join("controllers", "honored", f.Name())
		raw, err := store.ReadRegularBounded(root, rel, 16<<20)
		if err != nil {
			return nil, err
		}
		out[rel] = raw
	}
	return out, nil
}

// ParsePubKeysJSON parses a controllers/pubkeys.json blob and returns only entries
// whose derived OpenSSH SHA256 fingerprint matches the map key.
func ParsePubKeysJSON(raw []byte) (map[string]string, error) {
	var rawMap map[string]string
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		return nil, &Error{Code: ErrKeyRotationInvalid, Message: "invalid controllers/pubkeys.json: " + err.Error()}
	}
	out := make(map[string]string, len(rawMap))
	for fp, line := range rawMap {
		derivedFP, _, _, err := SSHKeyFingerprint(line)
		if err != nil || derivedFP != fp {
			return nil, &Error{Code: ErrBadSignature, Message: fmt.Sprintf("controllers/pubkeys.json fingerprint mismatch for %q", fp)}
		}
		out[fp] = line
	}
	return out, nil
}

func ctrlStringFromAny(v any) string {
	s, _ := v.(string)
	return s
}

func ctrlIntFromAny(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	default:
		return 0
	}
}

func ctrlSliceStringFromAny(v any) []string {
	switch arr := v.(type) {
	case []string:
		return slices.Clone(arr)
	case []any:
		out := make([]string, 0, len(arr))
		for _, item := range arr {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
