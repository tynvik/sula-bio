package trust

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	ControllerEventFormat = bio.ControllerEventFormat
)

// ControllerEventWrapper is the immutable JSON artifact stored at
// .sula-bio/controllers/events/<2hex>/<event_hash_hex>.json.
type ControllerEventWrapper = bio.ControllerEventWrapper

// RevokedKeyRecord captures the clockless honored-set revocation of one controller key.
type RevokedKeyRecord = bio.RevokedKeyRecord

// EndorsementRecord records controller co-signatures restoring/elevating a record seal.
type EndorsementRecord = bio.EndorsementRecord

// ControllerState is the deterministically folded governance state of a ledger.
type ControllerState = bio.ControllerState

// ComputeNextDigest computes the normative KERI pre-rotation commitment (SPEC-1.0 §2.3 & §8.2).
func ComputeNextDigest(keys []string, threshold int) (string, error) {
	return bio.ComputeNextDigest(keys, threshold)
}

// ComputeNextDigestMap computes the normative KERI pre-rotation commitment for an arbitrary new_keys_obj map.
func ComputeNextDigestMap(newKeysObj map[string]any) (string, error) {
	return bio.ComputeNextDigestMap(newKeysObj)
}

// ComputeHonorRoot computes the normative clockless revocation honored-set root (SPEC-1.0 §2.3 & §8.3).
func ComputeHonorRoot(rawHonoredTxt []byte) string {
	return bio.ComputeHonorRoot(rawHonoredTxt)
}

// ComputeControllerEventHash computes the normative controller event hash (SPEC-1.0 §2.3 & §8.2).
func ComputeControllerEventHash(ev map[string]any) (string, error) {
	return bio.ComputeControllerEventHash(ev)
}

// VerifyRotate validates a threshold KERI pre-rotation step against activeKeys,
// threshold, validSigners, prevNextDigest, and newKeysObj.
func VerifyRotate(activeKeys []string, threshold int, validSigners []string, prevNextDigest string, newKeysObj map[string]any) error {
	return bio.VerifyRotate(activeKeys, threshold, validSigners, prevNextDigest, newKeysObj)
}

// VerifyRevokeStatus verifies the clockless honored-set file commitment and returns
// "verified" if targetSeal is in honoredTxt or endorsed is true, or "downgraded" otherwise.
func VerifyRevokeStatus(honoredTxt []byte, honorRoot, targetSeal string, endorsed bool) (string, error) {
	return bio.VerifyRevokeStatus(honoredTxt, honorRoot, targetSeal, endorsed)
}

// FormatHonoredSet formats a deduplicated, sorted, LF-terminated honored/<fp_slug>.txt
// file along with its honor_root and exact line count.
func FormatHonoredSet(seals []string) (raw []byte, honorRoot string, count int, err error) {
	return bio.FormatHonoredSet(seals)
}

// VerifyRecordTrust evaluates the trust status of a record signed by signerFP with seal.
func VerifyRecordTrust(state ControllerState, signerFP, seal string, sigValid bool) string {
	return bio.VerifyRecordTrust(state, signerFP, seal, sigValid)
}

// EvaluateControllers reads genesis.inception (if present) and all immutable events in
// .sula-bio/controllers/events/<2hex>/<hash>.json + honored/<fp_slug>.txt, returning
// the folded ControllerState.
func EvaluateControllers(h *store.Home, cfg bio.ConfigV3, extraTrustPaths ...string) (ControllerState, error) {
	return bio.EvaluateControllers(h, cfg, extraTrustPaths...)
}

// BootstrapOptions configures adding the first controller set to a personal ledger
// without genesis.inception.
type BootstrapOptions struct {
	Keys               []string          // OpenSSH fingerprints ("SHA256:...")
	PubKeys            map[string]string // fp -> authorized_keys line
	Threshold          int
	NextDigest         string
	RequireFIDOForLaws bool
	ApproveLocal       bool // if true, atomically writes approval to LedgerTrustPath first
	CreatedAt          string
	TrustPaths         []string
}

// BootstrapControllers publishes a bootstrap controller event after ensuring local
// approval in trust.json (E_TRUST_UNAPPROVED otherwise).
func BootstrapControllers(ctx context.Context, h *store.Home, cfg bio.ConfigV3, opts BootstrapOptions) (ControllerEventWrapper, error) {
	if len(opts.Keys) == 0 || opts.Threshold < 1 || opts.Threshold > len(opts.Keys) || hasDuplicateStrings(opts.Keys) {
		return ControllerEventWrapper{}, &bio.Error{Code: bio.ErrKeyRotationInvalid, Message: "invalid bootstrap keys or threshold"}
	}
	if !bio.IsSHA256Digest(opts.NextDigest) {
		return ControllerEventWrapper{}, &bio.Error{Code: bio.ErrKeyRotationInvalid, Message: "bootstrap requires valid next_digest"}
	}
	ts := strings.TrimSpace(opts.CreatedAt)
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}
	ev := map[string]any{
		"created_at":  ts,
		"entity_id":   cfg.EntityID,
		"format":      ControllerEventFormat,
		"keys":        opts.Keys,
		"next_digest": opts.NextDigest,
		"op":          "bootstrap",
		"parents":     []string{},
		"threshold":   int64(opts.Threshold),
	}
	if opts.RequireFIDOForLaws {
		ev["require_fido_for_laws"] = true
	}
	if len(opts.PubKeys) > 0 {
		ev["pubkeys"] = opts.PubKeys
	}
	eh, err := ComputeControllerEventHash(ev)
	if err != nil {
		return ControllerEventWrapper{}, err
	}
	jcsEv, err := bio.MarshalJCS(ev, true)
	if err != nil {
		return ControllerEventWrapper{}, err
	}

	trustPath := LedgerTrustPath(h)
	trustPaths := bio.TrustPathsForHome(h, opts.TrustPaths...)
	if opts.ApproveLocal && trustPath != "" {
		if _, err := ApproveTrustItem(trustPath, KindControllerBootstrap, eh, jcsEv, "controller bootstrap", time.Now().UTC()); err != nil {
			return ControllerEventWrapper{}, err
		}
	}
	if !IsApproved(KindControllerBootstrap, jcsEv, trustPaths...) {
		return ControllerEventWrapper{}, &bio.Error{
			Code:    bio.ErrTrustUnapproved,
			Message: "controller bootstrap requires explicit local approval in trust.json",
			Detail:  map[string]any{"event_hash": eh, "digest": ComputeTrustItemDigest(KindControllerBootstrap, jcsEv)},
		}
	}

	w := ControllerEventWrapper{Event: ev, EventHash: eh}
	if err := publishControllerEvent(ctx, h, cfg.EntityID, w, opts.PubKeys); err != nil {
		return ControllerEventWrapper{}, err
	}
	return w, nil
}

// SignFunc signs an event_hash ("sha256:<64hex>") under namespace "sula-bio-controller@1"
// and returns map[fingerprint]sigArmor.
type SignFunc func(eventHash string) (map[string]string, error)

// RotateOptions configures a KERI pre-rotation controller event.
type RotateOptions struct {
	NewKeys            []string
	NewPubKeys         map[string]string
	NewThreshold       int
	NewNextDigest      string
	RequireFIDOForLaws bool
	CreatedAt          string
	Sign               SignFunc
	TrustPaths         []string
}

// RotateControllers validates and publishes a threshold-signed pre-rotation event.
func RotateControllers(ctx context.Context, h *store.Home, cfg bio.ConfigV3, opts RotateOptions) (ControllerEventWrapper, error) {
	state, err := EvaluateControllers(h, cfg, opts.TrustPaths...)
	if err != nil {
		return ControllerEventWrapper{}, err
	}
	if !state.Enabled {
		return ControllerEventWrapper{}, &bio.Error{Code: bio.ErrKeyRotationInvalid, Message: "no active controllers to rotate"}
	}
	if len(opts.NewKeys) == 0 || opts.NewThreshold < 1 || opts.NewThreshold > len(opts.NewKeys) || hasDuplicateStrings(opts.NewKeys) || !bio.IsSHA256Digest(opts.NewNextDigest) {
		return ControllerEventWrapper{}, &bio.Error{Code: bio.ErrKeyRotationInvalid, Message: "invalid rotate parameters"}
	}
	ts := strings.TrimSpace(opts.CreatedAt)
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}
	parents := state.Frontier
	if parents == nil {
		parents = []string{}
	}
	ev := map[string]any{
		"created_at":  ts,
		"entity_id":   cfg.EntityID,
		"format":      ControllerEventFormat,
		"keys":        opts.NewKeys,
		"next_digest": opts.NewNextDigest,
		"op":          "rotate",
		"parents":     parents,
		"threshold":   int64(opts.NewThreshold),
	}
	if opts.RequireFIDOForLaws {
		ev["require_fido_for_laws"] = true
	}
	mergedPK := mergePubKeys(state.PubKeys, opts.NewPubKeys)
	if len(mergedPK) > 0 {
		ev["pubkeys"] = mergedPK
	}
	eh, err := ComputeControllerEventHash(ev)
	if err != nil {
		return ControllerEventWrapper{}, err
	}
	var sigs map[string]string
	if opts.Sign != nil {
		sigs, err = opts.Sign(eh)
		if err != nil {
			return ControllerEventWrapper{}, err
		}
	}
	w := ControllerEventWrapper{Event: ev, EventHash: eh, Sigs: sigs}
	validSigners, err := bio.VerifyControllerSigs(w, state.ActiveKeys, mergedPK)
	if err != nil {
		return ControllerEventWrapper{}, err
	}
	newKeysObj := map[string]any{"keys": opts.NewKeys, "threshold": int64(opts.NewThreshold)}
	if err := VerifyRotate(state.ActiveKeys, state.Threshold, validSigners, state.NextDigest, newKeysObj); err != nil {
		return ControllerEventWrapper{}, err
	}
	if err := publishControllerEvent(ctx, h, cfg.EntityID, w, mergedPK); err != nil {
		return ControllerEventWrapper{}, err
	}
	return w, nil
}

// RevokeOptions configures a clockless honored-set key revocation event.
type RevokeOptions struct {
	Key          string   // revoked fingerprint "SHA256:..."
	HonoredSeals []string // record seals ("sha256:<64hex>") to permanently honor
	ReasonClass  string   // "departure" | "compromise" | "rotation"
	CreatedAt    string
	PubKeys      map[string]string
	Sign         SignFunc
	TrustPaths   []string
}

// RevokeController publishes honored/<fp_slug>.txt and the signed revoke event via WAL.
func RevokeController(ctx context.Context, h *store.Home, cfg bio.ConfigV3, opts RevokeOptions) (ControllerEventWrapper, error) {
	state, err := EvaluateControllers(h, cfg, opts.TrustPaths...)
	if err != nil {
		return ControllerEventWrapper{}, err
	}
	if !state.Enabled {
		return ControllerEventWrapper{}, &bio.Error{Code: bio.ErrKeyRotationInvalid, Message: "no active controllers"}
	}
	reason := strings.TrimSpace(opts.ReasonClass)
	if reason == "" {
		reason = "rotation"
	}
	if reason != "departure" && reason != "compromise" && reason != "rotation" {
		return ControllerEventWrapper{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: "reason_class must be departure|compromise|rotation"}
	}
	rawHonored, honorRoot, honorCount, err := FormatHonoredSet(opts.HonoredSeals)
	if err != nil {
		return ControllerEventWrapper{}, err
	}
	if !slices.Contains(state.ActiveKeys, opts.Key) {
		return ControllerEventWrapper{}, &bio.Error{Code: bio.ErrKeyRotationInvalid, Message: fmt.Sprintf("revoke target key %s is not an active controller", opts.Key)}
	}
	remaining := make([]string, 0, len(state.ActiveKeys))
	for _, k := range state.ActiveKeys {
		if k != opts.Key {
			remaining = append(remaining, k)
		}
	}
	if len(remaining) < state.Threshold {
		return ControllerEventWrapper{}, &bio.Error{
			Code:    bio.ErrKeyRotationInvalid,
			Message: fmt.Sprintf("cannot revoke %s: %d remaining controllers is below threshold %d (use rotate instead)", opts.Key, len(remaining), state.Threshold),
		}
	}
	ts := strings.TrimSpace(opts.CreatedAt)
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}
	parents := state.Frontier
	if parents == nil {
		parents = []string{}
	}
	ev := map[string]any{
		"created_at":   ts,
		"entity_id":    cfg.EntityID,
		"format":       ControllerEventFormat,
		"honor_count":  int64(honorCount),
		"honor_root":   honorRoot,
		"key":          opts.Key,
		"op":           "revoke",
		"parents":      parents,
		"reason_class": reason,
	}
	mergedPK := mergePubKeys(state.PubKeys, opts.PubKeys)
	if len(mergedPK) > 0 {
		ev["pubkeys"] = mergedPK
	}
	eh, err := ComputeControllerEventHash(ev)
	if err != nil {
		return ControllerEventWrapper{}, err
	}
	var sigs map[string]string
	if opts.Sign != nil {
		sigs, err = opts.Sign(eh)
		if err != nil {
			return ControllerEventWrapper{}, err
		}
	}
	w := ControllerEventWrapper{Event: ev, EventHash: eh, Sigs: sigs}
	validSigners, err := bio.VerifyControllerSigs(w, remaining, mergedPK)
	if err != nil {
		return ControllerEventWrapper{}, err
	}
	if len(validSigners) < state.Threshold {
		return ControllerEventWrapper{}, &bio.Error{
			Code:    bio.ErrKeyRotationInvalid,
			Message: fmt.Sprintf("revoke requires >= %d remaining controller signatures, got %d", state.Threshold, len(validSigners)),
		}
	}

	honoredRel := path.Join("controllers", "honored", FingerprintSlug(opts.Key)+".txt")
	evRel := controllerEventRelPath(eh)
	evBytes, err := marshalControllerWrapper(w)
	if err != nil {
		return ControllerEventWrapper{}, err
	}
	err = h.Update(ctx, func(tx *store.Tx) error {
		if err := ensureRelDirs(tx, honoredRel); err != nil {
			return err
		}
		if err := tx.Replace(honoredRel, rawHonored, "controller-honored"); err != nil {
			return err
		}
		if err := ensureRelDirs(tx, evRel); err != nil {
			return err
		}
		if err := tx.PublishNew(evRel, evBytes, "controller-revoke"); err != nil {
			return err
		}
		if len(mergedPK) > 0 {
			pkBytes, _ := bio.MarshalJCS(mergedPK, true)
			_ = tx.Replace("controllers/pubkeys.json", append(pkBytes, '\n'), "controller-pubkeys")
		}
		return nil
	})
	return w, err
}

// EndorseOptions configures an active controller endorsement of an existing record seal.
type EndorseOptions struct {
	TargetSeal string
	Note       string
	CreatedAt  string
	PubKeys    map[string]string
	Sign       SignFunc
	TrustPaths []string
}

// EndorseRecord publishes a controller endorse event restoring or elevating ✓ on targetSeal.
func EndorseRecord(ctx context.Context, h *store.Home, cfg bio.ConfigV3, opts EndorseOptions) (ControllerEventWrapper, error) {
	if !bio.IsSHA256Digest(opts.TargetSeal) {
		return ControllerEventWrapper{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: "endorse requires valid sha256:<64hex> target_seal"}
	}
	state, err := EvaluateControllers(h, cfg, opts.TrustPaths...)
	if err != nil {
		return ControllerEventWrapper{}, err
	}
	if !state.Enabled {
		return ControllerEventWrapper{}, &bio.Error{Code: bio.ErrKeyRotationInvalid, Message: "no active controllers"}
	}
	ts := strings.TrimSpace(opts.CreatedAt)
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}
	parents := state.Frontier
	if parents == nil {
		parents = []string{}
	}
	ev := map[string]any{
		"created_at":  ts,
		"entity_id":   cfg.EntityID,
		"format":      ControllerEventFormat,
		"op":          "endorse",
		"parents":     parents,
		"target_seal": opts.TargetSeal,
	}
	if note := strings.TrimSpace(opts.Note); note != "" {
		ev["note"] = note
	}
	mergedPK := mergePubKeys(state.PubKeys, opts.PubKeys)
	eh, err := ComputeControllerEventHash(ev)
	if err != nil {
		return ControllerEventWrapper{}, err
	}
	var sigs map[string]string
	if opts.Sign != nil {
		sigs, err = opts.Sign(eh)
		if err != nil {
			return ControllerEventWrapper{}, err
		}
	}
	w := ControllerEventWrapper{Event: ev, EventHash: eh, Sigs: sigs}
	validSigners, err := bio.VerifyControllerSigs(w, state.ActiveKeys, mergedPK)
	if err != nil {
		return ControllerEventWrapper{}, err
	}
	if len(validSigners) < state.Threshold {
		return ControllerEventWrapper{}, &bio.Error{
			Code:    bio.ErrBadSignature,
			Message: fmt.Sprintf("endorse requires >= %d active controller signatures, got %d", state.Threshold, len(validSigners)),
		}
	}
	if err := publishControllerEvent(ctx, h, cfg.EntityID, w, mergedPK); err != nil {
		return ControllerEventWrapper{}, err
	}
	return w, nil
}

func controllerEventRelPath(eventHash string) string {
	hexPart := strings.TrimPrefix(eventHash, "sha256:")
	return path.Join("controllers", "events", hexPart[:2], hexPart+".json")
}

func marshalControllerWrapper(w ControllerEventWrapper) ([]byte, error) {
	m := map[string]any{
		"event":      w.Event,
		"event_hash": w.EventHash,
	}
	if len(w.Sigs) > 0 {
		m["sigs"] = w.Sigs
	}
	if w.Sig != "" {
		m["sig"] = w.Sig
	}
	b, err := bio.MarshalJCS(m, true)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func publishControllerEvent(ctx context.Context, h *store.Home, _ string, w ControllerEventWrapper, pubkeys map[string]string) error {
	rel := controllerEventRelPath(w.EventHash)
	raw, err := marshalControllerWrapper(w)
	if err != nil {
		return err
	}
	return h.Update(ctx, func(tx *store.Tx) error {
		if err := ensureRelDirs(tx, rel); err != nil {
			return err
		}
		if err := tx.PublishNew(rel, raw, "controller-event"); err != nil {
			return err
		}
		if len(pubkeys) > 0 {
			pkBytes, _ := bio.MarshalJCS(pubkeys, true)
			_ = tx.Replace("controllers/pubkeys.json", append(pkBytes, '\n'), "controller-pubkeys")
		}
		return nil
	})
}

func ensureRelDirs(tx *store.Tx, rel string) error {
	dir := path.Dir(rel)
	if dir == "." || dir == "" {
		return nil
	}
	parts := strings.Split(dir, "/")
	cur := ""
	for _, p := range parts {
		if p == "" {
			continue
		}
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		if err := tx.EnsureDir(cur); err != nil {
			return err
		}
	}
	return nil
}

func mergePubKeys(a, b map[string]string) map[string]string {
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

func hasDuplicateStrings(ss []string) bool {
	seen := make(map[string]bool, len(ss))
	for _, s := range ss {
		if seen[s] {
			return true
		}
		seen[s] = true
	}
	return false
}

func intFromAny(v any) int {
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

func sliceStringFromAny(v any) []string {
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
