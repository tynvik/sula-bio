package bio

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// ErasureV1Format is the Standard 1.0 cryptographic erasure tombstone format (SPEC-1.0 §5.5).
	ErasureV1Format = "sula-bio/erasure@1"
)

var validErasureReasonClasses = map[string]bool{
	"secret_leak":   true,
	"pii_gdpr":      true,
	"reattribution": true,
	"policy":        true,
	"user_request":  true,
}

// IsValidErasureReasonClass reports whether rc is one of the 5 normative reason classes.
func IsValidErasureReasonClass(rc string) bool {
	return validErasureReasonClasses[rc]
}

// ErasureV1 represents a parsed Standard 1.0 erasure tombstone (sula-bio/erasure@1).
type ErasureV1 struct {
	Format             string         `json:"format"`
	EntityID           string         `json:"entity_id"`
	Erases             []string       `json:"erases"`
	ReasonClass        string         `json:"reason_class"`
	By                 string         `json:"by"`
	ErasedAt           string         `json:"erased_at,omitempty"`
	At                 string         `json:"at,omitempty"`
	Crit               []string       `json:"crit"`
	Note               string         `json:"note,omitempty"`
	NoteSalt           string         `json:"note_salt,omitempty"`
	NoteObj            map[string]any `json:"note_obj,omitempty"`
	Seal               string         `json:"seal"`
	Sig                string         `json:"sig,omitempty"`
	Raw                map[string]any `json:"-"`
	ControllerVerified bool           `json:"-"`
	RelPath            string         `json:"-"`
}

// ErasureRelPath returns the canonical tombstone path:
// erasures/<sealHex[0:2]>/<sealHex[0:32]>.json
func ErasureRelPath(seal string) string {
	h := strings.TrimPrefix(seal, "sha256:")
	return path.Join("erasures", h[:2], h[:32]+".json")
}

// ParseErasureV1Bytes strictly parses and verifies a JSON-encoded erasure@1 tombstone.
func ParseErasureV1Bytes(raw []byte, controllers map[string]bool, pubkeys map[string]string) (ErasureV1, error) {
	val, err := ParseStrictJCS(raw, false)
	if err != nil {
		return ErasureV1{}, err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return ErasureV1{}, fail(ErrInvalidRequest, "erasure@1 must be a JSON object")
	}
	return VerifyErasureV1Map(obj, controllers, pubkeys)
}

// VerifyErasureV1Map verifies an already-parsed erasure@1 object map per SPEC-1.0 §5.5.
func VerifyErasureV1Map(obj map[string]any, controllers map[string]bool, pubkeys map[string]string) (ErasureV1, error) {
	formatStr, _ := obj["format"].(string)
	reasonClass, _ := obj["reason_class"].(string)
	if formatStr != ErasureV1Format || !IsValidErasureReasonClass(reasonClass) {
		return ErasureV1{}, fail(ErrInvalidRequest, "invalid erasure@1 format or reason_class")
	}

	var crit []string
	if rawCrit, has := obj["crit"]; has {
		arr, ok := rawCrit.([]any)
		if !ok {
			return ErasureV1{}, fail(ErrInvalidRequest, "erasure@1 crit must be an array")
		}
		for _, item := range arr {
			s, ok := item.(string)
			if !ok {
				return ErasureV1{}, fail(ErrInvalidRequest, "erasure@1 crit items must be strings")
			}
			crit = append(crit, s)
		}
		if len(crit) > 0 {
			return ErasureV1{}, detail(ErrUnsupportedCrit, fmt.Sprintf("unsupported critical extension %q", crit[0]), "crit", crit)
		}
	} else {
		crit = []string{}
	}

	env := make(map[string]any, len(obj))
	for k, v := range obj {
		switch k {
		case "seal", "sig", "note_salt", "note_obj":
			continue
		default:
			env[k] = v
		}
	}
	seal, _ := obj["seal"].(string)
	if !IsSHA256Digest(seal) {
		return ErasureV1{}, fail(ErrUnauthorizedPurge, "missing or malformed erasure@1 seal")
	}
	envJCS, err := MarshalJCS(env, true)
	if err != nil {
		return ErasureV1{}, err
	}
	wantSeal := "sha256:" + DomainSHA256Hex(DomainErasure, envJCS)
	if seal != wantSeal {
		return ErasureV1{}, fail(ErrUnauthorizedPurge, "erasure@1 seal mismatch")
	}

	var noteSalt string
	var noteObj map[string]any
	if rawNoteObj, hasNote := obj["note_obj"]; hasNote {
		ns, ok := obj["note_salt"].(string)
		if !ok || !hex32.MatchString(ns) {
			return ErasureV1{}, fail(ErrCorruptEntry, "erasure@1 note_obj requires valid 32-hex note_salt")
		}
		saltBytes, err := hex.DecodeString(ns)
		if err != nil || len(saltBytes) != 16 {
			return ErasureV1{}, fail(ErrCorruptEntry, "invalid erasure@1 note_salt hex")
		}
		nJCS, err := MarshalJCS(rawNoteObj, false)
		if err != nil {
			return ErasureV1{}, err
		}
		wantNote := "sha256:" + DomainSHA256Hex(DomainErasureNote, saltBytes, nJCS)
		gotNote, _ := obj["note"].(string)
		if gotNote != wantNote {
			return ErasureV1{}, fail(ErrCorruptEntry, "erasure@1 salted note commitment mismatch")
		}
		noteSalt = ns
		if nm, ok := rawNoteObj.(map[string]any); ok {
			noteObj = nm
		}
	}

	byStr, _ := obj["by"].(string)
	sigStr, _ := obj["sig"].(string)
	ctrlOK := false
	if len(controllers) > 0 {
		if sigStr == "" || !controllers[byStr] {
			return ErasureV1{}, fail(ErrUnauthorizedPurge, "erasure@1 requires valid controller signature")
		}
		pk := pubkeys[byStr]
		if pk == "" {
			return ErasureV1{}, fail(ErrBadSignature, fmt.Sprintf("missing public key for controller %s", byStr))
		}
		if err := VerifySSHSIG(sigStr, []byte(seal), SSHSIGNamespaceErasure, pk); err != nil {
			return ErasureV1{}, err
		}
		ctrlOK = true
	} else if sigStr != "" && len(pubkeys) > 0 {
		if pk := pubkeys[byStr]; pk != "" {
			if err := VerifySSHSIG(sigStr, []byte(seal), SSHSIGNamespaceErasure, pk); err != nil {
				return ErasureV1{}, err
			}
		}
	}

	return ErasureV1{
		Format:             formatStr,
		EntityID:           stringField(obj, "entity_id"),
		Erases:             stringSliceField(obj, "erases"),
		ReasonClass:        reasonClass,
		By:                 byStr,
		ErasedAt:           stringField(obj, "erased_at"),
		At:                 stringField(obj, "at"),
		Crit:               crit,
		Note:               stringField(obj, "note"),
		NoteSalt:           noteSalt,
		NoteObj:            noteObj,
		Seal:               seal,
		Sig:                sigStr,
		Raw:                obj,
		ControllerVerified: ctrlOK,
	}, nil
}

// ParseErasureV1BytesForEntity strictly parses and verifies a JSON-encoded erasure@1
// tombstone and rejects foreign entity_id mismatches with E_UNAUTHORIZED_PURGE.
func ParseErasureV1BytesForEntity(raw []byte, expectedEID string, controllers map[string]bool, pubkeys map[string]string) (ErasureV1, error) {
	ts, err := ParseErasureV1Bytes(raw, controllers, pubkeys)
	if err != nil {
		return ErasureV1{}, err
	}
	if expectedEID != "" && ts.EntityID != expectedEID {
		return ErasureV1{}, fail(ErrUnauthorizedPurge, fmt.Sprintf("erasure@1 entity_id %q does not match expected %q", ts.EntityID, expectedEID))
	}
	return ts, nil
}

// VerifyIDHasValidTombstone checks whether targetID is covered by at least one
// verified tombstone (and controller-authorized when controllers are configured).
func VerifyIDHasValidTombstone(targetID string, tombstones []ErasureV1, controllers map[string]bool) error {
	return VerifyIDHasValidTombstoneForEntity(targetID, "", tombstones, controllers)
}

// VerifyIDHasValidTombstoneForEntity checks whether targetID is covered by at least one
// verified tombstone belonging to expectedEID (when non-empty) and controller-authorized
// when controllers are configured.
func VerifyIDHasValidTombstoneForEntity(targetID, expectedEID string, tombstones []ErasureV1, controllers map[string]bool) error {
	found := false
	ctrlOK := false
	for _, ts := range tombstones {
		if expectedEID != "" && ts.EntityID != expectedEID {
			continue
		}
		if slices.Contains(ts.Erases, targetID) {
			found = true
			if ts.ControllerVerified {
				ctrlOK = true
			}
		}
	}
	if !found {
		return fail(ErrUnauthorizedPurge, fmt.Sprintf("erased record %s has no valid erasure@1 tombstone", targetID))
	}
	if len(controllers) > 0 && !ctrlOK {
		return fail(ErrUnauthorizedPurge, fmt.Sprintf("erased record %s lacks controller-authorized erasure@1 tombstone", targetID))
	}
	return nil
}

// BuildErasureV1Input configures creation of a new erasure@1 tombstone.
type BuildErasureV1Input struct {
	EntityID    string
	Erases      []string
	ReasonClass string
	By          string
	At          string         // SPEC-1.0 §5.5.2 canonical timestamp field ("at")
	ErasedAt    string         // legacy input alias; emitted as "at" when At is empty
	NoteText    string         // optional free-text note stored salted via erasure-note@1
	NoteObj     map[string]any // optional structured note object
	Sig         string         // optional pre-computed SSHSIG over seal
}

// BuildErasureV1 constructs a canonical Restricted JCS erasure@1 tombstone.
func BuildErasureV1(in BuildErasureV1Input) (ErasureV1, []byte, error) {
	if !IsEID2(in.EntityID) {
		return ErasureV1{}, nil, fail(ErrInvalidRequest, "erasure@1 requires valid eid2 entity_id")
	}
	if !IsValidErasureReasonClass(in.ReasonClass) {
		return ErasureV1{}, nil, fail(ErrInvalidRequest, fmt.Sprintf("invalid reason_class %q (must be secret_leak|pii_gdpr|reattribution|policy|user_request)", in.ReasonClass))
	}
	erases := slices.Clone(in.Erases)
	slices.Sort(erases)
	erases = slices.Compact(erases)
	if len(erases) == 0 {
		return ErasureV1{}, nil, fail(ErrInvalidRequest, "erasure@1 requires at least one target id in erases")
	}
	by := strings.TrimSpace(in.By)
	if by == "" {
		by = "actor:local"
	}
	at := strings.TrimSpace(in.At)
	if at == "" {
		at = strings.TrimSpace(in.ErasedAt)
	}
	if at == "" {
		at = time.Now().UTC().Format(time.RFC3339)
	}
	if !IsRFC3339UTC(at) {
		return ErasureV1{}, nil, fail(ErrInvalidTime, "erasure@1 at must be RFC 3339 UTC")
	}

	env := map[string]any{
		"at":           at,
		"by":           by,
		"crit":         []any{},
		"entity_id":    in.EntityID,
		"erases":       toAnySlice(erases),
		"format":       ErasureV1Format,
		"reason_class": in.ReasonClass,
	}

	var noteSaltHex string
	var noteObj map[string]any
	if len(in.NoteObj) > 0 {
		noteObj = in.NoteObj
	} else if strings.TrimSpace(in.NoteText) != "" {
		cleanNote, _ := NormalizeInvisibleUnicode(strings.TrimSpace(in.NoteText))
		noteObj = map[string]any{"reason": cleanNote}
	}
	if noteObj != nil {
		salt16, err := cryptoRandBytes(16)
		if err != nil {
			return ErasureV1{}, nil, err
		}
		noteSaltHex = hex.EncodeToString(salt16)
		nJCS, err := MarshalJCS(noteObj, false)
		if err != nil {
			return ErasureV1{}, nil, err
		}
		env["note"] = "sha256:" + DomainSHA256Hex(DomainErasureNote, salt16, nJCS)
	}

	envJCS, err := MarshalJCS(env, true)
	if err != nil {
		return ErasureV1{}, nil, err
	}
	seal := "sha256:" + DomainSHA256Hex(DomainErasure, envJCS)

	outObj := make(map[string]any, len(env)+4)
	for k, v := range env {
		outObj[k] = v
	}
	outObj["seal"] = seal
	if noteObj != nil {
		outObj["note_salt"] = noteSaltHex
		outObj["note_obj"] = noteObj
	}
	if in.Sig != "" {
		outObj["sig"] = in.Sig
	}
	raw, err := MarshalJCS(outObj, false)
	if err != nil {
		return ErasureV1{}, nil, err
	}
	raw = append(raw, '\n')
	ts, err := ParseErasureV1Bytes(raw, nil, nil)
	if err != nil {
		return ErasureV1{}, nil, err
	}
	ts.RelPath = ErasureRelPath(seal)
	return ts, raw, nil
}

// PurgeEntryV4Bytes performs the authorized in-place cryptographic erasure
// transform on an entry@4 file (SPEC-1.0 §5.5.1): strips content_meta and salt,
// sets erased: true, replaces body with "[ERASED]\n", keeping E_full, seal, and
// sig byte-identical.
func PurgeEntryV4Bytes(raw []byte, expectedEID string) ([]byte, EntryV4, error) {
	rec, err := ParseEntryV4(raw, VerifyEntryV4Options{ExpectedEID: expectedEID})
	if err != nil {
		return nil, EntryV4{}, err
	}
	if rec.Erased {
		return raw, rec, nil
	}
	erased := rec
	erased.Erased = true
	erased.Salt = ""
	erased.SaltBytes = nil
	erased.ContentMeta = nil
	erased.Body = ErasedBodyPlaceholder
	erasedRaw, err := FormatEntryV4(erased)
	if err != nil {
		return nil, EntryV4{}, err
	}
	verified, err := ParseEntryV4(erasedRaw, VerifyEntryV4Options{ExpectedEID: expectedEID})
	if err != nil {
		return nil, EntryV4{}, err
	}
	verified.RelPath = rec.RelPath
	return erasedRaw, verified, nil
}

// PurgeSessionTurnV2Line performs the authorized in-place cryptographic erasure
// transform on a single session-turn@2 JSONL line (SPEC-1.0 §5.5.1): strips
// content_obj and salt, sets "erased": true, keeping env, chain_hash, and sig
// byte-identical.
func PurgeSessionTurnV2Line(line []byte) ([]byte, string, string, error) {
	val, err := ParseStrictJCS(bytes.TrimSpace(line), false)
	if err != nil {
		return nil, "", "", err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, "", "", fail(ErrSessionCorrupt, "session line must be a JSON object")
	}
	env, ok := obj["env"].(map[string]any)
	if !ok {
		return nil, "", "", fail(ErrSessionCorrupt, "session line missing env")
	}
	turnID := stringField(env, "turn_id")
	spoolRef := stringField(env, "spool_ref")
	if b, _ := obj["erased"].(bool); b {
		canon, err := MarshalJCS(obj, false)
		return canon, turnID, spoolRef, err
	}
	out := make(map[string]any, len(obj))
	for k, v := range obj {
		if k == "content_obj" || k == "salt" {
			continue
		}
		out[k] = v
	}
	out["erased"] = true
	canon, err := MarshalJCS(out, false)
	if err != nil {
		return nil, "", "", err
	}
	return canon, turnID, spoolRef, nil
}

// LoadErasures reads and verifies all erasure@1 tombstones from both
// SharedRoot/erasures/*/*.json and PrivateRoot/erasures/*/*.json.
func LoadErasures(sharedRoot, privateRoot *os.Root, controllers map[string]bool, pubkeys map[string]string) ([]ErasureV1, error) {
	return LoadErasuresForEntity(sharedRoot, privateRoot, "", controllers, pubkeys)
}

// LoadErasuresForEntity reads and verifies all erasure@1 tombstones from both
// SharedRoot/erasures/*/*.json and PrivateRoot/erasures/*/*.json, rejecting any
// foreign-entity tombstone (ts.EntityID != expectedEID) with E_UNAUTHORIZED_PURGE.
func LoadErasuresForEntity(sharedRoot, privateRoot *os.Root, expectedEID string, controllers map[string]bool, pubkeys map[string]string) ([]ErasureV1, error) {
	var out []ErasureV1
	loadFrom := func(root *os.Root) error {
		if root == nil {
			return nil
		}
		eDir, err := root.Open("erasures")
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		shards, err := eDir.ReadDir(-1)
		_ = eDir.Close()
		if err != nil {
			return err
		}
		for _, sh := range shards {
			if !sh.IsDir() || !shardName.MatchString(sh.Name()) {
				continue
			}
			files, err := readShard(root, path.Join("erasures", sh.Name()))
			if err != nil {
				return err
			}
			for _, f := range files {
				if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") || store.ClassifyEntryName(f.Name()) != store.EntryNormal {
					continue
				}
				rel := path.Join("erasures", sh.Name(), f.Name())
				raw, err := store.ReadRegularBounded(root, rel, 1<<20)
				if err != nil {
					return err
				}
				ts, err := ParseErasureV1BytesForEntity(raw, expectedEID, controllers, pubkeys)
				if err != nil {
					return err
				}
				ts.RelPath = rel
				out = append(out, ts)
			}
		}
		return nil
	}
	if err := loadFrom(sharedRoot); err != nil {
		return nil, err
	}
	if err := loadFrom(privateRoot); err != nil {
		return nil, err
	}
	return out, nil
}

// PurgeInput configures a `sula-bio purge` cryptographic erasure operation.
type PurgeInput struct {
	EntryIDs       []string                     // logical k-<hk> IDs to purge in shared plane
	TurnIDs        []string                     // sk-<tk> turn IDs or "session:<sid>#turn:<seq>" refs to purge in private plane
	ReasonClass    string                       // secret_leak | pii_gdpr | reattribution | policy | user_request
	By             string                       // actor ID or controller SSH fingerprint
	Note           string                       // optional free-text explanation (stored salted via erasure-note@1)
	At             string                       // optional RFC3339 UTC timestamp override for deterministic signing
	Sig            string                       // optional pre-computed SSHSIG over tombstone seal
	SignFunc       func(string) (string, error) // optional callback to sign tombstone seal with controller key
	SpoolDir       string                       // optional override for $SULA_BIO_DATA/spool cleanup
	HostInboxDir   string                       // optional override for @host PrivateRoot/unattributed_inbox cleanup
	SkipSpoolScrub bool                         // internal: used by reattribute to preserve host spool for newly matched entities
}

// PurgeResult summarizes a completed cryptographic erasure and cascading cleanup.
type PurgeResult struct {
	EntityID         string   `json:"entity_id"`
	PurgedEntries    []string `json:"purged_entries,omitempty"`
	PurgedTurns      []string `json:"purged_turns,omitempty"`
	SharedTombstone  string   `json:"shared_tombstone,omitempty"`
	PrivateTombstone string   `json:"private_tombstone,omitempty"`
	JournalScrubbed  int      `json:"journal_scrubbed"`
	CachesCleared    int      `json:"caches_cleared"`
	ViewsCleared     int      `json:"views_cleared"`
	CursorsCleared   int      `json:"cursors_cleared"`
	SpoolCleared     int      `json:"spool_cleared"`
	InboxCleared     int      `json:"inbox_cleared"`
	Warnings         []string `json:"warnings,omitempty"`
	GitRemediation   string   `json:"git_remediation,omitempty"`
}

// Purge executes Standard 1.0 cryptographic erasure (SPEC-1.0 §5.5):
//   - Rewrites target entry@4 file(s) and/or session-turn@2 lines in place
//   - Publishes erasure@1 tombstone(s)
//   - Performs mandatory cascading cleanup across PrivateRoot/local/, spool/, cursors/, and journal/
//   - Emits W_PURGE_IN_GIT_HISTORY if any purged shared-plane path exists in reachable Git history.
func (s *Service) Purge(ctx context.Context, h *store.Home, expected string, in PurgeInput) (PurgeResult, error) {
	if !IsValidErasureReasonClass(in.ReasonClass) {
		return PurgeResult{}, fail(ErrInvalidRequest, fmt.Sprintf("invalid reason_class %q (must be secret_leak|pii_gdpr|reattribution|policy|user_request)", in.ReasonClass))
	}
	if len(in.EntryIDs) == 0 && len(in.TurnIDs) == 0 {
		return PurgeResult{}, fail(ErrInvalidRequest, "purge requires at least one --entry or --turn target")
	}
	res := PurgeResult{EntityID: expected}
	var purgedSharedPaths []string

	err := h.Update(ctx, func(tx *store.Tx) error {
		cfg, err := CheckWriteIdentity(h, expected)
		if err != nil {
			return err
		}
		if cfg.GovernanceErr != nil && !cfg.GovernanceUnapprovedBoot {
			return cfg.GovernanceErr
		}
		if err := tx.CheckFence(); err != nil {
			return err
		}
		ctrls := cfg.ActiveControllers()
		pubkeys := mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(h.Root()))
		if len(ctrls) > 0 {
			if (strings.TrimSpace(in.Sig) == "" && in.SignFunc == nil) || !ctrls[strings.TrimSpace(in.By)] {
				return fail(ErrUnauthorizedPurge, "active controllers require controller-signed erasure@1 tombstone")
			}
		}
		eraseAt := strings.TrimSpace(in.At)
		if eraseAt == "" {
			eraseAt = s.now().Format(time.RFC3339)
		}
		buildSignedErasure := func(erases []string) (ErasureV1, []byte, error) {
			bIn := BuildErasureV1Input{
				EntityID:    cfg.EntityID,
				Erases:      erases,
				ReasonClass: in.ReasonClass,
				By:          in.By,
				At:          eraseAt,
				NoteText:    in.Note,
				Sig:         in.Sig,
			}
			ts, tsRaw, err := BuildErasureV1(bIn)
			if err != nil {
				return ErasureV1{}, nil, err
			}
			if bIn.Sig == "" && in.SignFunc != nil {
				sig, sErr := in.SignFunc(ts.Seal)
				if sErr != nil {
					return ErasureV1{}, nil, sErr
				}
				bIn.Sig = sig
				ts, tsRaw, err = BuildErasureV1(bIn)
				if err != nil {
					return ErasureV1{}, nil, err
				}
			}
			return ts, tsRaw, nil
		}

		scrubRels := make(map[string]bool)
		scrubSeals := make(map[string]bool)
		spoolRefs := make(map[string]bool)
		purgedConvIDs := make(map[string]bool)
		var sharedErasedIDs []string
		var privateErasedIDs []string

		// 0. Pre-validate ALL entry & turn targets and pre-build BOTH planes' signed
		// tombstones BEFORE mutating a single byte of truth or invalidating caches (B2).
		type turnRangeReq struct {
			sid   string
			start int
			end   int
		}
		wantTurnIDs := make(map[string]bool)
		var wantRanges []turnRangeReq
		for _, rawT := range in.TurnIDs {
			t := strings.TrimSpace(rawT)
			if strings.HasPrefix(t, "sk-") && hex64.MatchString(t[3:]) {
				wantTurnIDs[t] = true
			} else if sr, ok := ParseSessionRef(t); ok && sr.StartTurn > 0 {
				if sr.EndTurn < sr.StartTurn {
					return fail(ErrInvalidRequest, fmt.Sprintf("invalid turn range %q", rawT))
				}
				wantRanges = append(wantRanges, turnRangeReq{sid: sr.SessionID, start: sr.StartTurn, end: sr.EndTurn})
			} else {
				return fail(ErrInvalidRequest, fmt.Sprintf("invalid turn target %q (expected sk-<64hex> or session:<sid>#turn:<seq>)", rawT))
			}
		}

		type targetFile struct {
			rel       string
			erasedRaw []byte
			rec       EntryV4
			rawSeal   string
		}
		var targets []targetFile
		var sharedTS ErasureV1
		var sharedTSRaw []byte
		if len(in.EntryIDs) > 0 {
			seenEntryIDs := make(map[string]bool, len(in.EntryIDs))
			for _, rawID := range in.EntryIDs {
				id := strings.TrimSpace(rawID)
				hk, ok := strings.CutPrefix(id, "k-")
				if !ok || !hex64.MatchString(hk) {
					return fail(ErrInvalidRequest, fmt.Sprintf("invalid entry@4 id %q (expected k-<64hex>)", rawID))
				}
				if seenEntryIDs[id] {
					continue
				}
				seenEntryIDs[id] = true
				shardRel := path.Join("entries", hk[:2])
				files, rErr := readShard(h.Root(), shardRel)
				if rErr != nil {
					return fail(ErrInvalidRequest, fmt.Sprintf("entry %s not found", id))
				}
				prefix := "k-" + hk + "."
				matched := 0
				for _, f := range files {
					if f.IsDir() || !strings.HasPrefix(f.Name(), prefix) || !strings.HasSuffix(f.Name(), ".md") {
						continue
					}
					rel := path.Join(shardRel, f.Name())
					raw, err := store.ReadRegularBounded(h.Root(), rel, maxEntryBytes)
					if err != nil {
						return err
					}
					orig, err := ParseEntryV4(raw, VerifyEntryV4Options{ExpectedEID: cfg.EntityID})
					if err != nil {
						return err
					}
					// B2 S0: Verify parsed entry identity AND exact canonical EntryRelPathV4
					// match the requested target ID before accepting it for purge!
					if orig.ID != id || orig.HK != hk || rel != EntryRelPathV4(orig.HK, orig.ContentHex) {
						return fail(ErrCorruptEntry, fmt.Sprintf("entry file %s identity mismatch (parsed id=%s expected=%s canonical=%s)", rel, orig.ID, id, EntryRelPathV4(orig.HK, orig.ContentHex)))
					}
					erasedRaw, erasedRec, err := PurgeEntryV4Bytes(raw, cfg.EntityID)
					if err != nil {
						return err
					}
					if erasedRec.ID != id || erasedRec.HK != hk || !erasedRec.Erased {
						return fail(ErrCorruptEntry, fmt.Sprintf("purged entry %s failed post-rewrite identity check", rel))
					}
					origRawSeal := store.ComputeRawSeal(raw)
					targets = append(targets, targetFile{rel: rel, erasedRaw: erasedRaw, rec: erasedRec, rawSeal: origRawSeal})
					scrubRels[rel] = true
					scrubSeals[orig.Seal] = true
					scrubSeals[origRawSeal] = true
					matched++
				}
				if matched == 0 {
					return fail(ErrInvalidRequest, fmt.Sprintf("entry %s not found on disk", id))
				}
				sharedErasedIDs = append(sharedErasedIDs, id)
			}
			slices.Sort(sharedErasedIDs)
			sharedErasedIDs = slices.Compact(sharedErasedIDs)
			var err error
			sharedTS, sharedTSRaw, err = buildSignedErasure(sharedErasedIDs)
			if err != nil {
				return err
			}
			if len(ctrls) > 0 {
				if _, vErr := ParseErasureV1BytesForEntity(sharedTSRaw, cfg.EntityID, ctrls, pubkeys); vErr != nil {
					return vErr
				}
			}
		}

		type rewrittenSession struct {
			sid     string
			relPath string
			data    []byte
			turnIDs []string
		}
		var sessionUpdates []rewrittenSession
		var privTS ErasureV1
		var privTSRaw []byte
		// B2 Regression B: ALWAYS load existing shared & private tombstones strictly
		// (even when len(ctrls) == 0!) and fail closed on any tombstone read/verify error.
		existingTombstones, tsLoadErr := LoadErasuresForEntity(h.Root(), h.PrivateRoot(), cfg.EntityID, ctrls, pubkeys)
		if tsLoadErr != nil {
			return fmt.Errorf("load existing erasure tombstones: %w", tsLoadErr)
		}
		if len(in.TurnIDs) > 0 {
			sessRoot := h.SessionsRoot()
			sessFiles, err := scanSessionFilesMeta(sessRoot)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			verifyOpts := VerifySessionV2Options{
				Controllers: ctrls,
				PubKeys:     pubkeys,
				Tombstones:  existingTombstones,
			}
			matchedTurnIDs := make(map[string]bool, len(wantTurnIDs))
			matchedRangeIdx := make([]bool, len(wantRanges))
			for _, sf := range sessFiles {
				raw, err := store.ReadRegularBounded(sessRoot, sf.RelPath, MaxSessionFileBytes+1)
				if err != nil {
					return err
				}
				// Pre-check if this session file is even targeted by range or turn_id.
				needParse := len(wantTurnIDs) > 0
				for _, wr := range wantRanges {
					if wr.sid == sf.SessionID {
						needParse = true
						break
					}
				}
				if !needParse {
					continue
				}
				// B2 S0: Validate original session file with full ParseSessionFileWithOptions
				// (entity_id, session_id, chain hash, turn_seq, turn_id) BEFORE purging!
				parsed, pErr := ParseSessionFileWithOptions(raw, cfg.EntityID, sf.SessionID, verifyOpts)
				if pErr != nil {
					return fmt.Errorf("session %s failed pre-purge verification: %w", sf.RelPath, pErr)
				}
				// Check range bounds against actual TurnCount (prevents OOM on huge ranges, B2).
				wantSeqSet := map[int]bool{}
				for ri, wr := range wantRanges {
					if wr.sid != sf.SessionID {
						continue
					}
					if wr.start < 1 || wr.end > len(parsed.Turns) {
						return fail(ErrInvalidRequest, fmt.Sprintf("session ref session:%s#turn:%d-%d exceeds actual turn count %d", wr.sid, wr.start, wr.end, len(parsed.Turns)))
					}
					for seq := wr.start; seq <= wr.end; seq++ {
						wantSeqSet[seq] = true
					}
					matchedRangeIdx[ri] = true
				}
				var outBuf bytes.Buffer
				var sidTurnIDs []string
				changed := false
				sc := bufio.NewScanner(bytes.NewReader(raw))
				sc.Buffer(make([]byte, 64*1024), MaxSessionLineBytes+4096)
				lineIdx := 0
				for sc.Scan() {
					line := bytes.TrimSpace(sc.Bytes())
					if len(line) == 0 {
						continue
					}
					if lineIdx >= len(parsed.Turns) {
						return fail(ErrCorruptEntry, fmt.Sprintf("session %s line count diverged from verified parse", sf.RelPath))
					}
					pt := parsed.Turns[lineIdx]
					lineIdx++
					hitID := wantTurnIDs[pt.TurnID]
					hitRef := wantSeqSet[pt.TurnSeq]
					if hitID || hitRef {
						erasedLine, tid, sref, err := PurgeSessionTurnV2Line(line)
						if err != nil {
							return err
						}
						if tid != pt.TurnID {
							return fail(ErrCorruptEntry, fmt.Sprintf("purged turn %s identity mismatch (got %s want %s)", sf.RelPath, tid, pt.TurnID))
						}
						outBuf.Write(erasedLine)
						outBuf.WriteByte('\n')
						changed = true
						if hitID {
							matchedTurnIDs[pt.TurnID] = true
						}
						if tid != "" {
							privateErasedIDs = append(privateErasedIDs, tid)
							sidTurnIDs = append(sidTurnIDs, tid)
							spoolRefs[tid] = true
						}
						if sref != "" {
							spoolRefs[sref] = true
						}
						if pt.ConversationID != "" {
							purgedConvIDs[pt.ConversationID] = true
						}
						if sf.SessionID != "" {
							purgedConvIDs[sf.SessionID] = true
						}
					} else {
						outBuf.Write(line)
						outBuf.WriteByte('\n')
					}
				}
				if err := sc.Err(); err != nil {
					return err
				}
				if changed {
					slices.Sort(sidTurnIDs)
					sidTurnIDs = slices.Compact(sidTurnIDs)
					sessionUpdates = append(sessionUpdates, rewrittenSession{sid: sf.SessionID, relPath: sf.RelPath, data: outBuf.Bytes(), turnIDs: sidTurnIDs})
				}
			}
			// Every single requested turn ID and session range MUST exist before ANY plane mutates (B2)!
			for tid := range wantTurnIDs {
				if !matchedTurnIDs[tid] {
					return fail(ErrInvalidRequest, fmt.Sprintf("session turn %s not found on disk", tid))
				}
			}
			for ri, wr := range wantRanges {
				if !matchedRangeIdx[ri] {
					return fail(ErrInvalidRequest, fmt.Sprintf("session ref session:%s#turn:%d not found on disk", wr.sid, wr.start))
				}
			}
			if len(privateErasedIDs) == 0 {
				return fail(ErrInvalidRequest, "no matching session turns found to purge")
			}
			slices.Sort(privateErasedIDs)
			privateErasedIDs = slices.Compact(privateErasedIDs)

			privTS, privTSRaw, err = buildSignedErasure(privateErasedIDs)
			if err != nil {
				return err
			}
			verifiedPrivTS := privTS
			if len(ctrls) > 0 {
				// B2 Regression A: Retain the strictly verified tombstone (ControllerVerified=true)
				// and preserve its RelPath so post-rewrite ParseSessionFileWithOptions succeeds!
				vts, vErr := ParseErasureV1BytesForEntity(privTSRaw, cfg.EntityID, ctrls, pubkeys)
				if vErr != nil {
					return vErr
				}
				vts.RelPath = privTS.RelPath
				verifiedPrivTS = vts
			}
			// Pre-verify every rewritten session file parses cleanly with ALL existing + new tombstones BEFORE writing!
			postVerifyOpts := verifyOpts
			postVerifyOpts.Tombstones = append(slices.Clone(verifyOpts.Tombstones), verifiedPrivTS)
			for _, su := range sessionUpdates {
				if _, vErr := ParseSessionFileWithOptions(su.data, cfg.EntityID, su.sid, postVerifyOpts); vErr != nil {
					return fmt.Errorf("pre-verified rewritten session %s failed validation: %w", su.relPath, vErr)
				}
			}
		}

		// B2 S0-B Path 3: Resolve ALL cleanup directories (SpoolDir + explicit & default
		// discovered HostInboxDirs) to canonical absolute paths and validate via Lstat
		// (rejecting symlinks and propagating non-NotExist discovery errors) BEFORE mutating truth!
		resolvedSpoolDir, resolvedInboxDir, resolvedInboxDirs, dirErr := resolvePurgeCleanupDirs(h, in)
		if dirErr != nil {
			return dirErr
		}

		// B2 S0-A Path 1 + Phase 9 S0-A / B2 S1: Read BOTH PrivateRoot AND legacy CachePath
		// purge markers independently. Refuse to mask a conflicting/corrupt/empty/missing-eid
		// marker on either plane; require exact target-set equality with BOTH markers and with
		// the incoming request (preventing A -> A+B dual-marker deadlocks); forbid SkipSpoolScrub
		// downgrade whenever only legacy v0/v1 marker(s) exist or any v2 marker required scrub.
		type validatedMarker struct {
			state *purgeInProgressState
			eIDs  []string
			tIDs  []string
		}
		var existingMarkers []validatedMarker
		privM, privPresent, privErr, cacheM, cachePresent, cacheErr := readPurgeMarkersBothPlanes(h)
		if privErr != nil {
			return fail(ErrPurgeIncomplete, "corrupt or unreadable PrivateRoot purge_in_progress marker: "+privErr.Error())
		}
		if cacheErr != nil {
			return fail(ErrPurgeIncomplete, "corrupt or unreadable CachePath purge_in_progress marker: "+cacheErr.Error())
		}
		var privEIDs, privTIDs, cacheEIDs, cacheTIDs []string
		if privPresent {
			var vErr error
			privEIDs, privTIDs, vErr = validatePurgeMarkerForRetry(privM, cfg.EntityID, "PrivateRoot")
			if vErr != nil {
				return vErr
			}
			existingMarkers = append(existingMarkers, validatedMarker{state: privM, eIDs: privEIDs, tIDs: privTIDs})
		}
		if cachePresent {
			var vErr error
			cacheEIDs, cacheTIDs, vErr = validatePurgeMarkerForRetry(cacheM, cfg.EntityID, "CachePath")
			if vErr != nil {
				return vErr
			}
			existingMarkers = append(existingMarkers, validatedMarker{state: cacheM, eIDs: cacheEIDs, tIDs: cacheTIDs})
		}
		if privPresent && cachePresent {
			if !slices.Equal(privEIDs, cacheEIDs) || !slices.Equal(privTIDs, cacheTIDs) {
				return fail(ErrPurgeIncomplete, "conflicting targets across PrivateRoot and CachePath purge_in_progress markers; preserving both markers")
			}
			if privM.Version == purgeMarkerVersion && cacheM.Version == purgeMarkerVersion {
				if privM.SkipSpoolScrub != cacheM.SkipSpoolScrub ||
					filepath.Clean(privM.SpoolDir) != filepath.Clean(cacheM.SpoolDir) ||
					filepath.Clean(privM.HostInboxDir) != filepath.Clean(cacheM.HostInboxDir) ||
					!slices.Equal(cleanSortedStrings(privM.HostInboxDirs), cleanSortedStrings(cacheM.HostInboxDirs)) {
					return fail(ErrPurgeIncomplete, "conflicting cleanup obligations across PrivateRoot and CachePath purge_in_progress markers; preserving both markers")
				}
			}
		}
		reqEIDs := cleanSortedStrings(sharedErasedIDs)
		reqTIDs := cleanSortedStrings(privateErasedIDs)
		if len(existingMarkers) > 0 {
			for _, vm := range existingMarkers {
				if !slices.Equal(vm.eIDs, reqEIDs) || !slices.Equal(vm.tIDs, reqTIDs) {
					return fail(ErrPurgeIncomplete, "unfinished purge already in progress for different target set; retry with the exact pending targets before starting another purge")
				}
			}
			if in.SkipSpoolScrub {
				hasV2AllowSkip := false
				for _, vm := range existingMarkers {
					em := vm.state
					if em.Version == purgeMarkerVersion && !em.SkipSpoolScrub {
						return fail(ErrPurgeIncomplete, "unfinished purge required spool/inbox cleanup; retry without --skip-spool-scrub")
					}
					if em.Version == purgeMarkerVersion && em.SkipSpoolScrub {
						hasV2AllowSkip = true
					}
				}
				if !hasV2AllowSkip {
					return fail(ErrPurgeIncomplete, "unfinished legacy purge marker cannot be completed with --skip-spool-scrub; retry normal purge first")
				}
			}
			for _, vm := range existingMarkers {
				em := vm.state
				if em.Version == purgeMarkerVersion && !em.SkipSpoolScrub {
					if em.SpoolDir != "" {
						if !filepath.IsAbs(em.SpoolDir) {
							return fail(ErrPurgeIncomplete, fmt.Sprintf("unfinished purge marker has non-absolute spool_dir %q", em.SpoolDir))
						}
						if resolvedSpoolDir != filepath.Clean(em.SpoolDir) {
							return fail(ErrPurgeIncomplete, fmt.Sprintf("unfinished purge requires absolute spool_dir %q (got %q)", em.SpoolDir, resolvedSpoolDir))
						}
					}
					if em.HostInboxDir != "" {
						if !filepath.IsAbs(em.HostInboxDir) {
							return fail(ErrPurgeIncomplete, fmt.Sprintf("unfinished purge marker has non-absolute host_inbox_dir %q", em.HostInboxDir))
						}
						if resolvedInboxDir != filepath.Clean(em.HostInboxDir) {
							return fail(ErrPurgeIncomplete, fmt.Sprintf("unfinished purge requires absolute host_inbox_dir %q (got %q)", em.HostInboxDir, resolvedInboxDir))
						}
					}
					for _, reqInbox := range em.HostInboxDirs {
						if !filepath.IsAbs(reqInbox) {
							return fail(ErrPurgeIncomplete, fmt.Sprintf("unfinished purge marker has non-absolute host_inbox_dirs entry %q", reqInbox))
						}
						if !slices.Contains(resolvedInboxDirs, filepath.Clean(reqInbox)) {
							return fail(ErrPurgeIncomplete, fmt.Sprintf("unfinished purge requires absolute inbox directory %q (current environment resolved %v)", reqInbox, resolvedInboxDirs))
						}
					}
				}
			}
		}

		// Merge entry/raw seals, rel paths, spool refs, and conv IDs (including any carried over
		// from an interrupted prior attempt whose original file was already rewritten on disk!).
		for _, id := range sharedErasedIDs {
			spoolRefs[id] = true
		}
		var markerEntryRels, markerEntrySeals, markerEntryRawSeals []string
		for _, tf := range targets {
			markerEntryRels = append(markerEntryRels, tf.rel)
			if tf.rec.Seal != "" {
				markerEntrySeals = append(markerEntrySeals, tf.rec.Seal)
			}
			if tf.rawSeal != "" {
				markerEntryRawSeals = append(markerEntryRawSeals, tf.rawSeal)
			}
		}
		for _, vm := range existingMarkers {
			em := vm.state
			for _, r := range em.EntryRelPaths {
				if r != "" {
					scrubRels[r] = true
					markerEntryRels = append(markerEntryRels, r)
				}
			}
			for _, s := range em.EntrySeals {
				if s != "" {
					scrubSeals[s] = true
					markerEntrySeals = append(markerEntrySeals, s)
				}
			}
			for _, rs := range em.EntryRawSeals {
				if rs != "" {
					scrubSeals[rs] = true
					markerEntryRawSeals = append(markerEntryRawSeals, rs)
				}
			}
			for _, sr := range em.SpoolRefs {
				if sr != "" {
					spoolRefs[sr] = true
				}
			}
			for _, cid := range em.ConvIDs {
				if cid != "" {
					purgedConvIDs[cid] = true
				}
			}
		}
		slices.Sort(markerEntryRels)
		markerEntryRels = slices.Compact(markerEntryRels)
		slices.Sort(markerEntrySeals)
		markerEntrySeals = slices.Compact(markerEntrySeals)
		slices.Sort(markerEntryRawSeals)
		markerEntryRawSeals = slices.Compact(markerEntryRawSeals)

		markerSpoolRefs := make([]string, 0, len(spoolRefs))
		for sr := range spoolRefs {
			if sr != "" {
				markerSpoolRefs = append(markerSpoolRefs, sr)
			}
		}
		slices.Sort(markerSpoolRefs)
		markerConvIDs := make([]string, 0, len(purgedConvIDs))
		for cid := range purgedConvIDs {
			if cid != "" {
				markerConvIDs = append(markerConvIDs, cid)
			}
		}
		slices.Sort(markerConvIDs)

		// S1-1: Linear per-SID marker structure — store ONLY the TurnIDs belonging to each SID!
		var markerSessions []purgeInProgressSession
		for _, su := range sessionUpdates {
			markerSessions = append(markerSessions, purgeInProgressSession{
				SessionID: su.sid,
				RelPath:   su.relPath,
				TurnIDs:   slices.Clone(su.turnIDs),
			})
		}
		markerState := purgeInProgressState{
			Version:         purgeMarkerVersion,
			EntityID:        cfg.EntityID,
			Started:         eraseAt,
			EntryIDs:        slices.Clone(sharedErasedIDs),
			EntryRelPaths:   markerEntryRels,
			EntrySeals:      markerEntrySeals,
			EntryRawSeals:   markerEntryRawSeals,
			SessionTurns:    markerSessions,
			TurnIDs:         slices.Clone(privateErasedIDs),
			SpoolRefs:       markerSpoolRefs,
			ConvIDs:         markerConvIDs,
			SharedTombstone: sharedTS.RelPath,
			PrivTombstone:   privTS.RelPath,
			SpoolDir:        resolvedSpoolDir,
			SkipSpoolScrub:  in.SkipSpoolScrub,
			HostInboxDir:    resolvedInboxDir,
			HostInboxDirs:   slices.Clone(resolvedInboxDirs),
		}
		inProgPayload, mErr := json.Marshal(markerState)
		if mErr != nil {
			return fmt.Errorf("marshal purge_in_progress marker: %w", mErr)
		}
		// S1-1: Enforce identical 4 MiB write/read marker budget BEFORE mutating ANY truth!
		if len(inProgPayload) > maxPurgeMarkerBytes {
			return fail(ErrBudget, fmt.Sprintf("purge_in_progress marker size %d exceeds %d-byte limit; split purge into smaller batches", len(inProgPayload), maxPurgeMarkerBytes))
		}
		// Persist marker durably in PrivateRoot with tx fence + SyncFile + SyncDir (NOT discardable cache!).
		if err := tx.WritePrivatePlane(purgeInProgressFileName, inProgPayload, "purge-in-progress", false); err != nil {
			return fmt.Errorf("record durable purge_in_progress marker: %w", err)
		}

		// Pre-invalidate derived caches BEFORE the first truth write so a partial failure
		// can never leave a stale cache serving erased plaintext (B2).
		preCleared, preErr := invalidateDerivedCachesBeforePurge(h, tx)
		res.CachesCleared += preCleared
		if preErr != nil {
			return fmt.Errorf("pre-invalidate derived caches: %w", preErr)
		}

		// 1. Execute validated shared-plane entry@4 purge.
		if len(targets) > 0 {
			tsShard := path.Dir(sharedTS.RelPath)
			if err := tx.EnsureDir("erasures"); err != nil {
				return err
			}
			if err := tx.EnsureDir(tsShard); err != nil {
				return err
			}
			if err := tx.PublishNew(sharedTS.RelPath, sharedTSRaw, "purge-tombstone"); err != nil && !errors.Is(err, store.ErrAlreadyExists) {
				return err
			}
			res.SharedTombstone = sharedTS.RelPath

			for _, tf := range targets {
				if err := tx.ReplaceSharedNoJournal(tf.rel, tf.erasedRaw, "purge"); err != nil {
					return fmt.Errorf("partial purge after shared tombstone %s (%d/%d entries overwritten): %w", sharedTS.RelPath, len(purgedSharedPaths), len(targets), err)
				}
				purgedSharedPaths = append(purgedSharedPaths, tf.rel)
			}
			res.PurgedEntries = sharedErasedIDs
		}

		// 2. Execute validated private-plane session-turn@2 purge.
		if len(sessionUpdates) > 0 {
			if err := tx.WritePrivatePlane(privTS.RelPath, privTSRaw, "purge-private-tombstone", true); err != nil && !errors.Is(err, store.ErrAlreadyExists) {
				return fmt.Errorf("private tombstone write failed (shared purged=%d): %w", len(purgedSharedPaths), err)
			}
			for i, su := range sessionUpdates {
				if err := tx.WritePrivatePlane(su.relPath, su.data, "purge-session", false); err != nil {
					return fmt.Errorf("private session rewrite failed at %d/%d (shared purged=%d): %w", i, len(sessionUpdates), len(purgedSharedPaths), err)
				}
			}
			res.PrivateTombstone = privTS.RelPath
			res.PurgedTurns = privateErasedIDs
		}

		// 3. Mandatory cascading cleanup (SPEC-1.0 §5.5.4):
		// (a) Scrub matching raw_b64 payloads in PrivateRoot/journal/.
		if pr := h.PrivateRoot(); pr != nil {
			pc := h.PrivateCaps()
			n, err := store.ScrubJournalPayloads(pr, &pc, scrubRels, scrubSeals)
			if err != nil {
				return err
			}
			res.JournalScrubbed = n
		}

		// (b) Wipe allowlisted derived caches under PrivateRoot/local/ (and external CachePath)
		// strictly via tx-fenced verified filenames (B2).
		nCleared, cErr := clearDerivedCachesDirWithTx(tx, filepath.Join(h.PrivatePath(), "local"))
		res.CachesCleared += nCleared
		if cErr != nil {
			return fmt.Errorf("clear derived caches: %w", cErr)
		}
		if cp := h.CachePath(); cp != "" && cp != filepath.Join(h.PrivatePath(), "local") {
			nCleared2, cErr2 := clearDerivedCachesDirWithTx(tx, cp)
			res.CachesCleared += nCleared2
			if cErr2 != nil {
				return fmt.Errorf("clear legacy derived caches: %w", cErr2)
			}
		}

		// (b2) Delete gitignored derived Markdown views under .sula-bio/views/*.md via h.Root().
		vCleared, vErr := clearViewsDir(h.Root())
		res.ViewsCleared = vCleared
		if vErr != nil {
			return fmt.Errorf("clear derived views: %w", vErr)
		}

		// (c) Clear HeaderSHA in PrivateRoot/cursors/.
		cCleared, curErr := scrubCursorsDir(filepath.Join(h.PrivatePath(), "cursors"))
		res.CursorsCleared = cCleared
		if curErr != nil {
			return fmt.Errorf("scrub private cursors: %w", curErr)
		}

		// (d) Wipe matching raw records in $SULA_BIO_DATA/spool/, spool/cursors/, and @host unattributed_inbox/.
		// B2 S0: Propagate ALL walk/read/scanner/remove/replace errors so Purge NEVER clears the
		// recovery marker or reports success while matching spool plaintext remains on disk!
		if !in.SkipSpoolScrub {
			if resolvedSpoolDir != "" {
				scCleared, scErr := scrubSpoolCursorsDir(filepath.Join(resolvedSpoolDir, "cursors"), purgedConvIDs, spoolRefs)
				res.CursorsCleared += scCleared
				if scErr != nil {
					return fmt.Errorf("scrub spool cursors: %w", scErr)
				}
				spCleared, spErr := scrubSpoolDir(resolvedSpoolDir, cfg.EntityID, spoolRefs)
				res.SpoolCleared = spCleared
				if spErr != nil {
					return fmt.Errorf("scrub spool dir: %w", spErr)
				}
			}
			inbCleared, inbErr := scrubUnattributedInboxes(resolvedInboxDirs, spoolRefs)
			res.InboxCleared = inbCleared
			if inbErr != nil {
				return fmt.Errorf("scrub unattributed inboxes: %w", inbErr)
			}
		}

		// B2 S0-B: Independently re-verify full cascade completion (truth files + tombstones +
		// journal + private cursor HeaderSHA + spool/spool_cursors/inbox) BEFORE clearing markers!
		if vErr := verifyPurgeInProgressCompleted(h, cfg, &markerState); vErr != nil {
			return vErr
		}
		// B2 S0-A Path 1: Remove legacy CachePath marker FIRST (aborting and keeping PrivateRoot
		// v2 marker intact if CachePath removal fails!), then remove PrivateRoot v2 marker LAST!
		if h.CachePath() != "" && filepath.Clean(h.CachePath()) != filepath.Clean(h.PrivatePath()) {
			if testHookBeforeRemoveCacheMarker != nil {
				if hErr := testHookBeforeRemoveCacheMarker(); hErr != nil {
					return fmt.Errorf("clear legacy cached purge_in_progress marker: %w", hErr)
				}
			}
			if err := tx.RemoveCacheFile(purgeInProgressFileName); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("clear legacy cached purge_in_progress marker: %w", err)
			}
		}
		if err := tx.RemovePrivatePlane(purgeInProgressFileName); err != nil {
			return fmt.Errorf("clear durable purge_in_progress marker: %w", err)
		}

		return nil
	})
	if err != nil {
		return res, err
	}

	// P2.1: Drop any cached in-memory recall-v1 index for h and rebuild recall-v1/
	// cleanly after Purge commits so live servers immediately observe zero purged residue.
	InvalidateRecallIndexCache(h)
	if cfgPost, cErr := OpenConfig(h); cErr == nil {
		_, _ = s.BuildRecallIndex(ctx, h, cfgPost)
	}

	// 4. Git history check (SPEC-1.0 §5.5.5) — warn only, NEVER rewrite Git history.
	if len(purgedSharedPaths) > 0 {
		gs := h.GitState()
		if gs.IsGit && gs.RepoRoot != "" {
			if checkPathsInGitHistory(ctx, gs.RepoRoot, h.Path(), purgedSharedPaths) {
				res.Warnings = append(res.Warnings, WarnPurgeInGitHistory)
				res.GitRemediation = "Purged record(s) still appear in reachable Git commit history. To purge history manually, run: git filter-repo --invert-paths --path <relpath>"
			}
		}
	}

	return res, nil
}

// testHookBeforeRemoveCacheMarker is a package-internal test seam (nil in production)
// for deterministically verifying that a legacy CachePath marker removal failure aborts
// Purge while keeping the durable PrivateRoot v2 marker intact across all OSes.
var testHookBeforeRemoveCacheMarker func() error

const (
	purgeInProgressFileName = "purge_in_progress.json"
	ErrPurgeIncomplete      = "E_PURGE_INCOMPLETE"
	purgeMarkerVersion      = 2
	maxPurgeMarkerBytes     = 4 << 20
)

type purgeInProgressSession struct {
	SessionID string   `json:"session_id"`
	RelPath   string   `json:"rel_path"`
	TurnIDs   []string `json:"turn_ids"`
}

type purgeInProgressState struct {
	Version         int                      `json:"version"`
	EntityID        string                   `json:"entity_id"`
	Started         string                   `json:"started"`
	EntryIDs        []string                 `json:"entries,omitempty"`
	EntryRelPaths   []string                 `json:"entry_rels,omitempty"`
	EntrySeals      []string                 `json:"entry_seals,omitempty"`
	EntryRawSeals   []string                 `json:"entry_raw_seals,omitempty"`
	SessionTurns    []purgeInProgressSession `json:"session_turns,omitempty"`
	TurnIDs         []string                 `json:"turns,omitempty"`
	SpoolRefs       []string                 `json:"spool_refs,omitempty"`
	ConvIDs         []string                 `json:"conv_ids,omitempty"`
	SharedTombstone string                   `json:"shared_tombstone,omitempty"`
	PrivTombstone   string                   `json:"private_tombstone,omitempty"`
	SpoolDir        string                   `json:"spool_dir,omitempty"`
	SkipSpoolScrub  bool                     `json:"skip_spool_scrub,omitempty"`
	HostInboxDir    string                   `json:"host_inbox_dir,omitempty"`
	HostInboxDirs   []string                 `json:"host_inbox_dirs,omitempty"`
}

func cleanSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if ts := strings.TrimSpace(s); ts != "" {
			out = append(out, filepath.Clean(ts))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// checkSafeCleanupDir verifies that dir (if it exists) is a real directory and NOT a
// symlink or special file, returning E_FS_UNSAFE on symlinks/non-dirs and propagating
// all non-ErrNotExist Lstat errors (B2 S0-B Path 3).
func checkSafeCleanupDir(dir string) (exists bool, err error) {
	if dir == "" {
		return false, nil
	}
	st, lErr := os.Lstat(dir)
	if lErr != nil {
		if errors.Is(lErr, os.ErrNotExist) {
			return false, nil
		}
		return false, lErr
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return false, fail(ErrFSUnsafe, fmt.Sprintf("cleanup directory %q is a symbolic link", dir))
	}
	if !st.IsDir() {
		return false, fail(ErrFSUnsafe, fmt.Sprintf("cleanup path %q is not a directory", dir))
	}
	return true, nil
}

// resolvePurgeCleanupDirs resolves SpoolDir and ALL explicit/default discovered
// unattributed inbox directories to canonical absolute paths and validates each
// existing root via Lstat before any truth mutation (B2 S0-B).
func resolvePurgeCleanupDirs(h *store.Home, in PurgeInput) (spoolDir, explicitInbox string, inboxDirs []string, err error) {
	if in.SkipSpoolScrub {
		return "", "", nil, nil
	}
	var homeHint, cfgHint, dataHint, ceilingHint string
	if h != nil {
		homeHint = strings.TrimSpace(h.UserHome())
		cfgHint = strings.TrimSpace(h.HostConfigDir())
		dataHint = strings.TrimSpace(h.HostDataDir())
		ceilingHint = strings.TrimSpace(h.CeilingDir())
	}
	uh := homeHint
	if uh == "" {
		var uhErr error
		uh, uhErr = os.UserHomeDir()
		if uhErr != nil {
			return "", "", nil, fmt.Errorf("resolve user home dir for inbox discovery: %w", uhErr)
		}
		uh = strings.TrimSpace(uh)
	}
	if uh == "" {
		return "", "", nil, fail(ErrFSUnsafe, "empty user home dir for inbox discovery")
	}
	absHome, aErr := filepath.Abs(uh)
	if aErr != nil {
		return "", "", nil, fmt.Errorf("resolve absolute home dir %q: %w", uh, aErr)
	}
	absHome = filepath.Clean(absHome)

	cfgDir := cfgHint
	if cfgDir == "" {
		if homeHint == "" {
			cfgDir = store.DefaultConfigDir("")
		} else if env := strings.TrimSpace(os.Getenv("SULA_BIO_CONFIG")); env != "" {
			cfgDir = env
		} else {
			cfgDir = store.DefaultConfigDir(absHome)
		}
	}
	if cfgDir != "" {
		absCfg, cErr := filepath.Abs(cfgDir)
		if cErr != nil {
			return "", "", nil, fmt.Errorf("resolve absolute config dir %q: %w", cfgDir, cErr)
		}
		cfgDir = filepath.Clean(absCfg)
		if _, cErr := checkSafeCleanupDir(cfgDir); cErr != nil {
			return "", "", nil, cErr
		}
	}

	dataDir := dataHint
	if dataDir == "" {
		if homeHint == "" {
			dataDir = store.DefaultDataDir("")
		} else if env := strings.TrimSpace(os.Getenv("SULA_BIO_DATA")); env != "" {
			dataDir = env
		} else {
			dataDir = store.DefaultDataDir(absHome)
		}
	}
	if dataDir != "" {
		absData, dErr := filepath.Abs(dataDir)
		if dErr != nil {
			return "", "", nil, fmt.Errorf("resolve absolute data dir %q: %w", dataDir, dErr)
		}
		dataDir = filepath.Clean(absData)
		if _, dErr := checkSafeCleanupDir(dataDir); dErr != nil {
			return "", "", nil, dErr
		}
	}

	rawSpool := strings.TrimSpace(in.SpoolDir)
	if rawSpool == "" && dataDir != "" {
		rawSpool = filepath.Join(dataDir, "spool")
	}
	if rawSpool != "" {
		absSpool, aErr := filepath.Abs(rawSpool)
		if aErr != nil {
			return "", "", nil, fmt.Errorf("resolve absolute spool_dir %q: %w", rawSpool, aErr)
		}
		spoolDir = filepath.Clean(absSpool)
		if _, cErr := checkSafeCleanupDir(spoolDir); cErr != nil {
			return "", "", nil, cErr
		}
		if _, cErr := checkSafeCleanupDir(filepath.Join(spoolDir, "cursors")); cErr != nil {
			return "", "", nil, cErr
		}
	}
	addInbox := func(raw string) error {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil
		}
		absDir, aErr := filepath.Abs(raw)
		if aErr != nil {
			return fmt.Errorf("resolve absolute inbox dir %q: %w", raw, aErr)
		}
		absDir = filepath.Clean(absDir)
		if _, cErr := checkSafeCleanupDir(absDir); cErr != nil {
			return cErr
		}
		if !slices.Contains(inboxDirs, absDir) {
			inboxDirs = append(inboxDirs, absDir)
		}
		return nil
	}
	if rawExplicit := strings.TrimSpace(in.HostInboxDir); rawExplicit != "" {
		absExp, aErr := filepath.Abs(rawExplicit)
		if aErr != nil {
			return "", "", nil, fmt.Errorf("resolve absolute host_inbox_dir %q: %w", rawExplicit, aErr)
		}
		explicitInbox = filepath.Clean(absExp)
		if err := addInbox(explicitInbox); err != nil {
			return "", "", nil, err
		}
	}
	if h != nil && h.PrivatePath() != "" {
		if _, cErr := checkSafeCleanupDir(h.PrivatePath()); cErr != nil {
			return "", "", nil, cErr
		}
		if err := addInbox(filepath.Join(h.PrivatePath(), "unattributed_inbox")); err != nil {
			return "", "", nil, err
		}
	}
	hostLedger := filepath.Join(absHome, ".sula-bio")
	hostExists, hErr := checkSafeCleanupDir(hostLedger)
	if hErr != nil {
		return "", "", nil, hErr
	}
	if hostExists {
		// Phase 10 S0-B: Open hostLedger pinned and verify FORMAT + canonical bio.json +
		// cryptographic eid2 genesis derivation via LoadEntityConfig, then resolve host
		// PrivateRoot with ResolvePrivateRootStrictForPurge (single-handle placement.json
		// read+match AND strict Git .git/commondir fail-closed resolution).
		hostRoot, oErr := store.OpenDirPinned(hostLedger)
		if oErr != nil {
			return "", "", nil, fmt.Errorf("open host ledger pinned for inbox discovery: %w", oErr)
		}
		hostCfg, cfgErr := LoadEntityConfig(hostRoot)
		_ = hostRoot.Close()
		if cfgErr != nil {
			return "", "", nil, fmt.Errorf("verify host ledger identity for inbox discovery: %w", cfgErr)
		}
		hostEID := hostCfg.EntityID
		res, rErr := store.ResolvePrivateRootStrictForPurge(store.PrivateRootOptions{
			EntityRoot:    absHome,
			LedgerDir:     hostLedger,
			EntityID:      hostEID,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			UserHome:      absHome,
			CeilingDir:    ceilingHint,
		})
		if rErr != nil {
			return "", "", nil, fmt.Errorf("resolve host private root for inbox discovery: %w", rErr)
		}
		if strings.TrimSpace(res.Path) == "" {
			return "", "", nil, fail(ErrFSUnsafe, "resolved empty host private root path for inbox discovery")
		}
		absPriv, pErr := filepath.Abs(res.Path)
		if pErr != nil {
			return "", "", nil, fmt.Errorf("resolve absolute host private root %q: %w", res.Path, pErr)
		}
		absPriv = filepath.Clean(absPriv)
		if res.Mode == store.PrivateModeExternal && dataDir != "" {
			extParent := filepath.Join(dataDir, "e")
			if absPriv == filepath.Join(extParent, hostEID) {
				if _, cErr := checkSafeCleanupDir(extParent); cErr != nil {
					return "", "", nil, cErr
				}
			}
		} else if res.Mode == store.PrivateModeGitCommon && res.GitCommonDir != "" {
			sbDir := filepath.Join(res.GitCommonDir, "sula-bio")
			if _, cErr := checkSafeCleanupDir(sbDir); cErr != nil {
				return "", "", nil, cErr
			}
			if _, cErr := checkSafeCleanupDir(filepath.Join(sbDir, "e")); cErr != nil {
				return "", "", nil, cErr
			}
		}
		if _, cErr := checkSafeCleanupDir(absPriv); cErr != nil {
			return "", "", nil, cErr
		}
		if err := addInbox(filepath.Join(absPriv, "unattributed_inbox")); err != nil {
			return "", "", nil, err
		}
		// Also include colocated <hostLedger>/private/unattributed_inbox (and legacy
		// <hostLedger>/local/private/unattributed_inbox if present) when distinct and safe.
		if _, cErr := checkSafeCleanupDir(filepath.Join(hostLedger, "private")); cErr != nil {
			return "", "", nil, cErr
		}
		if err := addInbox(filepath.Join(hostLedger, "private", "unattributed_inbox")); err != nil {
			return "", "", nil, err
		}
		localExists, lErr := checkSafeCleanupDir(filepath.Join(hostLedger, "local"))
		if lErr != nil {
			return "", "", nil, lErr
		}
		if localExists {
			localPriv := filepath.Join(hostLedger, "local", "private")
			lpExists, lpErr := checkSafeCleanupDir(localPriv)
			if lpErr != nil {
				return "", "", nil, lpErr
			}
			if lpExists {
				if err := addInbox(filepath.Join(localPriv, "unattributed_inbox")); err != nil {
					return "", "", nil, err
				}
			}
		}
	}
	slices.Sort(inboxDirs)
	inboxDirs = slices.Compact(inboxDirs)
	return spoolDir, explicitInbox, inboxDirs, nil
}

func validatePurgeMarkerForRetry(em *purgeInProgressState, entityID, plane string) ([]string, []string, error) {
	if em == nil {
		return nil, nil, fail(ErrPurgeIncomplete, fmt.Sprintf("empty %s purge_in_progress marker", plane))
	}
	if em.Version != 0 && em.Version != 1 && em.Version != purgeMarkerVersion {
		return nil, nil, fail(ErrPurgeIncomplete, fmt.Sprintf("unsupported %s purge_in_progress marker version %d", plane, em.Version))
	}
	if strings.TrimSpace(em.EntityID) == "" {
		return nil, nil, fail(ErrPurgeIncomplete, fmt.Sprintf("%s purge_in_progress marker missing entity_id", plane))
	}
	if em.EntityID != entityID {
		return nil, nil, fail(ErrPurgeIncomplete, fmt.Sprintf("%s purge_in_progress marker belongs to entity %q (not %q)", plane, em.EntityID, entityID))
	}
	eIDs := make([]string, 0, len(em.EntryIDs))
	for _, raw := range em.EntryIDs {
		id := strings.TrimSpace(raw)
		hk, ok := strings.CutPrefix(id, "k-")
		if !ok || !hex64.MatchString(hk) {
			return nil, nil, fail(ErrPurgeIncomplete, fmt.Sprintf("%s purge_in_progress marker contains invalid entry id %q", plane, raw))
		}
		eIDs = append(eIDs, id)
	}
	slices.Sort(eIDs)
	eIDs = slices.Compact(eIDs)
	tIDs := make([]string, 0, len(em.TurnIDs))
	for _, raw := range em.TurnIDs {
		id := strings.TrimSpace(raw)
		th, ok := strings.CutPrefix(id, "sk-")
		if !ok || !hex64.MatchString(th) {
			return nil, nil, fail(ErrPurgeIncomplete, fmt.Sprintf("%s purge_in_progress marker contains invalid turn id %q", plane, raw))
		}
		tIDs = append(tIDs, id)
	}
	slices.Sort(tIDs)
	tIDs = slices.Compact(tIDs)
	if len(eIDs) == 0 && len(tIDs) == 0 {
		return nil, nil, fail(ErrPurgeIncomplete, fmt.Sprintf("invalid or empty %s purge_in_progress marker; refusing to clear without verified targets", plane))
	}
	return eIDs, tIDs, nil
}

// CheckSourcePurgeReadyForReattribute verifies read-only that a source entity
// has no pending purge_in_progress marker that forbids SkipSpoolScrub=true
// (such as a standalone legacy v0/v1 marker, a v2(SkipSpoolScrub=false) marker,
// or a corrupt/conflicting marker). Used by capture.Reattribute pre-flight before
// projecting turns or mutating spool/source state (Phase 9 S0-A).
func CheckSourcePurgeReadyForReattribute(h *store.Home, entityID string) error {
	privM, privPresent, privErr, cacheM, cachePresent, cacheErr := readPurgeMarkersBothPlanes(h)
	if privErr != nil {
		return fail(ErrPurgeIncomplete, "corrupt or unreadable PrivateRoot purge_in_progress marker: "+privErr.Error())
	}
	if cacheErr != nil {
		return fail(ErrPurgeIncomplete, "corrupt or unreadable CachePath purge_in_progress marker: "+cacheErr.Error())
	}
	if !privPresent && !cachePresent {
		return nil
	}
	var markers []*purgeInProgressState
	var privEIDs, privTIDs, cacheEIDs, cacheTIDs []string
	if privPresent {
		var vErr error
		privEIDs, privTIDs, vErr = validatePurgeMarkerForRetry(privM, entityID, "PrivateRoot")
		if vErr != nil {
			return vErr
		}
		markers = append(markers, privM)
	}
	if cachePresent {
		var vErr error
		cacheEIDs, cacheTIDs, vErr = validatePurgeMarkerForRetry(cacheM, entityID, "CachePath")
		if vErr != nil {
			return vErr
		}
		markers = append(markers, cacheM)
	}
	if privPresent && cachePresent {
		if !slices.Equal(privEIDs, cacheEIDs) || !slices.Equal(privTIDs, cacheTIDs) {
			return fail(ErrPurgeIncomplete, "conflicting targets across PrivateRoot and CachePath purge_in_progress markers")
		}
		if privM.Version == purgeMarkerVersion && cacheM.Version == purgeMarkerVersion && privM.SkipSpoolScrub != cacheM.SkipSpoolScrub {
			return fail(ErrPurgeIncomplete, "conflicting skip_spool_scrub obligations across purge_in_progress markers")
		}
	}
	hasV2AllowSkip := false
	for _, em := range markers {
		if em.Version == purgeMarkerVersion && !em.SkipSpoolScrub {
			return fail(ErrPurgeIncomplete, "source entity has pending purge requiring spool/inbox cleanup; complete normal purge before reattribute")
		}
		if em.Version == purgeMarkerVersion && em.SkipSpoolScrub {
			hasV2AllowSkip = true
		}
	}
	if !hasV2AllowSkip {
		return fail(ErrPurgeIncomplete, "source entity has pending legacy purge marker; complete normal purge before reattribute")
	}
	return nil
}

func readPurgeMarkerInRoot(root *os.Root) (*purgeInProgressState, bool, error) {
	if root == nil {
		return nil, false, nil
	}
	if _, err := root.Lstat(purgeInProgressFileName); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, true, err
	}
	raw, err := store.ReadRegularBounded(root, purgeInProgressFileName, maxPurgeMarkerBytes)
	if err != nil {
		return nil, true, err
	}
	var st purgeInProgressState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, true, fmt.Errorf("corrupt %s: %w", purgeInProgressFileName, err)
	}
	return &st, true, nil
}

// readPurgeMarkersBothPlanes independently reads purge_in_progress.json from BOTH
// PrivateRoot and legacy CachePath so neither plane can shadow a conflicting or
// corrupt marker on the other (B2 S0-A Path 1).
func readPurgeMarkersBothPlanes(h *store.Home) (
	priv *purgeInProgressState, privPresent bool, privErr error,
	cache *purgeInProgressState, cachePresent bool, cacheErr error,
) {
	if h == nil {
		return
	}
	if pr := h.PrivateRoot(); pr != nil {
		priv, privPresent, privErr = readPurgeMarkerInRoot(pr)
	}
	if cp := h.CachePath(); cp != "" && filepath.Clean(cp) != filepath.Clean(h.PrivatePath()) {
		root, err := store.OpenDirPinned(cp)
		if err == nil {
			defer root.Close()
			cache, cachePresent, cacheErr = readPurgeMarkerInRoot(root)
		} else if !errors.Is(err, os.ErrNotExist) {
			cachePresent = true
			cacheErr = err
		}
	}
	return
}

// readPurgeInProgressState reads the durable purge recovery marker from BOTH
// PrivateRoot and legacy CachePath. Any marker or non-NotExist read/parse error
// on EITHER plane fails closed (present=true) so reads and ordinary rebuilds are
// always blocked (B2 S0).
func readPurgeInProgressState(h *store.Home) (*purgeInProgressState, bool, error) {
	priv, privPresent, privErr, cache, cachePresent, cacheErr := readPurgeMarkersBothPlanes(h)
	if privErr != nil {
		return nil, true, privErr
	}
	if cacheErr != nil {
		return nil, true, cacheErr
	}
	if privPresent {
		return priv, true, nil
	}
	if cachePresent {
		return cache, true, nil
	}
	return nil, false, nil
}

func hasPurgeInProgressMarker(h *store.Home) bool {
	_, present, err := readPurgeInProgressState(h)
	return present || err != nil
}

// verifyPurgeInProgressCompleted verifies that every target, tombstone, journal
// payload (both embedded seal and raw seal, failing closed on malformed lines),
// private cursor HeaderSHA, spool record, spool cursor, and unattributed inbox
// entry recorded in a v2 purge marker has genuinely been scrubbed on disk (B2 S0).
func verifyPurgeInProgressCompleted(h *store.Home, cfg ConfigV3, marker *purgeInProgressState) error {
	if marker == nil {
		return fail(ErrPurgeIncomplete, "missing purge_in_progress state")
	}
	if marker.Version < purgeMarkerVersion {
		return fail(ErrPurgeIncomplete, fmt.Sprintf("legacy or unversioned purge_in_progress marker (version=%d); re-run sula-bio purge with the original targets", marker.Version))
	}
	if marker.EntityID == "" || marker.EntityID != cfg.EntityID {
		return fail(ErrPurgeIncomplete, fmt.Sprintf("purge marker entity_id %q does not match %q", marker.EntityID, cfg.EntityID))
	}
	if len(marker.EntryIDs) == 0 && len(marker.TurnIDs) == 0 {
		return fail(ErrPurgeIncomplete, "empty purge_in_progress marker cannot prove completion")
	}
	ctrls := cfg.ActiveControllers()
	pubkeys := mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(h.Root()))
	tombstones, err := LoadErasuresForEntity(h.Root(), h.PrivateRoot(), cfg.EntityID, ctrls, pubkeys)
	if err != nil {
		return fail(ErrPurgeIncomplete, "failed to verify tombstones during purge completion check: "+err.Error())
	}
	// S0-A: Ensure tombstones slice is ALWAYS non-nil so ParseEntryV4 & ParseSessionFileWithOptions
	// strictly enforce tombstone verification even when zero tombstones exist on disk!
	if tombstones == nil {
		tombstones = []ErasureV1{}
	}
	// 1. Verify shared entries listed in marker are physically erased on disk with bijective ID coverage.
	if len(marker.EntryIDs) > 0 {
		if len(marker.EntryRelPaths) == 0 {
			return fail(ErrPurgeIncomplete, "purge marker lists entries without entry_rels proof")
		}
		if marker.SharedTombstone == "" {
			return fail(ErrPurgeIncomplete, "purge marker lists entries without shared_tombstone")
		}
		if _, err := h.Root().Lstat(marker.SharedTombstone); err != nil {
			return fail(ErrPurgeIncomplete, fmt.Sprintf("shared tombstone %s missing: %v", marker.SharedTombstone, err))
		}
		verifiedEntryIDs := map[string]bool{}
		for _, rel := range marker.EntryRelPaths {
			raw, rErr := store.ReadRegularBounded(h.Root(), rel, maxEntryBytes)
			if rErr != nil {
				return fail(ErrPurgeIncomplete, fmt.Sprintf("target entry %s unreadable: %v", rel, rErr))
			}
			ent, pErr := ParseEntryV4(raw, VerifyEntryV4Options{
				ExpectedEID: cfg.EntityID,
				Controllers: ctrls,
				PubKeys:     pubkeys,
				Tombstones:  tombstones,
			})
			if pErr != nil || !ent.Erased {
				return fail(ErrPurgeIncomplete, fmt.Sprintf("target entry %s is not physically erased yet", rel))
			}
			verifiedEntryIDs[ent.ID] = true
		}
		for _, eid := range marker.EntryIDs {
			if !verifiedEntryIDs[eid] {
				return fail(ErrPurgeIncomplete, fmt.Sprintf("target entry %s missing verified erased file", eid))
			}
		}
	}
	// 2. Verify private session turns listed in marker are physically erased on disk (per-SID + full union).
	if len(marker.TurnIDs) > 0 {
		if len(marker.SessionTurns) == 0 {
			return fail(ErrPurgeIncomplete, "purge marker lists turns without session_turns proof")
		}
		if marker.PrivTombstone == "" {
			return fail(ErrPurgeIncomplete, "purge marker lists turns without private_tombstone")
		}
		if h.PrivateRoot() != nil {
			if _, err := h.PrivateRoot().Lstat(marker.PrivTombstone); err != nil {
				return fail(ErrPurgeIncomplete, fmt.Sprintf("private tombstone %s missing: %v", marker.PrivTombstone, err))
			}
		}
		vOpts := VerifySessionV2Options{Controllers: ctrls, PubKeys: pubkeys, Tombstones: tombstones}
		verifiedTurnUnion := map[string]bool{}
		for _, st := range marker.SessionTurns {
			if st.SessionID == "" || st.RelPath == "" || len(st.TurnIDs) == 0 {
				return fail(ErrPurgeIncomplete, fmt.Sprintf("incomplete session_turns entry in purge marker: %+v", st))
			}
			raw, rErr := store.ReadRegularBounded(h.SessionsRoot(), st.RelPath, MaxSessionFileBytes+1)
			if rErr != nil {
				return fail(ErrPurgeIncomplete, fmt.Sprintf("target session %s unreadable: %v", st.RelPath, rErr))
			}
			ps, pErr := ParseSessionFileWithOptions(raw, cfg.EntityID, st.SessionID, vOpts)
			if pErr != nil {
				return fail(ErrPurgeIncomplete, fmt.Sprintf("target session %s failed verification: %v", st.RelPath, pErr))
			}
			erasedSet := map[string]bool{}
			for _, t := range ps.Turns {
				if t.Erased {
					erasedSet[t.TurnID] = true
				}
			}
			for _, tid := range st.TurnIDs {
				if !erasedSet[tid] {
					return fail(ErrPurgeIncomplete, fmt.Sprintf("target turn %s in %s is not physically erased yet", tid, st.RelPath))
				}
				verifiedTurnUnion[tid] = true
			}
		}
		for _, tid := range marker.TurnIDs {
			if !verifiedTurnUnion[tid] {
				return fail(ErrPurgeIncomplete, fmt.Sprintf("target turn %s missing from verified session_turns union", tid))
			}
		}
	}
	// 3. Verify journal contains zero unscrubbed payloads (embedded seal, raw seal, rel_path, and zero corrupt lines).
	if pr := h.PrivateRoot(); pr != nil && (len(marker.EntryRelPaths) > 0 || len(marker.EntrySeals) > 0 || len(marker.EntryRawSeals) > 0) {
		relSet := map[string]bool{}
		for _, r := range marker.EntryRelPaths {
			relSet[r] = true
		}
		sealSet := map[string]bool{}
		for _, s := range marker.EntrySeals {
			sealSet[s] = true
		}
		for _, rs := range marker.EntryRawSeals {
			sealSet[rs] = true
		}
		hasResidue, jErr := store.HasJournalPayloads(pr, relSet, sealSet)
		if jErr != nil || hasResidue {
			return fail(ErrPurgeIncomplete, "unscrubbed or unreadable journal payload(s) remain for pending purge")
		}
	}
	// 4. Verify PrivateRoot/cursors contains zero remaining HeaderSHA fields (S0-B.1).
	if h.PrivatePath() != "" {
		hasHeaderSHA, cErr := hasPrivateCursorHeaderSHAs(filepath.Join(h.PrivatePath(), "cursors"))
		if cErr != nil || hasHeaderSHA {
			return fail(ErrPurgeIncomplete, "unscrubbed private cursor HeaderSHA(s) remain for pending purge")
		}
	}
	// 5. Verify spool, spool/cursors, and unattributed_inbox contain zero remaining matches (S0-B.1).
	if !marker.SkipSpoolScrub {
		targets := map[string]bool{}
		for _, id := range marker.EntryIDs {
			targets[id] = true
		}
		for _, id := range marker.TurnIDs {
			targets[id] = true
		}
		for _, sr := range marker.SpoolRefs {
			if sr != "" {
				targets[sr] = true
			}
		}
		convIDs := map[string]bool{}
		for _, cid := range marker.ConvIDs {
			if cid != "" {
				convIDs[cid] = true
			}
		}
		if marker.SpoolDir != "" {
			if !filepath.IsAbs(marker.SpoolDir) {
				return fail(ErrPurgeIncomplete, fmt.Sprintf("purge marker spool_dir %q is not absolute", marker.SpoolDir))
			}
			if len(targets) > 0 {
				hasMatch, sErr := hasSpoolMatches(marker.SpoolDir, targets)
				if sErr != nil || hasMatch {
					return fail(ErrPurgeIncomplete, "unscrubbed spool record(s) remain for pending purge")
				}
			}
			hasCurMatch, scErr := hasSpoolCursorMatches(filepath.Join(marker.SpoolDir, "cursors"), convIDs, targets)
			if scErr != nil || hasCurMatch {
				return fail(ErrPurgeIncomplete, "unscrubbed spool cursor(s) remain for pending purge")
			}
		}
		if len(targets) > 0 {
			inboxDirs := marker.HostInboxDirs
			if len(inboxDirs) == 0 && marker.HostInboxDir != "" {
				inboxDirs = []string{marker.HostInboxDir}
			}
			hasInboxMatch, inbErr := hasUnattributedInboxMatches(inboxDirs, targets)
			if inbErr != nil || hasInboxMatch {
				return fail(ErrPurgeIncomplete, "unscrubbed unattributed inbox record(s) remain for pending purge")
			}
		}
	}
	return nil
}

func hasPrivateCursorHeaderSHAs(dir string) (bool, error) {
	if dir == "" {
		return false, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return true, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, rErr := store.ReadRegular(filepath.Join(dir, e.Name()))
		if rErr != nil {
			return true, rErr
		}
		var obj map[string]any
		if uErr := json.Unmarshal(raw, &obj); uErr != nil {
			return true, uErr
		}
		for k := range obj {
			if strings.EqualFold(k, "header_sha") || strings.EqualFold(k, "headersha") || strings.EqualFold(k, "header_sha256") {
				return true, nil
			}
		}
		if files, ok := obj["files"].(map[string]any); ok {
			for _, fv := range files {
				if fm, ok := fv.(map[string]any); ok {
					for k := range fm {
						if strings.EqualFold(k, "header_sha") || strings.EqualFold(k, "headersha") || strings.EqualFold(k, "header_sha256") {
							return true, nil
						}
					}
				}
			}
		}
	}
	return false, nil
}

func hasSpoolCursorMatches(dir string, purgedConvIDs, targets map[string]bool) (bool, error) {
	if dir == "" {
		return false, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return true, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, rErr := store.ReadRegular(filepath.Join(dir, e.Name()))
		if rErr != nil {
			return true, rErr
		}
		var obj map[string]any
		if uErr := json.Unmarshal(raw, &obj); uErr != nil {
			return true, uErr
		}
		for k := range obj {
			if strings.EqualFold(k, "header_sha") || strings.EqualFold(k, "headersha") || strings.EqualFold(k, "header_sha256") {
				return true, nil
			}
		}
		if files, ok := obj["files"].(map[string]any); ok {
			for _, fv := range files {
				fm, ok := fv.(map[string]any)
				if !ok {
					continue
				}
				for k := range fm {
					if strings.EqualFold(k, "header_sha") || strings.EqualFold(k, "headersha") || strings.EqualFold(k, "header_sha256") {
						return true, nil
					}
				}
				matched := false
				if convID, ok := fm["context_conv_id"].(string); ok && purgedConvIDs[convID] {
					matched = true
				}
				if !matched && len(targets) > 0 {
					if fb, mErr := json.Marshal(fm); mErr == nil {
						for t := range targets {
							if t != "" && bytes.Contains(fb, []byte(t)) {
								matched = true
								break
							}
						}
					}
				}
				if matched {
					if _, hasOff := fm["offset"]; hasOff {
						return true, nil
					}
					if _, hasTC := fm["turn_count"]; hasTC {
						return true, nil
					}
					if _, hasCT := fm["context_title"]; hasCT {
						return true, nil
					}
				}
			}
		}
	}
	return false, nil
}

func hasUnattributedInboxMatches(dirs []string, targets map[string]bool) (bool, error) {
	if len(targets) == 0 || len(dirs) == 0 {
		return false, nil
	}
	for _, inboxDir := range dirs {
		if !filepath.IsAbs(inboxDir) {
			return true, fail(ErrPurgeIncomplete, fmt.Sprintf("non-absolute inbox dir %q", inboxDir))
		}
		exists, cErr := checkSafeCleanupDir(inboxDir)
		if cErr != nil {
			return true, cErr
		}
		if !exists {
			continue
		}
		root, err := store.OpenDirPinned(inboxDir)
		if err != nil {
			return true, err
		}
		dirF, oErr := root.Open(".")
		if oErr != nil {
			_ = root.Close()
			return true, oErr
		}
		entries, rdErr := dirF.ReadDir(-1)
		_ = dirF.Close()
		if rdErr != nil {
			_ = root.Close()
			return true, rdErr
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			base := strings.TrimSuffix(e.Name(), ".json")
			if targets[base] {
				_ = root.Close()
				return true, nil
			}
			raw, rErr := store.ReadRegularBounded(root, e.Name(), 4<<20)
			if rErr != nil {
				_ = root.Close()
				return true, rErr
			}
			for ref := range targets {
				if ref != "" && bytes.Contains(raw, []byte(ref)) {
					_ = root.Close()
					return true, nil
				}
			}
		}
		_ = root.Close()
	}
	return false, nil
}

func hasSpoolMatches(spoolDir string, targets map[string]bool) (bool, error) {
	if spoolDir == "" {
		return false, nil
	}
	if !filepath.IsAbs(spoolDir) {
		return true, fail(ErrPurgeIncomplete, fmt.Sprintf("non-absolute spool_dir %q", spoolDir))
	}
	exists, cErr := checkSafeCleanupDir(spoolDir)
	if cErr != nil {
		return true, cErr
	}
	if !exists {
		return false, nil
	}
	found := false
	err := filepath.WalkDir(spoolDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fail(ErrFSUnsafe, fmt.Sprintf("symbolic link rejected inside spool_dir: %s", p))
		}
		if d.IsDir() || (!strings.HasSuffix(d.Name(), ".jsonl") && !strings.HasSuffix(d.Name(), ".json")) {
			return nil
		}
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			return rErr
		}
		for t := range targets {
			if t != "" && bytes.Contains(raw, []byte(t)) {
				found = true
				return fs.SkipAll
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.SkipAll) {
		return true, err
	}
	return found, nil
}

func isValidDeltaSegmentFile(name string) bool {
	if !strings.HasPrefix(name, indexDeltaPrefix) || !strings.HasSuffix(name, ".bin") {
		return false
	}
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	hexPart := strings.TrimSuffix(strings.TrimPrefix(name, indexDeltaPrefix), ".bin")
	// Exact 16-hex prefix matching index_refresh.go writer & verifier (B2 S1).
	if len(hexPart) != 16 {
		return false
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func invalidateDerivedCachesBeforePurge(h *store.Home, tx *store.Tx) (int, error) {
	if h == nil || tx == nil {
		return 0, nil
	}
	var targets []string
	if mf, err := readIndexManifest(h); err == nil && mf != nil {
		for _, seg := range mf.DeltaSegments {
			// Strictly validate delta filename shape before trusting manifest-listed paths (B2).
			if isValidDeltaSegmentFile(seg.File) {
				targets = append(targets, seg.File)
			}
		}
	}
	targets = append(targets,
		indexManifestFileName,
		worldIndexBinFileName,
		worldIndexFileName,
		EntryCatalogFileName,
		sessionCatalogFileName,
		sessionMetaFileName,
		sessionPostingsBinFileName,
		turnIndexBinFileName,
		PortraitCacheFileName,
		OreFileName,
		QuantizeCacheFileName,
	)
	cleared := 0
	var root *os.Root
	if cp := h.CachePath(); cp != "" {
		if r, err := store.OpenDirPinned(cp); err == nil {
			root = r
			defer root.Close()
		}
	}
	for _, name := range targets {
		existed := false
		if root != nil {
			if st, err := root.Lstat(name); err == nil && st.Mode().IsRegular() {
				existed = true
			}
		}
		if err := tx.RemoveCacheFile(name); err != nil {
			return cleared, err
		}
		if existed {
			cleared++
		}
	}
	return cleared, nil
}

// clearDerivedCachesDirWithTx wipes ALL regular derived cache files under
// PrivateRoot/local/ (or legacy CachePath) in O(1) maintenance complexity without
// relying on a hardcoded filename allowlist, preserving only the active purge
// recovery marker until verifyPurgeInProgressCompleted clears it and rejecting
// any symbolic link inside the cache directory with E_FS_UNSAFE.
func clearDerivedCachesDirWithTx(tx *store.Tx, dir string) (int, error) {
	if dir == "" {
		return 0, nil
	}
	st, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return 0, fail(ErrFSUnsafe, "derived cache directory is not a regular directory")
	}
	root, err := store.OpenDirPinned(dir)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return 0, err
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return 0, err
	}
	cleared := 0
	var firstErr error
	for _, e := range entries {
		name := e.Name()
		if name == purgeInProgressFileName {
			continue
		}
		if e.Type()&os.ModeSymlink != 0 {
			return cleared, fail(ErrFSUnsafe, fmt.Sprintf("symbolic link rejected inside derived cache directory: %s", name))
		}
		if e.IsDir() {
			// P2.1 / Lock 3: Safely wipe only allowlisted derived cache subdirectories
			// (recall-v1/, alias-v1/) via os.Root.OpenRoot to prevent symlink-swap TOCTOU.
			if name != RecallIndexDirName && name != AliasEdgesDirName {
				continue
			}
			subCleared, sErr := clearCacheSubdirRootSafe(root, name)
			cleared += subCleared
			if sErr != nil {
				return cleared, sErr
			}
			continue
		}
		lst, lErr := root.Lstat(name)
		if errors.Is(lErr, os.ErrNotExist) {
			continue
		}
		if lErr != nil {
			if firstErr == nil {
				firstErr = lErr
			}
			continue
		}
		if lst.Mode()&os.ModeSymlink != 0 {
			return cleared, fail(ErrFSUnsafe, fmt.Sprintf("symbolic link rejected inside derived cache directory: %s", name))
		}
		if !lst.Mode().IsRegular() {
			continue
		}
		var rErr error
		if tx != nil {
			rErr = tx.RemoveCacheFileInDir(dir, name)
		} else {
			rErr = root.Remove(name)
			if errors.Is(rErr, os.ErrNotExist) {
				rErr = nil
			}
		}
		if rErr != nil {
			if firstErr == nil {
				firstErr = rErr
			}
			continue
		}
		cleared++
	}
	return cleared, firstErr
}

// clearCacheSubdirRootSafe recursively deletes a derived cache subdirectory
// anchored to parent *os.Root via OpenRoot, eliminating path-based symlink-swap
// TOCTOU races and rejecting any symbolic link with E_FS_UNSAFE (P2.1 / Lock 3).
func clearCacheSubdirRootSafe(parent *os.Root, name string) (int, error) {
	st, err := parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return 0, fail(ErrFSUnsafe, fmt.Sprintf("symbolic link rejected inside derived cache directory: %s", name))
	}
	if !st.IsDir() {
		return 0, nil
	}
	subRoot, err := parent.OpenRoot(name)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		// os.Root.OpenRoot refuses symlinks that raced in after Lstat.
		if lst, lErr := parent.Lstat(name); lErr == nil && lst.Mode()&os.ModeSymlink != 0 {
			return 0, fail(ErrFSUnsafe, fmt.Sprintf("symbolic link rejected inside derived cache directory: %s", name))
		}
		return 0, err
	}
	d, err := subRoot.Open(".")
	if err != nil {
		_ = subRoot.Close()
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		_ = subRoot.Close()
		return 0, err
	}
	cleared := 0
	for _, e := range entries {
		cname := e.Name()
		if e.Type()&os.ModeSymlink != 0 {
			_ = subRoot.Close()
			return cleared, fail(ErrFSUnsafe, fmt.Sprintf("symbolic link rejected inside derived cache subtree: %s", cname))
		}
		lst, lErr := subRoot.Lstat(cname)
		if errors.Is(lErr, os.ErrNotExist) {
			continue
		}
		if lErr != nil {
			_ = subRoot.Close()
			return cleared, lErr
		}
		if lst.Mode()&os.ModeSymlink != 0 {
			_ = subRoot.Close()
			return cleared, fail(ErrFSUnsafe, fmt.Sprintf("symbolic link rejected inside derived cache subtree: %s", cname))
		}
		if lst.IsDir() {
			n, sErr := clearCacheSubdirRootSafe(subRoot, cname)
			cleared += n
			if sErr != nil {
				_ = subRoot.Close()
				return cleared, sErr
			}
			continue
		}
		if err := subRoot.Remove(cname); err != nil && !errors.Is(err, os.ErrNotExist) {
			_ = subRoot.Close()
			return cleared, err
		}
		cleared++
	}
	_ = subRoot.Close()
	if err := parent.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return cleared, err
	}
	return cleared, nil
}

func scrubCursorsDir(dir string) (int, error) {
	if dir == "" {
		return 0, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	cleared := 0
	var firstErr error
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(p)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		var obj map[string]any
		if json.Unmarshal(raw, &obj) != nil {
			if rErr := os.Remove(p); rErr != nil {
				if firstErr == nil {
					firstErr = rErr
				}
			} else {
				cleared++
			}
			continue
		}
		changed := false
		for k := range obj {
			if strings.EqualFold(k, "header_sha") || strings.EqualFold(k, "headersha") || strings.EqualFold(k, "header_sha256") {
				delete(obj, k)
				changed = true
			}
		}
		if files, ok := obj["files"].(map[string]any); ok {
			for fk, fv := range files {
				if fm, ok := fv.(map[string]any); ok {
					for k := range fm {
						if strings.EqualFold(k, "header_sha") || strings.EqualFold(k, "headersha") || strings.EqualFold(k, "header_sha256") {
							delete(fm, k)
							changed = true
						}
					}
					files[fk] = fm
				}
			}
		}
		if changed {
			out, mErr := json.Marshal(obj)
			if mErr != nil {
				if firstErr == nil {
					firstErr = mErr
				}
				continue
			}
			if wErr := store.WriteFileAtomic(p, append(out, '\n'), 0o600); wErr != nil {
				if firstErr == nil {
					firstErr = wErr
				}
				continue
			}
			cleared++
		}
	}
	return cleared, firstErr
}

func scrubSpoolDir(spoolDir, entityID string, targets map[string]bool) (int, error) {
	if spoolDir == "" || len(targets) == 0 {
		return 0, nil
	}
	exists, cErr := checkSafeCleanupDir(spoolDir)
	if cErr != nil {
		return 0, cErr
	}
	if !exists {
		return 0, nil
	}
	cleared := 0
	var firstErr error
	deletedRefs := map[string]bool{}
	walkRes := filepath.WalkDir(spoolDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if firstErr == nil {
				firstErr = walkErr
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if firstErr == nil {
				firstErr = fail(ErrFSUnsafe, fmt.Sprintf("symbolic link rejected inside spool_dir: %s", p))
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".jsonl") && !strings.HasSuffix(d.Name(), ".json") {
			return nil
		}
		// Never delete spool_index.json or advisory lock files directly; update index cleanly after record removal.
		if d.Name() == "spool_index.json" || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			return nil
		}
		matched := false
		for t := range targets {
			if t != "" && bytes.Contains(raw, []byte(t)) {
				matched = true
				break
			}
		}
		// PB-02: Also match replayed spool records lacking env.spool_ref via deterministic
		// TurnIDV2(entityID, client, conversation_id, turn_index).
		var parsedRef string
		if strings.HasSuffix(d.Name(), ".json") {
			var probe struct {
				SpoolRef string `json:"spool_ref"`
				Turn     struct {
					Client         string `json:"client"`
					ConversationID string `json:"conversation_id"`
					TurnIndex      int    `json:"turn_index"`
				} `json:"turn"`
			}
			if json.Unmarshal(raw, &probe) == nil {
				parsedRef = probe.SpoolRef
				if !matched && entityID != "" && probe.Turn.Client != "" && probe.Turn.ConversationID != "" {
					derivedTID := TurnIDV2(entityID, probe.Turn.Client, probe.Turn.ConversationID, probe.Turn.TurnIndex)
					if targets[derivedTID] {
						matched = true
					}
				}
			}
		}
		if !matched {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".json") {
			if rErr := os.Remove(p); rErr != nil {
				if firstErr == nil {
					firstErr = rErr
				}
			} else {
				cleared++
				if parsedRef != "" {
					deletedRefs[parsedRef] = true
				} else {
					deletedRefs[strings.TrimSuffix(d.Name(), ".json")] = true
				}
			}
			return nil
		}
		var kept bytes.Buffer
		sc := bufio.NewScanner(bytes.NewReader(raw))
		sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
		lineHits := 0
		for sc.Scan() {
			line := sc.Bytes()
			hit := false
			for t := range targets {
				if t != "" && bytes.Contains(line, []byte(t)) {
					hit = true
					break
				}
			}
			if hit {
				lineHits++
				continue
			}
			kept.Write(line)
			kept.WriteByte('\n')
		}
		// B2 S0: Always check scanner.Err() BEFORE removing or overwriting the JSONL file
		// to prevent silent prefix truncation on overlong lines or read errors!
		if scErr := sc.Err(); scErr != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("scan spool %s: %w", p, scErr)
			}
			return nil
		}
		if kept.Len() == 0 {
			if rErr := os.Remove(p); rErr != nil {
				if firstErr == nil {
					firstErr = rErr
				}
				return nil
			}
		} else {
			if wErr := store.WriteFileAtomic(p, kept.Bytes(), 0o600); wErr != nil {
				if firstErr == nil {
					firstErr = wErr
				}
				return nil
			}
		}
		cleared += lineHits
		return nil
	})
	if walkRes != nil && firstErr == nil {
		firstErr = walkRes
	}
	if len(deletedRefs) > 0 {
		lockPath := filepath.Join(spoolDir, ".spool_index.lock")
		unlock, _, _ := store.LockFile(context.Background(), lockPath, 0o600, false)
		if unlock != nil {
			defer unlock()
		}
		idxPath := filepath.Join(spoolDir, "spool_index.json")
		if rawIdx, rErr := os.ReadFile(idxPath); rErr == nil {
			var obj map[string]any
			if json.Unmarshal(rawIdx, &obj) == nil {
				if entriesMap, ok := obj["entries"].(map[string]any); ok {
					idxChanged := false
					for ref := range deletedRefs {
						if _, exists := entriesMap[ref]; exists {
							delete(entriesMap, ref)
							idxChanged = true
						}
					}
					if idxChanged {
						obj["entries"] = entriesMap
						obj["record_count"] = len(entriesMap)
						if st, sErr := os.Stat(filepath.Join(spoolDir, "records")); sErr == nil {
							obj["records_dir_mtime_nano"] = st.ModTime().UnixNano()
						}
						obj["last_epoch"] = ""
						if out, mErr := json.Marshal(obj); mErr == nil {
							_ = store.WriteFileAtomic(idxPath, append(out, '\n'), 0o600)
						}
					}
				}
			}
		}
	}
	return cleared, firstErr
}

func clearViewsDir(root *os.Root) (int, error) {
	if root == nil {
		return 0, nil
	}
	vDir, err := root.Open("views")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	entries, err := vDir.ReadDir(-1)
	_ = vDir.Close()
	if err != nil {
		return 0, err
	}
	cleared := 0
	var firstErr error
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
			continue
		}
		rel := path.Join("views", e.Name())
		st, lErr := root.Lstat(rel)
		if lErr != nil || !st.Mode().IsRegular() {
			continue
		}
		if rErr := root.Remove(rel); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = rErr
			}
			continue
		}
		cleared++
	}
	return cleared, firstErr
}

func scrubSpoolCursorsDir(dir string, purgedConvIDs, targets map[string]bool) (int, error) {
	if dir == "" {
		return 0, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	cleared := 0
	var firstErr error
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		raw, err := store.ReadRegular(p)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		var obj map[string]any
		if json.Unmarshal(raw, &obj) != nil {
			continue
		}
		changed := false
		for k := range obj {
			if strings.EqualFold(k, "header_sha") || strings.EqualFold(k, "headersha") || strings.EqualFold(k, "header_sha256") {
				delete(obj, k)
				changed = true
			}
		}
		if files, ok := obj["files"].(map[string]any); ok {
			for fk, fv := range files {
				fm, ok := fv.(map[string]any)
				if !ok {
					continue
				}
				for k := range fm {
					if strings.EqualFold(k, "header_sha") || strings.EqualFold(k, "headersha") || strings.EqualFold(k, "header_sha256") {
						delete(fm, k)
						changed = true
					}
				}
				matched := false
				if convID, ok := fm["context_conv_id"].(string); ok && purgedConvIDs[convID] {
					matched = true
				}
				if !matched && len(targets) > 0 {
					if fb, mErr := json.Marshal(fm); mErr == nil {
						for t := range targets {
							if t != "" && bytes.Contains(fb, []byte(t)) {
								matched = true
								break
							}
						}
					}
				}
				if matched {
					delete(fm, "offset")
					delete(fm, "turn_count")
					delete(fm, "context_title")
					changed = true
				}
				files[fk] = fm
			}
		}
		if changed {
			out, mErr := json.Marshal(obj)
			if mErr != nil {
				if firstErr == nil {
					firstErr = mErr
				}
				continue
			}
			if wErr := store.WriteFileAtomic(p, append(out, '\n'), 0o600); wErr != nil {
				if firstErr == nil {
					firstErr = wErr
				}
				continue
			}
			cleared++
		}
	}
	return cleared, firstErr
}

func scrubUnattributedInboxes(dirs []string, targets map[string]bool) (int, error) {
	if len(targets) == 0 || len(dirs) == 0 {
		return 0, nil
	}
	cleared := 0
	var firstErr error
	for _, inboxDir := range dirs {
		exists, cErr := checkSafeCleanupDir(inboxDir)
		if cErr != nil {
			if firstErr == nil {
				firstErr = cErr
			}
			continue
		}
		if !exists {
			continue
		}
		root, err := store.OpenDirPinned(inboxDir)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for ref := range targets {
			if ref == "" || strings.ContainsAny(ref, `/\`) || ref == "." || ref == ".." {
				continue
			}
			name := ref + ".json"
			if fst, fErr := root.Lstat(name); fErr == nil && fst.Mode().IsRegular() {
				if rErr := root.Remove(name); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
					if firstErr == nil {
						firstErr = rErr
					}
				} else {
					cleared++
				}
			}
		}
		// Also remove any .json inbox record whose body mentions a purged turn_id/spool_ref.
		if dirF, oErr := root.Open("."); oErr == nil {
			entries, rdErr := dirF.ReadDir(-1)
			_ = dirF.Close()
			if rdErr != nil && firstErr == nil {
				firstErr = rdErr
			}
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
					continue
				}
				raw, rErr := store.ReadRegularBounded(root, e.Name(), 4<<20)
				if rErr != nil {
					if firstErr == nil {
						firstErr = rErr
					}
					continue
				}
				for ref := range targets {
					if ref != "" && bytes.Contains(raw, []byte(ref)) {
						if rmErr := root.Remove(e.Name()); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
							if firstErr == nil {
								firstErr = rmErr
							}
						} else {
							cleared++
						}
						break
					}
				}
			}
		} else if firstErr == nil {
			firstErr = oErr
		}
		_ = root.Close()
	}
	return cleared, firstErr
}

func checkPathsInGitHistory(ctx context.Context, repoRoot, ledgerPath string, relPaths []string) bool {
	relLedger, err := filepath.Rel(repoRoot, ledgerPath)
	if err != nil || strings.HasPrefix(relLedger, "..") {
		return false
	}
	runner := safeexec.SystemRunner{}
	for _, rel := range relPaths {
		gitPath := filepath.ToSlash(filepath.Join(relLedger, filepath.FromSlash(rel)))
		out, err := runner.Run(ctx, safeexec.Request{
			Op:      safeexec.OpGitPathHistory,
			WorkDir: repoRoot,
			Args:    []string{gitPath},
			Timeout: 3 * time.Second,
		})
		if err == nil && len(bytes.TrimSpace(out.Stdout)) > 0 {
			return true
		}
	}
	return false
}
