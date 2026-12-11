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
	At          string // SPEC-1.0 §5.5.2 canonical timestamp field ("at")
	ErasedAt    string // legacy input alias; emitted as "at" when At is empty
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
	EntryIDs       []string // logical k-<hk> IDs to purge in shared plane
	TurnIDs        []string // sk-<tk> turn IDs or "session:<sid>#turn:<seq>" refs to purge in private plane
	ReasonClass    string   // secret_leak | pii_gdpr | reattribution | policy | user_request
	By             string   // actor ID or controller SSH fingerprint
	Note           string                      // optional free-text explanation (stored salted via erasure-note@1)
	At             string                      // optional RFC3339 UTC timestamp override for deterministic signing
	Sig            string                      // optional pre-computed SSHSIG over tombstone seal
	SignFunc       func(string) (string, error) // optional callback to sign tombstone seal with controller key
	SpoolDir       string                      // optional override for $SULA_BIO_DATA/spool cleanup
	HostInboxDir   string   // optional override for @host PrivateRoot/unattributed_inbox cleanup
	SkipSpoolScrub bool     // internal: used by reattribute to preserve host spool for newly matched entities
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

		// 1. Purge shared-plane entry@4 records (all sibling files for each k-<hk>).
		if len(in.EntryIDs) > 0 {
			type targetFile struct {
				rel       string
				erasedRaw []byte
				rec       EntryV4
			}
			var targets []targetFile
			for _, rawID := range in.EntryIDs {
				id := strings.TrimSpace(rawID)
				hk, ok := strings.CutPrefix(id, "k-")
				if !ok || !hex64.MatchString(hk) {
					return fail(ErrInvalidRequest, fmt.Sprintf("invalid entry@4 id %q (expected k-<64hex>)", rawID))
				}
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
					erasedRaw, erasedRec, err := PurgeEntryV4Bytes(raw, cfg.EntityID)
					if err != nil {
						return err
					}
					targets = append(targets, targetFile{rel: rel, erasedRaw: erasedRaw, rec: erasedRec})
					scrubRels[rel] = true
					scrubSeals[orig.Seal] = true
					scrubSeals[store.ComputeRawSeal(raw)] = true
					matched++
				}
				if matched == 0 {
					return fail(ErrInvalidRequest, fmt.Sprintf("entry %s not found on disk", id))
				}
				sharedErasedIDs = append(sharedErasedIDs, id)
			}

			// Write shared-plane erasure@1 tombstone FIRST so any reader sees valid authorization.
			ts, tsRaw, err := buildSignedErasure(sharedErasedIDs)
			if err != nil {
				return err
			}
			// Fail-closed cryptographic verification of controller signature BEFORE any disk write or scrub!
			if len(ctrls) > 0 {
				if _, vErr := ParseErasureV1BytesForEntity(tsRaw, cfg.EntityID, ctrls, pubkeys); vErr != nil {
					return vErr
				}
			}
			tsShard := path.Dir(ts.RelPath)
			if err := tx.EnsureDir("erasures"); err != nil {
				return err
			}
			if err := tx.EnsureDir(tsShard); err != nil {
				return err
			}
			if err := tx.PublishNew(ts.RelPath, tsRaw, "purge-tombstone"); err != nil && !errors.Is(err, store.ErrAlreadyExists) {
				return err
			}
			res.SharedTombstone = ts.RelPath

			// Atomically overwrite each target entry file in place (no plaintext WAL write).
			for _, tf := range targets {
				if err := tx.ReplaceSharedNoJournal(tf.rel, tf.erasedRaw, "purge"); err != nil {
					return err
				}
				purgedSharedPaths = append(purgedSharedPaths, tf.rel)
			}
			res.PurgedEntries = sharedErasedIDs
		}

		// 2. Purge private-plane session-turn@2 records.
		if len(in.TurnIDs) > 0 {
			wantTurnIDs := make(map[string]bool)
			wantRefs := make(map[string]map[int]bool) // sid -> seq -> true
			for _, rawT := range in.TurnIDs {
				t := strings.TrimSpace(rawT)
				if strings.HasPrefix(t, "sk-") && hex64.MatchString(t[3:]) {
					wantTurnIDs[t] = true
				} else if sr, ok := ParseSessionRef(t); ok && sr.StartTurn > 0 {
					if wantRefs[sr.SessionID] == nil {
						wantRefs[sr.SessionID] = make(map[int]bool)
					}
					for seq := sr.StartTurn; seq <= sr.EndTurn; seq++ {
						wantRefs[sr.SessionID][seq] = true
					}
				} else {
					return fail(ErrInvalidRequest, fmt.Sprintf("invalid turn target %q (expected sk-<64hex> or session:<sid>#turn:<seq>)", rawT))
				}
			}

			sessRoot := h.SessionsRoot()
			sessFiles, err := scanSessionFilesMeta(sessRoot)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			type rewrittenSession struct {
				relPath string
				data    []byte
			}
			var sessionUpdates []rewrittenSession
			for _, sf := range sessFiles {
				raw, err := store.ReadRegularBounded(sessRoot, sf.RelPath, MaxSessionFileBytes+1)
				if err != nil {
					return err
				}
				var outBuf bytes.Buffer
				changed := false
				sc := bufio.NewScanner(bytes.NewReader(raw))
				sc.Buffer(make([]byte, 64*1024), MaxSessionLineBytes+4096)
				seq := 0
				for sc.Scan() {
					line := bytes.TrimSpace(sc.Bytes())
					if len(line) == 0 {
						continue
					}
					seq++
					var probe struct {
						Env struct {
							TurnID         string `json:"turn_id"`
							TurnSeq        int    `json:"turn_seq"`
							ConversationID string `json:"conversation_id"`
						} `json:"env"`
					}
					_ = json.Unmarshal(line, &probe)
					turnSeq := probe.Env.TurnSeq
					if turnSeq == 0 {
						turnSeq = seq
					}
					match := wantTurnIDs[probe.Env.TurnID] || (wantRefs[sf.SessionID] != nil && wantRefs[sf.SessionID][turnSeq])
					if match {
						erasedLine, tid, sref, err := PurgeSessionTurnV2Line(line)
						if err != nil {
							return err
						}
						outBuf.Write(erasedLine)
						outBuf.WriteByte('\n')
						changed = true
						if tid != "" {
							privateErasedIDs = append(privateErasedIDs, tid)
							spoolRefs[tid] = true
						}
						if sref != "" {
							spoolRefs[sref] = true
						}
						if probe.Env.ConversationID != "" {
							purgedConvIDs[probe.Env.ConversationID] = true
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
					sessionUpdates = append(sessionUpdates, rewrittenSession{relPath: sf.RelPath, data: outBuf.Bytes()})
				}
			}
			if len(privateErasedIDs) == 0 {
				return fail(ErrInvalidRequest, "no matching session turns found to purge")
			}
			slices.Sort(privateErasedIDs)
			privateErasedIDs = slices.Compact(privateErasedIDs)

			ts, tsRaw, err := buildSignedErasure(privateErasedIDs)
			if err != nil {
				return err
			}
			// Fail-closed cryptographic verification BEFORE writing tombstone or scrubbing session plaintext!
			if len(ctrls) > 0 {
				if _, vErr := ParseErasureV1BytesForEntity(tsRaw, cfg.EntityID, ctrls, pubkeys); vErr != nil {
					return vErr
				}
			}
			if err := tx.WritePrivatePlane(ts.RelPath, tsRaw, "purge-private-tombstone", true); err != nil && !errors.Is(err, store.ErrAlreadyExists) {
				return err
			}
			for _, su := range sessionUpdates {
				if err := tx.WritePrivatePlane(su.relPath, su.data, "purge-session", false); err != nil {
					return err
				}
			}
			res.PrivateTombstone = ts.RelPath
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

		// (b) Wipe all derived caches under PrivateRoot/local/ (and legacy CachePath).
		res.CachesCleared += clearDerivedCachesDir(filepath.Join(h.PrivatePath(), "local"))
		if cp := h.CachePath(); cp != "" && cp != filepath.Join(h.PrivatePath(), "local") {
			res.CachesCleared += clearDerivedCachesDir(cp)
		}

		// (b2) Delete gitignored derived Markdown views under .sula-bio/views/*.md via h.Root().
		res.ViewsCleared = clearViewsDir(h.Root())

		// (c) Clear HeaderSHA in PrivateRoot/cursors/.
		res.CursorsCleared = scrubCursorsDir(filepath.Join(h.PrivatePath(), "cursors"))

		// (d) Wipe matching raw records in $SULA_BIO_DATA/spool/, spool/cursors/, and @host unattributed_inbox/.
		if !in.SkipSpoolScrub {
			spoolDir := strings.TrimSpace(in.SpoolDir)
			if spoolDir == "" {
				if dd := store.DefaultDataDir(""); dd != "" {
					spoolDir = filepath.Join(dd, "spool")
				}
			}
			for _, id := range sharedErasedIDs {
				spoolRefs[id] = true
			}
			if spoolDir != "" {
				res.CursorsCleared += scrubSpoolCursorsDir(filepath.Join(spoolDir, "cursors"), purgedConvIDs, spoolRefs)
				res.SpoolCleared = scrubSpoolDir(spoolDir, spoolRefs)
			}
			res.InboxCleared = scrubUnattributedInboxes(h, in.HostInboxDir, spoolRefs)
		}

		return nil
	})
	if err != nil {
		return res, err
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

func clearDerivedCachesDir(dir string) int {
	if dir == "" {
		return 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	cleared := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err == nil {
			cleared++
		}
	}
	return cleared
}

func scrubCursorsDir(dir string) int {
	if dir == "" {
		return 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	cleared := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var obj map[string]any
		if json.Unmarshal(raw, &obj) != nil {
			if os.Remove(p) == nil {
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
			if out, err := json.Marshal(obj); err == nil {
				_ = store.WriteFileAtomic(p, append(out, '\n'), 0o600)
				cleared++
			}
		}
	}
	return cleared
}

func scrubSpoolDir(spoolDir string, targets map[string]bool) int {
	if spoolDir == "" || len(targets) == 0 {
		return 0
	}
	if st, err := os.Stat(spoolDir); err != nil || !st.IsDir() {
		return 0
	}
	cleared := 0
	_ = filepath.WalkDir(spoolDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".jsonl") && !strings.HasSuffix(d.Name(), ".json") {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		matched := false
		for t := range targets {
			if t != "" && bytes.Contains(raw, []byte(t)) {
				matched = true
				break
			}
		}
		if !matched {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".json") {
			if os.Remove(p) == nil {
				cleared++
			}
			return nil
		}
		var kept bytes.Buffer
		sc := bufio.NewScanner(bytes.NewReader(raw))
		sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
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
				cleared++
				continue
			}
			kept.Write(line)
			kept.WriteByte('\n')
		}
		if kept.Len() == 0 {
			_ = os.Remove(p)
		} else {
			_ = store.WriteFileAtomic(p, kept.Bytes(), 0o600)
		}
		return nil
	})
	return cleared
}

func clearViewsDir(root *os.Root) int {
	if root == nil {
		return 0
	}
	vDir, err := root.Open("views")
	if err != nil {
		return 0
	}
	entries, err := vDir.ReadDir(-1)
	_ = vDir.Close()
	if err != nil {
		return 0
	}
	cleared := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
			continue
		}
		rel := path.Join("views", e.Name())
		st, lErr := root.Lstat(rel)
		if lErr != nil || !st.Mode().IsRegular() {
			continue
		}
		if root.Remove(rel) == nil {
			cleared++
		}
	}
	return cleared
}

func scrubSpoolCursorsDir(dir string, purgedConvIDs, targets map[string]bool) int {
	if dir == "" {
		return 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	cleared := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		raw, err := store.ReadRegular(p)
		if err != nil {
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
			if out, err := json.Marshal(obj); err == nil {
				_ = store.WriteFileAtomic(p, append(out, '\n'), 0o600)
				cleared++
			}
		}
	}
	return cleared
}

func scrubUnattributedInboxes(h *store.Home, explicitInboxDir string, targets map[string]bool) int {
	if len(targets) == 0 {
		return 0
	}
	var dirs []string
	addDir := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		d = filepath.Clean(d)
		if !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	addDir(explicitInboxDir)
	if h != nil && h.PrivatePath() != "" {
		addDir(filepath.Join(h.PrivatePath(), "unattributed_inbox"))
	}
	if uh, err := os.UserHomeDir(); err == nil && strings.TrimSpace(uh) != "" {
		hostLedger := filepath.Join(uh, ".sula-bio")
		if st, sErr := os.Lstat(hostLedger); sErr == nil && st.IsDir() {
			addDir(filepath.Join(hostLedger, "private", "unattributed_inbox"))
			if res, rErr := store.ResolvePrivateRootForLedger(hostLedger, "", "", "", uh); rErr == nil && res.Path != "" {
				addDir(filepath.Join(res.Path, "unattributed_inbox"))
			}
		}
	}
	cleared := 0
	for _, inboxDir := range dirs {
		st, err := os.Lstat(inboxDir)
		if err != nil || !st.IsDir() {
			continue
		}
		root, err := store.OpenDirPinned(inboxDir)
		if err != nil {
			continue
		}
		for ref := range targets {
			if ref == "" || strings.ContainsAny(ref, `/\`) || ref == "." || ref == ".." {
				continue
			}
			name := ref + ".json"
			if fst, fErr := root.Lstat(name); fErr == nil && fst.Mode().IsRegular() {
				if root.Remove(name) == nil {
					cleared++
				}
			}
		}
		// Also remove any .json inbox record whose body mentions a purged turn_id/spool_ref.
		if dirF, oErr := root.Open("."); oErr == nil {
			entries, _ := dirF.ReadDir(-1)
			_ = dirF.Close()
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
					continue
				}
				raw, rErr := store.ReadRegularBounded(root, e.Name(), 4<<20)
				if rErr != nil {
					continue
				}
				for ref := range targets {
					if ref != "" && bytes.Contains(raw, []byte(ref)) {
						if root.Remove(e.Name()) == nil {
							cleared++
						}
						break
					}
				}
			}
		}
		_ = root.Close()
	}
	return cleared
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
