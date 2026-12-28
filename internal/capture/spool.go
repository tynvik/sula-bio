package capture

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// SpoolRecordFormat identifies a host-spooled turn record.
	SpoolRecordFormat = "sula-bio/spool-record@1"

	// Owner-locked retention defaults (SPEC-1.0 §7.4 & EXECUTION-PLAN-1.0 §6):
	DefaultProjectedRetentionDays    = 7
	DefaultUnattributedRetentionDays = 90
	DefaultUnattributedWarnDays      = 45

	maxSpoolInboxFileBytes = 16 << 20 // 16 MiB cap for spool/inbox & spool records
)

// SpoolStatus describes the attribution lifecycle of a host-spooled turn.
const (
	SpoolStatusPending                    = "pending"
	SpoolStatusProjected                  = "projected"
	SpoolStatusOwnerless                  = "ownerless"
	SpoolStatusUnowned                    = "unowned"
	SpoolStatusUnresolved                 = "unresolved"
	SpoolStatusUnattributed               = "unattributed" // legacy v1.0-v1.1.3; re-classified on next epoch
	SpoolStatusUnattributedTenantConflict = "unattributed_tenant_conflict"
)

func isUndecidedSpoolStatus(s string) bool {
	switch s {
	case SpoolStatusUnowned, SpoolStatusUnresolved, SpoolStatusUnattributed, SpoolStatusUnattributedTenantConflict:
		return true
	default:
		return false
	}
}

func isDecidedSpoolStatus(s string) bool {
	return s == SpoolStatusProjected || s == SpoolStatusOwnerless
}

// SpoolPathProof stores non-reversible SHA-256 ancestor/worktree path hashes
// computed from raw turn paths BEFORE per-segment secret redaction (S0-2).
// This keeps persisted CWD/WorkspaceURIs/PathsTouched 100% redacted while
// preserving exact attrib@1 matching even when workspace paths contain
// high-entropy directory names (e.g. macOS /var/folders/... or UUID folders).
type SpoolPathProof struct {
	CWDHashes                   []string `json:"cwd_hashes,omitempty"`
	CWDGitCommonHash            string   `json:"cwd_git_common_hash,omitempty"`
	WorkspaceHashes             []string `json:"workspace_hashes,omitempty"`
	WorkspaceGitCommonHashes    []string `json:"workspace_git_common_hashes,omitempty"`
	PathsTouchedHashes          []string `json:"paths_touched_hashes,omitempty"`
	PathsTouchedGitCommonHashes []string `json:"paths_touched_git_common_hashes,omitempty"`
	LinkedEntityIDs             []string `json:"linked_entity_ids,omitempty"`
}

// SpoolRecord wraps one sanitized TurnV1 in the host-level spool ($SULA_BIO_DATA/spool/records/).
// SpoolRef is ALWAYS a fresh 128-bit CSPRNG hex string — NEVER a hash of raw content.
type SpoolRecord struct {
	Format                string            `json:"format"`
	SpoolRef              string            `json:"spool_ref"`
	SpooledAt             string            `json:"spooled_at"`
	SourceTier            string            `json:"source_tier"` // "tier-a" | "tier-b" | "tier-c" | "tier-d"
	Adapter               string            `json:"adapter,omitempty"`
	SourceFile            string            `json:"source_file,omitempty"`
	Status                string            `json:"status"`
	ProjectedAt           string            `json:"projected_at,omitempty"`
	ProjectedEntities     map[string]string `json:"projected_entities,omitempty"`     // eid2 -> turn_id (sk-...)
	PendingPurgeEntities  map[string]string `json:"pending_purge_entities,omitempty"` // eid2 -> turn_id awaiting reattribute purge
	AssignedBy            string            `json:"assigned_by,omitempty"`            // "manual" when set by spool assign
	ManualEntityID        string            `json:"manual_entity_id,omitempty"`       // target entity_id for manual assignment
	LastAttribRule        string            `json:"last_attrib_rule,omitempty"`
	LastAttribFingerprint string            `json:"last_attrib_fingerprint,omitempty"`
	ConflictCode          string            `json:"conflict_code,omitempty"`
	ConflictTenants       []string          `json:"conflict_tenants,omitempty"`
	CandidateEntities     []string          `json:"candidate_entities,omitempty"`
	UnownedGitHash        string            `json:"unowned_git_hash,omitempty"`
	DismissedAt           string            `json:"dismissed_at,omitempty"`
	RedactionCount        int               `json:"redaction_count,omitempty"`
	PathProof             *SpoolPathProof   `json:"path_proof,omitempty"`
	Turn                  TurnV1            `json:"turn"`
}

func pathMatchHash(p string) string {
	return store.PathMatchHash(p)
}

func collectPathProofHashes(resolved, userHome string) ([]string, string, string) {
	if resolved == "" {
		return nil, "", ""
	}
	// On macOS, avoid triggering kernel __open / TCC prompts or external-volume
	// hangs on protected user subtrees or /Volumes/* during background spooling.
	if store.IsDarwinRestrictedOrExternalPath(resolved, userHome) {
		return store.LexicalAncestorPathHashes(resolved, userHome), "", ""
	}
	hashes := store.AncestorPathHashes(resolved, userHome)
	gitHash := ""
	linkedEID := ""
	// Only stamp live spool-time git common dir / in-tree link when resolved
	// itself (or its parent if resolved is an existing regular file) exists on disk.
	// Deleted paths rely on temporal Witness [ib, t] or explicit tree Links.
	if st, err := os.Stat(resolved); err == nil {
		probe := resolved
		if !st.IsDir() {
			probe = filepath.Dir(resolved)
		}
		gs := store.InspectGitWorktreeState(probe)
		if gs.IsGit && gs.GitCommonDir != "" {
			gitHash = pathMatchHash(store.CanonicalPath(gs.GitCommonDir))
		}
		if linkDir, _, found := route.FindWorkspaceLink(probe, userHome); found {
			if link, _, err := route.VerifyWorkspaceLink(linkDir, userHome); err == nil && link.EntityID != "" {
				linkedEID = link.EntityID
			}
		}
	}
	return dedupeStrings(hashes), gitHash, linkedEID
}

func buildSpoolPathProof(rawTurn TurnV1) *SpoolPathProof {
	return buildSpoolPathProofWithHome(rawTurn, "")
}

func buildSpoolPathProofWithHome(rawTurn TurnV1, userHome string) *SpoolPathProof {
	if strings.TrimSpace(userHome) == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			userHome = uh
		}
	}
	var proof SpoolPathProof
	var linked []string

	safeResolve := func(raw string) string {
		lex := resolveWorkspacePathLexical(raw)
		if lex == "" {
			return ""
		}
		if store.IsDarwinRestrictedOrExternalPath(lex, userHome) {
			return lex
		}
		return store.CanonicalPath(lex)
	}

	resolvedCWD := ""
	if strings.TrimSpace(rawTurn.CWD) != "" {
		resolvedCWD = safeResolve(rawTurn.CWD)
		if resolvedCWD != "" {
			h, gh, le := collectPathProofHashes(resolvedCWD, userHome)
			proof.CWDHashes = h
			proof.CWDGitCommonHash = gh
			if le != "" {
				linked = append(linked, le)
			}
		}
	}
	for _, rawURI := range rawTurn.WorkspaceURIs {
		if wp := safeResolve(rawURI); wp != "" {
			h, gh, le := collectPathProofHashes(wp, userHome)
			proof.WorkspaceHashes = append(proof.WorkspaceHashes, h...)
			if gh != "" {
				proof.WorkspaceGitCommonHashes = append(proof.WorkspaceGitCommonHashes, gh)
			}
			if le != "" {
				linked = append(linked, le)
			}
		}
	}
	for _, pt := range rawTurn.PathsTouched {
		pt = strings.TrimSpace(pt)
		if pt == "" {
			continue
		}
		var lex string
		if strings.HasPrefix(strings.ToLower(pt), "file://") {
			lex = resolveWorkspacePathLexical(pt)
		} else if filepath.IsAbs(pt) || store.HasWindowsDrivePrefix(pt) {
			lex = store.LexicalPath(pt)
		} else if resolvedCWD != "" {
			lex = store.LexicalPath(filepath.Join(resolvedCWD, filepath.FromSlash(pt)))
		}
		if lex == "" {
			continue
		}
		rp := lex
		if !store.IsDarwinRestrictedOrExternalPath(lex, userHome) {
			rp = store.CanonicalPath(lex)
		}
		if rp != "" {
			h, gh, le := collectPathProofHashes(rp, userHome)
			proof.PathsTouchedHashes = append(proof.PathsTouchedHashes, h...)
			if gh != "" {
				proof.PathsTouchedGitCommonHashes = append(proof.PathsTouchedGitCommonHashes, gh)
			}
			if le != "" {
				linked = append(linked, le)
			}
		}
	}
	proof.WorkspaceHashes = dedupeStrings(proof.WorkspaceHashes)
	proof.WorkspaceGitCommonHashes = dedupeStrings(proof.WorkspaceGitCommonHashes)
	proof.PathsTouchedHashes = dedupeStrings(proof.PathsTouchedHashes)
	proof.PathsTouchedGitCommonHashes = dedupeStrings(proof.PathsTouchedGitCommonHashes)
	proof.LinkedEntityIDs = dedupeStrings(linked)
	if len(proof.CWDHashes) == 0 && proof.CWDGitCommonHash == "" &&
		len(proof.WorkspaceHashes) == 0 && len(proof.WorkspaceGitCommonHashes) == 0 &&
		len(proof.PathsTouchedHashes) == 0 && len(proof.PathsTouchedGitCommonHashes) == 0 &&
		len(proof.LinkedEntityIDs) == 0 {
		return nil
	}
	return &proof
}

func mergeSpoolPathProof(old, incoming *SpoolPathProof) *SpoolPathProof {
	if old == nil {
		return incoming
	}
	if incoming == nil {
		return old
	}
	merged := SpoolPathProof{
		CWDHashes:                   dedupeStrings(append(append([]string(nil), old.CWDHashes...), incoming.CWDHashes...)),
		CWDGitCommonHash:            old.CWDGitCommonHash,
		WorkspaceHashes:             dedupeStrings(append(append([]string(nil), old.WorkspaceHashes...), incoming.WorkspaceHashes...)),
		WorkspaceGitCommonHashes:    dedupeStrings(append(append([]string(nil), old.WorkspaceGitCommonHashes...), incoming.WorkspaceGitCommonHashes...)),
		PathsTouchedHashes:          dedupeStrings(append(append([]string(nil), old.PathsTouchedHashes...), incoming.PathsTouchedHashes...)),
		PathsTouchedGitCommonHashes: dedupeStrings(append(append([]string(nil), old.PathsTouchedGitCommonHashes...), incoming.PathsTouchedGitCommonHashes...)),
		LinkedEntityIDs:             dedupeStrings(append(append([]string(nil), old.LinkedEntityIDs...), incoming.LinkedEntityIDs...)),
	}
	if incoming.CWDGitCommonHash != "" {
		merged.CWDGitCommonHash = incoming.CWDGitCommonHash
	}
	return &merged
}

// SpoolPaths resolves standard host-level spool subdirectories under hostDataDir.
// Never inside a tracked workspace (SPEC-1.0 §7.3).
type SpoolPaths struct {
	Root         string
	Inbox        string
	Records      string
	Cursors      string
	Unattributed string
	MCPTraces    string
	HealthFile   string
	WitnessFile  string
}

// ResolveSpoolPaths returns deterministic host spool paths under hostDataDir
// (falling back to store.DefaultDataDir(userHome)).
func ResolveSpoolPaths(hostDataDir, userHome string) (SpoolPaths, error) {
	dd := strings.TrimSpace(hostDataDir)
	if dd == "" {
		dd = store.DefaultDataDir(userHome)
	}
	if dd == "" {
		return SpoolPaths{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: "cannot resolve SULA_BIO_DATA directory for host spool"}
	}
	root := filepath.Join(filepath.Clean(dd), "spool")
	return SpoolPaths{
		Root:         root,
		Inbox:        filepath.Join(root, "inbox"),
		Records:      filepath.Join(root, "records"),
		Cursors:      filepath.Join(root, "cursors"),
		Unattributed: filepath.Join(root, "unattributed"),
		MCPTraces:    filepath.Join(root, "mcp"),
		HealthFile:   filepath.Join(root, "health.json"),
		WitnessFile:  filepath.Join(root, "mcp", "witness.jsonl"),
	}, nil
}

func (sp SpoolPaths) ensureDirs() error {
	for _, dir := range []string{sp.Root, sp.Inbox, sp.Records, sp.Cursors, sp.Unattributed} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// TurnDedupKey returns a structural (non-content) identity key for a turn.
func TurnDedupKey(t TurnV1) string {
	return t.Client + "\x00" + t.ConversationID + "\x00" + fmt.Sprintf("%d", t.TurnIndex)
}

// ListSpoolRecords reads all valid SpoolRecords from $SULA_BIO_DATA/spool/records/.
func ListSpoolRecords(sp SpoolPaths) ([]SpoolRecord, error) {
	entries, err := os.ReadDir(sp.Records)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	recordsRoot, err := store.OpenDirPinned(sp.Records)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer recordsRoot.Close()
	var out []SpoolRecord
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		raw, err := store.ReadRegularBounded(recordsRoot, e.Name(), maxSpoolInboxFileBytes)
		if err != nil {
			continue
		}
		var rec SpoolRecord
		if json.Unmarshal(raw, &rec) != nil || rec.SpoolRef == "" {
			continue
		}
		out = append(out, rec)
	}
	slices.SortFunc(out, func(a, b SpoolRecord) int {
		if n := strings.Compare(a.SpooledAt, b.SpooledAt); n != 0 {
			return n
		}
		if n := strings.Compare(a.Turn.TS, b.Turn.TS); n != 0 {
			return n
		}
		if a.Turn.TurnIndex != b.Turn.TurnIndex {
			if a.Turn.TurnIndex < b.Turn.TurnIndex {
				return -1
			}
			return 1
		}
		return strings.Compare(a.SpoolRef, b.SpoolRef)
	})
	return out, nil
}

// SaveSpoolRecord atomically persists rec to $SULA_BIO_DATA/spool/records/<spool_ref>.json
// and invalidates spool_index.json so standalone mutations are always observed.
func SaveSpoolRecord(sp SpoolPaths, rec SpoolRecord) error {
	if err := saveSpoolRecordLocked(sp, rec); err != nil {
		return err
	}
	invalidateSpoolIndex(sp)
	return nil
}

func saveSpoolRecordRaw(sp SpoolPaths, rec SpoolRecord) error {
	if err := sp.ensureDirs(); err != nil {
		return err
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dst := filepath.Join(sp.Records, rec.SpoolRef+".json")
	if err := store.WriteFileAtomic(dst, raw, 0o600); err != nil {
		return err
	}
	// Mirror or remove from unattributed inbox view based on status.
	unattribPath := filepath.Join(sp.Unattributed, rec.SpoolRef+".json")
	if isUndecidedSpoolStatus(rec.Status) {
		_ = store.WriteFileAtomic(unattribPath, raw, 0o600)
	} else {
		_ = os.Remove(unattribPath)
	}
	return nil
}

// EnqueueTurns sanitizes turns, deduplicates against existing spool records by
// structural (client, conversation_id, turn_index) key, mints a fresh CSPRNG
// 128-bit spool_ref for each new turn, and persists them to host spool.
func EnqueueTurns(sp SpoolPaths, turns []TurnV1, tier, adapterName, sourceFile string, pol redact.Policy, now time.Time, dryRun bool) (added []SpoolRecord, skipped int, redactions int, err error) {
	return EnqueueTurnsWithHome(sp, turns, tier, adapterName, sourceFile, "", pol, now, dryRun)
}

// EnqueueTurnsWithHome is EnqueueTurns with explicit userHome for $HOME boundary enforcement.
func EnqueueTurnsWithHome(sp SpoolPaths, turns []TurnV1, tier, adapterName, sourceFile, userHome string, pol redact.Policy, now time.Time, dryRun bool) (added []SpoolRecord, skipped int, redactions int, err error) {
	if len(turns) == 0 {
		return nil, 0, 0, nil
	}
	idx, err := loadOrBuildSpoolIndex(sp, false)
	if err != nil {
		return nil, 0, 0, err
	}
	added, skipped, redactions, err = enqueueTurnsWithIndex(sp, turns, tier, adapterName, sourceFile, userHome, pol, now, dryRun, idx)
	if err == nil && !dryRun && len(added) > 0 {
		_ = saveSpoolIndex(sp, idx)
	}
	return added, skipped, redactions, err
}

func enqueueTurnsWithIndex(sp SpoolPaths, turns []TurnV1, tier, adapterName, sourceFile, userHome string, pol redact.Policy, now time.Time, dryRun bool, idx *spoolIndex) (added []SpoolRecord, skipped int, redactions int, err error) {
	if len(turns) == 0 {
		return nil, 0, 0, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if idx == nil {
		var lErr error
		idx, lErr = loadOrBuildSpoolIndex(sp, false)
		if lErr != nil {
			return nil, 0, 0, lErr
		}
	}
	idx.ensureDedup()

	for _, rawTurn := range turns {
		pathProof := buildSpoolPathProofWithHome(rawTurn, userHome)
		cleanTurn, rCount := SanitizeTurn(rawTurn, pol, now)
		redactions += rCount
		if strings.TrimSpace(cleanTurn.PlainText()) == "" && len(cleanTurn.ToolCalls) == 0 {
			skipped++
			continue
		}
		if cleanTurn.ConversationID == "" {
			cleanTurn.ConversationID = "conv-default"
		}
		dkey := TurnDedupKey(cleanTurn)
		if ref, exists := idx.dedupRef(dkey); exists {
			ie, ok := idx.Entries[ref]
			if !ok || ie.Status == SpoolStatusProjected {
				skipped++
				continue
			}
			hasEvidence := len(cleanTurn.WorkspaceURIs) > 0 || pathProof != nil || strings.TrimSpace(cleanTurn.CWD) != "" || len(cleanTurn.PathsTouched) > 0
			if !hasEvidence {
				skipped++
				continue
			}
			oldRaw, rErr := store.ReadRegular(filepath.Join(sp.Records, ref+".json"))
			if rErr != nil {
				skipped++
				continue
			}
			var oldRec SpoolRecord
			if json.Unmarshal(oldRaw, &oldRec) != nil || oldRec.SpoolRef == "" {
				skipped++
				continue
			}
			if len(oldRec.ProjectedEntities) > 0 || oldRec.Status == SpoolStatusProjected {
				skipped++
				continue
			}
			enriched := (oldRec.PathProof == nil && pathProof != nil) ||
				(len(cleanTurn.WorkspaceURIs) > len(oldRec.Turn.WorkspaceURIs)) ||
				(strings.TrimSpace(oldRec.Turn.CWD) == "" && strings.TrimSpace(cleanTurn.CWD) != "") ||
				(len(cleanTurn.PathsTouched) > len(oldRec.Turn.PathsTouched)) ||
				(len(cleanTurn.PlainText()) > len(oldRec.Turn.PlainText()))
			if !enriched && oldRec.PathProof != nil && pathProof != nil {
				enriched = len(pathProof.WorkspaceHashes) > len(oldRec.PathProof.WorkspaceHashes) ||
					len(pathProof.WorkspaceGitCommonHashes) > len(oldRec.PathProof.WorkspaceGitCommonHashes) ||
					len(pathProof.LinkedEntityIDs) > len(oldRec.PathProof.LinkedEntityIDs) ||
					(oldRec.PathProof.CWDGitCommonHash == "" && pathProof.CWDGitCommonHash != "")
			}
			if !enriched {
				skipped++
				continue
			}
			if len(cleanTurn.WorkspaceURIs) > 0 {
				oldRec.Turn.WorkspaceURIs = dedupeStrings(append(oldRec.Turn.WorkspaceURIs, cleanTurn.WorkspaceURIs...))
			}
			if strings.TrimSpace(cleanTurn.CWD) != "" {
				oldRec.Turn.CWD = cleanTurn.CWD
			}
			if strings.TrimSpace(cleanTurn.Title) != "" {
				oldRec.Turn.Title = cleanTurn.Title
			}
			if len(cleanTurn.PathsTouched) > 0 {
				oldRec.Turn.PathsTouched = dedupeStrings(append(oldRec.Turn.PathsTouched, cleanTurn.PathsTouched...))
			}
			if len(cleanTurn.ToolCalls) > len(oldRec.Turn.ToolCalls) {
				oldRec.Turn.ToolCalls = cleanTurn.ToolCalls
			}
			if len(cleanTurn.PlainText()) > len(oldRec.Turn.PlainText()) {
				oldRec.Turn.ContentParts = cleanTurn.ContentParts
				if cleanTurn.Completeness != "" {
					oldRec.Turn.Completeness = cleanTurn.Completeness
				}
			}
			if strings.TrimSpace(oldRec.Turn.Model) == "" && strings.TrimSpace(cleanTurn.Model) != "" {
				oldRec.Turn.Model = cleanTurn.Model
			}
			if pathProof != nil {
				oldRec.PathProof = mergeSpoolPathProof(oldRec.PathProof, pathProof)
			}
			oldRec.Status = SpoolStatusPending
			oldRec.LastAttribRule = ""
			oldRec.LastAttribFingerprint = ""
			oldRec.RedactionCount = rCount
			if adapterName != "" {
				oldRec.Adapter = adapterName
			}
			if sourceFile != "" {
				oldRec.SourceFile = cursorFileKey(sourceFile)
			}
			if !dryRun {
				if _, err := saveSpoolRecordNonRegressing(sp, &oldRec); err != nil {
					return added, skipped, redactions, err
				}
				idx.putRecord(oldRec)
			}
			added = append(added, oldRec)
			continue
		}

		spoolRef, rngErr := csprngHex(16)
		if rngErr != nil {
			return added, skipped, redactions, rngErr
		}
		idx.dedup[dkey] = spoolRef
		cleanSourceFile := ""
		if sourceFile != "" {
			cleanSourceFile = cursorFileKey(sourceFile)
		}
		rec := SpoolRecord{
			Format:         SpoolRecordFormat,
			SpoolRef:       spoolRef,
			SpooledAt:      now.UTC().Format(time.RFC3339),
			SourceTier:     tier,
			Adapter:        adapterName,
			SourceFile:     cleanSourceFile,
			Status:         SpoolStatusPending,
			RedactionCount: rCount,
			PathProof:      pathProof,
			Turn:           cleanTurn,
		}
		if !dryRun {
			if err := saveSpoolRecordRaw(sp, rec); err != nil {
				return added, skipped, redactions, err
			}
			idx.putRecord(rec)
		}
		added = append(added, rec)
	}
	return added, skipped, redactions, nil
}

// InboxReport summarizes Tier A spool/inbox/ processing.
type InboxReport struct {
	FilesProcessed int `json:"files_processed"`
	FilesSkipped   int `json:"files_skipped"`
	TurnsSpooled   int `json:"turns_spooled"`
	TurnsDuplicate int `json:"turns_duplicate"`
	Redactions     int `json:"redactions"`
}

// ProcessInbox drains Tier A atomic drop-in files from $SULA_BIO_DATA/spool/inbox/
// (supporting turn@1 JSON/JSONL and OTLP-JSON, skipping *.tmp and dotfiles).
func ProcessInbox(sp SpoolPaths, pol redact.Policy, now time.Time, dryRun bool) (InboxReport, []SpoolRecord, error) {
	idx, err := loadOrBuildSpoolIndex(sp, false)
	if err != nil {
		return InboxReport{}, nil, err
	}
	rep, added, err := processInboxWithIndex(sp, "", pol, now, dryRun, idx)
	if err == nil && !dryRun && len(added) > 0 {
		_ = saveSpoolIndex(sp, idx)
	}
	return rep, added, err
}

func processInboxWithIndex(sp SpoolPaths, userHome string, pol redact.Policy, now time.Time, dryRun bool, idx *spoolIndex) (InboxReport, []SpoolRecord, error) {
	var rep InboxReport
	entries, err := os.ReadDir(sp.Inbox)
	if errors.Is(err, os.ErrNotExist) {
		return rep, nil, nil
	}
	if err != nil {
		return rep, nil, err
	}
	inboxRoot, err := store.OpenDirPinned(sp.Inbox)
	if errors.Is(err, os.ErrNotExist) {
		return rep, nil, nil
	}
	if err != nil {
		return rep, nil, err
	}
	defer inboxRoot.Close()
	var allAdded []SpoolRecord
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".tmp") {
			rep.FilesSkipped++
			continue
		}
		if !strings.HasSuffix(name, ".json") && !strings.HasSuffix(name, ".jsonl") {
			rep.FilesSkipped++
			continue
		}
		fullPath := filepath.Join(sp.Inbox, name)
		raw, rErr := store.ReadRegularBounded(inboxRoot, name, maxSpoolInboxFileBytes)
		if rErr != nil {
			rep.FilesSkipped++
			continue
		}
		turns, kind, pErr := ParseTurnOrOTLPStream(raw, now)
		if pErr != nil {
			rep.FilesSkipped++
			continue
		}
		added, dupes, redCount, eErr := enqueueTurnsWithIndex(sp, turns, "tier-a", kind, fullPath, userHome, pol, now, dryRun, idx)
		if eErr != nil {
			return rep, allAdded, eErr
		}
		rep.FilesProcessed++
		rep.TurnsSpooled += len(added)
		rep.TurnsDuplicate += dupes
		rep.Redactions += redCount
		allAdded = append(allAdded, added...)
		if !dryRun {
			_ = os.Remove(fullPath)
		}
	}
	return rep, allAdded, nil
}

// PruneReport summarizes host spool retention pruning.
type PruneReport struct {
	PrunedProjected    int `json:"pruned_projected"`
	PrunedOwnerless    int `json:"pruned_ownerless,omitempty"`
	PrunedUnattributed int `json:"pruned_unattributed"`
}

// PruneSpool enforces the two-clock retention policy:
//   - Decided (projected, ownerless) turns older than 7 days are pruned.
//   - Undecided (unowned, unresolved, unattributed_tenant_conflict, legacy unattributed) turns older than 90 days are pruned.
func PruneSpool(sp SpoolPaths, now time.Time, dryRun bool) (PruneReport, error) {
	idx, err := loadOrBuildSpoolIndex(sp, false)
	if err != nil {
		return PruneReport{}, err
	}
	rep, changed, err := pruneSpoolWithIndex(sp, now, dryRun, idx)
	if err == nil && !dryRun && changed {
		_ = saveSpoolIndex(sp, idx)
	}
	return rep, err
}

func pruneSpoolWithIndex(sp SpoolPaths, now time.Time, dryRun bool, idx *spoolIndex) (PruneReport, bool, error) {
	var rep PruneReport
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if idx == nil {
		var lErr error
		idx, lErr = loadOrBuildSpoolIndex(sp, false)
		if lErr != nil {
			return rep, false, lErr
		}
	}
	decidedCutoff := now.Add(-time.Duration(DefaultProjectedRetentionDays) * 24 * time.Hour)
	undecidedCutoff := now.Add(-time.Duration(DefaultUnattributedRetentionDays) * 24 * time.Hour)

	prunedRefs := make(map[string]bool)
	changed := false
	for ref, ie := range idx.Entries {
		var ts time.Time
		if ie.Status == SpoolStatusProjected && ie.ProjectedAt != "" {
			ts, _ = time.Parse(time.RFC3339, ie.ProjectedAt)
		} else if ie.Status == SpoolStatusOwnerless && ie.DismissedAt != "" {
			ts, _ = time.Parse(time.RFC3339, ie.DismissedAt)
		}
		if ts.IsZero() {
			ts, _ = time.Parse(time.RFC3339, ie.SpooledAt)
		}
		if ts.IsZero() {
			continue
		}
		shouldPrune := false
		switch ie.Status {
		case SpoolStatusProjected:
			if ts.Before(decidedCutoff) {
				shouldPrune = true
				rep.PrunedProjected++
			}
		case SpoolStatusOwnerless:
			if ts.Before(decidedCutoff) {
				shouldPrune = true
				rep.PrunedOwnerless++
			}
		case SpoolStatusPending, SpoolStatusUnowned, SpoolStatusUnresolved, SpoolStatusUnattributed, SpoolStatusUnattributedTenantConflict:
			if ts.Before(undecidedCutoff) {
				shouldPrune = true
				rep.PrunedUnattributed++
				prunedRefs[ref] = true
			}
		}
		if shouldPrune && !dryRun {
			_ = os.Remove(filepath.Join(sp.Records, ref+".json"))
			_ = os.Remove(filepath.Join(sp.Unattributed, ref+".json"))
			idx.deleteRef(ref)
			changed = true
		}
	}

	// Enforce 90-day retention cap on any sibling PrivateRoot/unattributed_inbox/
	// copies stored under the same host data dir (SPEC-1.0 §7.4.6).
	dataPrivateRoot := filepath.Join(filepath.Dir(sp.Root), "private")
	if privDirs, pErr := os.ReadDir(dataPrivateRoot); pErr == nil {
		for _, pd := range privDirs {
			if !pd.IsDir() {
				continue
			}
			extra, _ := pruneHostUnattributedInboxWithIndex(filepath.Join(dataPrivateRoot, pd.Name()), now, dryRun, idx)
			// Only add count for items not already counted in prunedRefs.
			if extra > 0 && len(prunedRefs) == 0 {
				rep.PrunedUnattributed += extra
			}
		}
	}
	return rep, changed, nil
}

// PruneHostUnattributedInbox enforces the 90-day retention cap (SPEC-1.0 §7.4.6)
// on stale <spool_ref>.json files inside @host's PrivateRoot/unattributed_inbox/.
func PruneHostUnattributedInbox(hostPrivatePath string, now time.Time, dryRun bool) (int, error) {
	return pruneHostUnattributedInboxInternal(hostPrivatePath, now, dryRun, nil)
}

func pruneHostUnattributedInboxInternal(hostPrivatePath string, now time.Time, dryRun bool, alreadyCounted map[string]bool) (int, error) {
	if strings.TrimSpace(hostPrivatePath) == "" {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	inboxDir := filepath.Join(hostPrivatePath, "unattributed_inbox")
	entries, err := os.ReadDir(inboxDir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	root, err := store.OpenDirPinned(inboxDir)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	cutoff := now.Add(-time.Duration(DefaultUnattributedRetentionDays) * 24 * time.Hour)
	pruned := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
			continue
		}
		var ts time.Time
		if raw, rErr := store.ReadRegularBounded(root, name, maxSpoolInboxFileBytes); rErr == nil {
			var rec SpoolRecord
			if json.Unmarshal(raw, &rec) == nil && rec.SpooledAt != "" {
				ts, _ = time.Parse(time.RFC3339, rec.SpooledAt)
			}
		}
		if ts.IsZero() {
			if info, iErr := e.Info(); iErr == nil {
				ts = info.ModTime().UTC()
			}
		}
		if ts.IsZero() || !ts.Before(cutoff) {
			continue
		}
		ref := strings.TrimSuffix(name, ".json")
		if !dryRun {
			_ = os.Remove(filepath.Join(inboxDir, name))
		}
		if alreadyCounted == nil || !alreadyCounted[ref] {
			pruned++
		}
	}
	return pruned, nil
}
