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
	SpoolStatusUnattributed               = "unattributed"
	SpoolStatusUnattributedTenantConflict = "unattributed_tenant_conflict"
)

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
	ProjectedEntities     map[string]string `json:"projected_entities,omitempty"` // eid2 -> turn_id (sk-...)
	LastAttribRule        string            `json:"last_attrib_rule,omitempty"`
	LastAttribFingerprint string            `json:"last_attrib_fingerprint,omitempty"`
	ConflictCode          string            `json:"conflict_code,omitempty"`
	ConflictTenants       []string          `json:"conflict_tenants,omitempty"`
	CandidateEntities     []string          `json:"candidate_entities,omitempty"`
	RedactionCount        int               `json:"redaction_count,omitempty"`
	Turn                  TurnV1            `json:"turn"`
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

// SaveSpoolRecord atomically persists rec to $SULA_BIO_DATA/spool/records/<spool_ref>.json.
func SaveSpoolRecord(sp SpoolPaths, rec SpoolRecord) error {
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
	if rec.Status == SpoolStatusUnattributed || rec.Status == SpoolStatusUnattributedTenantConflict {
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
	if len(turns) == 0 {
		return nil, 0, 0, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	existing, err := ListSpoolRecords(sp)
	if err != nil {
		return nil, 0, 0, err
	}
	seen := make(map[string]bool, len(existing))
	for _, rec := range existing {
		seen[TurnDedupKey(rec.Turn)] = true
	}

	for _, rawTurn := range turns {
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
		if seen[dkey] {
			skipped++
			continue
		}
		seen[dkey] = true

		spoolRef, rngErr := csprngHex(16)
		if rngErr != nil {
			return added, skipped, redactions, rngErr
		}
		rec := SpoolRecord{
			Format:         SpoolRecordFormat,
			SpoolRef:       spoolRef,
			SpooledAt:      now.UTC().Format(time.RFC3339),
			SourceTier:     tier,
			Adapter:        adapterName,
			SourceFile:     sourceFile,
			Status:         SpoolStatusPending,
			RedactionCount: rCount,
			Turn:           cleanTurn,
		}
		if !dryRun {
			if err := SaveSpoolRecord(sp, rec); err != nil {
				return added, skipped, redactions, err
			}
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
		added, dupes, redCount, eErr := EnqueueTurns(sp, turns, "tier-a", kind, fullPath, pol, now, dryRun)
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
	PrunedUnattributed int `json:"pruned_unattributed"`
}

// PruneSpool enforces the owner-locked retention policy (SPEC-1.0 §7.4):
//   - Projected raw spool turns older than 7 days are pruned.
//   - Unattributed spool turns older than 90 days are pruned.
func PruneSpool(sp SpoolPaths, now time.Time, dryRun bool) (PruneReport, error) {
	var rep PruneReport
	if now.IsZero() {
		now = time.Now().UTC()
	}
	recs, err := ListSpoolRecords(sp)
	if err != nil {
		return rep, err
	}
	projCutoff := now.Add(-time.Duration(DefaultProjectedRetentionDays) * 24 * time.Hour)
	unattribCutoff := now.Add(-time.Duration(DefaultUnattributedRetentionDays) * 24 * time.Hour)

	prunedRefs := make(map[string]bool)
	for _, rec := range recs {
		var ts time.Time
		if rec.Status == SpoolStatusProjected && rec.ProjectedAt != "" {
			ts, _ = time.Parse(time.RFC3339, rec.ProjectedAt)
		}
		if ts.IsZero() {
			ts, _ = time.Parse(time.RFC3339, rec.SpooledAt)
		}
		if ts.IsZero() {
			continue
		}
		shouldPrune := false
		switch rec.Status {
		case SpoolStatusProjected:
			if ts.Before(projCutoff) {
				shouldPrune = true
				rep.PrunedProjected++
			}
		case SpoolStatusUnattributed, SpoolStatusUnattributedTenantConflict:
			if ts.Before(unattribCutoff) {
				shouldPrune = true
				rep.PrunedUnattributed++
				prunedRefs[rec.SpoolRef] = true
			}
		}
		if shouldPrune && !dryRun {
			_ = os.Remove(filepath.Join(sp.Records, rec.SpoolRef+".json"))
			_ = os.Remove(filepath.Join(sp.Unattributed, rec.SpoolRef+".json"))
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
			extra, _ := pruneHostUnattributedInboxInternal(filepath.Join(dataPrivateRoot, pd.Name()), now, dryRun, prunedRefs)
			rep.PrunedUnattributed += extra
		}
	}
	return rep, nil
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
