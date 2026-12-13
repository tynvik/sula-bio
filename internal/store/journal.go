package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	// JournalRecordFormat is the Standard 1.0 WAL record format (SPEC-1.0 §3.4).
	JournalRecordFormat = "sula-bio/journal-rec@1"

	JournalStatusCommitted = "committed"
	JournalStatusStaged    = "staged"
	JournalStatusPending   = "pending"
	JournalStatusApplied   = "applied"

	WarnJournalUnpublished = "W_JOURNAL_UNPUBLISHED"
	WarnForgedOrForeign    = "W_FORGED_OR_FOREIGN"
)

var sha256DigestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// JournalRecord represents a single line in PrivateRoot/journal/<YYYY-MM>.jsonl.
// Struct fields are ordered lexicographically by JSON key name so compact
// encoding with SetEscapeHTML(false) produces Restricted JCS.
type JournalRecord struct {
	EID       string `json:"eid"`
	Format    string `json:"format"`
	GitBranch string `json:"git_branch,omitempty"`
	GitDir    string `json:"git_dir,omitempty"`
	GitHead   string `json:"git_head,omitempty"`
	Published bool   `json:"published"`
	RawB64    string `json:"raw_b64"`
	RelPath   string `json:"rel_path"`
	Seal      string `json:"seal"`
	Status    string `json:"status"`
	TS        string `json:"ts"`
	Worktree  string `json:"worktree,omitempty"`
}

// JournalScope identifies the active worktree and Git checkout context used to
// scope WAL unpublished detection and recovery without cross-branch or
// multi-worktree bleed.
type JournalScope struct {
	Worktree  string
	GitDir    string
	GitBranch string
	GitHead   string
	IsGit     bool
	Detached  bool
	InOp      string
}

// ScopeForHome returns the current worktree and Git checkout scope for h.
func ScopeForHome(h *Home) JournalScope {
	if h == nil {
		return JournalScope{}
	}
	gs := h.GitState()
	return JournalScope{
		Worktree:  CanonicalPath(h.EntityRoot()),
		GitDir:    gs.GitDir,
		GitBranch: gs.Branch,
		GitHead:   gs.HeadSHA,
		IsGit:     gs.IsGit,
		Detached:  gs.Detached,
		InOp:      gs.InProgressOp,
	}
}

// DetachedHeadError is returned when a Shared-Plane write occurs while the
// enclosing Git worktree is on a detached HEAD or mid-rebase/merge/bisect.
// The payload has already been durably staged in PrivateRoot/journal/ as pending.
type DetachedHeadError struct {
	Status       string `json:"status"` // "journaled"
	Reason       string `json:"reason"` // "E_DETACHED_HEAD"
	RelPath      string `json:"rel_path,omitempty"`
	Seal         string `json:"seal,omitempty"`
	JournalFile  string `json:"journal_file,omitempty"`
	ShortSHA     string `json:"short_sha,omitempty"`
	InProgressOp string `json:"in_progress_op,omitempty"`
}

func (e *DetachedHeadError) Error() string {
	if e.InProgressOp != "" {
		return fmt.Sprintf("E_DETACHED_HEAD: %s in progress; shared-plane write staged in journal as pending", e.InProgressOp)
	}
	if e.ShortSHA != "" {
		return fmt.Sprintf("E_DETACHED_HEAD: detached @ %s; shared-plane write staged in journal as pending", e.ShortSHA)
	}
	return "E_DETACHED_HEAD: detached HEAD; shared-plane write staged in journal as pending"
}

// RecoverResult summarizes an explicit `sula-bio recover` run.
type RecoverResult struct {
	Restored []string `json:"restored"`
	Skipped  []string `json:"skipped,omitempty"`
	Count    int      `json:"count"`
}

// JournalApplyResult summarizes an explicit `sula-bio journal apply` run.
type JournalApplyResult struct {
	Applied        []string `json:"applied"`
	AlreadyPresent []string `json:"already_present,omitempty"`
	Count          int      `json:"count"`
}

// ProvenanceFinding describes a shared-plane record flagged by `doctor --provenance`.
type ProvenanceFinding struct {
	Code    string `json:"code"` // W_FORGED_OR_FOREIGN
	RelPath string `json:"rel_path"`
	Seal    string `json:"seal,omitempty"`
	Reason  string `json:"reason"`
}

// isJournaledSharedRel reports whether rel (canonical '/' relative to SharedRoot)
// is a Shared-Plane truth record that must be logged to PrivateRoot/journal/.
func isJournaledSharedRel(rel string) bool {
	return strings.HasPrefix(rel, "entries/") ||
		strings.HasPrefix(rel, "laws/") ||
		strings.HasPrefix(rel, "erasures/") ||
		strings.HasPrefix(rel, "controllers/") ||
		strings.HasPrefix(rel, "proposals/") ||
		strings.HasPrefix(rel, "signals/")
}

// ComputeRawSeal returns the canonical "sha256:<64hex>" digest of raw bytes.
func ComputeRawSeal(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ExtractEmbeddedSeal inspects a shared-plane record (frontmatter Markdown or
// JSON) for an embedded "seal" or "event_hash" digest matching sha256:<64hex>.
func ExtractEmbeddedSeal(raw []byte) string {
	if bytes.HasPrefix(raw, []byte("---\n")) {
		end := bytes.Index(raw[4:], []byte("\n---\n"))
		if end > 0 {
			hdr := string(raw[4 : 4+end])
			for line := range strings.SplitSeq(hdr, "\n") {
				if v, ok := strings.CutPrefix(line, "seal: "); ok {
					var s string
					if json.Unmarshal([]byte(v), &s) == nil && sha256DigestRe.MatchString(s) {
						return s
					}
					v = strings.Trim(v, `"`)
					if sha256DigestRe.MatchString(v) {
						return v
					}
				}
			}
		}
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var obj map[string]any
		if json.Unmarshal(trimmed, &obj) == nil {
			for _, key := range []string{"seal", "event_hash"} {
				if s, ok := obj[key].(string); ok && sha256DigestRe.MatchString(s) {
					return s
				}
			}
		}
	}
	return ""
}

// MarshalJournalRecord encodes rec as a single-line Restricted JCS JSON string
// terminated by '\n'.
func MarshalJournalRecord(rec JournalRecord) ([]byte, error) {
	if rec.Format == "" {
		rec.Format = JournalRecordFormat
	}
	if rec.TS == "" {
		rec.TS = time.Now().UTC().Format(time.RFC3339)
	}
	normRel, err := ValidateCanonicalRelPath(rec.RelPath)
	if err != nil {
		return nil, err
	}
	rec.RelPath = normRel
	if !sha256DigestRe.MatchString(rec.Seal) {
		return nil, &Error{Code: "E_INVALID_REQUEST", Message: "journal record seal must be sha256:<64hex>"}
	}
	switch rec.Status {
	case JournalStatusCommitted, JournalStatusStaged, JournalStatusPending, JournalStatusApplied:
	default:
		return nil, &Error{Code: "E_INVALID_REQUEST", Message: "invalid journal record status: " + rec.Status}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rec); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// VerifyJournalRecordDigest validates a JournalRecord and decodes its raw payload,
// verifying that rec.Seal matches either SHA-256(raw) or an embedded record seal.
func VerifyJournalRecordDigest(rec JournalRecord) ([]byte, error) {
	if rec.Format != JournalRecordFormat {
		return nil, &Error{Code: "E_CORRUPT_ENTRY", Message: "unexpected journal record format: " + rec.Format}
	}
	if _, err := ValidateCanonicalRelPath(rec.RelPath); err != nil {
		return nil, err
	}
	if !sha256DigestRe.MatchString(rec.Seal) {
		return nil, &Error{Code: "E_CORRUPT_ENTRY", Message: "malformed journal record seal"}
	}
	raw, err := base64.StdEncoding.DecodeString(rec.RawB64)
	if err != nil {
		return nil, &Error{Code: "E_CORRUPT_ENTRY", Message: "invalid journal raw_b64: " + err.Error()}
	}
	rawSeal := ComputeRawSeal(raw)
	if rawSeal == rec.Seal {
		return raw, nil
	}
	if emb := ExtractEmbeddedSeal(raw); emb != "" && emb == rec.Seal {
		return raw, nil
	}
	return nil, &Error{Code: "E_CORRUPT_ENTRY", Message: fmt.Sprintf("journal seal mismatch for %s", rec.RelPath)}
}

// AppendJournalRecord durably appends rec to PrivateRoot/journal/<YYYY-MM>.jsonl
// and fsyncs the file (and directory on creation). Returns the relative path
// inside PrivateRoot (e.g. "journal/2026-12.jsonl").
func AppendJournalRecord(privateRoot *os.Root, caps *FSCaps, rec JournalRecord) (string, error) {
	if privateRoot == nil {
		return "", &Error{Code: "E_FS_READONLY", Message: "private root unavailable for journal WAL"}
	}
	line, err := MarshalJournalRecord(rec)
	if err != nil {
		return "", err
	}
	ts, err := time.Parse(time.RFC3339Nano, rec.TS)
	if err != nil {
		ts = time.Now().UTC()
	}
	monthFile := ts.UTC().Format("2006-01") + ".jsonl"
	if err := ensurePrivateSubdir(privateRoot, "journal", caps); err != nil {
		return "", err
	}
	jDir, err := openChild(privateRoot, "journal")
	if err != nil {
		return "", err
	}
	defer jDir.Close()

	_, statErr := jDir.Lstat(monthFile)
	created := errors.Is(statErr, os.ErrNotExist)
	f, err := openAppendSyncable(jDir, monthFile, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := f.Write(line); err != nil {
		return "", err
	}
	if err := configurePermissionsForCaps(f, 0o600, -1, caps); err != nil {
		return "", err
	}
	if err := SyncFile(f, caps); err != nil {
		return "", err
	}
	if created {
		if err := SyncDir(jDir, caps); err != nil {
			return "", err
		}
	}
	return path.Join("journal", monthFile), nil
}

func ensurePrivateSubdir(privateRoot *os.Root, name string, caps *FSCaps) error {
	if _, err := privateRoot.Lstat(name); errors.Is(err, os.ErrNotExist) {
		if mkErr := privateRoot.Mkdir(name, 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return mkErr
		}
		sub, oErr := openChild(privateRoot, name)
		if oErr != nil {
			return oErr
		}
		if fd, fErr := sub.Open("."); fErr == nil {
			pErr := configurePermissionsForCaps(fd, 0o700, -1, caps)
			_ = fd.Close()
			if pErr != nil {
				_ = sub.Close()
				return pErr
			}
		}
		sErr := SyncDir(sub, caps)
		_ = sub.Close()
		if sErr != nil {
			return sErr
		}
		return SyncDir(privateRoot, caps)
	} else if err != nil {
		return err
	}
	return nil
}

// ReadJournal reads all journal/<YYYY-MM>.jsonl records from privateRoot in
// deterministic chronological filename order.
func ReadJournal(privateRoot *os.Root) ([]JournalRecord, error) {
	if privateRoot == nil {
		return nil, nil
	}
	jDir, err := openChild(privateRoot, "journal")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer jDir.Close()

	d, err := jDir.Open(".")
	if err != nil {
		return nil, err
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".jsonl") && ClassifyEntryName(e.Name()) == EntryNormal {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)

	var out []JournalRecord
	for _, name := range names {
		data, err := ReadRegularBounded(jDir, name, 32<<20)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var rec JournalRecord
			if err := json.Unmarshal(line, &rec); err != nil {
				return nil, &Error{Code: "E_CORRUPT_ENTRY", Message: fmt.Sprintf("corrupt journal line in %s: %v", name, err)}
			}
			out = append(out, rec)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// journalRecordMatchesWorktree reports whether rec originated in the same
// worktree/ledger directory as scope.
func journalRecordMatchesWorktree(rec JournalRecord, scope JournalScope) bool {
	if rec.GitDir != "" && scope.GitDir != "" {
		return SamePath(rec.GitDir, scope.GitDir)
	}
	if rec.GitDir != "" && !scope.IsGit {
		return false
	}
	if rec.Worktree != "" && scope.Worktree != "" {
		return SamePath(rec.Worktree, scope.Worktree)
	}
	return true
}

// journalRecordEligibleForUnpublished reports whether the latest worktree-local
// journal record for a missing SharedRoot path should be reported as
// W_JOURNAL_UNPUBLISHED and eligible for `sula-bio recover`.
func journalRecordEligibleForUnpublished(rec JournalRecord, scope JournalScope) bool {
	if !journalRecordMatchesWorktree(rec, scope) {
		return false
	}
	if !scope.IsGit {
		return true
	}
	// Never treat records as unpublished during detached HEAD, rebase, merge, or bisect.
	if scope.Detached || scope.InOp != "" {
		return false
	}
	// In-flight uncommitted WAL crash (published == false): recoverable on the
	// same worktree and same branch so a crashed write never bleeds across branches.
	if !rec.Published {
		if rec.GitBranch != "" && rec.GitBranch != scope.GitBranch {
			return false
		}
		return true
	}
	// Already-published record (published == true): only recoverable for
	// same-worktree untracked deletion (e.g. `git clean -fd`) before HEAD or
	// branch moves away from the write context.
	if rec.GitBranch != scope.GitBranch {
		return false
	}
	if rec.GitHead != scope.GitHead {
		return false
	}
	return true
}

// FindUnpublishedJournal returns staged/committed/applied journal records for
// eid in scope whose target rel_path is missing from sharedRoot
// (W_JOURNAL_UNPUBLISHED). Records published to another worktree or another
// branch/HEAD are excluded to prevent cross-branch contamination.
func FindUnpublishedJournal(sharedRoot, privateRoot *os.Root, eid string, scope JournalScope) ([]JournalRecord, error) {
	recs, err := ReadJournal(privateRoot)
	if err != nil || len(recs) == 0 {
		return nil, err
	}
	if scope.IsGit && (scope.Detached || scope.InOp != "") {
		return nil, nil
	}
	// Track latest non-pending record per rel_path within this worktree.
	latest := make(map[string]JournalRecord)
	var order []string
	for _, r := range recs {
		if eid != "" && r.EID != "" && r.EID != eid {
			continue
		}
		if r.Status != JournalStatusStaged && r.Status != JournalStatusCommitted && r.Status != JournalStatusApplied {
			continue
		}
		if !journalRecordMatchesWorktree(r, scope) {
			continue
		}
		if _, seen := latest[r.RelPath]; !seen {
			order = append(order, r.RelPath)
		}
		latest[r.RelPath] = r
	}
	var missing []JournalRecord
	for _, rel := range order {
		rec := latest[rel]
		if !CleanSlashRel(rec.RelPath) {
			continue
		}
		if !journalRecordEligibleForUnpublished(rec, scope) {
			continue
		}
		if _, err := sharedRoot.Lstat(rec.RelPath); errors.Is(err, os.ErrNotExist) {
			missing = append(missing, rec)
		}
	}
	return missing, nil
}

// FindPendingJournal returns journal records for eid that are still in
// status "pending" (not superseded by a subsequent "applied" or "committed"
// record for the same (rel_path, seal)).
func FindPendingJournal(privateRoot *os.Root, eid string) ([]JournalRecord, error) {
	recs, err := ReadJournal(privateRoot)
	if err != nil || len(recs) == 0 {
		return nil, err
	}
	type key struct{ rel, seal string }
	resolved := make(map[key]bool)
	for _, r := range recs {
		if eid != "" && r.EID != "" && r.EID != eid {
			continue
		}
		if r.Status == JournalStatusApplied || r.Status == JournalStatusCommitted {
			resolved[key{r.RelPath, r.Seal}] = true
		}
	}
	seenPending := make(map[key]bool)
	var pending []JournalRecord
	for _, r := range recs {
		if eid != "" && r.EID != "" && r.EID != eid {
			continue
		}
		if r.Status != JournalStatusPending {
			continue
		}
		k := key{r.RelPath, r.Seal}
		if resolved[k] || seenPending[k] {
			continue
		}
		seenPending[k] = true
		pending = append(pending, r)
	}
	return pending, nil
}

// RecoverUnpublished explicitly restores committed journal records that are
// absent from SharedRoot (e.g. after `git clean -fd`), verifying each record's
// seal/digest and lease fence before publishing (SPEC-1.0 §3.4).
func RecoverUnpublished(ctx context.Context, h *Home) (RecoverResult, error) {
	if h == nil {
		return RecoverResult{}, &Error{Code: "E_INVALID_REQUEST", Message: "nil store home"}
	}
	gs := InspectGitWorktreeState(h.EntityRoot())
	if gs.BlocksSharedWrite() {
		return RecoverResult{}, &DetachedHeadError{
			Status:       "journaled",
			Reason:       "E_DETACHED_HEAD",
			ShortSHA:     gs.ShortSHA,
			InProgressOp: gs.InProgressOp,
		}
	}
	var res RecoverResult
	scope := ScopeForHome(h)
	err := h.Update(ctx, func(tx *Tx) error {
		if err := tx.lock.CheckFence(); err != nil {
			return err
		}
		missing, err := FindUnpublishedJournal(h.root, h.privateRoot, h.entityID, scope)
		if err != nil {
			return err
		}
		for _, rec := range missing {
			raw, err := VerifyJournalRecordDigest(rec)
			if err != nil {
				return err
			}
			if err := tx.lock.CheckFence(); err != nil {
				return err
			}
			if err := tx.ensureParentDirs(h.root, rec.RelPath, true); err != nil {
				return err
			}
			if err := tx.writeSharedDirect(rec.RelPath, raw, "recover", false); err != nil {
				return err
			}
			if !rec.Published {
				recoveredRec := JournalRecord{
					EID:       rec.EID,
					Format:    JournalRecordFormat,
					GitBranch: scope.GitBranch,
					GitDir:    scope.GitDir,
					GitHead:   scope.GitHead,
					Published: true,
					RawB64:    rec.RawB64,
					RelPath:   rec.RelPath,
					Seal:      rec.Seal,
					Status:    JournalStatusCommitted,
					TS:        time.Now().UTC().Format(time.RFC3339),
					Worktree:  scope.Worktree,
				}
				if _, err := AppendJournalRecord(h.privateRoot, &tx.privateCaps, recoveredRec); err != nil {
					return err
				}
			}
			res.Restored = append(res.Restored, rec.RelPath)
		}
		res.Count = len(res.Restored)
		return nil
	})
	return res, err
}

// ApplyPendingJournal explicitly materializes pending journal records (staged
// during detached HEAD / rebase / merge / bisect) into SharedRoot once back on
// an attached branch. Refuses with E_DETACHED_HEAD if still detached.
func ApplyPendingJournal(ctx context.Context, h *Home) (JournalApplyResult, error) {
	if h == nil {
		return JournalApplyResult{}, &Error{Code: "E_INVALID_REQUEST", Message: "nil store home"}
	}
	gs := InspectGitWorktreeState(h.EntityRoot())
	if gs.BlocksSharedWrite() {
		return JournalApplyResult{}, &DetachedHeadError{
			Status:       "journaled",
			Reason:       "E_DETACHED_HEAD",
			ShortSHA:     gs.ShortSHA,
			InProgressOp: gs.InProgressOp,
		}
	}
	var res JournalApplyResult
	err := h.Update(ctx, func(tx *Tx) error {
		if err := tx.lock.CheckFence(); err != nil {
			return err
		}
		pending, err := FindPendingJournal(h.privateRoot, h.entityID)
		if err != nil {
			return err
		}
		for _, rec := range pending {
			raw, err := VerifyJournalRecordDigest(rec)
			if err != nil {
				return err
			}
			if err := tx.lock.CheckFence(); err != nil {
				return err
			}
			existing, rErr := ReadRegularBounded(h.root, rec.RelPath, int64(len(raw))+1024)
			if rErr == nil && bytes.Equal(existing, raw) {
				res.AlreadyPresent = append(res.AlreadyPresent, rec.RelPath)
			} else {
				if err := tx.ensureParentDirs(h.root, rec.RelPath, true); err != nil {
					return err
				}
				if err := tx.writeSharedDirect(rec.RelPath, raw, "journal-apply", false); err != nil {
					return err
				}
				res.Applied = append(res.Applied, rec.RelPath)
			}
			// Record idempotent "applied" marker in PrivateRoot/journal/.
			appliedRec := JournalRecord{
				EID:       rec.EID,
				Format:    JournalRecordFormat,
				GitBranch: gs.Branch,
				GitDir:    gs.GitDir,
				GitHead:   gs.HeadSHA,
				Published: true,
				RawB64:    rec.RawB64,
				RelPath:   rec.RelPath,
				Seal:      rec.Seal,
				Status:    JournalStatusApplied,
				TS:        time.Now().UTC().Format(time.RFC3339),
				Worktree:  CanonicalPath(h.EntityRoot()),
			}
			if _, err := AppendJournalRecord(h.privateRoot, &tx.privateCaps, appliedRec); err != nil {
				return err
			}
		}
		res.Count = len(res.Applied)
		return nil
	})
	return res, err
}

// CheckProvenance audits Shared-Plane records against PrivateRoot/journal/ for
// `doctor --provenance` (SPEC-1.0 §3.4 item 3). Under Mode (iii) external
// sandbox isolation (or when a record claims local host authorship), any
// shared-plane record absent from PrivateRoot/journal/ is flagged W_FORGED_OR_FOREIGN.
func CheckProvenance(sharedRoot, privateRoot *os.Root, eid string, placementMode PrivateRootMode, localHostID, localHostname string) ([]ProvenanceFinding, error) {
	if sharedRoot == nil {
		return nil, nil
	}
	recs, err := ReadJournal(privateRoot)
	if err != nil {
		return nil, err
	}
	known := make(map[string]map[string]bool)
	for _, r := range recs {
		if eid != "" && r.EID != "" && r.EID != eid {
			continue
		}
		if known[r.RelPath] == nil {
			known[r.RelPath] = make(map[string]bool)
		}
		known[r.RelPath][r.Seal] = true
		if raw, err := base64.StdEncoding.DecodeString(r.RawB64); err == nil {
			known[r.RelPath][ComputeRawSeal(raw)] = true
			if emb := ExtractEmbeddedSeal(raw); emb != "" {
				known[r.RelPath][emb] = true
			}
		}
	}

	var findings []ProvenanceFinding
	roots := []string{"entries", "laws/events", "erasures", "controllers/events"}
	for _, sub := range roots {
		subRoot, err := openSubpath(sharedRoot, sub)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			continue
		}
		_ = fs.WalkDir(subRoot.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() {
				return nil
			}
			if ClassifyEntryName(d.Name()) != EntryNormal {
				return nil
			}
			fullRel := path.Join(sub, rel)
			raw, rErr := ReadRegularBounded(sharedRoot, fullRel, 4<<20)
			if rErr != nil {
				return nil
			}
			rawSeal := ComputeRawSeal(raw)
			embSeal := ExtractEmbeddedSeal(raw)
			seals := known[fullRel]
			if seals != nil && (seals[rawSeal] || (embSeal != "" && seals[embSeal])) {
				return nil
			}
			claimsLocal := recordClaimsLocalAuthorship(raw, localHostID, localHostname)
			if placementMode == PrivateModeExternal || claimsLocal {
				seal := embSeal
				if seal == "" {
					seal = rawSeal
				}
				reason := "shared-plane record absent from local PrivateRoot/journal/"
				if placementMode == PrivateModeExternal {
					reason = "shared-plane record absent from isolated external PrivateRoot/journal/ (Mode iii)"
				} else if claimsLocal {
					reason = "shared-plane record claims local host authorship but is absent from PrivateRoot/journal/"
				}
				findings = append(findings, ProvenanceFinding{
					Code:    WarnForgedOrForeign,
					RelPath: fullRel,
					Seal:    seal,
					Reason:  reason,
				})
			}
			return nil
		})
		_ = subRoot.Close()
	}
	return findings, nil
}

func openSubpath(root *os.Root, rel string) (*os.Root, error) {
	if !CleanSlashRel(rel) {
		return nil, &Error{Code: "E_FS_UNSAFE", Message: "invalid subpath"}
	}
	parts := strings.Split(rel, "/")
	cur, err := root.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	for _, p := range parts {
		next, err := openChild(cur, p)
		cur.Close()
		if err != nil {
			return nil, err
		}
		cur = next
	}
	return cur, nil
}

func recordClaimsLocalAuthorship(raw []byte, localHostID, localHostname string) bool {
	text := string(raw)
	if localHostID != "" && strings.Contains(text, localHostID) {
		return true
	}
	if localHostname != "" {
		// Match frontmatter or JSON machine/host_id field referencing local hostname.
		if strings.Contains(text, `machine: "`+localHostname+`"`) ||
			strings.Contains(text, `"machine":"`+localHostname+`"`) ||
			strings.Contains(text, `"host_id":"`+localHostname+`"`) {
			return true
		}
	}
	return false
}

// ScrubJournalPayloads removes or clears raw_b64 payloads from PrivateRoot/journal/
// for any journal record whose rel_path or seal matches the purged set (SPEC-1.0 §5.5).
// Matching records are removed from the WAL files atomically so zero plaintext or
// salt material survives in journal/.
// parseAndMatchJournalLine strictly parses and semantically validates one non-empty
// JSONL journal line (B2 S0-B Path 2). Any payload line (raw_b64 != "") must carry
// valid format, canonical rel_path, sha256 seal, valid status, valid Base64, and a
// digest matching either raw bytes or embedded seal via VerifyJournalRecordDigest;
// malformed or unattributable lines fail closed with E_JOURNAL_CORRUPT.
func parseAndMatchJournalLine(fileName string, line []byte, matchRelPaths, matchSeals map[string]bool) (matched bool, hasPayload bool, err error) {
	var rec JournalRecord
	if uErr := json.Unmarshal(line, &rec); uErr != nil {
		return false, false, &Error{Code: "E_JOURNAL_CORRUPT", Message: fmt.Sprintf("malformed journal JSON in %s: %v", fileName, uErr)}
	}
	if rec.Format != JournalRecordFormat {
		return false, rec.RawB64 != "", &Error{Code: "E_JOURNAL_CORRUPT", Message: fmt.Sprintf("invalid journal record format %q in %s", rec.Format, fileName)}
	}
	normRel, rErr := ValidateCanonicalRelPath(rec.RelPath)
	if rErr != nil {
		return false, rec.RawB64 != "", &Error{Code: "E_JOURNAL_CORRUPT", Message: fmt.Sprintf("invalid journal rel_path %q in %s: %v", rec.RelPath, fileName, rErr)}
	}
	if !sha256DigestRe.MatchString(rec.Seal) {
		return false, rec.RawB64 != "", &Error{Code: "E_JOURNAL_CORRUPT", Message: fmt.Sprintf("invalid journal seal %q in %s", rec.Seal, fileName)}
	}
	switch rec.Status {
	case JournalStatusCommitted, JournalStatusStaged, JournalStatusPending, JournalStatusApplied:
	default:
		return false, rec.RawB64 != "", &Error{Code: "E_JOURNAL_CORRUPT", Message: fmt.Sprintf("invalid journal status %q in %s", rec.Status, fileName)}
	}
	if rec.RawB64 != "" {
		raw, vErr := VerifyJournalRecordDigest(rec)
		if vErr != nil {
			return false, true, &Error{Code: "E_JOURNAL_CORRUPT", Message: fmt.Sprintf("invalid journal payload in %s: %v", fileName, vErr)}
		}
		rawSeal := ComputeRawSeal(raw)
		embSeal := ExtractEmbeddedSeal(raw)
		hit := matchRelPaths[normRel] || matchSeals[rec.Seal] || matchSeals[rawSeal] || (embSeal != "" && matchSeals[embSeal])
		return hit, true, nil
	}
	hit := matchRelPaths[normRel] || matchSeals[rec.Seal]
	return hit, false, nil
}

// HasJournalPayloads reports whether any journal file under PrivateRoot/journal
// still contains an unscrubbed raw_b64 payload matching matchRelPaths or matchSeals
// (or any corrupt/unattributable journal line).
func HasJournalPayloads(privateRoot *os.Root, matchRelPaths, matchSeals map[string]bool) (bool, error) {
	if privateRoot == nil || (len(matchRelPaths) == 0 && len(matchSeals) == 0) {
		return false, nil
	}
	jDir, err := openChild(privateRoot, "journal")
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	defer jDir.Close()
	d, err := jDir.Open(".")
	if err != nil {
		return true, err
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return true, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") || ClassifyEntryName(e.Name()) != EntryNormal {
			continue
		}
		data, err := ReadRegularBounded(jDir, e.Name(), 32<<20)
		if err != nil {
			return true, err
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			hit, hasPayload, pErr := parseAndMatchJournalLine(e.Name(), line, matchRelPaths, matchSeals)
			if pErr != nil {
				return true, pErr
			}
			if hit && hasPayload {
				return true, nil
			}
		}
		if err := sc.Err(); err != nil {
			return true, err
		}
	}
	return false, nil
}

func ScrubJournalPayloads(privateRoot *os.Root, caps *FSCaps, matchRelPaths, matchSeals map[string]bool) (int, error) {
	if privateRoot == nil || (len(matchRelPaths) == 0 && len(matchSeals) == 0) {
		return 0, nil
	}
	jDir, err := openChild(privateRoot, "journal")
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer jDir.Close()

	d, err := jDir.Open(".")
	if err != nil {
		return 0, err
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return 0, err
	}
	scrubbed := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") || ClassifyEntryName(e.Name()) != EntryNormal {
			continue
		}
		data, err := ReadRegularBounded(jDir, e.Name(), 32<<20)
		if err != nil {
			return scrubbed, err
		}
		var kept bytes.Buffer
		changed := false
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for sc.Scan() {
			rawLine := bytes.TrimSpace(sc.Bytes())
			if len(rawLine) == 0 {
				continue
			}
			hit, _, pErr := parseAndMatchJournalLine(e.Name(), rawLine, matchRelPaths, matchSeals)
			if pErr != nil {
				return scrubbed, pErr
			}
			if hit {
				changed = true
				scrubbed++
				continue
			}
			kept.Write(rawLine)
			kept.WriteByte('\n')
		}
		if err := sc.Err(); err != nil {
			return scrubbed, err
		}
		if !changed {
			continue
		}
		if err := publish(jDir, e.Name(), kept.Bytes(), 0o600, -1, false, caps, nil, nil); err != nil {
			return scrubbed, err
		}
	}
	return scrubbed, nil
}
