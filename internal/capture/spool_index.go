package capture

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	spoolIndexFormat       = "sula-bio/spool-index@2"
	spoolIndexFileName     = "spool_index.json"
	spoolIndexLockFileName = ".spool_index.lock"
	maxSpoolIndexBytes     = 64 << 20
)

type spoolIndexEntry struct {
	Status            string   `json:"s"`
	SpooledAt         string   `json:"sa"`
	ProjectedAt       string   `json:"pa,omitempty"`
	DismissedAt       string   `json:"da,omitempty"`
	DedupKey          string   `json:"dk"`
	AttribRule        string   `json:"ar,omitempty"`
	AttribFP          string   `json:"af,omitempty"`
	CWD               string   `json:"cwd,omitempty"`
	Client            string   `json:"cl,omitempty"`
	ConversationID    string   `json:"cid,omitempty"`
	UnownedGitHash    string   `json:"ug,omitempty"`
	CandidateEntities []string `json:"ce,omitempty"`
	SizeBytes         int64    `json:"sz,omitempty"`
}

// spoolIndex is a disposable, rebuildable metadata index of
// $SULA_BIO_DATA/spool/records/*.json stored at $SULA_BIO_DATA/spool/spool_index.json (0600).
// It eliminates O(N) re-opening/JSON-parsing of thousands of historical projected
// and unattributed spool files during incremental `harvest --due`, deduplication,
// and retention pruning.
type spoolIndex struct {
	Format                 string                     `json:"format"`
	RecordsDirMtime        int64                      `json:"records_dir_mtime_nano"`
	RecordCount            int                        `json:"record_count"`
	LastAttribRule         string                     `json:"last_attrib_rule,omitempty"`
	LastAttribFP           string                     `json:"last_attrib_fingerprint,omitempty"`
	LastUnattribDirProbeFP string                     `json:"last_unattrib_dir_probe_fp,omitempty"`
	LastEpoch              string                     `json:"last_epoch,omitempty"`
	Entries                map[string]spoolIndexEntry `json:"entries"`

	dedup         map[string]string          // lazily populated in-memory TurnDedupKey -> SpoolRef lookup
	dirtyPut      map[string]spoolIndexEntry // refs added/updated by this spoolIndex handle since last load/save
	dirtyDel      map[string]bool            // refs deleted by this spoolIndex handle since last load/save
	loadedEpoch   string                     // LastEpoch value observed when this spoolIndex was loaded/saved
	builtFromDisk bool                       // true when Entries were freshly built from sp.Records in this process
}

func spoolIndexPath(sp SpoolPaths) string {
	if sp.Root == "" {
		return ""
	}
	return filepath.Join(sp.Root, spoolIndexFileName)
}

func spoolIndexLockPath(sp SpoolPaths) string {
	if sp.Root == "" {
		return ""
	}
	return filepath.Join(sp.Root, spoolIndexLockFileName)
}

func lockSpoolIndex(ctx context.Context, sp SpoolPaths) (func(), error) {
	lp := spoolIndexLockPath(sp)
	if lp == "" {
		return func() {}, nil
	}
	unlock, _, err := store.LockFile(ctx, lp, 0o600, false)
	if err != nil {
		return nil, err
	}
	if unlock == nil {
		return func() {}, nil
	}
	return unlock, nil
}

func invalidateSpoolIndex(sp SpoolPaths) {
	p := spoolIndexPath(sp)
	if p == "" {
		return
	}
	if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
		return
	}
	if unlock, err := lockSpoolIndex(context.Background(), sp); err == nil {
		defer unlock()
	}
	_ = os.Remove(p)
}

// BumpSpoolEpoch clears the cached attribution epoch watermark so the next
// incremental harvest re-evaluates undecided and ownerless spool records.
func BumpSpoolEpoch(sp SpoolPaths) {
	p := spoolIndexPath(sp)
	if p == "" {
		return
	}
	unlock, lErr := lockSpoolIndex(context.Background(), sp)
	if lErr != nil {
		_ = os.Remove(p)
		return
	}
	defer unlock()

	raw, rErr := store.ReadRegular(p)
	if rErr != nil || len(raw) > maxSpoolIndexBytes {
		return
	}
	var parsed spoolIndex
	if json.Unmarshal(raw, &parsed) != nil || parsed.Entries == nil || parsed.Format != spoolIndexFormat {
		_ = os.Remove(p)
		return
	}
	parsed.LastEpoch = ""
	parsed.LastAttribFP = ""
	if st, err := os.Stat(sp.Records); err == nil {
		parsed.RecordsDirMtime = st.ModTime().UnixNano()
	}
	parsed.RecordCount = len(parsed.Entries)
	out, mErr := json.Marshal(&parsed)
	if mErr != nil {
		_ = os.Remove(p)
		return
	}
	_ = store.WriteFileAtomic(p, append(out, '\n'), 0o600)
}

func indexEntryFromRecord(rec SpoolRecord) spoolIndexEntry {
	cwd := strings.TrimSpace(rec.Turn.CWD)
	if strings.Contains(cwd, "[REDACTED") || !filepath.IsAbs(cwd) {
		cwd = ""
	}
	return spoolIndexEntry{
		Status:            rec.Status,
		SpooledAt:         rec.SpooledAt,
		ProjectedAt:       rec.ProjectedAt,
		DismissedAt:       rec.DismissedAt,
		DedupKey:          TurnDedupKey(rec.Turn),
		AttribRule:        rec.LastAttribRule,
		AttribFP:          rec.LastAttribFingerprint,
		CWD:               cwd,
		Client:            rec.Turn.Client,
		ConversationID:    rec.Turn.ConversationID,
		UnownedGitHash:    rec.UnownedGitHash,
		CandidateEntities: slices.Clone(rec.CandidateEntities),
	}
}

func (idx *spoolIndex) ensureDedup() {
	if idx.dedup != nil {
		return
	}
	idx.dedup = make(map[string]string, len(idx.Entries))
	for ref, e := range idx.Entries {
		if e.DedupKey != "" {
			if prevRef, exists := idx.dedup[e.DedupKey]; exists {
				if prev, ok := idx.Entries[prevRef]; ok && prev.Status == SpoolStatusProjected {
					continue
				}
			}
			idx.dedup[e.DedupKey] = ref
		}
	}
}

func (idx *spoolIndex) dedupRef(key string) (string, bool) {
	if idx == nil || key == "" {
		return "", false
	}
	idx.ensureDedup()
	ref, ok := idx.dedup[key]
	return ref, ok && ref != ""
}

func (idx *spoolIndex) hasDedup(key string) bool {
	_, ok := idx.dedupRef(key)
	return ok
}

func (idx *spoolIndex) putRecord(rec SpoolRecord) {
	if idx == nil || rec.SpoolRef == "" {
		return
	}
	if idx.Entries == nil {
		idx.Entries = make(map[string]spoolIndexEntry)
	}
	ie := indexEntryFromRecord(rec)
	idx.Entries[rec.SpoolRef] = ie
	if idx.dirtyPut == nil {
		idx.dirtyPut = make(map[string]spoolIndexEntry)
	}
	idx.dirtyPut[rec.SpoolRef] = ie
	if idx.dirtyDel != nil {
		delete(idx.dirtyDel, rec.SpoolRef)
	}
	if idx.dedup != nil && ie.DedupKey != "" {
		idx.dedup[ie.DedupKey] = rec.SpoolRef
	}
}

func (idx *spoolIndex) deleteRef(ref string) {
	if idx == nil || idx.Entries == nil {
		return
	}
	if prev, ok := idx.Entries[ref]; ok && idx.dedup != nil && prev.DedupKey != "" {
		if cur, exists := idx.dedup[prev.DedupKey]; exists && cur == ref {
			delete(idx.dedup, prev.DedupKey)
		}
	}
	delete(idx.Entries, ref)
	if idx.dirtyDel == nil {
		idx.dirtyDel = make(map[string]bool)
	}
	idx.dirtyDel[ref] = true
	if idx.dirtyPut != nil {
		delete(idx.dirtyPut, ref)
	}
}

func scanRecordsDirMeta(recordsDir string) (mtimeNano int64, refs []string, exists bool, err error) {
	st, err := os.Stat(recordsDir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil, false, nil
	}
	if err != nil {
		return 0, nil, false, err
	}
	dirEntries, err := os.ReadDir(recordsDir)
	if err != nil {
		return 0, nil, false, err
	}
	refs = make([]string, 0, len(dirEntries))
	for _, e := range dirEntries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		refs = append(refs, strings.TrimSuffix(name, ".json"))
	}
	return st.ModTime().UnixNano(), refs, true, nil
}

// loadOrBuildSpoolIndex returns an up-to-date spoolIndex for sp.Records.
// On a warm hit (matching directory mtime, file count, and complete filename set),
// ZERO individual spool record JSON files are opened.
func loadOrBuildSpoolIndex(sp SpoolPaths, persist bool) (*spoolIndex, error) {
	mtimeNano, refs, exists, err := scanRecordsDirMeta(sp.Records)
	if err != nil {
		return nil, err
	}
	if !exists || len(refs) == 0 {
		idx := &spoolIndex{
			Format:          spoolIndexFormat,
			RecordsDirMtime: mtimeNano,
			RecordCount:     0,
			Entries:         map[string]spoolIndexEntry{},
		}
		return idx, nil
	}

	var prev *spoolIndex
	if idxPath := spoolIndexPath(sp); idxPath != "" {
		if raw, rErr := store.ReadRegular(idxPath); rErr == nil && len(raw) <= maxSpoolIndexBytes {
			var parsed spoolIndex
			validFmt := parsed.Format == ""
			if json.Unmarshal(raw, &parsed) == nil && parsed.Entries != nil {
				validFmt = parsed.Format == spoolIndexFormat || (!persist && parsed.Format == "sula-bio/spool-index@1")
				if validFmt {
					prev = &parsed
				}
			}
		}
	}

	if prev != nil && prev.RecordsDirMtime == mtimeNano && prev.RecordCount == len(refs) && len(prev.Entries) == len(refs) {
		allPresent := true
		for _, ref := range refs {
			if _, ok := prev.Entries[ref]; !ok {
				allPresent = false
				break
			}
		}
		if allPresent {
			prev.loadedEpoch = prev.LastEpoch
			return prev, nil
		}
	}

	// Incremental or full rebuild from spool/records/.
	// When prev exists, preserve metadata only when records dir wasn't modified in-place;
	// since dir mtime changed, reload any missing refs and drop removed refs. If count
	// matches (meaning an in-place overwrite occurred), do a full clean rebuild so no
	// mutated record is ever missed.
	idx := &spoolIndex{
		Format:          spoolIndexFormat,
		RecordsDirMtime: mtimeNano,
		RecordCount:     len(refs),
		Entries:         make(map[string]spoolIndexEntry, len(refs)),
		builtFromDisk:   true,
	}
	if prev != nil {
		idx.LastAttribRule = prev.LastAttribRule
		idx.LastAttribFP = prev.LastAttribFP
		idx.LastUnattribDirProbeFP = prev.LastUnattribDirProbeFP
		idx.LastEpoch = prev.LastEpoch
		idx.loadedEpoch = prev.LastEpoch
	}

	recordsRoot, err := store.OpenDirPinned(sp.Records)
	if err != nil {
		return nil, err
	}
	defer recordsRoot.Close()

	for _, ref := range refs {
		raw, rErr := store.ReadRegularBounded(recordsRoot, ref+".json", maxSpoolInboxFileBytes)
		if rErr != nil {
			continue
		}
		var rec SpoolRecord
		if json.Unmarshal(raw, &rec) != nil || rec.SpoolRef == "" {
			continue
		}
		ie := indexEntryFromRecord(rec)
		ie.SizeBytes = int64(len(raw))
		idx.Entries[rec.SpoolRef] = ie
	}
	idx.RecordCount = len(idx.Entries)

	if persist {
		_ = saveSpoolIndex(sp, idx)
	}
	return idx, nil
}

// preferSpoolIndexEntry merges two index entries for the same ref, guaranteeing
// terminal/manual transitions (projected or manually dismissed ownerless) never
// regress to stale unresolved/unowned/pending state.
func preferSpoolIndexEntry(newer, disk spoolIndexEntry) spoolIndexEntry {
	if disk.Status == SpoolStatusProjected && newer.Status != SpoolStatusProjected {
		return disk
	}
	if disk.Status == SpoolStatusOwnerless && disk.DismissedAt != "" &&
		newer.Status != SpoolStatusProjected && !(newer.Status == SpoolStatusOwnerless && newer.DismissedAt != "") {
		return disk
	}
	return newer
}

// saveSpoolRecordNonRegressing writes a non-projected status update for rec under
// .spool_index.lock ONLY if the on-disk record has not concurrently transitioned
// to SpoolStatusProjected or explicit manual assignment/dismissal (e.g. via
// concurrent `spool assign` or `spool dismiss`). If the on-disk record already
// advanced, *rec is updated to the on-disk record and (true, nil) is returned.
func saveSpoolRecordNonRegressing(sp SpoolPaths, rec *SpoolRecord) (adoptedTerminal bool, err error) {
	if rec == nil || rec.SpoolRef == "" || sp.Root == "" {
		return false, nil
	}
	unlock, lErr := lockSpoolIndex(context.Background(), sp)
	if lErr != nil {
		return false, lErr
	}
	defer unlock()

	recPath := filepath.Join(sp.Records, rec.SpoolRef+".json")
	if raw, rErr := store.ReadRegular(recPath); rErr == nil && len(raw) <= maxSpoolInboxFileBytes {
		var onDisk SpoolRecord
		if json.Unmarshal(raw, &onDisk) == nil && onDisk.SpoolRef == rec.SpoolRef {
			if onDisk.Status == SpoolStatusProjected ||
				onDisk.AssignedBy == "manual" ||
				(onDisk.Status == SpoolStatusOwnerless && onDisk.DismissedAt != "" && rec.Status != SpoolStatusProjected) {
				*rec = onDisk
				return true, nil
			}
		}
	}
	if wErr := saveSpoolRecordRaw(sp, *rec); wErr != nil {
		return false, wErr
	}
	return false, nil
}

// saveSpoolRecordLocked serializes a terminal/authoritative spool record write under
// .spool_index.lock so concurrent saveSpoolRecordNonRegressing check-then-write passes
// in background Harvest can never overwrite a concurrent assign, projection, or purge.
func saveSpoolRecordLocked(sp SpoolPaths, rec SpoolRecord) error {
	if rec.SpoolRef == "" || sp.Root == "" {
		return saveSpoolRecordRaw(sp, rec)
	}
	unlock, lErr := lockSpoolIndex(context.Background(), sp)
	if lErr != nil {
		return lErr
	}
	defer unlock()
	return saveSpoolRecordRaw(sp, rec)
}

// saveSpoolDismissRecordLocked writes an explicit `spool dismiss` transition under
// .spool_index.lock while refusing to regress a record that concurrently projected.
func saveSpoolDismissRecordLocked(sp SpoolPaths, rec *SpoolRecord) (adoptedProjected bool, err error) {
	if rec == nil || rec.SpoolRef == "" || sp.Root == "" {
		return false, nil
	}
	unlock, lErr := lockSpoolIndex(context.Background(), sp)
	if lErr != nil {
		return false, lErr
	}
	defer unlock()

	recPath := filepath.Join(sp.Records, rec.SpoolRef+".json")
	if raw, rErr := store.ReadRegular(recPath); rErr == nil && len(raw) <= maxSpoolInboxFileBytes {
		var onDisk SpoolRecord
		if json.Unmarshal(raw, &onDisk) == nil && onDisk.SpoolRef == rec.SpoolRef && onDisk.Status == SpoolStatusProjected {
			*rec = onDisk
			return true, nil
		}
	}
	if wErr := saveSpoolRecordRaw(sp, *rec); wErr != nil {
		return false, wErr
	}
	return false, nil
}

func saveSpoolIndex(sp SpoolPaths, idx *spoolIndex) error {
	if idx == nil || sp.Root == "" {
		return nil
	}
	if err := sp.ensureDirs(); err != nil {
		return err
	}
	unlock, err := lockSpoolIndex(context.Background(), sp)
	if err != nil {
		return err
	}
	defer unlock()

	mtimeBefore, refs, exists, sErr := scanRecordsDirMeta(sp.Records)
	if sErr != nil {
		return sErr
	}

	var diskIdx *spoolIndex
	if idxPath := spoolIndexPath(sp); idxPath != "" {
		if raw, rErr := store.ReadRegular(idxPath); rErr == nil && len(raw) <= maxSpoolIndexBytes {
			var parsed spoolIndex
			if json.Unmarshal(raw, &parsed) == nil && parsed.Entries != nil && parsed.Format == spoolIndexFormat {
				diskIdx = &parsed
			}
		}
	}

	merged := make(map[string]spoolIndexEntry, len(refs))
	externalPendingAdded := false

	if exists && len(refs) > 0 {
		var recordsRoot *os.Root
		defer func() {
			if recordsRoot != nil {
				_ = recordsRoot.Close()
			}
		}()
		readDiskRef := func(ref string) (spoolIndexEntry, bool) {
			if recordsRoot == nil {
				r, oErr := store.OpenDirPinned(sp.Records)
				if oErr != nil {
					return spoolIndexEntry{}, false
				}
				recordsRoot = r
			}
			raw, rErr := store.ReadRegularBounded(recordsRoot, ref+".json", maxSpoolInboxFileBytes)
			if rErr != nil {
				return spoolIndexEntry{}, false
			}
			var rec SpoolRecord
			if json.Unmarshal(raw, &rec) != nil || rec.SpoolRef == "" {
				return spoolIndexEntry{}, false
			}
			ie := indexEntryFromRecord(rec)
			ie.SizeBytes = int64(len(raw))
			return ie, true
		}

		canTrustCleanBuild := idx.builtFromDisk && len(idx.dirtyPut) == 0 && len(idx.dirtyDel) == 0 && idx.RecordsDirMtime == mtimeBefore

		for _, ref := range refs {
			if dirtyIE, isDirty := idx.dirtyPut[ref]; isDirty {
				if liveIE, ok := readDiskRef(ref); ok {
					merged[ref] = preferSpoolIndexEntry(dirtyIE, liveIE)
				} else if diskIdx != nil {
					if diskIE, okD := diskIdx.Entries[ref]; okD {
						merged[ref] = preferSpoolIndexEntry(dirtyIE, diskIE)
					} else {
						merged[ref] = dirtyIE
					}
				} else {
					merged[ref] = dirtyIE
				}
				continue
			}
			if idx.dirtyDel[ref] {
				// Record still exists on disk (e.g. recreated); re-read truth.
				if liveIE, ok := readDiskRef(ref); ok {
					merged[ref] = liveIE
				}
				continue
			}
			if diskIdx != nil {
				if diskIE, ok := diskIdx.Entries[ref]; ok {
					if diskIdx.RecordsDirMtime == mtimeBefore {
						merged[ref] = diskIE
					} else if liveIE, okL := readDiskRef(ref); okL {
						merged[ref] = preferSpoolIndexEntry(liveIE, diskIE)
					} else {
						merged[ref] = diskIE
					}
					continue
				}
				// Concurrent writer added a new record file not yet in diskIdx.
				if liveIE, ok := readDiskRef(ref); ok {
					merged[ref] = liveIE
					if liveIE.Status != SpoolStatusProjected {
						externalPendingAdded = true
					}
				}
				continue
			}
			if canTrustCleanBuild {
				if memIE, ok := idx.Entries[ref]; ok {
					merged[ref] = memIE
					continue
				}
			}
			if liveIE, ok := readDiskRef(ref); ok {
				merged[ref] = liveIE
			} else if memIE, ok := idx.Entries[ref]; ok {
				merged[ref] = memIE
			}
		}
	}

	callerClearedEpoch := idx.LastEpoch == "" && idx.loadedEpoch != ""
	callerSetEpoch := idx.LastEpoch != "" && idx.LastEpoch != idx.loadedEpoch
	diskClearedEpoch := diskIdx != nil && diskIdx.LastEpoch == "" && idx.loadedEpoch != ""

	switch {
	case callerClearedEpoch || diskClearedEpoch || externalPendingAdded:
		idx.LastEpoch = ""
		if callerClearedEpoch {
			idx.LastAttribFP = ""
		}
	case callerSetEpoch:
		// Keep caller's newly computed watermark fields on idx.
	case diskIdx != nil:
		idx.LastAttribRule = diskIdx.LastAttribRule
		idx.LastAttribFP = diskIdx.LastAttribFP
		idx.LastUnattribDirProbeFP = diskIdx.LastUnattribDirProbeFP
		idx.LastEpoch = diskIdx.LastEpoch
	}

	idx.Entries = merged
	idx.RecordCount = len(merged)
	idx.Format = spoolIndexFormat
	if st, err := os.Stat(sp.Records); err == nil {
		idx.RecordsDirMtime = st.ModTime().UnixNano()
	} else {
		idx.RecordsDirMtime = mtimeBefore
	}
	idx.dedup = nil
	clear(idx.dirtyPut)
	clear(idx.dirtyDel)
	idx.builtFromDisk = false
	idx.loadedEpoch = idx.LastEpoch

	raw, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return store.WriteFileAtomic(spoolIndexPath(sp), raw, 0o600)
}

// loadSpoolRecordsByRefs reads and sorts only the requested spool record files.
func loadSpoolRecordsByRefs(sp SpoolPaths, refs []string) ([]SpoolRecord, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	recordsRoot, err := store.OpenDirPinned(sp.Records)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer recordsRoot.Close()

	out := make([]SpoolRecord, 0, len(refs))
	for _, ref := range refs {
		raw, rErr := store.ReadRegularBounded(recordsRoot, ref+".json", maxSpoolInboxFileBytes)
		if rErr != nil {
			continue
		}
		var rec SpoolRecord
		if json.Unmarshal(raw, &rec) != nil || rec.SpoolRef == "" {
			continue
		}
		out = append(out, rec)
	}
	sortSpoolRecords(out)
	return out, nil
}

func sortSpoolRecords(out []SpoolRecord) {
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
}

// computeUnattributedDirProbeFP hashes the Lstat probe state (.sula-bio and
// .sula-bio-link presence + mtime) across the deduplicated set of unique CWDs
// among historical unattributed spool records (typically a handful of dirs, <1ms).
// Comparing this fingerprint against idx.LastUnattribDirProbeFP detects any newly
// created or edited ledger/link immediately without ever looping forever when an
// unattributed CWD already contains an unrelated or tenant-conflicting ledger.
func computeUnattributedDirProbeFP(idx *spoolIndex) string {
	if idx == nil || len(idx.Entries) == 0 {
		return ""
	}
	seenDirs := make(map[string]struct{}, 32)
	for _, e := range idx.Entries {
		if e.Status == SpoolStatusProjected || e.CWD == "" {
			continue
		}
		seenDirs[e.CWD] = struct{}{}
	}
	if len(seenDirs) == 0 {
		return "none"
	}
	dirs := make([]string, 0, len(seenDirs))
	for d := range seenDirs {
		dirs = append(dirs, d)
	}
	slices.Sort(dirs)
	h := sha256.New()
	for _, dir := range dirs {
		var linkSig, bioSig string
		if st, err := os.Lstat(filepath.Join(dir, ".sula-bio-link")); err == nil {
			linkSig = fmt.Sprintf("L:%d:%d", st.Size(), st.ModTime().UnixNano())
		}
		if st, err := os.Lstat(filepath.Join(dir, ".sula-bio")); err == nil && st.IsDir() {
			bioSig = fmt.Sprintf("B:%d", st.ModTime().UnixNano())
		}
		fmt.Fprintf(h, "%s|%s|%s\n", dir, linkSig, bioSig)
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// pruneHostUnattributedInboxWithIndex enforces the 90-day retention cap on
// @host/private/unattributed_inbox/ while skipping JSON reads for files whose
// SpooledAt is already known fresh in idx.
func pruneHostUnattributedInboxWithIndex(hostPrivatePath string, now time.Time, dryRun bool, idx *spoolIndex) (int, error) {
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

	unattribCutoff := now.Add(-time.Duration(DefaultUnattributedRetentionDays) * 24 * time.Hour)
	pruned := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
			continue
		}
		ref := strings.TrimSuffix(name, ".json")
		if idx != nil && idx.Entries != nil {
			if ie, ok := idx.Entries[ref]; ok {
				if ts, pErr := time.Parse(time.RFC3339, ie.SpooledAt); pErr == nil && !ts.Before(unattribCutoff) {
					// Already verified within 90-day retention window -> 0 file reads!
					continue
				}
			}
		}
		raw, rErr := store.ReadRegularBounded(root, name, maxSpoolInboxFileBytes)
		if rErr != nil {
			continue
		}
		var rec SpoolRecord
		if json.Unmarshal(raw, &rec) != nil {
			continue
		}
		ts, pErr := time.Parse(time.RFC3339, rec.SpooledAt)
		if pErr != nil || ts.IsZero() {
			continue
		}
		if ts.Before(unattribCutoff) {
			pruned++
			if !dryRun {
				_ = os.Remove(filepath.Join(inboxDir, name))
			}
		}
	}
	return pruned, nil
}
