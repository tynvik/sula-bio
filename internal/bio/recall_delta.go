package bio

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

// DefaultDeltaMaxBytes bounds read-only in-memory delta scans per query (P2.3 step 7: 16 MiB).
const DefaultDeltaMaxBytes int64 = 16 << 20

// DeltaStats summarizes byte-offset delta overlay scanning (P2.3).
type DeltaStats struct {
	BaseAbsent    bool
	AppendedFiles int
	NewFiles      int
	Rewritten     int
	MissingFiles  int
	BytesRead     int64
	BadLines      int
	SkippedFiles  int
	SkippedBytes  int64
	DeltaCapped   bool
}

// FormatNotSearchedDelta returns the P2.3 chrome line when delta-cap was hit.
func (ds DeltaStats) FormatNotSearchedDelta() string {
	if !ds.DeltaCapped || (ds.SkippedFiles <= 0 && ds.SkippedBytes <= 0) {
		return ""
	}
	return fmt.Sprintf("NOT SEARCHED files=%d bytes=%d reason=delta-cap", ds.SkippedFiles, ds.SkippedBytes)
}

// DeltaOverlay holds strictly in-memory delta contributions merged atop a base RecallIndex.
// Queries NEVER write the base (P2.3 step 8).
type DeltaOverlay struct {
	DroppedFiles   map[string]bool
	ReplacedSIDs   map[string]bool           // SIDs whose base card/postings must be dropped & replaced
	AppendedCards  map[string]SessionCard    // SID -> delta SessionCard (merge with base if not in ReplacedSIDs)
	DeltaPostings  map[string]map[string]int // SID -> term -> tf (delta or full replacement)
	RebuiltFiles   map[string]bool
	DroppedSIDHint map[string]bool // SIDs derived from missing files when no file->SID map exists
}

// ReadSessionDelta implements the P2.3 8-step byte-offset delta protocol strictly read-only.
// root is the sessions directory (containing *.jsonl files).
func ReadSessionDelta(root string, m *RecallManifest, maxBytes int64) (*DeltaOverlay, DeltaStats, error) {
	defaultRedact := func(v string) string { return redact.Redact(v).Text }
	return readSessionDeltaInternal(root, "", m, maxBytes, VerifySessionV2Options{}, nil, nil, defaultRedact)
}

func readSessionDeltaInternal(
	sessionsRoot, entityID string,
	m *RecallManifest,
	maxBytes int64,
	vOpts VerifySessionV2Options,
	hints map[string]map[int]string,
	fileSIDs map[string][]string,
	redactFn func(string) string,
) (*DeltaOverlay, DeltaStats, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultDeltaMaxBytes
	}
	if redactFn == nil {
		redactFn = func(v string) string { return redact.Redact(v).Text }
	}
	ov := &DeltaOverlay{
		DroppedFiles:   map[string]bool{},
		ReplacedSIDs:   map[string]bool{},
		AppendedCards:  map[string]SessionCard{},
		DeltaPostings:  map[string]map[string]int{},
		RebuiltFiles:   map[string]bool{},
		DroppedSIDHint: map[string]bool{},
	}
	var stats DeltaStats

	// Step 1: Validate manifest format, classifier, tokenizer; treat mismatched base as absent.
	baseMarks := map[string]FileMark{}
	mergedFileSIDs := map[string][]string{}
	for k, v := range fileSIDs {
		mergedFileSIDs[k] = slices.Clone(v)
	}
	if m == nil ||
		m.Format != RecallIndexFormat ||
		m.Classifier != SpanClassifierVersion ||
		m.Tokenizer != RecallTokenizerVersion {
		stats.BaseAbsent = true
	} else {
		stats.BadLines += m.BaseBadLines
		for _, fm := range m.Files {
			baseMarks[fm.Path] = fm
			if len(fm.SIDs) > 0 {
				combined := append(slices.Clone(mergedFileSIDs[fm.Path]), fm.SIDs...)
				slices.Sort(combined)
				mergedFileSIDs[fm.Path] = slices.Compact(combined)
			}
		}
	}

	rels, err := discoverSessionRelFiles(sessionsRoot)
	if err != nil {
		return nil, stats, err
	}
	onDisk := make(map[string]bool, len(rels))
	for _, rel := range rels {
		onDisk[rel] = true
	}

	// Step 4 (missing): Drop contributions of files present in base manifest but missing on disk.
	for rel := range baseMarks {
		if !onDisk[rel] {
			stats.MissingFiles++
			ov.DroppedFiles[rel] = true
			if sid := sessionIDFromRelPath(rel); sid != "" {
				ov.DroppedSIDHint[sid] = true
				ov.ReplacedSIDs[sid] = true
			}
			for _, sid := range mergedFileSIDs[rel] {
				ov.ReplacedSIDs[sid] = true
			}
		}
	}

	type workItem struct {
		rel      string
		full     string
		startOff int64
		snapSize int64
		mtime    int64
		kind     int // 0=appended, 1=new, 2=rewritten
	}
	var primaryWork []workItem
	var rewrittenWork []workItem

	// Step 2 & 3: fstat once per file; classify unchanged / appended / new / rewritten.
	for _, rel := range rels {
		full := filepath.Join(sessionsRoot, filepath.FromSlash(rel))
		lst, lErr := os.Lstat(full)
		if lErr != nil || !lst.Mode().IsRegular() || lst.Mode()&os.ModeSymlink != 0 {
			continue
		}
		fm, hasBase := baseMarks[rel]
		if !hasBase {
			snapSize := lst.Size()
			if snapSize == 0 {
				continue
			}
			primaryWork = append(primaryWork, workItem{
				rel: rel, full: full, startOff: 0, snapSize: snapSize, mtime: lst.ModTime().UTC().UnixNano(), kind: 1,
			})
			continue
		}
		// Existing base file: single-fd stat + head/tail verification (P2-10).
		rewritten := false
		snapSize := lst.Size()
		mtime := lst.ModTime().UTC().UnixNano()
		if snapSize < fm.Offset {
			rewritten = true
		} else if fm.Offset > 0 {
			f, oErr := os.Open(full)
			if oErr != nil {
				rewritten = true
			} else {
				if fst, fErr := f.Stat(); fErr == nil && fst.Mode().IsRegular() {
					snapSize = fst.Size()
					mtime = fst.ModTime().UTC().UnixNano()
				}
				if snapSize < fm.Offset {
					rewritten = true
				} else {
					headHex, tailHex, lastByte, htErr := computeFileHeadTail(f, fm.Offset)
					if htErr != nil || headHex != fm.HeadSHA256 || tailHex != fm.TailSHA256 || lastByte != '\n' {
						rewritten = true
					}
				}
				_ = f.Close()
			}
		}
		if rewritten {
			ov.DroppedFiles[rel] = true
			ov.RebuiltFiles[rel] = true
			if sid := sessionIDFromRelPath(rel); sid != "" {
				ov.ReplacedSIDs[sid] = true
			}
			for _, sid := range mergedFileSIDs[rel] {
				ov.ReplacedSIDs[sid] = true
			}
			if snapSize > 0 {
				rewrittenWork = append(rewrittenWork, workItem{
					rel: rel, full: full, startOff: 0, snapSize: snapSize, mtime: mtime, kind: 2,
				})
			}
			continue
		}
		if snapSize > fm.Offset {
			primaryWork = append(primaryWork, workItem{
				rel: rel, full: full, startOff: fm.Offset, snapSize: snapSize, mtime: mtime, kind: 0,
			})
		}
	}

	// Lock 3 P1-4: Fixpoint closure over ReplacedSIDs <-> mergedFileSIDs so any multi-file
	// session touched by a rewritten/missing file has ALL its files rebuilt from offset 0
	// (including files previously queued as kind==0 appended!).
	if len(ov.ReplacedSIDs) > 0 && len(mergedFileSIDs) > 0 {
		affectedFiles := map[string]bool{}
		for rel := range ov.RebuiltFiles {
			affectedFiles[rel] = true
		}
		changed := true
		for changed {
			changed = false
			for rel, sids := range mergedFileSIDs {
				touches := affectedFiles[rel]
				if !touches {
					for _, sid := range sids {
						if ov.ReplacedSIDs[sid] {
							touches = true
							break
						}
					}
				}
				if touches {
					if !affectedFiles[rel] {
						affectedFiles[rel] = true
						changed = true
					}
					for _, sid := range sids {
						if !ov.ReplacedSIDs[sid] {
							ov.ReplacedSIDs[sid] = true
							changed = true
						}
					}
				}
			}
		}
		// Convert any affected primaryWork (especially kind==0 appended!) into rewrittenWork from offset 0.
		rewrittenSet := map[string]bool{}
		for _, w := range rewrittenWork {
			rewrittenSet[w.rel] = true
		}
		keptPrimary := primaryWork[:0]
		for _, w := range primaryWork {
			if affectedFiles[w.rel] {
				ov.DroppedFiles[w.rel] = true
				ov.RebuiltFiles[w.rel] = true
				if !rewrittenSet[w.rel] {
					w.startOff = 0
					w.kind = 2
					rewrittenWork = append(rewrittenWork, w)
					rewrittenSet[w.rel] = true
				}
				continue
			}
			keptPrimary = append(keptPrimary, w)
		}
		primaryWork = keptPrimary

		// Queue any remaining on-disk affected files not yet in rewrittenWork.
		for rel := range affectedFiles {
			if rewrittenSet[rel] || !onDisk[rel] {
				continue
			}
			full := filepath.Join(sessionsRoot, filepath.FromSlash(rel))
			st, sErr := os.Lstat(full)
			if sErr != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 || st.Size() == 0 {
				continue
			}
			ov.DroppedFiles[rel] = true
			ov.RebuiltFiles[rel] = true
			rewrittenWork = append(rewrittenWork, workItem{
				rel: rel, full: full, startOff: 0, snapSize: st.Size(), mtime: st.ModTime().UTC().UnixNano(), kind: 2,
			})
			rewrittenSet[rel] = true
		}
	}

	// Step 7: Order appended+new by mtime desc, then rewritten by mtime desc, up to maxBytes (16 MiB).
	sortByMtimeDesc := func(items []workItem) {
		slices.SortFunc(items, func(a, b workItem) int {
			if a.mtime != b.mtime {
				if a.mtime > b.mtime {
					return -1
				}
				return 1
			}
			return strings.Compare(a.rel, b.rel)
		})
	}
	sortByMtimeDesc(primaryWork)
	sortByMtimeDesc(rewrittenWork)
	queue := append(primaryWork, rewrittenWork...)

	turnsBySID := map[string][]IndexedTurn{}
	for _, item := range queue {
		toRead := item.snapSize - item.startOff
		// Lock 3 P1-1: For appended files with startOff > 0, warm up EchoWindow on
		// [0, startOff) using the same fd and account warm-up bytes in maxBytes.
		if item.kind == 0 && item.startOff > 0 {
			toRead = item.snapSize
		}
		if toRead <= 0 {
			continue
		}
		// Lock 3 P2-8: Skip a single oversized item rather than starving smaller items.
		if stats.BytesRead+toRead > maxBytes {
			stats.DeltaCapped = true
			stats.SkippedFiles++
			stats.SkippedBytes += toRead
			continue
		}
		f, oErr := os.Open(item.full)
		if oErr != nil {
			if !errors.Is(oErr, os.ErrNotExist) {
				stats.DeltaCapped = true
				stats.SkippedFiles++
				stats.SkippedBytes += toRead
			}
			continue
		}
		echo := NewEchoWindow()
		if item.kind == 0 && item.startOff > 0 {
			_, warmEnd, _, wErr := parseSessionFileFromFile(
				f, item.rel, entityID, 0, item.startOff, vOpts, hints, echo,
			)
			if wErr != nil {
				_ = f.Close()
				stats.DeltaCapped = true
				stats.SkippedFiles++
				stats.SkippedBytes += toRead
				continue
			}
			stats.BytesRead += warmEnd
		}
		turns, effEnd, badLines, pErr := parseSessionFileFromFile(
			f, item.rel, entityID, item.startOff, item.snapSize, vOpts, hints, echo,
		)
		_ = f.Close()
		stats.BadLines += badLines
		if pErr != nil {
			if !errors.Is(pErr, os.ErrNotExist) {
				stats.DeltaCapped = true
				stats.SkippedFiles++
				stats.SkippedBytes += item.snapSize - item.startOff
			}
			continue
		}
		if effEnd > item.startOff {
			stats.BytesRead += effEnd - item.startOff
		}
		switch item.kind {
		case 0:
			stats.AppendedFiles++
		case 1:
			stats.NewFiles++
		case 2:
			stats.Rewritten++
		}
		for _, it := range turns {
			sid := it.Turn.SessionID
			if sid == "" {
				continue
			}
			if item.kind == 2 {
				ov.ReplacedSIDs[sid] = true
			}
			turnsBySID[sid] = append(turnsBySID[sid], it)
			pm := ov.DeltaPostings[sid]
			if pm == nil {
				pm = map[string]int{}
				ov.DeltaPostings[sid] = pm
			}
			extractTurnPlanePostings(&it.Turn, it.Spans, pm, redactFn)
		}
	}

	for sid, turns := range turnsBySID {
		ov.AppendedCards[sid] = BuildCardWithRedact(turns, redactFn)
	}
	return ov, stats, nil
}

// EffectiveRecallView represents the read-only merged base + delta view for one query.
type EffectiveRecallView struct {
	Cards    []SessionCard
	BySID    map[string]int
	Postings map[string][]RecallPosting
	Delta    DeltaStats
}

// LoadEffectiveRecallView loads the base recall-v1 generation (if valid) and merges
// the read-only byte-offset delta overlay in memory using default r3 redaction.
// Never writes to disk (P2.3 step 8).
func LoadEffectiveRecallView(h *store.Home, cfg ConfigV3, maxDeltaBytes int64) (*EffectiveRecallView, error) {
	return LoadEffectiveRecallViewWithPolicy(h, cfg, maxDeltaBytes, redact.Policy{})
}

// LoadEffectiveRecallViewWithPolicy loads the base recall-v1 generation (validating
// ErasuresDigest, PolicyDigest, and VoiceHintsDigest) and merges the read-only
// byte-offset delta overlay in memory under policy (P1-2, P2-11).
func LoadEffectiveRecallViewWithPolicy(h *store.Home, cfg ConfigV3, maxDeltaBytes int64, policy redact.Policy) (*EffectiveRecallView, error) {
	if h == nil {
		return &EffectiveRecallView{BySID: map[string]int{}, Postings: map[string][]RecallPosting{}}, nil
	}
	vOpts, err := sessionVerifyOptsForConfigStrict(h, cfg)
	if err != nil {
		return nil, err
	}
	policyID := policy.ID()
	redactFn := func(v string) string { return policy.Redact(v).Text }
	for attempt := 0; attempt < 2; attempt++ {
		if hasPurgeInProgressMarker(h) {
			return nil, fail(ErrPurgeIncomplete, "unfinished purge in progress; complete purge recovery before reading")
		}
		digestStart := ComputeErasuresDigest(h)
		base, _ := LoadRecallIndexWithPolicy(h, policyID)
		var man *RecallManifest
		var fileSIDs map[string][]string
		if base != nil && base.Manifest.ErasuresDigest == digestStart {
			cp := base.Manifest
			man = &cp
			fileSIDs = base.FileSIDs
		} else {
			base = nil
		}
		hints := LoadVoiceHints(RecallV1Dir(h))
		ov, dStats, err := readSessionDeltaInternal(sessionsDirPath(h), cfg.EntityID, man, maxDeltaBytes, vOpts, hints, fileSIDs, redactFn)
		if err != nil {
			return nil, err
		}
		// Re-check ErasuresDigest before returning (P2.1).
		if ComputeErasuresDigest(h) != digestStart {
			InvalidateRecallIndexCache(h)
			continue
		}
		return mergeBaseAndDelta(base, ov, dStats), nil
	}
	return nil, fail(ErrSnapshotDrift, "erasures_digest changed concurrently during recall query")
}

func mergeBaseAndDelta(base *RecallIndex, ov *DeltaOverlay, stats DeltaStats) *EffectiveRecallView {
	// Fast path: valid base and zero delta changes -> reuse base slices read-only!
	if base != nil && len(ov.DroppedFiles) == 0 && len(ov.ReplacedSIDs) == 0 && len(ov.AppendedCards) == 0 {
		return &EffectiveRecallView{
			Cards:    base.Cards,
			BySID:    base.BySID,
			Postings: base.Postings,
			Delta:    stats,
		}
	}

	cardBySID := map[string]SessionCard{}
	postBySID := map[string]map[string]int{}

	if base != nil {
		for docID, c := range base.Cards {
			if ov.ReplacedSIDs[c.SID] || ov.DroppedSIDHint[c.SID] {
				continue
			}
			cardBySID[c.SID] = c
			_ = docID
		}
		for term, list := range base.Postings {
			for _, p := range list {
				if p.DocID < 0 || p.DocID >= len(base.Cards) {
					continue
				}
				sid := base.Cards[p.DocID].SID
				if ov.ReplacedSIDs[sid] || ov.DroppedSIDHint[sid] {
					continue
				}
				pm := postBySID[sid]
				if pm == nil {
					pm = map[string]int{}
					postBySID[sid] = pm
				}
				pm[term] += p.TF
			}
		}
	}

	for sid, dc := range ov.AppendedCards {
		if existing, ok := cardBySID[sid]; ok && !ov.ReplacedSIDs[sid] {
			cardBySID[sid] = MergeCard(existing, dc)
		} else {
			cardBySID[sid] = dc
		}
		if dpm := ov.DeltaPostings[sid]; len(dpm) > 0 {
			pm := postBySID[sid]
			if pm == nil || ov.ReplacedSIDs[sid] {
				pm = make(map[string]int, len(dpm))
				postBySID[sid] = pm
			}
			for term, tf := range dpm {
				pm[term] += tf
			}
		}
	}

	sids := make([]string, 0, len(cardBySID))
	for sid := range cardBySID {
		sids = append(sids, sid)
	}
	slices.Sort(sids)

	cards := make([]SessionCard, 0, len(sids))
	bySID := make(map[string]int, len(sids))
	postings := map[string][]RecallPosting{}
	for docID, sid := range sids {
		bySID[sid] = docID
		cards = append(cards, cardBySID[sid])
		for term, tf := range postBySID[sid] {
			if tf > 0 {
				postings[term] = append(postings[term], RecallPosting{DocID: docID, TF: tf})
			}
		}
	}
	return &EffectiveRecallView{
		Cards:    cards,
		BySID:    bySID,
		Postings: postings,
		Delta:    stats,
	}
}
