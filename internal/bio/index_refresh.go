package bio

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	indexManifestVersion  = "sula-bio/index-manifest@1"
	indexManifestFileName = "index_manifest.json"
	indexDeltaPrefix      = "index-delta-"
	indexDeltaMagic       = "SBID02\x00\x01" // v2: zero-plaintext structural + hashed-token delta segments (I2)

	// Small-ledger synchronous compaction thresholds (Astra §1.3).
	smallLedgerMaxEntries  = 256
	smallLedgerMaxSessions = 128
	smallLedgerMaxTurns    = 2048
	smallLedgerMaxBytes    = 2 << 20 // 2 MiB

	// Large-ledger bounded delta compaction thresholds (Astra §1.3).
	maxDeltaSegments = 64
	maxDeltaBytes    = 4 << 20 // 4 MiB
)

// IndexTelemetrySnapshot exposes atomic counters for verifying delta hits,
// full base compactions, fallback rebuilds, and JSONL file opens in tests (Q3).
type IndexTelemetrySnapshot struct {
	DeltaHits        int64
	BaseCompactions  int64
	FallbackRebuilds int64
	JSONLFilesOpened int64
}

var (
	telDeltaHits        atomic.Int64
	telBaseCompactions  atomic.Int64
	telFallbackRebuilds atomic.Int64
	telJSONLFilesOpened atomic.Int64
)

// ReadIndexTelemetry returns current atomic index telemetry counters.
func ReadIndexTelemetry() IndexTelemetrySnapshot {
	return IndexTelemetrySnapshot{
		DeltaHits:        telDeltaHits.Load(),
		BaseCompactions:  telBaseCompactions.Load(),
		FallbackRebuilds: telFallbackRebuilds.Load(),
		JSONLFilesOpened: telJSONLFilesOpened.Load(),
	}
}

// ResetIndexTelemetry zeroes all atomic index telemetry counters (test helper).
func ResetIndexTelemetry() {
	telDeltaHits.Store(0)
	telBaseCompactions.Store(0)
	telFallbackRebuilds.Store(0)
	telJSONLFilesOpened.Store(0)
}

type deferIndexRefreshCtxKey struct{}

// WithDeferredIndexRefresh suppresses per-call disk index writes inside a batch
// (such as capture AttributeSpool) so the batch coordinator can refresh once per
// touched entity at batch end.
func WithDeferredIndexRefresh(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, deferIndexRefreshCtxKey{}, true)
}

func isDeferredIndexRefresh(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(deferIndexRefreshCtxKey{}).(bool)
	return v
}

// DeltaSegmentRef describes one immutable local/index-delta-<hex>.bin segment
// with explicit pre/post head transitions for contiguous chain verification (I1).
type DeltaSegmentRef struct {
	File               string `json:"file"`
	SHA256             string `json:"sha256"`
	Size               int64  `json:"size"`
	Kind               string `json:"kind"` // "entry" | "law" | "session" | "mixed"
	PreLedgerHead      string `json:"pre_ledger_head,omitempty"`
	PreLawsHead        string `json:"pre_laws_head,omitempty"`
	PreSessionsDigest  string `json:"pre_sessions_digest,omitempty"`
	PostLedgerHead     string `json:"post_ledger_head,omitempty"`
	PostLawsHead       string `json:"post_laws_head,omitempty"`
	PostSessionsDigest string `json:"post_sessions_digest,omitempty"`
}

// IndexManifest is the single atomic commit point in local/index_manifest.json
// tying compacted world-index@3 base files and bounded immutable delta segments
// to the entity, worktree identity, governance/erasure digest, and truth heads.
type IndexManifest struct {
	Format                  string            `json:"format"`
	IndexVersion            string            `json:"index_version"`
	EntityID                string            `json:"entity_id"`
	WorktreeKey             string            `json:"worktree_key"`
	GovDigest               string            `json:"gov_digest"`
	BaseLedgerHead          string            `json:"base_ledger_head"`
	BaseLawsHead            string            `json:"base_laws_head"`
	BaseSessionsDigest      string            `json:"base_sessions_digest"`
	BaseBuiltAt             string            `json:"base_built_at"`
	EffectiveLedgerHead     string            `json:"effective_ledger_head"`
	EffectiveLawsHead       string            `json:"effective_laws_head"`
	EffectiveSessionsDigest string            `json:"effective_sessions_digest"`
	DeltaSegments           []DeltaSegmentRef `json:"delta_segments,omitempty"`
	DeltaBytes              int64             `json:"delta_bytes,omitempty"`
	CompactionNeeded        bool              `json:"compaction_needed,omitempty"`
	Stats                   WorldIndexStats   `json:"stats"`
	UpdatedAt               string            `json:"updated_at"`
}

// DeltaEntryRef captures a newly published entry without plaintext body copies.
type DeltaEntryRef struct {
	ID      string `json:"id"`
	Seal    string `json:"seal"`
	RelPath string `json:"rel"`
}

// DeltaSessionRef captures one updated session file's structural metadata and
// irreversible entity-salted token hashes ONLY (zero raw title/body/topic/anchor plaintext, I2).
type DeltaSessionRef struct {
	SessionID    string   `json:"sid"`
	Month        string   `json:"month"`
	RelPath      string   `json:"rel"`
	Size         int64    `json:"size"`
	MtimeNano    int64    `json:"mtime_nano"`
	TurnCount    int      `json:"turn_count"`
	HeadSHA      string   `json:"head_sha"`
	FirstTS      string   `json:"first_ts,omitempty"`
	LastTS       string   `json:"last_ts,omitempty"`
	ErasedSeqs   []int    `json:"erased_seqs,omitempty"`
	HashedTokens []uint64 `json:"hashed_tokens,omitempty"`
}

// IndexDeltaSegment is an immutable, checksum-verified delta payload stored at
// local/index-delta-<digest16>.bin (zero plaintext copies).
type IndexDeltaSegment struct {
	PrevDigest         string            `json:"prev_digest,omitempty"`
	EntityID           string            `json:"entity_id"`
	GovDigest          string            `json:"gov_digest"`
	PreLedgerHead      string            `json:"pre_ledger_head,omitempty"`
	PostLedgerHead     string            `json:"post_ledger_head,omitempty"`
	PreLawsHead        string            `json:"pre_laws_head,omitempty"`
	PostLawsHead       string            `json:"post_laws_head,omitempty"`
	PreSessionsDigest  string            `json:"pre_sessions_digest,omitempty"`
	PostSessionsDigest string            `json:"post_sessions_digest,omitempty"`
	Entries            []DeltaEntryRef   `json:"entries,omitempty"`
	LawsChanged        bool              `json:"laws_changed,omitempty"`
	LawsHead           string            `json:"laws_head,omitempty"`
	LawsCount          int               `json:"laws_count,omitempty"`
	Sessions           []DeltaSessionRef `json:"sessions,omitempty"`
	CreatedAt          string            `json:"created_at"`
}

// IndexChangeSet collects committed truth mutations within a single transaction
// so RefreshIndexAfterWrite runs at most once per tx before releasing the lease.
type IndexChangeSet struct {
	PreLedgerHead  string
	PreHeadUnknown bool
	PreLawsHead    string
	Entries        []DeltaEntryRef
	LawsChanged    bool
	LawsHead       string
	LawsCount      int
	Sessions       []DeltaSessionRef
}

func worktreeKeyForHome(h *store.Home) string {
	if h == nil {
		return ""
	}
	return digest([]byte("sula-bio/worktree-key@1\n" + store.CanonicalPath(h.Path())))
}

func hashDeltaToken(entityID, tok string) uint64 {
	hw := fnv.New64a()
	_, _ = hw.Write([]byte("sula-bio/delta-tok@2\x00"))
	_, _ = hw.Write([]byte(entityID))
	_, _ = hw.Write([]byte{0})
	_, _ = hw.Write([]byte(tok))
	return hw.Sum64()
}

// indexGovDigestStrict computes the authoritative governance + erasure generation
// digest across SharedRoot/erasures and PrivateRoot/erasures. Any non-NotExist
// directory or tombstone read error is returned explicitly (B2).
func indexGovDigestStrict(h *store.Home, cfg ConfigV3) (string, error) {
	if h == nil || h.Root() == nil {
		return "", errors.New("storage root unavailable for governance digest")
	}
	root := h.Root()
	hasErasuresDir := false
	if st, err := root.Lstat("erasures"); err == nil {
		if !st.IsDir() {
			return "", errors.New("shared erasures path is not a directory")
		}
		hasErasuresDir = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if h.PrivateRoot() != nil {
		if st, err := h.PrivateRoot().Lstat("erasures"); err == nil {
			if !st.IsDir() {
				return "", errors.New("private erasures path is not a directory")
			}
			hasErasuresDir = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	erasureDigest := ""
	if hasErasuresDir {
		ctrls := cfg.ActiveControllers()
		pubkeys := mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(root))
		tombstones, err := LoadErasuresForEntity(root, h.PrivateRoot(), cfg.EntityID, ctrls, pubkeys)
		if err != nil {
			return "", err
		}
		if len(tombstones) > 0 {
			seals := make([]string, len(tombstones))
			for i, ts := range tombstones {
				seals[i] = ts.Seal
			}
			slices.Sort(seals)
			erasureDigest = DomainSHA256Hex(DomainErasure, []byte(strings.Join(seals, "\n")))
		}
	}
	return cfg.ControllerFrontierDigest() + "|" + erasureDigest, nil
}

// sessionGovDigestStrict computes the session-surface governance + erasure
// digest decoupled from entry-only erasures and entry/law heads. Adding,
// editing, or erasing entries/laws never invalidates session_catalog.json,
// session_meta.json, or session_postings.bin; only controller frontier changes
// or session/turn erasures invalidate session caches.
func sessionGovDigestStrict(h *store.Home, cfg ConfigV3) (string, error) {
	if h == nil || h.Root() == nil {
		return "", errors.New("storage root unavailable for session governance digest")
	}
	root := h.Root()
	hasErasuresDir := false
	if st, err := root.Lstat("erasures"); err == nil {
		if !st.IsDir() {
			return "", errors.New("shared erasures path is not a directory")
		}
		hasErasuresDir = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if h.PrivateRoot() != nil {
		if st, err := h.PrivateRoot().Lstat("erasures"); err == nil {
			if !st.IsDir() {
				return "", errors.New("private erasures path is not a directory")
			}
			hasErasuresDir = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	erasureDigest := ""
	if hasErasuresDir {
		ctrls := cfg.ActiveControllers()
		pubkeys := mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(root))
		tombstones, err := LoadErasuresForEntity(root, h.PrivateRoot(), cfg.EntityID, ctrls, pubkeys)
		if err != nil {
			return "", err
		}
		var seals []string
		for _, ts := range tombstones {
			if tombstoneAffectsSessions(ts) {
				seals = append(seals, ts.Seal)
			}
		}
		if len(seals) > 0 {
			slices.Sort(seals)
			erasureDigest = DomainSHA256Hex(DomainErasure, []byte(strings.Join(seals, "\n")))
		}
	}
	return cfg.ControllerFrontierDigest() + "|" + erasureDigest, nil
}

func tombstoneAffectsSessions(ts ErasureV1) bool {
	if len(ts.Erases) == 0 {
		return true
	}
	for _, target := range ts.Erases {
		t := strings.TrimSpace(target)
		// Entry-only targets ("k-..." or "entry:...") do not affect session JSONL files.
		if strings.HasPrefix(t, "k-") || strings.HasPrefix(t, "entry:") {
			continue
		}
		return true
	}
	return false
}

func indexGovDigest(h *store.Home, cfg ConfigV3) string {
	d, err := indexGovDigestStrict(h, cfg)
	if err != nil {
		return "ERR:" + err.Error()
	}
	return d
}

func encodeIndexDeltaSegment(seg IndexDeltaSegment) ([]byte, string, error) {
	payload, err := json.Marshal(seg)
	if err != nil {
		return nil, "", err
	}
	buf := make([]byte, 0, len(indexDeltaMagic)+len(payload)+binChecksumBytes)
	buf = append(buf, indexDeltaMagic...)
	buf = append(buf, payload...)
	full := appendBinChecksum(buf)
	sum := sha256.Sum256(full)
	return full, hex.EncodeToString(sum[:]), nil
}

func decodeIndexDeltaSegment(raw []byte, expectedSHA string) (IndexDeltaSegment, error) {
	if len(expectedSHA) != 64 || !hex64.MatchString(expectedSHA) {
		return IndexDeltaSegment{}, errors.New("delta segment missing valid sha256")
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != expectedSHA {
		return IndexDeltaSegment{}, errors.New("delta segment sha256 mismatch")
	}
	payload, err := verifyAndStripBinChecksum(raw)
	if err != nil {
		return IndexDeltaSegment{}, err
	}
	if len(payload) < len(indexDeltaMagic) || string(payload[:len(indexDeltaMagic)]) != indexDeltaMagic {
		return IndexDeltaSegment{}, errors.New("bad delta segment magic")
	}
	var seg IndexDeltaSegment
	if err := json.Unmarshal(payload[len(indexDeltaMagic):], &seg); err != nil {
		return IndexDeltaSegment{}, err
	}
	return seg, nil
}

func readIndexManifest(h *store.Home) (*IndexManifest, error) {
	if h == nil || h.CachePath() == "" {
		return nil, os.ErrNotExist
	}
	root, err := store.OpenDirPinned(h.CachePath())
	if err != nil {
		return nil, err
	}
	defer root.Close()
	raw, err := store.ReadRegularBounded(root, indexManifestFileName, 8<<20)
	if err != nil {
		return nil, err
	}
	var m IndexManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("corrupt index manifest: %w", err)
	}
	if m.Format != indexManifestVersion || m.IndexVersion != WorldIndexVersion {
		return nil, errors.New("unsupported index manifest version")
	}
	return &m, nil
}

func writeIndexManifestWithWriter(m IndexManifest, writeFn func(string, []byte) error) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return writeFn(indexManifestFileName, raw)
}

// cleanupListedDeltaSegments removes ONLY validated delta segment files owned
// by prevManifest and surfaces the first non-NotExist error (B1/B2).
func cleanupListedDeltaSegments(prev *IndexManifest, removeFn func(string) error) error {
	if prev == nil || removeFn == nil {
		return nil
	}
	var firstErr error
	for _, ref := range prev.DeltaSegments {
		if isValidDeltaSegmentFile(ref.File) {
			if err := removeFn(ref.File); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// isSmallLedgerFast classifies small vs large ledgers in O(1) without reading
// full large catalogs or session JSONL files.
func isSmallLedgerFast(h *store.Home) bool {
	if h == nil || h.CachePath() == "" {
		return false
	}
	for _, name := range []string{worldIndexFileName, sessionCatalogFileName} {
		if st, err := os.Lstat(filepath.Join(h.CachePath(), name)); err == nil && st.Size() > smallLedgerMaxBytes {
			return false
		}
	}
	if m, err := readIndexManifest(h); err == nil {
		if m.Stats.IndexedEntries > smallLedgerMaxEntries ||
			m.Stats.IndexedSessions > smallLedgerMaxSessions ||
			m.Stats.IndexedTurns > smallLedgerMaxTurns {
			return false
		}
		return true
	}
	if idx, err := readCachedWorldIndexHeader(h); err == nil {
		if idx.Stats.IndexedEntries > smallLedgerMaxEntries ||
			idx.Stats.IndexedSessions > smallLedgerMaxSessions ||
			idx.Stats.IndexedTurns > smallLedgerMaxTurns {
			return false
		}
		return true
	}
	if mc, err := readCachedSessionMeta(h); err == nil {
		if len(mc.Sessions) > smallLedgerMaxSessions {
			return false
		}
		turns := 0
		for _, se := range mc.Sessions {
			turns += se.TurnCount
			if turns > smallLedgerMaxTurns {
				return false
			}
		}
	}
	// Quick bounded count of entry files across entries/<shard> (stops immediately at >smallLedgerMaxEntries).
	if h.Root() != nil {
		if entriesDir, err := h.Root().Open("entries"); err == nil {
			shards, rErr := entriesDir.ReadDir(-1)
			_ = entriesDir.Close()
			if rErr == nil {
				entryCount := 0
				for _, sh := range shards {
					if !sh.IsDir() || !shardName.MatchString(sh.Name()) {
						continue
					}
					sd, sErr := h.Root().Open(path.Join("entries", sh.Name()))
					if sErr != nil {
						continue
					}
					items, _ := sd.ReadDir(-1)
					_ = sd.Close()
					for _, it := range items {
						if !it.IsDir() && strings.HasSuffix(it.Name(), ".md") {
							entryCount++
							if entryCount > smallLedgerMaxEntries {
								return false
							}
						}
					}
				}
			}
		}
	}
	if files, err := scanSessionFilesMeta(h.SessionsRoot()); err == nil {
		if len(files) > smallLedgerMaxSessions {
			return false
		}
		var totalBytes int64
		for _, f := range files {
			totalBytes += f.Size
			if totalBytes > smallLedgerMaxBytes {
				return false
			}
		}
	}
	return true
}

// buildDeltaSessionRef constructs a zero-plaintext DeltaSessionRef from an
// already-parsed session right after publish (zero raw title/body/topic copies, I2).
func buildDeltaSessionRef(h *store.Home, cfg ConfigV3, relPath, month string, ps ParsedSession) DeltaSessionRef {
	ref := DeltaSessionRef{
		SessionID: ps.SessionID,
		Month:     month,
		RelPath:   relPath,
		TurnCount: len(ps.Turns),
		HeadSHA:   ps.HeadSHA,
	}
	if h != nil && h.SessionsRoot() != nil {
		if st, err := h.SessionsRoot().Lstat(relPath); err == nil {
			ref.Size = st.Size()
			ref.MtimeNano = st.ModTime().UnixNano()
		}
	}
	var activeTurns []SessionTurn
	for _, t := range ps.Turns {
		if ref.FirstTS == "" {
			ref.FirstTS = t.Timestamp
		}
		ref.LastTS = t.Timestamp
		if t.Erased {
			ref.ErasedSeqs = append(ref.ErasedSeqs, t.TurnSeq)
			continue
		}
		activeTurns = append(activeTurns, t)
	}
	toks := extractSessionIndexTokens(activeTurns)
	if len(toks) > 0 {
		hashes := make([]uint64, len(toks))
		for i, tok := range toks {
			hashes[i] = hashDeltaToken(cfg.EntityID, tok)
		}
		slices.Sort(hashes)
		ref.HashedTokens = slices.Compact(hashes)
	}
	return ref
}

// RefreshIndexAfterWrite maintains derived index freshness strictly inside an
// active, fenced write transaction (B1). Small ledgers compact synchronously
// (stale=false, delta_segments=0); large ledgers append a bounded zero-plaintext
// immutable delta segment with 0 full-graph compactions and 0 unrelated JSONL reads.
func (s *Service) RefreshIndexAfterWrite(ctx context.Context, h *store.Home, tx *store.Tx, cfg ConfigV3, cs IndexChangeSet) error {
	if isDeferredIndexRefresh(ctx) {
		return nil
	}
	if h == nil || tx == nil || !cfg.FormatAccess.CanWrite() || h.CachePath() == "" || !h.PotentiallyWritable() || cfg.RoleKind == "backup_readonly" {
		return nil
	}
	if err := tx.CheckFence(); err != nil {
		return err
	}
	if len(cs.Entries) == 0 && !cs.LawsChanged && len(cs.Sessions) == 0 {
		return nil
	}
	InvalidatePortraitCache(h)

	if isSmallLedgerFast(h) {
		_, err := s.compactIndexWithTx(h, tx, cfg, false)
		return err
	}
	return s.appendDeltaSegmentWithTx(h, tx, cfg, cs)
}

// CompactOrRefreshIndex runs a single locked, fenced refresh/compaction pass on h
// (used at harvest batch end, explicit index rebuild, or doctor --fix).
func (s *Service) CompactOrRefreshIndex(ctx context.Context, h *store.Home, cfg ConfigV3) error {
	_, err := s.compactIndexLocked(ctx, h, cfg, false)
	return err
}

func (s *Service) compactIndexLocked(ctx context.Context, h *store.Home, cfg ConfigV3, forceRaw bool) (WorldIndex, error) {
	if err := CheckFormatWrite(cfg.FormatAccess); err != nil {
		return WorldIndex{}, err
	}
	writable := h != nil && cfg.FormatAccess.CanWrite() && h.CachePath() != "" && h.PotentiallyWritable() && cfg.RoleKind != "backup_readonly"
	if !writable {
		return WorldIndex{}, fail(ErrFSReadOnly, "ledger is not writable; cannot persist rebuilt world index")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var out WorldIndex
	err := h.Update(ctx, func(tx *store.Tx) error {
		curCfg, err := CheckWriteIdentity(h, cfg.EntityID)
		if err != nil {
			return err
		}
		if err := CheckFormatWrite(curCfg.FormatAccess); err != nil {
			return err
		}
		if curCfg.RoleKind == "backup_readonly" {
			return fail(ErrFSReadOnly, "backup_readonly ledger cannot persist world index")
		}
		idx, err := s.compactIndexWithTxCtx(ctx, h, tx, curCfg, forceRaw)
		if err != nil {
			return err
		}
		out = idx
		return nil
	})
	return out, err
}

func (s *Service) compactIndexWithTx(
	h *store.Home,
	tx *store.Tx,
	cfg ConfigV3,
	forceRaw bool,
) (WorldIndex, error) {
	return s.compactIndexWithTxCtx(context.Background(), h, tx, cfg, forceRaw)
}

func (s *Service) compactIndexWithTxCtx(
	ctx context.Context,
	h *store.Home,
	tx *store.Tx,
	cfg ConfigV3,
	forceRaw bool,
) (WorldIndex, error) {
	if ctx != nil && ctx.Err() != nil {
		return WorldIndex{}, ctx.Err()
	}
	if tx == nil {
		return WorldIndex{}, errors.New("compactIndexWithTx requires an active transaction")
	}
	if err := tx.CheckFence(); err != nil {
		return WorldIndex{}, err
	}
	// B2 S0 Minimal-Safety Invariant: Ordinary index rebuild / compaction / doctor --fix
	// MUST NEVER clear purge_in_progress.json or re-index truth while ANY purge marker exists
	// (whether v2, legacy v1 ID-only, empty, or corrupt). Only an authorized Purge retry
	// inside h.Update may complete full cascade cleanup and clear the marker.
	if _, hasPurgeMarker, pmErr := readPurgeInProgressState(h); pmErr != nil {
		return WorldIndex{}, fail(ErrPurgeIncomplete, "unreadable or corrupt purge_in_progress marker: "+pmErr.Error())
	} else if hasPurgeMarker {
		return WorldIndex{}, fail(ErrPurgeIncomplete, "unfinished purge in progress; re-run sula-bio purge with the original targets and authorization before rebuilding index")
	}
	govDig, err := indexGovDigestStrict(h, cfg)
	if err != nil {
		return WorldIndex{}, err
	}
	sessGovDig, err := sessionGovDigestStrict(h, cfg)
	if err != nil {
		return WorldIndex{}, err
	}
	prevManifest, _ := readIndexManifest(h)

	var entries []EntryV4
	if forceRaw {
		entries, err = EnumerateEntries(h.Root(), cfg)
	} else {
		entries, _, err = loadEntriesCatalogedWithWriter(h, cfg, true, tx.WriteCacheFile)
	}
	if err != nil {
		return WorldIndex{}, err
	}
	laws, err := ReadLawsTolerant(h, cfg)
	if err != nil {
		return WorldIndex{}, err
	}
	verifyOpts, voErr := sessionVerifyOptsForConfigStrict(h, cfg)
	if voErr != nil {
		return WorldIndex{}, voErr
	}

	var cat *SessionCatalog
	if forceRaw {
		sessions, sErr := EnumerateSessionFilesWithOptions(h.SessionsRoot(), cfg, verifyOpts)
		if sErr != nil {
			return WorldIndex{}, sErr
		}
		cat, err = buildSessionCatalogFromRecordsStrict(h, cfg, sessions, sessGovDig, s.now())
		if err != nil {
			return WorldIndex{}, err
		}
		if err := writeCachedSessionCatalogWithWriter(h.CachePath(), cat, tx.WriteCacheFile); err != nil {
			return WorldIndex{}, err
		}
	} else {
		cat, err = loadOrBuildSessionCatalogWithContext(ctx, h, cfg, sessGovDig, s.now(), true, tx.WriteCacheFile)
		if err != nil {
			if ctx != nil && ctx.Err() != nil {
				return WorldIndex{}, ctx.Err()
			}
			sessions, sErr := EnumerateSessionFilesWithOptions(h.SessionsRoot(), cfg, verifyOpts)
			if sErr != nil {
				return WorldIndex{}, err
			}
			cat, sErr = buildSessionCatalogFromRecordsStrict(h, cfg, sessions, sessGovDig, s.now())
			if sErr != nil {
				return WorldIndex{}, sErr
			}
			if wErr := writeCachedSessionCatalogWithWriter(h.CachePath(), cat, tx.WriteCacheFile); wErr != nil {
				return WorldIndex{}, wErr
			}
		}
	}

	if cat != nil && len(cat.Sessions) > 0 {
		if binData, bErr := buildTurnIndexFromDiskCtx(ctx, h, cfg, cat, sessGovDig, s.now()); bErr == nil && len(binData) > 0 {
			_ = tx.WriteCacheFile(turnIndexBinFileName, binData)
			binData = nil
			debug.FreeOSMemory()
		} else if ctx != nil && ctx.Err() != nil {
			return WorldIndex{}, ctx.Err()
		}
	}

	idx := BuildWorldIndexFromCatalog(cfg, entries, laws, cat, s.now())
	idx.GovDigest = govDig
	if err := writeCachedWorldIndexWithWriter(h.CachePath(), idx, tx.WriteCacheFile); err != nil {
		return WorldIndex{}, err
	}
	manifest := IndexManifest{
		Format:                  indexManifestVersion,
		IndexVersion:            WorldIndexVersion,
		EntityID:                cfg.EntityID,
		WorktreeKey:             worktreeKeyForHome(h),
		GovDigest:               govDig,
		BaseLedgerHead:          idx.LedgerHead,
		BaseLawsHead:            idx.LawsHead,
		BaseSessionsDigest:      idx.SessionsDigest,
		BaseBuiltAt:             idx.BuiltAt,
		EffectiveLedgerHead:     idx.LedgerHead,
		EffectiveLawsHead:       idx.LawsHead,
		EffectiveSessionsDigest: idx.SessionsDigest,
		Stats:                   idx.Stats,
		UpdatedAt:               s.now().UTC().Format(time.RFC3339Nano),
	}
	if err := writeIndexManifestWithWriter(manifest, tx.WriteCacheFile); err != nil {
		return WorldIndex{}, err
	}
	// Clean ONLY delta segments owned by the previous manifest and surface errors (B1/B2).
	if cErr := cleanupListedDeltaSegments(prevManifest, tx.RemoveCacheFile); cErr != nil {
		return idx, fmt.Errorf("cleanup previous delta segments: %w", cErr)
	}
	telBaseCompactions.Add(1)
	return idx, nil
}

func hasPersistedIndexBase(h *store.Home) (bool, error) {
	if h == nil || h.CachePath() == "" {
		return false, nil
	}
	for _, name := range []string{indexManifestFileName, worldIndexBinFileName, worldIndexFileName} {
		if _, err := os.Lstat(filepath.Join(h.CachePath(), name)); err == nil {
			return true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}

func (s *Service) appendDeltaSegmentWithTx(
	h *store.Home,
	tx *store.Tx,
	cfg ConfigV3,
	cs IndexChangeSet,
) error {
	if tx == nil {
		return errors.New("appendDeltaSegmentWithTx requires an active transaction")
	}
	if err := tx.CheckFence(); err != nil {
		return err
	}
	now := s.now().UTC()
	wtKey := worktreeKeyForHome(h)
	govDig, err := indexGovDigestStrict(h, cfg)
	if err != nil {
		return err
	}

	// Load manifest strictly matching EntityID, WorktreeKey, GovDigest, AND base header (B2/I1/I4).
	// If a large ledger has NO persisted base index at all yet (never indexed), stay O(1)
	// and surface an explicit non-fatal warning rather than silently returning nil or stalling
	// a single keyed write with a 100k-entry full rebuild. When a base DOES exist and its
	// governance/worktree changed, compact cleanly under the active write lock.
	var m IndexManifest
	if existing, err := readIndexManifest(h); err == nil {
		if existing.EntityID != cfg.EntityID ||
			existing.WorktreeKey != wtKey ||
			existing.GovDigest != govDig {
			_, cErr := s.compactIndexWithTx(h, tx, cfg, false)
			return cErr
		}
		m = *existing
	} else {
		baseIdx, bErr := readCachedWorldIndexHeader(h)
		if bErr != nil {
			if errors.Is(bErr, os.ErrNotExist) {
				return errors.New("large ledger has no base world index yet; run 'sula-bio index rebuild'")
			}
			_, cErr := s.compactIndexWithTx(h, tx, cfg, false)
			return cErr
		}
		if baseIdx.EntityID != cfg.EntityID ||
			baseIdx.IndexVersion != WorldIndexVersion ||
			baseIdx.GovDigest == "" || baseIdx.GovDigest != govDig {
			_, cErr := s.compactIndexWithTx(h, tx, cfg, false)
			return cErr
		}
		m = IndexManifest{
			Format:                  indexManifestVersion,
			IndexVersion:            WorldIndexVersion,
			EntityID:                cfg.EntityID,
			WorktreeKey:             wtKey,
			GovDigest:               govDig,
			BaseLedgerHead:          baseIdx.LedgerHead,
			BaseLawsHead:            baseIdx.LawsHead,
			BaseSessionsDigest:      baseIdx.SessionsDigest,
			BaseBuiltAt:             baseIdx.BuiltAt,
			EffectiveLedgerHead:     baseIdx.LedgerHead,
			EffectiveLawsHead:       baseIdx.LawsHead,
			EffectiveSessionsDigest: baseIdx.SessionsDigest,
			Stats:                   baseIdx.Stats,
		}
	}

	preLedger := m.EffectiveLedgerHead
	preLaws := m.EffectiveLawsHead
	preSessions := m.EffectiveSessionsDigest

	// I1: Enforce pre-tx head alignment for entries and laws! If a prior write
	// committed truth A whose delta/manifest failed, OR if pre-write head could not
	// be determined (PreHeadUnknown), compact cleanly now instead of letting write B
	// stamp A+B's endpoint over a B-only delta segment.
	if len(cs.Entries) > 0 && (cs.PreHeadUnknown || cs.PreLedgerHead == "" || preLedger != cs.PreLedgerHead) {
		_, cErr := s.compactIndexWithTx(h, tx, cfg, false)
		return cErr
	}
	if cs.LawsChanged && (cs.PreLawsHead == "" || preLaws != cs.PreLawsHead) {
		_, cErr := s.compactIndexWithTx(h, tx, cfg, false)
		return cErr
	}

	// Pre-validate session_meta.json alignment and compute post-state BEFORE encoding
	// the immutable delta segment so Pre*/Post* transitions are cryptographically bound
	// inside the segment SHA-256 (I1/I4).
	postLedger := preLedger
	postEntriesCount := m.Stats.IndexedEntries
	if len(cs.Entries) > 0 {
		entries, _, err := loadEntriesCatalogedWithWriter(h, cfg, true, tx.WriteCacheFile)
		if err != nil {
			return err
		}
		postLedger = LedgerHead(entries)
		fold := FoldEntriesV4(entries)
		postEntriesCount = len(fold.Canonical)
	}
	postLaws := preLaws
	postLawsCount := m.Stats.IndexedLaws
	if cs.LawsChanged {
		if cs.LawsHead != "" {
			postLaws = cs.LawsHead
			if cs.LawsCount >= 0 {
				postLawsCount = cs.LawsCount
			}
		} else {
			laws, lErr := ReadLawsTolerant(h, cfg)
			if lErr != nil {
				return lErr
			}
			postLaws = laws.Head
			postLawsCount = len(laws.Rules)
		}
	}

	var nextMetaRaw []byte
	postSessions := preSessions
	nextSessCnt := m.Stats.IndexedSessions
	nextTurnCnt := m.Stats.IndexedTurns
	if len(cs.Sessions) > 0 {
		sessGovDig, sgErr := sessionGovDigestStrict(h, cfg)
		if sgErr != nil {
			return sgErr
		}
		mc, mErr := readCachedSessionMeta(h)
		if mErr != nil || mc.EntityID != cfg.EntityID || mc.CatalogVersion != SessionCatalogVersion ||
			mc.GovDigest != sessGovDig || mc.SessionsDigest != preSessions {
			// Prior meta diverged from committed manifest (e.g. crashed prior publish); compact to recover cleanly.
			_, cErr := s.compactIndexWithTx(h, tx, cfg, false)
			return cErr
		}
		byID := make(map[string]int, len(mc.Sessions))
		for i, se := range mc.Sessions {
			byID[se.SessionID] = i
		}
		for _, ds := range cs.Sessions {
			// I4/S1-7: Refresh Title/Topic/Scope/Models/Harness/Machine/ErasedSeqs from authorized
			// session truth; never silently cache an empty shell or truncated prefix on error!
			seMeta, smErr := parseSessionCatalogMetaEntry(h.SessionsRoot(), cfg.EntityID, diskSessionFile{
				SessionID: ds.SessionID,
				Month:     ds.Month,
				RelPath:   ds.RelPath,
				Size:      ds.Size,
				MtimeNano: ds.MtimeNano,
			})
			if smErr != nil {
				return smErr
			}
			if idx, ok := byID[seMeta.SessionID]; ok {
				mc.Sessions[idx] = seMeta
			} else {
				byID[seMeta.SessionID] = len(mc.Sessions)
				mc.Sessions = append(mc.Sessions, seMeta)
			}
		}
		slices.SortFunc(mc.Sessions, func(a, b SessionCatalogEntry) int {
			return strings.Compare(a.SessionID, b.SessionID)
		})
		mc.SessionsDigest = SessionsDigestFromCatalog(mc.Sessions)
		mc.GovDigest = sessGovDig
		mc.BuiltAt = now.Format(time.RFC3339Nano)
		var jErr error
		nextMetaRaw, jErr = json.Marshal(mc)
		if jErr != nil {
			return jErr
		}
		postSessions = mc.SessionsDigest
		nextSessCnt, nextTurnCnt = 0, 0
		for _, se := range mc.Sessions {
			if se.TurnCount > 0 {
				nextSessCnt++
				nextTurnCnt += se.TurnCount - len(se.ErasedSeqs)
			}
		}
	}

	seg := IndexDeltaSegment{
		EntityID:           cfg.EntityID,
		GovDigest:          govDig,
		PreLedgerHead:      preLedger,
		PostLedgerHead:     postLedger,
		PreLawsHead:        preLaws,
		PostLawsHead:       postLaws,
		PreSessionsDigest:  preSessions,
		PostSessionsDigest: postSessions,
		Entries:            cs.Entries,
		LawsChanged:        cs.LawsChanged,
		LawsHead:           cs.LawsHead,
		LawsCount:          cs.LawsCount,
		Sessions:           cs.Sessions,
		CreatedAt:          now.Format(time.RFC3339Nano),
	}
	if len(m.DeltaSegments) > 0 {
		seg.PrevDigest = m.DeltaSegments[len(m.DeltaSegments)-1].SHA256
	}

	kind := "mixed"
	switch {
	case len(cs.Entries) > 0 && !cs.LawsChanged && len(cs.Sessions) == 0:
		kind = "entry"
	case cs.LawsChanged && len(cs.Entries) == 0 && len(cs.Sessions) == 0:
		kind = "law"
	case len(cs.Sessions) > 0 && len(cs.Entries) == 0 && !cs.LawsChanged:
		kind = "session"
	}

	rawSeg, shaHex, err := encodeIndexDeltaSegment(seg)
	if err != nil {
		return err
	}
	// Enforce hard delta cap BEFORE appending: when cumulative segments or bytes
	// would exceed bounds, compact cleanly under the active write lock so the
	// index catches up rather than halting refresh indefinitely (I4).
	if len(m.DeltaSegments)+1 > maxDeltaSegments || m.DeltaBytes+int64(len(rawSeg)) > maxDeltaBytes {
		_, cErr := s.compactIndexWithTx(h, tx, cfg, false)
		return cErr
	}

	segFile := indexDeltaPrefix + shaHex[:16] + ".bin"
	// Publish immutable delta segment BEFORE mutating session_meta.json or index_manifest.json (I1).
	if err := tx.WriteCacheFile(segFile, rawSeg); err != nil {
		return err
	}

	m.EffectiveLedgerHead = postLedger
	m.Stats.IndexedEntries = postEntriesCount
	m.EffectiveLawsHead = postLaws
	m.Stats.IndexedLaws = postLawsCount
	if len(nextMetaRaw) > 0 {
		if wErr := tx.WriteCacheFile(sessionMetaFileName, nextMetaRaw); wErr != nil {
			return wErr
		}
		m.EffectiveSessionsDigest = postSessions
		m.Stats.IndexedSessions = nextSessCnt
		m.Stats.IndexedTurns = nextTurnCnt
	}

	m.DeltaSegments = append(m.DeltaSegments, DeltaSegmentRef{
		File:               segFile,
		SHA256:             shaHex,
		Size:               int64(len(rawSeg)),
		Kind:               kind,
		PreLedgerHead:      preLedger,
		PreLawsHead:        preLaws,
		PreSessionsDigest:  preSessions,
		PostLedgerHead:     m.EffectiveLedgerHead,
		PostLawsHead:       m.EffectiveLawsHead,
		PostSessionsDigest: m.EffectiveSessionsDigest,
	})
	m.DeltaBytes += int64(len(rawSeg))
	m.CompactionNeeded = len(m.DeltaSegments) >= maxDeltaSegments || m.DeltaBytes >= maxDeltaBytes
	m.UpdatedAt = now.Format(time.RFC3339Nano)
	return writeIndexManifestWithWriter(m, tx.WriteCacheFile)
}

func buildSessionCatalogFromRecords(h *store.Home, cfg ConfigV3, records []SessionFileRecord, now time.Time) *SessionCatalog {
	govDig := indexGovDigest(h, cfg)
	cat, _ := buildSessionCatalogFromRecordsStrict(h, cfg, records, govDig, now)
	return cat
}

// buildSessionCatalogFromRecordsStrict builds a SessionCatalog from enumerated
// SessionFileRecords, rejecting any unreadable/corrupt session file (rec.Err != nil, I3).
func buildSessionCatalogFromRecordsStrict(h *store.Home, cfg ConfigV3, records []SessionFileRecord, govDig string, now time.Time) (*SessionCatalog, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for _, rec := range records {
		if rec.Err != nil {
			return nil, fmt.Errorf("session %s unreadable or corrupt: %w", rec.RelPath, rec.Err)
		}
	}
	anchorMap := map[string]int32{}
	var anchorList []string
	internAnchor := func(a string) int32 {
		if id, ok := anchorMap[a]; ok {
			return id
		}
		id := int32(len(anchorList))
		anchorMap[a] = id
		anchorList = append(anchorList, a)
		return id
	}
	postingsMap := map[string][]int32{}
	sessions := make([]SessionCatalogEntry, 0, len(records))
	sortedRecs := slices.Clone(records)
	slices.SortFunc(sortedRecs, func(a, b SessionFileRecord) int {
		return strings.Compare(a.SessionID, b.SessionID)
	})
	for i, rec := range sortedRecs {
		se, activeTurns := buildCatalogEntryFromParsed(h, rec.RelPath, rec.Month, rec.Parsed, internAnchor)
		for _, tok := range extractSessionIndexTokens(activeTurns) {
			postingsMap[tok] = append(postingsMap[tok], int32(i))
		}
		sessions = append(sessions, se)
	}
	tokens := make([]string, 0, len(postingsMap))
	for tok := range postingsMap {
		tokens = append(tokens, tok)
	}
	slices.Sort(tokens)
	postings := make([][]int32, len(tokens))
	for i, tok := range tokens {
		p := postingsMap[tok]
		if len(p) > 1 {
			slices.Sort(p)
			p = slices.Compact(p)
		}
		postings[i] = p
	}
	return &SessionCatalog{
		CatalogVersion: SessionCatalogVersion,
		Classifier:     SpanClassifierVersion,
		EntityID:       cfg.EntityID,
		GovDigest:      govDig,
		SessionsDigest: SessionsDigestFromCatalog(sessions),
		BuiltAt:        time.Now().UTC().Format(time.RFC3339Nano),
		Sessions:       sessions,
		Anchors:        anchorList,
		Tokens:         tokens,
		Postings:       postings,
	}, nil
}

func buildCatalogEntryFromParsed(
	h *store.Home,
	relPath, month string,
	ps ParsedSession,
	internAnchor func(string) int32,
) (SessionCatalogEntry, []SessionTurn) {
	se := SessionCatalogEntry{
		SessionID: ps.SessionID,
		Month:     month,
		RelPath:   relPath,
		TurnCount: len(ps.Turns),
		HeadSHA:   ps.HeadSHA,
	}
	if h != nil && h.SessionsRoot() != nil {
		if st, err := h.SessionsRoot().Lstat(relPath); err == nil {
			se.Size = st.Size()
			se.MtimeNano = st.ModTime().UnixNano()
		}
	}
	turnAnchors := map[int][]string{}
	const maxCatalogTurnSeq = 1_000_000
	maxSeq := len(ps.Turns)
	if maxSeq > maxCatalogTurnSeq {
		maxSeq = maxCatalogTurnSeq
	}
	for _, t := range ps.Turns {
		if t.TurnSeq > maxSeq && t.TurnSeq <= maxCatalogTurnSeq {
			maxSeq = t.TurnSeq
		}
	}
	turnSpanClasses := make([]uint8, maxSeq)
	echo := NewEchoWindow()
	modelSet := map[string]bool{}
	var activeTurns []SessionTurn
	for _, t := range ps.Turns {
		if se.FirstTS == "" {
			se.FirstTS = t.Timestamp
		}
		se.LastTS = t.Timestamp
		if t.Erased {
			se.ErasedSeqs = append(se.ErasedSeqs, t.TurnSeq)
			continue
		}
		spans := ClassifyTurn(&t, echo)
		echo.RecordTurn(&t, spans)
		if t.TurnSeq >= 1 && t.TurnSeq-1 < len(turnSpanClasses) {
			turnSpanClasses[t.TurnSeq-1] = uint8(DominantSpanClass(spans))
		}
		activeTurns = append(activeTurns, t)
		if t.Title != "" {
			se.Title = t.Title
		}
		if t.Topic != "" {
			se.Topic = t.Topic
		}
		if t.Scope != "" && se.Scope == "" {
			se.Scope = t.Scope
		}
		if t.Harness != "" && se.Harness == "" {
			se.Harness = t.Harness
		} else if t.Agent != "" && se.Harness == "" {
			se.Harness = t.Agent
		}
		if t.Machine != "" && se.Machine == "" {
			se.Machine = t.Machine
		}
		if t.Model != "" {
			modelSet[t.Model] = true
		}
		if ta := ExtractTurnAnchors(t); len(ta) > 0 {
			turnAnchors[t.TurnSeq] = ta
		}
	}
	if len(modelSet) > 0 {
		models := make([]string, 0, len(modelSet))
		for m := range modelSet {
			models = append(models, m)
		}
		slices.Sort(models)
		se.Models = models
	}
	se.TurnAnchors = packTurnAnchors(turnAnchors, internAnchor)
	se.TurnSpanClasses = turnSpanClasses
	return se, activeTurns
}

// verifyManifestAndLoadDeltas strictly validates recoverable persisted index
// coverage (manifest + base world header + governance/erasure digest + worktree +
// base session_catalog when deltas exist + complete chained delta segments +
// exact truth heads). Shared by both InspectWorldIndex and loadOrBuildWorldIndexFast (I1/B2).
func verifyManifestAndLoadDeltas(
	h *store.Home,
	cfg ConfigV3,
	ledgerHead, lawsHead, sessionsDigest string,
) (*IndexManifest, []IndexDeltaSegment, []string) {
	if hasPurgeInProgressMarker(h) {
		return nil, nil, []string{"purge_incomplete"}
	}
	m, err := readIndexManifest(h)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, []string{"manifest_absent"}
		}
		return nil, nil, []string{"manifest_corrupt"}
	}
	var reasons []string
	if m.EntityID != cfg.EntityID {
		reasons = append(reasons, "entity_id_mismatch")
	}
	if m.WorktreeKey != worktreeKeyForHome(h) {
		reasons = append(reasons, "worktree_mismatch")
	}
	wantGov, gErr := indexGovDigestStrict(h, cfg)
	wantSessGov, sgErr := sessionGovDigestStrict(h, cfg)
	if gErr != nil {
		reasons = append(reasons, "gov_digest_unreadable")
	} else if m.GovDigest != wantGov {
		reasons = append(reasons, "governance_or_erasure_changed")
	}
	// Verify base world_index.bin/.json header matches manifest.Base* & strict GovDigest (B2/I1).
	baseIdx, bErr := readCachedWorldIndexHeader(h)
	if bErr != nil ||
		baseIdx.IndexVersion != WorldIndexVersion ||
		baseIdx.EntityID != cfg.EntityID ||
		baseIdx.LedgerHead != m.BaseLedgerHead ||
		baseIdx.LawsHead != m.BaseLawsHead ||
		baseIdx.SessionsDigest != m.BaseSessionsDigest ||
		(gErr == nil && (baseIdx.GovDigest == "" || baseIdx.GovDigest != wantGov)) {
		reasons = append(reasons, "base_header_mismatch")
	}
	// Verify every delta segment exists, matches SHA-256, filename, size, govDigest,
	// contiguous Pre/Post head chain, and recomputed session digest from base+deltas (I1/B2).
	var deltas []IndexDeltaSegment
	if len(m.DeltaSegments) > 0 {
		// Delta application requires a recoverable base session_catalog matching m.BaseSessionsDigest & session GovDigest (I1/B2).
		baseCat, cErr := readCachedSessionCatalog(h)
		if cErr != nil || !baseCat.validStructure() ||
			baseCat.CatalogVersion != SessionCatalogVersion ||
			baseCat.EntityID != cfg.EntityID ||
			baseCat.SessionsDigest != m.BaseSessionsDigest ||
			(sgErr == nil && (baseCat.GovDigest == "" || baseCat.GovDigest != wantSessGov)) {
			reasons = append(reasons, "session_catalog_missing")
		}
		root, oErr := store.OpenDirPinned(h.CachePath())
		if oErr != nil {
			reasons = append(reasons, "delta_dir_unavailable")
		} else {
			defer root.Close()
			prevSHA := ""
			curLedger := m.BaseLedgerHead
			curLaws := m.BaseLawsHead
			curSessions := m.BaseSessionsDigest
			var sumBytes int64
			for _, ref := range m.DeltaSegments {
				if len(ref.SHA256) != 64 || !hex64.MatchString(ref.SHA256) ||
					!isValidDeltaSegmentFile(ref.File) ||
					ref.File != indexDeltaPrefix+ref.SHA256[:16]+".bin" {
					reasons = append(reasons, "delta_segment_corrupt")
					break
				}
				if ref.PreLedgerHead == "" || ref.PostLedgerHead == "" ||
					ref.PreLawsHead == "" || ref.PostLawsHead == "" ||
					ref.PreSessionsDigest == "" || ref.PostSessionsDigest == "" {
					reasons = append(reasons, "delta_chain_gap")
					break
				}
				if ref.PreLedgerHead != curLedger || ref.PreLawsHead != curLaws || ref.PreSessionsDigest != curSessions {
					reasons = append(reasons, "delta_chain_gap")
					break
				}
				raw, rErr := store.ReadRegularBounded(root, ref.File, maxDeltaBytes)
				if rErr != nil {
					reasons = append(reasons, "delta_segment_missing")
					break
				}
				if int64(len(raw)) != ref.Size {
					reasons = append(reasons, "delta_segment_corrupt")
					break
				}
				seg, dErr := decodeIndexDeltaSegment(raw, ref.SHA256)
				if dErr != nil || seg.EntityID != cfg.EntityID || seg.PrevDigest != prevSHA ||
					(gErr == nil && seg.GovDigest != wantGov) ||
					seg.PreLedgerHead != ref.PreLedgerHead || seg.PostLedgerHead != ref.PostLedgerHead ||
					seg.PreLawsHead != ref.PreLawsHead || seg.PostLawsHead != ref.PostLawsHead ||
					seg.PreSessionsDigest != ref.PreSessionsDigest || seg.PostSessionsDigest != ref.PostSessionsDigest {
					reasons = append(reasons, "delta_segment_corrupt")
					break
				}
				curLedger = ref.PostLedgerHead
				curLaws = ref.PostLawsHead
				curSessions = ref.PostSessionsDigest
				sumBytes += int64(len(raw))
				prevSHA = ref.SHA256
				deltas = append(deltas, seg)
			}
			if len(reasons) == 0 && sumBytes != m.DeltaBytes {
				reasons = append(reasons, "delta_bytes_mismatch")
			}
			if len(reasons) == 0 && (curLedger != m.EffectiveLedgerHead || curLaws != m.EffectiveLawsHead || curSessions != m.EffectiveSessionsDigest) {
				reasons = append(reasons, "delta_chain_endpoint_mismatch")
			}
			// Recompute effective sessions digest from baseCat + verified delta session refs (I1).
			if len(reasons) == 0 && baseCat != nil {
				recomp := recomputeEffectiveSessionsDigest(baseCat.Sessions, deltas)
				if recomp != m.EffectiveSessionsDigest {
					reasons = append(reasons, "delta_recomputed_sessions_mismatch")
				}
			}
		}
	} else if sgErr == nil && m.Stats.IndexedSessions > 0 {
		// Base-only compacted state with sessions: verify SBSP03 session_postings.bin matches session GovDigest (B2/I1).
		if _, pErr := readCachedSessionPostingsBin(h, cfg.EntityID, m.BaseSessionsDigest, wantSessGov); pErr != nil {
			reasons = append(reasons, "session_postings_mismatch")
		}
	}
	if m.EffectiveLedgerHead != ledgerHead {
		reasons = append(reasons, "ledger_head_mismatch")
	}
	if m.EffectiveLawsHead != lawsHead {
		reasons = append(reasons, "laws_head_mismatch")
	}
	if m.EffectiveSessionsDigest != sessionsDigest {
		reasons = append(reasons, "sessions_digest_mismatch")
	}
	return m, deltas, reasons
}

// applySessionDeltasToCatalog merges verified zero-plaintext DeltaSessionRefs into
// a cloned in-memory SessionCatalog by reading ONLY the changed session files from
// authorized truth under h.SessionsRoot() (0 unrelated JSONL reads, 0 plaintext in delta files, I2).
func applySessionDeltasToCatalog(h *store.Home, cfg ConfigV3, base *SessionCatalog, deltas []IndexDeltaSegment) *SessionCatalog {
	if base == nil {
		return nil
	}
	var sessionUpdates []DeltaSessionRef
	for _, d := range deltas {
		sessionUpdates = append(sessionUpdates, d.Sessions...)
	}
	if len(sessionUpdates) == 0 {
		return base
	}
	latestByID := map[string]DeltaSessionRef{}
	for _, ds := range sessionUpdates {
		latestByID[ds.SessionID] = ds
	}
	byID := make(map[string]int, len(base.Sessions)+len(latestByID))
	allIDs := make([]string, 0, len(base.Sessions)+len(latestByID))
	for i, se := range base.Sessions {
		byID[se.SessionID] = i
		allIDs = append(allIDs, se.SessionID)
	}
	for sid := range latestByID {
		if _, exists := byID[sid]; !exists {
			allIDs = append(allIDs, sid)
		}
	}
	slices.Sort(allIDs)

	anchorMap := map[string]int32{}
	var anchorList []string
	intern := func(a string) int32 {
		if id, ok := anchorMap[a]; ok {
			return id
		}
		id := int32(len(anchorList))
		anchorMap[a] = id
		anchorList = append(anchorList, a)
		return id
	}

	newSessions := make([]SessionCatalogEntry, len(allIDs))
	oldToNew := make(map[int]int, len(base.Sessions))
	changedTokens := map[int][]string{}

	verifyOpts := sessionVerifyOptsForConfig(h, cfg)
	useStrictVerify := len(verifyOpts.Controllers) > 0

	for newIdx, sid := range allIDs {
		if ds, updated := latestByID[sid]; updated {
			if h == nil || h.SessionsRoot() == nil {
				return nil
			}
			raw, rErr := store.ReadRegularBounded(h.SessionsRoot(), ds.RelPath, MaxSessionFileBytes+1)
			if rErr != nil {
				return nil
			}
			telJSONLFilesOpened.Add(1)
			var ps ParsedSession
			if useStrictVerify {
				var vErr error
				ps, vErr = ParseSessionFileWithOptions(raw, cfg.EntityID, ds.SessionID, verifyOpts)
				if vErr != nil {
					return nil
				}
			} else {
				var pErr error
				ps, pErr = parseSessionFileFast(raw, cfg.EntityID, ds.SessionID)
				if pErr != nil {
					return nil
				}
			}
			ps.Month = ds.Month
			ps.RelPath = ds.RelPath
			se, activeTurns := buildCatalogEntryFromParsed(h, ds.RelPath, ds.Month, ps, intern)
			newSessions[newIdx] = se
			if toks := extractSessionIndexTokens(activeTurns); len(toks) > 0 {
				changedTokens[newIdx] = toks
			}
			continue
		}
		oldIdx := byID[sid]
		oldToNew[oldIdx] = newIdx
		se := base.Sessions[oldIdx]
		se.TurnAnchors = remapPackedAnchors(se.TurnAnchors, base.Anchors, intern)
		newSessions[newIdx] = se
	}

	postingsMap := map[string][]int32{}
	for ti, tok := range base.Tokens {
		if ti >= len(base.Postings) {
			break
		}
		for _, oldSID := range base.Postings[ti] {
			if newIdx, ok := oldToNew[int(oldSID)]; ok {
				postingsMap[tok] = append(postingsMap[tok], int32(newIdx))
			}
		}
	}
	for newIdx, toks := range changedTokens {
		for _, tok := range toks {
			postingsMap[tok] = append(postingsMap[tok], int32(newIdx))
		}
	}
	tokens := make([]string, 0, len(postingsMap))
	for tok := range postingsMap {
		tokens = append(tokens, tok)
	}
	slices.Sort(tokens)
	postings := make([][]int32, len(tokens))
	for i, tok := range tokens {
		p := postingsMap[tok]
		if len(p) > 1 {
			slices.Sort(p)
			p = slices.Compact(p)
		}
		postings[i] = p
	}
	return &SessionCatalog{
		CatalogVersion: base.CatalogVersion,
		Classifier:     base.Classifier,
		EntityID:       base.EntityID,
		GovDigest:      base.GovDigest,
		SessionsDigest: SessionsDigestFromCatalog(newSessions),
		BuiltAt:        base.BuiltAt,
		Sessions:       newSessions,
		Anchors:        anchorList,
		Tokens:         tokens,
		Postings:       postings,
	}
}

func recomputeEffectiveSessionsDigest(baseSessions []SessionCatalogEntry, deltas []IndexDeltaSegment) string {
	byID := make(map[string]SessionCatalogEntry, len(baseSessions))
	for _, se := range baseSessions {
		byID[se.SessionID] = se
	}
	for _, d := range deltas {
		for _, ds := range d.Sessions {
			prev := byID[ds.SessionID]
			prev.SessionID = ds.SessionID
			prev.Month = ds.Month
			prev.RelPath = ds.RelPath
			prev.Size = ds.Size
			prev.MtimeNano = ds.MtimeNano
			prev.TurnCount = ds.TurnCount
			prev.HeadSHA = ds.HeadSHA
			prev.FirstTS = ds.FirstTS
			prev.LastTS = ds.LastTS
			prev.ErasedSeqs = slices.Clone(ds.ErasedSeqs)
			byID[ds.SessionID] = prev
		}
	}
	merged := make([]SessionCatalogEntry, 0, len(byID))
	for _, se := range byID {
		merged = append(merged, se)
	}
	return SessionsDigestFromCatalog(merged)
}

func sessionCatalogErasedDigest(sessions []SessionCatalogEntry) string {
	sorted := slices.Clone(sessions)
	slices.SortFunc(sorted, func(a, b SessionCatalogEntry) int {
		return strings.Compare(a.SessionID, b.SessionID)
	})
	h := sha256.New()
	for _, se := range sorted {
		if len(se.ErasedSeqs) == 0 {
			continue
		}
		_, _ = fmt.Fprintf(h, "%s:", se.SessionID)
		for _, seq := range se.ErasedSeqs {
			_, _ = fmt.Fprintf(h, "%d,", seq)
		}
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func sessionVerifyOptsForConfig(h *store.Home, cfg ConfigV3) VerifySessionV2Options {
	opts, _ := sessionVerifyOptsForConfigStrict(h, cfg)
	return opts
}

// sessionVerifyOptsForConfigStrict loads active controller pubkeys and erasure
// tombstones, returning any tombstone read error explicitly (I3/B2).
func sessionVerifyOptsForConfigStrict(h *store.Home, cfg ConfigV3) (VerifySessionV2Options, error) {
	ctrls := cfg.ActiveControllers()
	if len(ctrls) == 0 {
		return VerifySessionV2Options{}, nil
	}
	pubkeys := mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(h.Root()))
	var tombstones []ErasureV1
	if h != nil && h.Root() != nil {
		var err error
		tombstones, err = LoadErasuresForEntity(h.Root(), h.PrivateRoot(), cfg.EntityID, ctrls, pubkeys)
		if err != nil {
			return VerifySessionV2Options{}, fmt.Errorf("load erasure tombstones: %w", err)
		}
	}
	return VerifySessionV2Options{
		Controllers: ctrls,
		PubKeys:     pubkeys,
		Tombstones:  tombstones,
	}, nil
}

func loadOrBuildSessionCatalogWithWriter(
	h *store.Home,
	cfg ConfigV3,
	govDig string,
	now time.Time,
	allowWriteCache bool,
	writeFn func(string, []byte) error,
) (*SessionCatalog, error) {
	return loadOrBuildSessionCatalogWithContext(context.Background(), h, cfg, govDig, now, allowWriteCache, writeFn)
}

func loadOrBuildSessionCatalogWithContext(
	ctx context.Context,
	h *store.Home,
	cfg ConfigV3,
	govDig string,
	now time.Time,
	allowWriteCache bool,
	writeFn func(string, []byte) error,
) (*SessionCatalog, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	var existingDigest, existingGov, existingErasedDig string
	if prev, err := readCachedSessionCatalog(h); err == nil && prev.EntityID == cfg.EntityID && prev.CatalogVersion == SessionCatalogVersion {
		existingDigest = prev.SessionsDigest
		existingGov = prev.GovDigest
		existingErasedDig = sessionCatalogErasedDigest(prev.Sessions)
	}
	cat, err := loadOrBuildSessionCatalogCtx(ctx, h, cfg, now, false)
	if err != nil {
		return nil, err
	}
	cat.GovDigest = govDig
	curErasedDig := sessionCatalogErasedDigest(cat.Sessions)
	if allowWriteCache && cfg.FormatAccess.CanWrite() && h.CachePath() != "" && h.PotentiallyWritable() && cfg.RoleKind != "backup_readonly" {
		_, metaFresh := loadSessionMetaIfFresh(h, cfg)
		// Rewrite if missing, SessionsDigest changed, GovDigest changed, exact ErasedSeqs bitmap changed (B2),
		// or session_meta.json on disk is stale/racy relative to current session file mtimes.
		if existingDigest == "" || existingDigest != cat.SessionsDigest || existingGov != govDig || existingErasedDig != curErasedDig || !metaFresh {
			if wErr := writeCachedSessionCatalogWithWriter(h.CachePath(), cat, writeFn); wErr != nil {
				return cat, wErr
			}
		}
	}
	return cat, nil
}

func writeCachedWorldIndexWithWriter(cachePath string, idx WorldIndex, writeFn func(string, []byte) error) error {
	if cachePath == "" {
		return errors.New("cache path unavailable")
	}
	data, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	if len(data) > maxWorldIndexBytes {
		return errors.New("world index exceeds size cap")
	}
	if err := writeFn(worldIndexFileName, data); err != nil {
		return err
	}
	return writeCachedWorldIndexBinWithWriter(cachePath, idx, writeFn)
}
