package bio

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

// EntryCatalogLoads counts SBEC01 catalog load/scan executions (loadEntriesCatalogedCore).
var EntryCatalogLoads atomic.Int64

// LoadedLedger is a request-scoped read-only snapshot of one entity's verified
// entry@4 ledger. Callers MUST NOT mutate slices returned by Entries() or Fold().
type LoadedLedger struct {
	entityID   string
	homePath   string
	govDigest  string
	cfg        Config
	entries    []EntryV4
	catalogHit bool
	damage     []DamagedRecord
	dirty      *entryCatalog // non-nil when SBEC01 catalog needs writing
	foldOnce   sync.Once
	fold       FoldResult
	persistMu  sync.Mutex
	persisted  bool
}

// EntityID returns the entity_id this ledger snapshot was loaded for.
func (l *LoadedLedger) EntityID() string {
	if l == nil {
		return ""
	}
	return l.entityID
}

// GovDigest returns the governance + erasure digest computed during load.
func (l *LoadedLedger) GovDigest() string {
	if l == nil {
		return ""
	}
	return l.govDigest
}

// Entries returns the read-only entry slice loaded for this request.
func (l *LoadedLedger) Entries() []EntryV4 {
	if l == nil {
		return nil
	}
	return l.entries
}

// CatalogHit reports whether SBEC01 was served completely cleanly without rescan.
func (l *LoadedLedger) CatalogHit() bool {
	if l == nil {
		return false
	}
	return l.catalogHit
}

// Config returns the (optionally hydrated) Config associated with this load.
func (l *LoadedLedger) Config() Config {
	if l == nil {
		return Config{}
	}
	return l.cfg
}

// AccessError reports why this ledger's access rules cannot be trusted, or nil.
// entity.tenant is itself a record, so when records are missing the tenant may
// be wrong. Reads across ledgers must then fail closed; reading the ledger
// itself is unaffected.
func (l *LoadedLedger) AccessError() error {
	if l == nil {
		return nil
	}
	for _, d := range l.damage {
		if d.Serious() || d.ID == "" {
			return detail(ErrCorruptEntry, "damaged or unidentified files in entries/ leave the tenant unverified; run sula-bio recover", "rel_path", d.RelPath)
		}
	}
	return nil
}

func (l *LoadedLedger) setConfig(cfg Config) {
	if l != nil {
		l.cfg = cfg
	}
}

// Fold computes and caches FoldEntriesV4(l.entries) at most once per snapshot.
func (l *LoadedLedger) Fold() FoldResult {
	if l == nil {
		return FoldResult{}
	}
	l.foldOnce.Do(func() {
		l.fold = FoldEntriesV4(l.entries)
	})
	return l.fold
}

// PersistCatalog writes the dirty SBEC01 catalog (preserving scan-start BuiltAtNano)
// to h's cache directory at most once. Callers MUST only invoke PersistCatalog
// after verifying final effRole != "peer" && allowCacheWrite (INV-1.1b).
func (l *LoadedLedger) PersistCatalog(h *store.Home) error {
	if l == nil || h == nil {
		return nil
	}
	// Verify h belongs to l.entityID before writing any derived cache (P2).
	if h.Root() == nil {
		return fail(ErrEntityChanged, "persist target home is closed")
	}
	if l.homePath != "" && store.CanonicalPath(h.Path()) != l.homePath {
		return fail(ErrEntityChanged, "persist target home path does not match loaded ledger")
	}
	if cfgCheck, err := LoadEntityConfig(h.Root()); err != nil || cfgCheck.EntityID != l.entityID {
		return fail(ErrEntityChanged, "persist target home entity_id does not match loaded ledger")
	}
	l.persistMu.Lock()
	defer l.persistMu.Unlock()
	if l.persisted || l.dirty == nil {
		return nil
	}
	catPath := entryCatalogPath(h)
	if catPath == "" {
		l.persisted = true
		return nil
	}
	totalRecs := 0
	for i := 0; i < 256; i++ {
		totalRecs += len(l.dirty.Shards[i].Records)
	}
	if totalRecs < 32 {
		l.persisted = true
		return nil
	}
	raw, ok := encodeEntryCatalogBinary(l.dirty)
	if !ok || len(raw) > maxEntryCatalogBytes {
		l.persisted = true
		return nil
	}
	trySelfHealDerivedCache(h, l.cfg, true, func(w func(string, []byte) error) error {
		return w(EntryCatalogFileName, raw)
	})
	l.persisted = true
	return nil
}

// LoadLedger loads a read-only LoadedLedger snapshot without ever writing to disk.
func LoadLedger(ctx context.Context, h *store.Home, cfg Config) (*LoadedLedger, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	entries, cat, govDigest, dirty, hit, err := loadEntriesCatalogedCore(ctx, h, cfg)
	if err != nil {
		return nil, err
	}
	var dirtyCat *entryCatalog
	if dirty && cat != nil {
		dirtyCat = cat
	}
	homePath := ""
	if h != nil {
		homePath = store.CanonicalPath(h.Path())
	}
	return &LoadedLedger{
		entityID:   cfg.EntityID,
		homePath:   homePath,
		govDigest:  govDigest,
		cfg:        cfg,
		entries:    entries,
		catalogHit: hit,
		damage:     currentDamage(h, "entries"),
		dirty:      dirtyCat,
	}, nil
}

// EntryGovDigest computes the combined controller governance + erasure digest
// covering both Root and PrivateRoot for cache invalidation.
func EntryGovDigest(h *store.Home, cfg Config) (string, error) {
	dig, _, err := entryGovDigest(h, cfg)
	return dig, err
}

func entryGovDigest(h *store.Home, cfg Config) (string, []ErasureV1, error) {
	if cfg.GovernanceErr != nil && !cfg.GovernanceUnapprovedBoot {
		return "", nil, cfg.GovernanceErr
	}
	if h == nil || h.Root() == nil {
		return cfg.ControllerFrontierDigest() + "|", nil, nil
	}
	root := h.Root()
	pubkeys := mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(root))
	ctrls := cfg.ActiveControllers()

	var tombstones []ErasureV1
	erasureDigest := ""
	hasErasuresDir := false
	if _, sErr := root.Lstat("erasures"); sErr == nil {
		hasErasuresDir = true
	}
	if !hasErasuresDir && h.PrivateRoot() != nil {
		if _, pErr := h.PrivateRoot().Lstat("erasures"); pErr == nil {
			hasErasuresDir = true
		}
	}
	if hasErasuresDir {
		var err error
		tombstones, err = LoadErasuresForEntity(root, h.PrivateRoot(), cfg.EntityID, ctrls, pubkeys)
		if err != nil {
			return "", nil, err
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
	return cfg.ControllerFrontierDigest() + "|" + erasureDigest, tombstones, nil
}

const (
	// EntryCatalogFileName is the disposable SBEC01 incremental catalog under PrivateRoot/local/.
	EntryCatalogFileName = "entry_catalog.bin"
	// maxEntryCatalogBytes caps disposable SBEC01 catalog reads/writes at 512 MiB
	// so 100k+ entry ledgers (~160 MiB catalog) hit warm cache cleanly without rescanning.
	maxEntryCatalogBytes = 512 << 20
)

var entryCatalogMagic = [8]byte{'S', 'B', 'E', 'C', '0', '1', 0x00, 0x02}

type catalogEntryRecord struct {
	FileSize  int64
	FileMtime int64
	Entry     EntryV4
}

type catalogShard struct {
	Present   bool
	MtimeNano int64
	Records   []catalogEntryRecord
}

type entryCatalog struct {
	BuiltAtNano int64
	EntityID    string
	GovDigest   string
	Shards      [256]catalogShard
}

func entryCatalogPath(h *store.Home) string {
	if h == nil {
		return ""
	}
	// Align strictly with store.Home.CachePath() so external cache roots in
	// shared/readonly modes and PrivateRoot/local in personal mode use one root (B1).
	if cp := h.CachePath(); cp != "" {
		return filepath.Join(cp, EntryCatalogFileName)
	}
	if pp := h.PrivatePath(); pp != "" {
		return filepath.Join(pp, "local", EntryCatalogFileName)
	}
	return ""
}

// LoadEntriesCataloged loads all verified entry@4 records using the disposable
// SBEC01 incremental shard catalog (PrivateRoot/local/entry_catalog.bin) keyed
// by the 256 shard directory mtimes with the 3-second racy-clean rule
// (SPEC-1.0 §3.3 & §9.3). When allowWriteCache is false, zero disk writes occur.
func LoadEntriesCataloged(h *store.Home, cfg Config, allowWriteCache bool) ([]EntryV4, error) {
	entries, _, err := loadEntriesCatalogedWithWriter(h, cfg, allowWriteCache, nil)
	return entries, err
}

func loadEntriesCatalogedWithInfo(h *store.Home, cfg Config, allowWriteCache bool) ([]EntryV4, bool, error) {
	return loadEntriesCatalogedWithWriter(h, cfg, allowWriteCache, nil)
}

func loadEntriesCatalogedWithWriter(h *store.Home, cfg Config, allowWriteCache bool, writeFn func(string, []byte) error) ([]EntryV4, bool, error) {
	entries, cat, _, dirty, hit, err := loadEntriesCatalogedCore(context.Background(), h, cfg)
	if err != nil {
		return nil, false, err
	}
	catPath := entryCatalogPath(h)
	if dirty && allowWriteCache && catPath != "" && cat != nil {
		totalRecs := 0
		for i := 0; i < 256; i++ {
			totalRecs += len(cat.Shards[i].Records)
		}
		if writeFn != nil || totalRecs >= 32 {
			if raw, ok := encodeEntryCatalogBinary(cat); ok && len(raw) <= maxEntryCatalogBytes {
				if writeFn != nil {
					if wErr := writeFn(EntryCatalogFileName, raw); wErr != nil {
						return nil, false, wErr
					}
				} else {
					trySelfHealDerivedCache(h, cfg, allowWriteCache, func(w func(string, []byte) error) error {
						return w(EntryCatalogFileName, raw)
					})
				}
			}
		}
	}
	return entries, hit, nil
}

func loadEntriesCatalogedCore(ctx context.Context, h *store.Home, cfg Config) ([]EntryV4, *entryCatalog, string, bool, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, "", false, false, err
	}
	if h == nil || h.Root() == nil {
		return []EntryV4{}, nil, cfg.ControllerFrontierDigest() + "|", false, false, nil
	}
	if cfg.GovernanceErr != nil && !cfg.GovernanceUnapprovedBoot {
		return nil, nil, "", false, false, cfg.GovernanceErr
	}
	root := h.Root()
	before, err := root.Lstat("entries")
	if errors.Is(err, os.ErrNotExist) {
		govDigest, _, gErr := entryGovDigest(h, cfg)
		if gErr != nil {
			return nil, nil, "", false, false, gErr
		}
		noteDamage(h, "entries", nil)
		return []EntryV4{}, nil, govDigest, false, false, nil
	}
	if err != nil {
		return nil, nil, "", false, false, err
	}
	if !before.IsDir() {
		return nil, nil, "", false, false, fail(ErrCorruptEntry, "entries is not a directory")
	}

	EntryCatalogLoads.Add(1)
	// INV-1.1c: BuiltAtNano MUST record scan-start time, never write-to-disk time,
	// so concurrent edits during scan are never misclassified as racy-clean.
	scanStartNano := time.Now().UTC().UnixNano()

	pubkeys := mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(root))
	ctrls := cfg.ActiveControllers()
	revoked := cfg.ControllerRevoked()
	endorsements := cfg.ControllerEndorsements()

	govDigest, tombstones, err := entryGovDigest(h, cfg)
	if err != nil {
		return nil, nil, "", false, false, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, "", false, false, err
	}

	catPath := entryCatalogPath(h)
	cat, loaded := loadEntryCatalogBinary(catPath, cfg.EntityID, govDigest)
	builtAt := time.Unix(0, cat.BuiltAtNano).UTC()
	caps := h.Caps()
	isCoarseMtime := caps.LocalTimeMtime || caps.PermClass == store.PermAuthoritativeNonPOSIX

	// Single ReadDir on entries/ to discover existing shards and catch stray unsharded .md files.
	dir, err := root.Open("entries")
	if err != nil {
		return nil, nil, "", false, false, err
	}
	topItems, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		return nil, nil, "", false, false, err
	}

	var damage []DamagedRecord
	var diskShards [256]bool
	var diskMtime [256]int64
	for _, item := range topItems {
		name := item.Name()
		if store.ClassifyEntryName(name) != store.EntryNormal {
			continue
		}
		if !shardName.MatchString(name) || !item.IsDir() {
			if strings.HasSuffix(name, ".md") {
				damage = append(damage, strayEntryFile(path.Join("entries", name), nil))
			}
			continue
		}
		idx, ok := parseHexByte(name)
		if !ok {
			continue
		}
		info, err := item.Info()
		if err != nil {
			return nil, nil, "", false, false, err
		}
		diskShards[idx] = true
		diskMtime[idx] = info.ModTime().UnixNano()
	}

	dirty := !loaded
	var toScan []int
	var cleanCandidates []int
	for i := 0; i < 256; i++ {
		if !diskShards[i] {
			if cat.Shards[i].Present {
				cat.Shards[i] = catalogShard{}
				dirty = true
			}
			continue
		}
		sh := &cat.Shards[i]
		mtime := time.Unix(0, diskMtime[i]).UTC()
		if loaded && sh.Present && sh.MtimeNano == diskMtime[i] && !store.NeedsRacyRecheckForCaps(mtime, builtAt, caps) {
			cleanCandidates = append(cleanCandidates, i)
			continue
		}
		toScan = append(toScan, i)
	}

	entriesRoot, err := store.OpenSubdirPinned(root, "entries")
	if err != nil {
		return nil, nil, "", false, false, err
	}
	defer entriesRoot.Close()

	// Verify complete shard filename set + per-file mtime/size on cached shards so
	// both in-place edits and same-mtime additions/deletions/divergent hk files never
	// serve stale unverified SBEC01 records.
	if len(cleanCandidates) > 0 {
		shardDirty := make([]bool, len(cleanCandidates))
		checkShardFiles := func(pos int) {
			if ctx.Err() != nil {
				return
			}
			idx := cleanCandidates[pos]
			hexName := fmt.Sprintf("%02x", idx)
			shardRel := path.Join("entries", hexName)
			shardRoot, sRootErr := store.OpenSubdirPinned(entriesRoot, hexName)
			if sRootErr != nil {
				shardDirty[pos] = true
				return
			}
			defer shardRoot.Close()
			d, dErr := shardRoot.Open(".")
			if dErr != nil {
				shardDirty[pos] = true
				return
			}
			files, rErr := d.ReadDir(-1)
			_ = d.Close()
			if rErr != nil {
				shardDirty[pos] = true
				return
			}
			var diskNames []string
			for _, f := range files {
				if store.ClassifyEntryName(f.Name()) != store.EntryNormal || !strings.HasSuffix(f.Name(), ".md") {
					continue
				}
				if !IsCanonicalEntryFilename(hexName, f.Name()) {
					shardDirty[pos] = true
					return
				}
				diskNames = append(diskNames, path.Join(shardRel, f.Name()))
			}
			slices.Sort(diskNames)
			cachedRecs := cat.Shards[idx].Records
			if len(diskNames) != len(cachedRecs) {
				shardDirty[pos] = true
				return
			}
			for i, rec := range cachedRecs {
				if diskNames[i] != rec.Entry.RelPath {
					shardDirty[pos] = true
					return
				}
				st, sErr := shardRoot.Lstat(path.Base(rec.Entry.RelPath))
				if sErr != nil || !st.Mode().IsRegular() || st.Size() != rec.FileSize || st.ModTime().UnixNano() != rec.FileMtime {
					shardDirty[pos] = true
					return
				}
				if store.NeedsRacyRecheckForCaps(st.ModTime().UTC(), builtAt, caps) {
					shardDirty[pos] = true
					return
				}
			}
		}
		if len(cleanCandidates) < 8 {
			for pos := range cleanCandidates {
				checkShardFiles(pos)
			}
		} else {
			workers := min(max(runtime.GOMAXPROCS(0), 2), 8)
			ch := make(chan int, len(cleanCandidates))
			for pos := range cleanCandidates {
				ch <- pos
			}
			close(ch)
			var wg sync.WaitGroup
			wg.Add(workers)
			for w := 0; w < workers; w++ {
				go func() {
					defer wg.Done()
					for pos := range ch {
						checkShardFiles(pos)
					}
				}()
			}
			wg.Wait()
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, "", false, false, err
		}
		for pos, isDirty := range shardDirty {
			if isDirty {
				toScan = append(toScan, cleanCandidates[pos])
			}
		}
	}

	if len(toScan) > 0 {
		type shardResult struct {
			idx     int
			shard   catalogShard
			damage  []DamagedRecord
			changed bool
			err     error
		}
		results := make([]shardResult, len(toScan))
		scanOneShard := func(pos int) {
			idx := toScan[pos]
			if err := ctx.Err(); err != nil {
				results[pos] = shardResult{idx: idx, err: err}
				return
			}
			hexName := fmt.Sprintf("%02x", idx)
			shardRel := path.Join("entries", hexName)
			shardRoot, sRootErr := store.OpenSubdirPinned(entriesRoot, hexName)
			if sRootErr != nil {
				results[pos] = shardResult{idx: idx, err: sRootErr}
				return
			}
			defer shardRoot.Close()
			sd, dErr := shardRoot.Open(".")
			if dErr != nil {
				results[pos] = shardResult{idx: idx, err: dErr}
				return
			}
			files, err := sd.ReadDir(-1)
			_ = sd.Close()
			if err != nil {
				results[pos] = shardResult{idx: idx, err: err}
				return
			}
			prevByRel := make(map[string]catalogEntryRecord, len(cat.Shards[idx].Records))
			if loaded && cat.Shards[idx].Present {
				for _, r := range cat.Shards[idx].Records {
					prevByRel[r.Entry.RelPath] = r
				}
			}

			var recs []catalogEntryRecord
			var bad []DamagedRecord
			canonicalIDs := canonicalShardIDs(hexName, files)
			changed := !loaded || !cat.Shards[idx].Present || cat.Shards[idx].MtimeNano != diskMtime[idx]
			for fi, f := range files {
				if fi&63 == 0 {
					if err := ctx.Err(); err != nil {
						results[pos] = shardResult{idx: idx, err: err}
						return
					}
				}
				if store.ClassifyEntryName(f.Name()) != store.EntryNormal || !strings.HasSuffix(f.Name(), ".md") {
					continue
				}
				if !IsCanonicalEntryFilename(hexName, f.Name()) {
					bad = append(bad, strayEntryFile(path.Join(shardRel, f.Name()), canonicalIDs))
					continue
				}
				info, err := f.Info()
				if err != nil {
					results[pos] = shardResult{idx: idx, err: err}
					return
				}
				rel := path.Join(shardRel, f.Name())
				fSize := info.Size()
				fMtime := info.ModTime().UnixNano()
				if prev, ok := prevByRel[rel]; ok && prev.FileSize == fSize && prev.FileMtime == fMtime {
					// On coarse 2-second mtime filesystems (FAT32/exFAT), always re-verify racy files.
					if !isCoarseMtime || !store.NeedsRacyRecheckForCaps(info.ModTime().UTC(), builtAt, caps) {
						recs = append(recs, prev)
						continue
					}
				}
				raw, err := store.ReadRegularBoundedInDir(shardRoot, f.Name(), maxEntryBytes)
				var e EntryV4
				if err == nil {
					e, err = parseEntryV4TolerantCRLF(raw, VerifyEntryV4Options{
						ExpectedEID:  cfg.EntityID,
						Tombstones:   tombstones,
						Controllers:  ctrls,
						PubKeys:      pubkeys,
						Revoked:      revoked,
						Endorsements: endorsements,
					})
				}
				if fn := f.Name(); err == nil && (e.HK != fn[2:66] || !strings.HasPrefix(e.ContentHex, fn[67:79])) {
					err = fail(ErrCorruptEntry, "filename does not match id/content commitment")
				}
				if err != nil {
					if isolatableErr(err) {
						bad = append(bad, damagedEntry(rel, raw, err))
						continue
					}
					results[pos] = shardResult{idx: idx, err: withRecordPath(err, rel)}
					return
				}
				e.RelPath = rel
				recs = append(recs, catalogEntryRecord{
					FileSize:  fSize,
					FileMtime: fMtime,
					Entry:     e,
				})
				changed = true
			}
			if len(recs) != len(prevByRel) {
				changed = true
			}
			slices.SortFunc(recs, func(a, b catalogEntryRecord) int {
				return strings.Compare(a.Entry.RelPath, b.Entry.RelPath)
			})
			results[pos] = shardResult{
				idx: idx,
				shard: catalogShard{
					Present:   true,
					MtimeNano: diskMtime[idx],
					Records:   recs,
				},
				damage:  bad,
				changed: changed,
			}
		}

		if len(toScan) < 8 {
			for pos := range toScan {
				scanOneShard(pos)
			}
		} else {
			workers := min(max(runtime.GOMAXPROCS(0), 2), 8)
			ch := make(chan int, len(toScan))
			for pos := range toScan {
				ch <- pos
			}
			close(ch)
			var wg sync.WaitGroup
			wg.Add(workers)
			for w := 0; w < workers; w++ {
				go func() {
					defer wg.Done()
					for pos := range ch {
						scanOneShard(pos)
					}
				}()
			}
			wg.Wait()
		}
		for _, r := range results {
			if r.err != nil {
				return nil, nil, "", false, false, r.err
			}
			cat.Shards[r.idx] = r.shard
			damage = append(damage, r.damage...)
			if r.changed {
				dirty = true
			}
		}
	}

	noteDamage(h, "entries", damage)
	if len(damage) > 0 {
		// Never persist a catalog built around damage: a later clean-looking hit
		// would hide it.
		dirty = false
		loaded = false
	}
	if dirty {
		cat.BuiltAtNano = scanStartNano
		cat.EntityID = cfg.EntityID
		cat.GovDigest = govDigest
	}

	total := 0
	for i := 0; i < 256; i++ {
		total += len(cat.Shards[i].Records)
	}
	out := make([]EntryV4, 0, total)
	for i := 0; i < 256; i++ {
		for _, r := range cat.Shards[i].Records {
			out = append(out, r.Entry)
		}
	}
	return out, &cat, govDigest, dirty, loaded && !dirty, nil
}

func parseHexByte(s string) (int, bool) {
	if len(s) != 2 {
		return 0, false
	}
	hi := hexNibble(s[0])
	lo := hexNibble(s[1])
	if hi < 0 || lo < 0 {
		return 0, false
	}
	return (hi << 4) | lo, true
}

func hexNibble(b byte) int {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'a' && b <= 'f':
		return int(b-'a') + 10
	default:
		return -1
	}
}

func encodeEntryCatalogBinary(cat *entryCatalog) ([]byte, bool) {
	var buf bytes.Buffer
	buf.Write(entryCatalogMagic[:])
	_ = binary.Write(&buf, binary.LittleEndian, cat.BuiltAtNano)
	writeBinStr(&buf, cat.EntityID)
	writeBinStr(&buf, cat.GovDigest)
	for i := 0; i < 256; i++ {
		sh := &cat.Shards[i]
		if !sh.Present {
			buf.WriteByte(0)
			continue
		}
		buf.WriteByte(1)
		_ = binary.Write(&buf, binary.LittleEndian, sh.MtimeNano)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(sh.Records)))
		for _, rec := range sh.Records {
			_ = binary.Write(&buf, binary.LittleEndian, rec.FileSize)
			_ = binary.Write(&buf, binary.LittleEndian, rec.FileMtime)
			writeBinEntryV4(&buf, &rec.Entry)
		}
	}
	sum := sha256.Sum256(buf.Bytes())
	buf.Write(sum[:])
	return buf.Bytes(), true
}

func loadEntryCatalogBinary(srcPath, expectedEID, expectedGovDigest string) (entryCatalog, bool) {
	var cat entryCatalog
	if srcPath == "" {
		return cat, false
	}
	if ff, ok := statFileFinger(srcPath); ok {
		entryCatMemMu.RLock()
		if hit, exists := entryCatMem[srcPath]; exists && hit.ff == ff && hit.entityID == expectedEID && hit.govDigest == expectedGovDigest {
			res := hit.cat
			entryCatMemMu.RUnlock()
			return res, true
		}
		entryCatMemMu.RUnlock()
	}
	dirRoot, err := store.OpenDirPinned(filepath.Dir(srcPath))
	if err != nil {
		return cat, false
	}
	defer dirRoot.Close()
	raw, err := store.ReadRegularBounded(dirRoot, filepath.Base(srcPath), maxEntryCatalogBytes)
	if err != nil || len(raw) < 8+32 || len(raw) > maxEntryCatalogBytes {
		return cat, false
	}
	if !bytes.Equal(raw[:8], entryCatalogMagic[:]) {
		return cat, false
	}
	payload := raw[:len(raw)-32]
	wantSum := sha256.Sum256(payload)
	if !bytes.Equal(raw[len(raw)-32:], wantSum[:]) {
		return cat, false
	}
	r := bytes.NewReader(payload[8:])
	if err := binary.Read(r, binary.LittleEndian, &cat.BuiltAtNano); err != nil {
		return entryCatalog{}, false
	}
	eid, err := readBinStr(r)
	if err != nil || eid != expectedEID {
		return entryCatalog{}, false
	}
	cat.EntityID = eid
	govDig, err := readBinStr(r)
	if err != nil || govDig != expectedGovDigest {
		return entryCatalog{}, false
	}
	cat.GovDigest = govDig
	for i := 0; i < 256; i++ {
		flag, err := r.ReadByte()
		if err != nil {
			return entryCatalog{}, false
		}
		if flag == 0 {
			continue
		}
		if flag != 1 {
			return entryCatalog{}, false
		}
		var mtime int64
		var count uint32
		if err := binary.Read(r, binary.LittleEndian, &mtime); err != nil {
			return entryCatalog{}, false
		}
		// Each catalogEntryRecord consumes at least 16B (size+mtime) + 49*4B (length headers) + 1B (erased) = 213B.
		const minCatalogRecBytes = 210
		if err := binary.Read(r, binary.LittleEndian, &count); err != nil || count > 1<<20 || uint64(count)*minCatalogRecBytes > uint64(r.Len()) {
			return entryCatalog{}, false
		}
		recs := make([]catalogEntryRecord, count)
		for j := uint32(0); j < count; j++ {
			if err := binary.Read(r, binary.LittleEndian, &recs[j].FileSize); err != nil {
				return entryCatalog{}, false
			}
			if err := binary.Read(r, binary.LittleEndian, &recs[j].FileMtime); err != nil {
				return entryCatalog{}, false
			}
			e, err := readBinEntryV4(r)
			if err != nil {
				return entryCatalog{}, false
			}
			recs[j].Entry = e
		}
		cat.Shards[i] = catalogShard{
			Present:   true,
			MtimeNano: mtime,
			Records:   recs,
		}
	}
	if r.Len() != 0 {
		return entryCatalog{}, false
	}
	if ff, ok := statFileFinger(srcPath); ok {
		entryCatMemMu.Lock()
		if len(entryCatMem) >= 4 {
			clear(entryCatMem)
		}
		entryCatMem[srcPath] = struct {
			ff        fileFinger
			entityID  string
			govDigest string
			cat       entryCatalog
		}{ff: ff, entityID: expectedEID, govDigest: expectedGovDigest, cat: cat}
		entryCatMemMu.Unlock()
	}
	return cat, true
}

func writeBinStr(w *bytes.Buffer, s string) {
	_ = binary.Write(w, binary.LittleEndian, uint32(len(s)))
	w.WriteString(s)
}

func readBinStr(r *bytes.Reader) (string, error) {
	var n uint32
	if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
		return "", err
	}
	if int(n) > r.Len() {
		return "", io.ErrUnexpectedEOF
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

func writeBinStrSlice(w *bytes.Buffer, ss []string) {
	_ = binary.Write(w, binary.LittleEndian, uint32(len(ss)))
	for _, s := range ss {
		writeBinStr(w, s)
	}
}

func readBinStrSlice(r *bytes.Reader) ([]string, error) {
	var n uint32
	if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	if n > 1<<16 || uint64(n)*4 > uint64(r.Len()) {
		return nil, io.ErrUnexpectedEOF
	}
	out := make([]string, n)
	for i := uint32(0); i < n; i++ {
		s, err := readBinStr(r)
		if err != nil {
			return nil, err
		}
		out[i] = s
	}
	return out, nil
}

func writeBinEntryV4(w *bytes.Buffer, e *EntryV4) {
	writeBinStr(w, e.RelPath)
	writeBinStr(w, e.ID)
	writeBinStr(w, e.HK)
	writeBinStr(w, e.EntityID)
	writeBinStr(w, e.KeyNS)
	writeBinStr(w, e.Kind)
	writeBinStr(w, e.TemporalLaw)
	writeBinStr(w, e.Topic)
	writeBinStr(w, e.Title)
	writeBinStr(w, e.Body)
	writeBinStrSlice(w, e.Tags)
	writeBinStrSlice(w, e.Concepts)
	writeBinStrSlice(w, e.Anchors)
	writeBinStrSlice(w, e.Quotes)
	writeBinStr(w, e.EventTime.Basis)
	writeBinStr(w, e.EventTime.Time)
	writeBinStr(w, e.EventTime.End)
	writeBinStr(w, e.EventTime.Precision)
	writeBinStr(w, e.RecordedAt)
	writeBinStr(w, e.SourceType)
	writeBinStr(w, e.Provenance)
	writeBinStr(w, e.Confidence)
	writeBinStr(w, e.SubjectKey)
	writeBinStr(w, e.KeyBy)
	writeBinStr(w, e.KeyGiven)
	writeBinStr(w, e.ValidFrom)
	writeBinStrSlice(w, e.Shape)
	writeBinStr(w, e.Quote)
	writeBinStr(w, e.AmendTarget)
	writeBinStr(w, e.AmendKey)
	writeBinStrSlice(w, e.AmendAlias)
	writeBinStr(w, e.AmendFold)
	writeBinStr(w, e.AmendVerdict)
	writeBinStr(w, e.AmendAt)
	writeBinStr(w, e.Supersedes)
	writeBinStrSlice(w, e.AdditionalParents)
	writeBinStrSlice(w, e.ConflictsWith)
	writeBinStr(w, e.Annotates)
	writeBinStrSlice(w, e.Resolves)
	writeBinStrSlice(w, e.EvidenceRefs)
	writeBinStr(w, e.PromotedFrom)
	writeBinStr(w, e.ImportedFrom)
	writeBinStr(w, e.ReviewAt)
	writeBinStr(w, e.Scope)
	writeBinStr(w, e.ActorRole)
	writeBinStr(w, e.Model)
	writeBinStr(w, e.Harness)
	writeBinStr(w, e.Actor)
	writeBinStrSlice(w, e.Normalized)
	writeBinStr(w, e.Signer)
	writeBinStr(w, e.ContentDigest)
	writeBinStr(w, e.ContentHex)
	writeBinStr(w, e.OpDigest)
	writeBinStr(w, e.Seal)
	if e.Erased {
		w.WriteByte(1)
	} else {
		w.WriteByte(0)
	}
	writeBinStr(w, e.EOpJCS)
	writeBinStr(w, e.ContentJCS)
	writeBinStrSlice(w, e.InvisibleTags)
	writeBinStr(w, e.Sig)
	writeBinStrSlice(w, e.Crit)
	var extJCS string
	if len(e.Extensions) > 0 {
		if b, err := MarshalJCS(e.Extensions, false); err == nil {
			extJCS = string(b)
		}
	}
	writeBinStr(w, extJCS)
}

func readBinEntryV4(r *bytes.Reader) (EntryV4, error) {
	var e EntryV4
	var err error
	e.Format = EntryV4Format
	e.Crit = []string{}
	if e.RelPath, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.ID, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.HK, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.EntityID, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.KeyNS, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Kind, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.TemporalLaw, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Topic, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Title, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Body, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Tags, err = readBinStrSlice(r); err != nil {
		return e, err
	}
	if e.Concepts, err = readBinStrSlice(r); err != nil {
		return e, err
	}
	if e.Anchors, err = readBinStrSlice(r); err != nil {
		return e, err
	}
	if e.Quotes, err = readBinStrSlice(r); err != nil {
		return e, err
	}
	if e.EventTime.Basis, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.EventTime.Time, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.EventTime.End, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.EventTime.Precision, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.RecordedAt, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.SourceType, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Provenance, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Confidence, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.SubjectKey, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.KeyBy, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.KeyGiven, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.ValidFrom, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Shape, err = readBinStrSlice(r); err != nil {
		return e, err
	}
	if e.Quote, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.AmendTarget, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.AmendKey, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.AmendAlias, err = readBinStrSlice(r); err != nil {
		return e, err
	}
	if e.AmendFold, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.AmendVerdict, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.AmendAt, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Supersedes, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.AdditionalParents, err = readBinStrSlice(r); err != nil {
		return e, err
	}
	if e.ConflictsWith, err = readBinStrSlice(r); err != nil {
		return e, err
	}
	if e.Annotates, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Resolves, err = readBinStrSlice(r); err != nil {
		return e, err
	}
	if e.EvidenceRefs, err = readBinStrSlice(r); err != nil {
		return e, err
	}
	if e.PromotedFrom, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.ImportedFrom, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.ReviewAt, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Scope, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.ActorRole, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Model, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Harness, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Actor, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.ActorRole != "" || e.Model != "" || e.Harness != "" {
		e.Lineage = &LineageV4{Role: e.ActorRole, Model: e.Model, Harness: e.Harness}
	}
	if e.Normalized, err = readBinStrSlice(r); err != nil {
		return e, err
	}
	if e.Signer, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.ContentDigest, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.ContentHex, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.OpDigest, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Seal, err = readBinStr(r); err != nil {
		return e, err
	}
	b, err := r.ReadByte()
	if err != nil {
		return e, err
	}
	e.Erased = b == 1
	if e.EOpJCS, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.ContentJCS, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.InvisibleTags, err = readBinStrSlice(r); err != nil {
		return e, err
	}
	if e.Sig, err = readBinStr(r); err != nil {
		return e, err
	}
	if e.Crit, err = readBinStrSlice(r); err != nil {
		return e, err
	}
	if e.Crit == nil {
		e.Crit = []string{}
	}
	extStr, err := readBinStr(r)
	if err != nil {
		return e, err
	}
	if extStr != "" {
		val, jErr := ParseStrictJCS([]byte(extStr), false)
		if jErr != nil {
			return e, jErr
		}
		m, ok := val.(map[string]any)
		if !ok {
			return e, errors.New("invalid extensions map in catalog")
		}
		e.Extensions = m
	}
	return e, nil
}
