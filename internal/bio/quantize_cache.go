package bio

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	QuantizeCacheVersion  = "sula-bio/quantize-cache@2"
	QuantizeCacheFileName = "quantize_v1.cache"
	maxQuantizeCacheBytes = 16 << 20
	maxQuantizeMemEntries = 8
)

type quantizeDiskCache struct {
	Version        string       `json:"version"`
	EntityID       string       `json:"entity_id"`
	LedgerHead     string       `json:"ledger_head"`
	AliasDigest    string       `json:"alias_digest"`
	HasControllers bool         `json:"has_controllers,omitempty"`
	Amend          AmendOverlay `json:"amend"`
	Slots          *SlotIndex   `json:"slots"`
	Shapes         *ShapeIndex  `json:"shapes"`
}

type quantizeMemEntry struct {
	key    string
	amend  AmendOverlay
	slots  *SlotIndex
	shapes *ShapeIndex
	usedAt int64
}

var (
	quantizeMemMu sync.RWMutex
	quantizeMem   = map[string]*quantizeMemEntry{}
)

func aliasMapDigest(aliases map[string]string) string {
	if len(aliases) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(aliases))
	for k := range aliases {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	h := sha256.New()
	for _, k := range keys {
		_, _ = fmt.Fprintf(h, "%s=%s\n", k, aliases[k])
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func hydrateSlotIndexMaps(si *SlotIndex) {
	if si == nil {
		return
	}
	si.ByKey = make(map[string]int, len(si.Slots))
	si.ShadowFolded = make(map[string]string)
	si.EntrySlotKey = make(map[string]string)
	for i, sl := range si.Slots {
		si.ByKey[sl.Key] = i
		if sl.Head != "" {
			si.EntrySlotKey[sl.Head] = sl.Key
		}
		splitSet := make(map[string]bool, len(sl.SplitHeads))
		for _, sh := range sl.SplitHeads {
			splitSet[sh] = true
		}
		for _, cid := range sl.Chain {
			si.EntrySlotKey[cid] = sl.Key
			if !splitSet[cid] && sl.Head != "" {
				si.ShadowFolded[cid] = sl.Head
			}
		}
	}
}

func putQuantizeMem(key string, amend AmendOverlay, slots *SlotIndex, shapes *ShapeIndex) {
	// Never cache partial SlotIndex (e.g. built with skipCoreAnchors=true for DueOnly).
	if slots != nil && slots.partial {
		return
	}
	quantizeMemMu.Lock()
	defer quantizeMemMu.Unlock()
	if len(quantizeMem) >= maxQuantizeMemEntries {
		oldestK := ""
		oldestT := int64(1<<62 - 1)
		for k, v := range quantizeMem {
			if v.usedAt < oldestT {
				oldestT = v.usedAt
				oldestK = k
			}
		}
		if oldestK != "" {
			delete(quantizeMem, oldestK)
		}
	}
	quantizeMem[key] = &quantizeMemEntry{
		key:    key,
		amend:  amend,
		slots:  slots,
		shapes: shapes,
		usedAt: time.Now().UnixNano(),
	}
}

// LoadOrBuildQuantizeCaches loads or builds the v1.1 AmendOverlay, SlotIndex, and ShapeIndex
// using a two-tier cache: (1) process-local LRU keyed by (entity_id, ledger_head, alias_digest),
// and (2) disposable PrivateRoot/local/quantize_v1.cache atomically self-healed when allowWriteCache
// is true and outside the 3-second racy window. Zero disk writes occur when allowWriteCache is false.
func LoadOrBuildQuantizeCaches(
	h *store.Home,
	cfg ConfigV3,
	canonical []EntryV4,
	aliases map[string]string,
	allowWriteCache bool,
) (*SlotIndex, *ShapeIndex, AmendOverlay) {
	lHead := LedgerHead(canonical)
	aDig := aliasMapDigest(aliases)
	hasCtrl := len(cfg.ActiveControllers()) > 0
	ctrlTag := "0"
	if hasCtrl {
		ctrlTag = "1"
	}
	memKey := cfg.EntityID + "|" + lHead + "|" + aDig + "|" + ctrlTag

	// Tier 1: process-local LRU hit (~0.005 ms).
	quantizeMemMu.RLock()
	if hit, ok := quantizeMem[memKey]; ok && hit.slots != nil && hit.shapes != nil {
		slots, shapes, amend := hit.slots, hit.shapes, hit.amend
		quantizeMemMu.RUnlock()
		return slots, shapes, amend
	}
	quantizeMemMu.RUnlock()

	// Tier 2: disposable disk cache under PrivateRoot/local/ (~3-5 ms on 1.4k entries).
	if h != nil && h.CachePath() != "" && lHead != "" {
		cp := filepath.Join(h.CachePath(), QuantizeCacheFileName)
		if dirRoot, err := store.OpenDirPinned(filepath.Dir(cp)); err == nil {
			raw, rErr := store.ReadRegularBounded(dirRoot, QuantizeCacheFileName, maxQuantizeCacheBytes)
			_ = dirRoot.Close()
			if rErr == nil {
				var dc quantizeDiskCache
				if json.Unmarshal(raw, &dc) == nil &&
					dc.Version == QuantizeCacheVersion &&
					dc.EntityID == cfg.EntityID &&
					dc.LedgerHead == lHead &&
					dc.AliasDigest == aDig &&
					dc.HasControllers == hasCtrl &&
					dc.Slots != nil && dc.Shapes != nil {
					hydrateSlotIndexMaps(dc.Slots)
					putQuantizeMem(memKey, dc.Amend, dc.Slots, dc.Shapes)
					return dc.Slots, dc.Shapes, dc.Amend
				}
			}
		}
	}

	// Cache miss: build deterministically from canonical entries.
	amend := ApplyAmendmentsWithGovernance(canonical, hasCtrl)
	slots := BuildSlotIndexWithGovernance(canonical, amend, aliases, hasCtrl)
	shapes := BuildShapeIndex(cfg.EntityID, canonical, amend.ShapeByTarget)
	putQuantizeMem(memKey, amend, slots, shapes)

	if allowWriteCache && (slots == nil || !slots.partial) && h != nil && h.CachePath() != "" && len(canonical) >= 32 {
		// Respect the 3-second racy-clean rule on entries/ before self-healing disk cache.
		racy := false
		if h.Root() != nil {
			if st, err := h.Root().Lstat("entries"); err == nil {
				if time.Since(st.ModTime()) < 3*time.Second {
					racy = true
				}
			}
		}
		if !racy {
			dc := quantizeDiskCache{
				Version:        QuantizeCacheVersion,
				EntityID:       cfg.EntityID,
				LedgerHead:     lHead,
				AliasDigest:    aDig,
				HasControllers: hasCtrl,
				Amend:          amend,
				Slots:          slots,
				Shapes:         shapes,
			}
			if raw, err := json.Marshal(dc); err == nil {
				trySelfHealDerivedCache(h, cfg, true, func(writeFn func(string, []byte) error) error {
					return writeFn(QuantizeCacheFileName, raw)
				})
			}
		}
	}
	return slots, shapes, amend
}

// InvalidateQuantizeCache removes local/quantize_v1.cache if present (best-effort).
func InvalidateQuantizeCache(h *store.Home) {
	if h == nil || h.CachePath() == "" {
		return
	}
	_ = os.Remove(filepath.Join(h.CachePath(), QuantizeCacheFileName))
}

type fileFinger struct {
	path      string
	size      int64
	mtimeNano int64
	head16    [16]byte
	tail32    [32]byte
}

func statFileFinger(p string) (fileFinger, bool) {
	f, err := os.Open(p)
	if err != nil {
		return fileFinger{}, false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 48 {
		return fileFinger{}, false
	}
	ff := fileFinger{path: p, size: st.Size(), mtimeNano: st.ModTime().UnixNano()}
	if _, err := f.ReadAt(ff.head16[:], 0); err != nil {
		return fileFinger{}, false
	}
	if _, err := f.ReadAt(ff.tail32[:], st.Size()-32); err != nil {
		return fileFinger{}, false
	}
	return ff, true
}

var (
	entryCatMemMu sync.RWMutex
	entryCatMem   = map[string]struct {
		ff        fileFinger
		entityID  string
		govDigest string
		cat       entryCatalog
	}{}

	worldIdxMemMu sync.RWMutex
	worldIdxMem   = map[string]struct {
		ff     fileFinger
		jSize  int64
		jMtime int64
		idx    WorldIndex
	}{}

	postingsMemMu sync.RWMutex
	postingsMem   = map[string]struct {
		ff   fileFinger
		view *binaryPostingsView
	}{}

	hydrateMemMu sync.RWMutex
	hydrateMem   = map[string]struct {
		fingerDigest [32]byte
		catFF        fileFinger
		govDigest    string
		name         string
		lifecycle    string
		succeededBy  string
		tenant       string
		anchors      AnchorsV1
		topics       []string
	}{}

	sessMetaMemMu sync.RWMutex
	sessMetaMem   = map[string]struct {
		ff fileFinger
		mc *sessionMetaCache
	}{}

	splatGraphMemMu sync.RWMutex
	splatGraphMem   = map[string]*splatGraph{}

	monthScanMemMu sync.RWMutex
	monthScanMem   = map[string]struct {
		mtimeNano int64
		files     []diskSessionFile
		temps     int
	}{}

	verifiedSessMemMu sync.RWMutex
	verifiedSessMem   = map[string]struct {
		ff        fileFinger
		verifyKey string
		rec       SessionFileRecord
	}{}

	oreStateMemMu sync.RWMutex
	oreStateMem   = map[string]struct {
		ff fileFinger
		st OreState
	}{}

	scoredEntryMemMu sync.RWMutex
	scoredEntryMem   = map[string]scoredEntryDoc{}
)

var _ = strings.TrimSpace
