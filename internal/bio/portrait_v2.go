package bio

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	PortraitCacheVersion  = "sula-bio/portrait-v2@7"
	PortraitCacheFileName = "portrait.cache"
	maxPortraitCacheBytes = 1 << 20

	// DefaultPortraitTokenBudget leaves 50 tokens of headroom under the hard 800-token ceiling.
	DefaultPortraitTokenBudget = 750
	HardPortraitTokenCeiling   = 800
)

// PortraitLine represents one pre-selected rendered line in Portrait v2 along with
// provenance metadata so MCP can apply fresh per-call CSPRNG Spotlighting in < 1 ms.
type PortraitLine struct {
	Section    string `json:"s"`
	Text       string `json:"t"`
	Provenance string `json:"p,omitempty"`
	SourceType string `json:"st,omitempty"`
	Trusted    bool   `json:"tr,omitempty"`
	SessionID  string `json:"-"`
}

// PortraitV2 holds the structured, pre-selected old-hand intuition portrait (<= 750 tokens).
type PortraitV2 struct {
	Version       string           `json:"version"`
	EntityID      string           `json:"entity_id"`
	Fingerprint   string           `json:"fingerprint"`
	BuiltAtNano   int64            `json:"built_at_nano"`
	LedgerHead    string           `json:"ledger_head"`
	LawsHead      string           `json:"laws_head"`
	Header        string           `json:"header"`
	Lines         []PortraitLine   `json:"lines"`
	HostSection   string           `json:"host_section,omitempty"`
	Sessions      *SessionOverview `json:"sessions,omitempty"`
	Hitchhike     string           `json:"hitchhike,omitempty"`
	EstimatedToks int              `json:"estimated_tokens"`
	CacheHit      bool             `json:"-"`
}

type portraitCandidate struct {
	id         string
	section    string
	text       string
	provenance string
	sourceType string
	trusted    bool
	value      float64
	cost       int
	anchors    []string
	shapeBits  uint64
}

func portraitCachePath(h *store.Home) string {
	if h == nil || h.CachePath() == "" {
		return ""
	}
	return filepath.Join(h.CachePath(), PortraitCacheFileName)
}

// ComputePortraitFingerprint computes a fast (< 2 ms) filesystem fingerprint covering
// entries/ shards, laws/events/ shards, session_meta/sessions, ore.json, visibility.json,
// hidden state, and hostNote hash. Returns (fingerprint, isRacyRecent).
func ComputePortraitFingerprint(h *store.Home, cfg ConfigV3, hostNote string, now time.Time) (string, bool) {
	return ComputePortraitFingerprintWithNear(h, cfg, hostNote, "", now)
}

// ComputePortraitFingerprintWithNear extends ComputePortraitFingerprint with an in-memory
// near-field probe digest and recent session file mtime/size so appended session turns
// or unharvested adapter tails immediately refresh Portrait v2 without mutating disk.
func ComputePortraitFingerprintWithNear(h *store.Home, cfg ConfigV3, hostNote, nearFP string, now time.Time) (string, bool) {
	if h == nil || h.Root() == nil {
		return "", true
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	caps := h.Caps()
	hasher := sha256.New()
	_, _ = fmt.Fprintf(hasher, "%s|%s|%s|%s|%t|%t|%s|%s|%s|%s\n",
		PortraitCacheVersion, cfg.EntityID, cfg.DisplayName, cfg.EntityKind, cfg.Hidden, len(cfg.ActiveControllers()) > 0, now.UTC().Format("2006-01-02T15"), digest([]byte(hostNote)), nearFP, os.Getenv("SULA_BIO_DISABLE_NEAR_CROSS"))

	racy := false
	checkTime := func(mt time.Time) {
		if store.NeedsRacyRecheckForCaps(mt.UTC(), now.Add(-3*time.Second), caps) {
			// If a file was modified within the last 3s window, mark racy so newly written tests always see fresh data.
			if now.Sub(mt.UTC()) < 3*time.Second && now.Sub(mt.UTC()) >= -2*time.Second {
				racy = true
			}
		}
	}

	root := h.Root()
	// 1. Entries shards mtime + dir mtime.
	if st, err := root.Lstat("entries"); err == nil && st.IsDir() {
		_, _ = fmt.Fprintf(hasher, "entries:%d\n", st.ModTime().UnixNano())
		checkTime(st.ModTime())
		if d, err := root.Open("entries"); err == nil {
			items, _ := d.ReadDir(-1)
			_ = d.Close()
			slices.SortFunc(items, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
			for _, it := range items {
				if !it.IsDir() || !shardName.MatchString(it.Name()) {
					continue
				}
				if info, iErr := it.Info(); iErr == nil {
					_, _ = fmt.Fprintf(hasher, "es:%s:%d\n", it.Name(), info.ModTime().UnixNano())
					checkTime(info.ModTime())
				}
			}
		}
	}

	// 2. Laws events shards mtime.
	if st, err := root.Lstat("laws/events"); err == nil && st.IsDir() {
		_, _ = fmt.Fprintf(hasher, "laws:%d\n", st.ModTime().UnixNano())
		checkTime(st.ModTime())
		if d, err := root.Open("laws/events"); err == nil {
			items, _ := d.ReadDir(-1)
			_ = d.Close()
			slices.SortFunc(items, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
			for _, it := range items {
				if !it.IsDir() {
					continue
				}
				if info, iErr := it.Info(); iErr == nil {
					_, _ = fmt.Fprintf(hasher, "ls:%s:%d\n", it.Name(), info.ModTime().UnixNano())
					checkTime(info.ModTime())
				}
			}
		}
	}

	// 3. Sessions months mtime + newest 72h session file mtime/size (using SessionsRoot).
	if sroot := h.SessionsRoot(); sroot != nil {
		if st, err := sroot.Lstat("sessions"); err == nil && st.IsDir() {
			_, _ = fmt.Fprintf(hasher, "sess:%d\n", st.ModTime().UnixNano())
			if d, err := sroot.Open("sessions"); err == nil {
				items, _ := d.ReadDir(-1)
				_ = d.Close()
				slices.SortFunc(items, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
				for _, it := range items {
					if !it.IsDir() {
						continue
					}
					if info, iErr := it.Info(); iErr == nil {
						_, _ = fmt.Fprintf(hasher, "sm:%s:%d\n", it.Name(), info.ModTime().UnixNano())
					}
				}
			}
			if diskFiles, dfErr := scanSessionFilesMeta(sroot); dfErr == nil {
				cutoff72 := now.Add(-NearWindowDuration).UnixNano()
				cutoff1h := now.Add(-time.Hour).UnixNano()
				hasRecent72h := false
				hasRecent1h := false
				for _, df := range diskFiles {
					if df.MtimeNano >= cutoff72 {
						hasRecent72h = true
						if df.MtimeNano >= cutoff1h {
							hasRecent1h = true
						}
						_, _ = fmt.Fprintf(hasher, "sf:%s:%d:%d\n", df.SessionID, df.Size, df.MtimeNano)
						checkTime(time.Unix(0, df.MtimeNano).UTC())
					}
				}
				if hasRecent1h {
					_, _ = fmt.Fprintf(hasher, "age1h:%s\n", now.UTC().Format("2006-01-02T15:04"))
				} else if hasRecent72h {
					_, _ = fmt.Fprintf(hasher, "age72h:%s\n", now.UTC().Format("2006-01-02T15"))
				}
			}
		}
	}

	// 4. Local ore.json & session_meta.json & visibility.json mtime/size.
	for _, p := range []string{
		orePath(h),
		filepath.Join(h.CachePath(), sessionMetaFileName),
		VisibilityPath(h),
	} {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil {
			_, _ = fmt.Fprintf(hasher, "f:%s:%d:%d\n", filepath.Base(p), st.Size(), st.ModTime().UnixNano())
		}
	}

	return hex.EncodeToString(hasher.Sum(nil))[:32], racy
}

// LoadPortraitCache reads local/portrait.cache if present and matching expectedFingerprint.
func LoadPortraitCache(h *store.Home, entityID, expectedFP string) (PortraitV2, bool) {
	p := portraitCachePath(h)
	if p == "" || expectedFP == "" {
		return PortraitV2{}, false
	}
	dirRoot, err := store.OpenDirPinned(filepath.Dir(p))
	if err != nil {
		return PortraitV2{}, false
	}
	defer dirRoot.Close()
	raw, err := store.ReadRegularBounded(dirRoot, filepath.Base(p), maxPortraitCacheBytes)
	if err != nil {
		return PortraitV2{}, false
	}
	var pv PortraitV2
	if err := json.Unmarshal(raw, &pv); err != nil {
		return PortraitV2{}, false
	}
	if pv.Version != PortraitCacheVersion || pv.EntityID != entityID || pv.Fingerprint != expectedFP {
		return PortraitV2{}, false
	}
	pv.CacheHit = true
	return pv, true
}

// SavePortraitCache atomically writes local/portrait.cache (0600) via self-heal lock.
func SavePortraitCache(h *store.Home, cfg ConfigV3, pv PortraitV2) error {
	if h == nil || h.CachePath() == "" {
		return nil
	}
	raw, err := json.Marshal(pv)
	if err != nil {
		return err
	}
	trySelfHealDerivedCache(h, cfg, true, func(writeFn func(string, []byte) error) error {
		return writeFn(PortraitCacheFileName, raw)
	})
	return nil
}

// InvalidatePortraitCache removes local/portrait.cache if present (best-effort).
func InvalidatePortraitCache(h *store.Home) {
	if p := portraitCachePath(h); p != "" {
		_ = os.Remove(p)
	}
}

// submodularSelect runs greedy budgeted submodular maximization:
// maximize v * (1 - maxRedundancy(cand, selected)) / cost, tie-breaking deterministically by ID.
func submodularSelect(cands []portraitCandidate, tokenBudget, maxItems int) []portraitCandidate {
	if len(cands) == 0 || tokenBudget <= 0 || maxItems <= 0 {
		return nil
	}
	remaining := make([]portraitCandidate, len(cands))
	copy(remaining, cands)
	var chosen []portraitCandidate
	usedToks := 0
	greedyVal := 0.0

	for len(chosen) < maxItems && len(remaining) > 0 {
		bestIdx := -1
		bestGain := -1.0
		bestMarg := 0.0
		for i, c := range remaining {
			cost := max(1, c.cost)
			if usedToks+cost > tokenBudget && len(chosen) > 0 {
				continue
			}
			if usedToks+cost > tokenBudget+25 && len(chosen) == 0 {
				continue
			}
			maxRed := 0.0
			for _, s := range chosen {
				r := candidateRedundancy(c, s)
				if r > maxRed {
					maxRed = r
				}
			}
			marg := c.value * (1.0 - 0.75*maxRed)
			gain := marg / float64(cost)
			if bestIdx < 0 || gain > bestGain || (gain == bestGain && c.id < remaining[bestIdx].id) {
				bestIdx = i
				bestGain = gain
				bestMarg = marg
			}
		}
		if bestIdx < 0 {
			break
		}
		picked := remaining[bestIdx]
		chosen = append(chosen, picked)
		usedToks += max(1, picked.cost)
		greedyVal += bestMarg
		remaining = append(remaining[:bestIdx], remaining[bestIdx+1:]...)
	}
	// Budgeted submodular maximization guarantee: compare greedy solution against the best single feasible element.
	bestSingleIdx := -1
	for i, c := range cands {
		if max(1, c.cost) <= tokenBudget && (bestSingleIdx < 0 || c.value > cands[bestSingleIdx].value || (c.value == cands[bestSingleIdx].value && c.id < cands[bestSingleIdx].id)) {
			bestSingleIdx = i
		}
	}
	if bestSingleIdx >= 0 && cands[bestSingleIdx].value > greedyVal {
		return []portraitCandidate{cands[bestSingleIdx]}
	}
	return chosen
}

func candidateRedundancy(a, b portraitCandidate) float64 {
	r := 0.0
	if len(a.anchors) > 0 && len(b.anchors) > 0 {
		r = max(r, anchorJaccard(a.anchors, b.anchors))
	}
	if a.shapeBits != 0 && b.shapeBits != 0 {
		inter := a.shapeBits & b.shapeBits
		union := a.shapeBits | b.shapeBits
		if union != 0 {
			sr := float64(popcount64(inter)) / float64(popcount64(union))
			r = max(r, sr)
		}
	}
	return min(1.0, r)
}

func popcount64(x uint64) int {
	n := 0
	for x != 0 {
		x &= x - 1
		n++
	}
	return n
}

// BuildPortraitV2 builds the v1.1 "Old-Hand Intuition" compact portrait (<= 750 tokens,
// hard ceiling <= 800 tokens), loading or self-healing local/portrait.cache when allowWriteCache is true.
func (s *Service) BuildPortraitV2(
	h *store.Home,
	cfg ConfigV3,
	liveCompact string,
	hostNote string,
	tokenBudget int,
	allowWriteCache bool,
) (PortraitV2, error) {
	return s.BuildPortraitV2WithNear(h, cfg, liveCompact, hostNote, NearFieldSnapshot{}, "", tokenBudget, allowWriteCache)
}

// BuildPortraitV2WithNear builds Portrait v2 merging committed ledger entries with
// read-time near-field session deltas, 3-state stream watermarks, and half-overlap collisions.
func (s *Service) BuildPortraitV2WithNear(
	h *store.Home,
	cfg ConfigV3,
	liveCompact string,
	hostNote string,
	nearProbe NearFieldSnapshot,
	excludeSessionID string,
	tokenBudget int,
	allowWriteCache bool,
) (PortraitV2, error) {
	if tokenBudget <= 0 || tokenBudget > HardPortraitTokenCeiling {
		tokenBudget = DefaultPortraitTokenBudget
	}
	now := s.now()
	nearFP := NearFieldFingerprint(nearProbe)
	fp, racy := ComputePortraitFingerprintWithNear(h, cfg, hostNote, nearFP, now)
	canCache := excludeSessionID == ""
	if canCache && !racy && fp != "" {
		if cached, ok := LoadPortraitCache(h, cfg.EntityID, fp); ok && cached.EstimatedToks <= tokenBudget+50 {
			return cached, nil
		}
	}

	policy, err := s.PolicyFor(h)
	if err != nil {
		return PortraitV2{}, err
	}
	entries, err := LoadEntriesCataloged(h, cfg, allowWriteCache)
	if err != nil {
		return PortraitV2{}, err
	}
	laws, _ := ReadLawsTolerant(h, cfg)
	sessOverview := ListSessionsOverviewCached(h, cfg, entries, policy, 3, allowWriteCache)
	ore, _ := LoadOreState(h, cfg.EntityID)

	// Load lightweight SessionCatalog only if already cached on disk (zero full-scan penalty on 60k turns).
	var cat *SessionCatalog
	if h != nil && h.CachePath() != "" {
		if c, ok := loadCachedSessionCatalogFast(h, cfg.EntityID); ok {
			cat = c
		}
	}

	commNear, detour14d, presentedCounts, _ := ScanCommittedNearSessionsV14(h, cfg, entries, policy, now, excludeSessionID)
	rankedTop, allMerged := MergeAndRankNearSessions(commNear, nearProbe.Sessions, excludeSessionID, now)
	// Lock 3 P1-2 & R2 P2: Filter by 14d detour window and apply BOTH ops (8) and non-ops (32)
	// quotas, adding allMerged FIRST so live-merged session data wins over committed copies.
	const (
		detourMaxOps    = 8
		detourMaxNonOps = 32
	)
	cutoff14d := now.Add(-NearDetourWindowDuration)
	detourSeen := make(map[string]bool, len(detour14d)+len(allMerged))
	detourOps := 0
	detourNonOps := 0
	detourMerged := make([]NearSessionCandidate, 0, min(len(detour14d)+len(allMerged), detourMaxOps+detourMaxNonOps))
	addDetour := func(c NearSessionCandidate) {
		if c.SessionID == "" || detourSeen[c.SessionID] || c.LastTurnAt.IsZero() || c.LastTurnAt.Before(cutoff14d) {
			return
		}
		if IsOpsScope(c.Scope) {
			if detourOps >= detourMaxOps {
				return
			}
			detourOps++
		} else {
			if detourNonOps >= detourMaxNonOps {
				return
			}
			detourNonOps++
		}
		detourSeen[c.SessionID] = true
		detourMerged = append(detourMerged, c)
	}
	for _, c := range allMerged {
		addDetour(c)
	}
	for _, d := range detour14d {
		addDetour(d)
	}
	mergedNear := NearFieldSnapshot{
		Watermarks:               nearProbe.Watermarks,
		Sessions:                 rankedTop,
		AllMergedSessions:        allMerged,
		DetourSessions:           detourMerged,
		PresentedNearCrossCounts: presentedCounts,
		PeerSlots:                nearProbe.PeerSlots,
		DisableNearCross:         nearProbe.DisableNearCross,
		Fingerprint:              nearProbe.Fingerprint,
	}

	// Load read-only recall-v1 + delta cards ONLY (never decoding postings.bin) for P3.2 Thread Map.
	var threadCards []SessionCard
	rv, rvErr := LoadEffectiveRecallCardsOnly(h, cfg, DefaultDeltaMaxBytes, policy)
	if rvErr == nil && rv != nil {
		threadCards = rv.Cards
	} else if rvErr != nil {
		// Lock 3 P2: Do not persist portrait.cache if recall view failed transiently.
		canCache = false
	}

	pv := AssemblePortraitV2WithNearAndCards(cfg, entries, laws, &sessOverview, ore, cat, mergedNear, threadCards, liveCompact, hostNote, policy, now, tokenBudget)
	pv.Fingerprint = fp
	pv.BuiltAtNano = now.UnixNano()
	if allowWriteCache && canCache && !racy && fp != "" {
		// Recompute fingerprint after LoadEntriesCataloged / ListSessionsOverviewCached
		// so any self-healed local/session_meta.json mtime is baked into pv.Fingerprint
		// and the very next describe call hits local/portrait.cache immediately.
		if fpAfter, racyAfter := ComputePortraitFingerprintWithNear(h, cfg, hostNote, nearFP, now); !racyAfter && fpAfter != "" {
			fp = fpAfter
			pv.Fingerprint = fp
		}
		_ = SavePortraitCache(h, cfg, pv)
	}
	return pv, nil
}

func loadCachedSessionCatalogFast(h *store.Home, expectedEID string) (*SessionCatalog, bool) {
	if h == nil || h.CachePath() == "" {
		return nil, false
	}
	root, err := store.OpenDirPinned(h.CachePath())
	if err != nil {
		return nil, false
	}
	defer root.Close()
	// Prefer fast binary postings if available, otherwise skip heavy JSON parse on huge catalogs.
	st, err := root.Lstat(sessionCatalogFileName)
	if err != nil || st.Size() > 8<<20 {
		return nil, false
	}
	raw, err := store.ReadRegularBounded(root, sessionCatalogFileName, 8<<20)
	if err != nil {
		return nil, false
	}
	var cat SessionCatalog
	if json.Unmarshal(raw, &cat) != nil || cat.EntityID != expectedEID {
		return nil, false
	}
	return &cat, true
}

// AssemblePortraitV2 deterministically constructs PortraitV2 purely in memory from
// entries, laws, sessions overview, ore state, and live/host context.
func AssemblePortraitV2(
	cfg ConfigV3,
	entries []EntryV4,
	laws LawLedger,
	sessions *SessionOverview,
	ore OreState,
	cat *SessionCatalog,
	liveCompact string,
	hostNote string,
	policy redact.Policy,
	now time.Time,
	tokenBudget int,
) PortraitV2 {
	return AssemblePortraitV2WithNear(cfg, entries, laws, sessions, ore, cat, NearFieldSnapshot{}, liveCompact, hostNote, policy, now, tokenBudget)
}

// AssemblePortraitV2WithNear constructs PortraitV2 with optional v1.3 ◉ Near and near-cross blocks.
func AssemblePortraitV2WithNear(
	cfg ConfigV3,
	entries []EntryV4,
	laws LawLedger,
	sessions *SessionOverview,
	ore OreState,
	cat *SessionCatalog,
	near NearFieldSnapshot,
	liveCompact string,
	hostNote string,
	policy redact.Policy,
	now time.Time,
	tokenBudget int,
) PortraitV2 {
	return AssemblePortraitV2WithNearAndCards(cfg, entries, laws, sessions, ore, cat, near, nil, liveCompact, hostNote, policy, now, tokenBudget)
}

// AssemblePortraitV2WithNearAndCards constructs PortraitV2 with v1.3 ◉ Near and P3.2 THREADS.
func AssemblePortraitV2WithNearAndCards(
	cfg ConfigV3,
	entries []EntryV4,
	laws LawLedger,
	sessions *SessionOverview,
	ore OreState,
	cat *SessionCatalog,
	near NearFieldSnapshot,
	cards []SessionCard,
	liveCompact string,
	hostNote string,
	policy redact.Policy,
	now time.Time,
	tokenBudget int,
) PortraitV2 {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if tokenBudget <= 0 || tokenBudget > HardPortraitTokenCeiling {
		tokenBudget = DefaultPortraitTokenBudget
	}
	red := func(s string) string {
		if policy.ID() == "" || s == "" {
			return s
		}
		return policy.Redact(s).Text
	}

	hasCtrl := len(cfg.ActiveControllers()) > 0
	fold := FoldEntriesV4(entries)
	entryByID := make(map[string]EntryV4, len(fold.Canonical))
	for _, e := range fold.Canonical {
		entryByID[e.ID] = e
	}
	bulkBuckets := detectBulkImportBuckets(fold.ActiveEntries)
	amend := ApplyAmendmentsWithGovernance(fold.Canonical, hasCtrl)
	slots, slotOracle := buildSlotIndexForPortrait(fold, amend, hasCtrl)
	shapes := BuildShapeIndex(cfg.EntityID, fold.Canonical, amend.ShapeByTarget)
	tensions := detectTensionsWithFold(cfg.EntityID, fold, laws, amend, slots, shapes, cat, now)

	// 1. ◎ Header (max ~45 tokens) — memoize activity timestamps once across all active entries
	// so Header, Pulse, State, and Trajectory never re-parse 30k timestamps 3 times.
	actTSByID := make(map[string]time.Time, len(fold.ActiveEntries))
	archMemo := make(map[string]bool, len(fold.ActiveEntries))
	isArchived := func(e EntryV4) bool {
		if v, ok := archMemo[e.ID]; ok {
			return v
		}
		v := isArchivedOrOverviewEntry(e)
		archMemo[e.ID] = v
		return v
	}
	getActTS := func(e EntryV4) time.Time {
		if ts, ok := actTSByID[e.ID]; ok {
			return ts
		}
		ts := entryActivityTimeForPortrait(e, bulkBuckets)
		actTSByID[e.ID] = ts
		return ts
	}
	var minTS, maxTS time.Time
	activeCount := 0
	for _, e := range fold.ActiveEntries {
		if e.Erased || e.Kind == "amend" || e.Kind == "observation" {
			continue
		}
		activeCount++
		ts := getActTS(e)
		if !ts.IsZero() {
			if minTS.IsZero() || ts.Before(minTS) {
				minTS = ts
			}
			if ts.After(maxTS) {
				maxTS = ts
			}
		}
	}
	spanStr := ""
	if !minTS.IsZero() {
		spanStr = fmt.Sprintf(" · %s→now", minTS.Format("2006-01"))
	}
	scaleParts := []string{}
	if activeCount > 0 {
		scaleParts = append(scaleParts, fmt.Sprintf("%de", activeCount))
	}
	if sessions != nil && sessions.TotalSessions > 0 {
		scaleParts = append(scaleParts, fmt.Sprintf("%ds/%dt", sessions.TotalSessions, sessions.TotalTurns))
	}
	hiddenTag := ""
	if cfg.Hidden {
		hiddenTag = " · hidden"
	}
	scaleStr := ""
	if len(scaleParts) > 0 {
		scaleStr = " · " + strings.Join(scaleParts, " · ")
	}
	header := fmt.Sprintf("◎ %s | %s%s%s%s", red(cfg.DisplayName), cfg.EntityKind, hiddenTag, spanStr, scaleStr)
	if liveOne := compactLiveOneLiner(liveCompact); liveOne != "" {
		header += " · " + red(liveOne)
	}

	// Reserve budget for header + hostNote + ore hook first so @host is never crowded out.
	hostSection := strings.TrimSpace(red(hostNote))
	hostTokens := 0
	if hostSection != "" {
		hostTokens = EstimateConservativeTokens(hostSection) + 2
		if hostTokens > 120 {
			hostSection = truncateTokensConservative(hostSection, 115)
			hostTokens = EstimateConservativeTokens(hostSection) + 2
		}
	}

	var hookLine string
	activeVeins := 0
	for _, v := range ore.Veins {
		if !isOreDismissed(ore, v.ID) {
			activeVeins++
		}
	}
	activeDirs := 0
	for _, d := range ore.OrphanDirectives {
		if !isOreDismissed(ore, d.ID) {
			activeDirs++
		}
	}
	activeTraps := 0
	for _, tr := range ore.VisitorTraps {
		if len(tr.Sessions) >= 2 && !isOreDismissed(ore, tr.ID) {
			activeTraps++
		}
	}
	if activeVeins > 0 || activeDirs > 0 {
		hookLine = fmt.Sprintf("☰ Ore: %d veins (%d directives) -> bio_recall{ore:\"top\"}", activeVeins, activeDirs)
	} else if activeTraps > 0 {
		hookLine = fmt.Sprintf("☰ Ore: %d traps -> bio_recall{ore:\"traps\"}", activeTraps)
	}
	hookTokens := 0
	if hookLine != "" {
		hookTokens = EstimateConservativeTokens(hookLine) + 1
	}

	used := EstimateConservativeTokens(header) + hostTokens + hookTokens
	budgetLeft := func() int {
		return max(0, tokenBudget-used)
	}

	var lines []PortraitLine
	appendLines := func(chosen []portraitCandidate) {
		for _, c := range chosen {
			lines = append(lines, PortraitLine{
				Section:    c.section,
				Text:       c.text,
				Provenance: c.provenance,
				SourceType: c.sourceType,
				Trusted:    c.trusted,
			})
			used += EstimateConservativeTokens(c.text) + 1
		}
	}

	// 1b. ⚠ Contested (top-level structural conflicts above § Laws, <= 60 tokens, max 2 lines)
	type contestedItem struct {
		text    string
		prov    string
		trusted bool
	}
	var contestedItems []contestedItem
	seenConflictKey := map[string]bool{}
	shortID := func(id string) string {
		if len(id) > 12 {
			return id[:12]
		}
		return id
	}
	conflictTrust := func(ids []string) (bool, string) {
		allTrusted := len(ids) > 0
		prov := "told:agent"
		for _, id := range ids {
			if e, ok := entryByID[id]; ok {
				if humanTrustTier(e, hasCtrl) < 1 {
					allTrusted = false
					if e.Provenance != "" {
						prov = e.Provenance
					}
				}
			} else {
				allTrusted = false
			}
		}
		return allTrusted, prov
	}
	for _, grp := range fold.ConflictGroups {
		if grp.Reason != ConflictExplicit && grp.Reason != ConflictSameKeyDiverge && grp.Reason != ConflictSupersedeFork {
			continue
		}
		if len(grp.EntryIDs) == 0 {
			continue
		}
		dedupKey := strings.Join(grp.EntryIDs, "|")
		if seenConflictKey[dedupKey] {
			continue
		}
		seenConflictKey[dedupKey] = true
		trusted, prov := conflictTrust(grp.EntryIDs)
		var line string
		switch grp.Reason {
		case ConflictExplicit:
			idA := shortID(grp.EntryIDs[0])
			idB := ""
			if len(grp.EntryIDs) > 1 {
				idB = shortID(grp.EntryIDs[1])
			}
			titleA := truncateTokensConservative(red(entryByID[grp.EntryIDs[0]].Title), 8)
			if titleA != "" {
				line = fmt.Sprintf(" conflict: %s (%s) vs %s", titleA, idA, idB)
			} else {
				line = fmt.Sprintf(" conflict: %s vs %s", idA, idB)
			}
		case ConflictSameKeyDiverge:
			line = fmt.Sprintf(" key-diverge: %s (%d variants)", shortID(red(grp.Key)), len(grp.EntryIDs))
		case ConflictSupersedeFork:
			id1 := shortID(grp.EntryIDs[0])
			id2 := ""
			if len(grp.EntryIDs) > 1 {
				id2 = shortID(grp.EntryIDs[1])
			}
			line = fmt.Sprintf(" fork on %s: %s vs %s", shortID(red(grp.Key)), id1, id2)
		}
		if line != "" {
			contestedItems = append(contestedItems, contestedItem{text: line, prov: prov, trusted: trusted})
		}
	}
	for _, sl := range slots.Slots {
		if !sl.Split || len(sl.SplitHeads) < 2 {
			continue
		}
		sortedHeads := slices.Clone(sl.SplitHeads)
		slices.Sort(sortedHeads)
		dedupKey := strings.Join(sortedHeads, "|")
		if seenConflictKey[dedupKey] {
			continue
		}
		seenConflictKey[dedupKey] = true
		trusted, prov := conflictTrust(sl.SplitHeads)
		keyDisp := red(sl.Key)
		if sl.Implicit {
			keyDisp = truncateTokensConservative(red(sl.HeadTitle), 10)
		}
		line := fmt.Sprintf(" split %s: %s vs %s", keyDisp, shortID(sl.SplitHeads[0]), shortID(sl.SplitHeads[1]))
		contestedItems = append(contestedItems, contestedItem{text: line, prov: prov, trusted: trusted})
	}
	if len(contestedItems) > 0 && budgetLeft() >= 16 {
		cBudget := min(60, budgetLeft())
		cUsed := 0
		shown := 0
		for i, ci := range contestedItems {
			if shown >= 2 {
				break
			}
			txt := ci.text
			rem := len(contestedItems) - (i + 1)
			if shown == 1 && rem > 0 {
				txt += fmt.Sprintf(" (+%d more)", rem)
			}
			cost := EstimateConservativeTokens(txt) + 1
			if cUsed+cost > cBudget && shown > 0 {
				if rem+1 > 0 && len(lines) > 0 {
					lines[len(lines)-1].Text += fmt.Sprintf(" (+%d more)", len(contestedItems)-shown)
				}
				break
			}
			lines = append(lines, PortraitLine{
				Section:    "⚠ Contested",
				Text:       txt,
				Provenance: ci.prov,
				SourceType: "contested",
				Trusted:    ci.trusted,
			})
			cUsed += cost
			used += cost
			shown++
		}
	}

	// 2. § 铁律 (budget <= 170 tokens; core laws + ethos/boundaries with !Avoid)
	var lawCands []portraitCandidate
	// Precompute trap anchor set to boost laws overlapping with visitor traps.
	trapAnchors := map[string]bool{}
	for _, tr := range ore.VisitorTraps {
		if isOreDismissed(ore, tr.ID) {
			continue
		}
		for _, a := range tr.Anchors {
			trapAnchors[a] = true
		}
	}
	for _, r := range laws.Rules {
		if r.Scope != "core" && len(laws.Rules) > 5 {
			continue
		}
		sc := ParseLawAvoidShapes(r.Text)
		if asc, ok := amend.ShapeByTarget[r.ID]; ok {
			sc.Avoid |= asc.Avoid
		}
		avoidSuffix := ""
		if slugs := sc.AvoidSlugs(); len(slugs) > 0 {
			avoidSuffix = " " + strings.Join(slugs, " ")
		}
		lAnchors := ExtractLawAnchors(r)
		trapBoost := 0.0
		for _, a := range lAnchors {
			if trapAnchors[a] {
				trapBoost += 0.5
			}
		}
		txt := fmt.Sprintf(" %s %s%s", r.ID, truncateTokensConservative(red(r.Text), 32), avoidSuffix)
		// Verified controller or non-contested enforced core laws are trusted when not from untrusted proposal.
		lawCands = append(lawCands, portraitCandidate{
			id:         "law:" + r.ID,
			section:    "§ Laws",
			text:       txt,
			provenance: "law",
			sourceType: "law",
			trusted:    !r.Contested,
			value:      (2.0 + float64(len(r.SourceRefs))*0.5) * (1.0 + trapBoost),
			cost:       EstimateConservativeTokens(txt),
			anchors:    lAnchors,
			shapeBits:  sc.Avoid,
		})
	}
	type scoredLawEntry struct {
		entry EntryV4
		value float64
	}
	var rawLawEntries []scoredLawEntry
	for _, e := range fold.ActiveEntries {
		if e.Erased || (e.Kind != "ethos" && e.Kind != "boundary") {
			continue
		}
		rawLawEntries = append(rawLawEntries, scoredLawEntry{
			entry: e,
			value: 1.5 + float64(len(e.EvidenceRefs))*0.3,
		})
	}
	if len(rawLawEntries) > 128 {
		slices.SortFunc(rawLawEntries, func(a, b scoredLawEntry) int {
			if a.value != b.value {
				if a.value > b.value {
					return -1
				}
				return 1
			}
			return strings.Compare(a.entry.ID, b.entry.ID)
		})
		rawLawEntries = rawLawEntries[:128]
	}
	for _, item := range rawLawEntries {
		e := item.entry
		sc := shapes.Entries[e.ID]
		avoidSuffix := ""
		if slugs := sc.AvoidSlugs(); len(slugs) > 0 {
			avoidSuffix = " " + strings.Join(slugs, " ")
		}
		txt := fmt.Sprintf(" [%s] %s%s", e.Kind, truncateTokensConservative(red(e.Title), 26), avoidSuffix)
		lawCands = append(lawCands, portraitCandidate{
			id:         "entry:" + e.ID,
			section:    "§ Laws",
			text:       txt,
			provenance: e.Provenance,
			sourceType: e.SourceType,
			trusted:    humanTrustTier(e, hasCtrl) >= 1,
			value:      item.value,
			cost:       EstimateConservativeTokens(txt),
			anchors:    ExtractEntryAnchors(e),
			shapeBits:  sc.Avoid | sc.Has,
		})
	}
	appendLines(submodularSelect(lawCands, min(170, budgetLeft()), 5))

	// 2b. ! Due (<=7d upcoming/overdue review_at items, <= 65 tokens, top 1..3)
	dueReviews := CollectDueReviewsWithOptions(fold.Canonical, fold.SupersededSet, slots.ShadowFolded, now, DueReviewOptions{
		Amend:          amend,
		SlotIndex:      slots,
		ContestedSet:   fold.ContestedSet,
		HasControllers: hasCtrl,
	}, policy)
	if len(dueReviews) > 0 && budgetLeft() >= 16 {
		dBudget := min(65, budgetLeft())
		dUsed := 0
		shown := 0
		for i, dr := range dueReviews {
			if shown >= 3 {
				break
			}
			state := fmt.Sprintf("in %dd", dr.DaysUntil)
			if dr.Overdue {
				state = fmt.Sprintf("OVERDUE %dd", -dr.DaysUntil)
			}
			label := truncateTokensConservative(red(dr.Title), 14)
			if dr.SubjectKey != "" {
				label = fmt.Sprintf("[%s] %s", truncateTokensConservative(red(dr.SubjectKey), 8), label)
			}
			txt := fmt.Sprintf(" %s (%s, %s)", label, state, dr.ReviewAt)
			rem := len(dueReviews) - (i + 1)
			if shown == 2 && rem > 0 {
				txt += fmt.Sprintf(" (+%d more)", rem)
			}
			cost := EstimateConservativeTokens(txt) + 1
			if dUsed+cost > dBudget && shown > 0 {
				if rem+1 > 0 && len(lines) > 0 {
					lines[len(lines)-1].Text += fmt.Sprintf(" (+%d more)", len(dueReviews)-shown)
				}
				break
			}
			ent := entryByID[dr.ID]
			prov := ent.Provenance
			if prov == "" {
				prov = ent.SourceType
			}
			if prov == "" {
				prov = "told:agent"
			}
			lines = append(lines, PortraitLine{
				Section:    "! Due",
				Text:       txt,
				Provenance: prov,
				SourceType: ent.SourceType,
				Trusted:    humanTrustTier(ent, hasCtrl) >= 1,
			})
			dUsed += cost
			used += cost
			shown++
		}
	}

	// 2c. ◉ Near (v1.4 windowless salience watermarks + <= 5 sessions + residual line, <= 130 tokens)
	nearLines := FormatNearPortraitLinesWithResidual(near.Watermarks, near.Sessions, near.AllMergedSessions, red, now, min(MaxNearSectionTokens, budgetLeft()))
	for _, nl := range nearLines {
		lines = append(lines, nl)
		used += EstimateConservativeTokens(nl.Text) + 1
	}

	// 2d. THREADS (P3.2 computed thread map: <= 6 lines & <= 160 tokens, enveloped keys/handles + mandatory residual)
	// Lock 3 P1-4: Always emit THREADS (at least the mandatory residual) even when budgetLeft() < 16.
	var allThreads []Thread
	if len(cards) > 0 {
		allThreads = BuildThreadMapWithContext(cards, cat, entries, amend, now)
		if len(allThreads) > 0 {
			thLines := FormatThreadPortraitLines(allThreads, red, now, min(MaxPortraitThreadTokens, max(1, budgetLeft())))
			for _, tl := range thLines {
				lines = append(lines, tl)
				used += EstimateConservativeTokens(tl.Text) + 1
			}
		}
	}

	// Scope guard: when ledger holds non-ops personal entries, operational (ops/ops:*) entries
	// stay out of Pulse, State, and Loops candidate pools so engineering volume never dilutes personal portrait.
	hasNonOpsEntries := false
	for _, e := range fold.ActiveEntries {
		if !e.Erased && e.Kind != "amend" && e.Kind != "observation" && !IsOpsScope(e.Scope) {
			hasNonOpsEntries = true
			break
		}
	}

	// 3. = State (budget <= 125 tokens when grain Pulse exists, else <= 140; <= 6..8 hot folded slots)
	// Lazy redaction & anchor extraction: score all candidates first using pure metadata/time math,
	// then redact, format, and extract anchors strictly for the bounded top-K shortlist before submodularSelect.
	const portraitShortlistCap = 128

	type scoredPulse struct {
		entry   EntryV4
		dateTag string
		tier    int
		value   float64
	}
	var rawPulse []scoredPulse
	for _, e := range fold.ActiveEntries {
		if e.Erased || e.Kind == "amend" || e.Kind == "observation" || e.Kind == "ethos" || e.Kind == "boundary" {
			continue
		}
		if hasNonOpsEntries && IsOpsScope(e.Scope) {
			continue
		}
		if e.EffectiveTemporalLaw() != "grain" {
			continue
		}
		actTS := getActTS(e)
		recency := 0.20
		dateTag := ""
		if !actTS.IsZero() {
			ageDays := max(0.0, now.Sub(actTS).Hours()/24.0)
			recency = 0.30 + 2.20*math.Exp(-ageDays/21.0)
			if ageDays <= 45 {
				dateTag = " " + actTS.Format("2006-01-02")
			} else {
				dateTag = " " + actTS.Format("2006-01")
			}
		}
		tier := humanTrustTier(e, hasCtrl)
		provW := 1.0
		if tier == 2 {
			provW = 2.85
		} else if tier == 1 {
			provW = 2.50
		} else if e.SourceType == "told:agent" || strings.HasPrefix(e.Provenance, "told:agent") || (hasCtrl && e.Provenance == "told:human") {
			provW = 1.20
		} else if e.SourceType == "imported" {
			provW = 0.55
			if actTS.IsZero() {
				provW *= 0.40
			}
		}
		if isArchived(e) {
			provW *= 0.35
		}
		kindW := 1.0
		if e.Kind == "reflection" || e.Kind == "impression" || e.Kind == "decision" {
			kindW = 1.2
		}
		rawPulse = append(rawPulse, scoredPulse{
			entry:   e,
			dateTag: dateTag,
			tier:    tier,
			value:   recency * provW * kindW,
		})
	}
	hasPulse := len(rawPulse) > 0
	if len(rawPulse) > portraitShortlistCap {
		slices.SortFunc(rawPulse, func(a, b scoredPulse) int {
			if a.value != b.value {
				if a.value > b.value {
					return -1
				}
				return 1
			}
			return strings.Compare(a.entry.ID, b.entry.ID)
		})
		rawPulse = rawPulse[:portraitShortlistCap]
	}
	pulseCands := make([]portraitCandidate, 0, len(rawPulse))
	for _, rp := range rawPulse {
		e := rp.entry
		txt := fmt.Sprintf(" [%s%s] %s", e.Kind, rp.dateTag, truncateTokensConservative(red(e.Title), 22))
		sc := shapes.Entries[e.ID]
		pulseCands = append(pulseCands, portraitCandidate{
			id:         "pulse:" + e.ID,
			section:    "◇ Pulse",
			text:       txt,
			provenance: e.Provenance,
			sourceType: e.SourceType,
			trusted:    rp.tier >= 1,
			value:      rp.value,
			cost:       EstimateConservativeTokens(txt),
			anchors:    ExtractEntryAnchors(e),
			shapeBits:  sc.Has | sc.Avoid,
		})
	}

	type scoredSlot struct {
		slot      Slot
		headEntry EntryV4
		actTS     time.Time
		tier      int
		value     float64
		priority  bool
	}
	slotHeadIDs := make(map[string]bool, len(slots.Slots))
	var rawSlots []scoredSlot
	var rawArchivedSlots []scoredSlot
	for _, sl := range slots.Slots {
		if sl.Head == "" {
			continue
		}
		slotHeadIDs[sl.Head] = true
		headEntry := entryByID[sl.Head]
		if hasNonOpsEntries && IsOpsScope(headEntry.Scope) {
			continue
		}
		actTS := getActTS(headEntry)
		// Never grant undated bulk-imported entries false recent recency!
		recency := 0.20
		if !actTS.IsZero() {
			ageDays := max(0.0, now.Sub(actTS).Hours()/24.0)
			recency = 0.35 + 0.65*math.Exp(-ageDays/120.0)
		}
		v := float64(1+min(len(sl.Chain), 4))*recency + 0.4
		if !sl.Implicit {
			v += 1.0
		}
		isPriority := sl.Split || sl.Challenger != nil
		if isPriority {
			v += 3.0
		}
		tier := humanTrustTier(headEntry, hasCtrl)
		if tier == 2 {
			v *= 1.65
		} else if tier == 1 {
			v *= 1.50
		} else if strings.HasPrefix(headEntry.Provenance, "observed") || headEntry.SourceType == "observed" || headEntry.SourceType == "told:agent" || (hasCtrl && headEntry.Provenance == "told:human") {
			v *= 1.20
		} else if headEntry.SourceType == "imported" {
			if actTS.IsZero() {
				v *= 0.40
			} else {
				v *= 0.85
			}
		}
		isArchOverview := isArchived(headEntry)
		if isArchOverview {
			if headEntry.SourceType == "imported" && !sl.Split && sl.Challenger == nil {
				v *= 0.05
			} else if headEntry.SourceType == "imported" {
				v *= 0.15
			} else {
				v *= 0.35
			}
		}
		item := scoredSlot{
			slot:      sl,
			headEntry: headEntry,
			actTS:     actTS,
			tier:      tier,
			value:     v,
			priority:  isPriority,
		}
		if isArchOverview && headEntry.SourceType == "imported" && !sl.Split && sl.Challenger == nil {
			rawArchivedSlots = append(rawArchivedSlots, item)
			continue
		}
		rawSlots = append(rawSlots, item)
	}
	sortShortlistSlots := func(items []scoredSlot) []scoredSlot {
		if len(items) <= portraitShortlistCap {
			return items
		}
		slices.SortFunc(items, func(a, b scoredSlot) int {
			if a.priority != b.priority {
				if a.priority {
					return -1
				}
				return 1
			}
			if a.value != b.value {
				if a.value > b.value {
					return -1
				}
				return 1
			}
			return strings.Compare(a.slot.Key, b.slot.Key)
		})
		return items[:portraitShortlistCap]
	}
	// Compute exact CoreAnchors (identical to BuildSlotIndexWithGovernance: head +
	// chain members, excluding topic:/tag:, filtered by oracle.isHighIDF) strictly
	// for the bounded shortlisted slots. When no two shortlisted slots share any
	// non-topic/tag candidate anchor, pairwise Jaccard overlap is identically 0 so
	// oracle.ensureDF() can be skipped with zero semantic difference.
	computeShortlistCoreAnchors := func(items []scoredSlot) [][]string {
		out := make([][]string, len(items))
		if len(items) == 0 {
			return out
		}
		rawSets := make([]map[string]bool, len(items))
		shortlistFreq := make(map[string]int)
		hasOverlap := false
		for i, ss := range items {
			sl := ss.slot
			if len(sl.CoreAnchors) > 0 {
				out[i] = sl.CoreAnchors
				continue
			}
			set := make(map[string]bool)
			addMember := func(id string) {
				if id == "" || slotOracle == nil {
					return
				}
				for _, a := range slotOracle.anchorsOf(id) {
					if strings.HasPrefix(a, "topic:") || strings.HasPrefix(a, "tag:") {
						continue
					}
					set[a] = true
				}
			}
			addMember(sl.Head)
			for _, cid := range sl.Chain {
				addMember(cid)
			}
			rawSets[i] = set
			for a := range set {
				shortlistFreq[a]++
				if shortlistFreq[a] >= 2 {
					hasOverlap = true
				}
			}
		}
		if !hasOverlap {
			for i, set := range rawSets {
				if len(set) > 0 {
					out[i] = sortedSetKeys(set)
				}
			}
			return out
		}
		for i, set := range rawSets {
			if len(set) == 0 {
				continue
			}
			filtered := make(map[string]bool, len(set))
			for a := range set {
				if slotOracle.isHighIDF(a) {
					filtered[a] = true
				}
			}
			out[i] = sortedSetKeys(filtered)
		}
		return out
	}

	materializeSlotCand := func(ss scoredSlot, coreAnchors []string) portraitCandidate {
		sl := ss.slot
		headEntry := ss.headEntry
		asOf := ""
		if !ss.actTS.IsZero() {
			asOf = fmt.Sprintf(" (%s)", ss.actTS.Format("2006-01"))
		}
		valDisplay := sl.HeadValue
		if valDisplay == "" {
			tpl := ExtractDeclarativeTemplate(headEntry.Title, headEntry.Body)
			valDisplay = firstNonEmptyString(tpl.PrimaryVal, truncateRunes(headEntry.Title, 48))
		}
		if sl.HeadTitle != "" && (valDisplay == "" || !strings.Contains(strings.ToLower(sl.HeadTitle), strings.ToLower(valDisplay))) {
			valDisplay = sl.HeadTitle
		}
		valStr := truncateTokensConservative(red(valDisplay), 18)
		keyLabel := red(sl.Key)
		if sl.Implicit {
			keyLabel = truncateTokensConservative(red(sl.HeadTitle), 18)
		}
		var sb strings.Builder
		if sl.Implicit {
			fmt.Fprintf(&sb, " %s%s", keyLabel, asOf)
		} else {
			fmt.Fprintf(&sb, " %s=%s%s", keyLabel, valStr, asOf)
		}
		if len(sl.Chain) > 0 {
			if sl.InferredFold {
				fmt.Fprintf(&sb, " [⊃~%d]", len(sl.Chain))
			} else {
				fmt.Fprintf(&sb, " [⊃%d]", len(sl.Chain))
			}
		}
		if sl.Split {
			sb.WriteString(" ⟂split")
		}
		if sl.Challenger != nil {
			fmt.Fprintf(&sb, " ⟂ challenger %s: %q (unrecorded)", sl.Challenger.Ref, truncateTokensConservative(red(sl.Challenger.Quote), 10))
		}
		txt := sb.String()
		return portraitCandidate{
			id:         "slot:" + sl.Key,
			section:    "= State",
			text:       txt,
			provenance: headEntry.Provenance,
			sourceType: headEntry.SourceType,
			trusted:    ss.tier >= 1 || strings.HasPrefix(headEntry.Provenance, "observed:"),
			value:      ss.value,
			cost:       EstimateConservativeTokens(txt),
			anchors:    coreAnchors,
		}
	}

	rawSlots = sortShortlistSlots(rawSlots)
	slotAnchors := computeShortlistCoreAnchors(rawSlots)
	slotCands := make([]portraitCandidate, 0, len(rawSlots))
	for i, ss := range rawSlots {
		slotCands = append(slotCands, materializeSlotCand(ss, slotAnchors[i]))
	}
	stateBudget, stateMax := 140, 8
	if hasPulse {
		stateBudget, stateMax = 125, 6
	}
	// Backfill with recent active non-slot, non-archived state entries when fewer than stateMax active slots exist.
	if len(slotCands) < stateMax {
		recent := slices.Clone(fold.ActiveEntries)
		slices.SortFunc(recent, func(a, b EntryV4) int {
			ta := entryActivityTimeForPortrait(a, bulkBuckets)
			tb := entryActivityTimeForPortrait(b, bulkBuckets)
			if !ta.Equal(tb) {
				if ta.After(tb) {
					return -1
				}
				return 1
			}
			return CompareEntries(a, b, "event")
		})
		added := 0
		need := stateMax - len(slotCands)
		for _, e := range recent {
			if e.Erased || e.Kind == "amend" || e.Kind == "observation" || e.Kind == "ethos" || e.Kind == "boundary" || e.Kind == "question" || slotHeadIDs[e.ID] {
				continue
			}
			if hasNonOpsEntries && IsOpsScope(e.Scope) {
				continue
			}
			if e.EffectiveTemporalLaw() == "grain" && hasPulse {
				continue
			}
			if isArchivedOrOverviewEntry(e) && e.SourceType == "imported" {
				continue
			}
			actTS := entryActivityTimeForPortrait(e, bulkBuckets)
			if e.SourceType == "imported" && actTS.IsZero() && len(slotCands) >= 3 {
				continue
			}
			val := 1.2
			tier := humanTrustTier(e, hasCtrl)
			if tier == 2 {
				val *= 1.65
			} else if tier == 1 {
				val *= 1.50
			} else if e.SourceType == "imported" && actTS.IsZero() {
				val *= 0.35
			}
			if isArchivedOrOverviewEntry(e) {
				val *= 0.25
			}
			txt := fmt.Sprintf(" [%s] %s", e.Kind, truncateTokensConservative(red(e.Title), 22))
			slotCands = append(slotCands, portraitCandidate{
				id:         "rec:" + e.ID,
				section:    "= State",
				text:       txt,
				provenance: e.Provenance,
				sourceType: e.SourceType,
				trusted:    tier >= 1 || strings.HasPrefix(e.Provenance, "observed:"),
				value:      val,
				cost:       EstimateConservativeTokens(txt),
				anchors:    ExtractEntryAnchors(e),
			})
			added++
			if added >= need {
				break
			}
		}
	}
	if len(slotCands) == 0 && len(rawArchivedSlots) > 0 {
		archSlots := sortShortlistSlots(rawArchivedSlots)
		archAnchors := computeShortlistCoreAnchors(archSlots)
		for i, ss := range archSlots {
			slotCands = append(slotCands, materializeSlotCand(ss, archAnchors[i]))
		}
	}
	appendLines(submodularSelect(slotCands, min(stateBudget, budgetLeft()), stateMax))

	// 3b. ◇ Pulse (dual-timeline grain seat: 2–3 highest-gain recent reflections/impressions/decisions, <= 125 tokens)
	if len(pulseCands) > 0 && budgetLeft() >= 24 {
		appendLines(submodularSelect(pulseCands, min(125, budgetLeft()), 3))
	}

	// 4. ⚠ 访客陷阱 (budget <= 100 tokens; <= 3 traps with >= 2 sessions; ops traps capped at 1)
	var trapCands []portraitCandidate
	opsTrapCount := 0
	trapIdx := 0
	for _, tr := range ore.VisitorTraps {
		if len(tr.Sessions) < 2 || isOreDismissed(ore, tr.ID) {
			continue
		}
		trapIdx++
		isOpsTrap := false
		for _, a := range tr.Anchors {
			if a == "topic:ops" || strings.HasPrefix(a, "path:") || strings.HasPrefix(a, "error:") {
				isOpsTrap = true
				break
			}
		}
		if hasNonOpsEntries && isOpsTrap {
			if opsTrapCount >= 1 {
				continue
			}
			opsTrapCount++
		}
		modInfo := ""
		if len(tr.Models) > 0 {
			modInfo = fmt.Sprintf("/%dm", len(tr.Models))
		}
		txt := fmt.Sprintf(" T%d %q %dx%s", trapIdx, truncateTokensConservative(red(tr.Quote), 20), tr.Count, modInfo)
		trapCands = append(trapCands, portraitCandidate{
			id:         "trap:" + tr.ID,
			section:    "⚠ Traps",
			text:       txt,
			provenance: "sessions/",
			sourceType: "session",
			trusted:    false,
			value:      float64(tr.Count * max(1, len(tr.Models))),
			cost:       EstimateConservativeTokens(txt),
			anchors:    tr.Anchors,
		})
	}
	appendLines(submodularSelect(trapCands, min(100, budgetLeft()), 3))

	// 5. ↻ 回路 / 盲点 (budget <= 100 tokens; <= 2 mirrors + 1 blindspot line)
	var loopCands []portraitCandidate
	for i, m := range tensions.Mirrors {
		if len(loopCands) >= 2 {
			break
		}
		ea, okA := entryByID[m.EntryA]
		eb, okB := entryByID[m.EntryB]
		if hasNonOpsEntries && ((okA && IsOpsScope(ea.Scope)) || (okB && IsOpsScope(eb.Scope))) {
			continue
		}
		mTrusted := okA && okB && humanTrustTier(ea, hasCtrl) >= 1 && humanTrustTier(eb, hasCtrl) >= 1
		mProv := "told:agent"
		if !mTrusted {
			if okA && humanTrustTier(ea, hasCtrl) < 1 && ea.Provenance != "" {
				mProv = ea.Provenance
			} else if okB && humanTrustTier(eb, hasCtrl) < 1 && eb.Provenance != "" {
				mProv = eb.Provenance
			}
		} else {
			mProv = "derived"
		}
		txt := fmt.Sprintf(" R%d %s: %s(%s) / %s(%s) (0-overlap)",
			i+1, strings.Join(m.SharedSlugs, "·"),
			truncateTokensConservative(red(m.TitleA), 10), m.TimeA,
			truncateTokensConservative(red(m.TitleB), 10), m.TimeB)
		loopCands = append(loopCands, portraitCandidate{
			id:         "mirror:" + m.EntryA + ":" + m.EntryB,
			section:    "↻ Loops",
			text:       txt,
			provenance: mProv,
			sourceType: "derived",
			trusted:    mTrusted,
			value:      m.Score + 2.0,
			cost:       EstimateConservativeTokens(txt),
		})
	}
	if len(tensions.Blindspots) > 0 {
		parts := make([]string, 0, len(tensions.Blindspots))
		for _, bs := range tensions.Blindspots {
			parts = append(parts, fmt.Sprintf("%s ×%.1f", bs.Primitive, bs.Lift))
		}
		txt := " blindspots: " + strings.Join(parts, " · ")
		loopCands = append(loopCands, portraitCandidate{
			id:      "blindspot:0",
			section: "↻ Loops",
			text:    txt,
			trusted: true,
			value:   5.0,
			cost:    EstimateConservativeTokens(txt),
		})
	}
	appendLines(submodularSelect(loopCands, min(100, budgetLeft()), 3))

	// 6. ⚡ 张力 (budget <= 100 tokens; <= 3 tensions)
	var tensCands []portraitCandidate
	for i, t := range tensions.Tensions {
		tTrusted := len(t.Refs) > 0 && t.Kind != "echo-inflation"
		tProv := "derived"
		if !tTrusted {
			tProv = "told:agent"
			if t.Kind == "echo-inflation" {
				tProv = "sessions/"
			}
		}
		for _, ref := range t.Refs {
			if strings.HasPrefix(ref, "session:") {
				tTrusted = false
				tProv = "sessions/"
				break
			}
			eid := strings.TrimPrefix(ref, "entry:")
			if strings.HasPrefix(eid, "k-") {
				if e, ok := entryByID[eid]; ok {
					if humanTrustTier(e, hasCtrl) < 1 {
						tTrusted = false
						if e.Provenance != "" {
							tProv = e.Provenance
						} else {
							tProv = "told:agent"
						}
					}
				} else {
					tTrusted = false
					tProv = "told:agent"
				}
			}
		}
		txt := fmt.Sprintf(" X%d %s", i+1, truncateTokensConservative(red(t.Summary), 28))
		tensCands = append(tensCands, portraitCandidate{
			id:         "tension:" + t.ID,
			section:    "⚡ Tension",
			text:       txt,
			provenance: tProv,
			sourceType: "derived",
			trusted:    tTrusted,
			value:      t.Severity,
			cost:       EstimateConservativeTokens(txt),
		})
	}
	appendLines(submodularSelect(tensCands, min(100, budgetLeft()), 3))

	// 6b. ⚡ near-cross (v1.3.1 half-overlap collision clues `4c(1-c)`, <= 90 tokens, max 2 lines)
	if !near.DisableNearCross && os.Getenv("SULA_BIO_DISABLE_NEAR_CROSS") != "1" && (len(near.Sessions) > 0 || len(near.DetourSessions) > 0) && budgetLeft() >= 20 {
		ncCands := ComputeNearCrossCollisions(
			fold.ActiveEntries,
			laws,
			slots,
			near.Sessions,
			near.DetourSessions,
			near.PeerSlots,
			near.PresentedNearCrossCounts,
			hasCtrl,
			red,
			now,
		)
		ncBudget := min(MaxNearCrossTokens, budgetLeft())
		ncUsed := 0
		ncShown := 0
		for _, nc := range ncCands {
			if ncShown >= 2 {
				break
			}
			lineText := " near-cross" + nc.Text
			cost := EstimateConservativeTokens(lineText) + 1
			if ncUsed+cost > ncBudget {
				if ncBudget-ncUsed >= 18 {
					lineText = truncateTokensConservative(lineText, ncBudget-ncUsed-1)
					cost = EstimateConservativeTokens(lineText) + 1
				} else {
					break
				}
			}
			lines = append(lines, PortraitLine{
				Section:    "⚡ Tension",
				Text:       lineText,
				Provenance: nc.Provenance,
				SourceType: "derived",
				Trusted:    nc.Trusted,
			})
			ncUsed += cost
			used += cost
			ncShown++
		}
	}

	// 7. → Trend / ? Open (budget <= 70 tokens)
	trajLine := red(computeTopicTrajectoryLineCached(fold.ActiveEntries, getActTS, isArchived, now))
	if trajLine != "" && budgetLeft() >= EstimateConservativeTokens(trajLine) {
		lines = append(lines, PortraitLine{Section: "→ Trend", Text: trajLine, Trusted: true})
		used += EstimateConservativeTokens(trajLine) + 1
	}
	if len(tensions.AgedQuestions) > 0 {
		q := tensions.AgedQuestions[0]
		qLine := fmt.Sprintf("? %s (open %dd, %dx/30d)", truncateTokensConservative(red(q.Title), 22), q.AgeDays, q.RecentMentions)
		if budgetLeft() >= EstimateConservativeTokens(qLine) {
			lines = append(lines, PortraitLine{Section: "? Open", Text: qLine, Provenance: entryByID[q.EntryID].Provenance, Trusted: humanTrustTier(entryByID[q.EntryID], hasCtrl) >= 1})
			used += EstimateConservativeTokens(qLine) + 1
		}
	}

	// Portrait v2 intentionally never invites visiting agents to adjudicate tensions
	// (human sovereignty over verdicts); low-tax EVI prompts stay on associate/recall/record.
	hitch := ""

	pv := PortraitV2{
		Version:     PortraitCacheVersion,
		EntityID:    cfg.EntityID,
		LedgerHead:  LedgerHead(entries),
		LawsHead:    laws.Head,
		Header:      header,
		Lines:       lines,
		HostSection: hostSection,
		Hitchhike:   hitch,
	}
	if sessions != nil && sessions.TotalSessions > 0 {
		cp := *sessions
		pv.Sessions = &cp
	}
	if hookLine != "" {
		pv.Lines = append(pv.Lines, PortraitLine{Section: "☰", Text: hookLine, Trusted: true})
	}
	rendered := pv.RenderPlain()
	pv.EstimatedToks = EstimateConservativeTokens(rendered)
	// P3.2 strict overflow ceiling enforcement (750 default, 800 hard):
	// On overflow, drop THREADS lines from the bottom first (updating the mandatory residual line),
	// then Near lines from the bottom, then other non-law/non-residual lines.
	// NEVER drop residual lines (THREADS +..., NEAR +...) or § Laws content.
	ceiling := min(HardPortraitTokenCeiling, max(tokenBudget, DefaultPortraitTokenBudget))
	isResidualLine := func(ln PortraitLine) bool {
		return ln.Trusted && ((ln.Section == "THREADS" && strings.HasPrefix(ln.Text, "THREADS +")) ||
			(ln.Section == "◉ Near" && strings.HasPrefix(ln.Text, "NEAR +")))
	}
	updateThreadResidual := func() {
		if len(allThreads) == 0 {
			return
		}
		shown := 0
		resIdx := -1
		for i, ln := range pv.Lines {
			if ln.Section == "THREADS" {
				if isResidualLine(ln) {
					resIdx = i
				} else {
					shown++
				}
			}
		}
		if resIdx >= 0 {
			remSess, remUndist := 0, 0
			for i := shown; i < len(allThreads); i++ {
				remSess += allThreads[i].Sessions
				remUndist += allThreads[i].Undistilled
			}
			pv.Lines[resIdx].Text = FormatThreadResidualLine(len(allThreads)-shown, remSess, remUndist)
		}
	}
	// Lock 3 P1-5: Recompute (or insert) the mandatory NEAR +N residual line whenever
	// an overflow drop removes a ◉ Near session row.
	updateNearResidual := func() {
		allNear := near.AllMergedSessions
		if len(allNear) == 0 {
			allNear = near.Sessions
		}
		if len(allNear) == 0 {
			return
		}
		shownIDs := make(map[string]bool, 5)
		shownFallbackCount := 0
		resIdx := -1
		lastNearIdx := -1
		for i, ln := range pv.Lines {
			if ln.Section == "◉ Near" {
				lastNearIdx = i
				if isResidualLine(ln) {
					resIdx = i
				} else if !ln.Trusted {
					if ln.SessionID != "" {
						shownIDs[ln.SessionID] = true
					} else {
						shownFallbackCount++
					}
				}
			}
		}
		if len(shownIDs) == 0 && shownFallbackCount > 0 {
			for i := 0; i < shownFallbackCount && i < len(near.Sessions); i++ {
				shownIDs[near.Sessions[i].SessionID] = true
			}
		}
		moreCount := 0
		undistMore := 0
		var oldest time.Time
		for _, c := range allNear {
			if shownIDs[c.SessionID] {
				continue
			}
			moreCount++
			if !c.Distilled {
				undistMore++
			}
			if !c.LastTurnAt.IsZero() && (oldest.IsZero() || c.LastTurnAt.Before(oldest)) {
				oldest = c.LastTurnAt
			}
		}
		if moreCount <= 0 {
			return
		}
		oldestStr := "unknown"
		if !oldest.IsZero() {
			oldestStr = oldest.UTC().Format("2006-01-02")
		}
		resText := fmt.Sprintf("NEAR +%d more, undistilled=%d, oldest=%s", moreCount, undistMore, oldestStr)
		if resIdx >= 0 {
			pv.Lines[resIdx].Text = resText
			return
		}
		resLine := PortraitLine{
			Section:    "◉ Near",
			Text:       resText,
			Provenance: "observed:near",
			SourceType: "observed",
			Trusted:    true,
		}
		if lastNearIdx >= 0 {
			insertAt := lastNearIdx + 1
			pv.Lines = append(pv.Lines[:insertAt], append([]PortraitLine{resLine}, pv.Lines[insertAt:]...)...)
		} else {
			pv.Lines = append(pv.Lines, resLine)
		}
	}
	dropLastMatching := func(pred func(PortraitLine) bool) bool {
		for i := len(pv.Lines) - 1; i >= 0; i-- {
			if pred(pv.Lines[i]) {
				pv.Lines = append(pv.Lines[:i], pv.Lines[i+1:]...)
				return true
			}
		}
		return false
	}
	for pv.EstimatedToks > ceiling && len(pv.Lines) > 1 {
		// 1. Drop thread lines from the bottom (keeping residual intact & updated).
		if dropLastMatching(func(ln PortraitLine) bool { return ln.Section == "THREADS" && !isResidualLine(ln) }) {
			updateThreadResidual()
			pv.EstimatedToks = EstimateConservativeTokens(pv.RenderPlain())
			continue
		}
		// 2. Drop Near lines from the bottom (keeping residual intact & updated).
		if dropLastMatching(func(ln PortraitLine) bool { return ln.Section == "◉ Near" && !isResidualLine(ln) }) {
			updateNearResidual()
			pv.EstimatedToks = EstimateConservativeTokens(pv.RenderPlain())
			continue
		}
		// 3. Drop other non-law, non-residual lines from the bottom.
		if dropLastMatching(func(ln PortraitLine) bool { return ln.Section != "§ Laws" && !isResidualLine(ln) }) {
			pv.EstimatedToks = EstimateConservativeTokens(pv.RenderPlain())
			continue
		}
		break
	}
	return pv
}

func compactLiveOneLiner(live string) string {
	if strings.TrimSpace(live) == "" {
		return ""
	}
	var parts []string
	for line := range strings.SplitSeq(live, "\n") {
		t := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "- "))
		if t == "" || strings.HasPrefix(t, "adapter ") || strings.HasPrefix(t, "<<<") {
			continue
		}
		if strings.HasPrefix(t, "git.branch=") || strings.HasPrefix(t, "git.head=") || strings.HasPrefix(t, "os=") {
			parts = append(parts, t)
		}
		if len(parts) >= 2 {
			break
		}
	}
	return strings.Join(parts, " ")
}

// detectBulkImportBuckets identifies 10-minute recorded_at windows where imported entries
// were batch-ingested together (so their recorded_at is never mistaken for real event recency).
func detectBulkImportBuckets(entries []EntryV4) map[string]bool {
	counts := map[string]int{}
	totalImp := 0
	for _, e := range entries {
		if e.Erased || e.SourceType != "imported" || len(e.RecordedAt) < 15 {
			continue
		}
		totalImp++
		counts[e.RecordedAt[:15]]++
	}
	bulk := map[string]bool{}
	for b, n := range counts {
		if n >= 10 || (totalImp >= 10 && n >= 5 && n*5 >= totalImp*2) {
			bulk[b] = true
		}
	}
	return bulk
}

// entryActivityTimeForPortrait returns the true event/validity timestamp for Portrait v2
// recency and trajectory calculations. Undated bulk-imported entries strictly return zero
// time instead of falling back to their batch import recorded_at.
func entryActivityTimeForPortrait(e EntryV4, bulkBuckets map[string]bool) time.Time {
	if e.ValidFrom != "" {
		if t, err := parseFlexibleTime(e.ValidFrom); err == nil {
			return t
		}
	}
	if e.EventTime.Time != "" && e.EventTime.Precision != "unknown" && e.EventTime.Basis != "unknown" {
		if t, err := parseFlexibleTime(e.EventTime.Time); err == nil {
			// Guard against bulk-import scripts that stamp recorded_at verbatim into event_time without an explicit basis.
			if e.SourceType == "imported" && len(e.RecordedAt) >= 15 && bulkBuckets[e.RecordedAt[:15]] && e.EventTime.Basis == "" {
				if rt, rErr := parseFlexibleTime(e.RecordedAt); rErr == nil && math.Abs(t.Sub(rt).Seconds()) <= 60 {
					return time.Time{}
				}
			}
			return t
		}
	}
	if e.SourceType == "imported" {
		return time.Time{}
	}
	if e.RecordedAt != "" {
		if t, err := parseFlexibleTime(e.RecordedAt); err == nil {
			return t
		}
	}
	return time.Time{}
}

var (
	archivedOverviewEN = []string{
		"archived", "archive", "ended", "paused", "shelved", "deprecated",
		"retired", "sunset", "discontinued", "inactive", "overview", "summary", "recap",
	}
	archivedOverviewZH = []string{
		"已结束", "已归档", "归档", "搁置", "暂停", "废弃", "停用", "下线",
		"概览", "总览", "汇总", "历史总结", "阶段总结", "完结",
	}
)

// isArchivedOrOverviewEntry detects historical overview / ended / shelved / archived
// records that should not dominate active = State slots or trigger fake ↑ rising trends.
func isArchivedOrOverviewEntry(e EntryV4) bool {
	head := e.Title + " " + strings.Join(e.Tags, " ")
	if len(e.Body) > 0 {
		head += " " + LimitUTF8(e.Body, 200)
	}
	low := strings.ToLower(head)
	for _, w := range archivedOverviewEN {
		if hasASCIIWord(low, w) {
			return true
		}
	}
	for _, zh := range archivedOverviewZH {
		if strings.Contains(head, zh) {
			return true
		}
	}
	return false
}

func computeTopicTrajectoryLine(active []EntryV4, bulkBuckets map[string]bool, now time.Time) string {
	return computeTopicTrajectoryLineCached(
		active,
		func(e EntryV4) time.Time { return entryActivityTimeForPortrait(e, bulkBuckets) },
		isArchivedOrOverviewEntry,
		now,
	)
}

func computeTopicTrajectoryLineCached(active []EntryV4, getTS func(EntryV4) time.Time, isArch func(EntryV4) bool, now time.Time) string {
	if len(active) < 6 {
		return ""
	}
	cutoff := now.Add(-30 * 24 * time.Hour)
	recent := map[string]int{}
	older := map[string]int{}
	totalRecent, totalOlder := 0, 0
	for _, e := range active {
		if e.Erased || e.Kind == "amend" || e.Kind == "observation" || e.Topic == "" || e.Topic == "unsorted" {
			continue
		}
		ts := getTS(e)
		if !ts.IsZero() && !ts.Before(cutoff) && !isArch(e) {
			recent[e.Topic]++
			totalRecent++
		} else {
			older[e.Topic]++
			totalOlder++
		}
	}
	if totalRecent == 0 || totalOlder == 0 {
		return ""
	}
	type topicDelta struct {
		topic string
		ratio float64
	}
	allTopics := map[string]bool{}
	for t := range recent {
		allTopics[t] = true
	}
	for t := range older {
		allTopics[t] = true
	}
	var up, down []topicDelta
	for t := range allTopics {
		pRec := (float64(recent[t]) + 0.5) / (float64(totalRecent) + 1.0)
		pOld := (float64(older[t]) + 0.5) / (float64(totalOlder) + 1.0)
		lr := math.Log(pRec / pOld)
		if lr >= 0.45 && recent[t] >= 2 {
			up = append(up, topicDelta{topic: t, ratio: lr})
		} else if lr <= -0.45 && older[t] >= 2 {
			down = append(down, topicDelta{topic: t, ratio: lr})
		}
	}
	if len(up) == 0 && len(down) == 0 {
		return ""
	}
	slices.SortFunc(up, func(a, b topicDelta) int {
		if a.ratio != b.ratio {
			if a.ratio > b.ratio {
				return -1
			}
			return 1
		}
		return strings.Compare(a.topic, b.topic)
	})
	slices.SortFunc(down, func(a, b topicDelta) int {
		if a.ratio != b.ratio {
			if a.ratio < b.ratio {
				return -1
			}
			return 1
		}
		return strings.Compare(a.topic, b.topic)
	})
	var parts []string
	if len(up) > 0 {
		names := make([]string, 0, min(3, len(up)))
		for _, d := range up[:min(3, len(up))] {
			names = append(names, d.topic)
		}
		parts = append(parts, "↑ "+strings.Join(names, ", "))
	}
	if len(down) > 0 {
		names := make([]string, 0, min(2, len(down)))
		for _, d := range down[:min(2, len(down))] {
			names = append(names, d.topic)
		}
		parts = append(parts, "↓ "+strings.Join(names, ", "))
	}
	return "→ " + strings.Join(parts, "  ")
}

// RenderPlain renders PortraitV2 to compact plain text (used by CLI & token estimation).
func (p PortraitV2) RenderPlain() string {
	var b strings.Builder
	b.WriteString(p.Header)
	b.WriteByte('\n')
	curSec := ""
	for _, ln := range p.Lines {
		if ln.Section != "" && ln.Section != "☰" && ln.Section != "→ Trend" && ln.Section != "? Open" && ln.Section != curSec {
			b.WriteString(ln.Section)
			b.WriteByte('\n')
			curSec = ln.Section
		}
		b.WriteString(ln.Text)
		b.WriteByte('\n')
	}
	if p.HostSection != "" {
		b.WriteString(p.HostSection)
		b.WriteByte('\n')
	}
	return b.String()
}

// PrecomputePortraitBestEffort refreshes local/portrait.cache after writes or harvests (best-effort).
func (s *Service) PrecomputePortraitBestEffort(h *store.Home, cfg ConfigV3) {
	if h == nil || h.CachePath() == "" {
		return
	}
	InvalidatePortraitCache(h)
	_, _ = s.BuildPortraitV2(h, cfg, "", "", DefaultPortraitTokenBudget, true)
}
