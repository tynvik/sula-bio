package capture

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

// Owner-locked capture_health Dead-Man's Switch thresholds (SPEC-1.0 §7.5 & EXECUTION-PLAN-1.0 §6).
const (
	CaptureLagThreshold             = 24 * time.Hour
	UnattributedBacklogThreshold    = 72 * time.Hour
	UnattributedHalfRetentionDays   = DefaultUnattributedWarnDays // 45 days (50% of 90d cap)
	RetentionExpiryWarningThreshold = 7 * 24 * time.Hour
)

// AdapterHealthState persists non-sensitive operational telemetry for one adapter
// in $SULA_BIO_DATA/spool/health.json (written ONLY by ingest/harvest, NEVER by reads).
type AdapterHealthState struct {
	Adapter        string `json:"adapter"`
	LastCaptureAt  string `json:"last_capture_at,omitempty"`
	RetentionDays  int    `json:"retention_days,omitempty"`
	Degraded       bool   `json:"degraded,omitempty"`
	DegradedReason string `json:"degraded_reason,omitempty"`
}

// HostResidueCounts summarizes settled non-projected spool counts in health.json.
type HostResidueCounts struct {
	Unresolved int `json:"unresolved,omitempty"`
	Unowned    int `json:"unowned,omitempty"`
	Conflict   int `json:"conflict,omitempty"`
	Ownerless  int `json:"ownerless,omitempty"`
}

// HealthStateFile is the on-disk schema of $SULA_BIO_DATA/spool/health.json.
type HealthStateFile struct {
	Format                string                        `json:"format"`
	LastHarvestAt         string                        `json:"last_harvest_at,omitempty"`
	LastHarvestError      string                        `json:"last_harvest_error,omitempty"`
	LastHarvestErrorAt    string                        `json:"last_harvest_error_at,omitempty"`
	Adapters              map[string]AdapterHealthState `json:"adapters,omitempty"`
	EntityLastProjectedAt map[string]string             `json:"entity_last_projected_at,omitempty"`
	EntityNearMissCounts  map[string]int                `json:"entity_near_miss_counts,omitempty"`
	HostResidue           HostResidueCounts             `json:"host_residue,omitempty"`
	ResidueUpdatedAt      string                        `json:"residue_updated_at,omitempty"`
}

// HealthEvalOptions controls entity-scoped read-only capture_health evaluation.
type HealthEvalOptions struct {
	EntityID               string
	IsHost                 bool
	AllowLocalNearMiss     bool
	EntityLatestCapturedAt time.Time
	ScanCache              *AdapterScanCache
}

// CaptureHealthReport is the strictly read-only result of evaluating the
// SPEC-1.0 §7.5 + v1.1.4 Trigger 2' operational dead-man's switch.
type CaptureHealthReport struct {
	Healthy                  bool              `json:"healthy"`
	WarningCode              string            `json:"warning_code,omitempty"` // W_CAPTURE_HEALTH when !Healthy
	Line                     string            `json:"line,omitempty"`         // single-line warning for line 1 of bio_context / bio_describe
	Reasons                  []string          `json:"reasons,omitempty"`
	LaggingSources           []string          `json:"lagging_sources,omitempty"`
	UnattributedBacklogCount int               `json:"unattributed_backlog_count,omitempty"`
	OldestUnattributedHours  int               `json:"oldest_unattributed_hours,omitempty"`
	EntityNearMissCount      int               `json:"entity_near_miss_count,omitempty"`
	ConflictCount            int               `json:"conflict_count,omitempty"`
	HostResidue              HostResidueCounts `json:"host_residue,omitempty"`
	ExpiringSources          []string          `json:"expiring_sources,omitempty"`
	DegradedAdapters         []string          `json:"degraded_adapters,omitempty"`
	SilentWitnessClients     []string          `json:"silent_witness_clients,omitempty"`
	LastHarvestError         string            `json:"last_harvest_error,omitempty"`
	LastHarvestErrorAt       string            `json:"last_harvest_error_at,omitempty"`
}

// LoadHealthState reads $SULA_BIO_DATA/spool/health.json strictly read-only.
func LoadHealthState(sp SpoolPaths) HealthStateFile {
	hs := HealthStateFile{
		Format:                "sula-bio/capture-health@1",
		Adapters:              map[string]AdapterHealthState{},
		EntityLastProjectedAt: map[string]string{},
		EntityNearMissCounts:  map[string]int{},
	}
	raw, err := store.ReadRegular(sp.HealthFile)
	if err != nil {
		return hs
	}
	var loaded HealthStateFile
	if json.Unmarshal(raw, &loaded) == nil {
		if loaded.Adapters == nil {
			loaded.Adapters = map[string]AdapterHealthState{}
		}
		if loaded.EntityLastProjectedAt == nil {
			loaded.EntityLastProjectedAt = map[string]string{}
		}
		if loaded.EntityNearMissCounts == nil {
			loaded.EntityNearMissCounts = map[string]int{}
		}
		return loaded
	}
	return hs
}

// computeResidueFromIndex derives entity near-miss counts and host residue
// totals from spoolIndex without mutating disk.
func computeResidueFromIndex(idx *spoolIndex) (map[string]int, HostResidueCounts) {
	nearMiss := make(map[string]int)
	var res HostResidueCounts
	if idx == nil {
		return nearMiss, res
	}
	for _, ie := range idx.Entries {
		switch ie.Status {
		case SpoolStatusOwnerless:
			res.Ownerless++
		case SpoolStatusUnowned:
			res.Unowned++
		case SpoolStatusUnattributedTenantConflict:
			res.Conflict++
		case SpoolStatusUnresolved, SpoolStatusUnattributed:
			res.Unresolved++
			if ie.Status == SpoolStatusUnresolved {
				for _, ceid := range ie.CandidateEntities {
					if ceid != "" {
						nearMiss[ceid]++
					}
				}
			}
		}
	}
	return nearMiss, res
}

// RefreshHealthResidueFromIndex recomputes EntityNearMissCounts and HostResidue
// from idx and persists health.json (called ONLY from write paths).
func RefreshHealthResidueFromIndex(sp SpoolPaths, idx *spoolIndex) {
	if sp.Root == "" {
		return
	}
	if idx == nil {
		var err error
		idx, err = loadOrBuildSpoolIndex(sp, false)
		if err != nil || idx == nil {
			return
		}
	}
	nearMiss, res := computeResidueFromIndex(idx)
	hs := LoadHealthState(sp)
	hs.EntityNearMissCounts = nearMiss
	hs.HostResidue = res
	hs.ResidueUpdatedAt = time.Now().UTC().Format(time.RFC3339)
	_ = SaveHealthState(sp, hs)
}

func healthResidueIsFresh(sp SpoolPaths, hs HealthStateFile) bool {
	if hs.ResidueUpdatedAt == "" {
		return false
	}
	hst, err := os.Stat(sp.HealthFile)
	if err != nil {
		return false
	}
	// Undecided residue (unresolved near-miss, unowned, conflict) is always
	// mirrored in sp.Unattributed/. Checking sp.Unattributed instead of
	// sp.Records avoids invalidating residue freshness on every normal
	// projected turn written to spool/records/.
	if ust, uErr := os.Stat(sp.Unattributed); uErr == nil && !hst.ModTime().After(ust.ModTime().Add(time.Second)) {
		return false
	}
	return true
}

// computeResidueFromUnattributedDir scans ONLY sp.Unattributed/*.json strictly
// read-only (zero disk writes, never touches spool/records/ or spool_index.json)
// and decodes only {status, candidate_entities} without unmarshaling TurnV1.
func computeResidueFromUnattributedDir(sp SpoolPaths) (map[string]int, HostResidueCounts, bool) {
	nearMiss := make(map[string]int)
	var res HostResidueCounts
	if sp.Unattributed == "" {
		return nearMiss, res, false
	}
	dirRoot, err := store.OpenDirPinned(sp.Unattributed)
	if err != nil {
		return nearMiss, res, false
	}
	defer dirRoot.Close()
	entries, err := os.ReadDir(sp.Unattributed)
	if err != nil {
		return nearMiss, res, false
	}
	for _, de := range entries {
		name := de.Name()
		if de.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		raw, rErr := store.ReadRegularBounded(dirRoot, name, maxSpoolInboxFileBytes)
		if rErr != nil {
			continue
		}
		var meta struct {
			Status            string   `json:"status"`
			CandidateEntities []string `json:"candidate_entities"`
		}
		if json.Unmarshal(raw, &meta) != nil {
			continue
		}
		switch meta.Status {
		case SpoolStatusOwnerless:
			res.Ownerless++
		case SpoolStatusUnowned:
			res.Unowned++
		case SpoolStatusUnattributedTenantConflict:
			res.Conflict++
		case SpoolStatusUnresolved, SpoolStatusUnattributed:
			res.Unresolved++
			if meta.Status == SpoolStatusUnresolved {
				for _, ceid := range meta.CandidateEntities {
					if ceid != "" {
						nearMiss[ceid]++
					}
				}
			}
		}
	}
	return nearMiss, res, true
}

// PurgeHealthForEntity removes entityID from EntityLastProjectedAt and
// EntityNearMissCounts in health.json during cascading `sula-bio purge`.
func PurgeHealthForEntity(hostDataDir, userHome, entityID string) error {
	entityID = strings.TrimSpace(entityID)
	if entityID == "" {
		return nil
	}
	sp, err := ResolveSpoolPaths(hostDataDir, userHome)
	if err != nil || sp.HealthFile == "" {
		return nil
	}
	if _, sErr := os.Lstat(sp.HealthFile); os.IsNotExist(sErr) {
		return nil
	}
	hs := LoadHealthState(sp)
	changed := false
	if _, ok := hs.EntityLastProjectedAt[entityID]; ok {
		delete(hs.EntityLastProjectedAt, entityID)
		changed = true
	}
	if _, ok := hs.EntityNearMissCounts[entityID]; ok {
		delete(hs.EntityNearMissCounts, entityID)
		changed = true
	}
	if !changed {
		return nil
	}
	return SaveHealthState(sp, hs)
}

// SaveHealthState atomically persists $SULA_BIO_DATA/spool/health.json (called ONLY by write paths).
func SaveHealthState(sp SpoolPaths, hs HealthStateFile) error {
	if err := sp.ensureDirs(); err != nil {
		return err
	}
	hs.Format = "sula-bio/capture-health@1"
	raw, err := json.MarshalIndent(hs, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteFileAtomic(sp.HealthFile, append(raw, '\n'), 0o600)
}

// EvaluateCaptureHealth performs a strictly READ-ONLY evaluation of the
// operational dead-man's switch (Triggers 1, 2', 3, 4, 5) in host/global scope.
// Performs ZERO filesystem writes.
func EvaluateCaptureHealth(hostConfigDir, hostDataDir, userHome string, now time.Time) CaptureHealthReport {
	return EvaluateCaptureHealthWithOptions(hostConfigDir, hostDataDir, userHome, now, HealthEvalOptions{
		IsHost: true,
	})
}

// EvaluateCaptureHealthForEntity evaluates Triggers 1-5 scoped to entityID
// (local @here context) with the entity's latest read-only session capture timestamp.
func EvaluateCaptureHealthForEntity(hostConfigDir, hostDataDir, userHome string, now time.Time, entityID string, entityLatestCapturedAt time.Time) CaptureHealthReport {
	return EvaluateCaptureHealthWithOptions(hostConfigDir, hostDataDir, userHome, now, HealthEvalOptions{
		EntityID:               entityID,
		IsHost:                 entityID == "",
		AllowLocalNearMiss:     entityID != "",
		EntityLatestCapturedAt: entityLatestCapturedAt,
	})
}

// EvaluateCaptureHealthWithOptions evaluates Triggers 1, 2', 3, 4, and 5 strictly read-only.
func EvaluateCaptureHealthWithOptions(hostConfigDir, hostDataDir, userHome string, now time.Time, opts HealthEvalOptions) CaptureHealthReport {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	entityID := strings.TrimSpace(opts.EntityID)
	entityLatestCapturedAt := opts.EntityLatestCapturedAt
	rep := CaptureHealthReport{Healthy: true}
	sp, err := ResolveSpoolPaths(hostDataDir, userHome)
	if err != nil {
		return rep
	}

	hs := LoadHealthState(sp)
	var loaded LoadedAdapters
	if opts.ScanCache != nil {
		loaded = opts.ScanCache.Loaded
	} else {
		loaded, _ = LoadAdapters(hostConfigDir)
	}
	byName := make(map[string]AdapterDescriptor, len(loaded.Descriptors))
	for _, desc := range loaded.Descriptors {
		byName[desc.Name] = desc
	}

	// Record any degraded adapters (informational; does not itself alarm unless a trigger fires,
	// though surfaced in structured telemetry). Skip adapters disabled or overridden without requires.
	for name, st := range hs.Adapters {
		if desc, ok := byName[name]; ok && (desc.Disabled || len(desc.Requires) == 0) {
			continue
		}
		if st.Degraded {
			rep.DegradedAdapters = append(rep.DegradedAdapters, name)
		}
	}
	slices.Sort(rep.DegradedAdapters)

	// Trigger 1 & 3: Check configured capture sources for >24h mtime lag or <7d retention remaining.
	for _, desc := range loaded.Descriptors {
		if desc.Disabled || len(desc.Paths) == 0 {
			continue
		}
		var scannedFiles []ScannedAdapterFile
		if opts.ScanCache != nil {
			sa, ok := opts.ScanCache.ByName[desc.Name]
			if !ok || len(sa.Files) == 0 {
				continue
			}
			scannedFiles = sa.Files
		} else {
			files := DiscoverAdapterFiles(desc, userHome)
			if len(files) == 0 {
				continue
			}
			cursors := loadAdapterCursors(sp, desc.Name)
			scannedFiles = make([]ScannedAdapterFile, 0, len(files))
			for _, fp := range files {
				st, sErr := os.Stat(fp)
				if sErr != nil {
					continue
				}
				cur, hasCur := lookupAdapterCursor(cursors, fp)
				scannedFiles = append(scannedFiles, ScannedAdapterFile{
					Path:      fp,
					Size:      st.Size(),
					Mtime:     st.ModTime().UTC(),
					Cursor:    cur,
					HasCursor: hasCur,
				})
			}
		}
		aState := hs.Adapters[desc.Name]
		var lastCap time.Time
		if aState.LastCaptureAt != "" {
			lastCap, _ = time.Parse(time.RFC3339, aState.LastCaptureAt)
		}

		var newestUncapturedLag time.Duration
		var minRemainingRetention time.Duration
		hasRetentionWarning := false

		for _, sf := range scannedFiles {
			mtime := sf.Mtime
			cur, hasCur := sf.Cursor, sf.HasCursor
			capturedUpToDate := hasCur && cur.Offset >= sf.Size && cur.Size == sf.Size

			if !capturedUpToDate {
				fileRef := mtime
				if hasCur && cur.UpdatedAt != "" {
					if fCap, pErr := time.Parse(time.RFC3339, cur.UpdatedAt); pErr == nil && fCap.After(fileRef) {
						fileRef = fCap
					}
				}
				lag := now.Sub(fileRef)
				if !lastCap.IsZero() && mtime.After(lastCap) {
					if mLag := mtime.Sub(lastCap); mLag > lag {
						lag = mLag
					}
				}
				if lag > CaptureLagThreshold && lag > newestUncapturedLag {
					newestUncapturedLag = lag
				}

				retDays := desc.RetentionDays
				if retDays <= 0 && aState.RetentionDays > 0 {
					retDays = aState.RetentionDays
				}
				if retDays > 0 {
					expiresAt := mtime.Add(time.Duration(retDays) * 24 * time.Hour)
					remaining := expiresAt.Sub(now)
					if remaining < RetentionExpiryWarningThreshold {
						if !hasRetentionWarning || remaining < minRemainingRetention {
							minRemainingRetention = remaining
							hasRetentionWarning = true
						}
					}
				}
			}
		}

		if newestUncapturedLag > CaptureLagThreshold {
			hours := int(newestUncapturedLag.Hours())
			rep.LaggingSources = append(rep.LaggingSources, desc.Name)
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("source %s mtime ahead of last capture by %dh (>24h)", desc.Name, hours))
		}
		if hasRetentionWarning {
			remDays := int(minRemainingRetention.Hours() / 24)
			if remDays < 0 {
				remDays = 0
			}
			rep.ExpiringSources = append(rep.ExpiringSources, desc.Name)
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("uncaptured source %s within %dd of %dd retention expiry (<7d)", desc.Name, remDays, desc.RetentionDays))
		}
	}

	// Trigger 2' (v1.1.4): Entity-Local & Fixable Capture Health.
	//   - Project / non-host entity E: fire ONLY when called in local @here context
	//     (opts.AllowLocalNearMiss) AND E has near-miss unresolved turns (never fire on
	//     global unresolved, unowned, ownerless, or other entities' conflicts!).
	//   - @host / global scope: fire ONLY on genuine cross-tenant CONFLICT > 0 (P0 isolation).
	//     Plain UNRESOLVED{}, UNOWNED, and OWNERLESS never degrade W_CAPTURE_HEALTH.
	hasNearMissTrigger := false
	hasConflictTrigger := false
	residueFresh := healthResidueIsFresh(sp, hs)
	if entityID != "" && !opts.IsHost {
		if opts.AllowLocalNearMiss {
			nmCount := hs.EntityNearMissCounts[entityID]
			if !residueFresh {
				// Read-only fallback scanning ONLY sp.Unattributed/ (never loads
				// spool_index.json or scans spool/records/ on read paths).
				if nmMap, _, ok := computeResidueFromUnattributedDir(sp); ok {
					nmCount = nmMap[entityID]
				}
			}
			if nmCount > 0 {
				rep.EntityNearMissCount = nmCount
				rep.UnattributedBacklogCount = nmCount
				hasNearMissTrigger = true
				rep.Reasons = append(rep.Reasons, fmt.Sprintf("%d near-miss unattributed turn(s) for this entity", nmCount))
			}
		}
	} else {
		residue := hs.HostResidue
		if !residueFresh {
			if _, unattribRes, ok := computeResidueFromUnattributedDir(sp); ok {
				unattribRes.Ownerless = hs.HostResidue.Ownerless
				residue = unattribRes
			}
		}
		rep.HostResidue = residue
		rep.ConflictCount = residue.Conflict
		rep.UnattributedBacklogCount = residue.Conflict + residue.Unresolved + residue.Unowned
		if residue.Conflict > 0 {
			hasConflictTrigger = true
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("%d cross-tenant conflict turn(s) in spool", residue.Conflict))
		}
	}

	// Trigger 4 (v1.1.2 / calibrated v1.1.6): MCP Live Witness Reconciliation — detect
	// silent capture outages when active MCP clients call tools on a writable attributable
	// entity outside the 2h grace window while 0 matching turns arrive in sessions/.
	// Per-record `attributable` flag distinguishes genuine host-linked sessions (e.g.
	// /srv/ops -> @host) from non-attributable $HOME presumed->null or cross-context
	// @host reads, working consistently for both entity-scoped and bio_context (entityID=="")
	// evaluations.
	hasWitnessTrigger := false
	witnessRecs := ReadMCPWitnessRecords(sp)
	if len(witnessRecs) > 0 {
		needLegacyHostCheck := false
		for _, rec := range witnessRecs {
			if rec.Attributable == nil {
				needLegacyHostCheck = true
				break
			}
		}
		hostEntityID := ""
		hostHasExplicitTargetLink := false
		if needLegacyHostCheck {
			hostLedgerPaths := []string{}
			if userHome != "" {
				hostLedgerPaths = append(hostLedgerPaths, filepath.Join(userHome, ".sula-bio"))
			}
			if sysRoot := store.DefaultSystemRoot(); sysRoot != "" {
				hostLedgerPaths = append(hostLedgerPaths, sysRoot)
			}
			for _, hp := range hostLedgerPaths {
				if hh, hErr := store.OpenHome(hp, false, userHome); hErr == nil {
					if hcfg, cErr := bio.OpenConfig(hh); cErr == nil && (hcfg.EntityKind == "machine" || hcfg.EntityKind == "server") {
						hostEntityID = hcfg.EntityID
						hh.Close()
						break
					}
					hh.Close()
				}
			}
			if hostEntityID == "" && opts.IsHost && entityID != "" {
				hostEntityID = entityID
			}
			if hostEntityID != "" {
				if links, _, lErr := route.ReadHostLinks(hostConfigDir, userHome); lErr == nil {
					for _, lnk := range links.Links {
						if lnk.To == nil {
							continue
						}
						if *lnk.To == "@host" || *lnk.To == hostEntityID {
							hostHasExplicitTargetLink = true
							break
						}
						if lnk.Home != "" {
							for _, hp := range hostLedgerPaths {
								if store.SamePath(lnk.Home, hp) {
									hostHasExplicitTargetLink = true
									break
								}
							}
							if hostHasExplicitTargetLink {
								break
							}
						}
					}
				}
			}
		}
		graceCutoff := now.Add(-WitnessGraceWindow)
		retentionCutoff := now.Add(-WitnessRetentionDays * 24 * time.Hour)
		type witnessGroupKey struct {
			eid    string
			client string
		}
		uncovered := make(map[witnessGroupKey]map[string]int)
		for _, rec := range witnessRecs {
			if entityID != "" && rec.EntityID != entityID {
				continue
			}
			if rec.Attributable != nil && !*rec.Attributable {
				continue
			}
			// Legacy pre-v1.1.6 witness records without explicit Attributable flag:
			// skip @host records when no explicit links.json entry targets @host.
			if rec.Attributable == nil && hostEntityID != "" && rec.EntityID == hostEntityID && !hostHasExplicitTargetLink {
				continue
			}
			ts, pErr := time.Parse(time.RFC3339, rec.TS)
			if pErr != nil {
				continue
			}
			if ts.After(graceCutoff) || ts.Before(retentionCutoff) {
				continue
			}
			var latestCap time.Time
			if rawLast := hs.EntityLastProjectedAt[rec.EntityID]; rawLast != "" {
				if pt, err := time.Parse(time.RFC3339, rawLast); err == nil {
					latestCap = pt
				}
			}
			if entityID != "" && rec.EntityID == entityID && entityLatestCapturedAt.After(latestCap) {
				latestCap = entityLatestCapturedAt
			}
			if !latestCap.IsZero() && !ts.After(latestCap) {
				continue
			}
			gk := witnessGroupKey{eid: rec.EntityID, client: SanitizeWitnessClient(rec.Client)}
			if uncovered[gk] == nil {
				uncovered[gk] = make(map[string]int)
			}
			if rec.Calls > uncovered[gk][rec.MCPSID] {
				uncovered[gk][rec.MCPSID] = rec.Calls
			}
		}
		var keys []witnessGroupKey
		for k := range uncovered {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b witnessGroupKey) int {
			if a.client != b.client {
				return strings.Compare(a.client, b.client)
			}
			return strings.Compare(a.eid, b.eid)
		})
		seenClient := make(map[string]bool)
		for _, gk := range keys {
			sids := uncovered[gk]
			maxCalls := 0
			for _, c := range sids {
				if c > maxCalls {
					maxCalls = c
				}
			}
			if len(sids) >= 2 || maxCalls >= 3 {
				hasWitnessTrigger = true
				if !seenClient[gk.client] {
					seenClient[gk.client] = true
					rep.SilentWitnessClients = append(rep.SilentWitnessClients, gk.client)
				}
				rep.Reasons = append(rep.Reasons, fmt.Sprintf("active MCP client %q had %d session(s) (>2h ago) with 0 captured turns in sessions/", gk.client, len(sids)))
			}
		}
	}

	// Trigger 5 (v1.1.3): Non-silent harvest/projection error surfacing.
	if errMsg := strings.TrimSpace(hs.LastHarvestError); errMsg != "" {
		rep.LastHarvestError = errMsg
		rep.LastHarvestErrorAt = hs.LastHarvestErrorAt
		concise, _ := truncateUTF8Bytes(strings.ReplaceAll(strings.ReplaceAll(errMsg, "\r", " "), "\n", " "), 180)
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("last harvest error: %s", concise))
	}

	if len(rep.Reasons) > 0 {
		rep.Healthy = false
		rep.WarningCode = bio.WarnCaptureHealth
		var hints []string
		if hasNearMissTrigger {
			hints = append(hints, "`sula-bio spool triage --entity @here`")
		}
		if hasConflictTrigger {
			hints = append(hints, "`sula-bio spool triage`")
		}
		if hasWitnessTrigger {
			hints = append(hints, "`sula-bio harvest --discover`")
		}
		if len(hints) == 0 || len(rep.LaggingSources) > 0 || len(rep.ExpiringSources) > 0 || rep.LastHarvestError != "" {
			hints = append(hints, "`sula-bio harvest`")
		}
		rep.Line = fmt.Sprintf("⚠ %s: capture_health degraded — %s; run %s", bio.WarnCaptureHealth, strings.Join(rep.Reasons, "; "), strings.Join(hints, " or "))
	}
	return rep
}
