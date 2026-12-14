package capture

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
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

// HealthStateFile is the on-disk schema of $SULA_BIO_DATA/spool/health.json.
type HealthStateFile struct {
	Format                string                        `json:"format"`
	LastHarvestAt         string                        `json:"last_harvest_at,omitempty"`
	LastHarvestError      string                        `json:"last_harvest_error,omitempty"`
	LastHarvestErrorAt    string                        `json:"last_harvest_error_at,omitempty"`
	Adapters              map[string]AdapterHealthState `json:"adapters,omitempty"`
	EntityLastProjectedAt map[string]string             `json:"entity_last_projected_at,omitempty"`
}

// CaptureHealthReport is the strictly read-only result of evaluating the
// SPEC-1.0 §7.5 operational dead-man's switch.
type CaptureHealthReport struct {
	Healthy                  bool     `json:"healthy"`
	WarningCode              string   `json:"warning_code,omitempty"` // W_CAPTURE_HEALTH when !Healthy
	Line                     string   `json:"line,omitempty"`         // single-line warning for line 1 of bio_context / bio_describe
	Reasons                  []string `json:"reasons,omitempty"`
	LaggingSources           []string `json:"lagging_sources,omitempty"`
	UnattributedBacklogCount int      `json:"unattributed_backlog_count,omitempty"`
	OldestUnattributedHours  int      `json:"oldest_unattributed_hours,omitempty"`
	ExpiringSources          []string `json:"expiring_sources,omitempty"`
	DegradedAdapters         []string `json:"degraded_adapters,omitempty"`
	SilentWitnessClients     []string `json:"silent_witness_clients,omitempty"`
	LastHarvestError         string   `json:"last_harvest_error,omitempty"`
	LastHarvestErrorAt       string   `json:"last_harvest_error_at,omitempty"`
}

// LoadHealthState reads $SULA_BIO_DATA/spool/health.json strictly read-only.
func LoadHealthState(sp SpoolPaths) HealthStateFile {
	hs := HealthStateFile{
		Format:                "sula-bio/capture-health@1",
		Adapters:              map[string]AdapterHealthState{},
		EntityLastProjectedAt: map[string]string{},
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
		return loaded
	}
	return hs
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
// operational dead-man's switch (SPEC-1.0 §7.5 + v1.1.2 Trigger 4). It performs ZERO filesystem writes.
//
// Triggers W_CAPTURE_HEALTH whenever ANY of the following holds:
//  1. Any configured capture source has a source file mtime newer than its last
//     successful capture by > 24 hours.
//  2. Unattributed spool backlog age exceeds 72 hours (or exceeds 45 days / 50%
//     of the 90-day retention cap).
//  3. Any uncaptured source is within 7 days of its declared retention_days expiry.
//  4. MCP Live Witness Reconciliation: active MCP client had >=2 distinct sessions or
//     >=1 session with >=3 calls outside the 2h grace window with 0 captured turns in sessions/.
func EvaluateCaptureHealth(hostConfigDir, hostDataDir, userHome string, now time.Time) CaptureHealthReport {
	return EvaluateCaptureHealthForEntity(hostConfigDir, hostDataDir, userHome, now, "", time.Time{})
}

// EvaluateCaptureHealthForEntity evaluates Triggers 1-4, optionally scoped to entityID
// with the entity's latest read-only session capture timestamp.
func EvaluateCaptureHealthForEntity(hostConfigDir, hostDataDir, userHome string, now time.Time, entityID string, entityLatestCapturedAt time.Time) CaptureHealthReport {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rep := CaptureHealthReport{Healthy: true}
	sp, err := ResolveSpoolPaths(hostDataDir, userHome)
	if err != nil {
		return rep
	}

	hs := LoadHealthState(sp)
	loaded, _ := LoadAdapters(hostConfigDir)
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
		files := DiscoverAdapterFiles(desc, userHome)
		if len(files) == 0 {
			continue
		}
		aState := hs.Adapters[desc.Name]
		var lastCap time.Time
		if aState.LastCaptureAt != "" {
			lastCap, _ = time.Parse(time.RFC3339, aState.LastCaptureAt)
		}
		cursors := loadAdapterCursors(sp, desc.Name)

		var newestUncapturedLag time.Duration
		var minRemainingRetention time.Duration
		hasRetentionWarning := false

		for _, fp := range files {
			st, sErr := os.Stat(fp)
			if sErr != nil {
				continue
			}
			mtime := st.ModTime().UTC()
			cur, hasCur := lookupAdapterCursor(cursors, fp)
			capturedUpToDate := hasCur && cur.Offset >= st.Size() && cur.Size == st.Size()

			// Condition 1: uncaptured transcript lag measured against wall-clock `now`
			// (as well as mtime ahead of lastCap) so dead timers or unrelated hooks on
			// other files never mask stale uncaptured transcripts.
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

				// Condition 3: uncaptured source within 7 days of declared retention_days expiry.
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

	// Trigger 2: Check unattributed spool backlog age (>72h or >45d half-retention)
	// via disposable spool_index.json strictly read-only (zero writes, O(1) warm read).
	var oldestUnattrib time.Duration
	unattribCount := 0
	if idx, iErr := loadOrBuildSpoolIndex(sp, false); iErr == nil && idx != nil {
		for _, ie := range idx.Entries {
			if ie.Status != SpoolStatusUnattributed && ie.Status != SpoolStatusUnattributedTenantConflict && ie.Status != SpoolStatusPending {
				continue
			}
			unattribCount++
			ts, err := time.Parse(time.RFC3339, ie.SpooledAt)
			if err != nil {
				continue
			}
			age := now.Sub(ts)
			if age > oldestUnattrib {
				oldestUnattrib = age
			}
		}
	}
	if unattribCount > 0 {
		rep.UnattributedBacklogCount = unattribCount
		rep.OldestUnattributedHours = int(oldestUnattrib.Hours())
		halfCap := time.Duration(UnattributedHalfRetentionDays) * 24 * time.Hour
		if oldestUnattrib >= halfCap {
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("%d unattributed spool turn(s) aged %dd (>=45d half-retention)", unattribCount, int(oldestUnattrib.Hours()/24)))
		} else if oldestUnattrib > UnattributedBacklogThreshold {
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("%d unattributed spool turn(s) aged %dh (>72h)", unattribCount, int(oldestUnattrib.Hours())))
		}
	}

	// Trigger 4 (v1.1.2): MCP Live Witness Reconciliation — detect silent capture outages
	// when active MCP clients call tools on a writable entity outside the 2h grace window
	// while 0 matching turns arrive in sessions/.
	hasWitnessTrigger := false
	witnessRecs := ReadMCPWitnessRecords(sp)
	if len(witnessRecs) > 0 {
		graceCutoff := now.Add(-WitnessGraceWindow)
		retentionCutoff := now.Add(-WitnessRetentionDays * 24 * time.Hour)
		type witnessGroupKey struct {
			eid    string
			client string
		}
		// group -> mcp_sid -> maxCalls
		uncovered := make(map[witnessGroupKey]map[string]int)
		for _, rec := range witnessRecs {
			if entityID != "" && rec.EntityID != entityID {
				continue
			}
			ts, pErr := time.Parse(time.RFC3339, rec.TS)
			if pErr != nil {
				continue
			}
			// Ignore future / in-grace-window records and expired >7d records.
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

	// Trigger 5 (v1.1.3): Non-silent harvest/projection error surfacing — ensure background
	// harvest failures or poison-pill projection errors immediately surface in W_CAPTURE_HEALTH.
	if errMsg := strings.TrimSpace(hs.LastHarvestError); errMsg != "" {
		rep.LastHarvestError = errMsg
		rep.LastHarvestErrorAt = hs.LastHarvestErrorAt
		concise, _ := truncateUTF8Bytes(strings.ReplaceAll(strings.ReplaceAll(errMsg, "\r", " "), "\n", " "), 180)
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("last harvest error: %s", concise))
	}

	if len(rep.Reasons) > 0 {
		rep.Healthy = false
		rep.WarningCode = bio.WarnCaptureHealth
		if hasWitnessTrigger {
			rep.Line = fmt.Sprintf("⚠ %s: capture_health degraded — %s; run `sula-bio harvest --discover` or `sula-bio harvest`", bio.WarnCaptureHealth, strings.Join(rep.Reasons, "; "))
		} else {
			rep.Line = fmt.Sprintf("⚠ %s: capture_health degraded — %s; run `sula-bio harvest`", bio.WarnCaptureHealth, strings.Join(rep.Reasons, "; "))
		}
	}
	return rep
}
