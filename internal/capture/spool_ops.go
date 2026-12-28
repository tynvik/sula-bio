package capture

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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

// SpoolBucketStats holds count and byte size for one spool lifecycle class.
type SpoolBucketStats struct {
	Count int   `json:"count"`
	Bytes int64 `json:"bytes"`
}

// WitnessStats summarizes host witness index & log state.
type WitnessStats struct {
	Intervals     int   `json:"intervals"`
	KnownGitDirs  int   `json:"known_git_dirs"`
	RetainedCalls int   `json:"retained_calls"`
	LogBytes      int64 `json:"log_bytes"`
}

// SpoolStatusReport is returned by `sula-bio spool status`.
type SpoolStatusReport struct {
	SpoolRoot   string           `json:"spool_root"`
	TotalCount  int              `json:"total_count"`
	TotalBytes  int64            `json:"total_bytes"`
	Pending     SpoolBucketStats `json:"pending"`
	Projected   SpoolBucketStats `json:"projected"`
	Ownerless   SpoolBucketStats `json:"ownerless"`
	Unowned     SpoolBucketStats `json:"unowned"`
	Unresolved  SpoolBucketStats `json:"unresolved"`
	Conflict    SpoolBucketStats `json:"conflict"`
	Witness     WitnessStats     `json:"witness"`
	Epoch       string           `json:"epoch,omitempty"`
}

// ComputeSpoolStatus computes counts & byte sizes across spool classes and witness stats strictly read-only.
func ComputeSpoolStatus(sp SpoolPaths, now time.Time) (SpoolStatusReport, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rep := SpoolStatusReport{SpoolRoot: sp.Root}
	idx, err := loadOrBuildSpoolIndex(sp, false)
	if err != nil {
		return rep, err
	}
	if idx != nil {
		rep.Epoch = idx.LastEpoch
		for ref, ie := range idx.Entries {
			sz := ie.SizeBytes
			if sz <= 0 {
				if st, sErr := os.Stat(filepath.Join(sp.Records, ref+".json")); sErr == nil {
					sz = st.Size()
				}
			}
			rep.TotalCount++
			rep.TotalBytes += sz
			switch ie.Status {
			case SpoolStatusPending:
				rep.Pending.Count++
				rep.Pending.Bytes += sz
			case SpoolStatusProjected:
				rep.Projected.Count++
				rep.Projected.Bytes += sz
			case SpoolStatusOwnerless:
				rep.Ownerless.Count++
				rep.Ownerless.Bytes += sz
			case SpoolStatusUnowned:
				rep.Unowned.Count++
				rep.Unowned.Bytes += sz
			case SpoolStatusUnattributedTenantConflict:
				rep.Conflict.Count++
				rep.Conflict.Bytes += sz
			default:
				rep.Unresolved.Count++
				rep.Unresolved.Bytes += sz
			}
		}
	}
	wIdx := LoadWitnessIndexReadOnly(sp, now)
	if wIdx != nil {
		rep.Witness.Intervals = len(wIdx.Intervals)
		rep.Witness.KnownGitDirs = len(wIdx.KnownGitDirs)
		rep.Witness.RetainedCalls = len(wIdx.RetainedCalls)
	}
	if sp.WitnessFile != "" {
		if st, sErr := os.Stat(sp.WitnessFile); sErr == nil {
			rep.Witness.LogBytes = st.Size()
		}
	}
	return rep, nil
}

// TriageCandidate describes a visible candidate entity on a triage cluster.
type TriageCandidate struct {
	EntityID    string `json:"entity_id"`
	DisplayName string `json:"display_name,omitempty"`
}

// TriageCluster groups undecided spool records sharing a canonical CWD or git hash.
type TriageCluster struct {
	ClusterID      string            `json:"cluster_id"`
	Status         string            `json:"status"` // conflict | unresolved | unowned
	TurnCount      int               `json:"turn_count"`
	SessionCount   int               `json:"session_count"`
	OldestAt       string            `json:"oldest_at,omitempty"`
	NewestAt       string            `json:"newest_at,omitempty"`
	CWDDisplay     string            `json:"cwd_display,omitempty"`
	UnownedGitHash string            `json:"unowned_git_hash,omitempty"`
	Candidates     []TriageCandidate `json:"candidates,omitempty"`
	SpoolRefs      []string          `json:"spool_refs,omitempty"`
	Commands       []string          `json:"commands,omitempty"`
}

// TriageReport is returned by `sula-bio spool triage`.
type TriageReport struct {
	FilterEntityID string          `json:"filter_entity_id,omitempty"`
	TotalTurns     int             `json:"total_turns"`
	Clusters       []TriageCluster `json:"clusters"`
}

func clusterKeyAndDisplay(ie spoolIndexEntry) (key string, statusClass string, cwdDisplay string) {
	switch ie.Status {
	case SpoolStatusUnattributedTenantConflict:
		statusClass = "conflict"
	case SpoolStatusUnowned:
		statusClass = "unowned"
	default:
		statusClass = "unresolved"
	}
	cwd := strings.TrimSpace(ie.CWD)
	if cwd != "" {
		canon := filepath.Clean(store.CanonicalPath(cwd))
		cwdDisplay = canon
		if statusClass == "unowned" && ie.UnownedGitHash != "" {
			key = "unowned|" + ie.UnownedGitHash + "|" + canon
		} else {
			key = statusClass + "|cwd|" + canon
		}
		return key, statusClass, cwdDisplay
	}
	if ie.UnownedGitHash != "" {
		return "unowned|git|" + ie.UnownedGitHash, statusClass, ""
	}
	if len(ie.CandidateEntities) > 0 {
		sorted := slices.Clone(ie.CandidateEntities)
		slices.Sort(sorted)
		return statusClass + "|cand|" + strings.Join(sorted, ","), statusClass, ""
	}
	return statusClass + "|no-cwd", statusClass, ""
}

func clusterIDFromKey(key string) string {
	sum := sha256.Sum256([]byte("sula-bio:cluster@1:" + key))
	return "cl-" + hex.EncodeToString(sum[:6])
}

func canExposeEntityInTriage(ent CandidateEntity, filterEntityID, callerWorkspace string) bool {
	if !ent.Hidden {
		return true
	}
	if filterEntityID != "" && ent.EntityID == filterEntityID {
		return true
	}
	if callerWorkspace != "" && ent.EntityRoot != "" && store.IsSameOrDescendant(ent.EntityRoot, callerWorkspace) {
		return true
	}
	return false
}

// BuildSpoolTriage builds deterministic triage clusters for undecided spool records,
// strictly enforcing visibility@1 so hidden entities never leak into global triage.
func BuildSpoolTriage(sp SpoolPaths, cat *EntityCatalog, filterEntityID, callerWorkspace string, now time.Time) (TriageReport, error) {
	rep := TriageReport{
		FilterEntityID: strings.TrimSpace(filterEntityID),
		Clusters:       []TriageCluster{},
	}
	idx, err := loadOrBuildSpoolIndex(sp, false)
	if err != nil || idx == nil {
		return rep, err
	}

	type acc struct {
		cluster  TriageCluster
		sessions map[string]bool
		candIDs  map[string]bool
	}
	byID := make(map[string]*acc)

	for ref, ie := range idx.Entries {
		if !isUndecidedSpoolStatus(ie.Status) {
			continue
		}
		if rep.FilterEntityID != "" && !slices.Contains(ie.CandidateEntities, rep.FilterEntityID) {
			continue
		}
		key, statusClass, cwdDisp := clusterKeyAndDisplay(ie)
		cid := clusterIDFromKey(key)
		a := byID[cid]
		if a == nil {
			a = &acc{
				cluster: TriageCluster{
					ClusterID:      cid,
					Status:         statusClass,
					CWDDisplay:     cwdDisp,
					UnownedGitHash: ie.UnownedGitHash,
				},
				sessions: make(map[string]bool),
				candIDs:  make(map[string]bool),
			}
			byID[cid] = a
		}
		a.cluster.TurnCount++
		a.cluster.SpoolRefs = append(a.cluster.SpoolRefs, ref)
		sessKey := ie.Client + "\x00" + ie.ConversationID
		if sessKey == "\x00" {
			sessKey = ref
		}
		a.sessions[sessKey] = true
		if ie.SpooledAt != "" {
			if a.cluster.OldestAt == "" || ie.SpooledAt < a.cluster.OldestAt {
				a.cluster.OldestAt = ie.SpooledAt
			}
			if a.cluster.NewestAt == "" || ie.SpooledAt > a.cluster.NewestAt {
				a.cluster.NewestAt = ie.SpooledAt
			}
		}
		for _, ceid := range ie.CandidateEntities {
			if ceid == "" {
				continue
			}
			// Fail-closed visibility@1 gate: only expose candidate entities that are
			// explicitly targeted by --entity OR present and visible in cat.ByID.
			if rep.FilterEntityID != "" && ceid == rep.FilterEntityID {
				a.candIDs[ceid] = true
				continue
			}
			if cat == nil {
				continue
			}
			ent, ok := cat.ByID[ceid]
			if !ok || !canExposeEntityInTriage(ent, rep.FilterEntityID, callerWorkspace) {
				continue
			}
			a.candIDs[ceid] = true
		}
		rep.TotalTurns++
	}

	clusters := make([]TriageCluster, 0, len(byID))
	for _, a := range byID {
		a.cluster.SessionCount = len(a.sessions)
		slices.Sort(a.cluster.SpoolRefs)
		var cands []TriageCandidate
		for eid := range a.candIDs {
			name := ""
			if cat != nil {
				if ent, ok := cat.ByID[eid]; ok {
					name = ent.DisplayName
				}
			}
			cands = append(cands, TriageCandidate{EntityID: eid, DisplayName: name})
		}
		slices.SortFunc(cands, func(x, y TriageCandidate) int {
			return strings.Compare(x.EntityID, y.EntityID)
		})
		a.cluster.Candidates = cands

		targetPlaceholder := "<entity>"
		if len(cands) == 1 {
			targetPlaceholder = cands[0].EntityID
		} else if rep.FilterEntityID != "" {
			targetPlaceholder = rep.FilterEntityID
		}
		var cmds []string
		if a.cluster.CWDDisplay != "" {
			quoted := shellSingleQuote(a.cluster.CWDDisplay)
			if a.cluster.Status == "unowned" {
				cmds = append(cmds, fmt.Sprintf("cd %s && sula-bio --here init", quoted))
			}
			cmds = append(cmds, fmt.Sprintf("sula-bio link %s %s --host --yes", quoted, targetPlaceholder))
		}
		cmds = append(cmds, fmt.Sprintf("sula-bio spool assign %s %s --yes", a.cluster.ClusterID, targetPlaceholder))
		cmds = append(cmds, fmt.Sprintf("sula-bio spool dismiss %s", a.cluster.ClusterID))
		a.cluster.Commands = cmds

		clusters = append(clusters, a.cluster)
	}
	slices.SortFunc(clusters, func(x, y TriageCluster) int {
		if x.TurnCount != y.TurnCount {
			if x.TurnCount > y.TurnCount {
				return -1
			}
			return 1
		}
		return strings.Compare(x.ClusterID, y.ClusterID)
	})
	rep.Clusters = clusters
	return rep, nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func resolveSpoolRefsBySelectors(sp SpoolPaths, cat *EntityCatalog, selectors []string) ([]string, error) {
	idx, err := loadOrBuildSpoolIndex(sp, false)
	if err != nil {
		return nil, err
	}
	if idx == nil || len(idx.Entries) == 0 {
		return nil, nil
	}
	triage, err := BuildSpoolTriage(sp, cat, "", "", time.Now().UTC())
	if err != nil {
		return nil, err
	}
	byCluster := make(map[string][]string, len(triage.Clusters))
	for _, cl := range triage.Clusters {
		byCluster[cl.ClusterID] = cl.SpoolRefs
	}
	seen := make(map[string]bool)
	var refs []string
	addRef := func(r string) {
		if r != "" && !seen[r] {
			seen[r] = true
			refs = append(refs, r)
		}
	}
	for _, rawSel := range selectors {
		sel := strings.TrimSpace(rawSel)
		if sel == "" {
			continue
		}
		if clRefs, ok := byCluster[sel]; ok {
			for _, r := range clRefs {
				addRef(r)
			}
			continue
		}
		if _, ok := idx.Entries[sel]; ok {
			addRef(sel)
			continue
		}
		if len(sel) >= 8 {
			var matches []string
			for ref := range idx.Entries {
				if strings.HasPrefix(ref, sel) {
					matches = append(matches, ref)
				}
			}
			if len(matches) == 1 {
				addRef(matches[0])
				continue
			}
			if len(matches) > 1 {
				return nil, &bio.Error{Code: bio.ErrInvalidRequest, Message: fmt.Sprintf("ambiguous spool_ref prefix %q matches %d records", sel, len(matches))}
			}
		}
		return nil, &bio.Error{Code: bio.ErrEntityNotFound, Message: fmt.Sprintf("spool cluster or ref %q not found", sel)}
	}
	slices.Sort(refs)
	return refs, nil
}

// SpoolAssignResult summarizes `sula-bio spool assign`.
type SpoolAssignResult struct {
	Selector      string   `json:"selector"`
	TargetEntity  string   `json:"target_entity"`
	DryRun        bool     `json:"dry_run"`
	MatchedTurns  int      `json:"matched_turns"`
	Projected     int      `json:"projected"`
	Replayed      int      `json:"replayed"`
	Sessions      []string `json:"sessions,omitempty"`
}

// AssignSpoolTarget explicitly projects undecided spool records matching selector
// (cluster ID or spool_ref) into one writable target entity (never multi-projecting
// across conflicting tenants).
func AssignSpoolTarget(ctx context.Context, svc *bio.Service, sp SpoolPaths, cat *EntityCatalog, selector string, target CandidateEntity, now time.Time, dryRun bool) (SpoolAssignResult, error) {
	if svc == nil {
		svc = &bio.Service{}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !target.Writable {
		return SpoolAssignResult{}, &bio.Error{Code: bio.ErrFormatReadOnly, Message: fmt.Sprintf("target entity %s is not writable", target.EntityID)}
	}
	refs, err := resolveSpoolRefsBySelectors(sp, cat, []string{selector})
	if err != nil {
		return SpoolAssignResult{}, err
	}
	res := SpoolAssignResult{
		Selector:     selector,
		TargetEntity: target.EntityID,
		DryRun:       dryRun,
	}
	if len(refs) == 0 {
		return res, nil
	}
	recs, err := loadSpoolRecordsByRefs(sp, refs)
	if err != nil {
		return res, err
	}
	idx, err := loadOrBuildSpoolIndex(sp, false)
	if err != nil {
		return res, err
	}
	sessionSet := make(map[string]bool)
	projCtx := bio.WithDeferredIndexRefresh(ctx)
	projectedAny := false

	for _, rec := range recs {
		if rec.Status == SpoolStatusProjected {
			continue
		}
		res.MatchedTurns++
		sid := DeriveSessionID(rec.Turn.Client, rec.Turn.ConversationID)
		sessionSet[sid] = true
		if dryRun {
			continue
		}
		ev := map[string]any{
			"rule":            AttribRuleVersion,
			"matched_signals": []any{"human_assign"},
			"score":           int64(100),
		}
		if rec.Turn.CWD != "" {
			ev["cwd"] = rec.Turn.CWD
		}
		receipt, pErr := projectTurnToEntity(projCtx, svc, target, rec.Turn, rec.SpoolRef, sid, ev, cat.opts)
		if pErr != nil {
			var be *bio.Error
			if errors.As(pErr, &be) && be.Code == bio.ErrErased {
				// P3-06: Skip previously erased turn, remove its residual spool record, and continue.
				_ = os.Remove(filepath.Join(sp.Records, rec.SpoolRef+".json"))
				_ = os.Remove(filepath.Join(sp.Unattributed, rec.SpoolRef+".json"))
				removeHostUnattributedInbox(cat, rec.SpoolRef)
				idx.deleteRef(rec.SpoolRef)
				projectedAny = true
				continue
			}
			if errors.As(pErr, &be) && be.Code == bio.ErrIdempotencyConflict {
				res.Replayed++
			} else {
				if projectedAny {
					_ = saveSpoolIndex(sp, idx)
				}
				return res, pErr
			}
		} else if receipt.Replayed {
			res.Replayed++
		} else {
			res.Projected++
		}
		if rec.ProjectedEntities == nil {
			rec.ProjectedEntities = map[string]string{}
		}
		tid := receipt.TurnID
		if tid == "" {
			tid = "replayed"
		}
		rec.ProjectedEntities[target.EntityID] = tid
		rec.Status = SpoolStatusProjected
		rec.ProjectedAt = now.UTC().Format(time.RFC3339)
		rec.AssignedBy = "manual"
		rec.ManualEntityID = target.EntityID
		rec.ConflictCode = ""
		rec.ConflictTenants = nil
		rec.CandidateEntities = nil
		rec.UnownedGitHash = ""
		rec.DismissedAt = ""
		if err := saveSpoolRecordLocked(sp, rec); err != nil {
			return res, err
		}
		removeHostUnattributedInbox(cat, rec.SpoolRef)
		idx.putRecord(rec)
		projectedAny = true
	}

	if !dryRun && projectedAny {
		if h, oErr := store.OpenHomeWithOptions(target.LedgerPath, store.OpenHomeOptions{
			ForWrite:      true,
			UserHome:      cat.opts.UserHome,
			HostConfigDir: cat.opts.HostConfigDir,
			HostDataDir:   cat.opts.HostDataDir,
		}); oErr == nil {
			if cfg, cErr := bio.OpenConfig(h); cErr == nil && cfg.EntityID == target.EntityID {
				_ = svc.CompactOrRefreshIndex(ctx, h, cfg)
				ents, _ := bio.LoadEntriesCataloged(h, cfg, true)
				lws, _ := bio.ReadLawsTolerant(h, cfg)
				_, _, _ = svc.UpdateOreIncrementalFromDisk(h, cfg, ents, lws, true, 0)
				svc.PrecomputePortraitBestEffort(h, cfg)
			}
			h.Close()
		}
		_ = saveSpoolIndex(sp, idx)
		hs := LoadHealthState(sp)
		if hs.EntityLastProjectedAt == nil {
			hs.EntityLastProjectedAt = map[string]string{}
		}
		hs.EntityLastProjectedAt[target.EntityID] = now.UTC().Format(time.RFC3339)
		nearMiss, residue := computeResidueFromIndex(idx)
		hs.EntityNearMissCounts = nearMiss
		hs.HostResidue = residue
		hs.ResidueUpdatedAt = now.UTC().Format(time.RFC3339)
		_ = SaveHealthState(sp, hs)
	}
	for s := range sessionSet {
		res.Sessions = append(res.Sessions, s)
	}
	slices.Sort(res.Sessions)
	return res, nil
}

// SpoolDismissResult summarizes `sula-bio spool dismiss`.
type SpoolDismissResult struct {
	Selectors []string `json:"selectors"`
	Dismissed int      `json:"dismissed"`
}

// DismissSpoolTargets marks matching undecided spool records as ownerless (7d retention)
// and immediately refreshes spool_index.json and health.json (clearing Trigger 2').
func DismissSpoolTargets(sp SpoolPaths, cat *EntityCatalog, selectors []string, now time.Time) (SpoolDismissResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	refs, err := resolveSpoolRefsBySelectors(sp, cat, selectors)
	if err != nil {
		return SpoolDismissResult{}, err
	}
	res := SpoolDismissResult{Selectors: selectors}
	if len(refs) == 0 {
		return res, nil
	}
	recs, err := loadSpoolRecordsByRefs(sp, refs)
	if err != nil {
		return res, err
	}
	idx, err := loadOrBuildSpoolIndex(sp, false)
	if err != nil {
		return res, err
	}
	nowStr := now.UTC().Format(time.RFC3339)
	for _, rec := range recs {
		if rec.Status == SpoolStatusProjected {
			continue
		}
		rec.Status = SpoolStatusOwnerless
		rec.DismissedAt = nowStr
		rec.ConflictCode = ""
		rec.ConflictTenants = nil
		rec.CandidateEntities = nil
		rec.UnownedGitHash = ""
		adoptedProj, err := saveSpoolDismissRecordLocked(sp, &rec)
		if err != nil {
			return res, err
		}
		removeHostUnattributedInbox(cat, rec.SpoolRef)
		idx.putRecord(rec)
		if !adoptedProj {
			res.Dismissed++
		}
	}
	if res.Dismissed > 0 {
		_ = saveSpoolIndex(sp, idx)
		RefreshHealthResidueFromIndex(sp, idx)
	}
	return res, nil
}

// PreviewLinkRetroactive counts how many non-projected spool turns & sessions
// would newly project into targetEID (or any entity if targetEID == "") under
// cat (which should already include the proposed HostLink or in-tree link in memory).
func PreviewLinkRetroactive(sp SpoolPaths, cat *EntityCatalog, targetEID string, now time.Time) (turns int, sessions int, err error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	idx, err := loadOrBuildSpoolIndex(sp, false)
	if err != nil || idx == nil {
		return 0, 0, err
	}
	var refs []string
	for ref, ie := range idx.Entries {
		if ie.Status != SpoolStatusProjected {
			refs = append(refs, ref)
		}
	}
	if len(refs) == 0 {
		return 0, 0, nil
	}
	recs, err := loadSpoolRecordsByRefs(sp, refs)
	if err != nil {
		return 0, 0, err
	}
	sessSet := make(map[string]bool)
	for _, rec := range recs {
		if rec.Status == SpoolStatusProjected {
			continue
		}
		spooledAt, _ := time.Parse(time.RFC3339, rec.SpooledAt)
		dec := cat.ScoreTurnWithContext(rec.Turn, rec.PathProof, spooledAt, now)
		if dec.TenantConflict || len(dec.Matched) == 0 {
			continue
		}
		matchedTarget := targetEID == ""
		for _, m := range dec.Matched {
			if m.Entity.EntityID == targetEID {
				matchedTarget = true
				break
			}
		}
		if !matchedTarget {
			continue
		}
		turns++
		sessSet[DeriveSessionID(rec.Turn.Client, rec.Turn.ConversationID)] = true
	}
	return turns, len(sessSet), nil
}

// PurgeSpoolAndStateForEntity executes the full v1.1.4 `sula-bio purge` cascade
// across links.json, witness.jsonl / witness.*.jsonl / witness.idx.json,
// undecided spool records, health.json, and spool epoch.
func PurgeSpoolAndStateForEntity(hostConfigDir, hostDataDir, userHome, entityID, ledgerHome, gitCommonDir string) error {
	entityID = strings.TrimSpace(entityID)
	if entityID == "" {
		return nil
	}
	// 1. Scrub $SULA_BIO_CONFIG/links.json.
	if _, err := route.PurgeHostLinksForEntity(hostConfigDir, userHome, entityID, ledgerHome); err != nil {
		return err
	}
	// 2. Scrub witness.jsonl, rotated witness.*.jsonl, and witness.idx.json.
	if err := PurgeWitnessForEntityAndGitDir(hostDataDir, userHome, entityID, gitCommonDir); err != nil {
		return err
	}
	// 3. Scrub undecided spool records referencing entityID.
	sp, err := ResolveSpoolPaths(hostDataDir, userHome)
	if err != nil || sp.Root == "" {
		return nil
	}
	idx, iErr := loadOrBuildSpoolIndex(sp, false)
	if iErr == nil && idx != nil && len(idx.Entries) > 0 {
		var affectedRefs []string
		for ref, ie := range idx.Entries {
			if slices.Contains(ie.CandidateEntities, entityID) || ie.Status == SpoolStatusUnattributedTenantConflict {
				affectedRefs = append(affectedRefs, ref)
			}
		}
		if len(affectedRefs) > 0 {
			recs, _ := loadSpoolRecordsByRefs(sp, affectedRefs)
			nowStr := time.Now().UTC().Format(time.RFC3339)
			idxChanged := false
			for _, rec := range recs {
				changed := false
				if len(rec.CandidateEntities) > 0 && slices.Contains(rec.CandidateEntities, entityID) {
					origLen := len(rec.CandidateEntities)
					kept := make([]string, 0, origLen)
					for _, ceid := range rec.CandidateEntities {
						if ceid != entityID {
							kept = append(kept, ceid)
						}
					}
					rec.CandidateEntities = kept
					if origLen == 1 && len(kept) == 0 && (rec.Status == SpoolStatusUnresolved || rec.Status == SpoolStatusUnattributedTenantConflict) {
						rec.Status = SpoolStatusOwnerless
						rec.DismissedAt = nowStr
						rec.ConflictCode = ""
						rec.ConflictTenants = nil
					}
					changed = true
				}
				if _, hasProj := rec.ProjectedEntities[entityID]; hasProj {
					delete(rec.ProjectedEntities, entityID)
					changed = true
				}
				if changed {
					_ = saveSpoolRecordLocked(sp, rec)
					idx.putRecord(rec)
					idxChanged = true
				}
			}
			if idxChanged {
				idx.LastEpoch = ""
				_ = saveSpoolIndex(sp, idx)
			}
		}
		// 4. Scrub health.json & refresh derived residue counts.
		_ = PurgeHealthForEntity(hostDataDir, userHome, entityID)
		RefreshHealthResidueFromIndex(sp, idx)
	} else {
		_ = PurgeHealthForEntity(hostDataDir, userHome, entityID)
	}
	// 5. Advance spool epoch.
	BumpSpoolEpoch(sp)
	return nil
}
