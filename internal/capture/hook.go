package capture

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	maxIngestStdinBytes    = 16 << 20
	harvestDueLockFileName = ".harvest_due.lock"
)

// HookPayload is the generic Tier B lifecycle hook stdin JSON (SPEC-1.0 §7.3).
type HookPayload struct {
	TranscriptPath string   `json:"transcript_path"`
	CWD            string   `json:"cwd,omitempty"`
	SessionID      string   `json:"session_id,omitempty"`
	ConversationID string   `json:"conversation_id,omitempty"`
	WorkspaceURIs  []string `json:"workspace_uris,omitempty"`
	HookEventName  string   `json:"hook_event_name,omitempty"`
	Model          string   `json:"model,omitempty"`
	Title          string   `json:"title,omitempty"`
	EnvEntity      string   `json:"env_entity,omitempty"`
}

// HarvestOptions configures a four-tier capture & attribution pass.
type HarvestOptions struct {
	UserHome       string
	UserConfig     string
	HostConfigDir  string
	HostDataDir    string
	Source         string // "all" or specific adapter/client name
	DueOnly        bool   // --due: skip files not modified since cursor
	Backfill       bool   // --backfill: re-scan from byte 0
	DryRun         bool
	ExtraLedgers     []string
	ExtraWorkspace   []string
	ExtraTrust       []string
	ExtraHarvestDirs []string
	Policy           redact.Policy
	LookPath         func(string) (string, error)
	Runner           safeexec.Runner
	Now              func() time.Time
	GracefulTimeout  bool   // Onboard mode: stop scanning on ctx deadline, still attribute & index what was spooled.
	ScopeEntityID    string // Optional: project ONLY into this entity ID (never touch unrelated host ledgers).
	ScopeWorkspace   string // Optional: pre-screen adapter files relevant to this workspace for fast onboarding.
}

// AdapterRunReport reports Tier C scan stats for one declarative adapter.
type AdapterRunReport struct {
	Adapter        string `json:"adapter"`
	Client         string `json:"client"`
	FilesScanned   int    `json:"files_scanned"`
	FilesUpdated   int    `json:"files_updated"`
	TurnsSpooled   int    `json:"turns_spooled"`
	TurnsDuplicate int    `json:"turns_duplicate"`
	Redactions     int    `json:"redactions"`
	Degraded       bool   `json:"degraded,omitempty"`
	DegradedReason string `json:"degraded_reason,omitempty"`
}

// HarvestReport summarizes one complete capture + spool + attrib@1 run.
type HarvestReport struct {
	Status          string                      `json:"status"`
	Source          string                      `json:"source"`
	DryRun          bool                        `json:"dry_run"`
	DueOnly         bool                        `json:"due_only,omitempty"`
	SkippedLocked   bool                        `json:"skipped_locked,omitempty"`
	TimedOut        bool                        `json:"timed_out,omitempty"`
	Inbox           InboxReport                 `json:"inbox"`
	Adapters        map[string]AdapterRunReport `json:"adapters,omitempty"`
	Attribution     AttributionReport           `json:"attribution"`
	Prune           PruneReport                 `json:"prune"`
	TrustNotices    []TrustDiagnostic           `json:"trust_notices,omitempty"`
	FilesScanned    int                         `json:"files_scanned"`
	FilesMatched    int                         `json:"files_matched"`
	FilesSkipped    int                         `json:"files_skipped"`
	TurnsSpooled    int                         `json:"turns_spooled"`
	TurnsAppended   int                         `json:"turns_appended"`
	TurnsReplayed   int                         `json:"turns_replayed"`
	Redactions      int                         `json:"redactions"`
	Sessions        []string                    `json:"sessions,omitempty"`
}

// Harvest runs:
//  1. Tier A: Drain $SULA_BIO_DATA/spool/inbox/ (turn@1 & OTLP-JSON),
//  2. Tier C: Run due embedded & trust-approved declarative adapters into host spool,
//  3. attrib@1: Score and multi-project spooled turns across discovered entities,
//  4. Retention pruning (7d projected, 90d unattributed) & health.json update.
func Harvest(ctx context.Context, svc *bio.Service, opts HarvestOptions) (HarvestReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil && !opts.GracefulTimeout {
		return HarvestReport{}, err
	}
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	if opts.UserHome == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			opts.UserHome = uh
		}
	}
	if opts.HostConfigDir == "" {
		opts.HostConfigDir = store.DefaultConfigDir(opts.UserHome)
	}
	if opts.Source == "" {
		opts.Source = "all"
	}
	pol := opts.Policy
	sp, err := ResolveSpoolPaths(opts.HostDataDir, opts.UserHome)
	if err != nil {
		return HarvestReport{}, err
	}

	rep := HarvestReport{
		Status:   "ok",
		Source:   opts.Source,
		DryRun:   opts.DryRun,
		DueOnly:  opts.DueOnly,
		Adapters: make(map[string]AdapterRunReport),
	}

	// Non-blocking OS single-instance flock for `harvest --due` so overlapping periodic
	// timers and hook-triggered background runs skip cleanly without stampeding CPU/RAM.
	if opts.DueOnly && !opts.DryRun && !opts.GracefulTimeout {
		unlockDue, acquired, lErr := store.LockFile(ctx, filepath.Join(sp.Root, harvestDueLockFileName), 0o600, true)
		if lErr != nil {
			return rep, lErr
		}
		if !acquired {
			rep.Status = "skipped_locked"
			rep.SkippedLocked = true
			return rep, nil
		}
		defer unlockDue()
	}

	if err := ctx.Err(); err != nil && !opts.GracefulTimeout {
		return rep, err
	}
	if !opts.DryRun {
		_ = route.EnsureDefaultHostLinks(opts.HostConfigDir, opts.UserHome)
	}

	// Load disposable spool index ONCE for the entire harvest run so dedup,
	// incremental attribution, and retention pruning avoid O(N) repeated JSON scans.
	idx, err := loadOrBuildSpoolIndex(sp, !opts.DryRun)
	if err != nil {
		return rep, err
	}
	idxDirty := false

	// 1. Tier A: Process host spool/inbox/.
	inboxRep, inboxAdded, err := processInboxWithIndex(sp, opts.UserHome, pol, now, opts.DryRun, idx)
	if err != nil {
		return rep, err
	}
	if len(inboxAdded) > 0 {
		idxDirty = true
	}
	rep.Inbox = inboxRep
	rep.FilesScanned += inboxRep.FilesProcessed
	rep.FilesSkipped += inboxRep.FilesSkipped
	rep.TurnsSpooled += inboxRep.TurnsSpooled
	rep.Redactions += inboxRep.Redactions

	// 2. Load embedded + host-approved declarative adapters (NEVER from tracked workspaces!).
	loaded, err := LoadAdapters(opts.HostConfigDir, opts.ExtraTrust...)
	if err != nil {
		return rep, err
	}
	rep.TrustNotices = loaded.Diagnostics

	hs := LoadHealthState(sp)
	hs.LastHarvestAt = now.Format(time.RFC3339)

	var dryRunRecords []SpoolRecord
	scopeNeedles := buildWorkspacePreScreenNeedles(opts.ScopeWorkspace)
	timedOut := false
	for _, desc := range loaded.Descriptors {
		if timedOut {
			break
		}
		if ctx.Err() != nil {
			if opts.GracefulTimeout {
				rep.TimedOut = true
				rep.Status = "partial"
				timedOut = true
				break
			}
			return rep, ctx.Err()
		}
		if desc.Disabled {
			delete(hs.Adapters, desc.Name)
			continue
		}
		if opts.Source != "all" && desc.Name != opts.Source && desc.Client != opts.Source {
			continue
		}
		if len(desc.Paths) == 0 {
			continue
		}
		dep := CheckAdapterRequires(desc, opts.LookPath)
		aRep := AdapterRunReport{
			Adapter:        desc.Name,
			Client:         desc.Client,
			Degraded:       dep.Degraded,
			DegradedReason: dep.Reason,
		}
		files := DiscoverAdapterFiles(desc, opts.UserHome)
		if opts.GracefulTimeout || len(scopeNeedles) > 0 {
			files = sortFilesByMtimeDesc(files)
		}
		cursors := loadAdapterCursors(sp, desc.Name)
		// Pre-filter unchanged files under --due BEFORE SQLite/pbtxt batch hydration so
		// incremental runs never query metadata across thousands of idle transcripts.
		hydrateTargets := files
		if opts.DueOnly && !opts.Backfill && len(files) > 0 {
			hydrateTargets = make([]string, 0, min(len(files), 32))
			for _, fp := range files {
				if ctx.Err() != nil {
					if opts.GracefulTimeout {
						rep.TimedOut = true
						rep.Status = "partial"
						timedOut = true
						break
					}
					return rep, ctx.Err()
				}
				prev, _ := lookupAdapterCursor(cursors, fp)
				if prev.Size > 0 {
					if st, sErr := os.Stat(fp); sErr == nil {
						if st.Size() == prev.Size && st.ModTime().UTC().Unix() == prev.MtimeUnix && prev.Offset >= st.Size() {
							continue
						}
					}
				}
				hydrateTargets = append(hydrateTargets, fp)
			}
			if timedOut {
				break
			}
		}
		// Batch-hydrate Agy brain/<conv_id> metadata once per adapter via read-only
		// SQLite (ro -> immutable fallback) with .pbtxt & history.jsonl degradation.
		agySeeds := hydrateAgyMetadataBatch(ctx, hydrateTargets, !dep.Degraded, opts.Runner)
		cursorsDirty := false
		capturedAny := false
		cleanFiles := 0
		errFiles := 0

		for _, fp := range files {
			if ctx.Err() != nil {
				if opts.GracefulTimeout {
					rep.TimedOut = true
					rep.Status = "partial"
					timedOut = true
					break
				}
				return rep, ctx.Err()
			}
			if len(scopeNeedles) > 0 && desc.MetadataSidecar == nil {
				if seed, hasSeed := agySeeds[filepath.Clean(fp)]; hasSeed && len(seed.WorkspaceURIs) > 0 {
					if !anyStringMatchesNeedles(seed.WorkspaceURIs, scopeNeedles) {
						rep.FilesSkipped++
						continue
					}
				} else if !fileLikelyMentionsNeedles(fp, scopeNeedles) {
					rep.FilesSkipped++
					continue
				}
			}
			aRep.FilesScanned++
			rep.FilesScanned++

			prev, _ := lookupAdapterCursor(cursors, fp)
			if opts.Backfill {
				prev = AdapterFileCursor{}
			}
			if opts.DueOnly && prev.Size > 0 {
				if st, sErr := os.Stat(fp); sErr == nil {
					if st.Size() == prev.Size && st.ModTime().UTC().Unix() == prev.MtimeUnix && prev.Offset >= st.Size() {
						rep.FilesSkipped++
						cleanFiles++
						continue
					}
				}
			}

			seed := agySeeds[filepath.Clean(fp)]
			turns, nextCur, exErr := ExtractFileWithAdapter(desc, fp, prev, seed, now)
			if exErr != nil {
				rep.FilesSkipped++
				errFiles++
				continue
			}
			cleanFiles++
			if len(turns) > 0 {
				aRep.FilesUpdated++
				rep.FilesMatched++
				added, dupes, rCount, enqErr := enqueueTurnsWithIndex(sp, turns, "tier-c", desc.Name, fp, opts.UserHome, pol, now, opts.DryRun, idx)
				if enqErr != nil {
					return rep, enqErr
				}
				if len(added) > 0 {
					idxDirty = true
				}
				aRep.TurnsSpooled += len(added)
				aRep.TurnsDuplicate += dupes
				aRep.Redactions += rCount
				rep.TurnsSpooled += len(added)
				rep.Redactions += rCount
				if opts.DryRun {
					dryRunRecords = append(dryRunRecords, added...)
				}
				capturedAny = true
			}
			storeAdapterCursor(&cursors, fp, nextCur, pol)
			cursorsDirty = true
		}

		if cursorsDirty && !opts.DryRun {
			_ = saveAdapterCursors(sp, cursors)
		}

		prevHealth := hs.Adapters[desc.Name]
		prevHealth.Adapter = desc.Name
		prevHealth.RetentionDays = desc.RetentionDays
		prevHealth.Degraded = dep.Degraded
		prevHealth.DegradedReason = dep.Reason
		// Only advance LastCaptureAt when extraction succeeded cleanly (never when
		// every discovered file failed extraction with exErr != nil).
		if capturedAny || (cleanFiles > 0 && errFiles == 0) {
			prevHealth.LastCaptureAt = now.Format(time.RFC3339)
		}
		hs.Adapters[desc.Name] = prevHealth
		rep.Adapters[desc.Name] = aRep
	}

	if !opts.DryRun {
		_ = SaveHealthState(sp, hs)
	}
	if err := ctx.Err(); err != nil && !opts.GracefulTimeout {
		return rep, err
	}

	// 3. Discover entities, fold temporal Witness + scan surviving sibling worktrees,
	//    and run per-turn attrib@1 projection.
	cat := DiscoverEntities(DiscoverOptions{
		UserHome:       opts.UserHome,
		UserConfig:     opts.UserConfig,
		HostConfigDir:  opts.HostConfigDir,
		HostDataDir:    opts.HostDataDir,
		ExtraLedgers:   opts.ExtraLedgers,
		ExtraWorkspace: opts.ExtraWorkspace,
	})
	var knownGitDirs []string
	for _, ent := range cat.List {
		if !ent.IsHost && ent.Writable && ent.GitCommonDir != "" {
			knownGitDirs = append(knownGitDirs, ent.GitCommonDir)
		}
	}
	if err := ctx.Err(); err != nil && !opts.GracefulTimeout {
		return rep, err
	}
	if foldedIdx, _, wErr := FoldAndRotateWitness(sp, knownGitDirs, now, opts.DryRun); wErr == nil && foldedIdx != nil {
		cat.WitnessIdx = foldedIdx
	}

	attrCtx := ctx
	var attrCancel context.CancelFunc
	if opts.GracefulTimeout && (timedOut || attrCtx.Err() != nil) {
		// Give partial onboard harvests a bounded projection window so already-spooled
		// turns are still attributed and indexed cleanly.
		attrCtx, attrCancel = context.WithTimeout(context.Background(), 5*time.Second)
		defer attrCancel()
	} else if err := attrCtx.Err(); err != nil {
		return rep, err
	}

	if opts.DryRun {
		// Score both existing pending spool records and newly extracted dry-run records.
		aRep, _, aErr := attributeSpoolWithScope(attrCtx, svc, sp, cat, now, true, opts.DueOnly, idx, opts.ScopeEntityID)
		if aErr != nil {
			return rep, aErr
		}
		for _, rec := range dryRunRecords {
			dec := cat.ScoreTurnWithContext(rec.Turn, rec.PathProof, now, now)
			aRep.RecordsEvaluated++
			if dec.TenantConflict {
				aRep.tallyNonProjectedStatus(SpoolStatusUnattributedTenantConflict)
			} else if len(dec.Matched) == 0 {
				aRep.tallyNonProjectedStatus(dec.Status)
			} else {
				for _, m := range dec.Matched {
					if !m.Entity.Writable {
						continue
					}
					if opts.ScopeEntityID != "" && m.Entity.EntityID != opts.ScopeEntityID {
						continue
					}
					aRep.ProjectedTurns++
					sid := DeriveSessionID(rec.Turn.Client, rec.Turn.ConversationID)
					if !slices.Contains(aRep.Sessions, sid) {
						aRep.Sessions = append(aRep.Sessions, sid)
					}
				}
			}
		}
		slices.Sort(aRep.Sessions)
		rep.Attribution = aRep
	} else {
		aRep, aChanged, aErr := attributeSpoolWithScope(attrCtx, svc, sp, cat, now, false, opts.DueOnly, idx, opts.ScopeEntityID)
		if aChanged {
			idxDirty = true
		}
		if aErr != nil {
			hs.LastHarvestError = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(aErr.Error(), "\r", " "), "\n", " "))
			hs.LastHarvestErrorAt = now.Format(time.RFC3339)
			_ = SaveHealthState(sp, hs)
			return rep, aErr
		}
		rep.Attribution = aRep
		hsDirty := false
		if aRep.ProjectionErrors > 0 {
			errSummary := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(aRep.LastProjectionError, "\r", " "), "\n", " "))
			hs.LastHarvestError = fmt.Sprintf("%d projection error(s): %s", aRep.ProjectionErrors, errSummary)
			hs.LastHarvestErrorAt = now.Format(time.RFC3339)
			hsDirty = true
		} else if hs.LastHarvestError != "" || hs.LastHarvestErrorAt != "" {
			hs.LastHarvestError = ""
			hs.LastHarvestErrorAt = ""
			hsDirty = true
		}
		if len(aRep.EntityIDs) > 0 {
			if hs.EntityLastProjectedAt == nil {
				hs.EntityLastProjectedAt = map[string]string{}
			}
			nowStr := now.Format(time.RFC3339)
			for _, eid := range aRep.EntityIDs {
				hs.EntityLastProjectedAt[eid] = nowStr
			}
			hsDirty = true
		}
		if hsDirty {
			_ = SaveHealthState(sp, hs)
		}
		// Refresh stale turn_index.bin in this short-lived harvest process so
		// long-lived `sula-bio mcp` servers never need to rebuild across thousands of sessions.
		if cat != nil && attrCtx.Err() == nil {
			for _, ent := range cat.List {
				if attrCtx.Err() != nil {
					return rep, attrCtx.Err()
				}
				if !ent.Writable || ent.LedgerPath == "" {
					continue
				}
				if opts.ScopeEntityID != "" && ent.EntityID != opts.ScopeEntityID {
					continue
				}
				h, oErr := store.OpenHomeWithOptions(ent.LedgerPath, store.OpenHomeOptions{
					ForWrite:      true,
					UserHome:      cat.opts.UserHome,
					HostConfigDir: cat.opts.HostConfigDir,
					HostDataDir:   cat.opts.HostDataDir,
				})
				if oErr != nil {
					continue
				}
				if cfg, cErr := bio.OpenConfig(h); cErr == nil && cfg.EntityID == ent.EntityID {
					if _, tErr := svc.EnsureTurnIndexFresh(attrCtx, h, cfg); tErr != nil && attrCtx.Err() != nil {
						h.Close()
						return rep, attrCtx.Err()
					}
					if attrCtx.Err() == nil {
						if _, rErr := svc.EnsureRecallIndexFresh(attrCtx, h, cfg); rErr != nil && attrCtx.Err() != nil {
							h.Close()
							return rep, attrCtx.Err()
						}
					}
				}
				h.Close()
			}
		}
	}

	rep.TurnsAppended = rep.Attribution.ProjectedTurns
	rep.TurnsReplayed = rep.Attribution.ReplayedTurns
	rep.Sessions = rep.Attribution.Sessions

	if err := ctx.Err(); err != nil && !opts.GracefulTimeout {
		if !opts.DryRun && idxDirty {
			_ = saveSpoolIndex(sp, idx)
		}
		return rep, err
	}

	// 4. Two-clock spool retention pruning (7d projected/ownerless, 90d unowned/unresolved/conflict)
	//    and health.json derived residue refresh. Skip global pruning on scoped onboard runs.
	if opts.ScopeEntityID == "" {
		pruneRep, pChanged, pErr := pruneSpoolWithIndex(sp, now, opts.DryRun, idx)
		if pErr != nil {
			return rep, pErr
		}
		if pChanged {
			idxDirty = true
		}
		if cat != nil && cat.HostEntity != nil && cat.HostEntity.PrivatePath != "" {
			_, _ = pruneHostUnattributedInboxWithIndex(cat.HostEntity.PrivatePath, now, opts.DryRun, idx)
		}
		rep.Prune = pruneRep
	}
	if !opts.DryRun {
		if idxDirty {
			_ = saveSpoolIndex(sp, idx)
		}
		RefreshHealthResidueFromIndex(sp, idx)
	}
	return rep, nil
}

// IngestHook executes Tier B (`sula-bio ingest --hook <adapter>`): reads standard
// hook JSON from r (transcript_path, cwd, session_id, workspace_uris), validates
// the adapter via trust@1, incrementally extracts into host spool, and runs attrib@1.
func IngestHook(ctx context.Context, svc *bio.Service, adapterName string, r io.Reader, opts HarvestOptions) (HarvestReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return HarvestReport{}, err
	}
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	if opts.UserHome == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			opts.UserHome = uh
		}
	}
	if opts.HostConfigDir == "" {
		opts.HostConfigDir = store.DefaultConfigDir(opts.UserHome)
	}
	pol := opts.Policy
	raw, err := io.ReadAll(io.LimitReader(r, maxIngestStdinBytes+1))
	if err != nil {
		return HarvestReport{}, err
	}
	if len(raw) > maxIngestStdinBytes {
		return HarvestReport{}, &bio.Error{Code: bio.ErrBudget, Message: "hook stdin payload exceeds 16 MiB"}
	}

	isAuto := strings.EqualFold(strings.TrimSpace(adapterName), "auto")

	var payload HookPayload
	payloadErr := json.Unmarshal(raw, &payload)

	// Emit real-time pure-file temporal Witness obs immediately while the hook's
	// CWD / workspace_uris are still alive on disk (even for SessionStart without transcript_path).
	witnessedAny := false
	emitHookWitness := func(clientName string) {
		if opts.DryRun || payloadErr != nil {
			return
		}
		convID := firstNonEmptyStr(payload.ConversationID, payload.SessionID)
		sk := SessionKeyHash(clientName, convID)
		ev := "seen"
		switch strings.ToLower(strings.TrimSpace(payload.HookEventName)) {
		case "sessionstart", "subagentstart":
			ev = "birth"
		case "sessionend", "stop", "subagentstop":
			ev = "death"
		}
		seenGit := make(map[string]bool)
		observeDir := func(rawDir string) {
			p := resolveWorkspacePath(rawDir)
			if p == "" {
				return
			}
			if _, gcd, ok := ObserveGitPath(opts.HostDataDir, opts.UserHome, p, ev, "hook", sk, 0, 0, now); ok {
				witnessedAny = true
				if gcd != "" && !seenGit[gcd] {
					seenGit[gcd] = true
					EmitSiblingWorktreeObs(opts.HostDataDir, opts.UserHome, gcd, now)
				}
			}
		}
		if payload.CWD != "" {
			observeDir(payload.CWD)
		}
		for _, u := range payload.WorkspaceURIs {
			observeDir(u)
		}
	}

	if payloadErr != nil || strings.TrimSpace(payload.TranscriptPath) == "" {
		if payloadErr == nil {
			emitHookWitness(firstNonEmptyStr(adapterName, "hook"))
		}
		if isAuto {
			rep, dErr := ingestAutoDirectPayload(ctx, svc, raw, now, opts)
			if dErr == nil {
				return rep, nil
			}
			// Lifecycle events without transcript_path (e.g. SessionStart) succeed cleanly after witnessing!
			if payloadErr == nil && (witnessedAny || strings.TrimSpace(payload.HookEventName) != "") {
				return HarvestReport{
					Status: "ok",
					Source: "hook:witness",
					DryRun: opts.DryRun,
				}, nil
			}
			return HarvestReport{}, dErr
		}
		if payloadErr != nil {
			return HarvestReport{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: "invalid hook JSON payload: " + payloadErr.Error()}
		}
		return HarvestReport{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: "hook payload requires transcript_path"}
	}
	if payload.EnvEntity == "" {
		payload.EnvEntity = strings.TrimSpace(os.Getenv("SULA_BIO_ENTITY"))
	}

	loaded, err := LoadAdapters(opts.HostConfigDir, opts.ExtraTrust...)
	if err != nil {
		return HarvestReport{}, err
	}

	var desc AdapterDescriptor
	usedUniversalAuto := false
	if isAuto {
		// Prefer a named enabled adapter if transcript_path resides under its declared roots.
		matchedNamed := false
		for _, cand := range loaded.Descriptors {
			if cand.Disabled || len(cand.Paths) == 0 {
				continue
			}
			if validateHookTranscriptPath(payload.TranscriptPath, cand, []AdapterDescriptor{cand}, opts) == nil {
				desc = cand
				matchedNamed = true
				break
			}
		}
		if !matchedNamed {
			if err := validateAutoHookTranscriptPath(payload.TranscriptPath, opts.UserHome); err != nil {
				return HarvestReport{}, err
			}
			desc = UniversalJSONLDescriptor("auto")
			if strings.EqualFold(filepath.Ext(payload.TranscriptPath), ".json") {
				desc.FileFormat = "json"
			}
			usedUniversalAuto = true
		}
	} else {
		desc, err = loaded.FindAdapter(adapterName)
		if err != nil {
			return HarvestReport{}, err
		}
	}

	// Emit keyed hook witness obs using the resolved adapter's client identifier.
	emitHookWitness(firstNonEmptyStr(desc.Client, desc.Name))

	sp, err := ResolveSpoolPaths(opts.HostDataDir, opts.UserHome)
	if err != nil {
		return HarvestReport{}, err
	}

	dep := CheckAdapterRequires(desc, opts.LookPath)
	cursors := loadAdapterCursors(sp, desc.Name)
	// S1-4: Validate raw transcript_path BEFORE filepath.Clean so raw ".." components are rejected!
	if !usedUniversalAuto {
		if err := validateHookTranscriptPath(payload.TranscriptPath, desc, loaded.Descriptors, opts); err != nil {
			return HarvestReport{}, err
		}
	}
	tPath := filepath.Clean(payload.TranscriptPath)
	prev, _ := lookupAdapterCursor(cursors, tPath)

	seed := ExtractContext{
		ConversationID: firstNonEmptyStr(payload.ConversationID, payload.SessionID),
		CWD:            payload.CWD,
		WorkspaceURIs:  payload.WorkspaceURIs,
		Model:          payload.Model,
		Title:          payload.Title,
		EnvEntity:      payload.EnvEntity,
	}

	turns, nextCur, err := ExtractFileWithAdapter(desc, tPath, prev, seed, now)
	if err != nil {
		return HarvestReport{}, err
	}
	idx, err := loadOrBuildSpoolIndex(sp, !opts.DryRun)
	if err != nil {
		return HarvestReport{}, err
	}
	added, dupes, redCount, err := enqueueTurnsWithIndex(sp, turns, "tier-b", desc.Name, tPath, opts.UserHome, pol, now, opts.DryRun, idx)
	if err != nil {
		return HarvestReport{}, err
	}
	idxDirty := len(added) > 0

	if !opts.DryRun {
		storeAdapterCursor(&cursors, tPath, nextCur, pol)
		_ = saveAdapterCursors(sp, cursors)
		hs := LoadHealthState(sp)
		hs.LastHarvestAt = now.Format(time.RFC3339)
		hs.Adapters[desc.Name] = AdapterHealthState{
			Adapter:        desc.Name,
			LastCaptureAt:  now.Format(time.RFC3339),
			RetentionDays:  desc.RetentionDays,
			Degraded:       dep.Degraded,
			DegradedReason: dep.Reason,
		}
		_ = SaveHealthState(sp, hs)
	}

	cat := DiscoverEntities(DiscoverOptions{
		UserHome:       opts.UserHome,
		UserConfig:     opts.UserConfig,
		HostConfigDir:  opts.HostConfigDir,
		HostDataDir:    opts.HostDataDir,
		ExtraLedgers:   opts.ExtraLedgers,
		ExtraWorkspace: opts.ExtraWorkspace,
	})

	rep := HarvestReport{
		Status:       "ok",
		Source:       desc.Name,
		DryRun:       opts.DryRun,
		FilesScanned: 1,
		FilesMatched: 1,
		TurnsSpooled: len(added),
		Redactions:   redCount,
		TrustNotices: loaded.Diagnostics,
		Adapters: map[string]AdapterRunReport{
			desc.Name: {
				Adapter:        desc.Name,
				Client:         desc.Client,
				FilesScanned:   1,
				FilesUpdated:   1,
				TurnsSpooled:   len(added),
				TurnsDuplicate: dupes,
				Redactions:     redCount,
				Degraded:       dep.Degraded,
				DegradedReason: dep.Reason,
			},
		},
	}

	if opts.DryRun {
		for _, rec := range added {
			dec := cat.ScoreTurnWithProof(rec.Turn, rec.PathProof)
			rep.Attribution.RecordsEvaluated++
			if dec.TenantConflict {
				rep.Attribution.TenantConflicts++
				rep.Attribution.Unattributed++
			} else if len(dec.Matched) == 0 {
				rep.Attribution.Unattributed++
			} else {
				for _, m := range dec.Matched {
					if m.Entity.Writable {
						rep.Attribution.ProjectedTurns++
						sid := DeriveSessionID(rec.Turn.Client, rec.Turn.ConversationID)
						if !slices.Contains(rep.Attribution.Sessions, sid) {
							rep.Attribution.Sessions = append(rep.Attribution.Sessions, sid)
						}
					}
				}
			}
		}
	} else {
		aRep, aChanged, aErr := attributeSpoolWithScope(ctx, svc, sp, cat, now, false, true, idx, opts.ScopeEntityID)
		if idxDirty || aChanged {
			_ = saveSpoolIndex(sp, idx)
		}
		if aErr != nil {
			return rep, aErr
		}
		RefreshHealthResidueFromIndex(sp, idx)
		rep.Attribution = aRep
		if len(aRep.EntityIDs) > 0 {
			hs := LoadHealthState(sp)
			if hs.EntityLastProjectedAt == nil {
				hs.EntityLastProjectedAt = map[string]string{}
			}
			nowStr := now.Format(time.RFC3339)
			for _, eid := range aRep.EntityIDs {
				hs.EntityLastProjectedAt[eid] = nowStr
			}
			_ = SaveHealthState(sp, hs)
		}
	}
	rep.TurnsAppended = rep.Attribution.ProjectedTurns
	rep.TurnsReplayed = rep.Attribution.ReplayedTurns
	rep.Sessions = rep.Attribution.Sessions
	return rep, nil
}

// IngestStream ingests direct sula-bio/turn@1 JSON/JSONL or OTLP-JSON from r
// into host spool and runs attrib@1 projection.
func IngestStream(ctx context.Context, svc *bio.Service, r io.Reader, opts HarvestOptions) (HarvestReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return HarvestReport{}, err
	}
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	if opts.UserHome == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			opts.UserHome = uh
		}
	}
	if opts.HostConfigDir == "" {
		opts.HostConfigDir = store.DefaultConfigDir(opts.UserHome)
	}
	pol := opts.Policy
	raw, err := io.ReadAll(io.LimitReader(r, maxIngestStdinBytes+1))
	if err != nil {
		return HarvestReport{}, err
	}
	if len(raw) > maxIngestStdinBytes {
		return HarvestReport{}, &bio.Error{Code: bio.ErrBudget, Message: "ingest stream exceeds 16 MiB"}
	}

	turns, kind, err := ParseTurnOrOTLPStream(raw, now)
	if err != nil {
		return HarvestReport{}, err
	}
	envEID := strings.TrimSpace(os.Getenv("SULA_BIO_ENTITY"))
	if envEID != "" {
		for i := range turns {
			if turns[i].EnvEntity == "" {
				turns[i].EnvEntity = envEID
			}
		}
	}

	sp, err := ResolveSpoolPaths(opts.HostDataDir, opts.UserHome)
	if err != nil {
		return HarvestReport{}, err
	}

	idx, err := loadOrBuildSpoolIndex(sp, !opts.DryRun)
	if err != nil {
		return HarvestReport{}, err
	}
	added, _, redCount, err := enqueueTurnsWithIndex(sp, turns, "tier-b", kind, "stdin", opts.UserHome, pol, now, opts.DryRun, idx)
	if err != nil {
		return HarvestReport{}, err
	}
	idxDirty := len(added) > 0

	cat := DiscoverEntities(DiscoverOptions{
		UserHome:       opts.UserHome,
		UserConfig:     opts.UserConfig,
		HostConfigDir:  opts.HostConfigDir,
		HostDataDir:    opts.HostDataDir,
		ExtraLedgers:   opts.ExtraLedgers,
		ExtraWorkspace: opts.ExtraWorkspace,
	})

	rep := HarvestReport{
		Status:       "ok",
		Source:       kind,
		DryRun:       opts.DryRun,
		FilesScanned: 1,
		FilesMatched: 1,
		TurnsSpooled: len(added),
		Redactions:   redCount,
	}

	if opts.DryRun {
		for _, rec := range added {
			dec := cat.ScoreTurnWithProof(rec.Turn, rec.PathProof)
			rep.Attribution.RecordsEvaluated++
			if dec.TenantConflict {
				rep.Attribution.TenantConflicts++
				rep.Attribution.Unattributed++
			} else if len(dec.Matched) == 0 {
				rep.Attribution.Unattributed++
			} else {
				for _, m := range dec.Matched {
					if m.Entity.Writable {
						rep.Attribution.ProjectedTurns++
						sid := DeriveSessionID(rec.Turn.Client, rec.Turn.ConversationID)
						if !slices.Contains(rep.Attribution.Sessions, sid) {
							rep.Attribution.Sessions = append(rep.Attribution.Sessions, sid)
						}
					}
				}
			}
		}
	} else {
		aRep, aChanged, aErr := attributeSpoolWithScope(ctx, svc, sp, cat, now, false, true, idx, opts.ScopeEntityID)
		if idxDirty || aChanged {
			_ = saveSpoolIndex(sp, idx)
		}
		if aErr != nil {
			return rep, aErr
		}
		RefreshHealthResidueFromIndex(sp, idx)
		rep.Attribution = aRep
		if len(aRep.EntityIDs) > 0 {
			hs := LoadHealthState(sp)
			if hs.EntityLastProjectedAt == nil {
				hs.EntityLastProjectedAt = map[string]string{}
			}
			nowStr := now.Format(time.RFC3339)
			for _, eid := range aRep.EntityIDs {
				hs.EntityLastProjectedAt[eid] = nowStr
			}
			_ = SaveHealthState(sp, hs)
		}
	}
	rep.TurnsAppended = rep.Attribution.ProjectedTurns
	rep.TurnsReplayed = rep.Attribution.ReplayedTurns
	rep.Sessions = rep.Attribution.Sessions
	return rep, nil
}

// validateHookTranscriptPath enforces SPEC-1.0 §7.3 & §8.4 arbitrary-file-read
// defense on Tier B IngestHook: transcript_path MUST be a regular, symlink-free
// file whose cleaned and symlink-resolved paths BOTH reside under at least one
// enabled adapter's expanded paths root or an explicitly configured/approved
// ExtraHarvestDirs root.
func validateHookTranscriptPath(tPath string, matched AdapterDescriptor, allDescs []AdapterDescriptor, opts HarvestOptions) error {
	rawPath := strings.TrimSpace(tPath)
	if rawPath == "" {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: "hook transcript_path must not be empty"}
	}
	isWinLike := store.HasWindowsDrivePrefix(rawPath) || strings.HasPrefix(rawPath, `\\`) || strings.HasPrefix(rawPath, "//")
	if isWinLike {
		if !store.IsWindowsAbsolutePath(rawPath) {
			return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook transcript_path %q must be a true Windows absolute path", tPath)}
		}
		if err := store.ValidateWindowsPathSegments(rawPath); err != nil {
			return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook transcript_path %q rejected: %v", tPath, err)}
		}
	} else if !filepath.IsAbs(rawPath) {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook transcript_path %q must be an absolute path", tPath)}
	}
	if !isWinLike {
		// Reject raw ".." segments before filepath.Clean so traversal cannot silently collapse (S1-4).
		for _, seg := range strings.Split(filepath.ToSlash(rawPath), "/") {
			if seg == ".." {
				return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook transcript_path %q contains traversal segment", tPath)}
			}
		}
	}
	st, err := os.Lstat(rawPath)
	if err != nil {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook transcript_path %q is unreadable: %v", tPath, err)}
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook transcript_path %q must be a regular non-symlink file", tPath)}
	}
	realPath, err := filepath.EvalSymlinks(rawPath)
	if err != nil {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook transcript_path %q failed symlink resolution: %v", tPath, err)}
	}
	realSt, err := os.Lstat(realPath)
	if err != nil || !realSt.Mode().IsRegular() || realSt.Mode()&os.ModeSymlink != 0 {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook transcript_path %q does not resolve to a regular file", tPath)}
	}

	// Verify BOTH the unresolved lexical path AND the symlink-resolved real path
	// against the SAME approved root (preventing symlink traversal or short-circuiting).
	unresolvedTarget := filepath.Clean(rawPath)
	canonReal := store.CanonicalPath(realPath)
	canonHome := ""
	if strings.TrimSpace(opts.UserHome) != "" {
		canonHome = store.CanonicalPath(opts.UserHome)
	}

	type rootPair struct {
		raw   string
		canon string
	}
	var allowedRoots []rootPair
	addRoot := func(dir string, allowHome bool) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		cleaned := filepath.Clean(dir)
		if cleaned == "." || cleaned == string(filepath.Separator) || cleaned == "/" {
			return
		}
		if len(cleaned) <= 3 && store.HasWindowsDrivePrefix(cleaned) {
			return
		}
		canon := store.CanonicalPath(cleaned)
		if !allowHome && canonHome != "" && store.SamePath(canon, canonHome) {
			return
		}
		allowedRoots = append(allowedRoots, rootPair{raw: cleaned, canon: canon})
	}

	seenAdapters := map[string]bool{}
	inspectDesc := func(d AdapterDescriptor) {
		if d.Disabled || seenAdapters[d.Name] {
			return
		}
		seenAdapters[d.Name] = true
		for _, pat := range d.Paths {
			expanded, ok := expandAdapterPattern(pat, opts.UserHome)
			if !ok || expanded == "" {
				continue
			}
			if rootDir := adapterPatternStaticRoot(expanded); rootDir != "" {
				addRoot(rootDir, false)
			}
		}
	}
	inspectDesc(matched)
	for _, d := range allDescs {
		inspectDesc(d)
	}
	for _, extra := range opts.ExtraHarvestDirs {
		addRoot(extra, false)
	}
	for _, approvedDir := range loadApprovedExtraHarvestDirs(opts.HostConfigDir, opts.ExtraTrust...) {
		addRoot(approvedDir, false)
	}

	for _, rp := range allowedRoots {
		// S1-4: Enforce BOTH independent pure-lexical containment (NO EvalSymlinks!)
		// AND symlink-resolved real-path containment against the SAME approved root.
		unresolvedMatch := store.IsLexicalSameOrDescendant(rp.raw, unresolvedTarget) || store.IsLexicalSameOrDescendant(rp.canon, unresolvedTarget)
		resolvedMatch := store.IsSameOrDescendant(rp.canon, canonReal)
		if unresolvedMatch && resolvedMatch {
			return nil
		}
	}
	return &bio.Error{
		Code:    bio.ErrFSUnsafe,
		Message: fmt.Sprintf("hook transcript_path %q is outside allowed adapter roots", tPath),
	}
}

func adapterPatternStaticRoot(expanded string) string {
	slashed := filepath.ToSlash(strings.TrimSpace(expanded))
	if slashed == "" {
		return ""
	}
	var root, rest string
	switch {
	case strings.HasPrefix(slashed, "//"):
		// Preserve UNC //host/share/ root without collapsing double leading slash.
		trimmed := strings.TrimPrefix(slashed, "//")
		parts := strings.SplitN(trimmed, "/", 3)
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			return ""
		}
		root = "//" + parts[0] + "/" + parts[1] + "/"
		if len(parts) == 3 {
			rest = parts[2]
		}
	case strings.HasPrefix(slashed, "/"):
		root = "/"
		rest = strings.TrimLeft(slashed, "/")
	case len(slashed) >= 3 && isASCIIAlpha(slashed[0]) && slashed[1] == ':' && slashed[2] == '/':
		root = slashed[:2] + "/"
		rest = strings.TrimLeft(slashed[3:], "/")
	default:
		return ""
	}
	rawSegs := strings.Split(rest, "/")
	var staticSegs []string
	for _, s := range rawSegs {
		if s == "" || s == "." {
			continue
		}
		if s == "**" || hasGlobMeta(s) || strings.Contains(s, "{conversation_id}") {
			break
		}
		staticSegs = append(staticSegs, s)
	}
	if len(staticSegs) == 0 {
		return ""
	}
	parts := make([]string, 0, len(staticSegs)+1)
	parts = append(parts, filepath.FromSlash(root))
	parts = append(parts, staticSegs...)
	return filepath.Join(parts...)
}

func loadApprovedExtraHarvestDirs(hostConfigDir string, extraTrust ...string) []string {
	var paths []string
	if strings.TrimSpace(hostConfigDir) != "" {
		paths = append(paths, filepath.Join(hostConfigDir, "trust.json"))
	}
	paths = append(paths, extraTrust...)
	var out []string
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		raw, err := readRegularFileBounded(p, maxSidecarBytes)
		if err != nil {
			continue
		}
		var tf TrustFile
		if json.Unmarshal(raw, &tf) != nil {
			continue
		}
		if tf.Format != "" && tf.Format != TrustFormat {
			continue
		}
		for _, item := range tf.Items {
			if item.Kind != "extra_dir" || strings.TrimSpace(item.Name) == "" {
				continue
			}
			if item.Digest == ComputeTrustItemDigest("extra_dir", []byte(item.Name)) {
				out = append(out, item.Name)
			}
		}
	}
	return out
}

// ingestAutoDirectPayload handles `sula-bio ingest --hook auto` when stdin has
// no transcript_path (direct turn@1, OTLP-JSON, or generic JSON/JSONL conversation).
func ingestAutoDirectPayload(ctx context.Context, svc *bio.Service, raw []byte, now time.Time, opts HarvestOptions) (HarvestReport, error) {
	// 1. Try native turn@1 / OTLP-JSON first.
	if turns, kind, err := ParseTurnOrOTLPStream(raw, now); err == nil && len(turns) > 0 {
		return ingestTurnsDirectly(ctx, svc, turns, kind, "hook:auto", now, opts)
	}
	// 2. Fall back to UniversalJSONLDescriptor structural extraction (JSONL or single JSON object).
	uDesc := UniversalJSONLDescriptor("auto")
	eCtx := ExtractContext{EnvEntity: strings.TrimSpace(os.Getenv("SULA_BIO_ENTITY"))}
	var turns []TurnV1
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 {
		br := bufio.NewReader(bytes.NewReader(trimmed))
		idx := 0
		for {
			line, rErr := br.ReadBytes('\n')
			ln := bytes.TrimSpace(line)
			if len(ln) > 0 {
				if t, ok := extractJSONLObject(uDesc, ln, "stdin-auto.jsonl", &eCtx, idx+1, now); ok {
					idx++
					turns = append(turns, t)
				}
			}
			if rErr != nil {
				break
			}
		}
		if len(turns) == 0 {
			if t, ok := extractJSONLObject(uDesc, trimmed, "stdin-auto.json", &eCtx, 1, now); ok {
				turns = append(turns, t)
			}
		}
	}
	if len(turns) == 0 {
		return HarvestReport{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: "hook auto payload contained neither transcript_path nor extractable conversation turns"}
	}
	return ingestTurnsDirectly(ctx, svc, turns, "universal-jsonl", "hook:auto", now, opts)
}

func ingestTurnsDirectly(ctx context.Context, svc *bio.Service, turns []TurnV1, sourceName, sourceFile string, now time.Time, opts HarvestOptions) (HarvestReport, error) {
	envEID := strings.TrimSpace(os.Getenv("SULA_BIO_ENTITY"))
	if envEID != "" {
		for i := range turns {
			if turns[i].EnvEntity == "" {
				turns[i].EnvEntity = envEID
			}
		}
	}
	sp, err := ResolveSpoolPaths(opts.HostDataDir, opts.UserHome)
	if err != nil {
		return HarvestReport{}, err
	}
	idx, err := loadOrBuildSpoolIndex(sp, !opts.DryRun)
	if err != nil {
		return HarvestReport{}, err
	}
	added, _, redCount, err := enqueueTurnsWithIndex(sp, turns, "tier-b", sourceName, sourceFile, opts.UserHome, opts.Policy, now, opts.DryRun, idx)
	if err != nil {
		return HarvestReport{}, err
	}
	idxDirty := len(added) > 0
	cat := DiscoverEntities(DiscoverOptions{
		UserHome:       opts.UserHome,
		UserConfig:     opts.UserConfig,
		HostConfigDir:  opts.HostConfigDir,
		HostDataDir:    opts.HostDataDir,
		ExtraLedgers:   opts.ExtraLedgers,
		ExtraWorkspace: opts.ExtraWorkspace,
	})
	rep := HarvestReport{
		Status:       "ok",
		Source:       sourceName,
		DryRun:       opts.DryRun,
		FilesScanned: 1,
		FilesMatched: 1,
		TurnsSpooled: len(added),
		Redactions:   redCount,
	}
	if opts.DryRun {
		for _, rec := range added {
			dec := cat.ScoreTurnWithProof(rec.Turn, rec.PathProof)
			rep.Attribution.RecordsEvaluated++
			if dec.TenantConflict {
				rep.Attribution.TenantConflicts++
				rep.Attribution.Unattributed++
			} else if len(dec.Matched) == 0 {
				rep.Attribution.Unattributed++
			} else {
				for _, m := range dec.Matched {
					if m.Entity.Writable {
						rep.Attribution.ProjectedTurns++
						sid := DeriveSessionID(rec.Turn.Client, rec.Turn.ConversationID)
						if !slices.Contains(rep.Attribution.Sessions, sid) {
							rep.Attribution.Sessions = append(rep.Attribution.Sessions, sid)
						}
					}
				}
			}
		}
	} else {
		aRep, aChanged, aErr := attributeSpoolWithScope(ctx, svc, sp, cat, now, false, true, idx, opts.ScopeEntityID)
		if idxDirty || aChanged {
			_ = saveSpoolIndex(sp, idx)
		}
		if aErr != nil {
			return rep, aErr
		}
		RefreshHealthResidueFromIndex(sp, idx)
		rep.Attribution = aRep
		if len(aRep.EntityIDs) > 0 {
			hs := LoadHealthState(sp)
			if hs.EntityLastProjectedAt == nil {
				hs.EntityLastProjectedAt = map[string]string{}
			}
			nowStr := now.Format(time.RFC3339)
			for _, eid := range aRep.EntityIDs {
				hs.EntityLastProjectedAt[eid] = nowStr
			}
			_ = SaveHealthState(sp, hs)
		}
	}
	rep.TurnsAppended = rep.Attribution.ProjectedTurns
	rep.TurnsReplayed = rep.Attribution.ReplayedTurns
	rep.Sessions = rep.Attribution.Sessions
	return rep, nil
}

// validateAutoHookTranscriptPath enforces strict boundary checks for `ingest --hook auto`
// when transcript_path does not belong to a named adapter: regular non-symlink .jsonl/.json
// strictly inside userHome, zero ".." traversal, and zero access to sensitive credential dirs.
func validateAutoHookTranscriptPath(tPath, userHome string) error {
	rawPath := strings.TrimSpace(tPath)
	if rawPath == "" {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: "hook auto transcript_path must not be empty"}
	}
	if !filepath.IsAbs(rawPath) {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook auto transcript_path %q must be an absolute path", tPath)}
	}
	for _, seg := range strings.Split(filepath.ToSlash(rawPath), "/") {
		if seg == ".." {
			return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook auto transcript_path %q contains traversal segment", tPath)}
		}
	}
	ext := strings.ToLower(filepath.Ext(rawPath))
	if ext != ".jsonl" && ext != ".json" {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook auto transcript_path %q must be .jsonl or .json", tPath)}
	}
	st, err := os.Lstat(rawPath)
	if err != nil {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook auto transcript_path %q is unreadable: %v", tPath, err)}
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook auto transcript_path %q must be a regular non-symlink file", tPath)}
	}
	realPath, err := filepath.EvalSymlinks(rawPath)
	if err != nil {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook auto transcript_path %q failed symlink resolution: %v", tPath, err)}
	}
	realSt, err := os.Lstat(realPath)
	if err != nil || !realSt.Mode().IsRegular() || realSt.Mode()&os.ModeSymlink != 0 {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook auto transcript_path %q does not resolve to a regular file", tPath)}
	}
	home := strings.TrimSpace(userHome)
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home == "" {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: "cannot resolve user home for hook auto boundary check"}
	}
	cleanHome := filepath.Clean(home)
	realHome, err := filepath.EvalSymlinks(cleanHome)
	if err != nil {
		realHome = cleanHome
	}
	cleanPath := filepath.Clean(rawPath)
	if !pathWithinRoot(cleanPath, cleanHome) && !pathWithinRoot(cleanPath, realHome) {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook auto transcript_path %q lies outside user home", tPath)}
	}
	if !pathWithinRoot(realPath, realHome) && !pathWithinRoot(realPath, cleanHome) {
		return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook auto transcript_path %q resolves outside user home", tPath)}
	}

	forbiddenSegs := map[string]bool{
		".ssh":      true,
		".aws":      true,
		".gnupg":    true,
		".kube":     true,
		".docker":   true,
		"keychains": true,
		".netrc":    true,
	}
	for _, p := range []string{cleanPath, realPath} {
		sl := filepath.ToSlash(p)
		for _, seg := range strings.Split(sl, "/") {
			if forbiddenSegs[strings.ToLower(seg)] {
				return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook auto transcript_path %q accesses restricted directory %q", tPath, seg)}
			}
		}
		if strings.Contains(strings.ToLower(sl), "/.config/gh/") {
			return &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("hook auto transcript_path %q accesses restricted directory .config/gh", tPath)}
		}
	}
	return nil
}

func pathWithinRoot(target, root string) bool {
	t := filepath.Clean(target)
	r := filepath.Clean(root)
	if runtime.GOOS == "windows" {
		t = strings.ToLower(t)
		r = strings.ToLower(r)
	}
	rel, err := filepath.Rel(r, t)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func buildWorkspacePreScreenNeedles(ws string) []string {
	ws = strings.TrimSpace(ws)
	if ws == "" {
		return nil
	}
	var raw []string
	addPath := func(p string) {
		p = filepath.Clean(p)
		if p == "" || p == "." || p == string(filepath.Separator) {
			return
		}
		sl := filepath.ToSlash(p)
		raw = append(raw, strings.ToLower(sl))
		enc := strings.NewReplacer("/", "-", "\\", "-", "_", "-", ".", "-").Replace(sl)
		if len(enc) >= 4 {
			raw = append(raw, strings.ToLower(enc))
		}
		base := filepath.Base(p)
		if len(base) >= 3 {
			raw = append(raw, strings.ToLower(base))
		}
	}
	addPath(ws)
	if real, err := filepath.EvalSymlinks(ws); err == nil && real != ws {
		addPath(real)
	}
	return dedupeStrings(raw)
}

func sortFilesByMtimeDesc(files []string) []string {
	if len(files) < 2 {
		return files
	}
	type fm struct {
		path  string
		mtime int64
	}
	items := make([]fm, len(files))
	for i, fp := range files {
		mt := int64(0)
		if st, err := os.Stat(fp); err == nil {
			mt = st.ModTime().UnixNano()
		}
		items[i] = fm{path: fp, mtime: mt}
	}
	slices.SortFunc(items, func(a, b fm) int {
		if a.mtime != b.mtime {
			if a.mtime > b.mtime {
				return -1
			}
			return 1
		}
		return strings.Compare(a.path, b.path)
	})
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.path
	}
	return out
}

func anyStringMatchesNeedles(vals, needles []string) bool {
	for _, v := range vals {
		lv := strings.ToLower(filepath.ToSlash(v))
		for _, n := range needles {
			if strings.Contains(lv, n) {
				return true
			}
		}
	}
	return false
}

func fileLikelyMentionsNeedles(fp string, needles []string) bool {
	lfp := strings.ToLower(filepath.ToSlash(fp))
	for _, n := range needles {
		if strings.Contains(lfp, n) {
			return true
		}
	}
	f, err := os.Open(fp)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 64<<10)
	n, _ := f.Read(buf)
	if n > 0 {
		head := strings.ToLower(string(buf[:n]))
		for _, needle := range needles {
			if strings.Contains(head, needle) {
				return true
			}
		}
	}
	return false
}
