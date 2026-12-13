package capture

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

const maxIngestStdinBytes = 16 << 20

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
	LookPath       func(string) (string, error)
	Now            func() time.Time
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

	// Load disposable spool index ONCE for the entire harvest run so dedup,
	// incremental attribution, and retention pruning avoid O(N) repeated JSON scans.
	idx, err := loadOrBuildSpoolIndex(sp, !opts.DryRun)
	if err != nil {
		return rep, err
	}
	idxDirty := false

	// 1. Tier A: Process host spool/inbox/.
	inboxRep, inboxAdded, err := processInboxWithIndex(sp, pol, now, opts.DryRun, idx)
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
	for _, desc := range loaded.Descriptors {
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
		cursors := loadAdapterCursors(sp, desc.Name)
		cursorsDirty := false
		capturedAny := false
		cleanFiles := 0
		errFiles := 0

		for _, fp := range files {
			if ctx.Err() != nil {
				return rep, ctx.Err()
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

			turns, nextCur, exErr := ExtractFileWithAdapter(desc, fp, prev, ExtractContext{}, now)
			if exErr != nil {
				rep.FilesSkipped++
				errFiles++
				continue
			}
			cleanFiles++
			if len(turns) > 0 {
				aRep.FilesUpdated++
				rep.FilesMatched++
				added, dupes, rCount, enqErr := enqueueTurnsWithIndex(sp, turns, "tier-c", desc.Name, fp, pol, now, opts.DryRun, idx)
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

	// 3. Discover entities & run per-turn attrib@1 projection.
	cat := DiscoverEntities(DiscoverOptions{
		UserHome:       opts.UserHome,
		UserConfig:     opts.UserConfig,
		HostConfigDir:  opts.HostConfigDir,
		HostDataDir:    opts.HostDataDir,
		ExtraLedgers:   opts.ExtraLedgers,
		ExtraWorkspace: opts.ExtraWorkspace,
	})

	if opts.DryRun {
		// Score both existing pending spool records and newly extracted dry-run records.
		aRep, _, aErr := attributeSpoolWithOptions(ctx, svc, sp, cat, now, true, opts.DueOnly, idx)
		if aErr != nil {
			return rep, aErr
		}
		for _, rec := range dryRunRecords {
			dec := cat.ScoreTurnWithProof(rec.Turn, rec.PathProof)
			aRep.RecordsEvaluated++
			if dec.TenantConflict {
				aRep.TenantConflicts++
				aRep.Unattributed++
			} else if len(dec.Matched) == 0 {
				aRep.Unattributed++
			} else {
				for _, m := range dec.Matched {
					if !m.Entity.Writable {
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
		aRep, aChanged, aErr := attributeSpoolWithOptions(ctx, svc, sp, cat, now, false, opts.DueOnly, idx)
		if aErr != nil {
			return rep, aErr
		}
		if aChanged {
			idxDirty = true
		}
		rep.Attribution = aRep
	}

	rep.TurnsAppended = rep.Attribution.ProjectedTurns
	rep.TurnsReplayed = rep.Attribution.ReplayedTurns
	rep.Sessions = rep.Attribution.Sessions

	// 4. Spool retention pruning (7d projected / 90d unattributed, including @host unattributed_inbox).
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
	if !opts.DryRun && idxDirty {
		_ = saveSpoolIndex(sp, idx)
	}
	rep.Prune = pruneRep
	return rep, nil
}

// IngestHook executes Tier B (`sula-bio ingest --hook <adapter>`): reads standard
// hook JSON from r (transcript_path, cwd, session_id, workspace_uris), validates
// the adapter via trust@1, incrementally extracts into host spool, and runs attrib@1.
func IngestHook(ctx context.Context, svc *bio.Service, adapterName string, r io.Reader, opts HarvestOptions) (HarvestReport, error) {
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

	var payload HookPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return HarvestReport{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: "invalid hook JSON payload: " + err.Error()}
	}
	if strings.TrimSpace(payload.TranscriptPath) == "" {
		return HarvestReport{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: "hook payload requires transcript_path"}
	}
	if payload.EnvEntity == "" {
		payload.EnvEntity = strings.TrimSpace(os.Getenv("SULA_BIO_ENTITY"))
	}

	loaded, err := LoadAdapters(opts.HostConfigDir, opts.ExtraTrust...)
	if err != nil {
		return HarvestReport{}, err
	}
	desc, err := loaded.FindAdapter(adapterName)
	if err != nil {
		return HarvestReport{}, err
	}

	sp, err := ResolveSpoolPaths(opts.HostDataDir, opts.UserHome)
	if err != nil {
		return HarvestReport{}, err
	}

	dep := CheckAdapterRequires(desc, opts.LookPath)
	cursors := loadAdapterCursors(sp, desc.Name)
	// S1-4: Validate raw transcript_path BEFORE filepath.Clean so raw ".." components are rejected!
	if err := validateHookTranscriptPath(payload.TranscriptPath, desc, loaded.Descriptors, opts); err != nil {
		return HarvestReport{}, err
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
	added, dupes, redCount, err := EnqueueTurns(sp, turns, "tier-b", desc.Name, tPath, pol, now, opts.DryRun)
	if err != nil {
		return HarvestReport{}, err
	}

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
		aRep, aErr := AttributeSpool(ctx, svc, sp, cat, now, false)
		if aErr != nil {
			return rep, aErr
		}
		rep.Attribution = aRep
	}
	rep.TurnsAppended = rep.Attribution.ProjectedTurns
	rep.TurnsReplayed = rep.Attribution.ReplayedTurns
	rep.Sessions = rep.Attribution.Sessions
	return rep, nil
}

// IngestStream ingests direct sula-bio/turn@1 JSON/JSONL or OTLP-JSON from r
// into host spool and runs attrib@1 projection.
func IngestStream(ctx context.Context, svc *bio.Service, r io.Reader, opts HarvestOptions) (HarvestReport, error) {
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

	added, _, redCount, err := EnqueueTurns(sp, turns, "tier-b", kind, "stdin", pol, now, opts.DryRun)
	if err != nil {
		return HarvestReport{}, err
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
		aRep, aErr := AttributeSpool(ctx, svc, sp, cat, now, false)
		if aErr != nil {
			return rep, aErr
		}
		rep.Attribution = aRep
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
