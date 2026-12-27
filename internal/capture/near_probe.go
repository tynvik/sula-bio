package capture

import (
	"context"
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

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// NearProbeMaxFilesPerStream caps per-stream unharvested files inspected in one read-only probe.
	NearProbeMaxFilesPerStream = 12

	// NearProbeMaxTotalBytes caps total delta bytes read across one read-only probe (4 MiB).
	NearProbeMaxTotalBytes int64 = 4 << 20

	// NearProbeTimeout bounds total latency for one read-only near-field probe (500ms).
	NearProbeTimeout = 500 * time.Millisecond
)

// ScannedAdapterFile holds read-only metadata and cursor state for one
// discovered adapter file within a single describe/health request.
type ScannedAdapterFile struct {
	Path      string
	Size      int64
	Mtime     time.Time
	Cursor    AdapterFileCursor
	HasCursor bool
}

// ScannedAdapter holds one enabled adapter's read-only file discovery snapshot
// for a single request.
type ScannedAdapter struct {
	Descriptor   AdapterDescriptor
	Degraded     bool
	HadStatError bool
	Files        []ScannedAdapterFile
}

// AdapterScanCache holds a strictly read-only, request-scoped concurrent scan
// of all enabled capture adapters so EvaluateCaptureHealth and
// ProbeNearFieldReadOnly within one describe call share one filesystem walk.
type AdapterScanCache struct {
	Loaded   LoadedAdapters
	Adapters []ScannedAdapter
	ByName   map[string]ScannedAdapter
}

// BuildAdapterScanCache discovers and stats all enabled adapter files once in
// parallel (strictly read-only, zero disk writes).
func BuildAdapterScanCache(hostConfigDir, hostDataDir, userHome string) *AdapterScanCache {
	if userHome == "" && hostConfigDir == "" && hostDataDir == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			userHome = uh
		}
	}
	if hostConfigDir == "" && userHome != "" {
		hostConfigDir = store.DefaultConfigDir(userHome)
	}
	sp, spErr := ResolveSpoolPaths(hostDataDir, userHome)
	loaded, lErr := LoadAdapters(hostConfigDir)
	if lErr != nil {
		return nil
	}

	var enabled []AdapterDescriptor
	for _, desc := range loaded.Descriptors {
		if desc.Disabled || len(desc.Paths) == 0 {
			continue
		}
		enabled = append(enabled, desc)
	}
	results := make([]ScannedAdapter, len(enabled))
	if len(enabled) > 0 {
		var wg sync.WaitGroup
		wg.Add(len(enabled))
		for i, desc := range enabled {
			go func(idx int, d AdapterDescriptor) {
				defer wg.Done()
				sa := ScannedAdapter{
					Descriptor: d,
					Degraded:   CheckAdapterRequires(d, nil).Degraded,
				}
				files := DiscoverAdapterFiles(d, userHome)
				if len(files) > 0 {
					var cursors AdapterCursorStore
					if spErr == nil {
						cursors = loadAdapterCursors(sp, d.Name)
					}
					sa.Files = make([]ScannedAdapterFile, 0, len(files))
					for _, fp := range files {
						st, sErr := os.Stat(fp)
						if sErr != nil {
							sa.HadStatError = true
							continue
						}
						if st.IsDir() {
							continue
						}
						cur, hasCur := lookupAdapterCursor(cursors, fp)
						sa.Files = append(sa.Files, ScannedAdapterFile{
							Path:      fp,
							Size:      st.Size(),
							Mtime:     st.ModTime().UTC(),
							Cursor:    cur,
							HasCursor: hasCur,
						})
					}
				}
				results[idx] = sa
			}(i, desc)
		}
		wg.Wait()
	}

	byName := make(map[string]ScannedAdapter, len(results))
	for _, sa := range results {
		byName[sa.Descriptor.Name] = sa
	}
	return &AdapterScanCache{
		Loaded:   loaded,
		Adapters: results,
		ByName:   byName,
	}
}

// NearProbeOptions configures a strictly read-only in-memory near-field delta probe.
type NearProbeOptions struct {
	EntityID         string
	EntityRoot       string // canonical workspace root of the target entity
	LedgerDir        string // <entity_root>/.sula-bio
	UserHome         string
	HostConfigDir    string
	HostDataDir      string
	ExcludeSessionID string
	Policy           redact.Policy
	Now              time.Time
	MaxTotalBytes    int64             // optional override (defaults to NearProbeMaxTotalBytes)
	Timeout          time.Duration     // optional override (defaults to NearProbeTimeout)
	ScanCache        *AdapterScanCache // optional request-scoped read-only scan shared with health check
}

// ProbeNearFieldReadOnly inspects declarative adapter source files against saved
// byte cursors strictly in memory (zero disk writes, zero cursor mutations).
// It returns 3-state stream watermarks ("synced" | "lag" | "unseen") plus any
// unharvested tail sessions attributable to the target entity within 72 hours.
func ProbeNearFieldReadOnly(ctx context.Context, opts NearProbeOptions) bio.NearFieldSnapshot {
	now := opts.Now.UTC()
	if opts.Now.IsZero() {
		now = time.Now().UTC()
	}
	if opts.UserHome == "" && opts.HostConfigDir == "" && opts.HostDataDir == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			opts.UserHome = uh
		}
	}
	if opts.HostConfigDir == "" && opts.UserHome != "" {
		opts.HostConfigDir = store.DefaultConfigDir(opts.UserHome)
	}

	maxTotalBytes := opts.MaxTotalBytes
	if maxTotalBytes <= 0 {
		maxTotalBytes = NearProbeMaxTotalBytes
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = NearProbeTimeout
	}

	var snap bio.NearFieldSnapshot
	sp, err := ResolveSpoolPaths(opts.HostDataDir, opts.UserHome)
	if err != nil {
		return snap
	}
	scanCache := opts.ScanCache
	if scanCache == nil {
		scanCache = BuildAdapterScanCache(opts.HostConfigDir, opts.HostDataDir, opts.UserHome)
	}
	if scanCache == nil {
		return snap
	}

	// Start the probe budget after adapter scan cache construction so callers
	// without a pre-built ScanCache match the MCP path and one-time adapter
	// discovery/PATH probes do not starve tail reading on slower filesystems.
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cutoff72h := now.Add(-bio.NearWindowDuration)
	fpHasher := sha256.New()
	var totalBytesRead int64

	// Lazily initialize entity catalog only when at least one recent file has unharvested bytes.
	// Use LazyRegistry so hosts with dozens of registered ledgers only open/hydrate ledgers
	// actually referenced by unharvested turns (preserving 100% tenant isolation).
	var cat *EntityCatalog
	getCatalog := func() *EntityCatalog {
		if cat == nil {
			var extra []string
			if opts.LedgerDir != "" {
				extra = append(extra, opts.LedgerDir)
			}
			cat = DiscoverEntities(DiscoverOptions{
				UserHome:      opts.UserHome,
				HostConfigDir: opts.HostConfigDir,
				HostDataDir:   opts.HostDataDir,
				ExtraLedgers:  extra,
				LazyRegistry:  true,
			})
		}
		return cat
	}

	// Lazily inspect previously spooled cross-tenant conflicts only when a file has a non-zero
	// cursor offset AND health.json reports active cross-tenant conflict residue (zero extra I/O
	// on clean hosts, strictly read-only).
	var conflictedSIDsLoaded bool
	var conflictedSIDs map[string]bool
	isPreviouslyConflictedSID := func(sid string) bool {
		if sid == "" {
			return false
		}
		if !conflictedSIDsLoaded {
			conflictedSIDsLoaded = true
			hs := LoadHealthState(sp)
			if hs.HostResidue.Conflict > 0 {
				conflictedSIDs = loadConflictedSessionIDsReadOnly(sp)
			}
		}
		return conflictedSIDs[sid]
	}

	for _, sa := range scanCache.Adapters {
		desc := sa.Descriptor
		if desc.Disabled || len(desc.Paths) == 0 {
			continue
		}
		if sa.Degraded {
			snap.Watermarks = append(snap.Watermarks, bio.NearWatermark{
				Stream: desc.Name,
				State:  "unseen",
			})
			_, _ = fmt.Fprintf(fpHasher, "wm:%s:unseen\n", desc.Name)
			continue
		}

		if len(sa.Files) == 0 && !sa.HadStatError {
			snap.Watermarks = append(snap.Watermarks, bio.NearWatermark{
				Stream: desc.Name,
				State:  "unseen",
			})
			_, _ = fmt.Fprintf(fpHasher, "wm:%s:unseen\n", desc.Name)
			continue
		}

		type recentFile struct {
			path       string
			size       int64
			deltaBytes int64
			mtime      time.Time
			prev       AdapterFileCursor
		}
		var unharvested []recentFile
		maxLagMins := 0
		hadReadBlocked := sa.HadStatError

		for _, sf := range sa.Files {
			mt := sf.Mtime
			if mt.Before(cutoff72h) {
				continue
			}
			prev := sf.Cursor
			effectivePrev := prev
			var deltaBytes int64
			if sf.Size < prev.Offset {
				// File was truncated or rewritten: read from offset 0 in memory.
				effectivePrev = AdapterFileCursor{}
				deltaBytes = sf.Size
			} else if sf.Size > prev.Offset {
				deltaBytes = sf.Size - prev.Offset
			}
			if deltaBytes > 0 {
				lag := int(now.Sub(mt).Minutes())
				if lag < 1 {
					lag = 1
				}
				if lag > maxLagMins {
					maxLagMins = lag
				}
				unharvested = append(unharvested, recentFile{
					path:       sf.Path,
					size:       sf.Size,
					deltaBytes: deltaBytes,
					mtime:      mt,
					prev:       effectivePrev,
				})
			}
		}

		if len(unharvested) == 0 {
			if hadReadBlocked {
				snap.Watermarks = append(snap.Watermarks, bio.NearWatermark{
					Stream:     desc.Name,
					State:      "lag",
					LagMinutes: max(1, maxLagMins),
				})
				_, _ = fmt.Fprintf(fpHasher, "wm:%s:lag:%d\n", desc.Name, max(1, maxLagMins))
			} else {
				snap.Watermarks = append(snap.Watermarks, bio.NearWatermark{
					Stream: desc.Name,
					State:  "synced",
				})
				_, _ = fmt.Fprintf(fpHasher, "wm:%s:synced\n", desc.Name)
			}
			continue
		}

		slices.SortFunc(unharvested, func(a, b recentFile) int {
			if !a.mtime.Equal(b.mtime) {
				if a.mtime.After(b.mtime) {
					return -1
				}
				return 1
			}
			return strings.Compare(a.path, b.path)
		})
		truncated := false
		if len(unharvested) > NearProbeMaxFilesPerStream {
			truncated = true
			unharvested = unharvested[:NearProbeMaxFilesPerStream]
		}

		rawPaths := make([]string, len(unharvested))
		for i, uf := range unharvested {
			rawPaths[i] = uf.path
		}
		agySeeds := hydrateAgyMetadataBatch(probeCtx, rawPaths, false, nil)
		ec := getCatalog()

		for _, uf := range unharvested {
			if probeCtx.Err() != nil {
				truncated = true
				break
			}
			if totalBytesRead+uf.deltaBytes > maxTotalBytes {
				truncated = true
				continue
			}
			totalBytesRead += uf.deltaBytes
			seed := agySeeds[filepath.Clean(uf.path)]
			// ProbeNearFieldReadOnly already ran read-only batch metadata hydration
			// (without sqlite3 subprocesses); prevent ExtractFileWithAdapter from
			// re-spawning per-file sqlite3 subprocesses or re-reading history.jsonl.
			seed.SkipFallbackHydration = true
			turns, _, exErr := ExtractFileWithAdapter(desc, uf.path, uf.prev, seed, now)
			if exErr != nil {
				hadReadBlocked = true
				continue
			}
			if len(turns) == 0 {
				continue
			}

			var (
				matchedHuman      int
				matchedOps        int
				lastQuote         string
				lastAt            time.Time
				title             string
				sid               string
				sessionConflicted bool
				anchors           = map[string]float64{}
				asstSeen          = map[string]bool{}
			)

			decCache := make(map[string]AttributionDecision, 4)
			hasWitness := ec.WitnessIdx != nil && len(ec.WitnessIdx.Intervals) > 0
			for _, t := range turns {
				var dec AttributionDecision
				var decOK bool
				var cacheKey string
				if !hasWitness {
					cacheKey = nearTurnAttribCacheKey(t)
					dec, decOK = decCache[cacheKey]
				}
				if !decOK {
					proof := buildSpoolPathProofWithHome(t, opts.UserHome)
					dec = ec.ScoreTurnWithContext(t, proof, now, now)
					if !hasWitness {
						decCache[cacheKey] = dec
					}
				}
				projectable, tenantConflict := nearTurnProjectionStatus(dec, opts.EntityID)
				if tenantConflict {
					// Fail closed for the entire conversation tail: a session that crosses
					// tenant boundaries shares conversation-level metadata (Title/context)
					// and must not surface any quote, title, or anchor in near-field.
					sessionConflicted = true
					break
				}
				if !projectable {
					continue
				}
				if sid == "" && t.ConversationID != "" {
					sid = formatProjectedSessionID(t.Client, t.ConversationID)
				}
				if title == "" && strings.TrimSpace(t.Title) != "" {
					title = strings.TrimSpace(t.Title)
				}

				rawText := joinTurnPartsText(t)
				role := strings.ToLower(strings.TrimSpace(t.Role))
				if role == "assistant" {
					for _, a := range bio.ExtractTextAnchors(rawText) {
						asstSeen[a] = true
					}
					for _, a := range bio.ExtractConceptAnchors(LimitUTF8Safe(rawText, 1024), bio.ConceptAnchorOptions{IncludeBodyTerms: true, MaxTerms: 6}) {
						asstSeen[a] = true
					}
					continue
				}
				if role != "user" {
					continue
				}
				clean, ok := bio.CleanHumanUtterance(rawText)
				if !ok {
					continue
				}
				matchedHuman++
				inferredScope := InferPerTurnScope(t, opts.EntityID, ec)
				if bio.IsOpsScope(inferredScope) {
					matchedOps++
				}
				ts := uf.mtime
				if parsedTS, pErr := time.Parse(time.RFC3339Nano, strings.TrimSpace(t.TS)); pErr == nil {
					ts = parsedTS.UTC()
				} else if parsedTS2, pErr2 := time.Parse(time.RFC3339, strings.TrimSpace(t.TS)); pErr2 == nil {
					ts = parsedTS2.UTC()
				}
				if ts.After(lastAt) {
					lastAt = ts
				}
				lastQuote = clean

				for _, a := range bio.ExtractTextAnchors(clean) {
					w := 1.0
					if asstSeen[a] {
						w = 0.5
					}
					if w > anchors[a] {
						anchors[a] = w
					}
				}
				for _, a := range bio.ExtractConceptAnchors(LimitUTF8Safe(clean, 1024), bio.ConceptAnchorOptions{IncludeBodyTerms: true, MaxTerms: 6}) {
					w := 1.0
					if asstSeen[a] {
						w = 0.5
					}
					if w > anchors[a] {
						anchors[a] = w
					}
				}
			}

			if sessionConflicted || matchedHuman == 0 || sid == "" || sid == opts.ExcludeSessionID {
				continue
			}
			if uf.prev.Offset > 0 && isPreviouslyConflictedSID(sid) {
				continue
			}
			if opts.Policy.ID() != "" {
				lastQuote = opts.Policy.Redact(lastQuote).Text
				title = opts.Policy.Redact(title).Text
			}
			scope := "self"
			if matchedOps*2 > matchedHuman {
				scope = "ops"
			}
			_, _ = fmt.Fprintf(fpHasher, "tail:%s:%s:%s:%d:%d:%d:%d:%q:%q\n",
				sid, desc.Client, scope, uf.size, uf.mtime.UnixNano(), matchedHuman, lastAt.UnixNano(), title, lastQuote)
			if len(anchors) > 0 {
				aKeys := make([]string, 0, len(anchors))
				for k := range anchors {
					aKeys = append(aKeys, k)
				}
				slices.Sort(aKeys)
				for _, k := range aKeys {
					_, _ = fmt.Fprintf(fpHasher, "a:%s:%.2f\n", k, anchors[k])
				}
			}
			snap.Sessions = append(snap.Sessions, bio.NearSessionCandidate{
				SessionID:      sid,
				Client:         desc.Client,
				Scope:          scope,
				Title:          title,
				HumanTurns:     matchedHuman,
				LastTurnAt:     lastAt,
				LastHumanQuote: lastQuote,
				Anchors:        anchors,
				Uncommitted:    true,
			})
		}

		// Watermark semantics (A5): only report "lag" when backlog files were truncated,
		// byte/timeout budgets were hit, or reads/parses failed. Fully read tails are "synced".
		if truncated || hadReadBlocked || probeCtx.Err() != nil {
			snap.Watermarks = append(snap.Watermarks, bio.NearWatermark{
				Stream:     desc.Name,
				State:      "lag",
				LagMinutes: max(1, maxLagMins),
			})
			_, _ = fmt.Fprintf(fpHasher, "wm:%s:lag:%d\n", desc.Name, max(1, maxLagMins))
		} else {
			snap.Watermarks = append(snap.Watermarks, bio.NearWatermark{
				Stream: desc.Name,
				State:  "synced",
			})
			_, _ = fmt.Fprintf(fpHasher, "wm:%s:synced\n", desc.Name)
		}
	}

	sum := fpHasher.Sum(nil)
	snap.Fingerprint = hex.EncodeToString(sum[:16])
	return snap
}

func nearTurnAttribCacheKey(t TurnV1) string {
	var b strings.Builder
	b.WriteString(t.CWD)
	b.WriteByte('\x00')
	b.WriteString(t.EnvEntity)
	b.WriteByte('\x00')
	b.WriteString(extractTurnBranch(t))
	b.WriteByte('\x01')
	for _, u := range t.WorkspaceURIs {
		b.WriteString(u)
		b.WriteByte('\x00')
	}
	b.WriteByte('\x02')
	for _, p := range t.PathsTouched {
		b.WriteString(p)
		b.WriteByte('\x00')
	}
	return b.String()
}

// nearTurnProjectionStatus enforces the invariant that near-field visibility is
// never wider than normal attrib@1 spool projection: cross-tenant conflicts
// (SPEC-1.0 §7.4, E_TENANT_ISOLATION), non-projected statuses (ownerless,
// unowned, unresolved), and non-writable target ledgers are strictly excluded.
func nearTurnProjectionStatus(dec AttributionDecision, targetEntityID string) (projectable bool, tenantConflict bool) {
	if dec.TenantConflict || dec.Status == SpoolStatusUnattributedTenantConflict {
		return false, true
	}
	if dec.Status != SpoolStatusProjected || len(dec.Matched) == 0 {
		return false, false
	}
	for _, m := range dec.Matched {
		if m.Entity.EntityID == targetEntityID {
			return m.Entity.Writable, false
		}
	}
	return false, false
}

// loadConflictedSessionIDsReadOnly scans sp.Unattributed strictly read-only to
// identify sessions that already recorded a cross-tenant conflict in an earlier
// harvested segment before the current adapter cursor offset.
func loadConflictedSessionIDsReadOnly(sp SpoolPaths) map[string]bool {
	out := map[string]bool{}
	if sp.Unattributed == "" {
		return out
	}
	entries, err := os.ReadDir(sp.Unattributed)
	if err != nil {
		return out
	}
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		raw, rErr := store.ReadRegular(filepath.Join(sp.Unattributed, de.Name()))
		if rErr != nil {
			continue
		}
		var rec struct {
			Status string `json:"status"`
			Turn   struct {
				Client         string `json:"client"`
				ConversationID string `json:"conversation_id"`
			} `json:"turn"`
		}
		if json.Unmarshal(raw, &rec) != nil {
			continue
		}
		if rec.Status != SpoolStatusUnattributedTenantConflict {
			continue
		}
		if sid := formatProjectedSessionID(rec.Turn.Client, rec.Turn.ConversationID); sid != "" {
			out[sid] = true
		}
	}
	return out
}

func formatProjectedSessionID(client, convID string) string {
	c := strings.TrimSpace(client)
	id := strings.TrimSpace(convID)
	if c != "" && id != "" && !strings.HasPrefix(id, c+"-") {
		cand := c + "-" + id
		if bio.IsSessionID(cand) {
			return cand
		}
	}
	return id
}

func joinTurnPartsText(t TurnV1) string {
	var parts []string
	for _, p := range t.ContentParts {
		if p.Text != "" {
			parts = append(parts, p.Text)
		}
	}
	return strings.Join(parts, "\n")
}

// LimitUTF8Safe truncates s to at most maxBytes on a valid UTF-8 boundary.
func LimitUTF8Safe(s string, maxBytes int) string {
	return bio.LimitUTF8(s, maxBytes)
}

// InferPerTurnScope classifies an un-scoped turn projected into a personal primary ledger
// as either "self" or "ops:<repo>" when its CWD or touched paths fall inside a distinct repository.
func InferPerTurnScope(t TurnV1, targetEntityID string, cat *EntityCatalog) string {
	if strings.TrimSpace(t.Scope) != "" {
		return strings.TrimSpace(t.Scope)
	}
	if cat == nil {
		return ""
	}
	var probePaths []string
	if t.CWD != "" {
		probePaths = append(probePaths, t.CWD)
	}
	probePaths = append(probePaths, t.PathsTouched...)
	for _, rawP := range probePaths {
		cleanP := filepath.Clean(strings.TrimPrefix(strings.TrimSpace(rawP), "file://"))
		if cleanP == "" || cleanP == "." {
			continue
		}
		for _, ent := range cat.List {
			if ent.IsHost || ent.EntityID == targetEntityID || ent.EntityRoot == "" {
				continue
			}
			if cleanP == ent.EntityRoot || strings.HasPrefix(cleanP, ent.EntityRoot+string(os.PathSeparator)) {
				slug := sanitizeScopeSlug(filepath.Base(ent.EntityRoot))
				if slug != "" {
					return "ops:" + slug
				}
				return "ops"
			}
		}
	}
	return ""
}

// InferTurnScopeAgainstEntityRoot classifies an un-scoped turn projected into a personal
// primary ledger as "ops:<repo>" when its CWD or touched paths fall inside a sibling repository.
func InferTurnScopeAgainstEntityRoot(t TurnV1, entityRoot, userHome string) string {
	if strings.TrimSpace(t.Scope) != "" {
		return strings.TrimSpace(t.Scope)
	}
	entityRoot = filepath.Clean(strings.TrimSpace(entityRoot))
	if entityRoot == "" || entityRoot == "." {
		return ""
	}
	projectsParent := filepath.Dir(entityRoot)
	var probePaths []string
	if t.CWD != "" {
		probePaths = append(probePaths, t.CWD)
	}
	probePaths = append(probePaths, t.PathsTouched...)
	for _, rawP := range probePaths {
		cleanP := filepath.Clean(strings.TrimPrefix(strings.TrimSpace(rawP), "file://"))
		if cleanP == "" || cleanP == "." || cleanP == entityRoot || strings.HasPrefix(cleanP, entityRoot+string(os.PathSeparator)) {
			continue
		}
		if projectsParent != "" && projectsParent != "/" && strings.HasPrefix(cleanP, projectsParent+string(os.PathSeparator)) {
			rel, err := filepath.Rel(projectsParent, cleanP)
			if err == nil && rel != "" && !strings.HasPrefix(rel, "..") {
				repoName, _, _ := strings.Cut(rel, string(os.PathSeparator))
				if slug := sanitizeScopeSlug(repoName); slug != "" {
					return "ops:" + slug
				}
				return "ops"
			}
		}
	}
	return ""
}

func sanitizeScopeSlug(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		case r == '-' || r == '_':
			b.WriteByte('-')
		}
		if b.Len() >= 24 {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}
