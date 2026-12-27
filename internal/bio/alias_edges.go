package bio

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/store"
)

var aliasEdgeMu sync.Mutex

const (
	AliasEdgesFormat      = "sula-bio/local-alias@1"
	AliasEdgesDirName     = "alias-v1"
	AliasEdgesFileName    = "edges.jsonl"
	AliasMaxEdges         = 4096
	AliasMaxMCPSessions   = 8
	AliasMaxMatchesPerCue = 3
	AliasExpiryDays       = 180
	AliasWeightSingleProc = 0.3
	AliasWeightMultiProc  = 0.6
)

// AliasEdge records an auditable, derived cue->session shortcut stored strictly
// in the owning vault's PrivateRoot/local/alias-v1/edges.jsonl (P3.1/P3.4).
// Alias edges carry zero authority, never relay in splat diffusion, and never affect degField.
type AliasEdge struct {
	ID          string   `json:"id"` // first 16 hex of sha256(cue + "\x00" + sid)
	Cue         string   `json:"cue"`
	SID         string   `json:"sid"`
	FirstAt     int64    `json:"first_at"`
	LastAt      int64    `json:"last_at"`
	MCPSessions []string `json:"mcp_sessions"` // random per-process IDs, max 8
}

type aliasEdgeLine struct {
	Format string `json:"format,omitempty"`
	AliasEdge
}

// Weight returns 0.3 for a single MCP process, rising to 0.6 after >= 2 distinct MCP processes (P3.4).
func (e AliasEdge) Weight() float64 {
	if len(e.MCPSessions) >= 2 {
		return AliasWeightMultiProc
	}
	return AliasWeightSingleProc
}

// ComputeAliasEdgeID returns the deterministic 16-hex ID sha256(normCue + "\x00" + sid)[:16] (P3.1).
func ComputeAliasEdgeID(cue, sid string) string {
	norm := NormalizeRecallText(strings.TrimSpace(cue))
	sum := sha256.Sum256([]byte(norm + "\x00" + strings.TrimSpace(sid)))
	return hex.EncodeToString(sum[:8])
}

// AliasV1Path returns PrivateRoot/local/alias-v1/edges.jsonl for h, or "" if PrivatePath is unavailable (Lock 3 P2).
func AliasV1Path(h *store.Home) string {
	if h == nil || h.PrivatePath() == "" {
		return ""
	}
	return filepath.Join(h.PrivatePath(), "local", AliasEdgesDirName, AliasEdgesFileName)
}

// LoadAliasEdges reads all non-expired AliasEdges from h strictly read-only.
// Missing file is not an error. Rejects symlinks cleanly.
func LoadAliasEdges(h *store.Home, now time.Time) ([]AliasEdge, error) {
	p := AliasV1Path(h)
	if p == "" {
		return nil, nil
	}
	st, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return nil, fail(ErrFSUnsafe, "alias-v1/edges.jsonl must be a regular file")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var cutoff int64
	if !now.IsZero() {
		cutoff = now.UTC().Unix() - AliasExpiryDays*86400
	}
	byID := map[string]AliasEdge{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 16*1024), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec aliasEdgeLine
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		if rec.Format != "" && rec.Format != AliasEdgesFormat {
			continue
		}
		if rec.ID == "" || rec.Cue == "" || rec.SID == "" {
			continue
		}
		if rec.ID != ComputeAliasEdgeID(rec.Cue, rec.SID) {
			continue
		}
		if cutoff > 0 && rec.LastAt > 0 && rec.LastAt < cutoff {
			continue
		}
		// Dedupe and cap MCPSessions on load so hand-edited duplicates cannot forge multi-proc weight.
		if len(rec.MCPSessions) > 1 {
			dedup := make([]string, 0, min(len(rec.MCPSessions), AliasMaxMCPSessions))
			for _, ms := range rec.MCPSessions {
				if ms != "" && !slices.Contains(dedup, ms) {
					dedup = append(dedup, ms)
					if len(dedup) >= AliasMaxMCPSessions {
						break
					}
				}
			}
			rec.MCPSessions = dedup
		}
		byID[rec.ID] = rec.AliasEdge
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	out := make([]AliasEdge, 0, len(byID))
	for _, e := range byID {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b AliasEdge) int {
		if a.LastAt != b.LastAt {
			if a.LastAt > b.LastAt {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// RecordAliasEdge upserts one AliasEdge strictly inside the owning vault h (P3.4),
// enforcing 180-day expiry, max 8 distinct MCP process IDs, and the 4096-edge cap
// (evicting oldest LastAt). Never writes to any other vault.
func RecordAliasEdge(h *store.Home, cue, sid, mcpSessionID string, now time.Time) (AliasEdge, error) {
	if h == nil {
		return AliasEdge{}, errors.New("nil home")
	}
	p := AliasV1Path(h)
	if p == "" {
		return AliasEdge{}, fail(ErrFSUnsafe, "alias-v1 requires private vault storage")
	}
	normCue := NormalizeRecallText(strings.TrimSpace(cue))
	sid = strings.TrimSpace(sid)
	if normCue == "" || sid == "" {
		return AliasEdge{}, fail(ErrInvalidInput, "alias edge requires non-empty cue and sid")
	}
	if utf8.RuneCountInString(normCue) > MaxFacetAltRunes {
		return AliasEdge{}, fail(ErrInvalidInput, fmt.Sprintf("alias edge cue exceeds %d runes", MaxFacetAltRunes))
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUnix := now.UTC().Unix()
	id := ComputeAliasEdgeID(normCue, sid)

	// Lock 3 P2: Serialize concurrent read-modify-write across goroutines and MCP processes
	// using an exclusive lockfile in PrivateRoot/local/alias-v1/ (works even when bio_recall
	// bound h read-only, while respecting purge_in_progress markers).
	aliasEdgeMu.Lock()
	defer aliasEdgeMu.Unlock()

	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return AliasEdge{}, err
	}
	lockPath := filepath.Join(dir, ".edges.lock")
	var lockRnd [8]byte
	_, _ = rand.Read(lockRnd[:])
	lockOwnerTok := hex.EncodeToString(lockRnd[:])
	var lf *os.File
	var lockErr error
	for attempt := 0; attempt < 40; attempt++ {
		lf, lockErr = os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if lockErr == nil {
			break
		}
		if st, sErr := os.Stat(lockPath); sErr == nil && st.ModTime().Before(time.Now().Add(-60*time.Second)) {
			_ = os.Remove(lockPath)
			continue
		}
		time.Sleep(25 * time.Millisecond)
	}
	if lockErr != nil {
		return AliasEdge{}, fmt.Errorf("acquire alias-v1 lock: %w", lockErr)
	}
	if _, wErr := lf.WriteString(lockOwnerTok); wErr != nil {
		_ = lf.Close()
		_ = os.Remove(lockPath)
		return AliasEdge{}, fmt.Errorf("write alias-v1 lock token: %w", wErr)
	}
	_ = lf.Close()
	defer func() {
		// Lock 3 R2 P2: Verify lockfile owner token before removing to avoid deleting another holder's lock.
		if raw, rErr := os.ReadFile(lockPath); rErr == nil && strings.TrimSpace(string(raw)) == lockOwnerTok {
			_ = os.Remove(lockPath)
		}
	}()

	if hasPurgeInProgressMarker(h) {
		return AliasEdge{}, fail(ErrPurgeIncomplete, "unfinished purge in progress")
	}

	edges, err := LoadAliasEdges(h, now)
	if err != nil {
		return AliasEdge{}, err
	}
	byID := make(map[string]AliasEdge, len(edges)+1)
	for _, e := range edges {
		byID[e.ID] = e
	}

	edge, exists := byID[id]
	if !exists {
		edge = AliasEdge{
			ID:      id,
			Cue:     normCue,
			SID:     sid,
			FirstAt: nowUnix,
			LastAt:  nowUnix,
		}
	} else {
		edge.LastAt = nowUnix
		if edge.FirstAt <= 0 || nowUnix < edge.FirstAt {
			edge.FirstAt = nowUnix
		}
	}
	if mcpSessionID != "" && !slices.Contains(edge.MCPSessions, mcpSessionID) {
		if len(edge.MCPSessions) < AliasMaxMCPSessions {
			edge.MCPSessions = append(edge.MCPSessions, mcpSessionID)
		}
	}
	byID[id] = edge

	list := make([]AliasEdge, 0, len(byID))
	cutoff := nowUnix - AliasExpiryDays*86400
	for _, e := range byID {
		if e.LastAt >= cutoff {
			list = append(list, e)
		}
	}
	// Evict oldest LastAt if exceeding 4096 edges (P3.4).
	slices.SortFunc(list, func(a, b AliasEdge) int {
		if a.LastAt != b.LastAt {
			if a.LastAt > b.LastAt {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	if len(list) > AliasMaxEdges {
		list = list[:AliasMaxEdges]
	}

	var buf bytes.Buffer
	for _, e := range list {
		raw, mErr := json.Marshal(aliasEdgeLine{Format: AliasEdgesFormat, AliasEdge: e})
		if mErr != nil {
			return AliasEdge{}, mErr
		}
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := p + ".tmp." + hex.EncodeToString(rnd[:])
	if err := writeFileFsync(tmp, buf.Bytes()); err != nil {
		_ = os.Remove(tmp)
		return AliasEdge{}, err
	}
	// Lock 3 R2 P2: Re-check purge_in_progress right before final rename.
	if hasPurgeInProgressMarker(h) {
		_ = os.Remove(tmp)
		return AliasEdge{}, fail(ErrPurgeIncomplete, "unfinished purge in progress")
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return AliasEdge{}, err
	}
	_ = fsyncFile(dir)
	return edge, nil
}

// MatchAliasEdges returns up to 3 active AliasEdges whose normalized Cue equals cue (P3.4).
func MatchAliasEdges(h *store.Home, cue string, now time.Time) []AliasEdge {
	norm := NormalizeRecallText(strings.TrimSpace(cue))
	if norm == "" || h == nil {
		return nil
	}
	edges, err := LoadAliasEdges(h, now)
	if err != nil || len(edges) == 0 {
		return nil
	}
	var matched []AliasEdge
	for _, e := range edges {
		if e.Cue == norm {
			matched = append(matched, e)
		}
	}
	slices.SortFunc(matched, func(a, b AliasEdge) int {
		qa, qb := quantizeScore(a.Weight()), quantizeScore(b.Weight())
		if qa != qb {
			if qa > qb {
				return -1
			}
			return 1
		}
		if a.LastAt != b.LastAt {
			if a.LastAt > b.LastAt {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	if len(matched) > AliasMaxMatchesPerCue {
		matched = matched[:AliasMaxMatchesPerCue]
	}
	return matched
}

// LookupAliasEdge finds one AliasEdge by exact ID (for bio_trace alias:<id>, P3.4).
func LookupAliasEdge(h *store.Home, id string, now time.Time) (AliasEdge, bool, error) {
	id = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(id), "alias:"))
	if id == "" || h == nil {
		return AliasEdge{}, false, nil
	}
	edges, err := LoadAliasEdges(h, now)
	if err != nil {
		return AliasEdge{}, false, err
	}
	for _, e := range edges {
		if e.ID == id {
			return e, true, nil
		}
	}
	return AliasEdge{}, false, nil
}

// FormatAliasEdgeAudit formats one AliasEdge record for enveloped bio_trace inspection.
func FormatAliasEdgeAudit(e AliasEdge) string {
	return fmt.Sprintf("alias:%s cue=%q -> session:%s weight=%.1f procs=%d first=%s last=%s",
		e.ID, e.Cue, e.SID, e.Weight(), len(e.MCPSessions),
		time.Unix(e.FirstAt, 0).UTC().Format("2006-01-02"),
		time.Unix(e.LastAt, 0).UTC().Format("2006-01-02"),
	)
}
