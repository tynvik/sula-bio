package capture

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// MCPWitnessFormat identifies a zero-content MCP witness line (call or obs).
	MCPWitnessFormat = "sula-bio/mcp-witness@1"

	// WitnessIndexFormat identifies $SULA_BIO_DATA/spool/witness.idx.json.
	WitnessIndexFormat = "sula-bio/witness-index@1"

	// WitnessGraceWindow gives hourly OS timers and in-flight conversations
	// ample headroom before Trigger 4 reports silent capture loss.
	WitnessGraceWindow = 2 * time.Hour

	// MaxWitnessFileBytes triggers rotation & folding during Harvest.
	MaxWitnessFileBytes = 2 << 20

	// WitnessRetentionDays bounds how long call witness records are kept for Trigger 4.
	WitnessRetentionDays = 7

	// WitnessObsRetentionDays bounds how long temporal spatial witness intervals are kept.
	WitnessObsRetentionDays = 90

	// WitnessRotatedGracePeriod delays deletion of rotated witness.*.jsonl files
	// so concurrent O_APPEND file descriptors finish flushing safely.
	WitnessRotatedGracePeriod = 5 * time.Minute

	witnessSkewSeconds       = 120  // +-2m tolerance around [ib, max_t]
	witnessBranchSkewSeconds = 3600 // +1h tolerance when branch ref matches
	maxWitnessObsLineBytes   = 512
	maxWitnessIntervalSKs    = 64
)

// MCPWitnessRecord is a content-free operational call witness line appended to
// $SULA_BIO_DATA/spool/mcp/witness.jsonl by active MCP processes.
type MCPWitnessRecord struct {
	Format       string `json:"format"`
	Kind         string `json:"kind,omitempty"` // "" or "call"
	MCPSID       string `json:"mcp_sid"`
	TS           string `json:"ts"`
	Client       string `json:"client"`
	EntityID     string `json:"entity_id"`
	Calls        int    `json:"calls"`
	Attributable *bool  `json:"attributable,omitempty"`
}

// WitnessObsRecord is a pure-fact spatial observation appended to
// $SULA_BIO_DATA/spool/mcp/witness.jsonl via lockless O_APPEND (<= 512 B).
// NEVER stores entity_id conclusions.
type WitnessObsRecord struct {
	Format string `json:"format"`        // "sula-bio/mcp-witness@1"
	Kind   string `json:"kind"`          // "obs"
	Ev     string `json:"ev"`            // "birth" | "seen" | "death"
	Src    string `json:"src"`           // "mcp.cwd" | "mcp.root" | "sibling" | "hook" | "cli" | "scan"
	P      string `json:"p"`             // pathMatchHash(Canon(worktreeRoot))
	G      string `json:"g"`             // pathMatchHash(Canon(gitCommonDir))
	IB     int64  `json:"ib"`            // instance birth unix sec (0 = -inf for main checkout)
	T      int64  `json:"t"`             // observation unix sec
	BH     string `json:"bh,omitempty"`  // optional 16-hex hash of normalized branch ref
	SK     string `json:"sk,omitempty"`  // optional 16-hex SHA-256("sula-bio:sk@1:" + client + "\x00" + convID)
	PID    int    `json:"pid,omitempty"` // optional process PID for birth/death correlation
	PST    int64  `json:"pst,omitempty"` // optional process start unix sec
}

// WitnessInterval aggregates obs records for one (p, g, ib) checkout instance.
type WitnessInterval struct {
	P       string   `json:"p"`
	G       string   `json:"g"`
	IB      int64    `json:"ib"`
	MaxT    int64    `json:"max_t"`
	BH      string   `json:"bh,omitempty"`
	SKs     []string `json:"sks,omitempty"`
	OpenPID int      `json:"open_pid,omitempty"`
	OpenPST int64    `json:"open_pst,omitempty"`
}

// WitnessIndex is the folded host-private witness index stored at
// $SULA_BIO_DATA/spool/witness.idx.json (0600).
type WitnessIndex struct {
	Format        string                     `json:"format"`
	Generation    int64                      `json:"generation"`
	UpdatedAt     string                     `json:"updated_at,omitempty"`
	Intervals     map[string]WitnessInterval `json:"intervals,omitempty"`
	KnownGitDirs  []string                   `json:"known_git_dirs,omitempty"`
	RetainedCalls []MCPWitnessRecord         `json:"retained_calls,omitempty"`

	byPath map[string][]WitnessInterval // lazily built p -> intervals
	bySK   map[string][]WitnessInterval // lazily built sk -> intervals
}

// WitnessProofResult reports the temporal interval proof outcome for a spatial slot.
type WitnessProofResult struct {
	ProvenGitHash   string   // unique proven git common dir hash when len(G) == 1
	Ambiguous       bool     // true when len(G) >= 2
	AmbiguousHashes []string // all competing git common dir hashes when Ambiguous
	Contradicted    bool     // true when liveGitHash was contradicted by a newer instance birth (ib > a + 2m)
	Method          string   // "sk" | "interval" | "branch" | ""
}

// NewMCPSessionID generates a random 16-hex identifier for one MCP process.
func NewMCPSessionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return "0000000000000000"
}

// BranchHash returns the 16-hex hash of a normalized Git branch ref, or "".
func BranchHash(branch string) string {
	b := strings.TrimSpace(branch)
	b = strings.TrimPrefix(b, "refs/heads/")
	if b == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("sula-bio:branch@1:" + b))
	return hex.EncodeToString(sum[:8])
}

// SessionKeyHash returns the 16-hex hash of (client, conversationID), or "".
func SessionKeyHash(client, convID string) string {
	convID = strings.TrimSpace(convID)
	if convID == "" {
		return ""
	}
	c := strings.TrimSpace(client)
	sum := sha256.Sum256([]byte("sula-bio:sk@1:" + c + "\x00" + convID))
	return hex.EncodeToString(sum[:8])
}

// SanitizeWitnessClient strips control/non-ASCII bytes from a client identifier
// and falls back to "mcp-client".
func SanitizeWitnessClient(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "mcp-client"
	}
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 48; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '/' || c == ' ' {
			b.WriteByte(c)
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return "mcp-client"
	}
	return out
}

func witnessIndexPath(sp SpoolPaths) string {
	if sp.Root == "" {
		return ""
	}
	return filepath.Join(sp.Root, "witness.idx.json")
}

func appendWitnessLineRaw(witnessFile string, raw []byte) {
	if witnessFile == "" || len(raw) == 0 {
		return
	}
	if raw[len(raw)-1] != '\n' {
		raw = append(raw, '\n')
	}
	if err := os.MkdirAll(filepath.Dir(witnessFile), 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(witnessFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(raw)
	_ = f.Close()
}

// AppendMCPWitness appends one content-free call witness record to the host spool via
// lockless O_APPEND (0600). Never touches ledger directories or store.WriteFileAtomic;
// errors on read-only media are silently discarded.
func AppendMCPWitness(hostDataDir, userHome string, rec MCPWitnessRecord) {
	if strings.TrimSpace(rec.EntityID) == "" || strings.TrimSpace(rec.MCPSID) == "" {
		return
	}
	sp, err := ResolveSpoolPaths(hostDataDir, userHome)
	if err != nil || sp.WitnessFile == "" {
		return
	}
	rec.Format = MCPWitnessFormat
	rec.Kind = "call"
	rec.Client = SanitizeWitnessClient(rec.Client)
	if rec.TS == "" {
		rec.TS = time.Now().UTC().Format(time.RFC3339)
	}
	if rec.Calls < 1 {
		rec.Calls = 1
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return
	}
	appendWitnessLineRaw(sp.WitnessFile, raw)
}

// AppendWitnessObs appends one pure-fact spatial obs record to witness.jsonl
// via lockless O_APPEND (0600, <= 512 B). Never touches ledger dirs or store.WriteCount.
func AppendWitnessObs(hostDataDir, userHome string, rec WitnessObsRecord) {
	if rec.P == "" || rec.G == "" || rec.Ev == "" {
		return
	}
	sp, err := ResolveSpoolPaths(hostDataDir, userHome)
	if err != nil || sp.WitnessFile == "" {
		return
	}
	rec.Format = MCPWitnessFormat
	rec.Kind = "obs"
	if rec.T <= 0 {
		rec.T = time.Now().UTC().Unix()
	}
	raw, err := json.Marshal(rec)
	if err != nil || len(raw)+1 > maxWitnessObsLineBytes {
		return
	}
	appendWitnessLineRaw(sp.WitnessFile, raw)
}

// ObserveGitPath performs zero-subprocess pure-file inspection of dir (.git ->
// gitdir -> commondir -> HEAD -> logs/HEAD) and appends an obs witness record if
// dir is inside a valid Git checkout/worktree (ignoring $HOME and /).
func ObserveGitPath(hostDataDir, userHome, dir, ev, src, sk string, pid int, pst int64, now time.Time) (WitnessObsRecord, string, bool) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return WitnessObsRecord{}, "", false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	gs := store.InspectGitWorktreeState(dir)
	if !gs.IsGit || gs.GitCommonDir == "" || gs.RepoRoot == "" {
		return WitnessObsRecord{}, "", false
	}
	canonRoot := store.CanonicalPath(gs.RepoRoot)
	if canonRoot == "" || canonRoot == filepath.Dir(canonRoot) {
		return WitnessObsRecord{}, "", false
	}
	if userHome != "" && store.SamePath(canonRoot, userHome) {
		return WitnessObsRecord{}, "", false
	}
	canonCommon := store.CanonicalPath(gs.GitCommonDir)
	pHash := store.PathMatchHashFromCanon(canonRoot)
	gHash := store.PathMatchHashFromCanon(canonCommon)
	if pHash == "" || gHash == "" {
		return WitnessObsRecord{}, "", false
	}
	ib := store.InspectGitInstanceBirth(gs.GitDir, gs.IsWorktree, now.Unix())
	rec := WitnessObsRecord{
		Format: MCPWitnessFormat,
		Kind:   "obs",
		Ev:     ev,
		Src:    src,
		P:      pHash,
		G:      gHash,
		IB:     ib,
		T:      now.Unix(),
		BH:     BranchHash(gs.Branch),
		SK:     sk,
		PID:    pid,
		PST:    pst,
	}
	AppendWitnessObs(hostDataDir, userHome, rec)
	return rec, canonCommon, true
}

// EmitSiblingWorktreeObs scans <gitCommonDir>/worktrees/*/gitdir (<0.2ms, zero
// subprocesses) and emits obs(ev:"seen", src:"sibling") for each surviving sibling worktree.
func EmitSiblingWorktreeObs(hostDataDir, userHome, gitCommonDir string, now time.Time) {
	if strings.TrimSpace(gitCommonDir) == "" {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUnix := now.Unix()
	siblings := store.ListGitSiblingWorktrees(gitCommonDir)
	for _, wt := range siblings {
		pHash := store.PathMatchHashFromCanon(wt.RepoRoot)
		gHash := store.PathMatchHashFromCanon(wt.GitCommonDir)
		if pHash == "" || gHash == "" {
			continue
		}
		ib := store.InspectGitInstanceBirth(wt.GitDir, wt.IsWorktree, nowUnix)
		AppendWitnessObs(hostDataDir, userHome, WitnessObsRecord{
			Format: MCPWitnessFormat,
			Kind:   "obs",
			Ev:     "seen",
			Src:    "sibling",
			P:      pHash,
			G:      gHash,
			IB:     ib,
			T:      nowUnix,
			BH:     BranchHash(wt.Branch),
		})
	}
}

// RecordKnownGitDir persists a canonical gitCommonDir into witness.idx.json's
// known_git_dirs list (0600, host-private, never touches registry.json or store.WriteCount).
func RecordKnownGitDir(hostDataDir, userHome, gitCommonDir string) {
	gitCommonDir = strings.TrimSpace(gitCommonDir)
	if gitCommonDir == "" {
		return
	}
	sp, err := ResolveSpoolPaths(hostDataDir, userHome)
	if err != nil || sp.Root == "" {
		return
	}
	canon := store.CanonicalPath(gitCommonDir)
	if canon == "" {
		return
	}
	idxPath := witnessIndexPath(sp)
	idx := loadWitnessIndexFileOnly(idxPath)
	if slices.Contains(idx.KnownGitDirs, canon) {
		return
	}
	idx.KnownGitDirs = append(idx.KnownGitDirs, canon)
	slices.Sort(idx.KnownGitDirs)
	idx.Generation++
	idx.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	_ = saveWitnessIndexRaw(idxPath, idx)
}

func saveWitnessIndexRaw(path string, idx *WitnessIndex) error {
	if path == "" || idx == nil {
		return nil
	}
	idx.Format = WitnessIndexFormat
	raw, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".witness-idx-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = tmp.Chmod(0o600)
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func loadWitnessIndexFileOnly(idxPath string) *WitnessIndex {
	idx := &WitnessIndex{
		Format:    WitnessIndexFormat,
		Intervals: map[string]WitnessInterval{},
	}
	if idxPath == "" {
		return idx
	}
	raw, err := store.ReadRegular(idxPath)
	if err != nil {
		return idx
	}
	var loaded WitnessIndex
	if json.Unmarshal(raw, &loaded) == nil && loaded.Format == WitnessIndexFormat {
		if loaded.Intervals == nil {
			loaded.Intervals = map[string]WitnessInterval{}
		}
		return &loaded
	}
	return idx
}

func witnessIntervalKey(p, g string, ib int64) string {
	return fmt.Sprintf("%s|%s|%d", p, g, ib)
}

func (idx *WitnessIndex) applyObs(o WitnessObsRecord) {
	if idx == nil || o.P == "" || o.G == "" {
		return
	}
	if idx.Intervals == nil {
		idx.Intervals = make(map[string]WitnessInterval)
	}
	k := witnessIntervalKey(o.P, o.G, o.IB)
	iv, ok := idx.Intervals[k]
	if !ok {
		iv = WitnessInterval{
			P:    o.P,
			G:    o.G,
			IB:   o.IB,
			MaxT: o.T,
		}
	}
	if o.T > iv.MaxT {
		iv.MaxT = o.T
	}
	if o.BH != "" {
		iv.BH = o.BH
	}
	if o.SK != "" && !slices.Contains(iv.SKs, o.SK) {
		if len(iv.SKs) >= maxWitnessIntervalSKs {
			iv.SKs = append(iv.SKs[1:], o.SK)
		} else {
			iv.SKs = append(iv.SKs, o.SK)
		}
	}
	switch o.Ev {
	case "birth":
		if o.PID > 0 {
			iv.OpenPID = o.PID
			iv.OpenPST = o.PST
		}
	case "death":
		if o.PID > 0 && iv.OpenPID == o.PID {
			iv.OpenPID = 0
			iv.OpenPST = 0
		}
	}
	idx.Intervals[k] = iv
	idx.byPath = nil
	idx.bySK = nil
}

func (idx *WitnessIndex) ensureLookups() {
	if idx == nil {
		return
	}
	if idx.byPath != nil && idx.bySK != nil {
		return
	}
	idx.byPath = make(map[string][]WitnessInterval, len(idx.Intervals))
	idx.bySK = make(map[string][]WitnessInterval)
	for _, iv := range idx.Intervals {
		idx.byPath[iv.P] = append(idx.byPath[iv.P], iv)
		for _, sk := range iv.SKs {
			idx.bySK[sk] = append(idx.bySK[sk], iv)
		}
	}
}

func listRotatedWitnessFiles(sp SpoolPaths) []string {
	if sp.MCPTraces == "" {
		return nil
	}
	entries, err := os.ReadDir(sp.MCPTraces)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || name == "witness.jsonl" {
			continue
		}
		if strings.HasPrefix(name, "witness.") && strings.HasSuffix(name, ".jsonl") {
			out = append(out, filepath.Join(sp.MCPTraces, name))
		}
	}
	slices.Sort(out)
	return out
}

func parseWitnessFile(path string) (calls []MCPWitnessRecord, obs []WitnessObsRecord) {
	if path == "" {
		return nil, nil
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil
	}
	defer f.Close()

	const maxRead = 8 << 20
	if st.Size() > maxRead {
		_, _ = f.Seek(st.Size()-maxRead, io.SeekStart)
	}
	br := bufio.NewReaderSize(io.LimitReader(f, maxRead+64), 32*1024)
	firstPartial := st.Size() > maxRead
	for {
		line, rErr := br.ReadBytes('\n')
		if firstPartial {
			firstPartial = false
			if rErr != nil {
				break
			}
			continue
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var probe struct {
				Format string `json:"format"`
				Kind   string `json:"kind"`
			}
			if json.Unmarshal(trimmed, &probe) == nil && probe.Format == MCPWitnessFormat {
				if probe.Kind == "obs" {
					var o WitnessObsRecord
					if json.Unmarshal(trimmed, &o) == nil && o.P != "" && o.G != "" {
						obs = append(obs, o)
					}
				} else {
					var c MCPWitnessRecord
					if json.Unmarshal(trimmed, &c) == nil && c.EntityID != "" && c.MCPSID != "" {
						calls = append(calls, c)
					}
				}
			}
		}
		if rErr != nil {
			break
		}
	}
	return calls, obs
}

// ReadMCPWitnessRecords reads active call witness records from witness.idx.json
// plus rotated and current witness.jsonl strictly read-only.
func ReadMCPWitnessRecords(sp SpoolPaths) []MCPWitnessRecord {
	var out []MCPWitnessRecord
	if idxPath := witnessIndexPath(sp); idxPath != "" {
		idx := loadWitnessIndexFileOnly(idxPath)
		out = append(out, idx.RetainedCalls...)
	}
	for _, rf := range listRotatedWitnessFiles(sp) {
		calls, _ := parseWitnessFile(rf)
		out = append(out, calls...)
	}
	if sp.WitnessFile != "" {
		calls, _ := parseWitnessFile(sp.WitnessFile)
		out = append(out, calls...)
	}
	return out
}

// LoadWitnessIndexReadOnly loads witness.idx.json and overlays all unfolded obs
// lines from rotated + current witness.jsonl strictly read-only (zero writes).
func LoadWitnessIndexReadOnly(sp SpoolPaths, now time.Time) *WitnessIndex {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	idx := loadWitnessIndexFileOnly(witnessIndexPath(sp))
	for _, rf := range listRotatedWitnessFiles(sp) {
		_, obs := parseWitnessFile(rf)
		for _, o := range obs {
			idx.applyObs(o)
		}
	}
	if sp.WitnessFile != "" {
		_, obs := parseWitnessFile(sp.WitnessFile)
		for _, o := range obs {
			idx.applyObs(o)
		}
	}
	cutoff := now.Add(-WitnessObsRetentionDays * 24 * time.Hour).Unix()
	for k, iv := range idx.Intervals {
		if iv.MaxT > 0 && iv.MaxT < cutoff {
			delete(idx.Intervals, k)
		}
	}
	return idx
}

// WitnessStateFingerprint returns a fast read-only fingerprint of witness.idx.json
// and witness.jsonl size/mtime for spool_index.json epoch gating.
func WitnessStateFingerprint(sp SpoolPaths) string {
	h := sha256.New()
	if p := witnessIndexPath(sp); p != "" {
		if st, err := os.Stat(p); err == nil {
			fmt.Fprintf(h, "idx:%d:%d\n", st.Size(), st.ModTime().UnixNano())
		}
	}
	if sp.WitnessFile != "" {
		if st, err := os.Stat(sp.WitnessFile); err == nil {
			fmt.Fprintf(h, "log:%d:%d\n", st.Size(), st.ModTime().UnixNano())
		}
	}
	for _, rf := range listRotatedWitnessFiles(sp) {
		if st, err := os.Stat(rf); err == nil {
			fmt.Fprintf(h, "rot:%s:%d:%d\n", filepath.Base(rf), st.Size(), st.ModTime().UnixNano())
		}
	}
	return hex.EncodeToString(h.Sum(nil)[:12])
}

// FoldAndRotateWitness folds witness.jsonl (and rotated witness.*.jsonl) into
// witness.idx.json, scans surviving sibling worktrees for all known_git_dirs,
// rotates witness.jsonl when > 2 MiB, and deletes rotated files older than the
// 5-minute grace period.
func FoldAndRotateWitness(sp SpoolPaths, extraKnownGitDirs []string, now time.Time, dryRun bool) (*WitnessIndex, bool, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	idxPath := witnessIndexPath(sp)
	idx := loadWitnessIndexFileOnly(idxPath)
	beforeBytes, _ := json.Marshal(idx)

	// Merge known_git_dirs.
	knownSet := make(map[string]bool, len(idx.KnownGitDirs)+len(extraKnownGitDirs))
	for _, d := range idx.KnownGitDirs {
		if c := store.CanonicalPath(d); c != "" {
			if st, err := os.Stat(c); err == nil && st.IsDir() {
				knownSet[c] = true
			}
		}
	}
	for _, d := range extraKnownGitDirs {
		if c := store.CanonicalPath(d); c != "" {
			if st, err := os.Stat(c); err == nil && st.IsDir() {
				knownSet[c] = true
			}
		}
	}
	idx.KnownGitDirs = idx.KnownGitDirs[:0]
	for d := range knownSet {
		idx.KnownGitDirs = append(idx.KnownGitDirs, d)
	}
	slices.Sort(idx.KnownGitDirs)

	// Scan surviving worktrees of all known_git_dirs once per cold harvest checkpoint.
	nowUnix := now.Unix()
	for _, gcd := range idx.KnownGitDirs {
		gHash := store.PathMatchHashFromCanon(gcd)
		if gHash == "" {
			continue
		}
		for _, wt := range store.ListGitSiblingWorktrees(gcd) {
			pHash := store.PathMatchHashFromCanon(wt.RepoRoot)
			if pHash == "" {
				continue
			}
			ib := store.InspectGitInstanceBirth(wt.GitDir, wt.IsWorktree, nowUnix)
			idx.applyObs(WitnessObsRecord{
				Format: MCPWitnessFormat,
				Kind:   "obs",
				Ev:     "seen",
				Src:    "scan",
				P:      pHash,
				G:      gHash,
				IB:     ib,
				T:      nowUnix,
				BH:     BranchHash(wt.Branch),
			})
		}
	}

	// Rotate witness.jsonl when > MaxWitnessFileBytes (2 MiB).
	if !dryRun && sp.WitnessFile != "" {
		if st, err := os.Lstat(sp.WitnessFile); err == nil && st.Mode().IsRegular() && st.Mode()&os.ModeSymlink == 0 && st.Size() > MaxWitnessFileBytes {
			rotPath := filepath.Join(filepath.Dir(sp.WitnessFile), fmt.Sprintf("witness.%d.jsonl", now.UnixNano()))
			_ = os.Rename(sp.WitnessFile, rotPath)
		}
	}

	// Fold rotated witness.*.jsonl files and retain their <7d call records.
	callCutoff := now.Add(-WitnessRetentionDays * 24 * time.Hour)
	obsCutoff := now.Add(-WitnessObsRetentionDays * 24 * time.Hour).Unix()

	callDedup := make(map[string]MCPWitnessRecord)
	addCall := func(c MCPWitnessRecord) {
		ts, err := time.Parse(time.RFC3339, c.TS)
		if err != nil || ts.Before(callCutoff) {
			return
		}
		k := c.EntityID + "\x00" + c.MCPSID + "\x00" + c.TS
		if prev, ok := callDedup[k]; !ok || c.Calls > prev.Calls {
			callDedup[k] = c
		}
	}
	for _, c := range idx.RetainedCalls {
		addCall(c)
	}
	rotated := listRotatedWitnessFiles(sp)
	for _, rf := range rotated {
		calls, obs := parseWitnessFile(rf)
		for _, c := range calls {
			addCall(c)
		}
		for _, o := range obs {
			idx.applyObs(o)
		}
	}
	if sp.WitnessFile != "" {
		_, obs := parseWitnessFile(sp.WitnessFile)
		for _, o := range obs {
			idx.applyObs(o)
		}
	}

	// Prune expired intervals (>90d).
	for k, iv := range idx.Intervals {
		if iv.MaxT > 0 && iv.MaxT < obsCutoff {
			delete(idx.Intervals, k)
		}
	}

	// Rebuild RetainedCalls sorted deterministically.
	idx.RetainedCalls = idx.RetainedCalls[:0]
	for _, c := range callDedup {
		idx.RetainedCalls = append(idx.RetainedCalls, c)
	}
	slices.SortFunc(idx.RetainedCalls, func(a, b MCPWitnessRecord) int {
		if n := strings.Compare(a.TS, b.TS); n != 0 {
			return n
		}
		if n := strings.Compare(a.EntityID, b.EntityID); n != 0 {
			return n
		}
		return strings.Compare(a.MCPSID, b.MCPSID)
	})

	afterBytes, _ := json.Marshal(idx)
	changed := !bytes.Equal(beforeBytes, afterBytes)
	if changed && !dryRun {
		idx.Generation++
		idx.UpdatedAt = now.Format(time.RFC3339)
		if err := saveWitnessIndexRaw(idxPath, idx); err != nil {
			return idx, false, err
		}
	}

	// Delete rotated files older than the 5-minute grace period (after index is safely persisted).
	if !dryRun {
		for _, rf := range rotated {
			if st, err := os.Stat(rf); err == nil && now.Sub(st.ModTime().UTC()) >= WitnessRotatedGracePeriod {
				_ = os.Remove(rf) // gently ignore errors on Windows
			}
		}
	}
	return idx, changed, nil
}

// Prove evaluates temporal interval proof for one spatial slot (cwd, workspace, or
// paths_touched) using keyed sk, interval [ib - 2m, effectiveMaxT + 2m], and
// branch-corroborated [ib - 2m, effectiveMaxT + 1h] rules.
func (idx *WitnessIndex) Prove(ancHashes []string, turnTS int64, turnBranch, client, convID, liveGitHash string, nowUnix int64) WitnessProofResult {
	var res WitnessProofResult
	if idx == nil || (len(idx.Intervals) == 0 && liveGitHash == "") {
		return res
	}
	idx.ensureLookups()
	if nowUnix <= 0 {
		nowUnix = time.Now().UTC().Unix()
	}

	effectiveMaxT := func(iv WitnessInterval) int64 {
		mt := iv.MaxT
		if iv.OpenPID > 0 && isProcessAlive(iv.OpenPID) && nowUnix > mt {
			mt = nowUnix
		}
		return mt
	}

	// Check liveGitHash contradiction guard (live path-reuse bug prevention):
	// If witness has an interval for (p in ancHashes, g == liveGitHash) with ib > turnTS + 2m
	// and NO interval validating (p, liveGitHash) at turnTS, mark Contradicted = true.
	if liveGitHash != "" && turnTS > 0 {
		newerBirth := false
		validating := false
		for _, ph := range ancHashes {
			for _, iv := range idx.byPath[ph] {
				if iv.G != liveGitHash {
					continue
				}
				if iv.IB > turnTS+witnessSkewSeconds {
					newerBirth = true
				}
				if (iv.IB == 0 || turnTS >= iv.IB-witnessSkewSeconds) && turnTS <= effectiveMaxT(iv)+witnessSkewSeconds {
					validating = true
				}
			}
		}
		if newerBirth && !validating {
			res.Contradicted = true
		}
	}

	collectResult := func(gSet map[string]bool, method string) bool {
		if len(gSet) == 0 {
			return false
		}
		list := make([]string, 0, len(gSet))
		for g := range gSet {
			list = append(list, g)
		}
		slices.Sort(list)
		if len(list) == 1 {
			res.ProvenGitHash = list[0]
			res.Method = method
			return true
		}
		res.Ambiguous = true
		res.AmbiguousHashes = list
		res.Method = method
		return true
	}

	// 1. Keyed (sk) exact proof.
	if sk := SessionKeyHash(client, convID); sk != "" {
		if ivs := idx.bySK[sk]; len(ivs) > 0 {
			gSet := make(map[string]bool)
			for _, iv := range ivs {
				if len(ancHashes) == 0 || slices.Contains(ancHashes, iv.P) {
					gSet[iv.G] = true
				}
			}
			if collectResult(gSet, "sk") {
				return res
			}
		}
	}

	if turnTS <= 0 || len(ancHashes) == 0 {
		return res
	}

	// 2. Interval Proven: [ib - 2m, effectiveMaxT + 2m].
	gSet := make(map[string]bool)
	for _, ph := range ancHashes {
		for _, iv := range idx.byPath[ph] {
			if (iv.IB == 0 || turnTS >= iv.IB-witnessSkewSeconds) && turnTS <= effectiveMaxT(iv)+witnessSkewSeconds {
				gSet[iv.G] = true
			}
		}
	}
	if collectResult(gSet, "interval") {
		return res
	}

	// 3. Branch-Corroborated: [ib - 2m, effectiveMaxT + 1h] when branch ref matches.
	if bh := BranchHash(turnBranch); bh != "" {
		gSet = make(map[string]bool)
		for _, ph := range ancHashes {
			for _, iv := range idx.byPath[ph] {
				if iv.BH == bh && (iv.IB == 0 || turnTS >= iv.IB-witnessSkewSeconds) && turnTS <= effectiveMaxT(iv)+witnessBranchSkewSeconds {
					gSet[iv.G] = true
				}
			}
		}
		if collectResult(gSet, "branch") {
			return res
		}
	}

	return res
}

// PruneMCPWitnessFile rotates and folds witness.jsonl when > 2 MiB (retained for
// backward compatibility with direct callers).
func PruneMCPWitnessFile(sp SpoolPaths, now time.Time, dryRun bool) int {
	_, changed, _ := FoldAndRotateWitness(sp, nil, now, dryRun)
	if changed {
		return 1
	}
	return 0
}

// PurgeMCPWitnessForEntity removes all call witness lines referencing entityID.
func PurgeMCPWitnessForEntity(hostDataDir, userHome, entityID string) error {
	return PurgeWitnessForEntityAndGitDir(hostDataDir, userHome, entityID, "")
}

// PurgeWitnessForEntityAndGitDir atomically scrubs witness.jsonl, all rotated
// witness.*.jsonl files, and witness.idx.json for entityID (call rows) and
// gitCommonDir (obs rows matching g == H(gitCommonDir) and known_git_dirs).
func PurgeWitnessForEntityAndGitDir(hostDataDir, userHome, entityID, gitCommonDir string) error {
	entityID = strings.TrimSpace(entityID)
	gitCommonDir = strings.TrimSpace(gitCommonDir)
	if entityID == "" && gitCommonDir == "" {
		return nil
	}
	sp, err := ResolveSpoolPaths(hostDataDir, userHome)
	if err != nil || sp.Root == "" {
		return nil
	}
	canonGit := ""
	gitHash := ""
	if gitCommonDir != "" {
		canonGit = store.CanonicalPath(gitCommonDir)
		gitHash = store.PathMatchHashFromCanon(canonGit)
	}

	scrubLogFile := func(logPath string) error {
		st, sErr := os.Lstat(logPath)
		if sErr != nil {
			if os.IsNotExist(sErr) {
				return nil
			}
			return sErr
		}
		if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		raw, rErr := os.ReadFile(logPath)
		if rErr != nil {
			return rErr
		}
		var buf bytes.Buffer
		removed := false
		for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 {
				continue
			}
			var probe struct {
				Kind     string `json:"kind"`
				EntityID string `json:"entity_id"`
				G        string `json:"g"`
			}
			if json.Unmarshal(trimmed, &probe) == nil {
				if entityID != "" && probe.EntityID == entityID {
					removed = true
					continue
				}
				if gitHash != "" && probe.Kind == "obs" && probe.G == gitHash {
					removed = true
					continue
				}
			}
			buf.Write(trimmed)
			buf.WriteByte('\n')
		}
		if !removed {
			return nil
		}
		return store.WriteFileAtomic(logPath, buf.Bytes(), 0o600)
	}

	if sp.WitnessFile != "" {
		if err := scrubLogFile(sp.WitnessFile); err != nil {
			return err
		}
	}
	for _, rf := range listRotatedWitnessFiles(sp) {
		if err := scrubLogFile(rf); err != nil {
			return err
		}
	}

	// Scrub witness.idx.json.
	idxPath := witnessIndexPath(sp)
	if _, sErr := os.Lstat(idxPath); sErr == nil {
		idx := loadWitnessIndexFileOnly(idxPath)
		changed := false
		if gitHash != "" {
			for k, iv := range idx.Intervals {
				if iv.G == gitHash {
					delete(idx.Intervals, k)
					changed = true
				}
			}
		}
		if canonGit != "" && len(idx.KnownGitDirs) > 0 {
			kept := make([]string, 0, len(idx.KnownGitDirs))
			for _, d := range idx.KnownGitDirs {
				if store.SamePath(d, canonGit) {
					changed = true
					continue
				}
				kept = append(kept, d)
			}
			idx.KnownGitDirs = kept
		}
		if entityID != "" && len(idx.RetainedCalls) > 0 {
			kept := make([]MCPWitnessRecord, 0, len(idx.RetainedCalls))
			for _, c := range idx.RetainedCalls {
				if c.EntityID == entityID {
					changed = true
					continue
				}
				kept = append(kept, c)
			}
			idx.RetainedCalls = kept
		}
		if changed {
			idx.Generation++
			idx.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			if err := saveWitnessIndexRaw(idxPath, idx); err != nil {
				return err
			}
		}
	}
	return nil
}

// LatestEntitySessionCapturedAt inspects an entity's sessions/ directory strictly
// read-only and returns the latest recorded turn timestamp (falling back to file
// mtime only if no timestamp is parseable). Zero writes.
func LatestEntitySessionCapturedAt(h *store.Home) time.Time {
	if h == nil {
		return time.Time{}
	}
	sroot := h.SessionsRoot()
	if sroot == nil {
		return time.Time{}
	}
	sessDir, err := sroot.Open("sessions")
	if err != nil {
		return time.Time{}
	}
	months, _ := sessDir.ReadDir(-1)
	_ = sessDir.Close()

	type monthEntry struct {
		name  string
		mtime time.Time
	}
	var mlist []monthEntry
	var maxDirMtime time.Time
	for _, m := range months {
		if !m.IsDir() {
			continue
		}
		var mt time.Time
		if info, iErr := m.Info(); iErr == nil {
			mt = info.ModTime().UTC()
			if mt.After(maxDirMtime) {
				maxDirMtime = mt
			}
		}
		mlist = append(mlist, monthEntry{name: m.Name(), mtime: mt})
	}
	if len(mlist) == 0 {
		return time.Time{}
	}
	// Sort months descending so newest YYYY-MM directories are inspected first.
	slices.SortFunc(mlist, func(a, b monthEntry) int {
		return strings.Compare(b.name, a.name)
	})

	type candFile struct {
		rel   string
		size  int64
		mtime time.Time
	}
	var cands []candFile
	nonEmptyMonths := 0
	recentCutoff := maxDirMtime.Add(-7 * 24 * time.Hour)
	for _, m := range mlist {
		if nonEmptyMonths >= 2 && (m.mtime.IsZero() || m.mtime.Before(recentCutoff)) {
			continue
		}
		mRel := filepath.Join("sessions", m.name)
		md, oErr := sroot.Open(mRel)
		if oErr != nil {
			continue
		}
		files, _ := md.ReadDir(-1)
		_ = md.Close()
		foundInMonth := 0
		for _, fe := range files {
			if fe.IsDir() || !strings.HasSuffix(fe.Name(), ".jsonl") {
				continue
			}
			info, iErr := fe.Info()
			if iErr != nil || !info.Mode().IsRegular() {
				continue
			}
			cands = append(cands, candFile{
				rel:   filepath.Join(mRel, fe.Name()),
				size:  info.Size(),
				mtime: info.ModTime().UTC(),
			})
			foundInMonth++
		}
		if foundInMonth > 0 {
			nonEmptyMonths++
		}
	}
	if len(cands) == 0 {
		return time.Time{}
	}
	// Inspect only the top 16 most-recently modified session files instead of
	// opening/reading thousands of historical sessions sequentially.
	slices.SortFunc(cands, func(a, b candFile) int {
		if !a.mtime.Equal(b.mtime) {
			if a.mtime.After(b.mtime) {
				return -1
			}
			return 1
		}
		return strings.Compare(b.rel, a.rel)
	})
	const maxTailInspect = 16
	if len(cands) > maxTailInspect {
		cands = cands[:maxTailInspect]
	}

	var latest time.Time
	for _, cf := range cands {
		f, fErr := sroot.Open(cf.rel)
		if fErr != nil {
			continue
		}
		ts := lastTurnTimestampFromFile(f, cf.size)
		_ = f.Close()
		if ts.IsZero() {
			ts = cf.mtime
		}
		if ts.After(latest) {
			latest = ts
		}
	}
	return latest
}

func lastTurnTimestampFromFile(f *os.File, size int64) time.Time {
	if size <= 0 {
		return time.Time{}
	}
	const tailWindow = 8192
	start := size - tailWindow
	if start < 0 {
		start = 0
	}
	buf := make([]byte, size-start)
	n, err := f.ReadAt(buf, start)
	if n <= 0 || (err != nil && err != io.EOF) {
		return time.Time{}
	}
	buf = bytes.TrimSpace(buf[:n])
	if len(buf) == 0 {
		return time.Time{}
	}
	lines := bytes.Split(buf, []byte{'\n'})
	for i := len(lines) - 1; i >= 0; i-- {
		ln := bytes.TrimSpace(lines[i])
		if len(ln) == 0 {
			continue
		}
		var doc struct {
			Env *struct {
				RecordedAt string `json:"recorded_at"`
			} `json:"env"`
			RecordedAt string `json:"recorded_at"`
			TS         string `json:"ts"`
			ContentObj *struct {
				Timestamp string `json:"timestamp"`
				TS        string `json:"ts"`
			} `json:"content_obj"`
		}
		if json.Unmarshal(ln, &doc) != nil {
			continue
		}
		candidates := make([]string, 0, 5)
		if doc.Env != nil && doc.Env.RecordedAt != "" {
			candidates = append(candidates, doc.Env.RecordedAt)
		}
		if doc.RecordedAt != "" {
			candidates = append(candidates, doc.RecordedAt)
		}
		if doc.TS != "" {
			candidates = append(candidates, doc.TS)
		}
		if doc.ContentObj != nil {
			if doc.ContentObj.Timestamp != "" {
				candidates = append(candidates, doc.ContentObj.Timestamp)
			}
			if doc.ContentObj.TS != "" {
				candidates = append(candidates, doc.ContentObj.TS)
			}
		}
		for _, cand := range candidates {
			if t, pErr := time.Parse(time.RFC3339Nano, cand); pErr == nil {
				return t.UTC()
			}
			if t, pErr := time.Parse(time.RFC3339, cand); pErr == nil {
				return t.UTC()
			}
		}
	}
	return time.Time{}
}
