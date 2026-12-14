package capture

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// MCPWitnessFormat identifies a zero-content MCP liveness witness line.
	MCPWitnessFormat = "sula-bio/mcp-witness@1"

	// WitnessGraceWindow gives hourly OS timers and in-flight conversations
	// ample headroom before Trigger 4 reports silent capture loss.
	WitnessGraceWindow = 2 * time.Hour

	// MaxWitnessFileBytes triggers rolling 7-day compaction during Harvest.
	MaxWitnessFileBytes = 2 << 20

	// WitnessRetentionDays bounds how long witness records are kept.
	WitnessRetentionDays = 7
)

// MCPWitnessRecord is a content-free operational witness line appended to
// $SULA_BIO_DATA/spool/mcp/witness.jsonl by active MCP processes.
type MCPWitnessRecord struct {
	Format   string `json:"format"`
	MCPSID   string `json:"mcp_sid"`
	TS       string `json:"ts"`
	Client   string `json:"client"`
	EntityID string `json:"entity_id"`
	Calls    int    `json:"calls"`
}

// NewMCPSessionID generates a random 16-hex identifier for one MCP process.
func NewMCPSessionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return "0000000000000000"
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

// AppendMCPWitness appends one content-free witness record to the host spool via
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
	raw = append(raw, '\n')
	if err := os.MkdirAll(filepath.Dir(sp.WitnessFile), 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(sp.WitnessFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(raw)
	_ = f.Close()
}

// ReadMCPWitnessRecords reads $SULA_BIO_DATA/spool/mcp/witness.jsonl strictly read-only.
func ReadMCPWitnessRecords(sp SpoolPaths) []MCPWitnessRecord {
	if sp.WitnessFile == "" {
		return nil
	}
	st, err := os.Lstat(sp.WitnessFile)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	f, err := os.Open(sp.WitnessFile)
	if err != nil {
		return nil
	}
	defer f.Close()

	const maxRead = 4 << 20
	if st.Size() > maxRead {
		_, _ = f.Seek(st.Size()-maxRead, io.SeekStart)
	}
	var out []MCPWitnessRecord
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
			var rec MCPWitnessRecord
			if json.Unmarshal(trimmed, &rec) == nil && rec.Format == MCPWitnessFormat && rec.EntityID != "" && rec.MCPSID != "" {
				out = append(out, rec)
			}
		}
		if rErr != nil {
			break
		}
	}
	return out
}

// PruneMCPWitnessFile rolls witness.jsonl when it exceeds 2 MiB, retaining only
// records from the past 7 days. Called during Harvest write passes.
func PruneMCPWitnessFile(sp SpoolPaths, now time.Time, dryRun bool) int {
	if sp.WitnessFile == "" {
		return 0
	}
	st, err := os.Lstat(sp.WitnessFile)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return 0
	}
	if st.Size() <= MaxWitnessFileBytes {
		return 0
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.Add(-WitnessRetentionDays * 24 * time.Hour)
	recs := ReadMCPWitnessRecords(sp)
	var kept bytes.Buffer
	pruned := 0
	for _, r := range recs {
		ts, pErr := time.Parse(time.RFC3339, r.TS)
		if pErr != nil || ts.Before(cutoff) {
			pruned++
			continue
		}
		if b, mErr := json.Marshal(r); mErr == nil {
			kept.Write(b)
			kept.WriteByte('\n')
		}
	}
	if !dryRun {
		_ = store.WriteFileAtomic(sp.WitnessFile, kept.Bytes(), 0o600)
	}
	return pruned
}

// PurgeMCPWitnessForEntity removes all witness lines referencing entityID from
// $SULA_BIO_DATA/spool/mcp/witness.jsonl during cascading `sula-bio purge`.
func PurgeMCPWitnessForEntity(hostDataDir, userHome, entityID string) error {
	entityID = strings.TrimSpace(entityID)
	if entityID == "" {
		return nil
	}
	sp, err := ResolveSpoolPaths(hostDataDir, userHome)
	if err != nil || sp.WitnessFile == "" {
		return nil
	}
	st, err := os.Lstat(sp.WitnessFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	recs := ReadMCPWitnessRecords(sp)
	var buf bytes.Buffer
	removed := false
	for _, r := range recs {
		if r.EntityID == entityID {
			removed = true
			continue
		}
		if b, mErr := json.Marshal(r); mErr == nil {
			buf.Write(b)
			buf.WriteByte('\n')
		}
	}
	if !removed {
		return nil
	}
	return store.WriteFileAtomic(sp.WitnessFile, buf.Bytes(), 0o600)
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

	var latest time.Time
	for _, m := range months {
		if !m.IsDir() {
			continue
		}
		mRel := filepath.Join("sessions", m.Name())
		md, oErr := sroot.Open(mRel)
		if oErr != nil {
			continue
		}
		files, _ := md.ReadDir(-1)
		_ = md.Close()
		for _, fe := range files {
			if fe.IsDir() || !strings.HasSuffix(fe.Name(), ".jsonl") {
				continue
			}
			fRel := filepath.Join(mRel, fe.Name())
			f, fErr := sroot.Open(fRel)
			if fErr != nil {
				continue
			}
			if st, sErr := f.Stat(); sErr == nil && st.Mode().IsRegular() {
				ts := lastTurnTimestampFromFile(f, st.Size())
				if ts.IsZero() {
					ts = st.ModTime().UTC()
				}
				if ts.After(latest) {
					latest = ts
				}
			}
			_ = f.Close()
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
