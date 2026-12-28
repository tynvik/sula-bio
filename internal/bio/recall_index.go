package bio

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	RecallIndexFormat   = "sula-bio/local-recall@1"
	RecallIndexDirName  = "recall-v1"
	RecallCurrentFile   = "CURRENT"
	RecallManifestFile  = "manifest.json"
	RecallCardsFile     = "cards.jsonl"
	RecallPostingsFile  = "postings.bin"
	RecallVoiceHints    = "voice-hints.jsonl"
	RecallPostingsMagic = "LCRPOST1"
)

// FileMark captures the exact validated byte prefix of one sessions/ JSONL file (P2.1).
type FileMark struct {
	Path       string   `json:"path"`
	Offset     int64    `json:"offset"` // always just after '\n'
	MtimeNano  int64    `json:"mtime_nano,omitempty"`
	HeadSHA256 string   `json:"head_sha256"` // first min(4096, Offset) bytes
	TailSHA256 string   `json:"tail_sha256"` // last min(4096, Offset) bytes before Offset
	SIDs       []string `json:"sids,omitempty"`
}

// RecallManifest describes one immutable recall-v1 generation (P2.1).
type RecallManifest struct {
	Format           string     `json:"format"` // "sula-bio/local-recall@1"
	Classifier       string     `json:"classifier"`
	Tokenizer        string     `json:"tokenizer"` // "recall-tok@1"
	BuiltAt          string     `json:"built_at,omitempty"`
	ErasuresDigest   string     `json:"erasures_digest"`
	PolicyDigest     string     `json:"policy_digest,omitempty"`
	VoiceHintsDigest string     `json:"voice_hints_digest,omitempty"`
	BaseBadLines     int        `json:"base_bad_lines,omitempty"`
	Files            []FileMark `json:"files"` // sorted by Path
	Docs             int        `json:"docs"`
	CardsSHA256      string     `json:"cards_sha256"`
	PostingsSHA256   string     `json:"postings_sha256"`
}

// VoiceHint is one line of PrivateRoot/local/recall-v1/voice-hints.jsonl (P2.1/C5).
// Hints are strictly demote-only (demoting SpanOwner -> SpanAssistant when Voice == "dispatched").
type VoiceHint struct {
	SID   string `json:"sid"`
	Turn  int    `json:"turn"`
	Voice string `json:"voice"`
}

// RecallPosting is one (docID, tf) entry in postings.bin (P2.1).
type RecallPosting struct {
	DocID int
	TF    int
}

// RecallIndex is the in-memory representation of a validated recall-v1 generation.
type RecallIndex struct {
	GenName  string
	Manifest RecallManifest
	Cards    []SessionCard
	BySID    map[string]int
	Postings map[string][]RecallPosting // prefixed term ("o:", "a:", "x:") -> sorted postings
	FileSIDs map[string][]string        // file relpath -> sorted SIDs contributed by that file
}

// testHookRecallGenStep is a package-internal test seam (nil in production) for
// injecting failures at each generation write step in TestGenerationCrashSafety.
var testHookRecallGenStep func(step string) error

// testHookRecallBeforeCommit is a package-internal test seam (nil in production)
// fired after building a generation and right before acquiring the purge-tx lock
// so TestPurgeRacesHarvest can deterministically interleave a Purge.
var testHookRecallBeforeCommit func()

const maxRecallIdxCacheEntries = 4

var (
	recallIdxCacheMu   sync.RWMutex
	recallIdxCache     = map[string]*RecallIndex{}
	recallCardsCacheMu sync.RWMutex
	recallCardsCache   = map[string]*RecallIndex{}
)

func putRecallIdxCache(privPath, cacheKey string, ri *RecallIndex) {
	recallIdxCacheMu.Lock()
	for k := range recallIdxCache {
		if strings.HasPrefix(k, privPath+"|") {
			delete(recallIdxCache, k)
		}
	}
	if len(recallIdxCache) >= maxRecallIdxCacheEntries {
		clear(recallIdxCache)
	}
	recallIdxCache[cacheKey] = ri
	recallIdxCacheMu.Unlock()
}

func putRecallCardsCache(privPath, cacheKey string, ri *RecallIndex) {
	recallCardsCacheMu.Lock()
	for k := range recallCardsCache {
		if strings.HasPrefix(k, privPath+"|") {
			delete(recallCardsCache, k)
		}
	}
	if len(recallCardsCache) >= maxRecallIdxCacheEntries {
		clear(recallCardsCache)
	}
	recallCardsCache[cacheKey] = ri
	recallCardsCacheMu.Unlock()
}

// sessionsDirPath returns the absolute sessions/ directory matching h.SessionsRoot().
func sessionsDirPath(h *store.Home) string {
	if h == nil {
		return ""
	}
	if h.PrivatePath() != "" {
		p := filepath.Join(h.PrivatePath(), "sessions")
		if _, err := os.Lstat(p); err == nil {
			return p
		}
	}
	if h.Path() != "" {
		p := filepath.Join(h.Path(), "sessions")
		if _, err := os.Lstat(p); err == nil {
			return p
		}
	}
	if h.PrivatePath() != "" {
		return filepath.Join(h.PrivatePath(), "sessions")
	}
	return filepath.Join(h.Path(), "sessions")
}

// RecallV1Dir returns PrivateRoot/local/recall-v1 for h.
func RecallV1Dir(h *store.Home) string {
	if h == nil {
		return ""
	}
	base := filepath.Join(h.PrivatePath(), "local")
	if h.PrivatePath() == "" {
		base = h.CachePath()
	}
	return filepath.Join(base, RecallIndexDirName)
}

// InvalidateRecallIndexCache drops all cached in-memory recall-v1 indexes for h.
func InvalidateRecallIndexCache(h *store.Home) {
	if h == nil {
		return
	}
	prefix := h.PrivatePath() + "|"
	recallIdxCacheMu.Lock()
	for k := range recallIdxCache {
		if strings.HasPrefix(k, prefix) {
			delete(recallIdxCache, k)
		}
	}
	recallIdxCacheMu.Unlock()
	recallCardsCacheMu.Lock()
	for k := range recallCardsCache {
		if strings.HasPrefix(k, prefix) {
			delete(recallCardsCache, k)
		}
	}
	recallCardsCacheMu.Unlock()
}

// ComputeErasuresDigest computes a deterministic SHA-256 digest covering all
// shared and private erasure tombstones plus any active purge_in_progress marker.
func ComputeErasuresDigest(h *store.Home) string {
	if h == nil {
		return ""
	}
	hasher := sha256.New()
	hashDir := func(tag, dir string) {
		if dir == "" {
			return
		}
		var rels []string
		_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if rel, rErr := filepath.Rel(dir, p); rErr == nil {
				rels = append(rels, filepath.ToSlash(rel))
			}
			return nil
		})
		slices.Sort(rels)
		for _, rel := range rels {
			raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
			if err != nil {
				continue
			}
			sum := sha256.Sum256(raw)
			_, _ = fmt.Fprintf(hasher, "%s:%s:%x\n", tag, rel, sum)
		}
	}
	hashDir("shared", filepath.Join(h.Path(), "erasures"))
	if h.PrivatePath() != "" {
		hashDir("private", filepath.Join(h.PrivatePath(), "erasures"))
		if raw, err := os.ReadFile(filepath.Join(h.PrivatePath(), purgeInProgressFileName)); err == nil {
			sum := sha256.Sum256(raw)
			_, _ = fmt.Fprintf(hasher, "purge_marker:%x\n", sum)
		}
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

// LoadVoiceHintsWithDigest reads PrivateRoot/local/recall-v1/voice-hints.jsonl in a
// single file read and returns both the parsed demote-only hints map and its exact
// SHA-256 hex digest ("" when missing) so digest and hints never skew (Lock 3 R2 P2).
func LoadVoiceHintsWithDigest(recallDir string) (map[string]map[int]string, string) {
	if recallDir == "" {
		return nil, ""
	}
	p := filepath.Join(recallDir, RecallVoiceHints)
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return nil, ""
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, ""
	}
	dig := sha256HexBytes(raw)
	out := make(map[string]map[int]string)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 16*1024), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var vh VoiceHint
		if err := json.Unmarshal(line, &vh); err != nil {
			continue
		}
		if vh.SID == "" || vh.Turn <= 0 || vh.Voice != "dispatched" {
			continue
		}
		m := out[vh.SID]
		if m == nil {
			m = make(map[int]string)
			out[vh.SID] = m
		}
		m[vh.Turn] = "dispatched"
	}
	return out, dig
}

// ComputeVoiceHintsDigest returns the SHA-256 hex digest of voice-hints.jsonl
// (or "" when the file does not exist) so base generations invalidate when hints change (P2-11).
func ComputeVoiceHintsDigest(recallDir string) string {
	_, dig := LoadVoiceHintsWithDigest(recallDir)
	return dig
}

// LoadVoiceHints reads PrivateRoot/local/recall-v1/voice-hints.jsonl strictly read-only.
// Missing file is not an error (P2.1). Hints only demote SpanOwner -> SpanAssistant.
func LoadVoiceHints(recallDir string) map[string]map[int]string {
	hints, _ := LoadVoiceHintsWithDigest(recallDir)
	return hints
}

// AppendVoiceHints writes demote-only voice hints to PrivateRoot/local/recall-v1/voice-hints.jsonl.
func AppendVoiceHints(h *store.Home, hints []VoiceHint) error {
	if h == nil || len(hints) == 0 {
		return nil
	}
	dir := RecallV1Dir(h)
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	existing := LoadVoiceHints(dir)
	var toWrite []VoiceHint
	for _, vh := range hints {
		if vh.SID == "" || vh.Turn <= 0 || vh.Voice != "dispatched" {
			continue
		}
		if existing != nil && existing[vh.SID][vh.Turn] == "dispatched" {
			continue
		}
		if existing == nil {
			existing = map[string]map[int]string{}
		}
		if existing[vh.SID] == nil {
			existing[vh.SID] = map[int]string{}
		}
		existing[vh.SID][vh.Turn] = "dispatched"
		toWrite = append(toWrite, vh)
	}
	if len(toWrite) == 0 {
		return nil
	}
	p := filepath.Join(dir, RecallVoiceHints)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, vh := range toWrite {
		raw, err := json.Marshal(vh)
		if err != nil {
			continue
		}
		if _, err := f.Write(append(raw, '\n')); err != nil {
			return err
		}
	}
	return f.Sync()
}

func applyVoiceHintToSpans(spans []Span, turn *SessionTurn, hints map[string]map[int]string) []Span {
	if turn == nil || hints == nil {
		return spans
	}
	if hints[turn.SessionID][turn.TurnSeq] != "dispatched" {
		return spans
	}
	// Demote-only: only SpanOwner is demoted to SpanAssistant (P2.1).
	out := slices.Clone(spans)
	for i := range out {
		if out[i].Class == SpanOwner {
			out[i].Class = SpanAssistant
			out[i].Reason = "voice-hint"
		}
	}
	return out
}

func computeFileHeadTail(f *os.File, offset int64) (headHex, tailHex string, lastByte byte, err error) {
	if offset <= 0 {
		return sha256HexBytes(nil), sha256HexBytes(nil), 0, nil
	}
	headLen := int(min(int64(4096), offset))
	headBuf := make([]byte, headLen)
	if _, err := io.ReadFull(io.NewSectionReader(f, 0, int64(headLen)), headBuf); err != nil {
		return "", "", 0, err
	}
	headHex = sha256HexBytes(headBuf)
	if offset <= 4096 {
		return headHex, headHex, headBuf[len(headBuf)-1], nil
	}
	tailLen := int(min(int64(4096), offset))
	tailBuf := make([]byte, tailLen)
	if _, err := io.ReadFull(io.NewSectionReader(f, offset-int64(tailLen), int64(tailLen)), tailBuf); err != nil {
		return "", "", 0, err
	}
	tailHex = sha256HexBytes(tailBuf)
	return headHex, tailHex, tailBuf[len(tailBuf)-1], nil
}

func sha256HexBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func extractTurnPlanePostings(turn *SessionTurn, spans []Span, dst map[string]int, redactFn func(string) string) {
	if turn == nil || turn.Erased || turn.Damaged {
		return
	}
	if redactFn == nil {
		redactFn = func(s string) string { return s }
	}
	if strings.TrimSpace(turn.Title) != "" {
		// Title tokens live on the owner plane if the turn has any owner span,
		// else on the assistant plane for assistant turns (redacted first per P1-2).
		hasOwner := false
		for _, sp := range spans {
			if sp.Class == SpanOwner {
				hasOwner = true
				break
			}
		}
		prefix := "a:"
		if hasOwner {
			prefix = "o:"
		}
		for _, tok := range TokenizeRecall(redactFn(turn.Title)) {
			dst[prefix+tok]++
		}
	}
	for _, sp := range spans {
		txt := turnSpanText(turn, sp)
		if txt == "" {
			continue
		}
		txt = redactFn(txt)
		var prefix string
		switch sp.Class {
		case SpanOwner:
			prefix = "o:"
		case SpanAssistant:
			prefix = "a:"
		default:
			prefix = "x:"
		}
		for _, tok := range TokenizeRecall(txt) {
			dst[prefix+tok]++
		}
	}
}

// parseSessionFileRangeForRecall reads [startOff, endBound) from fullPath stopping
// after the last '\n', parsing complete canonical lines with exact byte offsets and
// skipping invalid complete lines (counting them in badLines). Never modifies disk.
func parseSessionFileRangeForRecall(
	fullPath, relPath, entityID string,
	startOff, endBound int64,
	vOpts VerifySessionV2Options,
	hints map[string]map[int]string,
	echo *EchoWindow,
) (turns []IndexedTurn, effectiveEnd int64, badLines int, err error) {
	if endBound <= startOff {
		return nil, startOff, 0, nil
	}
	f, err := os.Open(fullPath)
	if err != nil {
		return nil, startOff, 0, err
	}
	defer f.Close()
	return parseSessionFileFromFile(f, relPath, entityID, startOff, endBound, vOpts, hints, echo)
}

// parseSessionFileFromFile reads [startOff, endBound) from an already-open *os.File
// using SectionReader so snapshot stat, hashing, warm-up, and parsing share a single fd (P2-10).
func parseSessionFileFromFile(
	f *os.File,
	relPath, entityID string,
	startOff, endBound int64,
	vOpts VerifySessionV2Options,
	hints map[string]map[int]string,
	echo *EchoWindow,
) (turns []IndexedTurn, effectiveEnd int64, badLines int, err error) {
	if f == nil || endBound <= startOff {
		return nil, startOff, 0, nil
	}
	data := make([]byte, endBound-startOff)
	n, rErr := io.ReadFull(io.NewSectionReader(f, startOff, endBound-startOff), data)
	if rErr != nil && !errors.Is(rErr, io.EOF) && !errors.Is(rErr, io.ErrUnexpectedEOF) {
		return nil, startOff, 0, rErr
	}
	data = data[:n]
	// Stop after the last '\n' (partial trailing line ignored, not an error, P2.3 step 5).
	lastNL := bytes.LastIndexByte(data, '\n')
	if lastNL < 0 {
		return nil, startOff, 0, nil
	}
	data = data[:lastNL+1]
	effectiveEnd = startOff + int64(len(data))

	sidHint := sessionIDFromRelPath(relPath)
	if echo == nil {
		echo = NewEchoWindow()
	}

	pos := 0
	for pos < len(data) {
		nl := bytes.IndexByte(data[pos:], '\n')
		if nl < 0 {
			break
		}
		lineRaw := data[pos : pos+nl+1]
		lineOff := startOff + int64(pos)
		lineLen := len(lineRaw)
		pos += nl + 1

		trimmed := bytes.TrimSpace(lineRaw)
		if len(trimmed) == 0 {
			continue
		}
		seq := probeTurnSeqFromLine(trimmed)
		if seq <= 0 {
			badLines++
			continue
		}
		// Extract sid & entity_id if not provided by caller (e.g. direct ReadSessionDelta calls).
		lineSID, lineEID := probeSIDAndEntityFromLine(trimmed)
		effSID := firstNonEmptyString(lineSID, sidHint)
		effEID := firstNonEmptyString(entityID, lineEID)
		turn, _, vErr := verifyOneSessionLineV2(trimmed, effEID, effSID, seq, unanchoredChain, vOpts)
		if vErr != nil {
			badLines++
			continue
		}
		if turn.Erased || turn.Damaged {
			continue
		}
		spans := ClassifyTurn(&turn, echo)
		spans = applyVoiceHintToSpans(spans, &turn, hints)
		echo.RecordTurn(&turn, spans)
		turns = append(turns, IndexedTurn{
			File:  relPath,
			Off:   lineOff,
			Len:   lineLen,
			Turn:  turn,
			Spans: spans,
		})
	}
	return turns, effectiveEnd, badLines, nil
}

func probeTurnSeqFromLine(line []byte) int {
	var probe struct {
		Env struct {
			TurnSeq int `json:"turn_seq"`
		} `json:"env"`
	}
	if err := json.Unmarshal(line, &probe); err != nil {
		return 0
	}
	return probe.Env.TurnSeq
}

func probeSIDAndEntityFromLine(line []byte) (sid, eid string) {
	var probe struct {
		Env struct {
			EntityID       string `json:"entity_id"`
			SessionID      string `json:"session_id"`
			ConversationID string `json:"conversation_id"`
			Client         string `json:"client"`
		} `json:"env"`
	}
	if err := json.Unmarshal(line, &probe); err != nil {
		return "", ""
	}
	sid = probe.Env.SessionID
	if sid == "" && probe.Env.ConversationID != "" {
		sid = probe.Env.ConversationID
	}
	return sid, probe.Env.EntityID
}

// encodeRecallPostings encodes postings in the exact LCRPOST1 binary format (P2.1).
func encodeRecallPostings(postings map[string][]RecallPosting) []byte {
	terms := make([]string, 0, len(postings))
	for t, list := range postings {
		if len(list) > 0 {
			terms = append(terms, t)
		}
	}
	slices.Sort(terms)

	var buf bytes.Buffer
	buf.WriteString(RecallPostingsMagic)
	var tmp [binary.MaxVarintLen64]byte
	writeUV := func(v uint64) {
		n := binary.PutUvarint(tmp[:], v)
		buf.Write(tmp[:n])
	}
	writeUV(uint64(len(terms)))
	for _, term := range terms {
		list := postings[term]
		slices.SortFunc(list, func(a, b RecallPosting) int { return a.DocID - b.DocID })
		writeUV(uint64(len(term)))
		buf.WriteString(term)
		writeUV(uint64(len(list)))
		prevDoc := 0
		for i, p := range list {
			delta := p.DocID
			if i > 0 {
				delta = p.DocID - prevDoc
			}
			prevDoc = p.DocID
			writeUV(uint64(delta))
			writeUV(uint64(p.TF))
		}
	}
	return buf.Bytes()
}

// decodeRecallPostings decodes an LCRPOST1 binary buffer with strict uint64
// bounds, monotonic docID delta validation, and safe allocation caps (Lock 3 P2-1).
func decodeRecallPostings(data []byte, maxDocs int) (map[string][]RecallPosting, error) {
	if len(data) < len(RecallPostingsMagic) || string(data[:len(RecallPostingsMagic)]) != RecallPostingsMagic {
		return nil, errors.New("invalid postings.bin magic")
	}
	if maxDocs < 0 {
		return nil, errors.New("invalid maxDocs")
	}
	pos := len(RecallPostingsMagic)
	readUV := func() (uint64, error) {
		v, n := binary.Uvarint(data[pos:])
		if n <= 0 {
			return 0, errors.New("truncated postings.bin uvarint")
		}
		pos += n
		return v, nil
	}
	termCount, err := readUV()
	if err != nil {
		return nil, err
	}
	if termCount > uint64(len(data)-pos) {
		return nil, errors.New("postings.bin term count exceeds payload")
	}
	outCap := int(termCount)
	if outCap > 65536 {
		outCap = 65536
	}
	out := make(map[string][]RecallPosting, outCap)
	for i := uint64(0); i < termCount; i++ {
		tLen, err := readUV()
		if err != nil || tLen > uint64(len(data)-pos) {
			return nil, errors.New("truncated postings.bin term")
		}
		term := string(data[pos : pos+int(tLen)])
		pos += int(tLen)
		df, err := readUV()
		if err != nil {
			return nil, err
		}
		if df > uint64(maxDocs) || df > uint64(len(data)-pos) {
			return nil, errors.New("postings.bin df out of range")
		}
		listCap := int(df)
		if listCap > 65536 {
			listCap = 65536
		}
		list := make([]RecallPosting, 0, listCap)
		var docU uint64
		for j := uint64(0); j < df; j++ {
			delta, err := readUV()
			if err != nil {
				return nil, err
			}
			tf, err := readUV()
			if err != nil {
				return nil, err
			}
			if j == 0 {
				docU = delta
			} else {
				if delta == 0 {
					return nil, errors.New("postings.bin non-increasing docID delta")
				}
				if delta > uint64(maxDocs)-docU {
					return nil, errors.New("postings.bin docID overflow")
				}
				docU += delta
			}
			if docU >= uint64(maxDocs) {
				return nil, errors.New("postings.bin docID out of range")
			}
			if tf == 0 || tf > 1<<30 {
				return nil, errors.New("postings.bin tf out of range")
			}
			list = append(list, RecallPosting{DocID: int(docU), TF: int(tf)})
		}
		out[term] = list
	}
	if pos != len(data) {
		return nil, errors.New("trailing bytes in postings.bin")
	}
	return out, nil
}

func fsyncFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	err = f.Sync()
	_ = f.Close()
	return err
}

func writeFileFsync(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func newRecallGenName() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "gen-" + hex.EncodeToString(b[:])
}

// discoverSessionRelFiles returns sorted relative paths of regular *.jsonl files under sessionsDir.
func discoverSessionRelFiles(sessionsDir string) ([]string, error) {
	if sessionsDir == "" {
		return nil, nil
	}
	st, err := os.Stat(sessionsDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !st.IsDir() {
		return nil, err
	}
	var rels []string
	err = filepath.WalkDir(sessionsDir, func(p string, d os.DirEntry, wErr error) error {
		if wErr != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".jsonl") {
			return nil
		}
		rel, rErr := filepath.Rel(sessionsDir, p)
		if rErr != nil {
			return nil
		}
		rels = append(rels, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.Sort(rels)
	return rels, nil
}

// BuildRecallIndex builds and atomically commits a new immutable recall-v1 generation
// under PrivateRoot/local/recall-v1/ (P2.1). Re-checks ErasuresDigest under the ledger
// purge lock before renaming CURRENT so a concurrent Purge can never be overwritten by
// a stale generation (TestPurgeRacesHarvest).
func (s *Service) BuildRecallIndex(ctx context.Context, h *store.Home, cfg ConfigV3) (*RecallIndex, error) {
	if h == nil {
		return nil, errors.New("nil home")
	}
	if hasPurgeInProgressMarker(h) {
		return nil, fail(ErrPurgeIncomplete, "unfinished purge in progress")
	}
	recallDir := RecallV1Dir(h)
	if recallDir == "" {
		return nil, errors.New("missing recall-v1 directory")
	}
	if err := os.MkdirAll(recallDir, 0o700); err != nil {
		return nil, err
	}

	erasuresBefore := ComputeErasuresDigest(h)
	policy, pErr := s.PolicyFor(h)
	if pErr != nil {
		return nil, pErr
	}
	redactFn := func(v string) string { return policy.Redact(v).Text }
	policyDigest := policy.ID()
	vOpts, err := sessionVerifyOptsForConfigStrict(h, cfg)
	if err != nil {
		return nil, err
	}
	hints, voiceHintsDigest := LoadVoiceHintsWithDigest(recallDir)

	sessionsDir := sessionsDirPath(h)
	rels, err := discoverSessionRelFiles(sessionsDir)
	if err != nil {
		return nil, err
	}

	marks := make([]FileMark, 0, len(rels))
	// Pre-count files per filename-SID so single-file sessions release temporary
	// anchorTF/spanTok maps immediately after each file finishes (streaming memory discipline).
	sidFileCount := make(map[string]int, len(rels))
	for _, rel := range rels {
		sidFileCount[sessionIDFromRelPath(rel)]++
	}

	cardBySID := make(map[string]SessionCard, len(rels))
	tmpSIDToID := make(map[string]int, len(rels))
	tmpIDToSID := make([]string, 0, len(rels))
	rawPostings := map[string][]RecallPosting{}
	fileSIDs := map[string][]string{}
	baseBadLines := 0

	for _, rel := range rels {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		full := filepath.Join(sessionsDir, filepath.FromSlash(rel))
		lst, lErr := os.Lstat(full)
		if lErr != nil || !lst.Mode().IsRegular() || lst.Mode()&os.ModeSymlink != 0 {
			continue
		}
		// P2-10: Single fd snapshot for stat, parse, and head/tail hashing.
		f, oErr := os.Open(full)
		if oErr != nil {
			continue
		}
		st, sErr := f.Stat()
		if sErr != nil || !st.Mode().IsRegular() {
			_ = f.Close()
			continue
		}
		snapSize := st.Size()
		snapMtime := st.ModTime().UTC().UnixNano()
		turns, effEnd, badLines, parseErr := parseSessionFileFromFile(f, rel, cfg.EntityID, 0, snapSize, vOpts, hints, nil)
		baseBadLines += badLines
		if parseErr != nil {
			_ = f.Close()
			continue
		}
		headHex, tailHex, _, htErr := computeFileHeadTail(f, effEnd)
		_ = f.Close()
		if htErr != nil {
			continue
		}
		// Stream per-file: build cards and accumulate postings for this file ONLY,
		// then immediately drop raw turns + ContentObj + Spans so memory stays bounded!
		fileTurnsBySID := map[string][]IndexedTurn{}
		filePostingsBySID := map[string]map[string]int{}
		for _, it := range turns {
			sid := it.Turn.SessionID
			if sid == "" {
				continue
			}
			fileTurnsBySID[sid] = append(fileTurnsBySID[sid], it)
			pm := filePostingsBySID[sid]
			if pm == nil {
				pm = map[string]int{}
				filePostingsBySID[sid] = pm
			}
			extractTurnPlanePostings(&it.Turn, it.Spans, pm, redactFn)
		}
		var sidsInFile []string
		if len(fileTurnsBySID) > 0 {
			sidsInFile = make([]string, 0, len(fileTurnsBySID))
			for sid, fTurns := range fileTurnsBySID {
				sidsInFile = append(sidsInFile, sid)
				dc := BuildCardWithRedact(fTurns, redactFn)
				if prev, exists := cardBySID[sid]; exists {
					cardBySID[sid] = MergeCard(prev, dc)
				} else {
					if sidFileCount[sid] <= 1 {
						// Single-file session: release temporary maps immediately.
						dc.anchorTF = nil
						dc.spanTok = nil
					}
					cardBySID[sid] = dc
				}
				tmpID, ok := tmpSIDToID[sid]
				if !ok {
					tmpID = len(tmpIDToSID)
					tmpSIDToID[sid] = tmpID
					tmpIDToSID = append(tmpIDToSID, sid)
				}
				for term, tf := range filePostingsBySID[sid] {
					if tf > 0 {
						rawPostings[term] = append(rawPostings[term], RecallPosting{DocID: tmpID, TF: tf})
					}
				}
			}
			slices.Sort(sidsInFile)
			fileSIDs[rel] = sidsInFile
		}
		marks = append(marks, FileMark{
			Path:       rel,
			Offset:     effEnd,
			MtimeNano:  snapMtime,
			HeadSHA256: headHex,
			TailSHA256: tailHex,
			SIDs:       sidsInFile,
		})
	}

	slices.SortFunc(marks, func(a, b FileMark) int { return strings.Compare(a.Path, b.Path) })
	sids := make([]string, 0, len(cardBySID))
	for sid := range cardBySID {
		sids = append(sids, sid)
	}
	slices.Sort(sids)

	cards := make([]SessionCard, 0, len(sids))
	bySID := make(map[string]int, len(sids))
	tmpToFinal := make([]int, len(tmpIDToSID))
	var cardsBuf bytes.Buffer

	for docID, sid := range sids {
		card := cardBySID[sid]
		card.anchorTF = nil
		card.spanTok = nil
		bySID[sid] = docID
		if tmpID, ok := tmpSIDToID[sid]; ok {
			tmpToFinal[tmpID] = docID
		}
		cards = append(cards, card)
		rawCard, mErr := json.Marshal(card)
		if mErr != nil {
			return nil, mErr
		}
		cardsBuf.Write(rawCard)
		cardsBuf.WriteByte('\n')
	}

	// Remap DocIDs in-place from temporary file-scan order to final sorted SID order,
	// coalescing duplicate DocIDs if a session spanned multiple files.
	for term, list := range rawPostings {
		for i := range list {
			list[i].DocID = tmpToFinal[list[i].DocID]
		}
		if len(list) > 1 {
			slices.SortFunc(list, func(a, b RecallPosting) int { return a.DocID - b.DocID })
			w := 0
			for r := 1; r < len(list); r++ {
				if list[r].DocID == list[w].DocID {
					list[w].TF += list[r].TF
				} else {
					w++
					list[w] = list[r]
				}
			}
			list = list[:w+1]
		}
		rawPostings[term] = list
	}
	allPostings := rawPostings

	cardsBytes := cardsBuf.Bytes()
	postingsBytes := encodeRecallPostings(allPostings)

	manifest := RecallManifest{
		Format:           RecallIndexFormat,
		Classifier:       SpanClassifierVersion,
		Tokenizer:        RecallTokenizerVersion,
		BuiltAt:          time.Now().UTC().Format(time.RFC3339Nano),
		ErasuresDigest:   erasuresBefore,
		PolicyDigest:     policyDigest,
		VoiceHintsDigest: voiceHintsDigest,
		BaseBadLines:     baseBadLines,
		Files:            marks,
		Docs:             len(cards),
		CardsSHA256:      sha256HexBytes(cardsBytes),
		PostingsSHA256:   sha256HexBytes(postingsBytes),
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	manifestBytes = append(manifestBytes, '\n')

	genName := newRecallGenName()
	genDir := filepath.Join(recallDir, genName)
	// Lock 3 P1-3: Stage into .staging-<suffix> outside the lock so concurrent builders
	// sweeping old gen-* directories inside h.Update never delete another builder's in-flight files.
	stagingDir := filepath.Join(recallDir, ".staging-"+strings.TrimPrefix(genName, "gen-"))
	cleanupStaging := func() { _ = os.RemoveAll(stagingDir) }
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return nil, err
	}
	if testHookRecallGenStep != nil {
		if err := testHookRecallGenStep("cards"); err != nil {
			cleanupStaging()
			return nil, err
		}
	}
	if err := writeFileFsync(filepath.Join(stagingDir, RecallCardsFile), cardsBytes); err != nil {
		cleanupStaging()
		return nil, err
	}
	if testHookRecallGenStep != nil {
		if err := testHookRecallGenStep("postings"); err != nil {
			cleanupStaging()
			return nil, err
		}
	}
	if err := writeFileFsync(filepath.Join(stagingDir, RecallPostingsFile), postingsBytes); err != nil {
		cleanupStaging()
		return nil, err
	}
	if testHookRecallGenStep != nil {
		if err := testHookRecallGenStep("manifest"); err != nil {
			cleanupStaging()
			return nil, err
		}
	}
	if err := writeFileFsync(filepath.Join(stagingDir, RecallManifestFile), manifestBytes); err != nil {
		cleanupStaging()
		return nil, err
	}
	_ = fsyncFile(stagingDir)

	if testHookRecallBeforeCommit != nil {
		testHookRecallBeforeCommit()
	}

	// Re-check ErasuresDigest, promote stagingDir -> genDir, flip CURRENT, and
	// sweep older gen-* directories strictly INSIDE the ledger lock (P2.1 / Lock 3 P1-3).
	committed := false
	promoted := false
	commitErr := h.Update(ctx, func(_ *store.Tx) error {
		if hasPurgeInProgressMarker(h) {
			return fail(ErrPurgeIncomplete, "purge in progress; discarding stale recall generation")
		}
		if ComputeErasuresDigest(h) != erasuresBefore {
			return fail(ErrSnapshotDrift, "erasures_digest changed during recall-v1 build; discarding stale generation")
		}
		// P1-3: Confirm our staged generation directory is intact before promoting & flipping CURRENT.
		if st, sErr := os.Lstat(filepath.Join(stagingDir, RecallManifestFile)); sErr != nil || !st.Mode().IsRegular() {
			return fail(ErrSnapshotDrift, "staged recall generation disappeared before commit")
		}
		if err := os.Rename(stagingDir, genDir); err != nil {
			return err
		}
		promoted = true
		if testHookRecallGenStep != nil {
			if err := testHookRecallGenStep("current_tmp"); err != nil {
				return err
			}
		}
		tmpCur := filepath.Join(recallDir, RecallCurrentFile+".tmp."+genName)
		if err := writeFileFsync(tmpCur, []byte(genName+"\n")); err != nil {
			_ = os.Remove(tmpCur)
			return err
		}
		if testHookRecallGenStep != nil {
			if err := testHookRecallGenStep("current_rename"); err != nil {
				_ = os.Remove(tmpCur)
				return err
			}
		}
		if err := os.Rename(tmpCur, filepath.Join(recallDir, RecallCurrentFile)); err != nil {
			_ = os.Remove(tmpCur)
			return err
		}
		_ = fsyncFile(recallDir)
		// P1-3 & P2-15: Delete older gen-* directories, stale CURRENT.tmp.* files, and
		// abandoned .staging-* directories older than 10 minutes under lock AFTER CURRENT rename.
		if entries, rErr := os.ReadDir(recallDir); rErr == nil {
			staleCutoff := time.Now().Add(-10 * time.Minute)
			for _, e := range entries {
				name := e.Name()
				if e.IsDir() && strings.HasPrefix(name, "gen-") && name != genName {
					_ = os.RemoveAll(filepath.Join(recallDir, name))
				} else if e.IsDir() && strings.HasPrefix(name, ".staging-") {
					if info, iErr := e.Info(); iErr == nil && info.ModTime().Before(staleCutoff) {
						_ = os.RemoveAll(filepath.Join(recallDir, name))
					}
				} else if !e.IsDir() && strings.HasPrefix(name, RecallCurrentFile+".tmp.") {
					_ = os.Remove(filepath.Join(recallDir, name))
				}
			}
		}
		committed = true
		return nil
	})
	if commitErr != nil || !committed {
		if promoted {
			_ = os.RemoveAll(genDir)
		} else {
			cleanupStaging()
		}
		return nil, commitErr
	}

	ri := &RecallIndex{
		GenName:  genName,
		Manifest: manifest,
		Cards:    cards,
		BySID:    bySID,
		Postings: allPostings,
		FileSIDs: fileSIDs,
	}
	cacheKey := h.PrivatePath() + "|" + erasuresBefore + "|" + policyDigest + "|" + voiceHintsDigest + "|" + genName
	putRecallIdxCache(h.PrivatePath(), cacheKey, ri)
	putRecallCardsCache(h.PrivatePath(), cacheKey, ri)
	return ri, nil
}

// LoadRecallIndex loads and verifies the active recall-v1 generation strictly read-only.
// Returns (nil, nil) if absent, corrupt, version-mismatched, or ErasuresDigest-mismatched
// (P2.3 step 1: treat base as absent). Never writes to disk.
func LoadRecallIndex(h *store.Home) (*RecallIndex, error) {
	return LoadRecallIndexWithPolicy(h, "")
}

// LoadRecallCardsOnlyWithPolicy loads ONLY manifest.json + cards.jsonl (never reading
// or decoding postings.bin) for callers such as Portrait v2 Thread Map and card drill-down.
// If the full RecallIndex is already cached in memory, it reuses it with 0 disk I/O.
func LoadRecallCardsOnlyWithPolicy(h *store.Home, expectedPolicyID string) (*RecallIndex, error) {
	return loadRecallIndexInternal(h, expectedPolicyID, false)
}

// LoadRecallIndexWithPolicy loads and verifies the active recall-v1 generation,
// additionally enforcing redaction policy digest (when expectedPolicyID != "") and
// voice-hints digest parity, with a single retry if a concurrent commit swept the
// previously pointed generation right after CURRENT was read (P1-2, P2-11, P2-16).
func LoadRecallIndexWithPolicy(h *store.Home, expectedPolicyID string) (*RecallIndex, error) {
	return loadRecallIndexInternal(h, expectedPolicyID, true)
}

func loadRecallIndexInternal(h *store.Home, expectedPolicyID string, loadPostings bool) (*RecallIndex, error) {
	if h == nil {
		return nil, nil
	}
	recallDir := RecallV1Dir(h)
	if recallDir == "" {
		return nil, nil
	}
	curPath := filepath.Join(recallDir, RecallCurrentFile)

	for attempt := 0; attempt < 2; attempt++ {
		curRaw, err := os.ReadFile(curPath)
		if err != nil {
			return nil, nil
		}
		genName := strings.TrimSpace(string(curRaw))
		if !strings.HasPrefix(genName, "gen-") || strings.ContainsAny(genName, "/\\") {
			return nil, nil
		}
		liveDigest := ComputeErasuresDigest(h)
		liveVoiceDigest := ComputeVoiceHintsDigest(recallDir)
		cacheKey := h.PrivatePath() + "|" + liveDigest + "|" + expectedPolicyID + "|" + liveVoiceDigest + "|" + genName

		recallIdxCacheMu.RLock()
		if cached, ok := recallIdxCache[cacheKey]; ok {
			recallIdxCacheMu.RUnlock()
			return cached, nil
		}
		recallIdxCacheMu.RUnlock()

		if !loadPostings {
			recallCardsCacheMu.RLock()
			if cached, ok := recallCardsCache[cacheKey]; ok {
				recallCardsCacheMu.RUnlock()
				return cached, nil
			}
			recallCardsCacheMu.RUnlock()
		}

		genDir := filepath.Join(recallDir, genName)
		manRaw, err := os.ReadFile(filepath.Join(genDir, RecallManifestFile))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && attempt == 0 {
				continue
			}
			return nil, nil
		}
		var manifest RecallManifest
		if err := json.Unmarshal(manRaw, &manifest); err != nil {
			return nil, nil
		}
		if manifest.Format != RecallIndexFormat ||
			manifest.Classifier != SpanClassifierVersion ||
			manifest.Tokenizer != RecallTokenizerVersion ||
			manifest.ErasuresDigest != liveDigest ||
			manifest.VoiceHintsDigest != liveVoiceDigest ||
			(expectedPolicyID != "" && manifest.PolicyDigest != expectedPolicyID) {
			return nil, nil
		}
		cardsRaw, err := os.ReadFile(filepath.Join(genDir, RecallCardsFile))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && attempt == 0 {
				continue
			}
			return nil, nil
		}
		if sha256HexBytes(cardsRaw) != manifest.CardsSHA256 {
			return nil, nil
		}
		var postingsRaw []byte
		if loadPostings {
			postingsRaw, err = os.ReadFile(filepath.Join(genDir, RecallPostingsFile))
			if err != nil {
				if errors.Is(err, os.ErrNotExist) && attempt == 0 {
					continue
				}
				return nil, nil
			}
			if sha256HexBytes(postingsRaw) != manifest.PostingsSHA256 {
				return nil, nil
			}
		}

		cards := make([]SessionCard, 0, manifest.Docs)
		bySID := make(map[string]int, manifest.Docs)
		fileSIDs := map[string][]string{}
		fileSIDSeen := map[string]map[string]struct{}{}
		// P1-4: Seed fileSIDs from FileMark.SIDs persisted in manifest (covers assistant-only/no-owner sessions).
		for _, fm := range manifest.Files {
			for _, sid := range fm.SIDs {
				if sid == "" {
					continue
				}
				if fileSIDSeen[fm.Path] == nil {
					fileSIDSeen[fm.Path] = map[string]struct{}{}
				}
				fileSIDSeen[fm.Path][sid] = struct{}{}
			}
		}
		sc := bufio.NewScanner(bytes.NewReader(cardsRaw))
		sc.Buffer(make([]byte, 0, 64*1024), 8<<20)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var card SessionCard
			if err := json.Unmarshal(line, &card); err != nil {
				return nil, nil
			}
			docID := len(cards)
			cards = append(cards, card)
			bySID[card.SID] = docID
			for _, loc := range card.Owner {
				if loc.File != "" {
					if fileSIDSeen[loc.File] == nil {
						fileSIDSeen[loc.File] = map[string]struct{}{}
					}
					fileSIDSeen[loc.File][card.SID] = struct{}{}
				}
			}
			if card.Title != nil && card.Title.File != "" {
				if fileSIDSeen[card.Title.File] == nil {
					fileSIDSeen[card.Title.File] = map[string]struct{}{}
				}
				fileSIDSeen[card.Title.File][card.SID] = struct{}{}
			}
		}
		if err := sc.Err(); err != nil {
			return nil, nil
		}
		if len(cards) != manifest.Docs {
			return nil, nil
		}
		for f, set := range fileSIDSeen {
			sids := make([]string, 0, len(set))
			for sid := range set {
				sids = append(sids, sid)
			}
			slices.Sort(sids)
			fileSIDs[f] = sids
		}

		var postings map[string][]RecallPosting
		if loadPostings {
			postings, err = decodeRecallPostings(postingsRaw, len(cards))
			if err != nil {
				return nil, nil
			}
		}

		ri := &RecallIndex{
			GenName:  genName,
			Manifest: manifest,
			Cards:    cards,
			BySID:    bySID,
			Postings: postings,
			FileSIDs: fileSIDs,
		}
		if loadPostings {
			putRecallIdxCache(h.PrivatePath(), cacheKey, ri)
			putRecallCardsCache(h.PrivatePath(), cacheKey, ri)
		} else {
			putRecallCardsCache(h.PrivatePath(), cacheKey, ri)
		}
		return ri, nil
	}
	return nil, nil
}
