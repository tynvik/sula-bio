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
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	RecallIndexFormat          = "sula-bio/local-recall@1"
	RecallIndexDirName         = "recall-v1"
	RecallCurrentFile          = "CURRENT"
	RecallManifestFile         = "manifest.json"
	RecallCardsFile            = "cards.jsonl"
	RecallPostingsFile         = "postings.bin"
	RecallVoiceHints           = "voice-hints.jsonl"
	RecallPostingsMagic        = "LCRPOST2"
	RecallPostingsBlockTerms   = 64
	recallPostingsFooterSize   = 32
	maxRecallBlockCacheEntries = 64
	maxAssistantAnchorsPerTurn = 256
	maxPasteAnchorsPerTurn     = 64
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
	PostingsFormat   string     `json:"postings_format,omitempty"`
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

type compactPosting struct {
	docID uint32
	tf    uint32
}

type postingsBlockDirEntry struct {
	firstTerm string
	off       int64
	length    uint32
}

// RecallPostingsReader serves O(log V) on-disk ReadAt lookups over an LCRPOST2
// sparse-directory postings.bin without materializing the corpus postings map in heap.
type RecallPostingsReader struct {
	path       string
	fileSize   int64
	maxDocs    int
	numTerms   uint32
	dir        []postingsBlockDirEntry
	cacheMu    sync.RWMutex
	blockCache map[int]map[string][]RecallPosting
}

// RecallIndex is the in-memory representation of a validated recall-v1 generation.
type RecallIndex struct {
	GenName        string
	Manifest       RecallManifest
	Cards          []SessionCard
	BySID          map[string]int
	Postings       map[string][]RecallPosting // nil for disk-backed LCRPOST2; use LookupBasePostings / BaseDocFreq
	PostingsReader *RecallPostingsReader      // sparse on-disk LCRPOST2 reader
	FileSIDs       map[string][]string        // file relpath -> sorted SIDs contributed by that file
}

// LookupBasePostings returns the sorted base postings slice for term via O(log V)
// sparse block ReadAt (or in-memory Postings if populated).
func (ri *RecallIndex) LookupBasePostings(term string) []RecallPosting {
	if ri == nil {
		return nil
	}
	if ri.PostingsReader != nil {
		return ri.PostingsReader.Lookup(term)
	}
	if ri.Postings != nil {
		return ri.Postings[term]
	}
	return nil
}

// BaseDocFreq returns the document frequency of term in the base index.
func (ri *RecallIndex) BaseDocFreq(term string) int {
	if ri == nil {
		return 0
	}
	if ri.PostingsReader != nil {
		return len(ri.PostingsReader.Lookup(term))
	}
	if ri.Postings != nil {
		return len(ri.Postings[term])
	}
	return 0
}

// ForEachTerm streams every term in the base index (for diagnostics/tests) without
// keeping the entire postings map in heap.
func (ri *RecallIndex) ForEachTerm(fn func(term string) bool) error {
	if ri == nil || fn == nil {
		return nil
	}
	if ri.Postings != nil {
		for term := range ri.Postings {
			if !fn(term) {
				return nil
			}
		}
		return nil
	}
	if ri.PostingsReader == nil {
		return nil
	}
	return ri.PostingsReader.ForEachTerm(fn)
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

func mergeTopPlaneAnchors(prefix string, planeTF map[string]int, capN int, dst map[string]int) {
	if len(planeTF) == 0 {
		return
	}
	if capN <= 0 || len(planeTF) <= capN {
		for tok, n := range planeTF {
			dst[prefix+tok] += n
		}
		return
	}
	type kv struct {
		tok string
		n   int
	}
	list := make([]kv, 0, len(planeTF))
	for tok, n := range planeTF {
		list = append(list, kv{tok: tok, n: n})
	}
	slices.SortFunc(list, func(a, b kv) int {
		if a.n != b.n {
			if a.n > b.n {
				return -1
			}
			return 1
		}
		return strings.Compare(a.tok, b.tok)
	})
	for i := 0; i < capN; i++ {
		dst[prefix+list[i].tok] += list[i].n
	}
}

func extractTurnPlanePostings(turn *SessionTurn, spans []Span, dst map[string]int, redactFn func(string) string) {
	if turn == nil || turn.Erased || turn.Damaged {
		return
	}
	if redactFn == nil {
		redactFn = func(s string) string { return s }
	}
	var asstTF map[string]int
	var pasteTF map[string]int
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
		for _, tok := range TokenizeRecall(redactFn(turn.Title)) {
			if hasOwner {
				dst["o:"+tok]++
			} else {
				if asstTF == nil {
					asstTF = map[string]int{}
				}
				asstTF[tok]++
			}
		}
	}
	for _, sp := range spans {
		txt := turnSpanText(turn, sp)
		if txt == "" {
			continue
		}
		txt = redactFn(txt)
		switch sp.Class {
		case SpanOwner:
			// Owner plane ("o:") stays 100% uncapped and lossless.
			for _, tok := range TokenizeRecall(txt) {
				dst["o:"+tok]++
			}
		case SpanAssistant:
			if asstTF == nil {
				asstTF = map[string]int{}
			}
			for _, tok := range TokenizeRecall(txt) {
				asstTF[tok]++
			}
		default:
			if pasteTF == nil {
				pasteTF = map[string]int{}
			}
			for _, tok := range TokenizeRecall(txt) {
				pasteTF[tok]++
			}
		}
	}
	// Bound non-owner planes per turn (a: <= 256, x: <= 64 highest-TF anchors) so huge tool
	// outputs/logs never bloat postings.bin or rebuild RSS.
	mergeTopPlaneAnchors("a:", asstTF, maxAssistantAnchorsPerTurn, dst)
	mergeTopPlaneAnchors("x:", pasteTF, maxPasteAnchorsPerTurn, dst)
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

// writeRecallPostingsV2File streams compact postings directly to disk in LCRPOST2
// 64-term sparse-block format with a fixed 32-byte footer, computing SHA-256 on the fly
// without materializing the entire postings.bin in heap.
func writeRecallPostingsV2File(path string, postings map[string][]compactPosting) (string, error) {
	terms := make([]string, 0, len(postings))
	for t, list := range postings {
		if len(list) > 0 {
			terms = append(terms, t)
		}
	}
	slices.Sort(terms)

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	hasher := sha256.New()
	bw := bufio.NewWriterSize(io.MultiWriter(f, hasher), 64*1024)
	var written int64
	writeRaw := func(p []byte) error {
		n, wErr := bw.Write(p)
		written += int64(n)
		return wErr
	}
	if err := writeRaw([]byte(RecallPostingsMagic)); err != nil {
		_ = f.Close()
		return "", err
	}

	var dir []postingsBlockDirEntry
	var blkBuf bytes.Buffer
	var uvTmp [binary.MaxVarintLen64]byte
	putUV := func(dst *bytes.Buffer, v uint64) {
		n := binary.PutUvarint(uvTmp[:], v)
		dst.Write(uvTmp[:n])
	}

	for start := 0; start < len(terms); start += RecallPostingsBlockTerms {
		end := min(start+RecallPostingsBlockTerms, len(terms))
		blkBuf.Reset()
		putUV(&blkBuf, uint64(end-start))
		for _, term := range terms[start:end] {
			list := postings[term]
			putUV(&blkBuf, uint64(len(term)))
			blkBuf.WriteString(term)
			putUV(&blkBuf, uint64(len(list)))
			var prevDoc uint32
			for i, p := range list {
				delta := p.docID
				if i > 0 {
					delta = p.docID - prevDoc
				}
				prevDoc = p.docID
				putUV(&blkBuf, uint64(delta))
				putUV(&blkBuf, uint64(p.tf))
			}
		}
		blkOff := written
		blkBytes := blkBuf.Bytes()
		if err := writeRaw(blkBytes); err != nil {
			_ = f.Close()
			return "", err
		}
		dir = append(dir, postingsBlockDirEntry{
			firstTerm: terms[start],
			off:       blkOff,
			length:    uint32(len(blkBytes)),
		})
	}

	dirOff := written
	var dirBuf bytes.Buffer
	var le8 [8]byte
	var le4 [4]byte
	for _, de := range dir {
		putUV(&dirBuf, uint64(len(de.firstTerm)))
		dirBuf.WriteString(de.firstTerm)
		binary.LittleEndian.PutUint64(le8[:], uint64(de.off))
		dirBuf.Write(le8[:])
		binary.LittleEndian.PutUint32(le4[:], de.length)
		dirBuf.Write(le4[:])
	}
	dirBytes := dirBuf.Bytes()
	if err := writeRaw(dirBytes); err != nil {
		_ = f.Close()
		return "", err
	}

	var footer [recallPostingsFooterSize]byte
	binary.LittleEndian.PutUint64(footer[0:8], uint64(dirOff))
	binary.LittleEndian.PutUint32(footer[8:12], uint32(len(dirBytes)))
	binary.LittleEndian.PutUint32(footer[12:16], uint32(len(terms)))
	binary.LittleEndian.PutUint32(footer[16:20], uint32(len(dir)))
	binary.LittleEndian.PutUint32(footer[20:24], 0)
	copy(footer[24:32], RecallPostingsMagic)
	if err := writeRaw(footer[:]); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// decodeRecallPostingsBlock decodes one LCRPOST2 64-term block with strict uint64
// bounds, monotonic docID delta validation, and safe allocation caps (Lock 3 P2-1).
func decodeRecallPostingsBlock(data []byte, maxDocs int) (map[string][]RecallPosting, error) {
	if maxDocs < 0 {
		return nil, errors.New("invalid maxDocs")
	}
	pos := 0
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
	if termCount == 0 || termCount > RecallPostingsBlockTerms || termCount > uint64(len(data)-pos) {
		return nil, errors.New("postings.bin block term count out of range")
	}
	out := make(map[string][]RecallPosting, int(termCount))
	prevTerm := ""
	for i := uint64(0); i < termCount; i++ {
		tLen, err := readUV()
		if err != nil || tLen > uint64(len(data)-pos) {
			return nil, errors.New("truncated postings.bin term")
		}
		term := string(data[pos : pos+int(tLen)])
		pos += int(tLen)
		if i > 0 && term <= prevTerm {
			return nil, errors.New("postings.bin block terms out of order")
		}
		prevTerm = term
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
		return nil, errors.New("trailing bytes in postings.bin block")
	}
	return out, nil
}

// openRecallPostingsReader verifies postings.bin via streaming SHA-256 (32 KB buffer,
// zero heap bloat), validates the LCRPOST2 header/footer, and loads ONLY the compact
// sparse block directory into memory. The file is closed before returning (0 leaked fds).
func openRecallPostingsReader(path, expectedSHA256 string, maxDocs int) (*RecallPostingsReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	fileSize := st.Size()
	if fileSize < int64(len(RecallPostingsMagic)+recallPostingsFooterSize) {
		return nil, errors.New("postings.bin too small")
	}
	if expectedSHA256 != "" {
		hasher := sha256.New()
		buf := make([]byte, 32*1024)
		if _, err := io.CopyBuffer(hasher, f, buf); err != nil {
			return nil, err
		}
		if hex.EncodeToString(hasher.Sum(nil)) != expectedSHA256 {
			return nil, errors.New("postings.bin sha256 mismatch")
		}
	}

	var hdr [8]byte
	if _, err := io.ReadFull(io.NewSectionReader(f, 0, 8), hdr[:]); err != nil {
		return nil, err
	}
	if string(hdr[:]) != RecallPostingsMagic {
		return nil, errors.New("invalid postings.bin header magic")
	}

	var foot [recallPostingsFooterSize]byte
	if _, err := io.ReadFull(io.NewSectionReader(f, fileSize-recallPostingsFooterSize, recallPostingsFooterSize), foot[:]); err != nil {
		return nil, err
	}
	if string(foot[24:32]) != RecallPostingsMagic {
		return nil, errors.New("invalid postings.bin footer magic")
	}
	dirOff := binary.LittleEndian.Uint64(foot[0:8])
	dirLen := binary.LittleEndian.Uint32(foot[8:12])
	numTerms := binary.LittleEndian.Uint32(foot[12:16])
	numBlocks := binary.LittleEndian.Uint32(foot[16:20])
	footerStart := uint64(fileSize - recallPostingsFooterSize)
	if dirOff < 8 || dirOff > footerStart || uint64(dirLen) != footerStart-dirOff {
		return nil, errors.New("postings.bin directory bounds invalid")
	}
	if numBlocks > 0 && dirLen == 0 {
		return nil, errors.New("postings.bin empty directory for non-zero blocks")
	}
	if uint64(numBlocks) > uint64(dirLen)/12+1 {
		return nil, errors.New("postings.bin block count exceeds directory")
	}

	dirRaw := make([]byte, dirLen)
	if dirLen > 0 {
		if _, err := io.ReadFull(io.NewSectionReader(f, int64(dirOff), int64(dirLen)), dirRaw); err != nil {
			return nil, err
		}
	}
	dir := make([]postingsBlockDirEntry, 0, numBlocks)
	pos := 0
	for b := uint32(0); b < numBlocks; b++ {
		tLen, n := binary.Uvarint(dirRaw[pos:])
		if n <= 0 {
			return nil, errors.New("truncated postings.bin directory varint")
		}
		pos += n
		if tLen > uint64(len(dirRaw)-pos) {
			return nil, errors.New("truncated postings.bin directory term")
		}
		firstTerm := string(dirRaw[pos : pos+int(tLen)])
		pos += int(tLen)
		if pos+12 > len(dirRaw) {
			return nil, errors.New("truncated postings.bin directory offset")
		}
		bOff := binary.LittleEndian.Uint64(dirRaw[pos : pos+8])
		bLen := binary.LittleEndian.Uint32(dirRaw[pos+8 : pos+12])
		pos += 12
		if bOff < 8 || bLen == 0 || bOff > dirOff || uint64(bLen) > dirOff-bOff {
			return nil, errors.New("postings.bin block range invalid")
		}
		if b > 0 && firstTerm <= dir[b-1].firstTerm {
			return nil, errors.New("postings.bin directory out of order")
		}
		dir = append(dir, postingsBlockDirEntry{
			firstTerm: firstTerm,
			off:       int64(bOff),
			length:    bLen,
		})
	}
	if pos != len(dirRaw) {
		return nil, errors.New("trailing bytes in postings.bin directory")
	}
	return &RecallPostingsReader{
		path:       path,
		fileSize:   fileSize,
		maxDocs:    maxDocs,
		numTerms:   numTerms,
		dir:        dir,
		blockCache: make(map[int]map[string][]RecallPosting, 16),
	}, nil
}

func (r *RecallPostingsReader) readBlock(bi int) (map[string][]RecallPosting, error) {
	if r == nil || bi < 0 || bi >= len(r.dir) {
		return nil, nil
	}
	r.cacheMu.RLock()
	if blk, ok := r.blockCache[bi]; ok {
		r.cacheMu.RUnlock()
		return blk, nil
	}
	r.cacheMu.RUnlock()

	de := r.dir[bi]
	f, err := os.Open(r.path)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, de.length)
	_, err = io.ReadFull(io.NewSectionReader(f, de.off, int64(de.length)), buf)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	blk, err := decodeRecallPostingsBlock(buf, r.maxDocs)
	if err != nil {
		return nil, err
	}

	r.cacheMu.Lock()
	if len(r.blockCache) >= maxRecallBlockCacheEntries {
		clear(r.blockCache)
	}
	r.blockCache[bi] = blk
	r.cacheMu.Unlock()
	return blk, nil
}

// Lookup binary-searches the sparse directory and preads ONLY the single 64-term block
// that may contain term.
func (r *RecallPostingsReader) Lookup(term string) []RecallPosting {
	if r == nil || len(r.dir) == 0 || term == "" {
		return nil
	}
	if term < r.dir[0].firstTerm {
		return nil
	}
	// Find largest bi with r.dir[bi].firstTerm <= term.
	lo, hi := 0, len(r.dir)-1
	for lo < hi {
		mid := lo + (hi-lo+1)/2
		if r.dir[mid].firstTerm <= term {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	blk, err := r.readBlock(lo)
	if err != nil || blk == nil {
		return nil
	}
	return blk[term]
}

// ForEachTerm streams all blocks sequentially without holding the whole index in heap.
func (r *RecallPostingsReader) ForEachTerm(fn func(term string) bool) error {
	if r == nil || fn == nil || len(r.dir) == 0 {
		return nil
	}
	f, err := os.Open(r.path)
	if err != nil {
		return err
	}
	defer f.Close()
	var buf []byte
	for _, de := range r.dir {
		if cap(buf) < int(de.length) {
			buf = make([]byte, de.length)
		} else {
			buf = buf[:de.length]
		}
		if _, err := io.ReadFull(io.NewSectionReader(f, de.off, int64(de.length)), buf); err != nil {
			return err
		}
		blk, err := decodeRecallPostingsBlock(buf, r.maxDocs)
		if err != nil {
			return err
		}
		for term := range blk {
			if !fn(term) {
				return nil
			}
		}
	}
	return nil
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
type sessionDiskStat struct {
	Rel       string
	Size      int64
	MtimeNano int64
}

type pendingSessionEntry struct {
	rel   string
	entry os.DirEntry
}

func collectPendingSessionEntries(curDir, relPrefix string, dst *[]pendingSessionEntry) {
	entries, err := os.ReadDir(curDir)
	if err != nil {
		return
	}
	for _, d := range entries {
		if d.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := d.Name()
		rel := name
		if relPrefix != "" {
			rel = relPrefix + "/" + name
		}
		if d.IsDir() {
			collectPendingSessionEntries(filepath.Join(curDir, name), rel, dst)
			continue
		}
		if strings.HasSuffix(name, ".jsonl") {
			*dst = append(*dst, pendingSessionEntry{rel: rel, entry: d})
		}
	}
}

// discoverSessionFilesMeta enumerates regular non-symlink .jsonl files under sessionsDir
// with a single stat per file, collecting directory entries via fast ReadDir (no per-file
// stat) and fanning out d.Info() across worker goroutines so 7,000-session cold scans
// complete in a few milliseconds even when concentrated in 1–2 month directories.
func discoverSessionFilesMeta(sessionsDir string) ([]sessionDiskStat, error) {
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
	var pending []pendingSessionEntry
	collectPendingSessionEntries(sessionsDir, "", &pending)
	if len(pending) == 0 {
		return nil, nil
	}
	statChunk := func(slice []pendingSessionEntry) []sessionDiskStat {
		chunkOut := make([]sessionDiskStat, 0, len(slice))
		for _, p := range slice {
			info, iErr := p.entry.Info()
			if iErr != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			chunkOut = append(chunkOut, sessionDiskStat{
				Rel:       p.rel,
				Size:      info.Size(),
				MtimeNano: info.ModTime().UTC().UnixNano(),
			})
		}
		return chunkOut
	}
	var out []sessionDiskStat
	if len(pending) < 64 {
		out = statChunk(pending)
	} else {
		workers := min(max(runtime.GOMAXPROCS(0), 2), 8)
		chunkSize := (len(pending) + workers - 1) / workers
		if chunkSize < 32 {
			chunkSize = 32
		}
		numChunks := (len(pending) + chunkSize - 1) / chunkSize
		parts := make([][]sessionDiskStat, numChunks)
		var wg sync.WaitGroup
		wg.Add(numChunks)
		for c := 0; c < numChunks; c++ {
			start := c * chunkSize
			end := min(start+chunkSize, len(pending))
			go func(idx int, sub []pendingSessionEntry) {
				defer wg.Done()
				parts[idx] = statChunk(sub)
			}(c, pending[start:end])
		}
		wg.Wait()
		out = make([]sessionDiskStat, 0, len(pending))
		for _, part := range parts {
			out = append(out, part...)
		}
	}
	slices.SortFunc(out, func(a, b sessionDiskStat) int {
		return strings.Compare(a.Rel, b.Rel)
	})
	return out, nil
}

func discoverSessionRelFiles(sessionsDir string) ([]string, error) {
	files, err := discoverSessionFilesMeta(sessionsDir)
	if err != nil || len(files) == 0 {
		return nil, err
	}
	rels := make([]string, len(files))
	for i, f := range files {
		rels[i] = f.Rel
	}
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
	tmpSIDToID := make(map[string]uint32, len(rels))
	tmpIDToSID := make([]string, 0, len(rels))
	rawPostings := map[string][]compactPosting{}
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
		// Stream per-file: build cards and accumulate compact uint32 postings for this file ONLY,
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
					tmpID = uint32(len(tmpIDToSID))
					tmpSIDToID[sid] = tmpID
					tmpIDToSID = append(tmpIDToSID, sid)
				}
				for term, tf := range filePostingsBySID[sid] {
					if tf > 0 {
						rawPostings[term] = append(rawPostings[term], compactPosting{docID: tmpID, tf: uint32(min(tf, 1<<30))})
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
	tmpToFinal := make([]uint32, len(tmpIDToSID))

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
	// Stream cards.jsonl directly to disk while computing SHA-256 (zero giant buffer).
	cardsPath := filepath.Join(stagingDir, RecallCardsFile)
	cf, err := os.OpenFile(cardsPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		cleanupStaging()
		return nil, err
	}
	cardsHasher := sha256.New()
	cardsBW := bufio.NewWriterSize(io.MultiWriter(cf, cardsHasher), 64*1024)
	for docID, sid := range sids {
		card := cardBySID[sid]
		card.anchorTF = nil
		card.spanTok = nil
		bySID[sid] = docID
		if tmpID, ok := tmpSIDToID[sid]; ok {
			tmpToFinal[tmpID] = uint32(docID)
		}
		cards = append(cards, card)
		rawCard, mErr := json.Marshal(card)
		if mErr != nil {
			_ = cf.Close()
			cleanupStaging()
			return nil, mErr
		}
		if _, wErr := cardsBW.Write(rawCard); wErr != nil {
			_ = cf.Close()
			cleanupStaging()
			return nil, wErr
		}
		if wErr := cardsBW.WriteByte('\n'); wErr != nil {
			_ = cf.Close()
			cleanupStaging()
			return nil, wErr
		}
	}
	if err := cardsBW.Flush(); err != nil {
		_ = cf.Close()
		cleanupStaging()
		return nil, err
	}
	if err := cf.Sync(); err != nil {
		_ = cf.Close()
		cleanupStaging()
		return nil, err
	}
	if err := cf.Close(); err != nil {
		cleanupStaging()
		return nil, err
	}
	cardsSHA := hex.EncodeToString(cardsHasher.Sum(nil))
	cardBySID = nil
	tmpSIDToID = nil
	tmpIDToSID = nil

	// Remap compact DocIDs in-place from temporary file-scan order to final sorted SID order,
	// coalescing duplicate DocIDs if a session spanned multiple files.
	termStep := 0
	for term, list := range rawPostings {
		termStep++
		if termStep&1023 == 0 && ctx != nil && ctx.Err() != nil {
			cleanupStaging()
			return nil, ctx.Err()
		}
		for i := range list {
			list[i].docID = tmpToFinal[list[i].docID]
		}
		if len(list) > 1 {
			slices.SortFunc(list, func(a, b compactPosting) int {
				if a.docID < b.docID {
					return -1
				}
				if a.docID > b.docID {
					return 1
				}
				return 0
			})
			w := 0
			for r := 1; r < len(list); r++ {
				if list[r].docID == list[w].docID {
					sum := uint64(list[w].tf) + uint64(list[r].tf)
					if sum > 1<<30 {
						sum = 1 << 30
					}
					list[w].tf = uint32(sum)
				} else {
					w++
					list[w] = list[r]
				}
			}
			list = list[:w+1]
		}
		rawPostings[term] = list
	}
	tmpToFinal = nil

	if testHookRecallGenStep != nil {
		if err := testHookRecallGenStep("postings"); err != nil {
			cleanupStaging()
			return nil, err
		}
	}
	postingsSHA, err := writeRecallPostingsV2File(filepath.Join(stagingDir, RecallPostingsFile), rawPostings)
	// Immediately release rawPostings map before manifest write & lock commit!
	rawPostings = nil
	if err != nil {
		cleanupStaging()
		return nil, err
	}

	manifest := RecallManifest{
		Format:           RecallIndexFormat,
		PostingsFormat:   RecallPostingsMagic,
		Classifier:       SpanClassifierVersion,
		Tokenizer:        RecallTokenizerVersion,
		BuiltAt:          time.Now().UTC().Format(time.RFC3339Nano),
		ErasuresDigest:   erasuresBefore,
		PolicyDigest:     policyDigest,
		VoiceHintsDigest: voiceHintsDigest,
		BaseBadLines:     baseBadLines,
		Files:            marks,
		Docs:             len(cards),
		CardsSHA256:      cardsSHA,
		PostingsSHA256:   postingsSHA,
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		cleanupStaging()
		return nil, err
	}
	manifestBytes = append(manifestBytes, '\n')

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

	// Open compact sparse LCRPOST2 reader on the committed postings.bin (SHA already verified on write).
	pReader, prErr := openRecallPostingsReader(filepath.Join(genDir, RecallPostingsFile), "", len(cards))
	if prErr != nil {
		return nil, prErr
	}
	ri := &RecallIndex{
		GenName:        genName,
		Manifest:       manifest,
		Cards:          cards,
		BySID:          bySID,
		PostingsReader: pReader,
		FileSIDs:       fileSIDs,
	}
	cacheKey := h.PrivatePath() + "|" + erasuresBefore + "|" + policyDigest + "|" + voiceHintsDigest + "|" + genName
	putRecallIdxCache(h.PrivatePath(), cacheKey, ri)
	putRecallCardsCache(h.PrivatePath(), cacheKey, ri)
	if len(cards) >= 256 {
		runtime.GC()
		debug.FreeOSMemory()
	}
	return ri, nil
}

// EnsureRecallIndexFresh checks whether PrivateRoot/local/recall-v1/ already matches
// the current sessions directory, erasure state, redaction policy, and voice hints.
// When already fresh (or when 0 session files exist and no recall-v1 generation exists),
// it returns (false, nil) in O(N_stat) without re-parsing thousands of JSONL files;
// otherwise it delegates to BuildRecallIndex once.
func (s *Service) EnsureRecallIndexFresh(ctx context.Context, h *store.Home, cfg ConfigV3) (bool, error) {
	if ctx != nil && ctx.Err() != nil {
		return false, ctx.Err()
	}
	if h == nil || h.SessionsRoot() == nil || !cfg.FormatAccess.CanWrite() || h.CachePath() == "" || !h.PotentiallyWritable() || cfg.RoleKind == "backup_readonly" {
		return false, nil
	}
	if hasPurgeInProgressMarker(h) {
		return false, fail(ErrPurgeIncomplete, "unfinished purge in progress")
	}
	sessionsDir := sessionsDirPath(h)
	if sessionsDir == "" {
		return false, nil
	}
	diskStats, err := discoverSessionFilesMeta(sessionsDir)
	if err != nil {
		return false, err
	}
	policy, pErr := s.PolicyFor(h)
	if pErr != nil {
		return false, pErr
	}
	base, _ := LoadRecallCardsOnlyWithPolicy(h, policy.ID())
	if base == nil {
		if len(diskStats) == 0 {
			return false, nil
		}
		_, bErr := s.BuildRecallIndex(ctx, h, cfg)
		return bErr == nil, bErr
	}
	if base.GenName != "" && len(diskStats) == len(base.Manifest.Files) {
		pPath := filepath.Join(RecallV1Dir(h), base.GenName, RecallPostingsFile)
		if _, prErr := openRecallPostingsReader(pPath, "", len(base.Cards)); prErr == nil {
			var builtAt time.Time
			if base.Manifest.BuiltAt != "" {
				builtAt, _ = time.Parse(time.RFC3339Nano, base.Manifest.BuiltAt)
			}
			now := s.now()
			if now.IsZero() {
				now = time.Now().UTC()
			}
			privCaps := h.PrivateCaps()
			allMatch := true
			for i, ds := range diskStats {
				if ctx != nil && ctx.Err() != nil {
					return false, ctx.Err()
				}
				fm := base.Manifest.Files[i]
				if fm.Path != ds.Rel || ds.Size != fm.Offset {
					allMatch = false
					break
				}
				if fm.MtimeNano != 0 && ds.MtimeNano == fm.MtimeNano && !isRacyMtimeForCaps(now, builtAt, fm.MtimeNano, privCaps) {
					continue
				}
				// Racy-mtime window or legacy 0-mtime manifest: verify 64 KiB head/tail SHA-256.
				full := filepath.Join(sessionsDir, filepath.FromSlash(ds.Rel))
				f, oErr := os.Open(full)
				if oErr != nil {
					allMatch = false
					break
				}
				headHex, tailHex, _, htErr := computeFileHeadTail(f, fm.Offset)
				_ = f.Close()
				if htErr != nil || headHex != fm.HeadSHA256 || tailHex != fm.TailSHA256 {
					allMatch = false
					break
				}
			}
			if allMatch {
				return false, nil
			}
		}
	}
	_, bErr := s.BuildRecallIndex(ctx, h, cfg)
	return bErr == nil, bErr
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
			manifest.PostingsFormat != RecallPostingsMagic ||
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

		var pReader *RecallPostingsReader
		if loadPostings {
			pReader, err = openRecallPostingsReader(filepath.Join(genDir, RecallPostingsFile), manifest.PostingsSHA256, len(cards))
			if err != nil {
				if errors.Is(err, os.ErrNotExist) && attempt == 0 {
					continue
				}
				return nil, nil
			}
		}

		ri := &RecallIndex{
			GenName:        genName,
			Manifest:       manifest,
			Cards:          cards,
			BySID:          bySID,
			PostingsReader: pReader,
			FileSIDs:       fileSIDs,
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
