package bio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// SessionCatalogVersion is bumped whenever the derived session catalog or
	// inverted token extraction schema changes.
	SessionCatalogVersion  = "sula-bio/session-catalog@2"
	sessionCatalogFileName = "session_catalog.json"
	sessionMetaFileName    = "session_meta.json"
	maxSessionCatalogBytes = 128 << 20
)

// SessionCatalogEntry holds incremental per-session metadata and packed
// per-turn anchor references ([turnSeq, count, anchorID...]).
type SessionCatalogEntry struct {
	SessionID       string   `json:"id"`
	Month           string   `json:"m"`
	RelPath         string   `json:"p"`
	Size            int64    `json:"sz"`
	MtimeNano       int64    `json:"mt"`
	HeadSHA         string   `json:"sha,omitempty"`
	TurnCount       int      `json:"tc"`
	Title           string   `json:"t,omitempty"`
	Topic           string   `json:"tp,omitempty"`
	FirstTS         string   `json:"f,omitempty"`
	LastTS          string   `json:"l,omitempty"`
	Scope           string   `json:"sc,omitempty"`
	Harness         string   `json:"hr,omitempty"`
	Machine         string   `json:"mc,omitempty"`
	Models          []string `json:"md,omitempty"`
	ErasedSeqs      []int    `json:"es,omitempty"`
	TurnAnchors     []int32  `json:"ta,omitempty"`
	TurnSpanClasses []uint8  `json:"tsc,omitempty"` // index turnSeq-1 -> uint8(SpanClass)
	Damaged         int      `json:"dmg,omitempty"` // turns that failed verification and are not indexed
}

// SessionCatalog is a disposable, incrementally maintained derived index of
// sessions/<YYYY-MM>/*.jsonl stored in <LocalCacheDir>/session_catalog.json (0600).
// Deleting local/ causes it to rebuild deterministically from plain-text truth.
type SessionCatalog struct {
	CatalogVersion string                `json:"catalog_version"`
	Classifier     string                `json:"classifier,omitempty"`
	EntityID       string                `json:"entity_id"`
	GovDigest      string                `json:"gov_digest,omitempty"`
	SessionsDigest string                `json:"sessions_digest"`
	BuiltAt        string                `json:"built_at"`
	Sessions       []SessionCatalogEntry `json:"sessions"`
	Anchors        []string              `json:"anchors,omitempty"`
	Tokens         []string              `json:"tokens,omitempty"`
	Postings       [][]int32             `json:"postings,omitempty"`

	byID map[string]int // lazily built in-memory lookup
}

// validStructure verifies sorted unique SessionIDs, clean RelPath<->SessionID
// binding, ErasedSeqs bounds, token/postings length parity, and in-bounds
// session indices on every posting list (S2-4).
func (c *SessionCatalog) validStructure() bool {
	if c == nil || len(c.Tokens) != len(c.Postings) {
		return false
	}
	nSess := int32(len(c.Sessions))
	nAnchors := int32(len(c.Anchors))
	prevSID := ""
	for i, se := range c.Sessions {
		if se.SessionID == "" {
			return false
		}
		if i > 0 && se.SessionID <= prevSID {
			return false
		}
		prevSID = se.SessionID
		if se.RelPath == "" || strings.HasPrefix(se.RelPath, "/") || strings.Contains(se.RelPath, "..") || strings.ContainsRune(se.RelPath, '\\') {
			return false
		}
		if path.Base(se.RelPath) != se.SessionID+".jsonl" {
			return false
		}
		if se.TurnCount < 0 {
			return false
		}
		if se.TurnCount == 0 && (len(se.ErasedSeqs) > 0 || len(se.TurnAnchors) > 0) {
			return false
		}
		prevSeq := 0
		for j, seq := range se.ErasedSeqs {
			if seq < 1 || (se.TurnCount > 0 && seq > se.TurnCount) {
				return false
			}
			if j > 0 && seq <= prevSeq {
				return false
			}
			prevSeq = seq
		}
		for p := 0; p < len(se.TurnAnchors); {
			if p+2 > len(se.TurnAnchors) {
				return false
			}
			seq := int(se.TurnAnchors[p])
			cnt := int(se.TurnAnchors[p+1])
			p += 2
			if seq < 1 || (se.TurnCount > 0 && seq > se.TurnCount) || cnt < 0 || p+cnt > len(se.TurnAnchors) {
				return false
			}
			for k := 0; k < cnt; k++ {
				aid := se.TurnAnchors[p+k]
				if aid < 0 || aid >= nAnchors {
					return false
				}
			}
			p += cnt
		}
	}
	for i, tok := range c.Tokens {
		if tok == "" {
			return false
		}
		if i > 0 && tok <= c.Tokens[i-1] {
			return false
		}
	}
	for _, list := range c.Postings {
		for _, idx := range list {
			if idx < 0 || idx >= nSess {
				return false
			}
		}
	}
	return true
}

func (c *SessionCatalog) sessionIndexByID(sessionID string) (int, bool) {
	if c == nil {
		return -1, false
	}
	if c.byID == nil {
		c.byID = make(map[string]int, len(c.Sessions))
		for i, se := range c.Sessions {
			c.byID[se.SessionID] = i
		}
	}
	i, ok := c.byID[sessionID]
	return i, ok
}

// SessionsDigestFromCatalog computes the exact same fingerprint as
// SessionsDigest([]SessionFileRecord) from catalog metadata alone.
func SessionsDigestFromCatalog(entries []SessionCatalogEntry) string {
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b SessionCatalogEntry) int {
		return strings.Compare(a.SessionID, b.SessionID)
	})
	var framed []byte
	for _, se := range sorted {
		if se.TurnCount == 0 {
			continue
		}
		framed = append(framed, FrameTupleV3(se.SessionID, strconv.Itoa(se.TurnCount), se.HeadSHA)...)
	}
	return digest(append([]byte("sula-bio/sessions-digest@1\n"), framed...))
}

type diskSessionFile struct {
	SessionID string
	Month     string
	RelPath   string
	Size      int64
	MtimeNano int64
}

func scanSessionFilesMeta(root *os.Root) ([]diskSessionFile, error) {
	files, _, err := scanSessionFilesMetaWithTemp(root)
	return files, err
}

func scanSessionFilesMetaWithTemp(root *os.Root) ([]diskSessionFile, int, error) {
	before, err := root.Lstat("sessions")
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	if !before.IsDir() {
		return nil, 0, fail("E_SESSION_CORRUPT", "sessions is not a directory")
	}
	dir, err := root.Open("sessions")
	if err != nil {
		return nil, 0, err
	}
	months, err := dir.ReadDir(-1)
	dir.Close()
	if err != nil {
		return nil, 0, err
	}
	slices.SortFunc(months, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	var monthNames []string
	var monthMtimes []int64
	tempCount := 0
	for _, m := range months {
		name := m.Name()
		if strings.HasPrefix(name, ".tmp-") {
			tempCount++
			continue
		}
		if store.ClassifyEntryName(name) != store.EntryNormal {
			continue
		}
		if !m.IsDir() || !sessionMonthPattern.MatchString(name) {
			continue
		}
		var mt int64
		if info, iErr := m.Info(); iErr == nil {
			mt = info.ModTime().UnixNano()
		}
		monthNames = append(monthNames, name)
		monthMtimes = append(monthMtimes, mt)
	}
	if len(monthNames) == 0 {
		return nil, tempCount, nil
	}

	useMonthMemo := len(monthNames) > 12
	curMonth := time.Now().UTC().Format("2006-01")
	rootKey := root.Name()

	type monthScan struct {
		files []diskSessionFile
		temps int
		err   error
	}
	type pendingMonthFile struct {
		dirRel    string
		fname     string
		sessionID string
		entry     os.DirEntry
	}
	scanOneMonth := func(idx int, name string) monthScan {
		mt := monthMtimes[idx]
		memoKey := ""
		if useMonthMemo && mt != 0 && name < curMonth && time.Since(time.Unix(0, mt)) > 3*time.Second {
			memoKey = rootKey + "|" + name
			monthScanMemMu.RLock()
			if hit, ok := monthScanMem[memoKey]; ok && hit.mtimeNano == mt {
				res := monthScan{files: hit.files, temps: hit.temps}
				monthScanMemMu.RUnlock()
				return res
			}
			monthScanMemMu.RUnlock()
		}
		var ms monthScan
		monthRel := path.Join("sessions", name)
		subFiles, err := readShard(root, monthRel)
		if err != nil {
			ms.err = err
			return ms
		}
		var pending []pendingMonthFile
		queueEntry := func(dirRel string, f os.DirEntry) {
			fname := f.Name()
			if strings.HasPrefix(fname, ".tmp-") {
				ms.temps++
				return
			}
			if store.ClassifyEntryName(fname) != store.EntryNormal {
				return
			}
			sessionID, ok := strings.CutSuffix(fname, ".jsonl")
			if !ok || !IsSessionID(sessionID) {
				return
			}
			pending = append(pending, pendingMonthFile{
				dirRel:    dirRel,
				fname:     fname,
				sessionID: sessionID,
				entry:     f,
			})
		}
		for _, f := range subFiles {
			fname := f.Name()
			if strings.HasPrefix(fname, ".tmp-") {
				ms.temps++
				continue
			}
			if store.ClassifyEntryName(fname) != store.EntryNormal {
				continue
			}
			if f.IsDir() && shardName.MatchString(fname) {
				shardRel := path.Join(monthRel, fname)
				nested, nErr := readShard(root, shardRel)
				if nErr != nil {
					ms.err = nErr
					return ms
				}
				for _, nf := range nested {
					queueEntry(shardRel, nf)
				}
				continue
			}
			queueEntry(monthRel, f)
		}
		statPending := func(slice []pendingMonthFile) ([]diskSessionFile, error) {
			out := make([]diskSessionFile, 0, len(slice))
			for _, p := range slice {
				info, iErr := p.entry.Info()
				if iErr != nil {
					return nil, iErr
				}
				if !info.Mode().IsRegular() {
					continue
				}
				out = append(out, diskSessionFile{
					SessionID: p.sessionID,
					Month:     name,
					RelPath:   path.Join(p.dirRel, p.fname),
					Size:      info.Size(),
					MtimeNano: info.ModTime().UnixNano(),
				})
			}
			return out, nil
		}
		if len(pending) < 128 {
			files, sErr := statPending(pending)
			if sErr != nil {
				ms.err = sErr
				return ms
			}
			ms.files = files
		} else {
			workers := min(max(runtime.GOMAXPROCS(0), 2), 8)
			chunkSize := (len(pending) + workers - 1) / workers
			if chunkSize < 64 {
				chunkSize = 64
			}
			numChunks := (len(pending) + chunkSize - 1) / chunkSize
			parts := make([][]diskSessionFile, numChunks)
			errs := make([]error, numChunks)
			var wg sync.WaitGroup
			wg.Add(numChunks)
			for c := 0; c < numChunks; c++ {
				start := c * chunkSize
				end := min(start+chunkSize, len(pending))
				go func(cIdx int, sub []pendingMonthFile) {
					defer wg.Done()
					parts[cIdx], errs[cIdx] = statPending(sub)
				}(c, pending[start:end])
			}
			wg.Wait()
			for _, cErr := range errs {
				if cErr != nil {
					ms.err = cErr
					return ms
				}
			}
			ms.files = make([]diskSessionFile, 0, len(pending))
			for _, part := range parts {
				ms.files = append(ms.files, part...)
			}
		}
		if memoKey != "" && ms.err == nil {
			monthScanMemMu.Lock()
			if len(monthScanMem) >= 512 {
				clear(monthScanMem)
			}
			monthScanMem[memoKey] = struct {
				mtimeNano int64
				files     []diskSessionFile
				temps     int
			}{mtimeNano: mt, files: ms.files, temps: ms.temps}
			monthScanMemMu.Unlock()
		}
		return ms
	}

	results := make([]monthScan, len(monthNames))
	if len(monthNames) < 2 {
		for i, name := range monthNames {
			results[i] = scanOneMonth(i, name)
		}
	} else {
		workers := min(len(monthNames), min(max(runtime.GOMAXPROCS(0), 2), 8))
		ch := make(chan int, len(monthNames))
		for i := range monthNames {
			ch <- i
		}
		close(ch)
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for i := range ch {
					results[i] = scanOneMonth(i, monthNames[i])
				}
			}()
		}
		wg.Wait()
	}

	totalFiles := 0
	for _, r := range results {
		if r.err != nil {
			return nil, tempCount, r.err
		}
		totalFiles += len(r.files)
		tempCount += r.temps
	}
	out := make([]diskSessionFile, 0, totalFiles)
	seen := make(map[string]struct{}, totalFiles)
	for _, r := range results {
		for _, df := range r.files {
			if _, dup := seen[df.SessionID]; dup {
				continue
			}
			seen[df.SessionID] = struct{}{}
			out = append(out, df)
		}
	}
	slices.SortFunc(out, func(a, b diskSessionFile) int {
		return strings.Compare(a.SessionID, b.SessionID)
	})
	return out, tempCount, nil
}

// parseSessionFileFast decodes a session JSONL file for read-side indexing and
// search without re-running canonical JSON marshaling or SHA-256 hashing on every
// turn. Any truncated, malformed, overlong, or inconsistent line returns an
// explicit E_SESSION_CORRUPT error instead of silently caching a partial prefix (S1-7).
func parseSessionFileFast(data []byte, entityID, expectedSessionID string) (ParsedSession, error) {
	hHex := SessionGenesisHashV2(entityID, expectedSessionID)
	ps := ParsedSession{SessionID: expectedSessionID, Head: "sha256:" + hHex, HeadSHA: hHex}
	if len(data) == 0 {
		return ps, nil
	}
	if len(data) > MaxSessionFileBytes {
		return ps, fail(ErrSessionCorrupt, fmt.Sprintf("session %s exceeds max file size", expectedSessionID))
	}
	if HasCRLF(data) {
		data = NormalizeCRLF(data)
	}
	offset := 0
	for offset < len(data) {
		endLine := bytes.IndexByte(data[offset:], '\n')
		if endLine < 0 {
			ps.RecoverableTail = ps.ValidPrefix == offset
			return ps, fail(ErrSessionCorrupt, fmt.Sprintf("session %s has unterminated trailing line at byte %d", expectedSessionID, offset))
		}
		line := data[offset : offset+endLine]
		if len(line) > MaxSessionLineBytes {
			return ps, fail(ErrSessionCorrupt, fmt.Sprintf("session %s line %d exceeds max size", expectedSessionID, len(ps.Turns)+1))
		}
		var wire struct {
			ChainHash  string         `json:"chain_hash"`
			Erased     bool           `json:"erased"`
			Env        map[string]any `json:"env"`
			ContentObj map[string]any `json:"content_obj"`
		}
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&wire); err != nil || wire.Env == nil {
			return ps, fail(ErrSessionCorrupt, fmt.Sprintf("session %s corrupt JSON at turn %d", expectedSessionID, len(ps.Turns)+1))
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			return ps, fail(ErrSessionCorrupt, fmt.Sprintf("session %s trailing JSON tokens at turn %d", expectedSessionID, len(ps.Turns)+1))
		}
		if stringField(wire.Env, "entity_id") != entityID || stringField(wire.Env, "format") != SessionTurnV2Format {
			return ps, fail(ErrSessionCorrupt, fmt.Sprintf("session %s invalid entity_id/format at turn %d", expectedSessionID, len(ps.Turns)+1))
		}
		seqNum, okSeq := wire.Env["turn_seq"].(json.Number)
		seqVal, seqErr := parseExactPositiveIntToken(string(seqNum))
		hexHash, okChain := strings.CutPrefix(wire.ChainHash, "sha256:")
		turnID := stringField(wire.Env, "turn_id")
		tidHex, okTID := strings.CutPrefix(turnID, "sk-")
		if !okSeq || seqErr != nil || seqVal != len(ps.Turns)+1 || !okChain || !hex64.MatchString(hexHash) || !okTID || !hex64.MatchString(tidHex) {
			return ps, fail(ErrSessionCorrupt, fmt.Sprintf("session %s invalid turn_seq/chain_hash/turn_id at turn %d", expectedSessionID, len(ps.Turns)+1))
		}
		if contentDigest := stringField(wire.Env, "content"); contentDigest != "" {
			cdHex, okCD := strings.CutPrefix(contentDigest, "sha256:")
			if !okCD || !hex64.MatchString(cdHex) {
				return ps, fail(ErrSessionCorrupt, fmt.Sprintf("session %s invalid env.content digest at turn %d", expectedSessionID, len(ps.Turns)+1))
			}
		}
		ts := stringField(wire.Env, "recorded_at")
		var contentText, title, summary, actor, agent string
		if wire.Erased {
			contentText = "[ERASED]"
		} else if wire.ContentObj != nil {
			contentText = extractContentPartsText(wire.ContentObj)
			title = stringField(wire.ContentObj, "title")
			summary = stringField(wire.ContentObj, "summary")
			actor = stringField(wire.ContentObj, "actor")
			agent = stringField(wire.ContentObj, "agent")
			if cts := stringField(wire.ContentObj, "timestamp"); cts != "" {
				ts = cts
			}
		}
		client := stringField(wire.Env, "client")
		harness := stringField(wire.Env, "harness")
		if harness == "" {
			harness = client
		}
		turn := SessionTurn{
			Format:         SessionTurnV2Format,
			EntityID:       entityID,
			SessionID:      expectedSessionID,
			ConversationID: stringField(wire.Env, "conversation_id"),
			Client:         client,
			TurnSeq:        len(ps.Turns) + 1,
			TurnID:         stringField(wire.Env, "turn_id"),
			Timestamp:      ts,
			RecordedAt:     stringField(wire.Env, "recorded_at"),
			Role:           stringField(wire.Env, "role"),
			Actor:          actor,
			Agent:          agent,
			Title:          title,
			Topic:          stringField(wire.Env, "topic"),
			Tags:           stringSliceField(wire.Env, "tags"),
			Summary:        summary,
			Content:        contentText,
			EvidenceRefs:   stringSliceField(wire.Env, "evidence_refs"),
			ActorRole:      stringField(wire.Env, "actor_role"),
			Model:          stringField(wire.Env, "model"),
			Harness:        harness,
			Voice:          stringField(wire.Env, "voice"),
			Scope:          stringField(wire.Env, "scope"),
			ChainHash:      wire.ChainHash,
			SHA256:         hexHash,
			Erased:         wire.Erased,
			ContentObj:     wire.ContentObj,
		}
		ps.Turns = append(ps.Turns, turn)
		ps.Head = wire.ChainHash
		ps.HeadSHA = hexHash
		offset += endLine + 1
		ps.ValidPrefix = offset
	}
	return ps, nil
}

// parseExactPositiveIntToken accepts only canonical base-10 positive integer
// JSON tokens (digits '1'..'9' followed by '0'..'9'), rejecting decimals like
// 1.5, scientific notation like 1e0, leading '+', '-', or leading zeros.
func parseExactPositiveIntToken(tok string) (int, error) {
	if len(tok) == 0 || tok[0] < '1' || tok[0] > '9' {
		return 0, errors.New("not a positive integer token")
	}
	for i := 1; i < len(tok); i++ {
		if tok[i] < '0' || tok[i] > '9' {
			return 0, errors.New("non-digit in integer token")
		}
	}
	return strconv.Atoi(tok)
}

func packTurnAnchors(turnAnchors map[int][]string, intern func(string) int32) []int32 {
	if len(turnAnchors) == 0 {
		return nil
	}
	seqs := make([]int, 0, len(turnAnchors))
	for seq := range turnAnchors {
		seqs = append(seqs, seq)
	}
	slices.Sort(seqs)
	var packed []int32
	for _, seq := range seqs {
		list := turnAnchors[seq]
		if len(list) == 0 {
			continue
		}
		packed = append(packed, int32(seq), int32(len(list)))
		for _, a := range list {
			packed = append(packed, intern(a))
		}
	}
	return packed
}

func unpackTurnAnchors(packed []int32, dict []string) map[int][]string {
	if len(packed) == 0 {
		return nil
	}
	out := map[int][]string{}
	i := 0
	for i+1 < len(packed) {
		seq := int(packed[i])
		cnt := int(packed[i+1])
		i += 2
		if cnt < 0 || i+cnt > len(packed) {
			break
		}
		list := make([]string, 0, cnt)
		for k := 0; k < cnt; k++ {
			aid := int(packed[i+k])
			if aid >= 0 && aid < len(dict) {
				list = append(list, dict[aid])
			}
		}
		if len(list) > 0 {
			out[seq] = list
		}
		i += cnt
	}
	return out
}

func extractSessionIndexTokens(turns []SessionTurn) []string {
	tokSet := map[string]struct{}{}
	addText := func(s string) {
		if strings.TrimSpace(s) == "" {
			return
		}
		clean := stripRedactedPlaceholders(s)
		for tok := range TokenizeMultilingual(clean) {
			if !shouldIndexCatalogToken(tok) {
				continue
			}
			tokSet[tok] = struct{}{}
		}
	}
	for _, t := range turns {
		addText(t.Title)
		addText(t.Topic)
		if len(t.Tags) > 0 {
			addText(strings.Join(t.Tags, " "))
		}
		addText(t.Summary)
		addText(t.Content)
	}
	if len(tokSet) == 0 {
		return nil
	}
	out := make([]string, 0, len(tokSet))
	for tok := range tokSet {
		out = append(out, strings.Clone(tok))
	}
	slices.Sort(out)
	return out
}

// shouldIndexCatalogToken keeps the inverted index compact without losing recall:
//   - Drops 3-cluster unspaced trigrams (2-cluster bigrams cover 100% of queries;
//     exact 3-gram + phrase scoring runs during ScoreCorpus on candidate files).
//   - Drops 1-rune pure ASCII noise & very long noisy tokens (>64 bytes).
func shouldIndexCatalogToken(tok string) bool {
	if tok == "" || len(tok) > 64 {
		return false
	}
	if !containsNonASCII(tok) {
		if len(tok) < 2 {
			return false
		}
		if assocStopwords[tok] {
			return false
		}
		if isNoisyIdentifier(tok) {
			return false
		}
		return true
	}
	// For unspaced scripts (Han/Hiragana/Thai/Lao/Khmer/Myanmar), store up to 2-cluster
	// bigrams (plus full Katakana words and Hangul stems/words).
	if containsUnspacedOrHangul(tok) {
		first, _ := utf8.DecodeRuneInString(tok)
		if isHangulRune(first) || isKatakanaRune(first) {
			return true
		}
		return countBaseClusters(tok) <= 2
	}
	return true
}

func readCachedSessionCatalog(h *store.Home) (*SessionCatalog, error) {
	if h.CachePath() == "" {
		return nil, os.ErrNotExist
	}
	root, err := store.OpenDirPinned(h.CachePath())
	if err != nil {
		return nil, err
	}
	defer root.Close()
	raw, err := store.ReadRegularBounded(root, sessionCatalogFileName, maxSessionCatalogBytes)
	if err != nil {
		return nil, err
	}
	var cat SessionCatalog
	if err := json.Unmarshal(raw, &cat); err != nil {
		return nil, err
	}
	if !cat.validStructure() {
		return nil, errors.New("corrupt session catalog structure")
	}
	return &cat, nil
}

// sessionMetaCache is a compact metadata-only mirror of SessionCatalog
// (omitting Tokens/Postings/TurnAnchors) so describe/session-list load in <5ms
// even on 50k+ turn corpora with large inverted vocabularies.
type sessionMetaCache struct {
	CatalogVersion string                `json:"catalog_version"`
	Classifier     string                `json:"classifier,omitempty"`
	EntityID       string                `json:"entity_id"`
	SessionsDigest string                `json:"sessions_digest"`
	GovDigest      string                `json:"gov_digest,omitempty"`
	BuiltAt        string                `json:"built_at,omitempty"`
	Sessions       []SessionCatalogEntry `json:"sessions"`
}

func readCachedSessionMeta(h *store.Home) (*sessionMetaCache, error) {
	if h.CachePath() == "" {
		return nil, os.ErrNotExist
	}
	metaPath := filepath.Join(h.CachePath(), sessionMetaFileName)
	if ff, ok := statFileFinger(metaPath); ok {
		sessMetaMemMu.RLock()
		if hit, exists := sessMetaMem[metaPath]; exists && hit.ff == ff && hit.mc != nil {
			res := hit.mc
			sessMetaMemMu.RUnlock()
			return res, nil
		}
		sessMetaMemMu.RUnlock()
	}
	root, err := store.OpenDirPinned(h.CachePath())
	if err != nil {
		return nil, err
	}
	defer root.Close()
	raw, err := store.ReadRegularBounded(root, sessionMetaFileName, 32<<20)
	if err != nil {
		return nil, err
	}
	var mc sessionMetaCache
	if err := json.Unmarshal(raw, &mc); err != nil {
		return nil, err
	}
	if ff, ok := statFileFinger(metaPath); ok {
		sessMetaMemMu.Lock()
		if len(sessMetaMem) >= 4 {
			clear(sessMetaMem)
		}
		sessMetaMem[metaPath] = struct {
			ff fileFinger
			mc *sessionMetaCache
		}{ff: ff, mc: &mc}
		sessMetaMemMu.Unlock()
	}
	return &mc, nil
}

func writeCachedSessionCatalogWithWriter(cachePath string, cat *SessionCatalog, writeFn func(string, []byte) error) error {
	if cachePath == "" || cat == nil {
		return errors.New("cache path unavailable")
	}
	data, err := json.Marshal(cat)
	if err != nil {
		return err
	}
	if len(data) > maxSessionCatalogBytes {
		return fail("E_BUDGET", fmt.Sprintf("session catalog size %d bytes exceeds limit %d bytes", len(data), maxSessionCatalogBytes))
	}
	if err := writeFn(sessionCatalogFileName, data); err != nil {
		return err
	}
	binData := encodeSessionPostingsBin(cat)
	if len(binData) > maxSessionCatalogBytes {
		return fail("E_BUDGET", "session_postings.bin exceeds 128 MiB limit")
	}
	if len(binData) > 0 {
		if err := writeFn(sessionPostingsBinFileName, binData); err != nil {
			return err
		}
	}
	metaSessions := make([]SessionCatalogEntry, len(cat.Sessions))
	for i, se := range cat.Sessions {
		se.TurnAnchors = nil
		metaSessions[i] = se
	}
	metaData, mErr := json.Marshal(sessionMetaCache{
		CatalogVersion: cat.CatalogVersion,
		Classifier:     cat.Classifier,
		EntityID:       cat.EntityID,
		SessionsDigest: cat.SessionsDigest,
		GovDigest:      cat.GovDigest,
		BuiltAt:        cat.BuiltAt,
		Sessions:       metaSessions,
	})
	if mErr != nil {
		return mErr
	}
	// Publish session_meta.json LAST so fast-path readers only observe the new
	// metadata after both session_catalog.json and session_postings.bin are on disk.
	if err := writeFn(sessionMetaFileName, metaData); err != nil {
		return err
	}
	return nil
}

// LoadOrBuildSessionCatalog incrementally loads or updates local/session_catalog.json
// by comparing each session file's (rel_path, size, mtime_nano). Only added or
// modified files are parsed. When allowWriteCache is false, zero disk writes occur.
func (s *Service) LoadOrBuildSessionCatalog(h *store.Home, cfg ConfigV3, allowWriteCache bool) (*SessionCatalog, error) {
	cat, err := loadOrBuildSessionCatalog(h, cfg, s.now(), allowWriteCache)
	if err == nil {
		noteSessionDamage(h, cat, nil)
	}
	return cat, err
}

func loadOrBuildSessionCatalog(h *store.Home, cfg ConfigV3, now time.Time, allowWriteCache bool) (*SessionCatalog, error) {
	return loadOrBuildSessionCatalogCtx(context.Background(), h, cfg, now, allowWriteCache)
}

func loadOrBuildSessionCatalogCtx(ctx context.Context, h *store.Home, cfg ConfigV3, now time.Time, allowWriteCache bool) (*SessionCatalog, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	diskFiles, err := scanSessionFilesMeta(h.SessionsRoot())
	if err != nil {
		return nil, err
	}
	govDigest, gErr := sessionGovDigestStrict(h, cfg)
	if gErr != nil {
		return nil, gErr
	}
	if len(diskFiles) == 0 {
		empty := &SessionCatalog{
			CatalogVersion: SessionCatalogVersion,
			Classifier:     SpanClassifierVersion,
			EntityID:       cfg.EntityID,
			SessionsDigest: SessionsDigest(nil),
			GovDigest:      govDigest,
			BuiltAt:        now.UTC().Format(time.RFC3339Nano),
		}
		return empty, nil
	}

	// Legacy pre-v1.0.2 caches omitted GovDigest (""). When no controllers and no
	// session erasures are active, allow reusing structurally verified entries
	// (still checked by rel_path/size/mtime) and upgrade+self-heal metadata in O(N_stat)
	// instead of re-parsing thousands of unchanged JSONL files. Non-empty mismatched
	// GovDigest is ALWAYS rejected strictly.
	noSessionGovActive := len(cfg.ActiveControllers()) == 0 && strings.HasSuffix(govDigest, "|")

	var cached *SessionCatalog
	legacyUpgraded := false
	if c, cErr := readCachedSessionCatalog(h); cErr == nil &&
		c.CatalogVersion == SessionCatalogVersion &&
		c.Classifier == SpanClassifierVersion &&
		c.EntityID == cfg.EntityID &&
		c.validStructure() {
		if c.GovDigest == govDigest {
			cached = c
		} else if c.GovDigest == "" && noSessionGovActive {
			cached = c
			legacyUpgraded = true
		}
	}

	var cachedBuiltAt time.Time
	if cached != nil && cached.BuiltAt != "" {
		cachedBuiltAt, _ = time.Parse(time.RFC3339Nano, cached.BuiltAt)
	}
	privCaps := h.PrivateCaps()

	// Ultra-fast warm check: identical file list, sizes, and mtime_nanos (outside
	// racy-mtime window per filesystem caps) -> 0 JSONL reads!
	if cached != nil && len(cached.Sessions) == len(diskFiles) {
		allMatch := true
		for i, df := range diskFiles {
			ce := cached.Sessions[i]
			if ce.SessionID != df.SessionID || ce.RelPath != df.RelPath || ce.Size != df.Size || ce.MtimeNano != df.MtimeNano || (!legacyUpgraded && isRacyMtimeForCaps(now, cachedBuiltAt, df.MtimeNano, privCaps)) {
				allMatch = false
				break
			}
		}
		if allMatch {
			if legacyUpgraded {
				cached.GovDigest = govDigest
				cached.BuiltAt = now.UTC().Format(time.RFC3339Nano)
				trySelfHealDerivedCache(h, cfg, allowWriteCache, func(writeFn func(string, []byte) error) error {
					return writeCachedSessionCatalogWithWriter(h.CachePath(), cached, writeFn)
				})
			} else if allowWriteCache {
				// If session_meta.json or session_postings.bin is missing/stale while
				// session_catalog.json is warm, self-heal derived companions atomically.
				if mc, mErr := readCachedSessionMeta(h); mErr != nil || mc.GovDigest != govDigest || mc.SessionsDigest != cached.SessionsDigest {
					trySelfHealDerivedCache(h, cfg, allowWriteCache, func(writeFn func(string, []byte) error) error {
						return writeCachedSessionCatalogWithWriter(h.CachePath(), cached, writeFn)
					})
				}
			}
			return cached, nil
		}
	}

	// Incremental merge: reuse unchanged sessions, parse only new/changed files.
	oldByID := map[string]int{}
	if cached != nil {
		for i, se := range cached.Sessions {
			oldByID[se.SessionID] = i
		}
	}

	newSessions := make([]SessionCatalogEntry, len(diskFiles))
	oldToNew := make(map[int]int, len(diskFiles))
	newAnchorsMap := map[string]int32{}
	var newAnchorsList []string
	internAnchor := func(a string) int32 {
		if id, ok := newAnchorsMap[a]; ok {
			return id
		}
		id := int32(len(newAnchorsList))
		newAnchorsMap[a] = id
		newAnchorsList = append(newAnchorsList, a)
		return id
	}

	// Collect per-session tokens only for newly parsed sessions.
	changedTokens := map[int][]string{}

	for newIdx, df := range diskFiles {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if oldIdx, ok := oldByID[df.SessionID]; ok {
			oldEntry := cached.Sessions[oldIdx]
			if oldEntry.RelPath == df.RelPath && oldEntry.Size == df.Size && oldEntry.MtimeNano == df.MtimeNano && !isRacyMtimeForCaps(now, cachedBuiltAt, df.MtimeNano, privCaps) {
				oldToNew[oldIdx] = newIdx
				// Remap packed turn anchors into new compact anchor dictionary.
				repacked := remapPackedAnchors(oldEntry.TurnAnchors, cached.Anchors, internAnchor)
				oldEntry.TurnAnchors = repacked
				newSessions[newIdx] = oldEntry
				continue
			}
		}

		// Parse newly added or modified session file.
		se := SessionCatalogEntry{
			SessionID: df.SessionID,
			Month:     df.Month,
			RelPath:   df.RelPath,
			Size:      df.Size,
			MtimeNano: df.MtimeNano,
		}
		raw, rErr := store.ReadRegularBounded(h.SessionsRoot(), df.RelPath, MaxSessionFileBytes+1)
		if rErr != nil {
			return nil, fmt.Errorf("read session %s: %w", df.RelPath, rErr)
		}
		var ps ParsedSession
		var pErr error
		var vOpts VerifySessionV2Options
		if len(cfg.ActiveControllers()) > 0 {
			if vOpts, pErr = sessionVerifyOptsForConfigStrict(h, cfg); pErr != nil {
				return nil, fmt.Errorf("load session verification policy: %w", pErr)
			}
			ps, pErr = ParseSessionFileWithOptions(raw, cfg.EntityID, df.SessionID, vOpts)
		} else {
			ps, pErr = parseSessionFileFast(raw, cfg.EntityID, df.SessionID)
		}
		if pErr != nil {
			if ps, se.Damaged, pErr = parseAroundDamage(raw, cfg.EntityID, df.SessionID, vOpts, pErr); pErr != nil {
				return nil, fmt.Errorf("parse session %s: %w", df.RelPath, pErr)
			}
		}
		se.TurnCount = len(ps.Turns)
		se.HeadSHA = ps.HeadSHA
		turnAnchors := map[int][]string{}
		const maxCatalogTurnSeq = 1_000_000
		maxSeq := len(ps.Turns)
		if maxSeq > maxCatalogTurnSeq {
			maxSeq = maxCatalogTurnSeq
		}
		for _, t := range ps.Turns {
			if t.TurnSeq > maxSeq && t.TurnSeq <= maxCatalogTurnSeq {
				maxSeq = t.TurnSeq
			}
		}
		turnSpanClasses := make([]uint8, maxSeq)
		echo := NewEchoWindow()
		modelSet := map[string]bool{}
		var activeTurns []SessionTurn
		for _, t := range ps.Turns {
			if se.FirstTS == "" {
				se.FirstTS = t.Timestamp
			}
			se.LastTS = t.Timestamp
			if t.Erased {
				se.ErasedSeqs = append(se.ErasedSeqs, t.TurnSeq)
				continue
			}
			spans := ClassifyTurn(&t, echo)
			echo.RecordTurn(&t, spans)
			if t.TurnSeq >= 1 && t.TurnSeq-1 < len(turnSpanClasses) {
				turnSpanClasses[t.TurnSeq-1] = uint8(DominantSpanClass(spans))
			}
			activeTurns = append(activeTurns, t)
			if t.Title != "" {
				se.Title = t.Title
			}
			if t.Topic != "" {
				se.Topic = t.Topic
			}
			if t.Scope != "" && se.Scope == "" {
				se.Scope = t.Scope
			}
			if t.Harness != "" && se.Harness == "" {
				se.Harness = t.Harness
			} else if t.Agent != "" && se.Harness == "" {
				se.Harness = t.Agent
			}
			if t.Machine != "" && se.Machine == "" {
				se.Machine = t.Machine
			}
			if t.Model != "" {
				modelSet[t.Model] = true
			}
			if ta := ExtractTurnAnchors(t); len(ta) > 0 {
				turnAnchors[t.TurnSeq] = ta
			}
		}
		if len(modelSet) > 0 {
			models := make([]string, 0, len(modelSet))
			for m := range modelSet {
				models = append(models, m)
			}
			slices.Sort(models)
			se.Models = models
		}
		se.TurnAnchors = packTurnAnchors(turnAnchors, internAnchor)
		se.TurnSpanClasses = turnSpanClasses
		if toks := extractSessionIndexTokens(activeTurns); len(toks) > 0 {
			changedTokens[newIdx] = toks
		}
		newSessions[newIdx] = se
	}

	// Rebuild compact sorted inverted index preserving unchanged sessions' postings.
	postingsMap := map[string][]int32{}
	if cached != nil && len(oldToNew) > 0 {
		for ti, tok := range cached.Tokens {
			var kept []int32
			for _, oldIdx := range cached.Postings[ti] {
				if newIdx, ok := oldToNew[int(oldIdx)]; ok {
					kept = append(kept, int32(newIdx))
				}
			}
			if len(kept) > 0 {
				postingsMap[tok] = kept
			}
		}
	}
	for newIdx, toks := range changedTokens {
		for _, tok := range toks {
			postingsMap[tok] = append(postingsMap[tok], int32(newIdx))
		}
	}

	tokens := make([]string, 0, len(postingsMap))
	for tok := range postingsMap {
		tokens = append(tokens, tok)
	}
	slices.Sort(tokens)
	postings := make([][]int32, len(tokens))
	for i, tok := range tokens {
		p := postingsMap[tok]
		if len(p) > 1 {
			slices.Sort(p)
			p = slices.Compact(p)
		}
		postings[i] = p
	}

	cat := &SessionCatalog{
		CatalogVersion: SessionCatalogVersion,
		Classifier:     SpanClassifierVersion,
		EntityID:       cfg.EntityID,
		SessionsDigest: SessionsDigestFromCatalog(newSessions),
		GovDigest:      govDigest,
		BuiltAt:        time.Now().UTC().Format(time.RFC3339Nano),
		Sessions:       newSessions,
		Anchors:        newAnchorsList,
		Tokens:         tokens,
		Postings:       postings,
	}

	// Atomically self-heal disposable derived session caches under PrivateRoot/local/
	// when permitted by the caller (silently degrades to in-memory if read-only or busy).
	trySelfHealDerivedCache(h, cfg, allowWriteCache, func(writeFn func(string, []byte) error) error {
		return writeCachedSessionCatalogWithWriter(h.CachePath(), cat, writeFn)
	})
	return cat, nil
}

func remapPackedAnchors(packed []int32, oldDict []string, intern func(string) int32) []int32 {
	if len(packed) == 0 {
		return nil
	}
	out := make([]int32, 0, len(packed))
	i := 0
	for i+1 < len(packed) {
		seq := packed[i]
		cnt := int(packed[i+1])
		i += 2
		if cnt < 0 || i+cnt > len(packed) {
			break
		}
		startPos := len(out)
		out = append(out, seq, 0)
		kept := 0
		for k := 0; k < cnt; k++ {
			aid := int(packed[i+k])
			if aid >= 0 && aid < len(oldDict) {
				out = append(out, intern(oldDict[aid]))
				kept++
			}
		}
		if kept == 0 {
			out = out[:startPos]
		} else {
			out[startPos+1] = int32(kept)
		}
		i += cnt
	}
	return out
}

// Overview produces SessionOverview + sorted []SessionSummary directly from
// cached catalog metadata with zero .jsonl file reads.
func (c *SessionCatalog) Overview(entries []EntryV3, policy redact.Policy, recentLimit int) (SessionOverview, []SessionSummary) {
	overview := SessionOverview{Recent: []SessionSummary{}}
	if c == nil || len(c.Sessions) == 0 {
		return overview, nil
	}
	linked := linkedEntryCountsBySession(entries)
	type timedSummary struct {
		sum SessionSummary
		ts  time.Time
	}
	timed := make([]timedSummary, 0, len(c.Sessions))
	for _, se := range c.Sessions {
		if se.TurnCount == 0 {
			continue
		}
		overview.TotalSessions++
		overview.TotalTurns += se.TurnCount
		title := se.Title
		if title != "" {
			title = policy.Redact(title).Text
		}
		lt, _ := time.Parse(time.RFC3339Nano, se.LastTS)
		timed = append(timed, timedSummary{
			sum: SessionSummary{
				SessionID:     se.SessionID,
				Title:         title,
				Topic:         se.Topic,
				Month:         se.Month,
				TurnCount:     se.TurnCount,
				StartedAt:     se.FirstTS,
				LastAt:        se.LastTS,
				LinkedEntries: linked[se.SessionID],
				Harness:       se.Harness,
				Machine:       se.Machine,
				Scope:         se.Scope,
				Models:        se.Models,
			},
			ts: lt,
		})
	}
	slices.SortFunc(timed, func(a, b timedSummary) int {
		if n := b.ts.Compare(a.ts); n != 0 {
			return n
		}
		return strings.Compare(a.sum.SessionID, b.sum.SessionID)
	})
	list := make([]SessionSummary, len(timed))
	for i, t := range timed {
		list[i] = t.sum
	}
	if recentLimit <= 0 {
		recentLimit = 3
	}
	if len(list) > recentLimit {
		overview.Recent = slices.Clone(list[:recentLimit])
	} else {
		overview.Recent = slices.Clone(list)
	}
	return overview, list
}

// OverviewRecentOnly computes total session/turn counts and redacts ONLY the
// top recentLimit sessions (avoiding O(N) regex redaction across thousands of
// historical titles when callers like bio_describe only render the recent 3).
func (c *SessionCatalog) OverviewRecentOnly(entries []EntryV3, policy redact.Policy, recentLimit int) SessionOverview {
	overview := SessionOverview{Recent: []SessionSummary{}}
	if c == nil || len(c.Sessions) == 0 {
		return overview
	}
	if recentLimit <= 0 {
		recentLimit = 3
	}
	linked := linkedEntryCountsBySession(entries)
	type timedRef struct {
		idx int
		ts  time.Time
	}
	top := make([]timedRef, 0, recentLimit+1)
	for i := range c.Sessions {
		se := &c.Sessions[i]
		if se.TurnCount == 0 {
			continue
		}
		overview.TotalSessions++
		overview.TotalTurns += se.TurnCount
		lt, _ := time.Parse(time.RFC3339Nano, se.LastTS)
		pos := len(top)
		for pos > 0 {
			prev := top[pos-1]
			cmp := lt.Compare(prev.ts)
			if cmp < 0 || (cmp == 0 && se.SessionID >= c.Sessions[prev.idx].SessionID) {
				break
			}
			pos--
		}
		if pos < recentLimit {
			if len(top) < recentLimit {
				top = append(top, timedRef{})
			}
			copy(top[pos+1:], top[pos:])
			top[pos] = timedRef{idx: i, ts: lt}
		}
	}
	overview.Recent = make([]SessionSummary, 0, len(top))
	for _, tr := range top {
		se := c.Sessions[tr.idx]
		title := se.Title
		if title != "" {
			title = policy.Redact(title).Text
		}
		overview.Recent = append(overview.Recent, SessionSummary{
			SessionID:     se.SessionID,
			Title:         title,
			Topic:         se.Topic,
			Month:         se.Month,
			TurnCount:     se.TurnCount,
			StartedAt:     se.FirstTS,
			LastAt:        se.LastTS,
			LinkedEntries: linked[se.SessionID],
			Harness:       se.Harness,
			Machine:       se.Machine,
			Scope:         se.Scope,
			Models:        se.Models,
		})
	}
	return overview
}

// ListSessionsOverviewCached returns ONLY the SessionOverview (totals + top
// recentLimit recent sessions) using session_meta.json and redacting ONLY those
// recentLimit titles.
func ListSessionsOverviewCached(h *store.Home, cfg ConfigV3, entries []EntryV3, policy redact.Policy, recentLimit int, allowWriteCache bool) SessionOverview {
	if diskFiles, err := scanSessionFilesMeta(h.SessionsRoot()); err == nil {
		if len(diskFiles) == 0 {
			return SessionOverview{Recent: []SessionSummary{}}
		}
		wantGov, gErr := sessionGovDigestStrict(h, cfg)
		if gErr == nil && wantGov != "" {
			if mc, mErr := readCachedSessionMeta(h); mErr == nil &&
				mc.CatalogVersion == SessionCatalogVersion &&
				mc.EntityID == cfg.EntityID &&
				mc.GovDigest != "" && mc.GovDigest == wantGov &&
				len(mc.Sessions) == len(diskFiles) {
				now := time.Now().UTC()
				var builtAt time.Time
				if mc.BuiltAt != "" {
					builtAt, _ = time.Parse(time.RFC3339Nano, mc.BuiltAt)
				}
				privCaps := h.PrivateCaps()
				allMatch := true
				for i, df := range diskFiles {
					ce := mc.Sessions[i]
					if ce.SessionID != df.SessionID || ce.RelPath != df.RelPath || ce.Size != df.Size || ce.MtimeNano != df.MtimeNano || isRacyMtimeForCaps(now, builtAt, df.MtimeNano, privCaps) {
						allMatch = false
						break
					}
				}
				if allMatch {
					tmp := &SessionCatalog{Sessions: mc.Sessions}
					return tmp.OverviewRecentOnly(entries, policy, recentLimit)
				}
			}
		}
	}
	cat, err := loadOrBuildSessionCatalog(h, cfg, time.Now().UTC(), allowWriteCache)
	if err != nil || cat == nil {
		return SessionOverview{Recent: []SessionSummary{}}
	}
	return cat.OverviewRecentOnly(entries, policy, recentLimit)
}

// ListSessionsCached returns session summaries using the lightweight
// session_meta.json / session_catalog@1 cache instead of parsing every JSONL
// file on disk. When allowWriteCache is false, it never writes to disk.
func ListSessionsCached(h *store.Home, cfg ConfigV3, entries []EntryV3, policy redact.Policy, recentLimit int, allowWriteCache bool) (SessionOverview, []SessionSummary) {
	if diskFiles, err := scanSessionFilesMeta(h.SessionsRoot()); err == nil {
		if len(diskFiles) == 0 {
			return SessionOverview{Recent: []SessionSummary{}}, nil
		}
		wantGov, gErr := sessionGovDigestStrict(h, cfg)
		if gErr == nil && wantGov != "" {
			if mc, mErr := readCachedSessionMeta(h); mErr == nil &&
				mc.CatalogVersion == SessionCatalogVersion &&
				mc.EntityID == cfg.EntityID &&
				mc.GovDigest != "" && mc.GovDigest == wantGov &&
				len(mc.Sessions) == len(diskFiles) {
				now := time.Now().UTC()
				var builtAt time.Time
				if mc.BuiltAt != "" {
					builtAt, _ = time.Parse(time.RFC3339Nano, mc.BuiltAt)
				}
				privCaps := h.PrivateCaps()
				allMatch := true
				for i, df := range diskFiles {
					ce := mc.Sessions[i]
					if ce.SessionID != df.SessionID || ce.RelPath != df.RelPath || ce.Size != df.Size || ce.MtimeNano != df.MtimeNano || isRacyMtimeForCaps(now, builtAt, df.MtimeNano, privCaps) {
						allMatch = false
						break
					}
				}
				if allMatch {
					tmp := &SessionCatalog{Sessions: mc.Sessions}
					return tmp.Overview(entries, policy, recentLimit)
				}
			}
		}
	}
	cat, err := loadOrBuildSessionCatalog(h, cfg, time.Now().UTC(), allowWriteCache)
	if err != nil || cat == nil {
		return SessionOverview{Recent: []SessionSummary{}}, nil
	}
	return cat.Overview(entries, policy, recentLimit)
}

// CandidateSessions uses the lightweight inverted index to select up to
// maxCandidates highest-scoring candidate sessions matching query q.
func (c *SessionCatalog) CandidateSessions(
	q SearchQuery,
	opts SessionSearchOptions,
	since, until time.Time,
	anchorTime *time.Time,
	maxCandidates int,
) ([]SessionCatalogEntry, int) {
	if c == nil || len(c.Sessions) == 0 || len(q.Clauses) == 0 {
		return nil, 0
	}
	if maxCandidates <= 0 {
		maxCandidates = 48
	}

	// Single-session direct lookup shortcut.
	if opts.SessionID != "" {
		if idx, ok := c.sessionIndexByID(opts.SessionID); ok {
			se := c.Sessions[idx]
			if se.TurnCount > 0 {
				return []SessionCatalogEntry{se}, 1
			}
		}
		return nil, 0
	}

	// Build query token list compatible with catalog inverted tokens.
	queryToks := make([]string, 0, len(q.AllTokens))
	seenTok := map[string]bool{}
	for _, tok := range q.AllTokens {
		if !shouldIndexCatalogToken(tok) {
			// If query token was a 3-cluster unspaced trigram, its 2-cluster bigrams
			// are already in q.AllTokens. Keep short ASCII >=2 tokens if needed.
			continue
		}
		if !seenTok[tok] {
			seenTok[tok] = true
			queryToks = append(queryToks, tok)
		}
	}
	// Fallback for queries consisting solely of stopwords or 1-char tokens:
	// include raw tokens from q.AllTokens.
	if len(queryToks) == 0 {
		queryToks = slices.Clone(q.AllTokens)
	}

	nSessions := float64(len(c.Sessions))
	scores := map[int32]float64{}
	tokHits := map[int32]int{}

	for _, tok := range queryToks {
		matchedExact := 0
		if pos, ok := slices.BinarySearch(c.Tokens, tok); ok {
			posting := c.Postings[pos]
			matchedExact = len(posting)
			idf := math.Log(1.0 + (nSessions-float64(len(posting))+0.5)/(float64(len(posting))+0.5))
			if idf < 0.1 {
				idf = 0.1
			}
			for _, sid := range posting {
				scores[sid] += idf
				tokHits[sid]++
			}
		}
		// Substring fallback for spaced scripts (>=3 base clusters) when exact match is sparse.
		if matchedExact < maxCandidates && !containsUnspacedOrHangul(tok) && countBaseClusters(tok) >= 3 && len(c.Tokens) <= 100000 {
			for ti, catTok := range c.Tokens {
				if catTok != tok && strings.Contains(catTok, tok) {
					posting := c.Postings[ti]
					idf := 0.5 * math.Log(1.0+(nSessions-float64(len(posting))+0.5)/(float64(len(posting))+0.5))
					if idf < 0.05 {
						idf = 0.05
					}
					for _, sid := range posting {
						scores[sid] += idf
					}
				}
			}
		}
	}

	if len(scores) == 0 {
		return nil, 0
	}

	type scoredSess struct {
		idx   int32
		score float64
		hits  int
		last  string
	}
	var ranked []scoredSess
	for sid, sc := range scores {
		se := c.Sessions[sid]
		if se.TurnCount == 0 {
			continue
		}
		if !catalogEntryMatchesFilters(se, opts) {
			continue
		}
		if opts.Topic != "" && se.Topic != "" && se.Topic != opts.Topic {
			// Note: individual turns could override topic, so only skip if session has explicit non-matching topic?
			// Actually check loosely: if session topic is non-empty and differs, still allow only if few candidates.
		}
		if !since.IsZero() && se.LastTS != "" {
			if lt, err := time.Parse(time.RFC3339Nano, se.LastTS); err == nil && lt.Before(since) {
				continue
			}
		}
		if !until.IsZero() && se.FirstTS != "" {
			if ft, err := time.Parse(time.RFC3339Nano, se.FirstTS); err == nil && ft.After(until) {
				continue
			}
		}
		if anchorTime != nil && !anchorTime.IsZero() && se.LastTS != "" {
			if lt, err := time.Parse(time.RFC3339Nano, se.LastTS); err == nil {
				diff := lt.Sub(*anchorTime)
				if diff < 0 {
					diff = -diff
				}
				switch {
				case diff <= 24*time.Hour:
					sc *= 1.25
				case diff <= 7*24*time.Hour:
					sc *= 1.10
				case diff <= 30*24*time.Hour:
					sc *= 1.05
				}
			}
		}
		ranked = append(ranked, scoredSess{idx: sid, score: sc, hits: tokHits[sid], last: se.LastTS})
	}
	if len(ranked) == 0 {
		return nil, 0
	}
	slices.SortFunc(ranked, func(a, b scoredSess) int {
		if a.hits != b.hits && len(queryToks) > 1 {
			if a.score != b.score {
				if a.score > b.score {
					return -1
				}
				return 1
			}
		}
		if a.score != b.score {
			if a.score > b.score {
				return -1
			}
			return 1
		}
		if n := strings.Compare(b.last, a.last); n != 0 {
			return n
		}
		ma, mb := c.Sessions[a.idx].MtimeNano, c.Sessions[b.idx].MtimeNano
		if ma != mb {
			if ma > mb {
				return -1
			}
			return 1
		}
		return strings.Compare(c.Sessions[a.idx].SessionID, c.Sessions[b.idx].SessionID)
	})
	totalMatched := len(ranked)
	if len(ranked) > maxCandidates {
		ranked = ranked[:maxCandidates]
	}
	out := make([]SessionCatalogEntry, len(ranked))
	for i, r := range ranked {
		out[i] = c.Sessions[r.idx]
	}
	return out, totalMatched
}

// LoadCandidateRecords reads ONLY the specified session files from disk.
// When controllers are active on cfg, runs full cryptographic ParseSessionFileWithOptions
// (populating verified Sig/Signer and rejecting tampered/revoked turns, I3).
func LoadCandidateRecords(root *os.Root, cfg ConfigV3, entries []SessionCatalogEntry) []SessionFileRecord {
	ctrls := cfg.ActiveControllers()
	var verifyOpts VerifySessionV2Options
	if len(ctrls) > 0 {
		verifyOpts = VerifySessionV2Options{
			Controllers: ctrls,
			PubKeys:     cfg.ControllerPubKeys(),
		}
	}
	return LoadCandidateRecordsWithOptions(root, cfg, entries, verifyOpts)
}

// LoadCandidateRecordsWithOptions reads ONLY the specified session files from disk,
// running full ParseSessionFileWithOptions whenever controllers are configured.
func LoadCandidateRecordsWithOptions(root *os.Root, cfg ConfigV3, entries []SessionCatalogEntry, verifyOpts VerifySessionV2Options) []SessionFileRecord {
	records, _ := LoadCandidateRecordsStrict(root, cfg, entries, verifyOpts)
	return records
}

// parseAroundDamage reparses a session that failed with cause, blanking the
// damaged turns so indexes cover every healthy one. It returns cause unchanged
// when the failure is not a damaged file.
func parseAroundDamage(raw []byte, entityID, sessionID string, opts VerifySessionV2Options, cause error) (ParsedSession, int, error) {
	if !isolatableErr(cause) {
		return ParsedSession{}, 0, cause
	}
	ps, damage, err := ParseSessionFileTolerant(raw, entityID, sessionID, opts)
	if err != nil {
		return ParsedSession{}, 0, err
	}
	for i := range ps.Turns {
		if ps.Turns[i].Damaged {
			ps.Turns[i].Content = ""
		}
	}
	return ps, len(damage), nil
}

// loadCandidateRecordsIsolated loads candidates like LoadCandidateRecordsStrict
// but leaves out sessions that fail verification and reports them.
func loadCandidateRecordsIsolated(h *store.Home, cfg ConfigV3, entries []SessionCatalogEntry, verifyOpts VerifySessionV2Options) ([]SessionFileRecord, []DamagedRecord, error) {
	recs, err := LoadCandidateRecordsStrict(h.SessionsRoot(), cfg, entries, verifyOpts)
	if err == nil || !isolatableErr(err) {
		return recs, nil, err
	}
	var out []SessionFileRecord
	var damage []DamagedRecord
	for _, se := range entries {
		one, oErr := LoadCandidateRecordsStrict(h.SessionsRoot(), cfg, []SessionCatalogEntry{se}, verifyOpts)
		if oErr == nil {
			out = append(out, one...)
			continue
		}
		if !isolatableErr(oErr) {
			return nil, nil, oErr
		}
		p := ErrorPayload(oErr)
		damage = append(damage, DamagedRecord{Plane: "sessions", RelPath: se.RelPath, ID: se.SessionID, Code: p.Code, Reason: p.Message})
		if raw, rErr := store.ReadRegularBounded(h.SessionsRoot(), se.RelPath, MaxSessionFileBytes+1); rErr == nil {
			if ps, _, pErr := parseAroundDamage(raw, cfg.EntityID, se.SessionID, verifyOpts, oErr); pErr == nil {
				ps.Month, ps.RelPath = se.Month, se.RelPath
				ps.Turns = slices.DeleteFunc(ps.Turns, func(t SessionTurn) bool { return t.Damaged })
				out = append(out, SessionFileRecord{SessionID: se.SessionID, Month: se.Month, RelPath: se.RelPath, Parsed: ps})
			}
		}
	}
	return out, damage, nil
}

// LoadCandidateRecordsStrict reads and cryptographically verifies each candidate
// session file, returning the first read/parse/signature error explicitly (I3).
func LoadCandidateRecordsStrict(root *os.Root, cfg ConfigV3, entries []SessionCatalogEntry, verifyOpts VerifySessionV2Options) ([]SessionFileRecord, error) {
	if root == nil || len(entries) == 0 {
		return nil, nil
	}
	verifyKey := cfg.EntityID + "|" + cfg.ControllerFrontierDigest() + fmt.Sprintf("|t:%d|p:%d", len(verifyOpts.Tombstones), len(verifyOpts.PubKeys))
	rootPath := root.Name()
	records := make([]SessionFileRecord, 0, len(entries))
	var firstErr error
	for _, se := range entries {
		absPath := filepath.Join(rootPath, filepath.FromSlash(se.RelPath))
		cacheEligible := se.MtimeNano > 0 && time.Since(time.Unix(0, se.MtimeNano)) > 3*time.Second
		if cacheEligible {
			if ff, ok := statFileFinger(absPath); ok {
				verifiedSessMemMu.RLock()
				if hit, exists := verifiedSessMem[absPath]; exists && hit.ff == ff && hit.verifyKey == verifyKey {
					rec := hit.rec
					verifiedSessMemMu.RUnlock()
					records = append(records, rec)
					continue
				}
				verifiedSessMemMu.RUnlock()
			}
		}
		raw, err := store.ReadRegularBounded(root, se.RelPath, MaxSessionFileBytes+1)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("read candidate session %s: %w", se.RelPath, err)
			}
			continue
		}
		telJSONLFilesOpened.Add(1)
		// Always parse with full chain/signature verification (never silently
		// truncating corrupt files or dropping Sig via fast parser, I3).
		ps, vErr := ParseSessionFileWithOptions(raw, cfg.EntityID, se.SessionID, verifyOpts)
		if vErr != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("verify candidate session %s: %w", se.RelPath, vErr)
			}
			continue
		}
		ps.Month = se.Month
		ps.RelPath = se.RelPath
		if len(ps.Turns) == 0 {
			continue
		}
		rec := SessionFileRecord{
			SessionID: se.SessionID,
			Month:     se.Month,
			RelPath:   se.RelPath,
			Parsed:    ps,
		}
		if cacheEligible {
			if ff, ok := statFileFinger(absPath); ok {
				verifiedSessMemMu.Lock()
				if len(verifiedSessMem) >= 512 {
					clear(verifiedSessMem)
				}
				verifiedSessMem[absPath] = struct {
					ff        fileFinger
					verifyKey string
					rec       SessionFileRecord
				}{ff: ff, verifyKey: verifyKey, rec: rec}
				verifiedSessMemMu.Unlock()
			}
		}
		records = append(records, rec)
	}
	return records, firstErr
}

// loadSessionMetaIfFresh checks whether session_meta.json matches the current
// sessions/ directory on disk (by rel_path, size, mtime_nano). On hit it returns
// a lightweight SessionCatalog containing only session metadata (omitting Tokens/
// Postings/TurnAnchors) so world, associate, and fast binary postings lookup never
// unmarshal the full session_catalog.json.
func loadSessionMetaIfFresh(h *store.Home, cfg ConfigV3) (*SessionCatalog, bool) {
	diskFiles, err := scanSessionFilesMeta(h.SessionsRoot())
	if err != nil {
		return nil, false
	}
	govDigest, gErr := sessionGovDigestStrict(h, cfg)
	if gErr != nil {
		return nil, false
	}
	if len(diskFiles) == 0 {
		return &SessionCatalog{
			CatalogVersion: SessionCatalogVersion,
			Classifier:     SpanClassifierVersion,
			EntityID:       cfg.EntityID,
			SessionsDigest: SessionsDigest(nil),
			GovDigest:      govDigest,
		}, true
	}
	mc, mErr := readCachedSessionMeta(h)
	if mErr != nil || mc.CatalogVersion != SessionCatalogVersion || mc.Classifier != SpanClassifierVersion || mc.EntityID != cfg.EntityID || mc.GovDigest != govDigest || len(mc.Sessions) != len(diskFiles) {
		return nil, false
	}
	now := time.Now().UTC()
	var builtAt time.Time
	if mc.BuiltAt != "" {
		builtAt, _ = time.Parse(time.RFC3339Nano, mc.BuiltAt)
	}
	privCaps := h.PrivateCaps()
	for i, df := range diskFiles {
		ce := mc.Sessions[i]
		if ce.SessionID != df.SessionID || ce.RelPath != df.RelPath || ce.Size != df.Size || ce.MtimeNano != df.MtimeNano || isRacyMtimeForCaps(now, builtAt, df.MtimeNano, privCaps) {
			return nil, false
		}
	}
	return &SessionCatalog{
		CatalogVersion: mc.CatalogVersion,
		Classifier:     mc.Classifier,
		EntityID:       mc.EntityID,
		SessionsDigest: mc.SessionsDigest,
		GovDigest:      mc.GovDigest,
		BuiltAt:        mc.BuiltAt,
		Sessions:       mc.Sessions,
	}, true
}

func candidateSessionsWithCatalog(
	s *Service,
	h *store.Home,
	cfg ConfigV3,
	cat *SessionCatalog,
	q SearchQuery,
	opts SessionSearchOptions,
	since, until time.Time,
	anchorTime *time.Time,
	maxCandidates int,
	allowWriteCache bool,
) ([]SessionCatalogEntry, int, error) {
	if cat != nil {
		if len(cat.Sessions) == 0 {
			return nil, 0, nil
		}
		if opts.SessionID != "" {
			if idx, ok := cat.sessionIndexByID(opts.SessionID); ok && cat.Sessions[idx].TurnCount > 0 {
				return []SessionCatalogEntry{cat.Sessions[idx]}, 1, nil
			}
			return nil, 0, nil
		}
		if len(cat.Tokens) > 0 {
			cands, total := cat.CandidateSessions(q, opts, since, until, anchorTime, maxCandidates)
			return cands, total, nil
		}
		if wantGov, gErr := sessionGovDigestStrict(h, cfg); gErr == nil && wantGov != "" {
			if view, err := readCachedSessionPostingsBin(h, cfg.EntityID, cat.SessionsDigest, wantGov); err == nil {
				cands, total := view.candidateSessions(cat.Sessions, q, opts, since, until, anchorTime, maxCandidates)
				return cands, total, nil
			}
		}
	}
	return s.candidateSessionsFastStrict(h, cfg, q, opts, since, until, anchorTime, maxCandidates, allowWriteCache)
}

// candidateSessionsFast queries local/session_postings.bin via direct O(log V)
// binary search over raw bytes when session_meta.json is fresh, completely
// avoiding JSON unmarshaling of session_catalog.json on warm searches.
func (s *Service) candidateSessionsFastStrict(
	h *store.Home,
	cfg ConfigV3,
	q SearchQuery,
	opts SessionSearchOptions,
	since, until time.Time,
	anchorTime *time.Time,
	maxCandidates int,
	allowWriteCache bool,
) ([]SessionCatalogEntry, int, error) {
	if metaCat, ok := loadSessionMetaIfFresh(h, cfg); ok {
		if len(metaCat.Sessions) == 0 {
			return nil, 0, nil
		}
		if opts.SessionID != "" {
			if idx, ok := metaCat.sessionIndexByID(opts.SessionID); ok && metaCat.Sessions[idx].TurnCount > 0 {
				return []SessionCatalogEntry{metaCat.Sessions[idx]}, 1, nil
			}
			return nil, 0, nil
		}
		if metaCat.GovDigest != "" {
			if view, err := readCachedSessionPostingsBin(h, cfg.EntityID, metaCat.SessionsDigest, metaCat.GovDigest); err == nil {
				cands, total := view.candidateSessions(metaCat.Sessions, q, opts, since, until, anchorTime, maxCandidates)
				return cands, total, nil
			}
		}
	}
	cat, err := s.LoadOrBuildSessionCatalog(h, cfg, allowWriteCache)
	if err != nil {
		return nil, 0, err
	}
	if cat == nil || len(cat.Sessions) == 0 {
		return nil, 0, nil
	}
	cands, total := cat.CandidateSessions(q, opts, since, until, anchorTime, maxCandidates)
	return cands, total, nil
}

func (s *Service) candidateSessionsFast(
	h *store.Home,
	cfg ConfigV3,
	q SearchQuery,
	opts SessionSearchOptions,
	since, until time.Time,
	anchorTime *time.Time,
	maxCandidates int,
	allowWriteCache bool,
) ([]SessionCatalogEntry, int) {
	cands, total, _ := s.candidateSessionsFastStrict(h, cfg, q, opts, since, until, anchorTime, maxCandidates, allowWriteCache)
	return cands, total
}

// searchSessionsFast runs inverted-index shortlisted session search using the
// direct-lookup binary postings cache when warm, falling back seamlessly to
// LoadOrBuildSessionCatalog when cold or missing. Zero disk writes when
// allowWriteCache is false. Propagates strict read/verify errors explicitly (I3).
func (s *Service) searchSessionsFast(
	h *store.Home,
	cfg ConfigV3,
	opts SessionSearchOptions,
	since, until time.Time,
	limit, ctxTurns int,
	policy redact.Policy,
	anchorTime *time.Time,
	maxCandidateSessions int,
	allowWriteCache bool,
) (SessionSearchPage, error) {
	page := SessionSearchPage{EntityID: cfg.EntityID, Query: opts.Query, Hits: []SessionSearchHit{}}
	if hasPurgeInProgressMarker(h) {
		return page, fail(ErrPurgeIncomplete, "unfinished purge in progress; complete purge recovery before searching sessions")
	}
	plan := BuildQueryPlan(opts.Query, nil)
	if plan.EmptyAfterStrip {
		return page, nil
	}
	q := ParseSearchQuery(opts.Query)
	if plan.HasContentTargets() {
		q = ExpandQueryForSessionPreselect(plan)
	}
	if len(q.Clauses) == 0 {
		return page, nil
	}
	verifyOpts, voErr := sessionVerifyOptsForConfigStrict(h, cfg)
	if voErr != nil {
		return page, voErr
	}
	// O(k) Turn-Level Block-Max WAND + exact pread path (independent of total turn count N).
	// Used whenever active controllers do not require full per-file hash-chain re-verification on every read.
	if len(cfg.ActiveControllers()) == 0 && opts.SessionID == "" {
		if tiPage, used, tiErr := s.searchSessionsViaTurnIndex(h, cfg, opts, since, until, limit, ctxTurns, policy, anchorTime, allowWriteCache); used && ErrorPayload(tiErr).Code != ErrSessionCorrupt {
			return tiPage, tiErr
		}
		// A damaged session poisons the turn index path as a whole; the
		// per-session path below isolates it.
	}
	if maxCandidateSessions <= 0 {
		maxCandidateSessions = 96
	}
	if maxCandidateSessions > 512 {
		maxCandidateSessions = 512
	}
	cands, totalMatched, cErr := s.candidateSessionsFastStrict(h, cfg, q, opts, since, until, anchorTime, maxCandidateSessions, allowWriteCache)
	if cErr != nil {
		return page, cErr
	}
	if len(cands) == 0 {
		return page, nil
	}
	records, damage, rErr := loadCandidateRecordsIsolated(h, cfg, cands, verifyOpts)
	if rErr != nil {
		return page, rErr
	}
	// R4: TotalHits MUST reflect only verified turns that passed the strict QueryPlan
	// admission gate, never unverified pre-filter candidate counts.
	res := searchSessionRecords(cfg.EntityID, records, opts, since, until, limit, ctxTurns, policy, anchorTime)
	// R4/Q1/S1-5: Bounded backfill using SID set-difference deduplication, strictly capping
	// total unique opened session files across Pass 1 + Pass 2 to <= 512!
	if len(res.Hits) < limit && totalMatched > len(cands) {
		remBudget := 512 - len(cands)
		backfillCap := min(totalMatched, 512)
		if remBudget > 0 && backfillCap > len(cands) {
			seenSIDs := make(map[string]struct{}, len(cands))
			for _, ce := range cands {
				seenSIDs[ce.SessionID] = struct{}{}
			}
			moreCands, _, bErr := s.candidateSessionsFastStrict(h, cfg, q, opts, since, until, anchorTime, backfillCap, allowWriteCache)
			if bErr != nil {
				return page, bErr
			}
			var deltaCands []SessionCatalogEntry
			for _, mc := range moreCands {
				if _, dup := seenSIDs[mc.SessionID]; !dup {
					seenSIDs[mc.SessionID] = struct{}{}
					deltaCands = append(deltaCands, mc)
					if len(deltaCands) >= remBudget {
						break
					}
				}
			}
			if len(deltaCands) > 0 {
				extraRecs, extraDamage, erErr := loadCandidateRecordsIsolated(h, cfg, deltaCands, verifyOpts)
				if erErr != nil {
					return page, erErr
				}
				damage = append(damage, extraDamage...)
				if len(extraRecs) > 0 {
					allRecs := append(records, extraRecs...)
					res = searchSessionRecords(cfg.EntityID, allRecs, opts, since, until, limit, ctxTurns, policy, anchorTime)
				}
			}
		}
	}
	metaCat, _ := loadSessionMetaIfFresh(h, cfg)
	noteSessionDamage(h, metaCat, damage)
	return res, nil
}

// SearchSessionsViaCatalog uses the inverted catalog to shortlist candidate
// sessions and runs exact ScoreCorpus + ±context extraction on only those files.
func (c *SessionCatalog) SearchSessionsViaCatalog(
	root *os.Root,
	cfg ConfigV3,
	opts SessionSearchOptions,
	since, until time.Time,
	limit, ctxTurns int,
	policy redact.Policy,
	anchorTime *time.Time,
	maxCandidateSessions int,
) SessionSearchPage {
	page := SessionSearchPage{EntityID: cfg.EntityID, Query: opts.Query, Hits: []SessionSearchHit{}}
	q := ParseSearchQuery(opts.Query)
	if len(q.Clauses) == 0 || c == nil || len(c.Sessions) == 0 {
		return page
	}
	cands, totalMatched := c.CandidateSessions(q, opts, since, until, anchorTime, maxCandidateSessions)
	if len(cands) == 0 {
		return page
	}
	records := LoadCandidateRecords(root, cfg, cands)
	if len(records) == 0 {
		return page
	}
	res := searchSessionRecords(cfg.EntityID, records, opts, since, until, limit, ctxTurns, policy, anchorTime)
	if totalMatched > len(cands) && res.TotalHits > 0 && res.TotalHits < totalMatched {
		res.TotalHits = totalMatched
	}
	return res
}

type sessionTurnLoc struct {
	turn  SessionTurn
	title string
	topic string
}

// LoadTurnsByRefs reads ONLY the session files referenced by refs using
// default entity controller verification options.
func (c *SessionCatalog) LoadTurnsByRefs(root *os.Root, cfg ConfigV3, refs []string) map[string]sessionTurnLoc {
	ctrls := cfg.ActiveControllers()
	var verifyOpts VerifySessionV2Options
	if len(ctrls) > 0 {
		verifyOpts = VerifySessionV2Options{
			Controllers: ctrls,
			PubKeys:     cfg.ControllerPubKeys(),
		}
	}
	return c.LoadTurnsByRefsWithOptions(root, cfg, refs, verifyOpts)
}

// LoadTurnsByRefsWithOptions reads ONLY the session files referenced by refs,
// using full chain & controller signature verification (I3) so valid signed
// turns are never dropped and corrupt/unsigned turns never contaminate diffusion.
func (c *SessionCatalog) LoadTurnsByRefsWithOptions(root *os.Root, cfg ConfigV3, refs []string, verifyOpts VerifySessionV2Options) map[string]sessionTurnLoc {
	out, _ := c.LoadTurnsByRefsStrict(nil, root, cfg, refs, verifyOpts, false)
	return out
}

// LoadTurnsByRefsStrict reads and cryptographically verifies only the referenced
// session files, propagating the first read/parse/signature error and restricting
// inherited title/topic metadata strictly to trusted turns when excludeLowTrust is true (I3).
func (c *SessionCatalog) LoadTurnsByRefsStrict(sharedRoot, sessRoot *os.Root, cfg ConfigV3, refs []string, verifyOpts VerifySessionV2Options, excludeLowTrust bool) (map[string]sessionTurnLoc, error) {
	out := map[string]sessionTurnLoc{}
	if c == nil || len(refs) == 0 {
		return out, nil
	}
	needSessions := map[string]map[int]bool{}
	for _, ref := range refs {
		sr, ok := ParseSessionRef(ref)
		if !ok || sr.StartTurn <= 0 {
			continue
		}
		if needSessions[sr.SessionID] == nil {
			needSessions[sr.SessionID] = map[int]bool{}
		}
		needSessions[sr.SessionID][sr.StartTurn] = true
	}
	var firstErr error
	for sid, wantedSeqs := range needSessions {
		idx, ok := c.sessionIndexByID(sid)
		if !ok {
			continue
		}
		se := c.Sessions[idx]
		raw, err := store.ReadRegularBounded(sessRoot, se.RelPath, MaxSessionFileBytes+1)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("read referenced session %s: %w", se.RelPath, err)
			}
			continue
		}
		telJSONLFilesOpened.Add(1)
		ps, vErr := ParseSessionFileWithOptions(raw, cfg.EntityID, sid, verifyOpts)
		if vErr != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("verify referenced session %s: %w", se.RelPath, vErr)
			}
			continue
		}
		effTitle, effTopic := "", ""
		if !excludeLowTrust {
			effTitle, effTopic = se.Title, se.Topic
		}
		for _, t := range ps.Turns {
			if t.Erased || (excludeLowTrust && !sessionTurnSigTrusted(sharedRoot, cfg, t)) {
				continue
			}
			if t.Title != "" {
				effTitle = t.Title
			}
			if t.Topic != "" {
				effTopic = t.Topic
			}
		}
		for _, t := range ps.Turns {
			if !wantedSeqs[t.TurnSeq] || t.Erased || (excludeLowTrust && !sessionTurnSigTrusted(sharedRoot, cfg, t)) {
				continue
			}
			tt := t.Title
			if tt == "" {
				tt = effTitle
			}
			tp := t.Topic
			if tp == "" {
				tp = effTopic
			}
			out[t.Ref()] = sessionTurnLoc{turn: t, title: tt, topic: tp}
		}
	}
	return out, firstErr
}

// SessionFastSummary holds catalog-accelerated session counts and digest for
// fast status checks without re-verifying every turn's SHA-256 chain.
type SessionFastSummary struct {
	SessionCount   int
	TurnCount      int
	SessionsDigest string
	TempResidue    int
}

func parseSessionCatalogMetaEntry(root *os.Root, entityID string, df diskSessionFile) (SessionCatalogEntry, error) {
	se := SessionCatalogEntry{
		SessionID: df.SessionID,
		Month:     df.Month,
		RelPath:   df.RelPath,
		Size:      df.Size,
		MtimeNano: df.MtimeNano,
	}
	raw, rErr := store.ReadRegularBounded(root, df.RelPath, MaxSessionFileBytes+1)
	if rErr != nil {
		return se, fmt.Errorf("read session %s: %w", df.RelPath, rErr)
	}
	ps, pErr := parseSessionFileFast(raw, entityID, df.SessionID)
	if pErr != nil {
		return se, fmt.Errorf("parse session %s: %w", df.RelPath, pErr)
	}
	se.TurnCount = len(ps.Turns)
	se.HeadSHA = ps.HeadSHA
	modelSet := map[string]bool{}
	for _, t := range ps.Turns {
		if se.FirstTS == "" {
			se.FirstTS = t.Timestamp
		}
		se.LastTS = t.Timestamp
		if t.Erased {
			se.ErasedSeqs = append(se.ErasedSeqs, t.TurnSeq)
			continue
		}
		if t.Title != "" {
			se.Title = t.Title
		}
		if t.Topic != "" {
			se.Topic = t.Topic
		}
		if t.Scope != "" && se.Scope == "" {
			se.Scope = t.Scope
		}
		if t.Harness != "" && se.Harness == "" {
			se.Harness = t.Harness
		} else if t.Agent != "" && se.Harness == "" {
			se.Harness = t.Agent
		}
		if t.Machine != "" && se.Machine == "" {
			se.Machine = t.Machine
		}
		if t.Model != "" {
			modelSet[t.Model] = true
		}
	}
	if len(modelSet) > 0 {
		models := make([]string, 0, len(modelSet))
		for m := range modelSet {
			models = append(models, m)
		}
		slices.Sort(models)
		se.Models = models
	}
	return se, nil
}

// SummarizeSessionsFast computes session count, turn count, and sessions_digest
// via local/session_meta.json, parsing only added, modified, or racy-mtime
// session files with parseSessionFileFast (no SHA-256 chain re-hashing).
// When allowWriteCache is false, zero disk writes occur.
func SummarizeSessionsFast(h *store.Home, cfg ConfigV3, now time.Time, allowWriteCache bool) (SessionFastSummary, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	diskFiles, tempCount, err := scanSessionFilesMetaWithTemp(h.SessionsRoot())
	if err != nil {
		return SessionFastSummary{TempResidue: tempCount}, err
	}
	if len(diskFiles) == 0 {
		return SessionFastSummary{
			SessionsDigest: SessionsDigest(nil),
			TempResidue:    tempCount,
		}, nil
	}

	wantGov, govErr := sessionGovDigestStrict(h, cfg)
	if govErr != nil {
		return SessionFastSummary{TempResidue: tempCount}, govErr
	}

	var mc *sessionMetaCache
	if c, mErr := readCachedSessionMeta(h); mErr == nil &&
		c.CatalogVersion == SessionCatalogVersion &&
		c.EntityID == cfg.EntityID &&
		c.GovDigest != "" && c.GovDigest == wantGov {
		mc = c
	}

	var mcBuiltAt time.Time
	if mc != nil && mc.BuiltAt != "" {
		mcBuiltAt, _ = time.Parse(time.RFC3339Nano, mc.BuiltAt)
	}
	privCaps := h.PrivateCaps()

	// Fast warm hit: all session files match metadata, GovDigest, and are outside racy window -> 0 JSONL reads.
	if mc != nil && len(mc.Sessions) == len(diskFiles) {
		allMatch := true
		for i, df := range diskFiles {
			ce := mc.Sessions[i]
			if ce.SessionID != df.SessionID || ce.RelPath != df.RelPath || ce.Size != df.Size || ce.MtimeNano != df.MtimeNano || isRacyMtimeForCaps(now, mcBuiltAt, df.MtimeNano, privCaps) {
				allMatch = false
				break
			}
		}
		if allMatch {
			sessCount, turnCount := 0, 0
			for _, se := range mc.Sessions {
				if se.TurnCount > 0 {
					sessCount++
					turnCount += se.TurnCount
				}
			}
			return SessionFastSummary{
				SessionCount:   sessCount,
				TurnCount:      turnCount,
				SessionsDigest: mc.SessionsDigest,
				TempResidue:    tempCount,
			}, nil
		}
	}

	oldByID := map[string]SessionCatalogEntry{}
	if mc != nil {
		for _, se := range mc.Sessions {
			oldByID[se.SessionID] = se
		}
	}

	updated := make([]SessionCatalogEntry, len(diskFiles))
	var toParse []int
	for i, df := range diskFiles {
		if old, ok := oldByID[df.SessionID]; ok &&
			old.RelPath == df.RelPath &&
			old.Size == df.Size &&
			old.MtimeNano == df.MtimeNano &&
			!isRacyMtimeForCaps(now, mcBuiltAt, df.MtimeNano, privCaps) {
			updated[i] = old
			continue
		}
		toParse = append(toParse, i)
	}

	if len(toParse) > 0 {
		var firstErr error
		if len(toParse) < 16 {
			for _, idx := range toParse {
				se, pErr := parseSessionCatalogMetaEntry(h.SessionsRoot(), cfg.EntityID, diskFiles[idx])
				if pErr != nil {
					return SessionFastSummary{}, pErr
				}
				updated[idx] = se
			}
		} else {
			workers := min(max(runtime.GOMAXPROCS(0), 2), 8)
			ch := make(chan int, len(toParse))
			for _, idx := range toParse {
				ch <- idx
			}
			close(ch)
			var errMu sync.Mutex
			var wg sync.WaitGroup
			wg.Add(workers)
			for w := 0; w < workers; w++ {
				go func() {
					defer wg.Done()
					for idx := range ch {
						se, pErr := parseSessionCatalogMetaEntry(h.SessionsRoot(), cfg.EntityID, diskFiles[idx])
						if pErr != nil {
							errMu.Lock()
							if firstErr == nil {
								firstErr = pErr
							}
							errMu.Unlock()
							continue
						}
						updated[idx] = se
					}
				}()
			}
			wg.Wait()
			if firstErr != nil {
				return SessionFastSummary{}, firstErr
			}
		}
	}

	sessDigest := SessionsDigestFromCatalog(updated)
	trySelfHealDerivedCache(h, cfg, allowWriteCache, func(writeFn func(string, []byte) error) error {
		metaSessions := make([]SessionCatalogEntry, len(updated))
		for i, se := range updated {
			se.TurnAnchors = nil
			metaSessions[i] = se
		}
		metaData, mErr := json.Marshal(sessionMetaCache{
			CatalogVersion: SessionCatalogVersion,
			EntityID:       cfg.EntityID,
			SessionsDigest: sessDigest,
			GovDigest:      wantGov,
			BuiltAt:        now.UTC().Format(time.RFC3339Nano),
			Sessions:       metaSessions,
		})
		if mErr != nil {
			return mErr
		}
		return writeFn(sessionMetaFileName, metaData)
	})

	sessCount, turnCount := 0, 0
	for _, se := range updated {
		if se.TurnCount > 0 {
			sessCount++
			turnCount += se.TurnCount
		}
	}
	return SessionFastSummary{
		SessionCount:   sessCount,
		TurnCount:      turnCount,
		SessionsDigest: sessDigest,
		TempResidue:    tempCount,
	}, nil
}

// InspectSessionCatalog returns lightweight metadata for diagnostics (strictly read-only).
func InspectSessionCatalog(h *store.Home) (version string, sessionCount, turnCount int, present bool) {
	cat, err := readCachedSessionCatalog(h)
	if err != nil || cat == nil {
		return "", 0, 0, false
	}
	turns := 0
	for _, se := range cat.Sessions {
		turns += se.TurnCount
	}
	return cat.CatalogVersion, len(cat.Sessions), turns, true
}

// formatSessionTurnRef formats canonical session turn reference.
func formatSessionTurnRef(sessionID string, seq int) string {
	return fmt.Sprintf("session:%s#turn:%d", sessionID, seq)
}

// isShortUpperAcronymAnchor reports whether anchor is a 3-letter all-uppercase
// ASCII symbol anchor like "symbol:JCL", "symbol:CAS", "symbol:SSH".
func isShortUpperAcronymAnchor(anchor string) bool {
	val, ok := strings.CutPrefix(anchor, "symbol:")
	if !ok || len(val) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		if val[i] < 'A' || val[i] > 'Z' {
			return false
		}
	}
	return true
}

// isRacyMtimeForCaps checks whether a session file's mtime falls inside the
// filesystem's racy-clean boundary relative to cacheBuiltAt (wall clock).
// Coarse-mtime mounts (FAT/exFAT/HFS+/NFS/SMB/unknown) enforce >= 3s per SPEC §3.3;
// sub-second local filesystems (APFS/ext4/xfs/btrfs/zfs/NTFS/ReFS) check a tight
// boundary so warm caches stay fast while catching same-tick overwrites.
func isRacyMtimeForCaps(now, cacheBuiltAt time.Time, mtimeNano int64, caps store.FSCaps) bool {
	if mtimeNano <= 0 {
		return true
	}
	mt := time.Unix(0, mtimeNano).UTC()
	if !cacheBuiltAt.IsZero() {
		lowFS := strings.ToLower(caps.FSType)
		isFineLocalFS := !caps.LocalTimeMtime && (lowFS == "apfs" || lowFS == "ext4" || lowFS == "xfs" || lowFS == "btrfs" || lowFS == "zfs" || lowFS == "tmpfs" || lowFS == "ntfs" || lowFS == "refs")
		if isFineLocalFS {
			return !mt.Before(cacheBuiltAt.Add(-5 * time.Millisecond))
		}
		return store.NeedsRacyRecheckForCaps(mt, cacheBuiltAt, caps)
	}
	return isRacyMtime(now, mtimeNano)
}

// isRacyMtime guards against FAT32 (2s mtime granularity) and HFS+/NFS (1s)
// same-size overwrites within the coarse-mtime window (same strategy as racy-git).
func isRacyMtime(now time.Time, mtimeNano int64) bool {
	if mtimeNano <= 0 {
		return true
	}
	age := now.Sub(time.Unix(0, mtimeNano))
	return age >= -4*time.Second && age <= 4*time.Second
}

// Keep unicode imported for future script helpers if needed.
var _ = unicode.IsLetter

func catalogEntryMatchesFilters(se SessionCatalogEntry, opts SessionSearchOptions) bool {
	if opts.Scope != "" && !matchesScopeFilter(se.Scope, opts.Scope) {
		return false
	}
	if opts.Model != "" {
		matched := false
		for _, m := range se.Models {
			if matchesModelFilter(m, opts.Model) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}
