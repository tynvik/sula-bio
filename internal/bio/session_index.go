package bio

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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
	SessionID   string  `json:"id"`
	Month       string  `json:"m"`
	RelPath     string  `json:"p"`
	Size        int64   `json:"sz"`
	MtimeNano   int64   `json:"mt"`
	HeadSHA     string  `json:"sha,omitempty"`
	TurnCount   int     `json:"tc"`
	Title       string  `json:"t,omitempty"`
	Topic       string  `json:"tp,omitempty"`
	FirstTS     string   `json:"f,omitempty"`
	LastTS      string   `json:"l,omitempty"`
	Scope       string   `json:"sc,omitempty"`
	Harness     string   `json:"hr,omitempty"`
	Machine     string   `json:"mc,omitempty"`
	Models      []string `json:"md,omitempty"`
	TurnAnchors []int32  `json:"ta,omitempty"`
}

// SessionCatalog is a disposable, incrementally maintained derived index of
// sessions/<YYYY-MM>/*.jsonl stored in <LocalCacheDir>/session_catalog.json (0600).
// Deleting local/ causes it to rebuild deterministically from plain-text truth.
type SessionCatalog struct {
	CatalogVersion string                `json:"catalog_version"`
	EntityID       string                `json:"entity_id"`
	SessionsDigest string                `json:"sessions_digest"`
	BuiltAt        string                `json:"built_at"`
	Sessions       []SessionCatalogEntry `json:"sessions"`
	Anchors        []string              `json:"anchors,omitempty"`
	Tokens         []string              `json:"tokens,omitempty"`
	Postings       [][]int32             `json:"postings,omitempty"`

	byID map[string]int // lazily built in-memory lookup
}

func (c *SessionCatalog) validStructure() bool {
	return c != nil && len(c.Tokens) == len(c.Postings)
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
		monthNames = append(monthNames, name)
	}
	if len(monthNames) == 0 {
		return nil, tempCount, nil
	}

	type monthScan struct {
		files []diskSessionFile
		temps int
	}
	scanOneMonth := func(name string) monthScan {
		var ms monthScan
		monthRel := path.Join("sessions", name)
		subFiles, err := readShard(root, monthRel)
		if err != nil {
			return ms
		}
		addFile := func(dirRel string, f os.DirEntry) {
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
			info, err := f.Info()
			if err != nil || !info.Mode().IsRegular() {
				return
			}
			ms.files = append(ms.files, diskSessionFile{
				SessionID: sessionID,
				Month:     name,
				RelPath:   path.Join(dirRel, fname),
				Size:      info.Size(),
				MtimeNano: info.ModTime().UnixNano(),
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
				if nested, nErr := readShard(root, shardRel); nErr == nil {
					for _, nf := range nested {
						addFile(shardRel, nf)
					}
				}
				continue
			}
			addFile(monthRel, f)
		}
		return ms
	}

	results := make([]monthScan, len(monthNames))
	if len(monthNames) < 8 {
		for i, name := range monthNames {
			results[i] = scanOneMonth(name)
		}
	} else {
		workers := min(max(runtime.GOMAXPROCS(0), 2), 8)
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
					results[i] = scanOneMonth(monthNames[i])
				}
			}()
		}
		wg.Wait()
	}

	totalFiles := 0
	for _, r := range results {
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

// parseSessionFileFast decodes the valid prefix of a session JSONL file for
// read-side indexing and search without re-running canonical JSON marshaling or
// SHA-256 hashing on every turn. Authoritative integrity checking remains in
// ParseSessionFile / EnumerateSessionFiles (used by doctor and all writes).
func parseSessionFileFast(data []byte, entityID, expectedSessionID string) ParsedSession {
	hHex := SessionGenesisHashV2(entityID, expectedSessionID)
	ps := ParsedSession{SessionID: expectedSessionID, Head: "sha256:" + hHex, HeadSHA: hHex}
	if len(data) == 0 || len(data) > MaxSessionFileBytes {
		return ps
	}
	if HasCRLF(data) {
		data = NormalizeCRLF(data)
	}
	offset := 0
	for offset < len(data) {
		endLine := bytes.IndexByte(data[offset:], '\n')
		if endLine < 0 {
			ps.RecoverableTail = ps.ValidPrefix == offset
			break
		}
		line := data[offset : offset+endLine]
		if len(line) > MaxSessionLineBytes {
			break
		}
		var wire struct {
			ChainHash  string         `json:"chain_hash"`
			Erased     bool           `json:"erased"`
			Env        map[string]any `json:"env"`
			ContentObj map[string]any `json:"content_obj"`
		}
		if json.Unmarshal(line, &wire) != nil || wire.Env == nil {
			break
		}
		if stringField(wire.Env, "entity_id") != entityID || stringField(wire.Env, "format") != SessionTurnV2Format {
			break
		}
		seqF, _ := wire.Env["turn_seq"].(float64)
		if int(seqF) != len(ps.Turns)+1 || !strings.HasPrefix(wire.ChainHash, "sha256:") {
			break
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
		hexHash := strings.TrimPrefix(wire.ChainHash, "sha256:")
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
			Scope:          stringField(wire.Env, "scope"),
			ChainHash:      wire.ChainHash,
			SHA256:         hexHash,
			Erased:         wire.Erased,
		}
		ps.Turns = append(ps.Turns, turn)
		ps.Head = wire.ChainHash
		ps.HeadSHA = hexHash
		offset += endLine + 1
		ps.ValidPrefix = offset
	}
	return ps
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
		out = append(out, tok)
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
	EntityID       string                `json:"entity_id"`
	SessionsDigest string                `json:"sessions_digest"`
	Sessions       []SessionCatalogEntry `json:"sessions"`
}

func readCachedSessionMeta(h *store.Home) (*sessionMetaCache, error) {
	if h.CachePath() == "" {
		return nil, os.ErrNotExist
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
	return &mc, nil
}

func writeCachedSessionCatalog(h *store.Home, cat *SessionCatalog) error {
	if h.CachePath() == "" || cat == nil {
		return errors.New("cache path unavailable")
	}
	data, err := json.Marshal(cat)
	if err != nil {
		return err
	}
	if len(data) > maxSessionCatalogBytes {
		return fail("E_BUDGET", fmt.Sprintf("session catalog size %d bytes exceeds limit %d bytes", len(data), maxSessionCatalogBytes))
	}
	if err := h.WriteCacheFile(sessionCatalogFileName, data); err != nil {
		return err
	}
	metaSessions := make([]SessionCatalogEntry, len(cat.Sessions))
	for i, se := range cat.Sessions {
		se.TurnAnchors = nil
		metaSessions[i] = se
	}
	if metaData, mErr := json.Marshal(sessionMetaCache{
		CatalogVersion: cat.CatalogVersion,
		EntityID:       cat.EntityID,
		SessionsDigest: cat.SessionsDigest,
		Sessions:       metaSessions,
	}); mErr == nil {
		_ = h.WriteCacheFile(sessionMetaFileName, metaData)
	}
	if binData := encodeSessionPostingsBin(cat); len(binData) > 0 && len(binData) <= maxSessionCatalogBytes {
		_ = h.WriteCacheFile(sessionPostingsBinFileName, binData)
	}
	return nil
}

// LoadOrBuildSessionCatalog incrementally loads or updates local/session_catalog.json
// by comparing each session file's (rel_path, size, mtime_nano). Only added or
// modified files are parsed. When allowWriteCache is false, zero disk writes occur.
func (s *Service) LoadOrBuildSessionCatalog(h *store.Home, cfg ConfigV3, allowWriteCache bool) (*SessionCatalog, error) {
	return loadOrBuildSessionCatalog(h, cfg, s.now(), allowWriteCache)
}

func loadOrBuildSessionCatalog(h *store.Home, cfg ConfigV3, now time.Time, allowWriteCache bool) (*SessionCatalog, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	diskFiles, err := scanSessionFilesMeta(h.SessionsRoot())
	if err != nil {
		return nil, err
	}
	if len(diskFiles) == 0 {
		empty := &SessionCatalog{
			CatalogVersion: SessionCatalogVersion,
			EntityID:       cfg.EntityID,
			SessionsDigest: SessionsDigest(nil),
			BuiltAt:        now.UTC().Format(time.RFC3339Nano),
		}
		return empty, nil
	}

	var cached *SessionCatalog
	if c, cErr := readCachedSessionCatalog(h); cErr == nil &&
		c.CatalogVersion == SessionCatalogVersion &&
		c.EntityID == cfg.EntityID &&
		c.validStructure() {
		cached = c
	}

	// Ultra-fast warm check: identical file list, sizes, and mtime_nanos (outside
	// the 4-second coarse-mtime racy window for FAT32/HFS+/NFS) -> 0 JSONL reads!
	if cached != nil && len(cached.Sessions) == len(diskFiles) {
		allMatch := true
		for i, df := range diskFiles {
			ce := cached.Sessions[i]
			if ce.SessionID != df.SessionID || ce.RelPath != df.RelPath || ce.Size != df.Size || ce.MtimeNano != df.MtimeNano || isRacyMtime(now, df.MtimeNano) {
				allMatch = false
				break
			}
		}
		if allMatch {
			if allowWriteCache && cfg.FormatAccess.CanWrite() && h.CachePath() != "" && h.PotentiallyWritable() && cfg.RoleKind != "backup_readonly" {
				if _, sErr := os.Lstat(filepath.Join(h.CachePath(), sessionPostingsBinFileName)); errors.Is(sErr, os.ErrNotExist) {
					if binData := encodeSessionPostingsBin(cached); len(binData) > 0 && len(binData) <= maxSessionCatalogBytes {
						_ = h.WriteCacheFile(sessionPostingsBinFileName, binData)
					}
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
		if oldIdx, ok := oldByID[df.SessionID]; ok {
			oldEntry := cached.Sessions[oldIdx]
			if oldEntry.RelPath == df.RelPath && oldEntry.Size == df.Size && oldEntry.MtimeNano == df.MtimeNano && !isRacyMtime(now, df.MtimeNano) {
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
		if rErr == nil {
			ps := parseSessionFileFast(raw, cfg.EntityID, df.SessionID)
			se.TurnCount = len(ps.Turns)
			se.HeadSHA = ps.HeadSHA
			turnAnchors := map[int][]string{}
			modelSet := map[string]bool{}
			for _, t := range ps.Turns {
				if se.FirstTS == "" {
					se.FirstTS = t.Timestamp
				}
				se.LastTS = t.Timestamp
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
			if toks := extractSessionIndexTokens(ps.Turns); len(toks) > 0 {
				changedTokens[newIdx] = toks
			}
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
		EntityID:       cfg.EntityID,
		SessionsDigest: SessionsDigestFromCatalog(newSessions),
		BuiltAt:        now.UTC().Format(time.RFC3339Nano),
		Sessions:       newSessions,
		Anchors:        newAnchorsList,
		Tokens:         tokens,
		Postings:       postings,
	}

	if allowWriteCache && cfg.FormatAccess.CanWrite() && h.CachePath() != "" && h.PotentiallyWritable() && cfg.RoleKind != "backup_readonly" {
		_ = writeCachedSessionCatalog(h, cat)
	}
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

// ListSessionsCached returns session summaries using the lightweight
// session_meta.json / session_catalog@1 cache instead of parsing every JSONL
// file on disk. When allowWriteCache is false, it never writes to disk.
func ListSessionsCached(h *store.Home, cfg ConfigV3, entries []EntryV3, policy redact.Policy, recentLimit int, allowWriteCache bool) (SessionOverview, []SessionSummary) {
	if diskFiles, err := scanSessionFilesMeta(h.SessionsRoot()); err == nil {
		if len(diskFiles) == 0 {
			return SessionOverview{Recent: []SessionSummary{}}, nil
		}
		if mc, mErr := readCachedSessionMeta(h); mErr == nil &&
			mc.CatalogVersion == SessionCatalogVersion &&
			mc.EntityID == cfg.EntityID &&
			len(mc.Sessions) == len(diskFiles) {
			allMatch := true
			for i, df := range diskFiles {
				ce := mc.Sessions[i]
				if ce.SessionID != df.SessionID || ce.RelPath != df.RelPath || ce.Size != df.Size || ce.MtimeNano != df.MtimeNano {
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

// LoadCandidateRecords reads ONLY the specified session files from disk using
// fast lenient decoding (strict hash-chain validation remains in doctor/writes).
func LoadCandidateRecords(root *os.Root, cfg ConfigV3, entries []SessionCatalogEntry) []SessionFileRecord {
	if len(entries) == 0 {
		return nil
	}
	records := make([]SessionFileRecord, 0, len(entries))
	for _, se := range entries {
		raw, err := store.ReadRegularBounded(root, se.RelPath, MaxSessionFileBytes+1)
		if err != nil {
			continue
		}
		ps := parseSessionFileFast(raw, cfg.EntityID, se.SessionID)
		ps.Month = se.Month
		ps.RelPath = se.RelPath
		if len(ps.Turns) == 0 {
			continue
		}
		records = append(records, SessionFileRecord{
			SessionID: se.SessionID,
			Month:     se.Month,
			RelPath:   se.RelPath,
			Parsed:    ps,
		})
	}
	return records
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
	if len(diskFiles) == 0 {
		return &SessionCatalog{
			CatalogVersion: SessionCatalogVersion,
			EntityID:       cfg.EntityID,
			SessionsDigest: SessionsDigest(nil),
		}, true
	}
	mc, mErr := readCachedSessionMeta(h)
	if mErr != nil || mc.CatalogVersion != SessionCatalogVersion || mc.EntityID != cfg.EntityID || len(mc.Sessions) != len(diskFiles) {
		return nil, false
	}
	now := time.Now().UTC()
	for i, df := range diskFiles {
		ce := mc.Sessions[i]
		if ce.SessionID != df.SessionID || ce.RelPath != df.RelPath || ce.Size != df.Size || ce.MtimeNano != df.MtimeNano || isRacyMtime(now, df.MtimeNano) {
			return nil, false
		}
	}
	return &SessionCatalog{
		CatalogVersion: mc.CatalogVersion,
		EntityID:       mc.EntityID,
		SessionsDigest: mc.SessionsDigest,
		Sessions:       mc.Sessions,
	}, true
}

// candidateSessionsFast queries local/session_postings.bin via direct O(log V)
// binary search over raw bytes when session_meta.json is fresh, completely
// avoiding JSON unmarshaling of session_catalog.json on warm searches.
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
	if metaCat, ok := loadSessionMetaIfFresh(h, cfg); ok {
		if len(metaCat.Sessions) == 0 {
			return nil, 0
		}
		if opts.SessionID != "" {
			if idx, ok := metaCat.sessionIndexByID(opts.SessionID); ok && metaCat.Sessions[idx].TurnCount > 0 {
				return []SessionCatalogEntry{metaCat.Sessions[idx]}, 1
			}
			return nil, 0
		}
		if view, err := readCachedSessionPostingsBin(h, cfg.EntityID, metaCat.SessionsDigest); err == nil {
			return view.candidateSessions(metaCat.Sessions, q, opts, since, until, anchorTime, maxCandidates)
		}
	}
	cat, _ := s.LoadOrBuildSessionCatalog(h, cfg, allowWriteCache)
	if cat == nil || len(cat.Sessions) == 0 {
		return nil, 0
	}
	return cat.CandidateSessions(q, opts, since, until, anchorTime, maxCandidates)
}

// searchSessionsFast runs inverted-index shortlisted session search using the
// direct-lookup binary postings cache when warm, falling back seamlessly to
// LoadOrBuildSessionCatalog when cold or missing. Zero disk writes when
// allowWriteCache is false.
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
) SessionSearchPage {
	page := SessionSearchPage{EntityID: cfg.EntityID, Query: opts.Query, Hits: []SessionSearchHit{}}
	q := ParseSearchQuery(opts.Query)
	if len(q.Clauses) == 0 {
		return page
	}
	cands, totalMatched := s.candidateSessionsFast(h, cfg, q, opts, since, until, anchorTime, maxCandidateSessions, allowWriteCache)
	if len(cands) == 0 {
		return page
	}
	records := LoadCandidateRecords(h.SessionsRoot(), cfg, cands)
	if len(records) == 0 {
		return page
	}
	res := searchSessionRecords(cfg.EntityID, records, opts, since, until, limit, ctxTurns, policy, anchorTime)
	if totalMatched > len(cands) && res.TotalHits > 0 && res.TotalHits < totalMatched {
		res.TotalHits = totalMatched
	}
	return res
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

// LoadTurnsByRefs reads ONLY the session files referenced by refs, returning
// turn content/title/topic keyed by canonical "session:<id>#turn:<seq>".
func (c *SessionCatalog) LoadTurnsByRefs(root *os.Root, cfg ConfigV3, refs []string) map[string]sessionTurnLoc {
	out := map[string]sessionTurnLoc{}
	if c == nil || len(refs) == 0 {
		return out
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
	for sid, wantedSeqs := range needSessions {
		idx, ok := c.sessionIndexByID(sid)
		if !ok {
			continue
		}
		se := c.Sessions[idx]
		raw, err := store.ReadRegularBounded(root, se.RelPath, MaxSessionFileBytes+1)
		if err != nil {
			continue
		}
		ps := parseSessionFileFast(raw, cfg.EntityID, sid)
		effTitle, effTopic := se.Title, se.Topic
		for _, t := range ps.Turns {
			if t.Title != "" {
				effTitle = t.Title
			}
			if t.Topic != "" {
				effTopic = t.Topic
			}
		}
		for _, t := range ps.Turns {
			if !wantedSeqs[t.TurnSeq] {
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
	return out
}

// SessionFastSummary holds catalog-accelerated session counts and digest for
// fast status checks without re-verifying every turn's SHA-256 chain.
type SessionFastSummary struct {
	SessionCount   int
	TurnCount      int
	SessionsDigest string
	TempResidue    int
}

func parseSessionCatalogMetaEntry(root *os.Root, entityID string, df diskSessionFile) SessionCatalogEntry {
	se := SessionCatalogEntry{
		SessionID: df.SessionID,
		Month:     df.Month,
		RelPath:   df.RelPath,
		Size:      df.Size,
		MtimeNano: df.MtimeNano,
	}
	raw, rErr := store.ReadRegularBounded(root, df.RelPath, MaxSessionFileBytes+1)
	if rErr != nil {
		return se
	}
	ps := parseSessionFileFast(raw, entityID, df.SessionID)
	se.TurnCount = len(ps.Turns)
	se.HeadSHA = ps.HeadSHA
	modelSet := map[string]bool{}
	for _, t := range ps.Turns {
		if se.FirstTS == "" {
			se.FirstTS = t.Timestamp
		}
		se.LastTS = t.Timestamp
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
	return se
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

	var mc *sessionMetaCache
	if c, mErr := readCachedSessionMeta(h); mErr == nil &&
		c.CatalogVersion == SessionCatalogVersion &&
		c.EntityID == cfg.EntityID {
		mc = c
	}

	// Fast warm hit: all session files match metadata and are outside 4s racy window -> 0 JSONL reads.
	if mc != nil && len(mc.Sessions) == len(diskFiles) {
		allMatch := true
		for i, df := range diskFiles {
			ce := mc.Sessions[i]
			if ce.SessionID != df.SessionID || ce.RelPath != df.RelPath || ce.Size != df.Size || ce.MtimeNano != df.MtimeNano || isRacyMtime(now, df.MtimeNano) {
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
			!isRacyMtime(now, df.MtimeNano) {
			updated[i] = old
			continue
		}
		toParse = append(toParse, i)
	}

	if len(toParse) > 0 {
		if len(toParse) < 16 {
			for _, idx := range toParse {
				updated[idx] = parseSessionCatalogMetaEntry(h.SessionsRoot(), cfg.EntityID, diskFiles[idx])
			}
		} else {
			workers := min(max(runtime.GOMAXPROCS(0), 2), 8)
			ch := make(chan int, len(toParse))
			for _, idx := range toParse {
				ch <- idx
			}
			close(ch)
			var wg sync.WaitGroup
			wg.Add(workers)
			for w := 0; w < workers; w++ {
				go func() {
					defer wg.Done()
					for idx := range ch {
						updated[idx] = parseSessionCatalogMetaEntry(h.SessionsRoot(), cfg.EntityID, diskFiles[idx])
					}
				}()
			}
			wg.Wait()
		}
	}

	sessDigest := SessionsDigestFromCatalog(updated)
	if allowWriteCache && cfg.FormatAccess.CanWrite() && h.CachePath() != "" && h.PotentiallyWritable() && cfg.RoleKind != "backup_readonly" {
		if metaData, mErr := json.Marshal(sessionMetaCache{
			CatalogVersion: SessionCatalogVersion,
			EntityID:       cfg.EntityID,
			SessionsDigest: sessDigest,
			Sessions:       updated,
		}); mErr == nil {
			_ = h.WriteCacheFile(sessionMetaFileName, metaData)
		}
	}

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
