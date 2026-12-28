package bio

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/store"
)

// SpanLoc points to an exact span inside a canonical sessions/ JSONL line (P2.1).
// Part == -2 refers to the turn's Title field; Part == -1 refers to Turn.Content;
// Part >= 0 refers to Turn.ContentObj["content_parts"][Part].
type SpanLoc struct {
	File       string `json:"f"`
	Off        int64  `json:"o"` // JSONL line offset
	Len        int    `json:"l"`
	Turn       int    `json:"t"`
	Part       int    `json:"p"`
	Start, End int
	EstTok     int `json:"k,omitempty"` // P2-13: persisted token estimate for 6-tok threshold
}

// AnchorTF stores a normalized owner-plane anchor term and its term frequency.
type AnchorTF struct {
	Term string `json:"a"`
	TF   int    `json:"n"`
}

// SessionCard caches ONLY locators, counts, metadata, and top-32 anchors — NEVER prose (C7, P2.1).
// The distilled flag is computed at query time from entries/ evidence_refs, never cached.
type SessionCard struct {
	SID, Client, Project string
	FirstTS, LastTS      int64
	Turns, OwnerTurns    int
	PasteSpans           int
	Title, First, Last   *SpanLoc
	Owner                []SpanLoc  // all owner spans, turn order
	Anchors              []AnchorTF // top 32 by TF, then term

	// Non-serialized metadata for exact associative MergeCard across arbitrary line splits
	// (populated from BuildCard in memory or reconstructed from postings.bin on disk).
	anchorTF map[string]int  `json:"-"`
	spanTok  map[SpanLoc]int `json:"-"`
}

// IndexedTurn pairs a parsed canonical SessionTurn with its file locator and classified spans.
type IndexedTurn struct {
	File  string
	Off   int64
	Len   int
	Turn  SessionTurn
	Spans []Span
}

// errBadSpanDigest is returned when re-reading a cached SpanLoc fails canonical verification (C7).
var errBadSpanDigest = errors.New("bad-digest")

func compareSpanLoc(a, b SpanLoc) int {
	if a.Turn != b.Turn {
		if a.Turn < b.Turn {
			return -1
		}
		return 1
	}
	if a.Part != b.Part {
		if a.Part < b.Part {
			return -1
		}
		return 1
	}
	if a.Start != b.Start {
		if a.Start < b.Start {
			return -1
		}
		return 1
	}
	if a.End != b.End {
		if a.End < b.End {
			return -1
		}
		return 1
	}
	if a.File != b.File {
		return strings.Compare(a.File, b.File)
	}
	if a.Off < b.Off {
		return -1
	}
	if a.Off > b.Off {
		return 1
	}
	return 0
}

func cloneSpanLocPtr(p *SpanLoc) *SpanLoc {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

func turnSpanText(t *SessionTurn, sp Span) string {
	if t == nil {
		return ""
	}
	raw := ""
	if sp.Part == -2 {
		raw = t.Title
	} else if sp.Part < 0 {
		raw = t.Content
	} else if t.ContentObj != nil {
		if parts, ok := t.ContentObj["content_parts"].([]any); ok && sp.Part < len(parts) {
			_, raw, _ = partKindAndText(parts[sp.Part])
		}
	}
	if sp.Start < 0 || sp.End > len(raw) || sp.Start > sp.End {
		return ""
	}
	return raw[sp.Start:sp.End]
}

func topAnchorsFromMap(tf map[string]int, limit int) []AnchorTF {
	if len(tf) == 0 {
		return nil
	}
	out := make([]AnchorTF, 0, len(tf))
	for term, n := range tf {
		if n > 0 {
			out = append(out, AnchorTF{Term: term, TF: n})
		}
	}
	slices.SortFunc(out, func(a, b AnchorTF) int {
		if a.TF != b.TF {
			if a.TF > b.TF {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Term, b.Term)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func selectFirstLastOwner(owners []SpanLoc, spanTok map[SpanLoc]int) (first, last *SpanLoc) {
	if len(owners) == 0 {
		return nil, nil
	}
	for i := range owners {
		loc := owners[i]
		tok := loc.EstTok
		if tok == 0 && spanTok != nil {
			tok = spanTok[loc]
		}
		if tok == 0 && loc.End > loc.Start {
			// Fallback estimate from byte length if neither EstTok nor spanTok was hydrated.
			tok = max(1, (loc.End-loc.Start+3)/4)
		}
		if tok >= 6 {
			if first == nil {
				cp := loc
				first = &cp
			}
			cp := loc
			last = &cp
		}
	}
	if first != nil {
		return first, last
	}
	// No substantive (>= 6 tok) owner span: fall back to the longest owner span (P2.2).
	bestIdx := 0
	bestLen := owners[0].End - owners[0].Start
	for i := 1; i < len(owners); i++ {
		l := owners[i].End - owners[i].Start
		if l > bestLen {
			bestLen = l
			bestIdx = i
		}
	}
	cp := owners[bestIdx]
	return &cp, cloneSpanLocPtr(&cp)
}

func parseSessionTurnUnix(ts string) int64 {
	if ts == "" {
		return 0
	}
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t.UTC().Unix()
	}
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t.UTC().Unix()
	}
	return 0
}

// BuildCard deterministically builds a prose-free SessionCard from indexed turns (P2.1/P2.2).
func BuildCard(turns []IndexedTurn) SessionCard {
	return BuildCardWithRedact(turns, nil)
}

// BuildCardWithRedact builds a prose-free SessionCard, applying redactFn BEFORE tokenizing
// titles and owner spans so secret-shaped substrings never enter anchors (Lock 3 P1-2).
func BuildCardWithRedact(turns []IndexedTurn, redactFn func(string) string) SessionCard {
	card := SessionCard{}
	if len(turns) == 0 {
		return card
	}
	if redactFn == nil {
		redactFn = func(s string) string { return s }
	}
	ordered := slices.Clone(turns)
	slices.SortFunc(ordered, func(a, b IndexedTurn) int {
		if a.Turn.TurnSeq != b.Turn.TurnSeq {
			if a.Turn.TurnSeq < b.Turn.TurnSeq {
				return -1
			}
			return 1
		}
		if a.File != b.File {
			return strings.Compare(a.File, b.File)
		}
		if a.Off < b.Off {
			return -1
		}
		if a.Off > b.Off {
			return 1
		}
		return 0
	})

	tf := make(map[string]int)
	spanTok := make(map[SpanLoc]int)

	for _, it := range ordered {
		if it.Turn.Erased || it.Turn.Damaged {
			continue
		}
		if card.SID == "" {
			card.SID = it.Turn.SessionID
		}
		if card.Client == "" {
			card.Client = firstNonEmptyString(it.Turn.Client, it.Turn.Harness)
		}
		if card.Project == "" && strings.HasPrefix(it.Turn.Scope, "project:") {
			card.Project = strings.TrimPrefix(it.Turn.Scope, "project:")
		}
		ts := parseSessionTurnUnix(it.Turn.Timestamp)
		if ts > 0 {
			if card.FirstTS == 0 || ts < card.FirstTS {
				card.FirstTS = ts
			}
			if ts > card.LastTS {
				card.LastTS = ts
			}
		}
		card.Turns++

		spans := it.Spans
		if len(spans) == 0 {
			spans = ClassifyTurn(&it.Turn, nil)
		}
		hasOwner := false
		for _, sp := range spans {
			switch sp.Class {
			case SpanOwner:
				hasOwner = true
				txt := redactFn(turnSpanText(&it.Turn, sp))
				tokCount := EstimateTokens(txt)
				loc := SpanLoc{
					File:   it.File,
					Off:    it.Off,
					Len:    it.Len,
					Turn:   it.Turn.TurnSeq,
					Part:   sp.Part,
					Start:  sp.Start,
					End:    sp.End,
					EstTok: tokCount,
				}
				card.Owner = append(card.Owner, loc)
				spanTok[loc] = tokCount
				for _, tok := range TokenizeRecall(txt) {
					tf[tok]++
				}
			case SpanPaste, SpanTool:
				card.PasteSpans++
			}
		}
		if hasOwner {
			card.OwnerTurns++
		}
		if cleanTurnTitle := StripSessionPreviewPreambles(it.Turn.Title); strings.TrimSpace(cleanTurnTitle) != "" {
			if card.Title == nil {
				loc := SpanLoc{
					File:  it.File,
					Off:   it.Off,
					Len:   it.Len,
					Turn:  it.Turn.TurnSeq,
					Part:  -2,
					Start: 0,
					End:   len(it.Turn.Title),
				}
				card.Title = &loc
			}
			// P2-12: Unified with extractTurnPlanePostings — count title tokens on
			// owner plane iff this turn contains an owner span (redacted first per P1-2).
			if hasOwner {
				redTitle := redactFn(cleanTurnTitle)
				for _, tok := range TokenizeRecall(redTitle) {
					tf[tok]++
				}
			}
		}
	}

	slices.SortFunc(card.Owner, compareSpanLoc)
	card.First, card.Last = selectFirstLastOwner(card.Owner, spanTok)
	card.Anchors = topAnchorsFromMap(tf, 32)
	card.anchorTF = tf
	card.spanTok = spanTok
	return card
}

// MergeCard associatively merges a base SessionCard with a delta SessionCard (P2.1).
// Base + delta equals full rebuild at every line split (TestCardMergeEqualsRebuild).
func MergeCard(base, delta SessionCard) SessionCard {
	if base.SID == "" && base.Turns == 0 {
		out := delta
		out.Owner = slices.Clone(delta.Owner)
		out.Anchors = slices.Clone(delta.Anchors)
		out.Title = cloneSpanLocPtr(delta.Title)
		out.First = cloneSpanLocPtr(delta.First)
		out.Last = cloneSpanLocPtr(delta.Last)
		if delta.anchorTF != nil {
			out.anchorTF = make(map[string]int, len(delta.anchorTF))
			for k, v := range delta.anchorTF {
				out.anchorTF[k] = v
			}
		}
		if delta.spanTok != nil {
			out.spanTok = make(map[SpanLoc]int, len(delta.spanTok))
			for k, v := range delta.spanTok {
				out.spanTok[k] = v
			}
		}
		return out
	}
	if delta.SID == "" && delta.Turns == 0 {
		return MergeCard(SessionCard{}, base)
	}

	out := SessionCard{
		SID:        firstNonEmptyString(base.SID, delta.SID),
		Client:     firstNonEmptyString(base.Client, delta.Client),
		Project:    firstNonEmptyString(base.Project, delta.Project),
		FirstTS:    base.FirstTS,
		LastTS:     base.LastTS,
		Turns:      base.Turns + delta.Turns,
		OwnerTurns: base.OwnerTurns + delta.OwnerTurns,
		PasteSpans: base.PasteSpans + delta.PasteSpans,
	}
	if delta.FirstTS > 0 && (out.FirstTS == 0 || delta.FirstTS < out.FirstTS) {
		out.FirstTS = delta.FirstTS
	}
	if delta.LastTS > out.LastTS {
		out.LastTS = delta.LastTS
	}

	// Title: keep the earliest turn's client title deterministically.
	switch {
	case base.Title != nil && delta.Title != nil:
		if compareSpanLoc(*base.Title, *delta.Title) <= 0 {
			out.Title = cloneSpanLocPtr(base.Title)
		} else {
			out.Title = cloneSpanLocPtr(delta.Title)
		}
	case base.Title != nil:
		out.Title = cloneSpanLocPtr(base.Title)
	case delta.Title != nil:
		out.Title = cloneSpanLocPtr(delta.Title)
	}

	// Merge owner span locators in deterministic turn order.
	out.Owner = make([]SpanLoc, 0, len(base.Owner)+len(delta.Owner))
	out.Owner = append(out.Owner, base.Owner...)
	out.Owner = append(out.Owner, delta.Owner...)
	slices.SortFunc(out.Owner, compareSpanLoc)
	out.Owner = slices.Compact(out.Owner)

	// Merge span token estimates if available.
	if base.spanTok != nil || delta.spanTok != nil {
		out.spanTok = make(map[SpanLoc]int, len(out.Owner))
		for k, v := range base.spanTok {
			out.spanTok[k] = v
		}
		for k, v := range delta.spanTok {
			out.spanTok[k] = v
		}
	}
	out.First, out.Last = selectFirstLastOwner(out.Owner, out.spanTok)

	// Merge anchor term frequencies cleanly.
	tf := make(map[string]int, len(base.Anchors)+len(delta.Anchors))
	if base.anchorTF != nil {
		for k, v := range base.anchorTF {
			tf[k] += v
		}
	} else {
		for _, a := range base.Anchors {
			tf[a.Term] += a.TF
		}
	}
	if delta.anchorTF != nil {
		for k, v := range delta.anchorTF {
			tf[k] += v
		}
	} else {
		for _, a := range delta.Anchors {
			tf[a.Term] += a.TF
		}
	}
	out.anchorTF = tf
	out.Anchors = topAnchorsFromMap(tf, 32)
	return out
}

// ReadVerifiedSpan re-reads a cached SpanLoc directly from the canonical sessions/ JSONL
// file and verifies turn integrity before returning text (C7, P2.2).
// Returns errBadSpanDigest on any I/O, offset, digest, or erasure verification failure.
func ReadVerifiedSpan(h *store.Home, cfg ConfigV3, loc SpanLoc) (string, SessionTurn, error) {
	return ReadVerifiedSpanForSID(h, cfg, "", loc)
}

// ReadVerifiedSpanForSID extends ReadVerifiedSpan by asserting that the verified
// turn belongs to expectedSID when non-empty (Lock 3 P2-2).
func ReadVerifiedSpanForSID(h *store.Home, cfg ConfigV3, expectedSID string, loc SpanLoc) (string, SessionTurn, error) {
	if h == nil || loc.File == "" || loc.Off < 0 || loc.Len <= 0 || loc.Len > MaxSessionLineBytes {
		return "", SessionTurn{}, errBadSpanDigest
	}
	cleanRel := filepath.ToSlash(filepath.Clean(loc.File))
	if strings.HasPrefix(cleanRel, "/") || strings.HasPrefix(cleanRel, "..") || strings.Contains(cleanRel, "/../") {
		return "", SessionTurn{}, errBadSpanDigest
	}
	fullPath := filepath.Join(sessionsDirPath(h), filepath.FromSlash(cleanRel))
	st, err := os.Lstat(fullPath)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return "", SessionTurn{}, errBadSpanDigest
	}
	if loc.Off+int64(loc.Len) > st.Size() {
		return "", SessionTurn{}, errBadSpanDigest
	}
	f, err := os.Open(fullPath)
	if err != nil {
		return "", SessionTurn{}, errBadSpanDigest
	}
	defer f.Close()
	buf := make([]byte, loc.Len)
	if _, err := io.ReadFull(io.NewSectionReader(f, loc.Off, int64(loc.Len)), buf); err != nil {
		return "", SessionTurn{}, errBadSpanDigest
	}
	line := bytes.TrimRight(buf, "\r\n")
	if len(line) == 0 {
		return "", SessionTurn{}, errBadSpanDigest
	}
	vOpts, err := sessionVerifyOptsForConfigStrict(h, cfg)
	if err != nil {
		return "", SessionTurn{}, errBadSpanDigest
	}
	sid := firstNonEmptyString(expectedSID, sessionIDFromRelPath(cleanRel))
	turn, ok := verifySingleTurnLineForCard(line, cfg.EntityID, sid, loc.Turn, vOpts)
	if !ok || turn.Erased || turn.Damaged || turn.TurnSeq != loc.Turn {
		return "", SessionTurn{}, errBadSpanDigest
	}
	if expectedSID != "" && turn.SessionID != expectedSID {
		return "", SessionTurn{}, errBadSpanDigest
	}
	sp := Span{Part: loc.Part, Start: loc.Start, End: loc.End}
	txt := turnSpanText(&turn, sp)
	if loc.End > loc.Start && txt == "" {
		return "", SessionTurn{}, errBadSpanDigest
	}
	return txt, turn, nil
}

func sessionIDFromRelPath(rel string) string {
	base := filepath.Base(rel)
	return strings.TrimSuffix(base, ".jsonl")
}

// verifySingleTurnLineForCard validates one canonical session-turn@2 JSONL line
// via verifyOneSessionLineV2 (strict JCS, entity_id, turn_seq, turn_id, salted
// content commitment, chain_hash format, erasure status, and controller signature).
func verifySingleTurnLineForCard(line []byte, expectedEntityID, expectedSID string, expectedSeq int, vOpts VerifySessionV2Options) (SessionTurn, bool) {
	sid := expectedSID
	if sid == "" {
		var probe struct {
			Env struct {
				SessionID string `json:"session_id"`
				ConvID    string `json:"conversation_id"`
			} `json:"env"`
		}
		if err := json.Unmarshal(line, &probe); err == nil {
			sid = firstNonEmptyString(probe.Env.SessionID, probe.Env.ConvID)
		}
	}
	turn, _, err := verifyOneSessionLineV2(line, expectedEntityID, sid, expectedSeq, unanchoredChain, vOpts)
	if err != nil || turn.Erased || turn.Damaged {
		return SessionTurn{}, false
	}
	return turn, true
}

// clipRunesWithEllipsis clips s to at most maxRunes runes cleanly at a UTF-8 boundary.
func clipRunesWithEllipsis(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", " "), "\n", " "))
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxRunes-1 {
			b.WriteRune('…')
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// formatCardAge formats a compact ASCII age string relative to now.
func formatCardAge(lastTS int64, now time.Time) string {
	if lastTS <= 0 || now.IsZero() {
		return "0d"
	}
	sec := now.UTC().Unix() - lastTS
	if sec < 3600 {
		return fmt.Sprintf("%dm", max(0, sec/60))
	}
	if sec < 86400 {
		return fmt.Sprintf("%dh", sec/3600)
	}
	return fmt.Sprintf("%dd", sec/86400)
}

// RenderSessionCardLevel renders a SessionCard at level L0, L1, or L2 by re-reading
// and digest-verifying every prose span from canonical sessions/ JSONL (C7, P2.2).
// Returns errBadSpanDigest if any required canonical line fails verification.
func RenderSessionCardLevel(
	h *store.Home,
	cfg ConfigV3,
	card SessionCard,
	level int,
	distilled bool,
	matchLocs []SpanLoc,
	now time.Time,
	idfByTerm map[string]float64,
	redactFn func(string) string,
) (string, error) {
	if redactFn == nil {
		redactFn = func(s string) string { return s }
	}
	client := card.Client
	if client == "" {
		client = "cli"
	}
	flag := "undistilled"
	if distilled {
		flag = "distilled"
	}
	l0 := fmt.Sprintf("session:%s [%s %s %dt %s]", card.SID, formatCardAge(card.LastTS, now), client, card.Turns, flag)
	if level <= 0 {
		return l0, nil
	}

	// L1: L0 + title + first & last substantive owner utterance + top 6 anchors by min(tf,3)*idf.
	var titleText string
	titleFromFirst := false
	if card.Title != nil {
		txt, _, err := ReadVerifiedSpanForSID(h, cfg, card.SID, *card.Title)
		if err != nil {
			return "", errBadSpanDigest
		}
		titleText = clipRunesWithEllipsis(redactFn(StripSessionPreviewPreambles(txt)), 60)
	}
	var firstText, lastText string
	if card.First != nil {
		txt, _, err := ReadVerifiedSpanForSID(h, cfg, card.SID, *card.First)
		if err != nil {
			return "", errBadSpanDigest
		}
		firstText = clipRunesWithEllipsis(redactFn(StripSessionPreviewPreambles(txt)), 120)
	}
	if titleText == "" && firstText != "" {
		titleText = clipRunesWithEllipsis(firstText, 60)
		titleFromFirst = true
	}
	if card.Last != nil && (card.First == nil || compareSpanLoc(*card.Last, *card.First) != 0) {
		txt, _, err := ReadVerifiedSpanForSID(h, cfg, card.SID, *card.Last)
		if err != nil {
			return "", errBadSpanDigest
		}
		lastText = clipRunesWithEllipsis(redactFn(StripSessionPreviewPreambles(txt)), 120)
	}

	// Top 6 anchors by min(tf, 3) * idf.
	type scoredAnchor struct {
		term  string
		score float64
	}
	var sa []scoredAnchor
	for _, a := range card.Anchors {
		idf := 1.0
		if idfByTerm != nil {
			if v, ok := idfByTerm[a.Term]; ok && v > 0 {
				idf = v
			}
		}
		sa = append(sa, scoredAnchor{term: a.Term, score: float64(min(a.TF, 3)) * idf})
	}
	slices.SortFunc(sa, func(a, b scoredAnchor) int {
		qa, qb := quantizeScore(a.score), quantizeScore(b.score)
		if qa != qb {
			if qa > qb {
				return -1
			}
			return 1
		}
		return strings.Compare(a.term, b.term)
	})
	var topA []string
	for i := 0; i < len(sa) && i < 6; i++ {
		topA = append(topA, redactFn(sa[i].term))
	}

	var b strings.Builder
	b.WriteString(l0)
	if titleText != "" {
		b.WriteString(" ")
		b.WriteString(titleText)
	}
	if firstText != "" && !titleFromFirst {
		b.WriteString(" | ")
		b.WriteString(firstText)
	}
	if lastText != "" {
		b.WriteString(" ... ")
		b.WriteString(lastText)
	}
	if len(topA) > 0 {
		b.WriteString(" [")
		b.WriteString(strings.Join(topA, " "))
		b.WriteByte(']')
	}
	if level <= 1 {
		return b.String(), nil
	}

	// L2: L1 + up to 3 best-matching owner spans (60 tok each), in turn order.
	locs := slices.Clone(matchLocs)
	if len(locs) == 0 && len(card.Owner) > 0 {
		for i := 0; i < len(card.Owner) && i < 3; i++ {
			locs = append(locs, card.Owner[i])
		}
	}
	if len(locs) > 3 {
		locs = locs[:3]
	}
	slices.SortFunc(locs, compareSpanLoc)
	for _, loc := range locs {
		txt, _, err := ReadVerifiedSpanForSID(h, cfg, card.SID, loc)
		if err != nil {
			return "", errBadSpanDigest
		}
		clean := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(redactFn(StripSessionPreviewPreambles(txt)), "\r\n", " "), "\n", " "))
		if EstimateTokens(clean) > 60 {
			clean, _, _ = ClipToBudget(clean, Budget{Tokens: 60}, formatSessionTurnRef(card.SID, loc.Turn))
		}
		if clean != "" {
			fmt.Fprintf(&b, "\n#%d: %s", loc.Turn, clean)
		}
	}
	return b.String(), nil
}

func quantizeScore(x float64) int64 {
	if x >= 0 {
		return int64(x*1e6 + 0.5)
	}
	return int64(x*1e6 - 0.5)
}
