package bio

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// NearWindowDuration bounds the uncommitted near-field working-memory horizon (72h).
	NearWindowDuration = 72 * time.Hour

	// NearDetourWindowDuration bounds the repeated-detour unrecorded-topic detector (14d).
	NearDetourWindowDuration = 14 * 24 * time.Hour

	// MaxNearSectionTokens caps the ◉ Near portrait block (watermarks + <= 3 active sessions).
	MaxNearSectionTokens = 130

	// MaxNearCrossTokens caps near-cross half-overlap collision lines inside Portrait v2.
	MaxNearCrossTokens = 90
)

// NearWatermark reports the three-state freshness status of one capture adapter stream.
// State is one of: "synced" (caught up, omitted from output), "lag" (source ahead of cursor),
// or "unseen" (no visible local source files or adapter dependency degraded).
type NearWatermark struct {
	Stream     string `json:"stream"`
	State      string `json:"state"`
	LagMinutes int    `json:"lag_minutes,omitempty"`
}

// NearSessionCandidate summarizes one recent or undistilled near-field session.
type NearSessionCandidate struct {
	SessionID      string             `json:"session_id"`
	Client         string             `json:"client,omitempty"`
	Scope          string             `json:"scope,omitempty"`
	Title          string             `json:"title,omitempty"`
	HumanTurns     int                `json:"human_turns"`
	LastTurnAt     time.Time          `json:"last_turn_at"`
	LastHumanQuote string             `json:"last_human_quote,omitempty"`
	Anchors        map[string]float64 `json:"anchors,omitempty"`
	Uncommitted    bool               `json:"uncommitted,omitempty"`
	Distilled      bool               `json:"distilled,omitempty"`
}

// PeerSlotHint carries one read-only state-only peer slot summary for cross-ledger collision checks.
type PeerSlotHint struct {
	PeerAlias string   `json:"peer_alias"`
	SlotKey   string   `json:"slot_key"`
	Value     string   `json:"value"`
	EntryID   string   `json:"entry_id"`
	Anchors   []string `json:"anchors,omitempty"`
}

// NearFieldSnapshot bundles read-time merged near-field sessions, stream watermarks,
// anti-nag presentation counts, and optional peer slot hints without mutating disk state.
type NearFieldSnapshot struct {
	Watermarks               []NearWatermark        `json:"watermarks,omitempty"`
	Sessions                 []NearSessionCandidate `json:"sessions,omitempty"`
	AllMergedSessions        []NearSessionCandidate `json:"-"`
	DetourSessions           []NearSessionCandidate `json:"detour_sessions,omitempty"`
	PresentedNearCrossCounts map[string]int         `json:"presented_near_cross_counts,omitempty"`
	PeerSlots                []PeerSlotHint         `json:"peer_slots,omitempty"`
	DisableNearCross         bool                   `json:"disable_near_cross,omitempty"`
	Fingerprint              string                 `json:"fingerprint,omitempty"`
}

// NearFieldFingerprint returns a deterministic cache-key digest for snap so
// local/portrait.cache can safely cache near-field portraits and invalidate
// immediately on any watermark, tail session, peer slot, or toggle change.
func NearFieldFingerprint(snap NearFieldSnapshot) string {
	if snap.Fingerprint != "" && len(snap.PeerSlots) == 0 && !snap.DisableNearCross {
		return snap.Fingerprint
	}
	if snap.Fingerprint == "" && len(snap.Watermarks) == 0 && len(snap.Sessions) == 0 && len(snap.PeerSlots) == 0 && !snap.DisableNearCross {
		return ""
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "fp:%s|dis:%t\n", snap.Fingerprint, snap.DisableNearCross)
	for _, wm := range snap.Watermarks {
		_, _ = fmt.Fprintf(h, "wm:%s:%s:%d\n", wm.Stream, wm.State, wm.LagMinutes)
	}
	for _, s := range snap.Sessions {
		_, _ = fmt.Fprintf(h, "s:%s:%s:%s:%d:%d:%q:%q\n",
			s.SessionID, s.Client, s.Scope, s.HumanTurns, s.LastTurnAt.UnixNano(), s.Title, s.LastHumanQuote)
		if len(s.Anchors) > 0 {
			keys := make([]string, 0, len(s.Anchors))
			for k := range s.Anchors {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				_, _ = fmt.Fprintf(h, "a:%s:%.2f\n", k, s.Anchors[k])
			}
		}
	}
	for _, ps := range snap.PeerSlots {
		_, _ = fmt.Fprintf(h, "ps:%s:%s:%s:%s\n", ps.PeerAlias, ps.SlotKey, ps.Value, ps.EntryID)
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

// NearCrossCandidate represents one zero-LLM half-overlap collision clue (`4c(1-c)`).
type NearCrossCandidate struct {
	ID             string   `json:"id"`
	TargetRef      string   `json:"target_ref"`
	Kind           string   `json:"kind"` // constraint-absent | open-meets-new | peer-divergence | repeated-detour
	Score          float64  `json:"score"`
	Overlap        float64  `json:"overlap"`
	SharedAnchors  []string `json:"shared_anchors,omitempty"`
	MissingAnchors []string `json:"missing_anchors,omitempty"`
	NearSessionID  string   `json:"near_session_id,omitempty"`
	Text           string   `json:"text"`
	Provenance     string   `json:"provenance"`
	Trusted        bool     `json:"trusted"`
}

var (
	nearCrossHandlePattern   = regexp.MustCompile(`\[X-nc-([0-9a-f]{6})\]`)
	xmlTagBlockRe            = regexp.MustCompile(`(?s)<(ADDITIONAL_METADATA|USER_SETTINGS_CHANGE|SYSTEM_MESSAGE|CONTEXT_SUMMARY|identity|guidelines|user_rules)>.*?</(ADDITIONAL_METADATA|USER_SETTINGS_CHANGE|SYSTEM_MESSAGE|CONTEXT_SUMMARY|identity|guidelines|user_rules)>`)
	userReqExtractRe         = regexp.MustCompile(`(?is)<USER_REQUEST>(.*?)</USER_REQUEST>`)
	userReqOpenCloseRe       = regexp.MustCompile(`(?i)</?USER_REQUEST>`)
	standaloneClosingFenceRe = regexp.MustCompile(`(?:\r?\n)[ \t]*(?:>>>|\\u003e\\u003e\\u003e)[ \t]*(?:\r?\n|$)`)
	clientHeaderBracketRe    = regexp.MustCompile(`^\[([A-Za-z][A-Za-z0-9_-]{1,19}:\s|Your SOUL\.md\b|Notice\b|System\b|[Aa]gent[ \t]+[Mm]ail\b)`)
)

// IsOpsScope reports whether a scope string denotes operational/engineering dispatch turns.
func IsOpsScope(scope string) bool {
	s := strings.ToLower(strings.TrimSpace(scope))
	return s == "ops" || strings.HasPrefix(s, "ops:") || strings.HasPrefix(s, "ops-")
}

// CleanHumanUtterance extracts genuine human-authored text from a user turn,
// stripping harness context preambles and rejecting automated background prompts.
func CleanHumanUtterance(raw string) (string, bool) {
	if strings.TrimSpace(raw) == "" {
		return "", false
	}
	s := raw
	if matches := userReqExtractRe.FindAllStringSubmatch(s, -1); len(matches) > 0 {
		s = matches[len(matches)-1][1]
	}
	if strings.Contains(asciiLower(s), "<system_message>") {
		s = stripSystemMessageBlocks(s)
	}
	s = xmlTagBlockRe.ReplaceAllString(s, " ")
	s = userReqOpenCloseRe.ReplaceAllString(s, " ")
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}

	// Strip prepended saved-chat-history or persona-reload blocks up to the FIRST standalone
	// closing fence line ("\n>>>" or "\n\u003e\u003e\u003e"), preserving any ">>>" inside user text.
	if strings.HasPrefix(s, "The saved chat history below provides context") ||
		strings.HasPrefix(s, "[Your SOUL.md was updated;") {
		if stripped, ok := stripPastFirstStandaloneClosingFence(s); ok {
			s = stripped
		}
	}

	// Iteratively strip leading bracketed client system header blocks ONLY when matching
	// the explicit system header whitelist (preserving user "[TODO] ..." and Markdown "[link](...)").
	for strings.HasPrefix(s, "[") {
		if !clientHeaderBracketRe.MatchString(s) {
			break
		}
		endBracket := findMatchingBracket(s, 4000)
		if endBracket <= 0 {
			break
		}
		rest := strings.TrimSpace(s[endBracket+1:])
		if rest == "" {
			return "", false
		}
		if strings.HasPrefix(rest, "<<<") || strings.HasPrefix(rest, `\u003c\u003c\u003c`) {
			if stripped, ok := stripPastFirstStandaloneClosingFence(rest); ok {
				rest = stripped
			}
			if rest == "" {
				return "", false
			}
		}
		s = rest
	}

	low := strings.ToLower(s)
	automatedPrefixes := []string{
		"generate a title and a git branch name",
		"you are working inside ",
		"you are a dispatched worker",
		"tidy-up: tidy your memory",
		"the following is a <system_message>",
		"──── from:",
		"no_reply",
	}
	for _, pref := range automatedPrefixes {
		if strings.HasPrefix(low, pref) {
			return "", false
		}
	}
	if strings.Contains(low, "return json only with fields 'title' and 'branch'") {
		return "", false
	}

	collapsed := collapseWhitespace(s)
	if collapsed == "" {
		return "", false
	}
	return collapsed, true
}

func stripPastFirstStandaloneClosingFence(s string) (string, bool) {
	loc := standaloneClosingFenceRe.FindStringIndex(s)
	if loc == nil {
		return s, false
	}
	return strings.TrimSpace(s[loc[1]:]), true
}

func findMatchingBracket(s string, maxScan int) int {
	limit := min(len(s), maxScan)
	depth := 0
	for i := 0; i < limit; i++ {
		switch s[i] {
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func isGenericAnchorForNearCross(a string) bool {
	if a == "" {
		return true
	}
	if strings.HasPrefix(a, "topic:") {
		tp := strings.TrimPrefix(a, "topic:")
		switch tp {
		case "self", "unsorted", "observations", "general", "ops", "notes", "architecture":
			return true
		}
	}
	return false
}

// ScanCommittedNearSessions inspects recent session files (<= 14d, bounded to top 32 by mtime)
// strictly read-only to gather 72h unlinked sessions (`entries=0`), 14d detour candidates,
// and anti-nag presentation counts from harvested transcripts.
func ScanCommittedNearSessions(
	h *store.Home,
	cfg ConfigV3,
	entries []EntryV4,
	policy redact.Policy,
	now time.Time,
	excludeSessionID string,
) (near72h []NearSessionCandidate, detour14d []NearSessionCandidate, presentedCounts map[string]int, fpDigest string) {
	return scanCommittedNearSessionsInternal(h, cfg, entries, policy, now, excludeSessionID, true)
}

// ScanCommittedNearSessionsV14 scans committed sessions for v1.4 windowless Near
// salience without pre-ranking ops/non-ops quotas on nearAll (Lock 3 P1-1): quotas
// gate ONLY detour14d while MergeAndRankNearSessions caps ops at 1 displayed row
// and preserves exact counts in NEAR +N more.
func ScanCommittedNearSessionsV14(
	h *store.Home,
	cfg ConfigV3,
	entries []EntryV4,
	policy redact.Policy,
	now time.Time,
	excludeSessionID string,
) (nearAll []NearSessionCandidate, detour14d []NearSessionCandidate, presentedCounts map[string]int, fpDigest string) {
	return scanCommittedNearSessionsInternal(h, cfg, entries, policy, now, excludeSessionID, false)
}

func scanCommittedNearSessionsInternal(
	h *store.Home,
	cfg ConfigV3,
	entries []EntryV4,
	policy redact.Policy,
	now time.Time,
	excludeSessionID string,
	capOpsInNear bool,
) (near72h []NearSessionCandidate, detour14d []NearSessionCandidate, presentedCounts map[string]int, fpDigest string) {
	presentedCounts = map[string]int{}
	if h == nil || h.SessionsRoot() == nil {
		return nil, nil, presentedCounts, ""
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	linkedSessions := map[string]bool{}
	for _, e := range entries {
		if e.Erased {
			continue
		}
		for _, ref := range e.EvidenceRefs {
			if sr, ok := ParseSessionRef(ref); ok && sr.SessionID != "" {
				linkedSessions[sr.SessionID] = true
			}
		}
	}

	sroot := h.SessionsRoot()
	diskFiles, err := scanSessionFilesMeta(sroot)
	if err != nil || len(diskFiles) == 0 {
		return nil, nil, presentedCounts, ""
	}

	cutoff14d := now.Add(-NearDetourWindowDuration)

	recentFiles := slices.Clone(diskFiles)
	slices.SortFunc(recentFiles, func(a, b diskSessionFile) int {
		if a.Month != b.Month {
			return strings.Compare(b.Month, a.Month)
		}
		if a.MtimeNano != b.MtimeNano {
			if a.MtimeNano > b.MtimeNano {
				return -1
			}
			return 1
		}
		return strings.Compare(a.SessionID, b.SessionID)
	})

	const (
		maxNonOpsNearQuota = 32
		maxOpsNearQuota    = 8
		maxNearRawScan     = 128
	)

	fpHasher := sha256.New()
	nonOpsKept := 0
	opsKept := 0
	nearOpsKept := 0
	rawScanned := 0
	for _, df := range recentFiles {
		if rawScanned >= maxNearRawScan {
			break
		}
		rawScanned++
		_, _ = fmt.Fprintf(fpHasher, "%s:%d:%d\n", df.SessionID, df.Size, df.MtimeNano)
		raw, rErr := store.ReadRegularBounded(sroot, df.RelPath, MaxSessionFileBytes)
		if rErr != nil || len(raw) == 0 {
			continue
		}
		parsed, _, pErr := ParseSessionFileTolerant(raw, cfg.EntityID, df.SessionID, VerifySessionV2Options{})
		if pErr != nil || len(parsed.Turns) == 0 {
			continue
		}

		cand, ok := summarizeSessionForNear(parsed.Turns, df.SessionID, time.Unix(0, df.MtimeNano).UTC(), policy, presentedCounts)
		if !ok || cand.HumanTurns == 0 {
			continue
		}
		cand.Distilled = linkedSessions[df.SessionID]

		// Lock 3 P1-1: For v1.4 Portrait (capOpsInNear == false), append ALL non-excluded
		// sessions BEFORE detour quotas so pre-ranking ops/non-ops caps never hide
		// older undistilled sessions or undercount NEAR +N more. Legacy ScanCommittedNearSessions
		// keeps ops <= 8 for v1.3 compatibility (TestA5ScanCommittedMonthOrderAndOpsQuota).
		if df.SessionID != excludeSessionID {
			if !capOpsInNear || !IsOpsScope(cand.Scope) || nearOpsKept < maxOpsNearQuota {
				if IsOpsScope(cand.Scope) {
					nearOpsKept++
				}
				near72h = append(near72h, cand)
			}
		}

		if !cand.LastTurnAt.Before(cutoff14d) {
			if IsOpsScope(cand.Scope) {
				if opsKept >= maxOpsNearQuota {
					continue
				}
				opsKept++
			} else {
				if nonOpsKept >= maxNonOpsNearQuota {
					continue
				}
				nonOpsKept++
			}
			detour14d = append(detour14d, cand)
		}
	}
	sum := fpHasher.Sum(nil)
	return near72h, detour14d, presentedCounts, hex.EncodeToString(sum[:8])
}

func summarizeSessionForNear(
	turns []SessionTurn,
	sessionID string,
	fallbackTime time.Time,
	policy redact.Policy,
	presentedCounts map[string]int,
) (NearSessionCandidate, bool) {
	assistantSeenAnchors := map[string]bool{}
	humanAnchors := map[string]float64{}

	var (
		humanTurns int
		opsTurns   int
		lastAt     time.Time
		lastQuote  string
		title      string
		client     string
		pendingNC  []string
	)

	echo := NewEchoWindow()
	for _, t := range turns {
		if t.Erased {
			continue
		}
		spans := ClassifyTurn(&t, echo)
		echo.RecordTurn(&t, spans)
		if t.Voice == "dispatched" || t.ActorRole == "executor" || t.ActorRole == "guard" {
			continue
		}
		if title == "" && strings.TrimSpace(t.Title) != "" {
			tClean := strings.TrimSpace(t.Title)
			if tClean != "{" && !strings.HasPrefix(strings.ToLower(tClean), "initialize ") {
				title = tClean
			}
		}
		if client == "" && t.Client != "" {
			client = t.Client
		}
		ts := parseTurnTimeOrZero(t.Timestamp, t.RecordedAt)

		switch strings.ToLower(strings.TrimSpace(t.Role)) {
		case "assistant", "tool", "system":
			for _, m := range nearCrossHandlePattern.FindAllStringSubmatch(t.Content, -1) {
				if len(m) > 1 {
					pendingNC = append(pendingNC, "X-nc-"+m[1])
				}
			}
			if t.Role == "assistant" {
				for _, a := range ExtractTurnAnchors(t) {
					assistantSeenAnchors[a] = true
				}
			}
		case "user", "human", "owner":
			if DominantSpanClass(spans) != SpanOwner {
				continue
			}
			ownerTxt := OwnerText(&t, spans)
			if ownerTxt == "" {
				continue
			}
			clean, ok := CleanHumanUtterance(ownerTxt)
			if !ok {
				continue
			}
			humanTurns++
			if IsOpsScope(t.Scope) {
				opsTurns++
			}
			if !ts.IsZero() && ts.After(lastAt) {
				lastAt = ts
			}
			lastQuote = clean

			// Extract turn anchors with wider bilingual concept window (up to 24 terms across 2 KiB)
			// plus retain raw cleaned text in Title/LastHumanQuote for ledger-dictionary matching.
			cleanTurn := t
			cleanTurn.Content = clean
			for _, a := range ExtractTurnAnchors(cleanTurn) {
				w := 1.0
				if assistantSeenAnchors[a] {
					w = 0.5
				}
				if w > humanAnchors[a] {
					humanAnchors[a] = w
				}
			}
			for _, a := range ExtractConceptAnchors(LimitUTF8(clean, 2048), ConceptAnchorOptions{IncludeTitleTerms: true, IncludeBodyTerms: true, MaxTerms: 24}) {
				w := 1.0
				if assistantSeenAnchors[a] {
					w = 0.5
				}
				if w > humanAnchors[a] {
					humanAnchors[a] = w
				}
			}
			// Any pending near-cross handle emitted before this user turn that received no response counts toward anti-nag.
			for _, ncID := range pendingNC {
				presentedCounts[ncID]++
			}
			pendingNC = pendingNC[:0]
		}
	}

	if humanTurns == 0 {
		return NearSessionCandidate{}, false
	}
	if lastAt.IsZero() {
		lastAt = fallbackTime
	}
	if policy.ID() != "" {
		lastQuote = policy.Redact(lastQuote).Text
		title = policy.Redact(title).Text
	}
	scope := "self"
	if opsTurns*2 > humanTurns {
		scope = "ops"
	}
	return NearSessionCandidate{
		SessionID:      sessionID,
		Client:         client,
		Scope:          scope,
		Title:          title,
		HumanTurns:     humanTurns,
		LastTurnAt:     lastAt,
		LastHumanQuote: lastQuote,
		Anchors:        humanAnchors,
	}, true
}

func parseTurnTimeOrZero(primary, fallback string) time.Time {
	for _, raw := range []string{primary, fallback} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			return t.UTC()
		}
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// NearSalience computes windowless P0.5 Near working-memory salience:
//
//	age_days = max(0, (now - LastTS) / 86400s)
//	salience = log2(1 + owner_turns) * (1 + age_days)^(-0.5) * boost
//	boost    = 2.0 if undistilled (no live entry cites session:<sid>), else 1.0
func NearSalience(c NearSessionCandidate, now time.Time) float64 {
	if c.HumanTurns <= 0 {
		return 0
	}
	// Lock 3 P2: Treat zero LastTurnAt as maximally old rather than age=0.
	ageDays := 36500.0
	if !c.LastTurnAt.IsZero() {
		ageDays = 0.0
		if now.After(c.LastTurnAt) {
			ageDays = now.Sub(c.LastTurnAt).Hours() / 24.0
		}
	}
	boost := 2.0
	if c.Distilled {
		boost = 1.0
	}
	return math.Log2(1.0+float64(c.HumanTurns)) * math.Pow(1.0+ageDays, -0.5) * boost
}

// MergeAndRankNearSessions merges committed sessions with in-memory unharvested
// adapter deltas using windowless P0.5 salience (no 72h cutoff), preserving Row 0
// recency ONLY for undistilled non-ops sessions with owner_turns > 0, capping ops
// at 1 row, and returning up to 5 ranked sessions.
func MergeAndRankNearSessions(
	committed []NearSessionCandidate,
	liveDelta []NearSessionCandidate,
	excludeSessionID string,
	now time.Time,
) (rankedTop []NearSessionCandidate, allMerged []NearSessionCandidate) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	byID := map[string]NearSessionCandidate{}
	for _, c := range committed {
		if c.SessionID == "" || c.SessionID == excludeSessionID || c.HumanTurns <= 0 {
			continue
		}
		cp := c
		if cp.Anchors == nil {
			cp.Anchors = map[string]float64{}
		}
		byID[c.SessionID] = cp
	}
	for _, d := range liveDelta {
		if d.SessionID == "" || d.SessionID == excludeSessionID || d.HumanTurns <= 0 {
			continue
		}
		if cur, exists := byID[d.SessionID]; exists {
			cur.HumanTurns += d.HumanTurns
			cur.Uncommitted = true
			cur.Distilled = cur.Distilled || d.Distilled
			if d.LastTurnAt.After(cur.LastTurnAt) || cur.LastTurnAt.IsZero() {
				if !d.LastTurnAt.IsZero() {
					cur.LastTurnAt = d.LastTurnAt
				}
				if d.LastHumanQuote != "" {
					cur.LastHumanQuote = d.LastHumanQuote
				}
			}
			if cur.Title == "" && d.Title != "" {
				cur.Title = d.Title
			}
			if cur.Client == "" && d.Client != "" {
				cur.Client = d.Client
			}
			if cur.Anchors == nil {
				cur.Anchors = map[string]float64{}
			}
			for a, w := range d.Anchors {
				if w > cur.Anchors[a] {
					cur.Anchors[a] = w
				}
			}
			byID[d.SessionID] = cur
		} else {
			cp := d
			cp.Uncommitted = true
			if cp.Anchors == nil {
				cp.Anchors = map[string]float64{}
			}
			byID[d.SessionID] = cp
		}
	}

	type scoredNear struct {
		cand  NearSessionCandidate
		score int64
	}
	var scored []scoredNear
	for _, c := range byID {
		sc := NearSalience(c, now)
		scored = append(scored, scoredNear{cand: c, score: int64(math.Round(sc * 1e6))})
		allMerged = append(allMerged, c)
	}

	slices.SortFunc(scored, func(a, b scoredNear) int {
		if a.score != b.score {
			if a.score > b.score {
				return -1
			}
			return 1
		}
		if !a.cand.LastTurnAt.Equal(b.cand.LastTurnAt) {
			if a.cand.LastTurnAt.After(b.cand.LastTurnAt) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.cand.SessionID, b.cand.SessionID)
	})
	slices.SortFunc(allMerged, func(a, b NearSessionCandidate) int {
		if !a.LastTurnAt.Equal(b.LastTurnAt) {
			if a.LastTurnAt.After(b.LastTurnAt) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.SessionID, b.SessionID)
	})

	usedIDs := map[string]bool{}
	// Row 0 guarantee (Ruling 3B): reserve row 0 ONLY for the most recent
	// undistilled non-ops session with owner_turns > 0.
	for _, c := range allMerged {
		if !c.Distilled && !IsOpsScope(c.Scope) && c.HumanTurns > 0 {
			rankedTop = append(rankedTop, c)
			usedIDs[c.SessionID] = true
			break
		}
	}

	opsUsed := 0
	for _, s := range scored {
		if len(rankedTop) >= 5 {
			break
		}
		if usedIDs[s.cand.SessionID] {
			continue
		}
		if IsOpsScope(s.cand.Scope) {
			if opsUsed >= 1 {
				continue
			}
			opsUsed++
		}
		rankedTop = append(rankedTop, s.cand)
		usedIDs[s.cand.SessionID] = true
	}
	return rankedTop, allMerged
}

// FormatNearPortraitLines renders the ◉ Near block within MaxNearSectionTokens (<= 130 tokens).
func FormatNearPortraitLines(
	watermarks []NearWatermark,
	topSessions []NearSessionCandidate,
	red func(string) string,
	now time.Time,
	maxTokens int,
) []PortraitLine {
	return FormatNearPortraitLinesWithResidual(watermarks, topSessions, topSessions, red, now, maxTokens)
}

// FormatNearPortraitLinesWithResidual renders up to 5 ranked Near sessions within
// maxTokens plus the mandatory P0.5 residual chrome line when unshown sessions remain.
func FormatNearPortraitLinesWithResidual(
	watermarks []NearWatermark,
	topSessions []NearSessionCandidate,
	allMerged []NearSessionCandidate,
	red func(string) string,
	now time.Time,
	maxTokens int,
) []PortraitLine {
	if maxTokens <= 0 || maxTokens > MaxNearSectionTokens {
		maxTokens = MaxNearSectionTokens
	}
	var out []PortraitLine
	used := 0

	// 1. Honest 3-state watermark line (only non-synced states consume tokens).
	var lagParts, unseenParts []string
	for _, wm := range watermarks {
		switch wm.State {
		case "lag":
			mins := max(1, wm.LagMinutes)
			lagParts = append(lagParts, fmt.Sprintf("%s %dm", wm.Stream, mins))
		case "unseen":
			unseenParts = append(unseenParts, wm.Stream)
		}
	}
	if len(lagParts) > 0 || len(unseenParts) > 0 {
		var segs []string
		if len(lagParts) > 0 {
			segs = append(segs, "lag "+strings.Join(lagParts, ","))
		}
		if len(unseenParts) > 0 {
			segs = append(segs, "unseen "+strings.Join(unseenParts, ","))
		}
		wmText := " streams: " + truncateTokensConservative(strings.Join(segs, " · "), 18)
		cost := EstimateConservativeTokens(wmText) + 1
		if cost <= maxTokens {
			out = append(out, PortraitLine{
				Section:    "◉ Near",
				Text:       wmText,
				Provenance: "observed:spool",
				SourceType: "observed",
				Trusted:    true,
			})
			used += cost
		}
	}

	// Lock 3 P2: Compute exact residual line reserve whenever unshown rows may remain
	// (either >5 sessions or tight maxTokens that may stop before allMerged fits).
	reserveResidual := 0
	if len(allMerged) > 0 {
		undistTotal := 0
		var oldestAll time.Time
		for _, c := range allMerged {
			if !c.Distilled {
				undistTotal++
			}
			if !c.LastTurnAt.IsZero() && (oldestAll.IsZero() || c.LastTurnAt.Before(oldestAll)) {
				oldestAll = c.LastTurnAt
			}
		}
		oldestStr := "unknown"
		if !oldestAll.IsZero() {
			oldestStr = oldestAll.UTC().Format("2006-01-02")
		}
		sampleRes := fmt.Sprintf("NEAR +%d more, undistilled=%d, oldest=%s", len(allMerged), undistTotal, oldestStr)
		reserveResidual = EstimateConservativeTokens(sampleRes) + 1
	}
	shownIDs := make(map[string]bool, min(5, len(topSessions)))
	sessionBudget := maxTokens
	if len(allMerged) > 0 && maxTokens > reserveResidual {
		sessionBudget = maxTokens - reserveResidual
	}

	// 2. Up to 5 ranked near-field session lines.
	shownCount := 0
	for _, c := range topSessions {
		if shownCount >= 5 || used+14 > sessionBudget {
			break
		}
		ageLabel := formatCompactAge(now, c.LastTurnAt)
		clientLabel := c.Client
		if clientLabel == "" {
			clientLabel = "local"
		}
		stateTag := "undistilled"
		if c.Distilled {
			stateTag = "distilled"
		} else if c.Uncommitted {
			stateTag = "live-tail"
		}
		if IsOpsScope(c.Scope) {
			stateTag += "·ops"
		}
		topicOrTitle := strings.TrimSpace(red(c.Title))
		if topicOrTitle != "" {
			topicOrTitle = truncateTokensConservative(topicOrTitle, 8) + " | "
		}
		quote := truncateTokensConservative(red(c.LastHumanQuote), 14)
		shortSID := c.SessionID
		if len(shortSID) > 12 {
			shortSID = shortSID[:12]
		}
		lineText := fmt.Sprintf(" %s·%s·%dt·%s | %s%q → %s",
			ageLabel, clientLabel, c.HumanTurns, stateTag, topicOrTitle, quote, shortSID)
		rem := sessionBudget - used
		if EstimateConservativeTokens(lineText)+1 > rem {
			lineText = truncateTokensConservative(lineText, max(12, rem-2))
		}
		cost := EstimateConservativeTokens(lineText) + 1
		if used+cost > sessionBudget {
			break
		}
		out = append(out, PortraitLine{
			Section:    "◉ Near",
			Text:       lineText,
			Provenance: "sessions/",
			SourceType: "session",
			Trusted:    false,
			SessionID:  c.SessionID,
		})
		used += cost
		shownCount++
		shownIDs[c.SessionID] = true
	}

	// 3. Residual chrome line when additional sessions exist beyond shown.
	moreCount := 0
	undistilledMore := 0
	var oldest time.Time
	for _, c := range allMerged {
		if shownIDs[c.SessionID] {
			continue
		}
		moreCount++
		if !c.Distilled {
			undistilledMore++
		}
		if !c.LastTurnAt.IsZero() && (oldest.IsZero() || c.LastTurnAt.Before(oldest)) {
			oldest = c.LastTurnAt
		}
	}
	if moreCount > 0 {
		oldestStr := "unknown"
		if !oldest.IsZero() {
			oldestStr = oldest.UTC().Format("2006-01-02")
		}
		resLine := fmt.Sprintf("NEAR +%d more, undistilled=%d, oldest=%s", moreCount, undistilledMore, oldestStr)
		out = append(out, PortraitLine{
			Section:    "◉ Near",
			Text:       resLine,
			Provenance: "observed:near",
			SourceType: "observed",
			Trusted:    true,
		})
	}
	return out
}

func formatCompactAge(now, ts time.Time) string {
	if ts.IsZero() || !now.After(ts) {
		return "now"
	}
	d := now.Sub(ts)
	if d < time.Minute {
		return "now"
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%dh", int(d.Hours()))
}

// ExtractStructuralEntryAnchors extracts high-salience structural anchors from an entry's
// Title, Tags, Concepts, and SubjectKey (avoiding incidental one-off numbers in long bodies).
func ExtractStructuralEntryAnchors(e EntryV4) []string {
	set := map[string]bool{}
	for _, a := range ExtractTextAnchors(e.Title) {
		if !isGenericAnchorForNearCross(a) && !isNumericNoiseAnchor(a) {
			set[a] = true
		}
	}
	for _, a := range ExtractConceptAnchors(e.Title, ConceptAnchorOptions{IncludeTitleTerms: true, MaxTerms: 16}) {
		if !isGenericAnchorForNearCross(a) && !isNumericNoiseAnchor(a) {
			set[a] = true
		}
	}
	bodySample := LimitUTF8(e.Body, 600)
	for _, a := range ExtractConceptAnchors(bodySample, ConceptAnchorOptions{IncludeTitleTerms: true, MaxTerms: 10}) {
		if !isGenericAnchorForNearCross(a) && !isNumericNoiseAnchor(a) {
			set[a] = true
		}
	}
	for _, tag := range e.Tags {
		if t := strings.ToLower(strings.TrimSpace(tag)); t != "" && !isNumericNoiseAnchor(t) {
			set["concept:"+t] = true
		}
	}
	for _, c := range e.Concepts {
		if ct := strings.ToLower(strings.TrimSpace(c)); ct != "" && !isNumericNoiseAnchor(ct) {
			set["concept:"+ct] = true
		}
	}
	if e.SubjectKey != "" {
		for _, seg := range strings.FieldsFunc(strings.ToLower(e.SubjectKey), func(r rune) bool {
			return r == '.' || r == '_' || r == '-' || r == '/'
		}) {
			if len(seg) >= 3 && !isNumericNoiseAnchor(seg) && !assocStopwords[seg] {
				set["concept:"+seg] = true
			}
		}
	}
	return capAnchors(set, 20)
}

func isNumericNoiseAnchor(a string) bool {
	bare := cleanAnchorDisplay(a)
	if bare == "" {
		return true
	}
	digits := 0
	runes := 0
	for _, r := range bare {
		runes++
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	if runes == 0 || digits == runes {
		return true
	}
	// Pure year/date/amount tokens like "2026", "12-21", "3250元"
	if digits*2 >= runes && runes <= 6 && !strings.ContainsAny(bare, "abcdefghijklmnopqrstuvwxyz") {
		return true
	}
	return false
}

// ComputeNearCrossCollisions executes the v1.3.1 parabolic half-overlap collision operator:
// score(e) = 4 * c * (1 - c) * stake * trust * antiNag, surfacing facts & handles without conclusions.
func ComputeNearCrossCollisions(
	activeEntries []EntryV4,
	laws LawLedger,
	slots *SlotIndex,
	nearSessions []NearSessionCandidate,
	detourSessions []NearSessionCandidate,
	peerSlots []PeerSlotHint,
	presentedCounts map[string]int,
	hasCtrl bool,
	red func(string) string,
	now time.Time,
) []NearCrossCandidate {
	if len(nearSessions) == 0 && len(detourSessions) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if red == nil {
		red = func(s string) string { return s }
	}

	// 1. Build structural anchor dictionary & corpus document-frequency table for IDF weighting.
	df := map[string]int{}
	entryAnchors := make(map[string][]string, len(activeEntries))
	anchorSurface := map[string]string{}
	totalDocs := 0
	for _, e := range activeEntries {
		if e.Erased || e.Kind == "amend" || e.Kind == "observation" || IsOpsScope(e.Scope) {
			continue
		}
		clean := ExtractStructuralEntryAnchors(e)
		if len(clean) == 0 {
			continue
		}
		entryAnchors[e.ID] = clean
		totalDocs++
		for _, a := range clean {
			df[a]++
			if _, ok := anchorSurface[a]; !ok {
				surf := strings.ToLower(strings.TrimSpace(cleanAnchorDisplay(a)))
				if len([]rune(surf)) >= 2 {
					anchorSurface[a] = surf
				}
			}
		}
	}
	lawAnchors := make(map[string][]string, len(laws.Rules))
	for _, r := range laws.Rules {
		var clean []string
		for _, a := range ExtractLawAnchors(r) {
			if !isGenericAnchorForNearCross(a) && !isNumericNoiseAnchor(a) {
				clean = append(clean, a)
			}
		}
		if len(clean) == 0 {
			continue
		}
		lawAnchors[r.ID] = clean
		totalDocs++
		for _, a := range clean {
			df[a]++
			if _, ok := anchorSurface[a]; !ok {
				surf := strings.ToLower(strings.TrimSpace(cleanAnchorDisplay(a)))
				if len([]rune(surf)) >= 2 {
					anchorSurface[a] = surf
				}
			}
		}
	}
	nDocsF := float64(max(1, totalDocs))
	anchorIDF := func(a string) float64 {
		d := float64(df[a])
		return math.Log(1.0 + (nDocsF-d+0.5)/(d+0.5))
	}

	// 2. Aggregate time-decayed near-field anchor weights + dictionary surface matching against raw quotes!
	nearWeights := map[string]float64{}
	nearOriginSID := map[string]string{}
	for _, ns := range nearSessions {
		decay := 1.0
		if !ns.LastTurnAt.IsZero() && now.After(ns.LastTurnAt) {
			decay = math.Pow(2.0, -now.Sub(ns.LastTurnAt).Hours()/24.0)
		}
		effDecay := max(0.25, decay)
		for a, w := range ns.Anchors {
			if isGenericAnchorForNearCross(a) {
				continue
			}
			eff := min(1.0, w*effDecay)
			if eff > nearWeights[a] {
				nearWeights[a] = eff
				nearOriginSID[a] = ns.SessionID
			}
			// Also normalize bare surface form -> concept:<surface> so tag:foo matches concept:foo!
			surf := strings.ToLower(strings.TrimSpace(cleanAnchorDisplay(a)))
			if len([]rune(surf)) >= 2 {
				ca := "concept:" + surf
				if df[ca] > 0 && eff > nearWeights[ca] {
					nearWeights[ca] = eff
					nearOriginSID[ca] = ns.SessionID
				}
			}
		}
		// Dictionary match ledger anchors directly against recent human quote/title text,
		// enforcing ASCII word boundaries on pure-ASCII surfaces.
		rawText := strings.ToLower(ns.Title + " " + ns.LastHumanQuote)
		if strings.TrimSpace(rawText) != "" {
			for a, surf := range anchorSurface {
				if nearWeights[a] >= effDecay {
					continue
				}
				if matchAnchorSurface(rawText, surf) {
					nearWeights[a] = effDecay
					nearOriginSID[a] = ns.SessionID
				}
			}
		}
	}

	var cands []NearCrossCandidate
	seenTargets := map[string]bool{}

	evalTarget := func(targetRef, label, kindHint, prov string, trusted bool, anchors []string, titleSet map[string]bool, stake, trust float64) {
		if len(anchors) < 2 || len(nearWeights) == 0 || seenTargets[targetRef] {
			return
		}
		maxCommonDF := min(30, max(4, totalDocs/20))
		var totalW, rawHitW, weightedHitW, specificHitW float64
		var shared, missing []string
		bestSID := ""
		bestAnchorScore := -1.0
		hasRareHit := false
		specificSharedCount := 0

		for _, a := range anchors {
			idf := anchorIDF(a)
			if titleSet[a] {
				idf *= 1.35
			}
			totalW += idf
			if nw, ok := nearWeights[a]; ok && nw > 0 {
				rawHitW += idf
				weightedHitW += idf * nw
				shared = append(shared, a)
				if df[a] <= maxCommonDF {
					specificSharedCount++
					specificHitW += idf
				}
				if df[a] <= 3 && anchorIDF(a) >= 2.8 && meetsRareSurfaceLen(a) {
					hasRareHit = true
				}
				if idf*nw > bestAnchorScore {
					bestAnchorScore = idf * nw
					bestSID = nearOriginSID[a]
				}
			} else if df[a] <= maxCommonDF*2 {
				missing = append(missing, a)
			}
		}
		if totalW <= 0 || rawHitW <= 0 || len(missing) == 0 {
			return
		}
		if specificSharedCount < 2 && !hasRareHit {
			return
		}
		c := rawHitW / totalW
		if c < 0.15 || c > 0.85 {
			return
		}

		ncID := "X-nc-" + digest([]byte(targetRef))[:6]
		antiNag := 1.0
		if presentedCounts[ncID] >= 3 {
			antiNag = 0.15
		}
		freshEchoFactor := weightedHitW / rawHitW
		specificityBoost := math.Log2(1.0 + specificHitW)
		score := 4.0 * c * (1.0 - c) * specificityBoost * freshEchoFactor * stake * trust * antiNag
		if score < 0.55 {
			return
		}

		// Rank missing anchors preferring title/tag structural slots + multi-entry domain concepts.
		missingWeight := func(a string) float64 {
			w := anchorIDF(a)
			if titleSet[a] {
				w += 2.2
			}
			if df[a] >= 2 && df[a] <= maxCommonDF {
				w += 1.6
			}
			return w
		}
		slices.SortFunc(missing, func(a, b string) int {
			ia, ib := missingWeight(a), missingWeight(b)
			if math.Abs(ia-ib) > 1e-9 {
				if ia > ib {
					return -1
				}
				return 1
			}
			return strings.Compare(a, b)
		})
		topMissing := make([]string, 0, 2)
		var fallbackMissing []string
		for _, m := range missing {
			disp := cleanAnchorDisplay(m)
			redDisp := red(disp)
			if strings.Contains(redDisp, "[REDACTED:") {
				if len(fallbackMissing) < 2 {
					fallbackMissing = append(fallbackMissing, redDisp)
				}
				continue
			}
			topMissing = append(topMissing, redDisp)
			if len(topMissing) >= 2 {
				break
			}
		}
		if len(topMissing) == 0 {
			topMissing = fallbackMissing
		}
		redShared := make([]string, len(shared))
		for i, s := range shared {
			redShared[i] = red(s)
		}
		missCap := min(3, len(missing))
		redMissing := make([]string, missCap)
		for i := 0; i < missCap; i++ {
			redMissing[i] = red(missing[i])
		}
		shortSID := bestSID
		if len(shortSID) > 10 {
			shortSID = shortSID[:10]
		}
		txt := fmt.Sprintf(" [%s] %s %q ↔ near %s | unmentioned: %s",
			ncID, targetRef, truncateTokensConservative(red(label), 11), shortSID, red(strings.Join(topMissing, ", ")))
		seenTargets[targetRef] = true
		cands = append(cands, NearCrossCandidate{
			ID:             ncID,
			TargetRef:      targetRef,
			Kind:           kindHint,
			Score:          score,
			Overlap:        c,
			SharedAnchors:  redShared,
			MissingAnchors: redMissing,
			NearSessionID:  bestSID,
			Text:           txt,
			Provenance:     prov,
			Trusted:        trusted,
		})
	}

	// A. Standing laws -> constraint-absent (stake = 1.0)
	for _, r := range laws.Rules {
		tSet := map[string]bool{}
		for _, a := range lawAnchors[r.ID] {
			tSet[a] = true
		}
		evalTarget("law:"+r.ID, r.Text, "constraint-absent", "law", !r.Contested, lawAnchors[r.ID], tSet, 1.0, 1.0)
	}

	// B. Active entries -> open-meets-new (questions/overdue = 1.0), state (0.82), pulse (0.60)
	for _, e := range activeEntries {
		if e.Erased || e.Kind == "amend" || e.Kind == "observation" || IsOpsScope(e.Scope) {
			continue
		}
		anchors := entryAnchors[e.ID]
		if len(anchors) < 2 {
			continue
		}
		tSet := map[string]bool{}
		for _, a := range ExtractTextAnchors(e.Title) {
			tSet[a] = true
		}
		for _, a := range ExtractConceptAnchors(e.Title, ConceptAnchorOptions{IncludeTitleTerms: true, MaxTerms: 16}) {
			tSet[a] = true
		}
		for _, tag := range e.Tags {
			if t := strings.ToLower(strings.TrimSpace(tag)); t != "" {
				tSet["concept:"+t] = true
			}
		}
		tier := humanTrustTier(e, hasCtrl)
		trustW := 0.55
		if tier >= 1 {
			trustW = 1.0
		} else if e.SourceType == "told:agent" || strings.HasPrefix(e.Provenance, "told:agent") {
			trustW = 0.75
		}
		stake := 0.60
		kindTag := "constraint-absent"
		if e.Kind == "question" || (e.ReviewAt != "" && e.Kind != "resolution") {
			stake = 1.0
			kindTag = "open-meets-new"
		} else if e.EffectiveTemporalLaw() == "state" || e.Kind == "boundary" || e.Kind == "decision" {
			stake = 0.82
		}
		shortRef := e.ID
		if len(shortRef) > 12 {
			shortRef = shortRef[:12]
		}
		prov := e.Provenance
		if prov == "" {
			prov = "told:agent"
		}
		evalTarget(shortRef, e.Title, kindTag, prov, tier >= 1, anchors, tSet, stake, trustW)
	}

	// C. Cross-peer same-entity slot divergence (stake = 0.95)
	if slots != nil && len(peerSlots) > 0 {
		localSlotVal := map[string]string{}
		for _, sl := range slots.Slots {
			if !sl.Implicit && sl.Key != "" {
				localSlotVal[sl.Key] = sl.HeadValue
			}
		}
		for _, ps := range peerSlots {
			if lv, ok := localSlotVal[ps.SlotKey]; ok && lv != "" && ps.Value != "" && lv != ps.Value {
				tSet := map[string]bool{}
				for _, a := range ps.Anchors {
					tSet[a] = true
				}
				evalTarget("peer:"+ps.PeerAlias+":"+ps.SlotKey, ps.SlotKey+"="+ps.Value, "peer-divergence", "peer:told:agent", false, ps.Anchors, tSet, 0.95, 0.85)
			}
		}
	}

	// D. Repeated Detour (14d >= 3 independent sessions mentioning anchor, 0 committed decisions in 14d)
	if len(detourSessions) >= 3 {
		recentCommittedAnchors := map[string]bool{}
		cutoff14d := now.Add(-NearDetourWindowDuration)
		for _, e := range activeEntries {
			if e.Erased || (e.Kind != "decision" && e.Kind != "boundary" && e.Kind != "resolution") {
				continue
			}
			ts := entryEffectiveTime(e)
			if !ts.IsZero() && !ts.Before(cutoff14d) {
				for _, a := range entryAnchors[e.ID] {
					recentCommittedAnchors[a] = true
				}
			}
		}
		anchorSessions := map[string][]string{}
		for _, ds := range detourSessions {
			if IsOpsScope(ds.Scope) {
				continue
			}
			for a := range ds.Anchors {
				if isGenericAnchorForNearCross(a) || recentCommittedAnchors[a] {
					continue
				}
				// Require meaningful domain/concept anchor (present in vocab or explicit prefix)
				if df[a] == 0 && !strings.HasPrefix(a, "concept:") && !strings.HasPrefix(a, "subject:") {
					continue
				}
				if !slices.Contains(anchorSessions[a], ds.SessionID) {
					anchorSessions[a] = append(anchorSessions[a], ds.SessionID)
				}
			}
		}
		var bestAnchor string
		var bestCount int
		for a, sids := range anchorSessions {
			if len(sids) >= 3 && nearWeights[a] > 0 {
				if len(sids) > bestCount || (len(sids) == bestCount && a < bestAnchor) {
					bestCount = len(sids)
					bestAnchor = a
				}
			}
		}
		if bestAnchor != "" {
			ncID := "X-nc-" + digest([]byte("detour|" + bestAnchor))[:6]
			antiNag := 1.0
			if presentedCounts[ncID] >= 3 {
				antiNag = 0.15
			}
			sc := 0.85 * antiNag
			if sc >= 0.28 {
				txt := fmt.Sprintf(" [%s] detour %q raised in %d sessions/14d | unrecorded decision",
					ncID, red(cleanAnchorDisplay(bestAnchor)), bestCount)
				cands = append(cands, NearCrossCandidate{
					ID:            ncID,
					TargetRef:     "detour:" + bestAnchor,
					Kind:          "repeated-detour",
					Score:         sc,
					SharedAnchors: []string{bestAnchor},
					Text:          txt,
					Provenance:    "sessions/",
					Trusted:       false,
				})
			}
		}
	}

	slices.SortFunc(cands, func(a, b NearCrossCandidate) int {
		if math.Abs(a.Score-b.Score) > 1e-9 {
			if a.Score > b.Score {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	if len(cands) > 2 {
		cands = cands[:2]
	}
	return cands
}

func cleanAnchorDisplay(a string) string {
	for _, p := range []string{"concept:", "term:", "subject:", "tag:", "topic:", "symbol:", "path:"} {
		if strings.HasPrefix(a, p) {
			return strings.TrimPrefix(a, p)
		}
	}
	return a
}

func isPureASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func isNearASCIIWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func matchAnchorSurface(text, surf string) bool {
	if surf == "" {
		return false
	}
	if !isPureASCIIString(surf) {
		return strings.Contains(text, surf)
	}
	pos := 0
	for pos <= len(text)-len(surf) {
		idx := strings.Index(text[pos:], surf)
		if idx < 0 {
			return false
		}
		start := pos + idx
		end := start + len(surf)
		leftOK := start == 0 || !isNearASCIIWordByte(text[start-1])
		rightOK := end == len(text) || !isNearASCIIWordByte(text[end])
		if leftOK && rightOK {
			return true
		}
		pos = start + 1
	}
	return false
}

func containsCJKRunes(s string) bool {
	for _, r := range s {
		if (r >= 0x4E00 && r <= 0x9FFF) ||
			(r >= 0x3400 && r <= 0x4DBF) ||
			(r >= 0xF900 && r <= 0xFAFF) ||
			(r >= 0x3040 && r <= 0x30FF) ||
			(r >= 0xAC00 && r <= 0xD7AF) {
			return true
		}
	}
	return false
}

func meetsRareSurfaceLen(a string) bool {
	surf := strings.TrimSpace(cleanAnchorDisplay(a))
	n := utf8.RuneCountInString(surf)
	if containsCJKRunes(surf) {
		return n >= 3
	}
	return n >= 4
}
