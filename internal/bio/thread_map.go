package bio

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	MaxPortraitThreadLines  = 6
	MaxPortraitThreadTokens = 160
)

// Thread aggregates sessions under a computed key for Portrait v2 (P3.1/P3.2).
type Thread struct {
	Key                   string // "p:<last two path segments>" | "s:<subject>" | "unfiled"
	Sessions, Undistilled int
	LastTS                int64
	TopSID                string

	salience float64 // summed Near salience of member sessions (internal ranking)
}

func lastTwoPathSegments(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\\", "/")
	s = strings.TrimRight(s, "/")
	if s == "" {
		return ""
	}
	parts := strings.Split(s, "/")
	var clean []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" && p != "." {
			clean = append(clean, p)
		}
	}
	if len(clean) == 0 {
		return ""
	}
	if len(clean) == 1 {
		return clean[0]
	}
	return clean[len(clean)-2] + "/" + clean[len(clean)-1]
}

// BuildThreadMap computes deterministic session threads from SessionCards and SessionCatalog (P3.1/P3.2).
// Key precedence: project path ("p:<last two segments>"), then subject of newest citing entry ("s:<subject>"),
// then "unfiled". Ranked by summed Near salience of member sessions.
func BuildThreadMap(cards []SessionCard, cat *SessionCatalog) []Thread {
	var maxTS int64
	for _, c := range cards {
		if c.LastTS > maxTS {
			maxTS = c.LastTS
		}
	}
	now := time.Unix(maxTS, 0).UTC()
	if maxTS <= 0 {
		now = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	return BuildThreadMapWithContext(cards, cat, nil, AmendOverlay{}, now)
}

// BuildThreadMapWithContext computes deterministic session threads using live entries/amendments
// for subject precedence and undistilled status, and an explicit now parameter (0.3).
func BuildThreadMapWithContext(
	cards []SessionCard,
	cat *SessionCatalog,
	entries []EntryV3,
	amend AmendOverlay,
	now time.Time,
) []Thread {
	if len(cards) == 0 {
		return nil
	}

	// Map SID -> newest citing live entry subject/topic and distilled flag.
	type citeInfo struct {
		subject string
		ts      time.Time
	}
	newestCite := make(map[string]citeInfo)
	distilledSID := make(map[string]bool)
	for _, e := range entries {
		if e.Erased {
			continue
		}
		subj := EffectiveSubjectKey(e, amend)
		if subj == "" {
			subj = strings.TrimSpace(e.Topic)
		}
		ets := entryEffectiveTime(e)
		for _, ref := range e.EvidenceRefs {
			sr, ok := ParseSessionRef(ref)
			if !ok || sr.SessionID == "" {
				continue
			}
			distilledSID[sr.SessionID] = true
			if subj != "" {
				prev, exists := newestCite[sr.SessionID]
				if !exists || ets.After(prev.ts) || (ets.Equal(prev.ts) && subj < prev.subject) {
					newestCite[sr.SessionID] = citeInfo{subject: subj, ts: ets}
				}
			}
		}
	}

	// Optional catalog fallback for project/scope path when card.Project is empty.
	catScopeBySID := make(map[string]string)
	if cat != nil {
		for _, se := range cat.Sessions {
			if se.SessionID != "" && se.Scope != "" {
				catScopeBySID[se.SessionID] = se.Scope
			}
		}
	}

	type accum struct {
		th        Thread
		topSal    float64
		topLastTS int64
	}
	byKey := make(map[string]*accum)

	for _, c := range cards {
		if c.SID == "" || c.Turns <= 0 {
			continue
		}
		// Key precedence (P3.2):
		// 1. Project path -> "p:<last two path segments>"
		// 2. Subject of newest citing entry -> "s:<subject>"
		// 3. "unfiled"
		key := ""
		if proj := strings.TrimSpace(c.Project); proj != "" {
			if segs := lastTwoPathSegments(proj); segs != "" {
				key = "p:" + segs
			}
		}
		if key == "" {
			if sc := catScopeBySID[c.SID]; strings.HasPrefix(sc, "project:") {
				if p := strings.TrimPrefix(sc, "project:"); p != "" {
					if segs := lastTwoPathSegments(p); segs != "" {
						key = "p:" + segs
					}
				}
			} else if strings.HasPrefix(sc, "ops:") {
				if p := strings.TrimPrefix(sc, "ops:"); p != "" && strings.ContainsAny(p, "/\\") {
					if segs := lastTwoPathSegments(p); segs != "" {
						key = "p:" + segs
					}
				}
			}
		}
		if key == "" {
			if ci, ok := newestCite[c.SID]; ok && ci.subject != "" {
				key = "s:" + ci.subject
			}
		}
		if key == "" {
			key = "unfiled"
		}

		undistilled := !distilledSID[c.SID]
		var lastT time.Time
		if c.LastTS > 0 {
			lastT = time.Unix(c.LastTS, 0).UTC()
		}
		sal := NearSalience(NearSessionCandidate{
			SessionID:  c.SID,
			HumanTurns: c.OwnerTurns,
			LastTurnAt: lastT,
			Distilled:  !undistilled,
		}, now)

		acc := byKey[key]
		if acc == nil {
			acc = &accum{th: Thread{Key: key}}
			byKey[key] = acc
		}
		acc.th.Sessions++
		if undistilled {
			acc.th.Undistilled++
		}
		if c.LastTS > acc.th.LastTS {
			acc.th.LastTS = c.LastTS
		}
		acc.th.salience += sal

		// Update TopSID by individual Near salience, tie-break newer LastTS then ascending SID (0.3).
		qSal, qTop := quantizeScore(sal), quantizeScore(acc.topSal)
		if acc.th.TopSID == "" ||
			qSal > qTop ||
			(qSal == qTop && c.LastTS > acc.topLastTS) ||
			(qSal == qTop && c.LastTS == acc.topLastTS && c.SID < acc.th.TopSID) {
			acc.th.TopSID = c.SID
			acc.topSal = sal
			acc.topLastTS = c.LastTS
		}
	}

	out := make([]Thread, 0, len(byKey))
	for _, acc := range byKey {
		out = append(out, acc.th)
	}
	slices.SortFunc(out, func(a, b Thread) int {
		qa, qb := quantizeScore(a.salience), quantizeScore(b.salience)
		if qa != qb {
			if qa > qb {
				return -1
			}
			return 1
		}
		if a.LastTS != b.LastTS {
			if a.LastTS > b.LastTS {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Key, b.Key)
	})
	return out
}

// FormatThreadResidualLine formats the mandatory P3.2 residual chrome line.
func FormatThreadResidualLine(moreThreads, remSessions, remUndistilled int) string {
	return fmt.Sprintf("THREADS +%d more, sessions=%d, undistilled=%d",
		max(0, moreThreads), max(0, remSessions), max(0, remUndistilled))
}

// FormatThreadPortraitLines formats up to 6 Thread lines (<= 160 tokens, enveloped
// because thread keys and handles are session-derived) plus the mandatory chrome residual line (P3.2).
func FormatThreadPortraitLines(
	threads []Thread,
	redactFn func(string) string,
	now time.Time,
	tokenBudget int,
) []PortraitLine {
	if len(threads) == 0 {
		return nil
	}
	if redactFn == nil {
		redactFn = func(s string) string { return s }
	}
	if tokenBudget <= 0 || tokenBudget > MaxPortraitThreadTokens {
		tokenBudget = MaxPortraitThreadTokens
	}
	// Reserve exact room for the mandatory residual line so it is NEVER dropped (Lock 3 P2).
	totalSessions, totalUndist := 0, 0
	for _, th := range threads {
		totalSessions += th.Sessions
		totalUndist += th.Undistilled
	}
	residualReserve := EstimateConservativeTokens(FormatThreadResidualLine(len(threads), totalSessions, totalUndist)) + 1
	itemBudget := max(0, tokenBudget-residualReserve)

	var out []PortraitLine
	used := 0
	shownCount := 0
	for _, th := range threads {
		if shownCount >= MaxPortraitThreadLines {
			break
		}
		age := formatCardAge(th.LastTS, now)
		keyTxt := truncateTokensConservative(redactFn(th.Key), 12)
		line := fmt.Sprintf(" %s %ds/%du %s session:%s", keyTxt, th.Sessions, th.Undistilled, age, th.TopSID)
		cost := EstimateConservativeTokens(line) + 1
		if used+cost > itemBudget {
			break
		}
		out = append(out, PortraitLine{
			Section:    "THREADS",
			Text:       line,
			Provenance: "sessions/",
			SourceType: "session",
			Trusted:    false, // P3.2: keys and handles are enveloped!
		})
		used += cost
		shownCount++
	}

	remThreads := len(threads) - shownCount
	remSessions := 0
	remUndistilled := 0
	for i := shownCount; i < len(threads); i++ {
		remSessions += threads[i].Sessions
		remUndistilled += threads[i].Undistilled
	}
	out = append(out, PortraitLine{
		Section: "THREADS",
		Text:    FormatThreadResidualLine(remThreads, remSessions, remUndistilled),
		Trusted: true, // P3.2: THREADS residual label is bare chrome
	})
	return out
}
