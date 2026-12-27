package bio

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	RecallModeAuto   = "auto"
	RecallModeLocate = "locate"
	RecallModeSurvey = "survey"
)

// ValidateRecallMode validates the P3.3 bio_associate mode parameter.
func ValidateRecallMode(mode string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		return RecallModeAuto, nil
	}
	switch m {
	case RecallModeAuto, RecallModeLocate, RecallModeSurvey:
		return m, nil
	default:
		return "", fail(ErrInvalidInput, fmt.Sprintf("invalid mode %q; expected auto, locate, or survey", mode))
	}
}

// IsRecallHub reports whether a term/seed with session document frequency df in a
// corpus of N sessions exceeds the P3.3 hub threshold: df > max(20, 0.05*N).
func IsRecallHub(df, totalSessions int) bool {
	if df <= 0 {
		return false
	}
	thresh := max(20, int(0.05*float64(totalSessions)))
	return df > thresh
}

// DecideRecallMode implements the exact P3.3 deterministic mode selection table
// with zero keyword or language heuristics:
//   - explicit "locate" -> ("locate", "MODE locate")
//   - explicit "survey" -> ("survey", "MODE survey")
//   - "auto":
//     1. all resolved seeds are hubs -> ("survey", "MODE survey (auto: all-hub)")
//     2. > 24 groups AND top group's score < 2 * median -> ("survey", "MODE survey (auto: diffuse)")
//     3. otherwise -> ("locate", "MODE locate (auto)")
func DecideRecallMode(requested string, resolvedSeedIsHub []bool, groupScores []float64) (mode string, chromeLine string) {
	req := strings.ToLower(strings.TrimSpace(requested))
	if req == RecallModeLocate {
		return RecallModeLocate, "MODE locate"
	}
	if req == RecallModeSurvey {
		return RecallModeSurvey, "MODE survey"
	}

	if len(resolvedSeedIsHub) > 0 {
		allHub := true
		for _, isHub := range resolvedSeedIsHub {
			if !isHub {
				allHub = false
				break
			}
		}
		if allHub {
			return RecallModeSurvey, "MODE survey (auto: all-hub)"
		}
	}

	if len(groupScores) > 24 {
		sorted := slices.Clone(groupScores)
		slices.Sort(sorted)
		top := sorted[len(sorted)-1]
		n := len(sorted)
		var med float64
		if n%2 == 1 {
			med = sorted[n/2]
		} else {
			med = 0.5 * (sorted[n/2-1] + sorted[n/2])
		}
		if med > 0 && quantizeScore(top) < quantizeScore(2.0*med) {
			return RecallModeSurvey, "MODE survey (auto: diffuse)"
		}
	}
	return RecallModeLocate, "MODE locate (auto)"
}

// SurveyAgeStratum maps a timestamp relative to now into the 5 P3.3 age strata
// ordered newest first: 0=0-7d, 1=8-30d, 2=31-90d, 3=91-365d, 4=older.
func SurveyAgeStratum(ts time.Time, now time.Time) int {
	if ts.IsZero() || now.IsZero() {
		return 4
	}
	ageDays := now.UTC().Sub(ts.UTC()).Hours() / 24.0
	switch {
	case ageDays <= 7:
		return 0
	case ageDays <= 30:
		return 1
	case ageDays <= 90:
		return 2
	case ageDays <= 365:
		return 3
	default:
		return 4
	}
}

// SurveyPeriodLine summarizes one YYYY-MM period across searched visible entities (P3.3).
type SurveyPeriodLine struct {
	Month      string // "YYYY-MM"
	Sessions   int
	OwnerTurns int
	Entries    int
	Laws       int
}

// FormatChrome renders the exact P3.3 PERIOD chrome line.
func (p SurveyPeriodLine) FormatChrome() string {
	return fmt.Sprintf("PERIOD %s sessions=%d owner_turns=%d entries=%d laws=%d",
		p.Month, p.Sessions, p.OwnerTurns, p.Entries, p.Laws)
}

// SurveyInventory holds the P3.3 OPEN summary across searched visible entities.
type SurveyInventory struct {
	Undistilled int
	OldestDate  string // "YYYY-MM-DD" or "none"
	Proposals   int
}

// FormatChrome renders the exact P3.3 OPEN chrome line.
func (inv SurveyInventory) FormatChrome() string {
	oldest := inv.OldestDate
	if oldest == "" {
		oldest = "none"
	}
	return fmt.Sprintf("OPEN undistilled=%d oldest=%s proposals=%d",
		inv.Undistilled, oldest, inv.Proposals)
}

// SurveyCandidate is one candidate item input to RunSurveyStratified.
type SurveyCandidate struct {
	Entity string
	Group  string
	Index  int
	Rank   float64
	TS     time.Time
	L0     string
	L1     string
	CostL0 Budget
	CostL1 Budget
}

// SurveySelection records one placed group from P3.3 survey mode (always L0 or L1, NEVER L2+).
type SurveySelection struct {
	Index   int
	Stratum int
	Entity  string
	Level   int // strictly 0 or 1
	Line    string
}

// RunSurveyStratifiedAt runs P3.3 survey stratification relative to explicit now (0.3):
//   - Stratifies candidates by (entity, ageStratum: 0-7d, 8-30d, 31-90d, 91-365d, older).
//   - Round-robin over non-empty strata (newest age stratum first, entity ascending),
//     picking the highest-ranked unplaced group at L1 (or L0 if L1 doesn't fit).
//   - Never renders L2 or above; uses at most 85% of item budget.
func RunSurveyStratifiedAt(cands []SurveyCandidate, itemBudget Budget, limit int, now time.Time) []SurveySelection {
	if len(cands) == 0 {
		return nil
	}
	capBudget := Budget{
		Tokens: (itemBudget.Tokens * 85) / 100,
		Bytes:  (itemBudget.Bytes * 85) / 100,
	}
	// Lock 3 P1-3: Strictly enforce the 85% cap (never raise to 100% via floor overrides).
	if itemBudget.Tokens > 0 && capBudget.Tokens <= 0 {
		capBudget.Tokens = 1
	}
	if itemBudget.Bytes > 0 && capBudget.Bytes <= 0 {
		capBudget.Bytes = 1
	}

	bestByGroup := map[string]SurveyCandidate{}
	for _, c := range cands {
		ent := c.Entity
		if ent == "" {
			ent = "@here"
		}
		g := c.Group
		if g == "" {
			g = fmt.Sprintf("#%d", c.Index)
		}
		dedupeKey := ent + "\x00" + g
		cur, ok := bestByGroup[dedupeKey]
		if !ok ||
			quantizeScore(c.Rank) > quantizeScore(cur.Rank) ||
			(quantizeScore(c.Rank) == quantizeScore(cur.Rank) && c.Index < cur.Index) {
			bestByGroup[dedupeKey] = c
		}
	}

	type stratumKey struct {
		age    int
		entity string
	}
	buckets := map[stratumKey][]SurveyCandidate{}
	for _, c := range bestByGroup {
		ent := c.Entity
		if ent == "" {
			ent = "@here"
		}
		sk := stratumKey{age: SurveyAgeStratum(c.TS, now), entity: ent}
		buckets[sk] = append(buckets[sk], c)
	}
	keys := make([]stratumKey, 0, len(buckets))
	for k, list := range buckets {
		slices.SortFunc(list, func(a, b SurveyCandidate) int {
			qa, qb := quantizeScore(a.Rank), quantizeScore(b.Rank)
			if qa != qb {
				if qa > qb {
					return -1
				}
				return 1
			}
			if !a.TS.Equal(b.TS) {
				if a.TS.After(b.TS) {
					return -1
				}
				return 1
			}
			return a.Index - b.Index
		})
		buckets[k] = list
		keys = append(keys, k)
	}
	// Order strata newest first (age asc: 0..4), then entity asc.
	slices.SortFunc(keys, func(a, b stratumKey) int {
		if a.age != b.age {
			return a.age - b.age
		}
		return strings.Compare(a.entity, b.entity)
	})

	cursors := make([]int, len(keys))
	used := Budget{}
	var selected []SurveySelection
	for {
		if limit > 0 && len(selected) >= limit {
			break
		}
		progressed := false
		for si, k := range keys {
			if limit > 0 && len(selected) >= limit {
				break
			}
			list := buckets[k]
			if cursors[si] >= len(list) {
				continue
			}
			cand := list[cursors[si]]
			cursors[si]++
			progressed = true

			// Try L1 first, else L0. NEVER L2 or above, and NEVER exceed 85% capBudget (P3.3 / Lock 3 P1-3).
			placed := false
			if cand.L1 != "" && !cand.CostL1.IsZero() {
				next := budgetAdd(used, cand.CostL1)
				if capBudget.Fits(next.Tokens, next.Bytes) {
					used = next
					selected = append(selected, SurveySelection{
						Index:   cand.Index,
						Stratum: k.age,
						Entity:  k.entity,
						Level:   1,
						Line:    cand.L1,
					})
					placed = true
				}
			}
			if !placed && cand.L0 != "" && !cand.CostL0.IsZero() {
				next := budgetAdd(used, cand.CostL0)
				if capBudget.Fits(next.Tokens, next.Bytes) {
					used = next
					selected = append(selected, SurveySelection{
						Index:   cand.Index,
						Stratum: k.age,
						Entity:  k.entity,
						Level:   0,
						Line:    cand.L0,
					})
				}
			}
		}
		if !progressed {
			break
		}
	}
	return selected
}

// ComputeSurveyPeriodsAndInventory computes up to 6 YYYY-MM PERIOD lines and the OPEN
// inventory line strictly from visible, non-erased sessions, entries, laws, and proposals (P3.3).
func ComputeSurveyPeriodsAndInventory(
	cards []SessionCard,
	entries []EntryV3,
	laws LawLedger,
	pendingProposals int,
	linkedSessions map[string]bool,
) ([]SurveyPeriodLine, SurveyInventory) {
	byMonth := map[string]*SurveyPeriodLine{}
	getMonth := func(m string) *SurveyPeriodLine {
		if m == "" {
			return nil
		}
		pl := byMonth[m]
		if pl == nil {
			pl = &SurveyPeriodLine{Month: m}
			byMonth[m] = pl
		}
		return pl
	}

	var inv SurveyInventory
	inv.Proposals = pendingProposals
	var oldestUndist int64

	for _, c := range cards {
		if c.Turns <= 0 {
			continue
		}
		if c.LastTS > 0 {
			m := time.Unix(c.LastTS, 0).UTC().Format("2006-01")
			if pl := getMonth(m); pl != nil {
				pl.Sessions++
				pl.OwnerTurns += c.OwnerTurns
			}
		}
		if !linkedSessions[c.SID] {
			inv.Undistilled++
			ts := c.FirstTS
			if ts <= 0 {
				ts = c.LastTS
			}
			if ts > 0 && (oldestUndist == 0 || ts < oldestUndist) {
				oldestUndist = ts
			}
		}
	}
	if oldestUndist > 0 {
		inv.OldestDate = time.Unix(oldestUndist, 0).UTC().Format("2006-01-02")
	}

	for _, e := range entries {
		if e.Erased {
			continue
		}
		ts := entryEffectiveTime(e)
		if !ts.IsZero() {
			if pl := getMonth(ts.UTC().Format("2006-01")); pl != nil {
				pl.Entries++
			}
		}
	}
	for _, r := range laws.Rules {
		if r.UpdatedAt == "" {
			continue
		}
		ts, err := time.Parse(time.RFC3339Nano, r.UpdatedAt)
		if err != nil {
			ts, err = time.Parse(time.RFC3339, r.UpdatedAt)
		}
		if err != nil {
			continue
		}
		if pl := getMonth(ts.UTC().Format("2006-01")); pl != nil {
			pl.Laws++
		}
	}

	months := make([]string, 0, len(byMonth))
	for m := range byMonth {
		months = append(months, m)
	}
	slices.Sort(months)
	slices.Reverse(months) // newest YYYY-MM first
	if len(months) > 6 {
		months = months[:6]
	}
	out := make([]SurveyPeriodLine, 0, len(months))
	for _, m := range months {
		out = append(out, *byMonth[m])
	}
	return out, inv
}
