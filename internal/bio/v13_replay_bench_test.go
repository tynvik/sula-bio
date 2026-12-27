package bio

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

func getEnvForTest(k string) string {
	return os.Getenv(k)
}

type HistoricalReplayResult struct {
	EpisodesScanned   int
	EpisodesEvaluated int
	NearCrossHits     int
	BaselineHits      int
	NearCrossRate     float64
	BaselineRate      float64
}

// RunNearCrossHistoricalReplay freezes real multi-turn sessions at midpoint t_mid
// (strictly causal: only entries whose effective event/record time < t_mid are visible)
// and measures how often the top-3 unmentioned structural anchors surfaced by near-cross
// (`4c(1-c)`) are subsequently raised by the human in the remainder of the session or
// the next 48h window, compared at equal anchor budget (max 6 anchors = 2 items x 3 anchors)
// against the top-2 most-recent entries baseline.
func RunNearCrossHistoricalReplay(t *testing.T, ledgerDir string, maxSessions int) HistoricalReplayResult {
	t.Helper()
	h, err := store.OpenHome(ledgerDir, false, "")
	if err != nil {
		t.Fatalf("open ledger read-only: %v", err)
	}
	defer h.Close()

	cfg, err := OpenConfig(h)
	if err != nil {
		t.Fatalf("open config: %v", err)
	}
	entries, err := LoadEntriesCataloged(h, cfg, false)
	if err != nil {
		t.Fatalf("load entries: %v", err)
	}
	laws, _ := ReadLawsTolerant(h, cfg)
	sroot := h.SessionsRoot()
	if sroot == nil {
		t.Fatal("missing sessions root")
	}
	diskFiles, err := scanSessionFilesMeta(sroot)
	if err != nil {
		t.Fatalf("scan session files: %v", err)
	}
	// Sort by Month shard descending ("2026-12" first) so bulk file-copy mtimes do not scramble chronology!
	slices.SortFunc(diskFiles, func(a, b diskSessionFile) int {
		if a.Month != b.Month {
			return strings.Compare(b.Month, a.Month)
		}
		if a.MtimeNano != b.MtimeNano {
			if a.MtimeNano > b.MtimeNano {
				return -1
			}
			return 1
		}
		return strings.Compare(b.SessionID, a.SessionID)
	})
	if maxSessions > 0 && len(diskFiles) > maxSessions*4 {
		diskFiles = diskFiles[:maxSessions*4]
	}

	type parsedEpisode struct {
		sid        string
		humanTurns []SessionTurn
		firstAt    time.Time
		lastAt     time.Time
	}
	var episodes []parsedEpisode
	for _, df := range diskFiles {
		raw, rErr := store.ReadRegularBounded(sroot, df.RelPath, MaxSessionFileBytes)
		if rErr != nil || len(raw) == 0 {
			continue
		}
		ps, _, pErr := ParseSessionFileTolerant(raw, cfg.EntityID, df.SessionID, VerifySessionV2Options{})
		if pErr != nil || len(ps.Turns) < 4 {
			continue
		}
		var hTurns []SessionTurn
		var firstTS, lastTS time.Time
		for _, turn := range ps.Turns {
			if turn.Erased || strings.ToLower(turn.Role) != "user" {
				continue
			}
			clean, ok := CleanHumanUtterance(turn.Content)
			if !ok {
				continue
			}
			ct := turn
			ct.Content = clean
			ts := parseTurnTimeOrZero(turn.Timestamp, turn.RecordedAt)
			if ts.IsZero() {
				continue
			}
			if firstTS.IsZero() || ts.Before(firstTS) {
				firstTS = ts
			}
			if ts.After(lastTS) {
				lastTS = ts
			}
			hTurns = append(hTurns, ct)
		}
		if len(hTurns) >= 4 && !firstTS.IsZero() {
			episodes = append(episodes, parsedEpisode{
				sid:        df.SessionID,
				humanTurns: hTurns,
				firstAt:    firstTS,
				lastAt:     lastTS,
			})
			if maxSessions > 0 && len(episodes) >= maxSessions {
				break
			}
		}
	}

	var out HistoricalReplayResult
	out.EpisodesScanned = len(episodes)

	entryAnchorCache := make(map[string][]string, len(entries))
	for _, e := range entries {
		if !e.Erased {
			entryAnchorCache[e.ID] = ExtractStructuralEntryAnchors(e)
		}
	}

	for idx, ep := range episodes {
		mid := len(ep.humanTurns) / 2
		firstHalf := ep.humanTurns[:mid]
		secondHalf := ep.humanTurns[mid:]
		tMid := parseTurnTimeOrZero(firstHalf[len(firstHalf)-1].Timestamp, firstHalf[len(firstHalf)-1].RecordedAt)
		if tMid.IsZero() {
			continue
		}

		var causalEntries []EntryV4
		for _, e := range entries {
			if e.Erased {
				continue
			}
			eTS := entryEffectiveTime(e)
			if !eTS.IsZero() && eTS.Before(tMid) {
				causalEntries = append(causalEntries, e)
			}
		}
		if len(causalEntries) < 10 {
			continue
		}
		fold := FoldEntriesV4(causalEntries)

		nearAnchors := map[string]float64{}
		var rawFirstHalf strings.Builder
		for _, ht := range firstHalf {
			rawFirstHalf.WriteString(ht.Content)
			rawFirstHalf.WriteByte(' ')
			for _, a := range ExtractTurnAnchors(ht) {
				nearAnchors[a] = 1.0
			}
			for _, a := range ExtractConceptAnchors(LimitUTF8(ht.Content, 2048), ConceptAnchorOptions{IncludeTitleTerms: true, IncludeBodyTerms: true, MaxTerms: 24}) {
				nearAnchors[a] = 1.0
			}
		}
		firstHalfLower := strings.ToLower(rawFirstHalf.String())

		// Future ground-truth text spoken by the human in [mid : end] + next 48h episodes
		var futureTextBuf strings.Builder
		for _, ht := range secondHalf {
			futureTextBuf.WriteString(ht.Content)
			futureTextBuf.WriteByte('\n')
		}
		horizon := tMid.Add(48 * time.Hour)
		for j := 0; j < len(episodes); j++ {
			if j == idx {
				continue
			}
			other := episodes[j]
			if other.lastAt.Before(tMid) || other.firstAt.After(horizon) {
				continue
			}
			for _, ht := range other.humanTurns {
				ts := parseTurnTimeOrZero(ht.Timestamp, ht.RecordedAt)
				if ts.After(tMid) && !ts.After(horizon) {
					futureTextBuf.WriteString(ht.Content)
					futureTextBuf.WriteByte('\n')
				}
			}
		}
		futureLower := strings.ToLower(futureTextBuf.String())
		if strings.TrimSpace(futureLower) == "" {
			continue
		}

		nearSnap := []NearSessionCandidate{{
			SessionID:      ep.sid,
			Scope:          "self",
			HumanTurns:     len(firstHalf),
			LastTurnAt:     tMid,
			LastHumanQuote: LimitUTF8(rawFirstHalf.String(), 2048),
			Anchors:        nearAnchors,
		}}
		nc := ComputeNearCrossCollisions(fold.ActiveEntries, laws, nil, nearSnap, nil, nil, nil, false, nil, tMid)
		if len(nc) == 0 {
			continue
		}

		out.EpisodesEvaluated++
		ncHit := false
		for _, c := range nc {
			for _, ma := range c.MissingAnchors {
				surf := strings.ToLower(strings.TrimSpace(cleanAnchorDisplay(ma)))
				if len([]rune(surf)) >= 2 && !strings.Contains(firstHalfLower, surf) && strings.Contains(futureLower, surf) {
					ncHit = true
					break
				}
			}
			if ncHit {
				break
			}
		}
		if ncHit {
			out.NearCrossHits++
		}

		// Equal-budget recency baseline: top-2 most-recent entries prior to tMid, top-3 unmentioned structural anchors each!
		recentActive := slices.Clone(fold.ActiveEntries)
		slices.SortFunc(recentActive, func(a, b EntryV4) int {
			ta, tb := entryEffectiveTime(a), entryEffectiveTime(b)
			if !ta.Equal(tb) {
				if ta.After(tb) {
					return -1
				}
				return 1
			}
			return strings.Compare(a.ID, b.ID)
		})
		baseHit := false
		checked := 0
		for _, re := range recentActive {
			if IsOpsScope(re.Scope) || re.Kind == "amend" || re.Kind == "observation" {
				continue
			}
			var unmentioned []string
			for _, a := range entryAnchorCache[re.ID] {
				surf := strings.ToLower(strings.TrimSpace(cleanAnchorDisplay(a)))
				if len([]rune(surf)) >= 2 && !strings.Contains(firstHalfLower, surf) {
					unmentioned = append(unmentioned, surf)
					if len(unmentioned) >= 3 {
						break
					}
				}
			}
			if len(unmentioned) == 0 {
				continue
			}
			checked++
			for _, surf := range unmentioned {
				if strings.Contains(futureLower, surf) {
					baseHit = true
					break
				}
			}
			if baseHit || checked >= 2 {
				break
			}
		}
		if baseHit {
			out.BaselineHits++
		}
	}

	if out.EpisodesEvaluated > 0 {
		out.NearCrossRate = float64(out.NearCrossHits) / float64(out.EpisodesEvaluated)
		out.BaselineRate = float64(out.BaselineHits) / float64(out.EpisodesEvaluated)
	}
	return out
}
