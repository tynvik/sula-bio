package bio

import (
	"slices"
	"strings"
)

// Candidate is one unit of selection for the P2.4 transmittance compositor.
type Candidate struct {
	ID, Group    string
	Kind         string // "state"|"grain"|"session"
	Rank         float64
	R            []float64 // r_if; last element is the field facet
	SupersededBy string
	Shingles     []uint64
	Cost         [4]Budget // cumulative cost at each level L0..L3
}

// Placement is the compositor output for one Candidate (P2.4).
type Placement struct {
	ID    string
	Level int // -1 = not placed
	Disp  Disposition
}

var compositorLevelQuality = [4]float64{0.15, 0.4, 0.8, 1.0}

func budgetDiff(after, before Budget) Budget {
	return Budget{
		Tokens: max(0, after.Tokens-before.Tokens),
		Bytes:  max(0, after.Bytes-before.Bytes),
	}
}

func budgetAdd(a, b Budget) Budget {
	return Budget{
		Tokens: a.Tokens + b.Tokens,
		Bytes:  a.Bytes + b.Bytes,
	}
}

func budgetDenom(delta Budget, byteOnly bool) float64 {
	if byteOnly {
		if delta.Bytes <= 0 {
			return 1
		}
		return float64(delta.Bytes)
	}
	if delta.Tokens <= 0 {
		return 1
	}
	return float64(delta.Tokens)
}

func candidateCostAt(c Candidate, level int) Budget {
	if level < 0 || level >= 4 {
		return Budget{}
	}
	return c.Cost[level]
}

// Compose implements the P2.4 transmittance coverage compositor (with C2 & C3):
//  1. Remove superseded "state" items (DispSuperseded); NEVER supersede "grain".
//  2. Breadth pass: top 8 groups by best member get L1 (or L0 if L1 does not fit)
//     using at most 40% of item budget.
//  3. Full-rescan greedy pass: repeatedly apply the feasible (i, L') upgrade
//     maximizing T_i * sum_f w_f * (U_f_after - U_f_before) / deltaCost, where
//     occlusion rho_ij applies ONLY for j already placed at L2+ (C3).
//  4. Unplaced non-superseded candidates are DispFolded; Conservation is exact.
func Compose(c []Candidate, w []float64, b Budget) ([]Placement, Conservation) {
	return composeWithLimit(c, w, b, 0)
}

func composeWithLimit(c []Candidate, w []float64, b Budget, maxPlaced int) ([]Placement, Conservation) {
	n := len(c)
	placements := make([]Placement, n)
	placedLevel := make([]int, n)
	superseded := make([]bool, n)
	for i := range c {
		placements[i] = Placement{ID: c[i].ID, Level: -1, Disp: DispFolded}
		placedLevel[i] = -1
		// C2: Supersession applies ONLY to "state" items, NEVER to "grain" or "session".
		if c[i].Kind == "state" && c[i].SupersededBy != "" {
			superseded[i] = true
			placements[i].Disp = DispSuperseded
		}
	}

	numFacets := 0
	for i := range c {
		if len(c[i].R) > numFacets {
			numFacets = len(c[i].R)
		}
	}
	weights := slices.Clone(w)
	if len(weights) < numFacets {
		weights = make([]float64, numFacets)
		if numFacets == 1 {
			weights[0] = 0.25
		} else if numFacets > 1 {
			fExplicit := numFacets - 1
			for f := 0; f < fExplicit; f++ {
				weights[f] = 1.0 / float64(fExplicit)
			}
			weights[fExplicit] = 0.25
		}
	}

	byteOnly := b.Tokens == 0 && b.Bytes > 0
	used := Budget{}
	breadthCap := Budget{
		Tokens: (b.Tokens * 40) / 100,
		Bytes:  (b.Bytes * 40) / 100,
	}

	// Step 2: Breadth pass over top 8 groups by best non-superseded member.
	type groupBest struct {
		group string
		idx   int
		rank  float64
	}
	groupMap := make(map[string]groupBest, n)
	for i := range c {
		if superseded[i] {
			continue
		}
		g := c[i].Group
		if g == "" {
			g = c[i].ID
		}
		cur, ok := groupMap[g]
		if !ok ||
			quantizeScore(c[i].Rank) > quantizeScore(cur.rank) ||
			(quantizeScore(c[i].Rank) == quantizeScore(cur.rank) && c[i].ID < c[cur.idx].ID) {
			groupMap[g] = groupBest{group: g, idx: i, rank: c[i].Rank}
		}
	}
	groups := make([]groupBest, 0, len(groupMap))
	for _, gb := range groupMap {
		groups = append(groups, gb)
	}
	slices.SortFunc(groups, func(a, b groupBest) int {
		qa, qb := quantizeScore(a.rank), quantizeScore(b.rank)
		if qa != qb {
			if qa > qb {
				return -1
			}
			return 1
		}
		if a.group != b.group {
			return strings.Compare(a.group, b.group)
		}
		return strings.Compare(c[a.idx].ID, c[b.idx].ID)
	})
	// Precompute pairwise shingle Jaccard >= 0.6 lazily on demand (symmetric).
	type pairKey struct{ a, b int }
	rhoCache := map[pairKey]float64{}
	getRho := func(i, j int) float64 {
		if i == j {
			return 0
		}
		if len(c[i].Shingles) == 0 || len(c[j].Shingles) == 0 {
			return 0
		}
		a, bb := i, j
		if a > bb {
			a, bb = bb, a
		}
		pk := pairKey{a, bb}
		if v, ok := rhoCache[pk]; ok {
			return v
		}
		jac := ShingleJaccard(c[i].Shingles, c[j].Shingles)
		if jac < 0.6 {
			jac = 0
		}
		rhoCache[pk] = jac
		return jac
	}

	breadthMax := 8
	if maxPlaced > 0 && maxPlaced < breadthMax {
		breadthMax = maxPlaced
	}

	// Lock 3 R2-P1-B: Novelty-aware breadth slot allocation (keeps maxPlaced budget
	// protection without letting near-duplicates or redundant single-facet items crowd
	// out novel / uncovered-facet groups before backfill).
	numExplicitFacets := 0
	if numFacets > 1 {
		numExplicitFacets = numFacets - 1
	}
	coveredExplicitFacets := make([]bool, numExplicitFacets)
	addsNewExplicitFacet := func(idx int) bool {
		for f := 0; f < numExplicitFacets; f++ {
			if weights[f] > 0 && f < len(c[idx].R) && c[idx].R[f] > 0 && !coveredExplicitFacets[f] {
				return true
			}
		}
		return false
	}

	placedCount := 0
	var selectedBreadth []int
	isNearDupOfBreadth := func(idx int) bool {
		for _, prevIdx := range selectedBreadth {
			if getRho(idx, prevIdx) > 0 {
				return true
			}
		}
		return false
	}
	anyLaterAddsNewFacet := func(startPos int) bool {
		for k := startPos + 1; k < len(groups); k++ {
			candIdx := groups[k].idx
			if addsNewExplicitFacet(candIdx) && !isNearDupOfBreadth(candIdx) {
				return true
			}
		}
		return false
	}
	tryPlaceBreadth := func(idx int) bool {
		for _, lvl := range []int{1, 0} {
			cost := c[idx].Cost[lvl]
			if lvl > 0 && cost.IsZero() {
				continue
			}
			nextUsed := budgetAdd(used, cost)
			if breadthCap.Fits(nextUsed.Tokens, nextUsed.Bytes) && b.Fits(nextUsed.Tokens, nextUsed.Bytes) {
				placedLevel[idx] = lvl
				used = nextUsed
				placedCount++
				selectedBreadth = append(selectedBreadth, idx)
				for f := 0; f < numExplicitFacets; f++ {
					if f < len(c[idx].R) && c[idx].R[f] > 0 {
						coveredExplicitFacets[f] = true
					}
				}
				return true
			}
		}
		return false
	}

	var deferred []groupBest
	for gi, gb := range groups {
		if placedCount >= breadthMax {
			break
		}
		if isNearDupOfBreadth(gb.idx) {
			deferred = append(deferred, gb)
			continue
		}
		if len(selectedBreadth) > 0 && numExplicitFacets > 0 && !addsNewExplicitFacet(gb.idx) && anyLaterAddsNewFacet(gi) {
			deferred = append(deferred, gb)
			continue
		}
		tryPlaceBreadth(gb.idx)
	}
	// Backfill deferred groups in rank order only if breadth slots remain.
	for _, gb := range deferred {
		if placedCount >= breadthMax {
			break
		}
		tryPlaceBreadth(gb.idx)
	}

	// Helper: compute current coverage product prodNot[f] = prod_k (1 - q[L_k] * r_kf).
	prodNot := make([]float64, numFacets)
	recomputeProdNot := func() {
		for f := 0; f < numFacets; f++ {
			p := 1.0
			for k := 0; k < n; k++ {
				lvl := placedLevel[k]
				if lvl < 0 || f >= len(c[k].R) {
					continue
				}
				r := c[k].R[f]
				if r <= 0 {
					continue
				}
				if r > 1 {
					r = 1
				}
				p *= 1.0 - compositorLevelQuality[lvl]*r
			}
			prodNot[f] = p
		}
	}

	// Step 3: Full-rescan greedy marginal-gain-per-token loop (P2.4 step 4).
	for {
		recomputeProdNot()

		// Collect indices currently at L2+ for C3 transmittance T_i.
		var l2Plus []int
		for j := 0; j < n; j++ {
			if placedLevel[j] >= 2 {
				l2Plus = append(l2Plus, j)
			}
		}

		bestIdx := -1
		bestLvl := -1
		bestGain := 0.0
		bestGainQ := int64(0)

		for i := 0; i < n; i++ {
			if superseded[i] {
				continue
			}
			curLvl := placedLevel[i]
			if curLvl >= 3 {
				continue
			}
			// Lock 3 B5: Respect maxPlaced cap so items that would be truncated
			// cannot consume budget away from items that will actually be shown.
			if maxPlaced > 0 && curLvl < 0 && placedCount >= maxPlaced {
				continue
			}
			// Compute T_i = prod_{j != i, L_j >= 2} (1 - rho_ij) (C3).
			trans := 1.0
			for _, j := range l2Plus {
				if j == i {
					continue
				}
				if rho := getRho(i, j); rho > 0 {
					trans *= 1.0 - rho
				}
			}
			if trans <= 0 {
				continue
			}
			curCost := candidateCostAt(c[i], curLvl)

			for nextLvl := curLvl + 1; nextLvl <= 3; nextLvl++ {
				nextCost := c[i].Cost[nextLvl]
				// A zero Cost[nextLvl] for nextLvl > 0 signals that level is unavailable.
				if nextLvl > 0 && nextCost.IsZero() {
					continue
				}
				delta := budgetDiff(nextCost, curCost)
				candUsed := budgetAdd(used, delta)
				if !b.Fits(candUsed.Tokens, candUsed.Bytes) {
					continue
				}

				// Compute sum_f w_f * (U_f_after - U_f_before).
				deltaU := 0.0
				qCur := 0.0
				if curLvl >= 0 {
					qCur = compositorLevelQuality[curLvl]
				}
				qNext := compositorLevelQuality[nextLvl]
				for f := 0; f < numFacets; f++ {
					if f >= len(c[i].R) || weights[f] <= 0 {
						continue
					}
					r := c[i].R[f]
					if r <= 0 {
						continue
					}
					if r > 1 {
						r = 1
					}
					oldFactor := 1.0 - qCur*r
					newFactor := 1.0 - qNext*r
					var diffF float64
					if oldFactor > 1e-12 {
						// U_after - U_before = prodNot[f] * (1 - newFactor/oldFactor)
						diffF = prodNot[f] * (1.0 - newFactor/oldFactor)
					} else {
						// Compute exact product excluding i.
						pOther := 1.0
						for k := 0; k < n; k++ {
							if k == i || placedLevel[k] < 0 || f >= len(c[k].R) {
								continue
							}
							rk := min(1.0, max(0.0, c[k].R[f]))
							pOther *= 1.0 - compositorLevelQuality[placedLevel[k]]*rk
						}
						diffF = pOther * (oldFactor - newFactor)
					}
					if diffF > 0 {
						deltaU += weights[f] * diffF
					}
				}
				if deltaU <= 0 {
					continue
				}
				gain := trans * deltaU / budgetDenom(delta, byteOnly)
				if gain <= 0 {
					continue
				}
				gainQ := quantizeScore(gain)
				better := false
				if bestIdx < 0 || gainQ > bestGainQ {
					better = true
				} else if gainQ == bestGainQ {
					if quantizeScore(c[i].Rank) != quantizeScore(c[bestIdx].Rank) {
						better = quantizeScore(c[i].Rank) > quantizeScore(c[bestIdx].Rank)
					} else if c[i].ID != c[bestIdx].ID {
						better = c[i].ID < c[bestIdx].ID
					} else {
						better = nextLvl < bestLvl
					}
				}
				if better {
					bestIdx = i
					bestLvl = nextLvl
					bestGain = gain
					bestGainQ = gainQ
				}
			}
		}

		if bestIdx < 0 || bestGain <= 0 {
			break
		}
		wasUnplaced := placedLevel[bestIdx] < 0
		delta := budgetDiff(c[bestIdx].Cost[bestLvl], candidateCostAt(c[bestIdx], placedLevel[bestIdx]))
		used = budgetAdd(used, delta)
		placedLevel[bestIdx] = bestLvl
		if wasUnplaced {
			placedCount++
		}
	}

	cons := Conservation{Activated: n}
	for i := range c {
		if superseded[i] {
			placements[i].Level = -1
			placements[i].Disp = DispSuperseded
			cons.Superseded++
			continue
		}
		if placedLevel[i] >= 0 {
			placements[i].Level = placedLevel[i]
			placements[i].Disp = DispShown
			cons.Shown++
		} else {
			placements[i].Level = -1
			placements[i].Disp = DispFolded
			cons.Folded++
		}
	}
	return placements, cons
}
