//go:build folddiff

package bio

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
)

// FoldDiffSample records one HMAC-blinded entry sample and its attribution class.
type FoldDiffSample struct {
	ID    string `json:"id"`
	Class string `json:"class"`
}

// FoldDiffCounts holds the 9 exhaustive attribution buckets for rev1 -> rev2 fold diffs.
type FoldDiffCounts struct {
	RevivedState      int `json:"revived_state"`
	ContestedAdded    int `json:"contested_added"`
	ContestedRemoved  int `json:"contested_removed"`
	DueAdded          int `json:"due_added"`
	DueRemoved        int `json:"due_removed"`
	FoldedIntoChanged int `json:"folded_into_changed"`
	UnkeyedReassigned int `json:"unkeyed_reassigned"`
	RehomedGiven      int `json:"rehomed_given"`
	Unattributed      int `json:"unattributed"`
}

// FoldDiffRemovedEdges counts concept and key_given edges dropped in rev2.
type FoldDiffRemovedEdges struct {
	Concept int `json:"concept"`
	Given   int `json:"given"`
}

// FoldDiffLedgerReport is the per-root diff summary emitted by cmd/folddiff.
type FoldDiffLedgerReport struct {
	Root              string               `json:"root"`
	EntityHash        string               `json:"entity_hash,omitempty"`
	Entries           int                  `json:"entries"`
	RemovedEdges      FoldDiffRemovedEdges `json:"removed_edges"`
	KeyedRefinementOK bool                 `json:"keyed_refinement_ok"`
	Diff              FoldDiffCounts       `json:"diff"`
	Samples           []FoldDiffSample     `json:"samples,omitempty"`
}

// BlindFoldDiffValue returns a deterministic HMAC-blinded label for folddiff reports.
func BlindFoldDiffValue(salt []byte, raw string) string {
	return blindFoldDiffID(salt, raw)
}

func blindFoldDiffID(salt []byte, raw string) string {
	mac := hmac.New(sha256.New, salt)
	_, _ = mac.Write([]byte(raw))
	return "h:" + hex.EncodeToString(mac.Sum(nil))[:12]
}

// slotKeyOfRev1 is the frozen FoldRev=1 effective subject key resolver.
func slotKeyOfRev1(e EntryV4, amend AmendOverlay) string {
	if amend.KeyByTarget != nil {
		if ak := strings.TrimSpace(amend.KeyByTarget[e.ID]); ak != "" {
			return ak
		}
	}
	return e.SubjectKey
}

// buildKeyDSURev1 is the frozen FoldRev=1 DSU including concept.alias.* and KeyGiven<->SubjectKey edges.
func buildKeyDSURev1(entries []EntryV4, amend AmendOverlay, conceptAliases map[string]string) (*KeyDSU, map[string]bool, FoldDiffRemovedEdges) {
	dsu := NewKeyDSU()
	var removed FoldDiffRemovedEdges
	taintedKeys := map[string]bool{}

	for _, e := range entries {
		if e.Erased || e.Kind == "amend" {
			continue
		}
		k := slotKeyOfRev1(e, amend)
		if k != "" {
			dsu.Union(k, NormalizeSlotKey(k))
		}
		if e.KeyGiven != "" && k != "" {
			if NormalizeSlotKey(e.KeyGiven) != NormalizeSlotKey(k) {
				removed.Given++
				taintedKeys[e.KeyGiven] = true
				taintedKeys[k] = true
			}
			dsu.Union(e.KeyGiven, k)
		}
	}
	for _, grp := range amend.AliasGroups {
		if len(grp) < 2 {
			continue
		}
		base := grp[0]
		dsu.Union(base, NormalizeSlotKey(base))
		for _, other := range grp[1:] {
			dsu.Union(base, other)
			dsu.Union(base, NormalizeSlotKey(other))
		}
	}
	for alias, target := range conceptAliases {
		if subjectPattern.MatchString(alias) && subjectPattern.MatchString(target) {
			removed.Concept++
			taintedKeys[alias] = true
			taintedKeys[target] = true
			dsu.Union(target, alias)
			dsu.Union(NormalizeSlotKey(target), NormalizeSlotKey(alias))
		}
	}

	taintedClasses := map[string]bool{}
	for k := range taintedKeys {
		taintedClasses[dsu.Canonical(k)] = true
	}
	return dsu, taintedClasses, removed
}

func foldEntriesV4Rev1(recs []EntryV4) FoldResult {
	// Rev1 grouped by raw r.SubjectKey instead of slotKeyOf.
	// Build canonical/superseded identically via FoldEntriesV4, then recompute ConflictSubjectKey by r.SubjectKey.
	base := FoldEntriesV4(recs)
	contSet := map[string]bool{}
	var groups []EntryConflictGroup
	for _, g := range base.ConflictGroups {
		if g.Reason != ConflictSubjectKey {
			groups = append(groups, g)
			for _, id := range g.EntryIDs {
				contSet[id] = true
			}
		}
	}
	bySubject := map[string]map[string]bool{}
	for _, r := range base.ActiveEntries {
		if r.EffectiveTemporalLaw() == "state" && r.SubjectKey != "" {
			if bySubject[r.SubjectKey] == nil {
				bySubject[r.SubjectKey] = map[string]bool{}
			}
			bySubject[r.SubjectKey][r.ID] = true
		}
	}
	for _, s := range sortedMapKeys(bySubject) {
		ids := sortedSetKeys(bySubject[s])
		if len(ids) >= 2 {
			for _, id := range ids {
				contSet[id] = true
			}
			groups = append(groups, EntryConflictGroup{
				Reason:   ConflictSubjectKey,
				Key:      s,
				EntryIDs: ids,
			})
		}
	}
	activeIDSet := map[string]bool{}
	for _, id := range base.Active {
		activeIDSet[id] = true
	}
	activeContested := map[string]bool{}
	for id := range contSet {
		if activeIDSet[id] {
			activeContested[id] = true
		}
	}
	base.Contested = sortedSetKeys(activeContested)
	base.ContestedSet = activeContested
	base.ConflictGroups = groups
	return base
}

// CompareFoldRev1To2 compares frozen FoldRev=1 against current FoldRev=2 on the
// same in-memory ledger entries with zero disk writes.
func CompareFoldRev1To2(rootLabel, entityID string, entries []EntryV4, hasControllers bool, now time.Time, salt []byte) FoldDiffLedgerReport {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	fold1 := foldEntriesV4Rev1(entries)
	fold2 := FoldEntriesV4(entries)
	amend := ApplyAmendmentsWithGovernance(fold2.Canonical, hasControllers)
	conceptAliases := ExtractTrustedConceptAliases(fold1)

	dsu1, tainted1, removed := buildKeyDSURev1(fold1.Canonical, amend, conceptAliases)
	dsu2 := BuildKeyDSU(fold2.Canonical, amend)

	sem1 := slotSemantics{
		Rev:   1,
		KeyOf: slotKeyOfRev1,
		DSU:   func([]EntryV4, AmendOverlay) *KeyDSU { return dsu1 },
	}
	si1, _ := buildSlotIndexSem(fold1, amend, hasControllers, false, sem1)
	si2, _ := buildSlotIndexSem(fold2, amend, hasControllers, false, defaultSlotSemantics())

	// P1 key-level refinement check + P1 exception rehomed_given.
	newClassToOld := map[string]string{}
	refinementOK := true
	rehomedEntries := map[string]bool{}
	for _, e := range fold2.Canonical {
		if e.Erased || e.Kind == "amend" || e.EffectiveTemporalLaw() != "state" {
			continue
		}
		k1 := slotKeyOfRev1(e, amend)
		k2 := slotKeyOf(e, amend)
		if k1 == "" || k2 == "" {
			continue
		}
		c1 := dsu1.Canonical(k1)
		c2 := dsu2.Canonical(k2)
		if e.KeyBy == "canon" && e.KeyGiven != "" {
			// Check P1 exception: KeyGiven was not linked to NormalizeSlotKey(KeyGiven) in rev1.
			if dsu1.Canonical(e.KeyGiven) != dsu1.Canonical(NormalizeSlotKey(e.KeyGiven)) {
				rehomedEntries[e.ID] = true
				tainted1[c1] = true
				continue
			}
		}
		if prevOld, exists := newClassToOld[c2]; exists && prevOld != c1 {
			refinementOK = false
		} else {
			newClassToOld[c2] = c1
		}
	}

	isTainted := func(e EntryV4) bool {
		if rehomedEntries[e.ID] {
			return true
		}
		k1 := slotKeyOfRev1(e, amend)
		k2 := slotKeyOf(e, amend)
		if k1 != "" && tainted1[dsu1.Canonical(k1)] {
			return true
		}
		if k2 != "" {
			c2 := dsu2.Canonical(k2)
			if oldC, ok := newClassToOld[c2]; ok && tainted1[oldC] {
				return true
			}
			if tainted1[dsu1.Canonical(k2)] {
				return true
			}
		}
		// Unkeyed entries are attributed ONLY if their rev1 or rev2 assigned slot
		// belonged to a tainted key equivalence class (not blanket removed > 0).
		if k1 == "" && k2 == "" {
			if s1 := si1.EntrySlotKey[e.ID]; s1 != "" && tainted1[dsu1.Canonical(s1)] {
				return true
			}
			if s2 := si2.EntrySlotKey[e.ID]; s2 != "" {
				if oldC, ok := newClassToOld[dsu2.Canonical(s2)]; ok && tainted1[oldC] {
					return true
				}
				if tainted1[dsu1.Canonical(s2)] {
					return true
				}
			}
		}
		return false
	}

	var counts FoldDiffCounts
	var samples []FoldDiffSample
	recordDiff := func(id, class string) {
		switch class {
		case "revived_state":
			counts.RevivedState++
		case "contested_added":
			counts.ContestedAdded++
		case "contested_removed":
			counts.ContestedRemoved++
		case "due_added":
			counts.DueAdded++
		case "due_removed":
			counts.DueRemoved++
		case "folded_into_changed":
			counts.FoldedIntoChanged++
		case "unkeyed_reassigned":
			counts.UnkeyedReassigned++
		case "rehomed_given":
			counts.RehomedGiven++
		case "unattributed":
			counts.Unattributed++
		}
		if len(samples) < 32 {
			samples = append(samples, FoldDiffSample{ID: blindFoldDiffID(salt, id), Class: class})
		}
	}

	// Count rehomed_given entries.
	for _, id := range sortedSetKeys(rehomedEntries) {
		recordDiff(id, "rehomed_given")
	}

	// Compare heads (revived_state), splits/contested (contested_added/removed), and unkeyed reassignment.
	head1 := map[string]bool{}
	split1 := map[string]bool{}
	for _, sl := range si1.Slots {
		head1[sl.Head] = true
		if sl.Split {
			for _, h := range sl.SplitHeads {
				split1[h] = true
			}
		}
	}
	head2 := map[string]bool{}
	split2 := map[string]bool{}
	for _, sl := range si2.Slots {
		head2[sl.Head] = true
		if sl.Split {
			for _, h := range sl.SplitHeads {
				split2[h] = true
			}
		}
	}

	byID := map[string]EntryV4{}
	for _, e := range fold2.Canonical {
		byID[e.ID] = e
	}
	allIDs := sortedMapKeys(byID)
	for _, id := range allIDs {
		e := byID[id]
		if e.Erased || e.Kind == "amend" || e.EffectiveTemporalLaw() != "state" {
			continue
		}
		// Revived state: was shadow-folded in rev1, now a slot head in rev2.
		if si1.ShadowFolded[id] != "" && head2[id] {
			if isTainted(e) {
				recordDiff(id, "revived_state")
			} else {
				recordDiff(id, "unattributed")
			}
		}
		// Contested added / removed (slot split or fold ContestedSet).
		c1 := fold1.ContestedSet[id] || split1[id]
		c2 := fold2.ContestedSet[id] || split2[id]
		if !c1 && c2 {
			if isTainted(e) {
				recordDiff(id, "contested_added")
			} else {
				recordDiff(id, "unattributed")
			}
		} else if c1 && !c2 {
			if isTainted(e) {
				recordDiff(id, "contested_removed")
			} else {
				recordDiff(id, "unattributed")
			}
		}
		// Unkeyed reassignment (P2).
		if slotKeyOfRev1(e, amend) == "" && slotKeyOf(e, amend) == "" {
			if si1.EntrySlotKey[id] != si2.EntrySlotKey[id] {
				if isTainted(e) {
					recordDiff(id, "unkeyed_reassigned")
				} else {
					recordDiff(id, "unattributed")
				}
			}
		}
	}

	// Compare due reviews (due_added, due_removed, folded_into_changed).
	due1List := CollectDueReviewsWithOptions(fold1.Canonical, fold1.SupersededSet, si1.ShadowFolded, now, DueReviewOptions{
		Amend:          amend,
		SlotIndex:      si1,
		ContestedSet:   fold1.ContestedSet,
		HasControllers: hasControllers,
	}, redact.Policy{})
	due2List := CollectDueReviewsWithOptions(fold2.Canonical, fold2.SupersededSet, si2.ShadowFolded, now, DueReviewOptions{
		Amend:          amend,
		SlotIndex:      si2,
		ContestedSet:   fold2.ContestedSet,
		HasControllers: hasControllers,
	}, redact.Policy{})
	due1 := map[string]DueReview{}
	for _, d := range due1List {
		due1[d.ID] = d
	}
	due2 := map[string]DueReview{}
	for _, d := range due2List {
		due2[d.ID] = d
	}
	dueIDs := map[string]bool{}
	for id := range due1 {
		dueIDs[id] = true
	}
	for id := range due2 {
		dueIDs[id] = true
	}
	for _, id := range sortedSetKeys(dueIDs) {
		d1, ok1 := due1[id]
		d2, ok2 := due2[id]
		e := byID[id]
		switch {
		case !ok1 && ok2:
			if isTainted(e) {
				recordDiff(id, "due_added")
			} else {
				recordDiff(id, "unattributed")
			}
		case ok1 && !ok2:
			if isTainted(e) {
				recordDiff(id, "due_removed")
			} else {
				recordDiff(id, "unattributed")
			}
		case ok1 && ok2 && d1.FoldedInto != d2.FoldedInto:
			if isTainted(e) {
				recordDiff(id, "folded_into_changed")
			} else {
				recordDiff(id, "unattributed")
			}
		}
	}

	slices.SortFunc(samples, func(a, b FoldDiffSample) int {
		if n := strings.Compare(a.Class, b.Class); n != 0 {
			return n
		}
		return strings.Compare(a.ID, b.ID)
	})

	return FoldDiffLedgerReport{
		Root:              blindFoldDiffID(salt, rootLabel),
		EntityHash:        blindFoldDiffID(salt, entityID),
		Entries:           len(fold2.Canonical),
		RemovedEdges:      removed,
		KeyedRefinementOK: refinementOK,
		Diff:              counts,
		Samples:           samples,
	}
}
