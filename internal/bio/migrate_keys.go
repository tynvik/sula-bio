package bio

import (
	"fmt"
	"slices"
	"strings"
)

// KeyMigrationPair summarizes historical key_by="canon" entries whose
// slotKeyOf (key_given) no longer merges with their stored subject_key
// under FoldRev=2 (after decoupling concept.alias.* and KeyGiven<->SubjectKey).
type KeyMigrationPair struct {
	RawKey         string   `json:"raw_key"`
	OldTargetKey   string   `json:"old_target_key"`
	EntryCount     int      `json:"entry_count"`
	SampleEntryIDs []string `json:"sample_entry_ids"`
	Suggestions    []string `json:"suggestions"`
}

// KeyMigrationReport is the read-only output of `sula-bio migrate keys --suggest`.
type KeyMigrationReport struct {
	EntityID             string             `json:"entity_id"`
	FoldRev              int                `json:"fold_rev"`
	ScannedEntries       int                `json:"scanned_entries"`
	HistoricalCanonCount int                `json:"historical_canon_count"`
	SplitPairs           []KeyMigrationPair `json:"split_pairs"`
	Text                 string             `json:"text,omitempty"`
}

// SuggestKeyMigrations inspects canonical ledger entries read-only and reports
// historical key_by="canon" entries whose key_given and stored subject_key now
// live in separate FoldRev=2 DSU equivalence classes. Never writes to disk.
//
// Per K8: KeyCompletionResult.FoldedPrev was never persisted to L1 supersedes,
// so no `amend.fold="no:<id>"` recommendation is generated for FoldedPrev.
func SuggestKeyMigrations(entityID string, entries []EntryV4, hasControllers bool) KeyMigrationReport {
	fold := FoldEntriesV4(entries)
	amend := ApplyAmendmentsWithGovernance(fold.Canonical, hasControllers)
	dsu := BuildKeyDSU(fold.Canonical, amend)

	type pairKey struct{ raw, target string }
	grouped := map[pairKey][]string{}
	histCanon := 0

	for _, e := range fold.Canonical {
		if e.Erased || e.Kind == "amend" || e.EffectiveTemporalLaw() != "state" {
			continue
		}
		if e.KeyBy != "canon" || strings.TrimSpace(e.KeyGiven) == "" {
			continue
		}
		histCanon++
		// Already explicitly remapped by amend.key? No suggestion needed.
		if amend.KeyByTarget != nil && strings.TrimSpace(amend.KeyByTarget[e.ID]) != "" {
			continue
		}
		eff := slotKeyOf(e, amend)
		orig := strings.TrimSpace(e.SubjectKey)
		if eff == "" || orig == "" || eff == orig {
			continue
		}
		if dsu.Canonical(eff) == dsu.Canonical(orig) {
			// Still unified via slotAttrSynonyms or active amend.alias.
			continue
		}
		pk := pairKey{raw: eff, target: orig}
		grouped[pk] = append(grouped[pk], e.ID)
	}

	keys := make([]pairKey, 0, len(grouped))
	for pk := range grouped {
		keys = append(keys, pk)
	}
	slices.SortFunc(keys, func(a, b pairKey) int {
		if n := strings.Compare(a.raw, b.raw); n != 0 {
			return n
		}
		return strings.Compare(a.target, b.target)
	})

	pairs := make([]KeyMigrationPair, 0, len(keys))
	for _, pk := range keys {
		ids := grouped[pk]
		slices.Sort(ids)
		samples := ids
		if len(samples) > 5 {
			samples = samples[:5]
		}
		var suggestions []string
		if isProtectedSlotKey(pk.raw) || isProtectedSlotKey(pk.target) {
			// P1-13 / R6: Never suggest aliasing or moving ordinary entries onto reserved entity.* or concept.alias.* keys.
			suggestions = []string{
				fmt.Sprintf("Protected key detected (%q / %q): amend --alias and amend --key onto reserved entity.* or concept.alias.* keys are forbidden; leave separated.", pk.raw, pk.target),
			}
		} else {
			suggestions = []string{
				fmt.Sprintf("If %q and %q are the same slot: sula-bio amend --alias %s,%s", pk.raw, pk.target, pk.raw, pk.target),
				fmt.Sprintf("If only one entry belongs under %q: sula-bio amend --target %s --key %s", pk.target, samples[0], pk.target),
				fmt.Sprintf("If %q and %q are distinct slots: no action required", pk.raw, pk.target),
			}
		}
		pairs = append(pairs, KeyMigrationPair{
			RawKey:         pk.raw,
			OldTargetKey:   pk.target,
			EntryCount:     len(ids),
			SampleEntryIDs: samples,
			Suggestions:    suggestions,
		})
	}

	var b strings.Builder
	fmt.Fprintf(&b, "migrate keys --suggest (fold_rev=%d, scanned=%d, historical_canon=%d, split_pairs=%d)\n",
		FoldRev, len(fold.Canonical), histCanon, len(pairs))
	if len(pairs) == 0 {
		b.WriteString("No split historical canon keys found; no migration action required.\n")
	} else {
		for _, p := range pairs {
			fmt.Fprintf(&b, "\n- %s != %s (%d entries; sample: %s)\n",
				p.RawKey, p.OldTargetKey, p.EntryCount, strings.Join(p.SampleEntryIDs, ", "))
			for _, sg := range p.Suggestions {
				fmt.Fprintf(&b, "  * %s\n", sg)
			}
		}
	}

	return KeyMigrationReport{
		EntityID:             entityID,
		FoldRev:              FoldRev,
		ScannedEntries:       len(fold.Canonical),
		HistoricalCanonCount: histCanon,
		SplitPairs:           pairs,
		Text:                 b.String(),
	}
}
