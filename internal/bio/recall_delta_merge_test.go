package bio

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

// mergeBaseAndDeltaReference is the original per-session inversion, kept as the oracle.
func mergeBaseAndDeltaReference(base *RecallIndex, ov *DeltaOverlay, stats DeltaStats) *EffectiveRecallView {
	// Fast path: valid base and zero delta changes -> reuse base slices read-only!
	if base != nil && len(ov.DroppedFiles) == 0 && len(ov.ReplacedSIDs) == 0 && len(ov.AppendedCards) == 0 {
		return &EffectiveRecallView{
			Cards:    base.Cards,
			BySID:    base.BySID,
			Postings: base.Postings,
			Delta:    stats,
		}
	}

	cardBySID := map[string]SessionCard{}
	postBySID := map[string]map[string]int{}

	if base != nil {
		for docID, c := range base.Cards {
			if ov.ReplacedSIDs[c.SID] || ov.DroppedSIDHint[c.SID] {
				continue
			}
			cardBySID[c.SID] = c
			_ = docID
		}
		for term, list := range base.Postings {
			for _, p := range list {
				if p.DocID < 0 || p.DocID >= len(base.Cards) {
					continue
				}
				sid := base.Cards[p.DocID].SID
				if ov.ReplacedSIDs[sid] || ov.DroppedSIDHint[sid] {
					continue
				}
				pm := postBySID[sid]
				if pm == nil {
					pm = map[string]int{}
					postBySID[sid] = pm
				}
				pm[term] += p.TF
			}
		}
	}

	for sid, dc := range ov.AppendedCards {
		if existing, ok := cardBySID[sid]; ok && !ov.ReplacedSIDs[sid] {
			cardBySID[sid] = MergeCard(existing, dc)
		} else {
			cardBySID[sid] = dc
		}
		if dpm := ov.DeltaPostings[sid]; len(dpm) > 0 {
			pm := postBySID[sid]
			if pm == nil || ov.ReplacedSIDs[sid] {
				pm = make(map[string]int, len(dpm))
				postBySID[sid] = pm
			}
			for term, tf := range dpm {
				pm[term] += tf
			}
		}
	}

	sids := make([]string, 0, len(cardBySID))
	for sid := range cardBySID {
		sids = append(sids, sid)
	}
	slices.Sort(sids)

	cards := make([]SessionCard, 0, len(sids))
	bySID := make(map[string]int, len(sids))
	postings := map[string][]RecallPosting{}
	for docID, sid := range sids {
		bySID[sid] = docID
		cards = append(cards, cardBySID[sid])
		for term, tf := range postBySID[sid] {
			if tf > 0 {
				postings[term] = append(postings[term], RecallPosting{DocID: docID, TF: tf})
			}
		}
	}
	return &EffectiveRecallView{
		Cards:    cards,
		BySID:    bySID,
		Postings: postings,
		Delta:    stats,
	}
}

func TestMergeBaseAndDeltaMatchesReference(t *testing.T) {
	tmpDir := t.TempDir()
	for seed := int64(0); seed < 400; seed++ {
		r := rand.New(rand.NewSource(seed))
		n := r.Intn(40)
		sid := func(i int) string { return fmt.Sprintf("agy-%03d", i) }
		var base *RecallIndex
		if seed%10 != 0 {
			base = &RecallIndex{BySID: map[string]int{}, Postings: map[string][]RecallPosting{}}
			perm := r.Perm(60)[:n]
			if seed%3 != 0 {
				slices.Sort(perm)
			}
			for d, k := range perm {
				base.Cards = append(base.Cards, SessionCard{SID: sid(k), Turns: 1 + r.Intn(9)})
				base.BySID[sid(k)] = d
			}
			for w := 0; w < 25; w++ {
				var list []RecallPosting
				for d := range base.Cards {
					if r.Intn(3) == 0 {
						list = append(list, RecallPosting{DocID: d, TF: 1 + r.Intn(4)})
					}
				}
				if r.Intn(5) == 0 {
					list = append(list, RecallPosting{DocID: len(base.Cards) + 2, TF: 1}, RecallPosting{DocID: -1, TF: 1})
				}
				base.Postings[fmt.Sprintf("w%d", w)] = list
			}
		}
		ov := &DeltaOverlay{ReplacedSIDs: map[string]bool{}, DroppedSIDHint: map[string]bool{}, AppendedCards: map[string]SessionCard{}, DeltaPostings: map[string]map[string]int{}}
		for k := 0; k < 60; k++ {
			switch r.Intn(9) {
			case 0:
				ov.ReplacedSIDs[sid(k)] = true
			case 1:
				ov.DroppedSIDHint[sid(k)] = true
			}
			if r.Intn(6) == 0 {
				ov.AppendedCards[sid(k)] = SessionCard{SID: sid(k), Turns: 1 + r.Intn(3)}
				pm := map[string]int{}
				for w := 0; w < r.Intn(8); w++ {
					pm[fmt.Sprintf("w%d", r.Intn(30))] = r.Intn(3)
				}
				ov.DeltaPostings[sid(k)] = pm
			}
		}
		want := mergeBaseAndDeltaReference(base, ov, DeltaStats{})
		before := fmt.Sprintf("%v", base)
		got := mergeBaseAndDelta(base, ov, DeltaStats{}, false)
		if fmt.Sprintf("%v", base) != before {
			t.Fatalf("seed %d: base index mutated", seed)
		}
		if len(want.Cards) == 0 && len(got.Cards) == 0 {
			want.Cards, got.Cards = nil, nil
		}
		for term, list := range want.Postings { // map iteration order never affects the reference output
			if len(list) == 0 {
				delete(want.Postings, term)
			}
		}
		terms := map[string]struct{}{}
		for w := 0; w < 35; w++ {
			terms[fmt.Sprintf("w%d", w)] = struct{}{}
		}
		for term := range want.Postings {
			terms[term] = struct{}{}
		}
		for term := range got.Postings {
			terms[term] = struct{}{}
		}
		gotPostings := map[string][]RecallPosting{}
		for term := range terms {
			if list := got.LookupPostings(term); len(list) > 0 {
				gotPostings[term] = list
			}
			if gotDF, wantDF := got.DocFreq(term), len(want.Postings[term]); gotDF != wantDF {
				t.Fatalf("seed %d term %q: DocFreq=%d, want %d", seed, term, gotDF, wantDF)
			}
		}
		if !reflect.DeepEqual(want.Cards, got.Cards) || !reflect.DeepEqual(want.BySID, got.BySID) || !reflect.DeepEqual(want.Postings, gotPostings) {
			t.Fatalf("seed %d: merged view differs from reference", seed)
		}

		// Also verify disk-backed LCRPOST2 RecallPostingsReader parity on valid sorted bases.
		if base != nil && seed%3 != 0 && len(base.Cards) > 0 {
			cleanBase := &RecallIndex{
				Cards:    slices.Clone(base.Cards),
				BySID:    base.BySID,
				Postings: map[string][]RecallPosting{},
			}
			compactMap := map[string][]compactPosting{}
			for term, list := range base.Postings {
				cpList := slices.Clone(list)
				filtered := cpList[:0]
				for _, p := range cpList {
					if p.DocID >= 0 && p.DocID < len(base.Cards) && p.TF > 0 {
						filtered = append(filtered, p)
					}
				}
				filtered = normalizePostings(filtered)
				if len(filtered) > 0 {
					cleanBase.Postings[term] = filtered
					cList := make([]compactPosting, len(filtered))
					for i, p := range filtered {
						cList[i] = compactPosting{docID: uint32(p.DocID), tf: uint32(p.TF)}
					}
					compactMap[term] = cList
				}
			}
			pPath := filepath.Join(tmpDir, fmt.Sprintf("postings-%d.bin", seed))
			shaHex, err := writeRecallPostingsV2File(pPath, compactMap)
			if err != nil {
				t.Fatalf("seed %d: writeRecallPostingsV2File: %v", seed, err)
			}
			reader, err := openRecallPostingsReader(pPath, shaHex, len(base.Cards))
			if err != nil {
				t.Fatalf("seed %d: openRecallPostingsReader: %v", seed, err)
			}
			diskBase := &RecallIndex{
				Cards:          slices.Clone(base.Cards),
				BySID:          base.BySID,
				PostingsReader: reader,
			}
			wantDisk := mergeBaseAndDeltaReference(cleanBase, ov, DeltaStats{})
			for term, list := range wantDisk.Postings {
				if len(list) == 0 {
					delete(wantDisk.Postings, term)
				}
			}
			gotDisk := mergeBaseAndDelta(diskBase, ov, DeltaStats{}, false)
			gotDiskPostings := map[string][]RecallPosting{}
			for term := range terms {
				if list := gotDisk.LookupPostings(term); len(list) > 0 {
					gotDiskPostings[term] = list
				}
				if gotDF, wantDF := gotDisk.DocFreq(term), len(wantDisk.Postings[term]); gotDF != wantDF {
					t.Fatalf("seed %d (LCRPOST2) term %q: DocFreq=%d, want %d", seed, term, gotDF, wantDF)
				}
			}
			if !reflect.DeepEqual(wantDisk.Cards, gotDisk.Cards) || !reflect.DeepEqual(wantDisk.BySID, gotDisk.BySID) || !reflect.DeepEqual(wantDisk.Postings, gotDiskPostings) {
				t.Fatalf("seed %d: LCRPOST2 merged view differs from reference", seed)
			}
		}
	}
}
