package bio

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func sb3StateEntry(id, subjectKey, keyBy, keyGiven, title, body, ts string) EntryV4 {
	return EntryV4{
		ID:          id,
		HK:          strings.TrimPrefix(id, "k-"),
		ContentHex:  "01",
		EOpJCS:      id,
		ContentJCS:  id,
		Kind:        "decision",
		TemporalLaw: "state",
		Topic:       "infra",
		SubjectKey:  subjectKey,
		KeyBy:       keyBy,
		KeyGiven:    keyGiven,
		Title:       title,
		Body:        body,
		EventTime:   EventTime{Time: ts, Basis: "exact"},
		RecordedAt:  ts,
		Provenance:  "told:human",
		SourceType:  "told",
	}
}

func TestR5HistoricalKeyGivenNeverRebridges(t *testing.T) {
	// Historical forward canon: key_given="db.pw", subject_key="database.password".
	histFwd := sb3StateEntry("k-r5-fwd", "database.password", "canon", "db.pw",
		"db.pw = alpha", "Historical canon entry.", "2026-01-01T00:00:00Z")
	// Historical reverse canon: preferCanonKey chose shorter alias as subject_key.
	histRev := sb3StateEntry("k-r5-rev", "svc.ep", "canon", "service.primary.endpoint",
		"service.primary.endpoint = beta", "Reverse canon entry.", "2026-01-02T00:00:00Z")
	// Attacker forged key_given attempting to bridge two unrelated slots.
	forged := sb3StateEntry("k-r5-forged", "slot.alpha", "given", "slot.beta",
		"slot.alpha = evil", "Forged key_given bridge.", "2026-01-03T00:00:00Z")

	dsu := BuildKeyDSU([]EntryV4{histFwd, histRev, forged}, AmendOverlay{})
	if dsu.Canonical("db.pw") == dsu.Canonical("database.password") {
		t.Fatalf("R5 FAILED: historical key_given re-bridged db.pw and database.password (%q)", dsu.Canonical("db.pw"))
	}
	if dsu.Canonical("svc.ep") == dsu.Canonical("service.primary.endpoint") {
		t.Fatalf("R5 FAILED: reverse historical key_given re-bridged svc.ep and service.primary.endpoint")
	}
	if dsu.Canonical("slot.alpha") == dsu.Canonical("slot.beta") {
		t.Fatalf("R5 FAILED: forged key_given bridged unrelated slots slot.alpha and slot.beta")
	}

	// slotKeyOf restores historical key_by="canon" entries to key_given, while
	// key_by="given" entries stay on subject_key.
	if got := slotKeyOf(histFwd, AmendOverlay{}); got != "db.pw" {
		t.Fatalf("slotKeyOf(histFwd) = %q, want db.pw", got)
	}
	if got := slotKeyOf(histRev, AmendOverlay{}); got != "service.primary.endpoint" {
		t.Fatalf("slotKeyOf(histRev) = %q, want service.primary.endpoint", got)
	}
	if got := slotKeyOf(forged, AmendOverlay{}); got != "slot.alpha" {
		t.Fatalf("slotKeyOf(forged) = %q, want slot.alpha", got)
	}
}

func TestFoldEntriesV4K7UsesSlotKeyOf(t *testing.T) {
	// K7: FoldEntriesV4 must group ConflictSubjectKey by slotKeyOf so historical
	// key_by="canon" entries conflict on their restored key_given, not old subject_key.
	eOld := sb3StateEntry("k-k7-1", "db.pw", "given", "", "db.pw = v1", "v1", "2026-01-01T00:00:00Z")
	eCanon := sb3StateEntry("k-k7-2", "database.password", "canon", "db.pw", "db.pw = v2", "v2", "2026-01-02T00:00:00Z")
	eOther := sb3StateEntry("k-k7-3", "database.password", "given", "", "database.password = v3", "v3", "2026-01-03T00:00:00Z")

	fold := FoldEntriesV4([]EntryV4{eOld, eCanon, eOther})
	if !fold.ContestedSet[eOld.ID] || !fold.ContestedSet[eCanon.ID] {
		t.Fatalf("K7 FAILED: expected eOld and eCanon (both slotKeyOf=db.pw) to be contested: %+v", fold.Contested)
	}
	if fold.ContestedSet[eOther.ID] {
		t.Fatalf("K7 FAILED: eOther (database.password) must NOT conflict with historical canon eCanon (db.pw): %+v", fold.ConflictGroups)
	}
}

func TestSB3ConceptAliasNeverMergesSlotDSU(t *testing.T) {
	aliasEntry := sb3StateEntry("k-ca-1", "concept.alias.database.password", "given", "",
		"Alias database.password", "alias: db.pw\n", "2026-01-01T00:00:00Z")
	e1 := sb3StateEntry("k-ca-2", "db.pw", "given", "", "db.pw = one", "one", "2026-01-02T00:00:00Z")
	e2 := sb3StateEntry("k-ca-3", "database.password", "given", "", "database.password = two", "two", "2026-01-03T00:00:00Z")

	entries := []EntryV4{aliasEntry, e1, e2}
	si := BuildSlotIndex(entries, AmendOverlay{})
	if si.FoldRev != FoldRev {
		t.Fatalf("SlotIndex.FoldRev=%d want %d", si.FoldRev, FoldRev)
	}
	if si.EntrySlotKey[e1.ID] == si.EntrySlotKey[e2.ID] {
		t.Fatalf("SB-3 FAILED: concept.alias.* merged slots %q and %q", si.EntrySlotKey[e1.ID], si.EntrySlotKey[e2.ID])
	}
	if si.ShadowFolded[e1.ID] != "" {
		t.Fatalf("SB-3 FAILED: e1 was shadow-folded by concept-aliased e2: %+v", si.ShadowFolded)
	}
	// Write-time key completion must also ignore concept.alias.*!
	comp := CompleteSlotKeyOnWrite(RecordInput{
		Kind: "decision", TemporalLaw: "state", SubjectKey: "db.pw", Title: "db.pw = three",
	}, entries, AmendOverlay{})
	if comp.Key != "db.pw" || comp.KeyBy != "given" {
		t.Fatalf("CompleteSlotKeyOnWrite unexpectedly canonicalized via concept.alias.*: %+v", comp)
	}
}

func TestSlotAttrSynonymsGoldenDigest(t *testing.T) {
	// Locks slotAttrSynonyms table content to FoldRev=2. If slotAttrSynonyms changes,
	// FoldRev MUST be bumped and this golden digest updated deliberately.
	if FoldRev != 2 {
		t.Fatalf("unexpected FoldRev=%d (update golden digest if intentionally bumped)", FoldRev)
	}
	got := slotAttrSynonymsDigest()
	const want = "afc79a7243e5aa57469ebf8426f584be777aaa0aa69d3db04bd064ee95c1f7f6"
	if got != want {
		t.Fatalf("slotAttrSynonyms changed without bumping FoldRev! got=%s want=%s", got, want)
	}
}

func TestConceptGraphSingleHopMultiEdgeAndPeerIsolation(t *testing.T) {
	// Multi-edge: "edge-alias" maps to BOTH "slug-a" and "slug-b" (old map overwrote).
	// 2-hop chain: "a1" -> "slug-a" <- "a2": expanding "a1" must yield "slug-a" ONLY, never "a2"!
	// Process tag "reviewed" must be ignored.
	// Inferred/signal/contested concept.alias.* must be ignored.
	c1 := sb3StateEntry("k-cg-1", "concept.alias.slug-a", "given", "",
		"Alias slug-a", "aliases: edge-alias, a1, a2, reviewed\n", "2026-01-01T00:00:00Z")
	c1.Tags = []string{"reviewed", "draft"}
	c2 := sb3StateEntry("k-cg-2", "concept.alias.slug-b", "given", "",
		"Alias slug-b", "alias: edge-alias\n", "2026-01-02T00:00:00Z")
	c2.Topic = "private-secret"
	cInferred := sb3StateEntry("k-cg-3", "concept.alias.slug-bad", "given", "",
		"Inferred alias", "alias: edge-alias\n", "2026-01-03T00:00:00Z")
	cInferred.SourceType = "inferred"
	cInferred.Provenance = "inferred:agent"

	fold := FoldEntriesV4([]EntryV4{c1, c2, cInferred})
	cg := BuildConceptGraph(fold)
	if !cg.HasEdges() || cg.Digest() == "none" {
		t.Fatalf("expected non-empty ConceptGraph, got digest=%q", cg.Digest())
	}

	// 1. Multi-edge preservation: "edge-alias" expands to BOTH slug-a and slug-b, NOT slug-bad.
	expMulti := cg.Expand([]string{"edge-alias"}, 8)
	gotTerms := make([]string, 0, len(expMulti))
	for _, qt := range expMulti {
		gotTerms = append(gotTerms, qt.Text)
	}
	if !slices.Contains(gotTerms, "slug-a") || !slices.Contains(gotTerms, "slug-b") {
		t.Fatalf("ConceptGraph dropped multi-edge: got %v", gotTerms)
	}
	if slices.Contains(gotTerms, "slug-bad") {
		t.Fatalf("ConceptGraph included untrusted inferred alias: got %v", gotTerms)
	}

	// 2. Strictly single-hop: "a1" -> "slug-a" allowed, "a1" -> "slug-a" -> "a2" FORBIDDEN.
	expHop := cg.Expand([]string{"a1"}, 8)
	for _, qt := range expHop {
		if qt.Text == "a2" || qt.Text == "edge-alias" {
			t.Fatalf("ConceptGraph performed illegal 2-hop expansion from a1: %+v", expHop)
		}
		if qt.Text == "reviewed" || qt.Text == "draft" {
			t.Fatalf("ConceptGraph included process tag %q: %+v", qt.Text, expHop)
		}
	}
	if len(expHop) != 2 || expHop[0].Text != "a1" || !expHop[0].Original || expHop[0].Weight != 1.0 ||
		expHop[1].Text != "slug-a" || expHop[1].Original || expHop[1].Weight != 0.6 || expHop[1].Via != c1.ID {
		t.Fatalf("unexpected single-hop expansion: %+v", expHop)
	}

	// 3. Original terms >= maxTerms (8) -> preserve all originals, 0 expansions.
	eightOrigs := []string{"a1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9"}
	expCap := cg.Expand(eightOrigs, 8)
	if len(expCap) != 9 {
		t.Fatalf("expected all 9 original terms preserved with 0 expansions, got %d: %+v", len(expCap), expCap)
	}
	for _, qt := range expCap {
		if !qt.Original {
			t.Fatalf("unexpected expansion when original count >= maxTerms: %+v", qt)
		}
	}

	// 4. Peer-scoped ConceptGraph MUST NOT leak out-of-scope private-secret concept alias.
	scoped := BuildConceptGraphScoped(fold, AmendOverlay{}, &PeerScope{AllowTopics: []string{"infra"}})
	expScoped := scoped.Expand([]string{"edge-alias"}, 8)
	for _, qt := range expScoped {
		if qt.Text == "slug-b" {
			t.Fatalf("peer-scoped ConceptGraph leaked out-of-scope slug-b: %+v", expScoped)
		}
	}
	if scoped.Digest() == cg.Digest() {
		t.Fatalf("expected scoped ConceptGraph digest to differ from unscoped digest")
	}

	// 5. S2-2 cross-lingual quota preserved ahead of ConceptGraph expansions in BuildQueryPlanWithConceptGraph.
	manyAliases := map[string]string{
		"规则": "c1", "rule-alias-1": "规则", "rule-alias-2": "规则", "rule-alias-3": "规则",
		"rule-alias-4": "规则", "rule-alias-5": "规则", "rule-alias-6": "规则",
	}
	qp := BuildQueryPlanWithConceptGraph("规则", conceptGraphFromMap(manyAliases))
	foundEN := false
	for _, g := range qp.Groups {
		for _, term := range g.Terms {
			if term.Term == "law" || term.Term == "rule" {
				foundEN = true
			}
		}
	}
	if !foundEN {
		t.Fatalf("S2-2 cross-lingual quota starved by ConceptGraph aliases: %+v", qp.Groups)
	}
}

func TestRev2SelfHealAndRollbackMatrix(t *testing.T) {
	// 1. TestRev2AliasHealsSplit & TestRev2AliasRollback
	e1 := sb3StateEntry("k-m-1", "db.pw", "given", "", "db.pw = old", "old", "2026-01-01T00:00:00Z")
	e2 := sb3StateEntry("k-m-2", "database.password", "given", "", "database.password = new", "new", "2026-01-02T00:00:00Z")

	siSplit := BuildSlotIndex([]EntryV4{e1, e2}, AmendOverlay{})
	if len(siSplit.Slots) != 2 || siSplit.ShadowFolded[e1.ID] != "" {
		t.Fatalf("expected 2 separate slots before amend.alias, got slots=%d shadow=%v", len(siSplit.Slots), siSplit.ShadowFolded)
	}

	amHeal := AmendOverlay{AliasGroups: [][]string{{"db.pw", "database.password"}}}
	siHealed := BuildSlotIndex([]EntryV4{e1, e2}, amHeal)
	if len(siHealed.Slots) != 1 || siHealed.ShadowFolded[e1.ID] != e2.ID {
		t.Fatalf("TestRev2AliasHealsSplit FAILED: slots=%d shadow=%v", len(siHealed.Slots), siHealed.ShadowFolded)
	}

	// Rollback (amend removed/superseded): restores split cleanly.
	siRollback := BuildSlotIndex([]EntryV4{e1, e2}, AmendOverlay{})
	if len(siRollback.Slots) != 2 || siRollback.ShadowFolded[e1.ID] != "" {
		t.Fatalf("TestRev2AliasRollback FAILED: slots=%d shadow=%v", len(siRollback.Slots), siRollback.ShadowFolded)
	}

	// 2. TestRev2AmendKeyMovesOnlyTarget
	e3 := sb3StateEntry("k-m-3", "db.pw", "given", "", "db.pw = other", "other", "2026-01-03T00:00:00Z")
	amKey := AmendOverlay{KeyByTarget: map[string]string{e1.ID: "database.password"}}
	siKey := BuildSlotIndex([]EntryV4{e1, e2, e3}, amKey)
	if siKey.EntrySlotKey[e1.ID] != siKey.EntrySlotKey[e2.ID] {
		t.Fatalf("TestRev2AmendKeyMovesOnlyTarget FAILED: e1 not moved to e2 slot")
	}
	if siKey.EntrySlotKey[e3.ID] == siKey.EntrySlotKey[e2.ID] {
		t.Fatalf("TestRev2AmendKeyMovesOnlyTarget FAILED: untouched e3 was moved alongside e1")
	}

	// 3. TestRev2FoldYesNo
	u1 := sb3StateEntry("k-u-1", "", "", "", "cache engine = redis", "redis", "2026-01-01T00:00:00Z")
	u2 := sb3StateEntry("k-u-2", "", "", "", "completely different = valkey", "valkey", "2026-01-02T00:00:00Z")
	amYes := AmendOverlay{FoldByTarget: map[string]FoldDecision{u2.ID: {Yes: []string{u1.ID}}}}
	siYes := BuildSlotIndex([]EntryV4{u1, u2}, amYes)
	if siYes.EntrySlotKey[u1.ID] != siYes.EntrySlotKey[u2.ID] {
		t.Fatalf("TestRev2FoldYesNo FAILED: amend.fold yes did not fold u1 and u2")
	}
	amNo := AmendOverlay{FoldByTarget: map[string]FoldDecision{u2.ID: {No: []string{u1.ID}}}}
	siNo := BuildSlotIndex([]EntryV4{u1, u2}, amNo)
	if siNo.EntrySlotKey[u1.ID] == siNo.EntrySlotKey[u2.ID] {
		t.Fatalf("TestRev2FoldYesNo FAILED: amend.fold no did not separate u1 and u2")
	}

	// 4. TestRev2HistoricalCanonL1Unchanged
	fwd := sb3StateEntry("k-hc-1", "database.password", "canon", "db.pw", "db.pw = x", "x", "2026-01-01T00:00:00Z")
	rev := sb3StateEntry("k-hc-2", "db.pw", "canon", "database.password", "database.password = y", "y", "2026-01-02T00:00:00Z")
	beforeFwd, _ := json.Marshal(fwd)
	beforeRev, _ := json.Marshal(rev)
	siHC := BuildSlotIndex([]EntryV4{fwd, rev}, AmendOverlay{})
	afterFwd, _ := json.Marshal(fwd)
	afterRev, _ := json.Marshal(rev)
	if string(beforeFwd) != string(afterFwd) || string(beforeRev) != string(afterRev) {
		t.Fatal("TestRev2HistoricalCanonL1Unchanged FAILED: L1 entry mutated")
	}
	if siHC.EntrySlotKey[fwd.ID] == siHC.EntrySlotKey[rev.ID] {
		t.Fatalf("TestRev2HistoricalCanonL1Unchanged FAILED: forward & reverse canon collided")
	}
}

func TestP1_13ProtectedKeysRejectedThroughAmendAndMigrate(t *testing.T) {
	// P1-13: amend.key and amend.alias MUST NEVER target or touch protected
	// entity.* or concept.alias.* keys, and SuggestKeyMigrations MUST suppress
	// suggestions aliasing back onto protected keys.
	normal := sb3StateEntry("k-p13-norm", "app.owner", "given", "", "App owner", "owner", "2026-01-01T00:00:00Z")
	tenant := sb3StateEntry("k-p13-ten", "entity.tenant", "given", "", "Tenant alpha", "alpha", "2026-01-01T00:00:01Z")
	polluted := sb3StateEntry("k-p13-pol", "entity.name", "canon", "svc.title", "Service title", "title", "2026-01-01T00:00:02Z")

	amKey := EntryV4{
		ID: "k-p13-amkey", HK: "p13amkey", Kind: "amend", TemporalLaw: "state",
		AmendTarget: normal.ID, AmendKey: "entity.tenant",
		Provenance: "told:human", SourceType: "told",
		EventTime: EventTime{Time: "2026-01-02T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-02T00:00:00Z",
	}
	amAlias := EntryV4{
		ID: "k-p13-amalias", HK: "p13amalias", Kind: "amend", TemporalLaw: "state",
		AmendAlias: []string{"app.owner", "entity.tenant"},
		Provenance: "told:human", SourceType: "told",
		EventTime: EventTime{Time: "2026-01-02T00:00:01Z", Basis: "exact"}, RecordedAt: "2026-01-02T00:00:01Z",
	}
	amConceptAlias := EntryV4{
		ID: "k-p13-amca", HK: "p13amca", Kind: "amend", TemporalLaw: "state",
		AmendAlias: []string{"app.owner", "concept.alias.owner"},
		Provenance: "told:human", SourceType: "told",
		EventTime: EventTime{Time: "2026-01-02T00:00:02Z", Basis: "exact"}, RecordedAt: "2026-01-02T00:00:02Z",
	}

	entries := []EntryV4{normal, tenant, polluted, amKey, amAlias, amConceptAlias}
	ov := ApplyAmendmentsWithGovernance(entries, false)
	if ov.KeyByTarget[normal.ID] == "entity.tenant" {
		t.Fatalf("P1-13 FAILED: ApplyAmendmentsWithGovernance accepted protected amend.key=entity.tenant")
	}
	if len(ov.AliasGroups) != 0 {
		t.Fatalf("P1-13 FAILED: ApplyAmendmentsWithGovernance accepted protected amend.alias: %+v", ov.AliasGroups)
	}

	// Defense-in-depth: even a hand-constructed AmendOverlay cannot merge or remap onto protected keys.
	forged := AmendOverlay{
		KeyByTarget: map[string]string{normal.ID: "entity.tenant"},
		AliasGroups: [][]string{{"app.owner", "entity.tenant"}, {"app.owner", "concept.alias.owner"}},
	}
	if got := slotKeyOf(normal, forged); got != "app.owner" {
		t.Fatalf("P1-13 FAILED: slotKeyOf accepted protected amend.key: got %q", got)
	}
	dsu := BuildKeyDSU([]EntryV4{normal, tenant}, forged)
	if dsu.Canonical("app.owner") == dsu.Canonical("entity.tenant") {
		t.Fatalf("P1-13 FAILED: BuildKeyDSU merged app.owner with entity.tenant")
	}
	if dsu.Canonical("app.owner") == dsu.Canonical("concept.alias.owner") {
		t.Fatalf("P1-13 FAILED: BuildKeyDSU merged app.owner with concept.alias.owner")
	}

	normalSplit := sb3StateEntry("k-p13-normsplit", "service.primary", "canon", "svc.pri", "Service primary", "pri", "2026-01-01T00:00:03Z")
	rep := SuggestKeyMigrations("e2p13test", append(slices.Clone(entries), normalSplit), false)
	sawNormalAmend := false
	sawProtectedPair := false
	for _, it := range rep.SplitPairs {
		if it.OldTargetKey == "service.primary" {
			for _, sg := range it.Suggestions {
				if strings.Contains(sg, "sula-bio amend --alias") {
					sawNormalAmend = true
				}
			}
		}
		if it.OldTargetKey == "entity.name" {
			sawProtectedPair = true
			for _, sg := range it.Suggestions {
				if strings.Contains(sg, "sula-bio amend") {
					t.Fatalf("P1-13 FAILED: SuggestKeyMigrations recommended amend command on protected key: %+v", it)
				}
			}
		}
	}
	if !sawNormalAmend {
		t.Fatalf("P1-13 control FAILED: normal split pair did not emit expected sula-bio amend --alias suggestion: %+v", rep.SplitPairs)
	}
	if !sawProtectedPair {
		t.Fatalf("P1-13 control FAILED: protected split pair missing from report: %+v", rep.SplitPairs)
	}
}

func TestSB3SharedSlotIndexConcurrentCanonicalRace(t *testing.T) {
	// Builds ONE shared *SlotIndex containing deep multi-hop alias chains and hammers
	// si.DSU.Canonical concurrently from 16 goroutines under -race (verifies zero map
	// mutation on read via Freeze + findReadOnly).
	var entries []EntryV4
	var groups [][]string
	for g := 0; g < 16; g++ {
		chain := make([]string, 8)
		for k := 0; k < 8; k++ {
			key := fmt.Sprintf("grp%02d.hop%02d.key", g, k)
			chain[k] = key
			entries = append(entries, sb3StateEntry(
				fmt.Sprintf("k-shared-%02d-%02d", g, k), key, "given", "",
				fmt.Sprintf("Title %d-%d", g, k), "body", fmt.Sprintf("2026-01-%02dT00:00:00Z", (k%28)+1),
			))
		}
		groups = append(groups, chain)
	}
	si := BuildSlotIndex(entries, AmendOverlay{AliasGroups: groups})
	if si == nil || si.DSU == nil {
		t.Fatal("expected non-nil shared SlotIndex and DSU")
	}
	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for iter := 0; iter < 500; iter++ {
				g := (id + iter) % 16
				k := (id*3 + iter) % 8
				got := si.DSU.Canonical(fmt.Sprintf("grp%02d.hop%02d.key", g, k))
				want := si.DSU.Canonical(fmt.Sprintf("grp%02d.hop00.key", g))
				if got != want {
					t.Errorf("concurrent Canonical mismatch: got %q want %q", got, want)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}

func TestQuantizeCacheUpDownAndDeleteAllL3(t *testing.T) {
	ResetRuntimeCaches()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	h, cfg, svc, _ := sb1NewLedger(t, "sb3-cache-test", now)
	ledgerDir := h.Path()

	// Write 35 state entries so quantize disk cache threshold (>=32) is crossed.
	for i := 0; i < 35; i++ {
		if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
			Kind:           "decision",
			TemporalLaw:    "state",
			Topic:          "infra",
			SubjectKey:     fmt.Sprintf("svc.key%02d", i),
			Title:          fmt.Sprintf("svc.key%02d = v%d", i, i),
			Body:           fmt.Sprintf("Value v%d", i),
			SourceType:     "told:human",
			IdempotencyKey: fmt.Sprintf("sb3-q-%02d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Backdate entries/ mtime > 8s so racy-clean window passes.
	oldT := time.Now().Add(-15 * time.Second)
	_ = os.Chtimes(filepath.Join(ledgerDir, "entries"), oldT, oldT)

	entries, err := LoadEntriesCataloged(h, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	fold := FoldEntriesV4(entries)
	govDig, _, err := entryGovDigest(h, cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Write stale @2 (fold_rev=1) cache on disk first, verify automatic upgrade to @3 (fold_rev=2).
	cacheFile := filepath.Join(h.CachePath(), QuantizeCacheFileName)
	legacyV2 := []byte(`{"version":"sula-bio/quantize-cache@2","entity_id":"` + cfg.EntityID + `","ledger_head":"` + LedgerHead(fold.Canonical) + `","alias_digest":"none","slots":{"slots":[]},"shapes":{}}`)
	if err := os.MkdirAll(filepath.Dir(cacheFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cacheFile, legacyV2, 0o600); err != nil {
		t.Fatal(err)
	}

	slots1, shapes1, _ := LoadOrBuildQuantizeCaches(h, cfg, fold.Canonical, govDig, true)
	if slots1 == nil || slots1.FoldRev != FoldRev || len(slots1.Slots) != 35 {
		t.Fatalf("expected upgraded FoldRev=%d with 35 slots, got %+v", FoldRev, slots1)
	}
	rawDisk, err := os.ReadFile(cacheFile)
	if err != nil {
		t.Fatalf("expected @3 disk cache written: %v", err)
	}
	var dc quantizeDiskCache
	if err := json.Unmarshal(rawDisk, &dc); err != nil || dc.Version != QuantizeCacheVersion || dc.FoldRev != FoldRev || dc.GovDigest != govDig {
		t.Fatalf("unexpected persisted @3 cache: err=%v ver=%q rev=%d gov=%q", err, dc.Version, dc.FoldRev, dc.GovDigest)
	}

	// Clear in-memory LRU and verify disk @3 cache hits cleanly, AND invalidates on GovDigest change!
	ResetRuntimeCaches()
	slotsHit, _, _ := LoadOrBuildQuantizeCaches(h, cfg, fold.Canonical, govDig, false)
	if slotsHit == nil || slotsHit.FoldRev != FoldRev || len(slotsHit.Slots) != 35 {
		t.Fatalf("expected disk @3 cache hit with 35 slots, got %+v", slotsHit)
	}
	// Mutating govDigest must miss stale disk cache and rebuild cleanly.
	ResetRuntimeCaches()
	slotsGovMiss, _, _ := LoadOrBuildQuantizeCaches(h, cfg, fold.Canonical, govDig+"-rotated", false)
	if slotsGovMiss == nil || len(slotsGovMiss.Slots) != 35 {
		t.Fatalf("expected rebuild on govDigest mismatch, got %+v", slotsGovMiss)
	}

	// TestDeleteAllL3: remove entire local cache dir and confirm identical World + SlotIndex semantics.
	snapBefore, err := svc.World(h, cfg, WorldOptions{}, true)
	if err != nil {
		t.Fatal(err)
	}
	if snapBefore.FoldRev != FoldRev {
		t.Fatalf("WorldSnapshot.FoldRev=%d want %d", snapBefore.FoldRev, FoldRev)
	}
	ResetRuntimeCaches()
	if err := os.RemoveAll(h.CachePath()); err != nil {
		t.Fatal(err)
	}
	snapAfter, err := svc.World(h, cfg, WorldOptions{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if snapBefore.LedgerHead != snapAfter.LedgerHead ||
		snapBefore.TotalActive != snapAfter.TotalActive ||
		snapBefore.TotalFolded != snapAfter.TotalFolded ||
		snapBefore.FoldRev != snapAfter.FoldRev ||
		len(snapBefore.Topics) != len(snapAfter.Topics) {
		t.Fatalf("TestDeleteAllL3 FAILED: before=%+v after=%+v", snapBefore, snapAfter)
	}
	slotsAfter, shapesAfter, _ := LoadOrBuildQuantizeCaches(h, cfg, fold.Canonical, govDig, false)
	if !maps.Equal(slots1.ByKey, slotsAfter.ByKey) || len(shapes1.Entries) != len(shapesAfter.Entries) {
		t.Fatal("TestDeleteAllL3 FAILED: quantize caches diverged after L3 purge")
	}
}

func TestWorldIndexV5ConceptDigestAndBinaryRoundTrip(t *testing.T) {
	ResetRuntimeCaches()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	h, cfg, svc, _ := sb1NewLedger(t, "sb3-index-v5", now)

	if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "decision", TemporalLaw: "state", Topic: "infra",
		Title: "Tailnet preview active", Body: "Uses tailnet-preview.",
		Concepts: []string{"tailnet-preview"}, SourceType: "told:human", IdempotencyKey: "idx5-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "fact", TemporalLaw: "state", Topic: "taxonomy",
		SubjectKey: "concept.alias.tailnet-direct", Title: "Alias tailnet",
		Body: "alias: tailnet-preview\n", SourceType: "told:human", IdempotencyKey: "idx5-2",
	}); err != nil {
		t.Fatal(err)
	}

	idx, err := svc.RebuildWorldIndex(h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if idx.IndexVersion != "sula-bio/world-index@5" {
		t.Fatalf("expected WorldIndexVersion=sula-bio/world-index@5, got %q", idx.IndexVersion)
	}
	if idx.ConceptDigest == "" || idx.ConceptDigest == "none" {
		t.Fatalf("expected non-empty ConceptDigest on world-index@5, got %q", idx.ConceptDigest)
	}
	if !slices.Contains(idx.Anchors, "concept:tailnet-direct") {
		t.Fatalf("expected concept:tailnet-direct retrieval anchor in world-index@5: %v", idx.Anchors)
	}

	// Verify binary SBWI08 round-trip preserves ConceptDigest.
	ResetRuntimeCaches()
	cached, err := readCachedWorldIndex(h)
	if err != nil {
		t.Fatalf("readCachedWorldIndex: %v", err)
	}
	if cached.ConceptDigest != idx.ConceptDigest {
		t.Fatalf("binary world_index.bin lost ConceptDigest: got %q want %q", cached.ConceptDigest, idx.ConceptDigest)
	}
}

func TestSB3LargeAliasGraphConcurrencyRace(t *testing.T) {
	// 500 amend.alias groups + 1,000 state entries + 200 concept.alias entries under concurrent -race access.
	entries := make([]EntryV4, 0, 1200)
	var aliasGroups [][]string
	for i := 0; i < 500; i++ {
		kA := fmt.Sprintf("svc%03d.primary", i)
		kB := fmt.Sprintf("svc%03d.alias", i)
		aliasGroups = append(aliasGroups, []string{kA, kB})
		entries = append(entries,
			sb3StateEntry(fmt.Sprintf("k-la-a%03d", i), kA, "given", "", fmt.Sprintf("%s = v1", kA), "v1", "2026-01-01T00:00:00Z"),
			sb3StateEntry(fmt.Sprintf("k-la-b%03d", i), kB, "given", "", fmt.Sprintf("%s = v2", kB), "v2", "2026-01-02T00:00:00Z"),
		)
	}
	for i := 0; i < 200; i++ {
		entries = append(entries, sb3StateEntry(
			fmt.Sprintf("k-lc-%03d", i),
			fmt.Sprintf("concept.alias.term-%03d", i), "given", "",
			"Concept alias", fmt.Sprintf("alias: alt-%03d, alt2-%03d\n", i, i), "2026-01-03T00:00:00Z",
		))
	}
	amend := AmendOverlay{AliasGroups: aliasGroups}
	fold := FoldEntriesV4(entries)

	t0 := time.Now()
	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dsu := BuildKeyDSU(fold.Canonical, amend)
			if dsu.Canonical("svc042.primary") != dsu.Canonical("svc042.alias") {
				errs <- fmt.Errorf("alias group 42 not merged")
				return
			}
			cg := BuildConceptGraph(fold)
			if len(cg.Expand([]string{"alt-042"}, 8)) != 2 {
				errs <- fmt.Errorf("concept graph expansion failed for alt-042")
				return
			}
			si := BuildSlotIndex(fold.Canonical, amend)
			if si.FoldRev != FoldRev || len(si.Slots) < 500 {
				errs <- fmt.Errorf("unexpected slot count %d rev %d", len(si.Slots), si.FoldRev)
				return
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	t.Logf("SB-3 large alias graph (500 alias groups + 1200 entries x %d concurrent goroutines) finished in %v", workers, time.Since(t0))
}

func TestSuggestKeyMigrationsUnit(t *testing.T) {
	// Historical canon split pair (db.pw -> database.password) vs still-unified synonym (svc.ver -> svc.version).
	eSplit1 := sb3StateEntry("k-mig-1", "database.password", "canon", "db.pw", "db.pw = a", "a", "2026-01-01T00:00:00Z")
	eSplit2 := sb3StateEntry("k-mig-2", "database.password", "canon", "db.pw", "db.pw = b", "b", "2026-01-02T00:00:00Z")
	eSyn := sb3StateEntry("k-mig-3", "svc.version", "canon", "svc.ver", "svc.ver = 1.2", "1.2", "2026-01-03T00:00:00Z")

	rep := SuggestKeyMigrations("e2aaaaaaaaaaaaaaaaaaaaaaaaaa", []EntryV4{eSplit1, eSplit2, eSyn}, false)
	if rep.FoldRev != FoldRev || rep.HistoricalCanonCount != 3 {
		t.Fatalf("unexpected report header: %+v", rep)
	}
	if len(rep.SplitPairs) != 1 {
		t.Fatalf("expected exactly 1 split pair (synonym svc.ver->svc.version stays unified), got %+v", rep.SplitPairs)
	}
	p := rep.SplitPairs[0]
	if p.RawKey != "db.pw" || p.OldTargetKey != "database.password" || p.EntryCount != 2 {
		t.Fatalf("unexpected split pair: %+v", p)
	}
	if len(p.Suggestions) != 3 || !strings.Contains(p.Suggestions[0], "amend --alias") {
		t.Fatalf("unexpected suggestions: %+v", p.Suggestions)
	}
}
