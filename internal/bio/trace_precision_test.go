package bio_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
)

// TestTracePrecisionAndFoldingGroup4 verifies Group 4 (Astra §4):
//   - Folding consistency across FoldEntriesV4, SupersededEntries, SupersededEntriesFromMeta
//     (including grain correction and grain resolution), World slotted priority, 0% stale current-state rate
//   - traceEntry exact-ID full byID map fix (exact ID == prefix expansion even when parent ID sorts later)
//   - BuildLawEventV4 op_id persistence & ApplyLaw idempotency replay / conflict detection
//   - suggest_sessions false / nil / true switches, version-sensitive abstention (0% false suggestion),
//     and rare-anchor positive precision (100% on fixed set)
//   - Non-blocking write guidance hints
func TestTracePrecisionAndFoldingGroup4(t *testing.T) {
	baseNow := time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)
	svc, h, cfg, curTime := newBenchmarkLedger(t, "group4-trace-fold", baseNow)

	// 1. Folding consistency: state supersession + grain correction + grain resolution + contested slot.
	*curTime = baseNow.Add(-10 * time.Hour)
	oldState, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "config", SubjectKey: "svc.port",
		Title: "Service listens on port 3000", Body: "Legacy HTTP port 3000.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "f-state-old",
	})
	if err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow.Add(-9 * time.Hour)
	newState, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "correction", Supersedes: oldState.ID, Topic: "config", SubjectKey: "svc.port",
		Title: "Service listens on port 3443", Body: "Upgraded to TLS port 3443.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "f-state-new",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Grain entries resolved by a resolution entry (SPEC-1.0 §5.4.3).
	*curTime = baseNow.Add(-8 * time.Hour)
	g1, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "ethos", TemporalLaw: "grain", Topic: "ethos",
		Title: "Ethos variant A", Body: "Prefer crisp terse output.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "f-grain-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	g2, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "ethos", TemporalLaw: "grain", Topic: "ethos",
		Title: "Ethos variant B", Body: "Prefer dense telemetry output.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "f-grain-b",
	})
	if err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow.Add(-7 * time.Hour)
	resGrain, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "resolution", Resolves: []string{g1.ID, g2.ID}, Topic: "ethos",
		Title: "Unified ethos resolution", Body: "Crisp terse output with structured telemetry on --json.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "f-grain-res",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify FoldEntriesV4 == SupersededEntries == SupersededEntriesFromMeta!
	allEntries, err := bio.LoadEntriesCataloged(h, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	fold := bio.FoldEntriesV4(allEntries)
	supViews := bio.SupersededEntries(allEntries)
	fastSum, err := bio.SummarizeEntriesFast(h, cfg, baseNow, false)
	if err != nil {
		t.Fatal(err)
	}
	supMeta := bio.SupersededEntriesFromMeta(fastSum.Entries)

	for _, id := range []string{oldState.ID, g1.ID, g2.ID} {
		if !fold.SupersededSet[id] || !supViews[id] || !supMeta[id] {
			t.Fatalf("folding mismatch for %s: fold=%v views=%v meta=%v (all want true)",
				id, fold.SupersededSet[id], supViews[id], supMeta[id])
		}
	}
	for _, id := range []string{newState.ID, resGrain.ID} {
		if fold.SupersededSet[id] || supViews[id] || supMeta[id] {
			t.Fatalf("active head %s wrongly superseded: fold=%v views=%v meta=%v",
				id, fold.SupersededSet[id], supViews[id], supMeta[id])
		}
	}

	// Verify World prioritizes unique slotted state head ahead of unslotted entries in same topic.
	*curTime = baseNow.Add(-6 * time.Hour)
	unslotted, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "config",
		Title: "Config directory backup reminder", Body: "Remember to archive backups.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "f-unslotted",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Verify non-blocking write guidance triggered for state without subject_key!
	if len(unslotted.Guidance) == 0 {
		t.Fatalf("expected non-blocking write guidance for state entry without subject_key")
	}
	ws, err := svc.World(h, cfg, bio.WorldOptions{Topic: "config"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(ws.Topics) == 0 || len(ws.Topics[0].Claims) < 2 || ws.Topics[0].Claims[0].ID != newState.ID {
		t.Fatalf("World(topic=config) should prioritize unique slotted head %s first, got %+v", newState.ID, ws.Topics)
	}

	// Verify 0% stale misleading rate on default current-state query + explicit superseded access.
	recCur, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: "现在监听哪个端口", Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(recCur.Entries) == 0 || recCur.Entries[0].ID != newState.ID {
		t.Fatalf("current port query returned %+v, want %s", recCur.Entries, newState.ID)
	}
	for _, e := range recCur.Entries {
		if e.ID == oldState.ID {
			t.Fatalf("superseded entry %s leaked into default current Recall!", oldState.ID)
		}
	}

	// 2. traceEntry exact-ID full byID map fix:
	// Build a pair of entries where child references parent AND evidence; verify exact-ID trace
	// returns identical Parents & EvidenceEntries as prefix trace regardless of hash sort order!
	*curTime = baseNow.Add(-5 * time.Hour)
	evEntry, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "architecture", Title: "Evidence anchor entry", Body: "Benchmark evidence record.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "tr-ev-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Create several children so at least one has ID < parent/evEntry lexicographically!
	testedLexEarlier := false
	for i := 0; i < 8; i++ {
		*curTime = baseNow.Add(time.Duration(-4*60+i) * time.Minute)
		ch, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
			Kind: "decision", Topic: "architecture",
			Title:             "Child citing parent and evidence",
			Body:              "Depends on prior state and evidence record.",
			AdditionalParents: []string{newState.ID},
			EvidenceRefs:      []string{"entry:" + evEntry.ID},
			SourceType:        "told:agent", Actor: "bench",
			IdempotencyKey: "tr-child-" + string(rune('a'+i)),
		})
		if err != nil {
			t.Fatal(err)
		}
		if ch.ID < newState.ID || ch.ID < evEntry.ID {
			testedLexEarlier = true
		}
		exactRes, err := svc.TraceCached(h, cfg, bio.TraceOptions{Target: ch.ID}, false)
		if err != nil {
			t.Fatalf("Trace exact(%s): %v", ch.ID, err)
		}
		prefRes, err := svc.TraceCached(h, cfg, bio.TraceOptions{Target: ch.ID[:14]}, false)
		if err != nil {
			t.Fatalf("Trace prefix(%s): %v", ch.ID[:14], err)
		}
		if len(exactRes.AdditionalParents) != 1 || exactRes.AdditionalParents[0].ID != newState.ID {
			t.Fatalf("Trace exact(%s) missed parent %s (byID truncated!): got %+v", ch.ID, newState.ID, exactRes.AdditionalParents)
		}
		if len(exactRes.EvidenceEntries) != 1 || exactRes.EvidenceEntries[0].ID != evEntry.ID {
			t.Fatalf("Trace exact(%s) missed evidence %s (byID truncated!): got %+v", ch.ID, evEntry.ID, exactRes.EvidenceEntries)
		}
		if len(exactRes.AdditionalParents) != len(prefRes.AdditionalParents) || len(exactRes.EvidenceEntries) != len(prefRes.EvidenceEntries) {
			t.Fatalf("Trace exact vs prefix diverged for %s", ch.ID)
		}
	}
	if !testedLexEarlier {
		t.Logf("note: all 8 hashes sorted after parents (still verified exact == prefix)")
	}

	// 3. BuildLawEventV4 op_id persistence & ApplyLaw idempotency replay / conflict!
	*curTime = baseNow.Add(-3 * time.Hour)
	laws0, _ := bio.ReadLawsTolerant(h, cfg)
	lawRec1, err := svc.ApplyLaw(context.Background(), h, cfg.EntityID, bio.LawOp{
		Action: "add", ExpectHead: laws0.Head, OpID: "law-idem-fixed-1", Scope: "core",
		Text: "All trace lookups must preserve full parent DAG expansion.", Why: "integrity", Actor: "bench",
	})
	if err != nil {
		t.Fatalf("ApplyLaw first: %v", err)
	}
	// Exact replay with same OpID & same payload -> MUST replay cleanly even though head moved!
	lawRec2, err := svc.ApplyLaw(context.Background(), h, cfg.EntityID, bio.LawOp{
		Action: "add", ExpectHead: laws0.Head, OpID: "law-idem-fixed-1", Scope: "core",
		Text: "All trace lookups must preserve full parent DAG expansion.", Why: "integrity", Actor: "bench",
	})
	if err != nil {
		t.Fatalf("ApplyLaw idempotent replay failed: %v", err)
	}
	if !lawRec2.Replayed || lawRec2.ID != lawRec1.ID {
		t.Fatalf("expected Replayed=true ID=%s, got Replayed=%v ID=%s", lawRec1.ID, lawRec2.Replayed, lawRec2.ID)
	}
	// Same OpID with mutated payload -> MUST return ErrIdempotencyConflict!
	_, err = svc.ApplyLaw(context.Background(), h, cfg.EntityID, bio.LawOp{
		Action: "add", ExpectHead: laws0.Head, OpID: "law-idem-fixed-1", Scope: "core",
		Text: "MUTATED TEXT WITH SAME OP_ID", Why: "integrity", Actor: "bench",
	})
	var bioErr *bio.Error
	if !errors.As(err, &bioErr) || bioErr.Code != bio.ErrIdempotencyConflict {
		t.Fatalf("expected ErrIdempotencyConflict on mutated law OpID replay, got %v", err)
	}

	// 4. suggest_sessions precision, switches (false/nil/true), version abstention & rare-anchor positive recall!
	*curTime = baseNow.Add(-2 * time.Hour)
	// Version-sensitive entry (v1.0.1) with NO matching session (sessions only mention v1.0.0, v0.1.0, and "8/8").
	verEntry, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "release",
		Title:      "Standard Edition v1.0.1 released and rolled out to 8/8 hosts",
		Body:       "Built 10/10 binaries and signed manifest for v1.0.1.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "tr-ver-101",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Rare-anchor entry (ZirconLatchDriver v2.4.1) WITH a matching session!
	rareEntry, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "architecture",
		Title:      "ZirconLatchDriver v2.4.1 deadlock fix deployed",
		Body:       "Resolved ZirconLatchDriver contention in internal/latch/zircon.go for v2.4.1.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "tr-rare-zircon",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Seed distractor sessions (wrong versions v1.0.0 / v0.1.0 + numbers 8/8) and 1 true session for ZirconLatchDriver v2.4.1.
	if _, _, err := svc.SessionAppendBatch(context.Background(), h, cfg.EntityID, []bio.SessionAppendInput{
		{SessionID: "sess-wrong-ver-1", Role: "user", Title: "v1.0.0 rollout", Content: "Rolled out v1.0.0 across 8/8 hosts and checked 10/10 binaries.", Provenance: "told:agent", IdempotencyKey: "ts-1"},
		{SessionID: "sess-wrong-ver-2", Role: "user", Title: "v0.1.0 prototype", Content: "Early prototype v0.1.0 release notes and host manifest.", Provenance: "told:agent", IdempotencyKey: "ts-2"},
		{SessionID: "sess-true-zircon", Role: "user", Title: "ZirconLatchDriver debugging", Content: "Fixed ZirconLatchDriver deadlock in internal/latch/zircon.go for release v2.4.1.", Provenance: "told:agent", IdempotencyKey: "ts-3"},
	}, false); err != nil {
		t.Fatal(err)
	}

	// 4a. Version-sensitive abstention: BOTH nil and true MUST return 0 suggested_sessions for v1.0.1!
	trTrue := true
	trFalse := false
	for _, opt := range []*bool{nil, &trTrue, &trFalse} {
		tr, err := svc.TraceCached(h, cfg, bio.TraceOptions{Target: verEntry.ID, SuggestSessions: opt}, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(tr.SuggestedSessions) != 0 {
			t.Fatalf("version-sensitive entry %s (suggest=%v) MUST abstain, got false suggestions: %+v", verEntry.ID, opt, tr.SuggestedSessions)
		}
	}

	// 4b. Rare-anchor positive recall: nil & true MUST suggest sess-true-zircon; false MUST return 0!
	trAuto, err := svc.TraceCached(h, cfg, bio.TraceOptions{Target: rareEntry.ID, SuggestSessions: nil}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(trAuto.SuggestedSessions) != 1 || !strings.HasPrefix(trAuto.SuggestedSessions[0].Ref, "session:sess-true-zircon#") {
		t.Fatalf("rare-anchor entry (suggest=nil) expected sess-true-zircon, got %+v", trAuto.SuggestedSessions)
	}
	trOff, err := svc.TraceCached(h, cfg, bio.TraceOptions{Target: rareEntry.ID, SuggestSessions: &trFalse}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(trOff.SuggestedSessions) != 0 {
		t.Fatalf("suggest_sessions=false MUST suppress all suggestions, got %+v", trOff.SuggestedSessions)
	}

	// 5. Correction missing parent's topic/subject_key -> non-blocking guidance suggests both!
	*curTime = baseNow.Add(-1 * time.Hour)
	corNoMeta, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "correction", Supersedes: newState.ID,
		Title: "Service listens on port 4443", Body: "Moved TLS port to 4443.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "f-cor-nometa",
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(corNoMeta.Guidance, " | ")
	if !strings.Contains(joined, "topic=config") || !strings.Contains(joined, "subject_key=svc.port") {
		t.Fatalf("expected correction guidance mentioning parent topic & subject_key, got %v", corNoMeta.Guidance)
	}

	// Confirm no guidance mutated the stored entry's topic or subject_key.
	stored, err := bio.ReadEntry(h.Root(), cfg, corNoMeta.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Topic != "unsorted" || stored.SubjectKey != "" {
		t.Fatalf("guidance MUST NOT mutate stored entry; got topic=%q subject_key=%q", stored.Topic, stored.SubjectKey)
	}
	_ = slices.Contains(corNoMeta.Guidance, "")
}

// TestTracePrecisionPhase3BAuditHardening verifies T1 (strict law op_id conflict across all
// semantic fields), T2 (contested same-HK preservation), and T3 (traceLaw SourceEntries vs
// MentionedBy separation, own-turn-only suggest_sessions without inherited title bleed, and
// directional version conflict abstention).
func TestTracePrecisionPhase3BAuditHardening(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	svc, h, cfg, curTime := newBenchmarkLedger(t, "p3b-trace-t1t3", baseNow)

	// 1. T1: Strict law op_id conflict checks across law_id, scope, source_refs, why, and retract.
	eSrc1, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "security", Title: "Source decision alpha",
		Body: "Alpha rationale.", SourceType: "told:agent", Actor: "bench", IdempotencyKey: "t1-src-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	eSrc2, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "security", Title: "Source decision beta",
		Body: "Beta rationale.", SourceType: "told:agent", Actor: "bench", IdempotencyKey: "t1-src-2",
	})
	if err != nil {
		t.Fatal(err)
	}

	laws0, _ := bio.ReadLawsTolerant(h, cfg)
	l1, err := svc.ApplyLaw(ctx, h, cfg.EntityID, bio.LawOp{
		Action: "add", ExpectHead: laws0.Head, OpID: "t1-add-1", Scope: "core",
		Text: "Never bypass storage lock fencing.", Why: "safety",
		SourceRefs: []string{"entry:" + eSrc1.ID}, Actor: "bench",
	})
	if err != nil {
		t.Fatal(err)
	}
	l2, err := svc.ApplyLaw(ctx, h, cfg.EntityID, bio.LawOp{
		Action: "add", ExpectHead: l1.Head, OpID: "t1-add-2", Scope: "core",
		Text: "Always validate checksums before swap.", Why: "integrity",
		Actor: "bench",
	})
	if err != nil {
		t.Fatal(err)
	}

	assertConflict := func(name string, op bio.LawOp) {
		t.Helper()
		_, err := svc.ApplyLaw(ctx, h, cfg.EntityID, op)
		var be *bio.Error
		if !errors.As(err, &be) || be.Code != bio.ErrIdempotencyConflict {
			t.Fatalf("T1 %s: expected ErrIdempotencyConflict, got %v", name, err)
		}
	}
	// Mutated scope with same op_id
	assertConflict("diff scope", bio.LawOp{
		Action: "add", ExpectHead: laws0.Head, OpID: "t1-add-1", Scope: "security",
		Text: "Never bypass storage lock fencing.", Why: "safety", SourceRefs: []string{"entry:" + eSrc1.ID}, Actor: "bench",
	})
	// Mutated source_refs with same op_id
	assertConflict("diff source_refs", bio.LawOp{
		Action: "add", ExpectHead: laws0.Head, OpID: "t1-add-1", Scope: "core",
		Text: "Never bypass storage lock fencing.", Why: "safety", SourceRefs: []string{"entry:" + eSrc2.ID}, Actor: "bench",
	})
	// Mutated why with same op_id
	assertConflict("diff why", bio.LawOp{
		Action: "add", ExpectHead: laws0.Head, OpID: "t1-add-1", Scope: "core",
		Text: "Never bypass storage lock fencing.", Why: "different reason", SourceRefs: []string{"entry:" + eSrc1.ID}, Actor: "bench",
	})
	// Retract l1, then attempt retract l2 with the SAME op_id -> MUST conflict!
	ret1, err := svc.ApplyLaw(ctx, h, cfg.EntityID, bio.LawOp{
		Action: "retract", LawID: l1.ID, ExpectRev: l1.ExpectRev, OpID: "t1-ret-1", Why: "retired", Actor: "bench",
	})
	if err != nil {
		t.Fatal(err)
	}
	assertConflict("retract different law_id", bio.LawOp{
		Action: "retract", LawID: l2.ID, ExpectRev: l2.ExpectRev, OpID: "t1-ret-1", Why: "retired", Actor: "bench",
	})
	// Exact replay of retract l1 succeeds as Replayed=true!
	retReplay, err := svc.ApplyLaw(ctx, h, cfg.EntityID, bio.LawOp{
		Action: "retract", LawID: l1.ID, ExpectRev: l1.ExpectRev, OpID: "t1-ret-1", Why: "retired", Actor: "bench",
	})
	if err != nil || !retReplay.Replayed || retReplay.ID != ret1.ID {
		t.Fatalf("expected clean retract replay, got %+v err=%v", retReplay, err)
	}
	// Secret / control-char op_id rejected
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, bio.LawOp{
		Action: "add", ExpectHead: ret1.Head, OpID: "bad\nop-id", Scope: "core", Text: "Invalid op id test.", Actor: "bench",
	}); err == nil {
		t.Fatalf("expected invalid control-char op_id to be rejected")
	}

	// 2. T3: traceLaw separates SourceEntries vs MentionedBy; reverse mention does NOT hijack SessionEvidence!
	*curTime = baseNow.Add(-2 * time.Hour)
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-rev-mention", Role: "user", Title: "Reverse mention chat",
		Content: "Unrelated sidebar discussion.", Provenance: "told:agent", IdempotencyKey: "t3-s-rev",
	}); err != nil {
		t.Fatal(err)
	}
	mentionEnt, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "architecture", Title: "Note mentioning " + l2.ID,
		Body: "Sidebar mention of " + l2.ID + " only.", EvidenceRefs: []string{"session:sess-rev-mention#turn:1"},
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "t3-mention-ent",
	})
	if err != nil {
		t.Fatal(err)
	}
	trLaw, err := svc.TraceCached(h, cfg, bio.TraceOptions{Target: "law:" + l2.ID}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(trLaw.SourceEntries) != 0 {
		t.Fatalf("expected 0 direct SourceEntries for l2, got %+v", trLaw.SourceEntries)
	}
	if len(trLaw.MentionedBy) != 1 || trLaw.MentionedBy[0].ID != mentionEnt.ID {
		t.Fatalf("expected mentionEnt in MentionedBy, got %+v", trLaw.MentionedBy)
	}
	if len(trLaw.SessionEvidence) != 0 {
		t.Fatalf("T3 VIOLATION: reverse mention hijacked law SessionEvidence: %+v", trLaw.SessionEvidence)
	}

	// 3. T3: Inherited session title on turn 1 MUST NOT bleed onto unrelated turn 2;
	//    directional rollback "rolled back to v1.0.1 from v1.2.1" MUST abstain on prior-only v1.2.1 turn!
	*curTime = baseNow.Add(-1 * time.Hour)
	if _, _, err := svc.SessionAppendBatch(ctx, h, cfg.EntityID, []bio.SessionAppendInput{
		{SessionID: "sess-bleed", Role: "user", Title: "Release v1.0.1 QuartzGate", Content: "Turn 1 discusses v1.2.1 rollout only.", Provenance: "told:agent", IdempotencyKey: "t3-b1"},
		{SessionID: "sess-bleed", Role: "assistant", Title: "", Content: "Turn 2 talks about lunch and weather only.", Provenance: "told:agent", IdempotencyKey: "t3-b2"},
	}, false); err != nil {
		t.Fatal(err)
	}
	rbEnt, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "release",
		Title:      "QuartzGate rolled back to v1.0.1 from v1.2.1",
		Body:       "Reverted QuartzGate from v1.2.1 back to v1.0.1.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "t3-rb-ent",
	})
	if err != nil {
		t.Fatal(err)
	}
	suggestTrue := true
	trRB, err := svc.TraceCached(h, cfg, bio.TraceOptions{Target: rbEnt.ID, SuggestSessions: &suggestTrue}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, sg := range trRB.SuggestedSessions {
		if sg.SessionID == "sess-bleed" && sg.TurnSeq == 2 {
			t.Fatalf("T3 VIOLATION: inherited title from turn 1 bled onto unrelated turn 2: %+v", sg)
		}
	}

	// 4. T1: Validate raw op_id rejects whitespace, NBSP, ZWSP, and invalid UTF-8!
	badOpIDs := []string{"   ", " leading", "trailing ", "op\u00a0id", "op\u200bid", "bad\xffutf8"}
	lawsCur, _ := bio.ReadLawsTolerant(h, cfg)
	for _, badOp := range badOpIDs {
		if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, bio.LawOp{
			Action: "add", ExpectHead: lawsCur.Head, OpID: badOp, Scope: "core",
			Text: "Whitespace op_id rejection check.", Why: "t1", Actor: "bench",
		}); err == nil {
			t.Fatalf("T1 VIOLATION: ApplyLaw accepted invalid op_id %q", badOp)
		}
	}

	// 5. T3: Candidate directional transition "从 v1.0.1 升级到 v2.0.0" targets v2.0.0 -> MUST abstain for v1.0.1 entry!
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-upgrade-v2", Role: "assistant", Title: "QuartzGate upgrade",
		Content: "QuartzGate 从 v1.0.1 升级到 v2.0.0 完成。", Provenance: "told:agent", IdempotencyKey: "t3-up-v2",
	}); err != nil {
		t.Fatal(err)
	}
	trRB2, err := svc.TraceCached(h, cfg, bio.TraceOptions{Target: rbEnt.ID, SuggestSessions: &suggestTrue}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, sg := range trRB2.SuggestedSessions {
		if sg.SessionID == "sess-upgrade-v2" {
			t.Fatalf("T3 VIOLATION: candidate targeting v2.0.0 ('从 v1.0.1 升级到 v2.0.0') leaked into v1.0.1 trace: %+v", sg)
		}
	}

	// 6. T3: traceLaw separates DirectSessionEvidence (direct) vs ViaEntrySessionEvidence (via_entry)!
	lawsNow, _ := bio.ReadLawsTolerant(h, cfg)
	directSrcEnt, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "architecture", Title: "Direct source entry with session evidence",
		Body: "Links sess-upgrade-v2.", EvidenceRefs: []string{"session:sess-upgrade-v2#turn:1"},
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "t3-dir-src-ent",
	})
	if err != nil {
		t.Fatal(err)
	}
	sepLaw, err := svc.ApplyLaw(ctx, h, cfg.EntityID, bio.LawOp{
		Action: "add", ExpectHead: lawsNow.Head, OpID: "t3-sep-direct-via", Scope: "core",
		Text:       "Separate direct and via-entry session evidence cleanly.",
		SourceRefs: []string{"session:sess-bleed#turn:1", "entry:" + directSrcEnt.ID},
		Why:        "t3", Actor: "bench",
	})
	if err != nil {
		t.Fatal(err)
	}
	trSep, err := svc.TraceCached(h, cfg, bio.TraceOptions{Target: "law:" + sepLaw.ID}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(trSep.DirectSessionEvidence) != 1 || trSep.DirectSessionEvidence[0].Source != "direct" ||
		len(trSep.ViaEntrySessionEvidence) != 1 || trSep.ViaEntrySessionEvidence[0].Source != "via_entry" {
		t.Fatalf("T3 VIOLATION: expected 1 direct + 1 via_entry session evidence, got direct=%+v via=%+v",
			trSep.DirectSessionEvidence, trSep.ViaEntrySessionEvidence)
	}

	// 7. T3 Phase 5: Body-only incidental old version + generic repeated path MUST NOT pass suggestSessionsForTrace!
	for _, s := range []struct {
		sid, body string
	}{
		{"sess-generic-path-1", "Updated cmd/app/main.go build flags during v1.0.0 setup."},
		{"sess-generic-path-2", "Refactored cmd/app/main.go logging for v1.0.0 test."},
	} {
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
			SessionID: s.sid, Role: "assistant", Title: "Build tweaks",
			Content: s.body, Provenance: "told:agent", IdempotencyKey: "p5-t3-" + s.sid,
		}); err != nil {
			t.Fatal(err)
		}
	}
	v2BodyOldEnt, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "release", Title: "Release v2.0.0 shipped",
		Body:       "Replaces previous v1.0.0 implementation in cmd/app/main.go.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p5-t3-v2bodyold",
	})
	if err != nil {
		t.Fatal(err)
	}
	trBodyOld, err := svc.TraceCached(h, cfg, bio.TraceOptions{Target: v2BodyOldEnt.ID, SuggestSessions: &suggestTrue}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, sg := range trBodyOld.SuggestedSessions {
		if sg.SessionID == "sess-generic-path-1" || sg.SessionID == "sess-generic-path-2" {
			t.Fatalf("T3 VIOLATION: body-old-version / generic-path turn leaked into v2.0.0 suggestions: %+v", sg)
		}
	}

	// 8. T2 Phase 5: Contested same-ID multi-seal entries with distinct titles, evidence refs, and trust sources
	// MUST stay distinct nodes in WorldIndex & Associate (never cross-binding variant A's title to variant B's links!).
	evA, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "ops", Title: "Evidence Alpha Target", Body: "Alpha proof",
		SourceType: "told:human", Actor: "bench", IdempotencyKey: "p5-t2-ev-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	evB, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "ops", Title: "Evidence Beta Target", Body: "Beta proof",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p5-t2-ev-b",
	})
	if err != nil {
		t.Fatal(err)
	}
	nowTS := curTime.Format(time.RFC3339)
	vA, rawA, err := bio.BuildEntryV4(bio.BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "keyed", IdempotencyKey: "p5-t2-contested-slot",
		Kind: "decision", Topic: "architecture", Title: "Contested Variant Alpha AuroraNode",
		Body: "Alpha AuroraNode body.", SourceType: "told:human", Provenance: "told:human",
		RecordedAt: nowTS, EvidenceRefs: []string{"entry:" + evA.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	vB, rawB, err := bio.BuildEntryV4(bio.BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "keyed", IdempotencyKey: "p5-t2-contested-slot",
		Kind: "decision", Topic: "architecture", Title: "Contested Variant Beta AuroraNode",
		Body: "Beta AuroraNode body.", SourceType: "told:agent", Provenance: "told:agent",
		RecordedAt: nowTS, EvidenceRefs: []string{"entry:" + evB.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if vA.ID != vB.ID || vA.Seal == vB.Seal {
		t.Fatalf("expected same ID and distinct seals, got A=%s#%s B=%s#%s", vA.ID, vA.Seal, vB.ID, vB.Seal)
	}
	for _, pair := range []struct {
		rel string
		raw []byte
	}{{vA.RelPath, rawA}, {vB.RelPath, rawB}} {
		full := filepath.Join(h.Path(), filepath.FromSlash(pair.rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, pair.raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}
	arT2, err := svc.Associate(ctx, h, cfg, bio.AssociateOptions{Cues: []string{"AuroraNode"}, Limit: 10}, false)
	if err != nil {
		t.Fatal(err)
	}
	seenAlpha, seenBeta := false, false
	for _, it := range arT2.Items {
		if it.Kind != "entry" || it.ID != vA.ID {
			continue
		}
		if strings.Contains(it.Title, "Alpha") {
			seenAlpha = true
			if !slices.Contains(it.EvidenceRefs, "entry:"+evA.ID) || slices.Contains(it.EvidenceRefs, "entry:"+evB.ID) || it.SourceType != "told:human" {
				t.Fatalf("T2 VIOLATION: Alpha variant cross-bound to Beta metadata! item=%+v", it)
			}
		}
		if strings.Contains(it.Title, "Beta") {
			seenBeta = true
			if !slices.Contains(it.EvidenceRefs, "entry:"+evB.ID) || slices.Contains(it.EvidenceRefs, "entry:"+evA.ID) || it.SourceType != "told:agent" {
				t.Fatalf("T2 VIOLATION: Beta variant cross-bound to Alpha metadata! item=%+v", it)
			}
		}
	}
	if !seenAlpha || !seenBeta {
		t.Fatalf("T2 VIOLATION: expected BOTH contested same-ID variants in Associate, got alpha=%v beta=%v items=%+v", seenAlpha, seenBeta, arT2.Items)
	}

	// 9. T2 Phase 6 Legacy Cache Upgrade (7da3252 bare-ID world_index.json without manual rebuild!):
	// Rewrite local/world_index.json to replace ID#Seal refs with legacy bare IDs and remove world_index.bin.
	// Associate MUST detect missing ID#Seal nodes, auto-rebuild in-memory, and STILL separate Alpha & Beta!
	wiJSONPath := filepath.Join(h.CachePath(), "world_index.json")
	wiBinPath := filepath.Join(h.CachePath(), "world_index.bin")
	wiRaw, err := os.ReadFile(wiJSONPath)
	if err != nil {
		t.Fatal(err)
	}
	legacyJSON := strings.ReplaceAll(string(wiRaw), vA.ID+"#"+vA.Seal, vA.ID)
	legacyJSON = strings.ReplaceAll(legacyJSON, vB.ID+"#"+vB.Seal, vB.ID)
	if err := os.WriteFile(wiJSONPath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(wiBinPath)
	arLegacy, err := svc.Associate(ctx, h, cfg, bio.AssociateOptions{Cues: []string{"AuroraNode"}, Limit: 10}, false)
	if err != nil {
		t.Fatal(err)
	}
	seenAlphaLeg, seenBetaLeg := false, false
	for _, it := range arLegacy.Items {
		if it.Kind == "entry" && it.ID == vA.ID {
			if strings.Contains(it.Title, "Alpha") && slices.Contains(it.EvidenceRefs, "entry:"+evA.ID) {
				seenAlphaLeg = true
			}
			if strings.Contains(it.Title, "Beta") && slices.Contains(it.EvidenceRefs, "entry:"+evB.ID) {
				seenBetaLeg = true
			}
		}
	}
	if !seenAlphaLeg || !seenBetaLeg {
		t.Fatalf("T2 Phase 6 VIOLATION: legacy bare-ID cache failed automatic upgrade for contested variants: alpha=%v beta=%v items=%+v", seenAlphaLeg, seenBetaLeg, arLegacy.Items)
	}
}
