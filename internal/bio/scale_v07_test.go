package bio

import (
	"context"
	"fmt"
	"github.com/tynvik/sula-bio/internal/redact"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFastFixtureEntry(t *testing.T, ledgerDir string, e EntryV4, key string) {
	t.Helper()
	if key == "" {
		key = e.Title
	}
	if e.KeyNS == "" {
		e.KeyNS = "client"
	}
	if e.TemporalLaw == "" {
		e.TemporalLaw = e.EffectiveTemporalLaw()
	}
	rec, raw, err := BuildEntryV4(BuildEntryV4Input{
		EntityID:       e.EntityID,
		Namespace:      e.KeyNS,
		IdempotencyKey: key,
		Kind:           e.Kind,
		TemporalLaw:    e.TemporalLaw,
		Topic:          e.Topic,
		Title:          e.Title,
		Body:           e.Body,
		EventTime:      e.EventTime,
		RecordedAt:     e.RecordedAt,
		SourceType:     e.SourceType,
		Provenance:     e.Provenance,
		Confidence:     e.Confidence,
		Tags:           e.Tags,
		Concepts:       e.Concepts,
	})
	if err != nil {
		t.Fatalf("BuildEntryV4: %v", err)
	}
	rel := EntryRelPathV4(rec.HK, rec.ContentHex)
	full := filepath.Join(ledgerDir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeFastFixtureSession(t *testing.T, privateDir, entityID, policyID, month, sessionID string, turns []SessionTurn) {
	t.Helper()
	dir := filepath.Join(privateDir, "sessions", month)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var buf []byte
	prevHex := SessionGenesisHashV2(entityID, sessionID)
	for i := range turns {
		tr := turns[i]
		ts, _ := time.Parse(time.RFC3339Nano, tr.Timestamp)
		if ts.IsZero() {
			ts = time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)
		}
		built, line, _, err := buildSessionTurnV2(SessionAppendInput{
			SessionID: sessionID,
			Role:      tr.Role,
			Content:   tr.Content,
			Actor:     tr.Actor,
			Title:     tr.Title,
			Topic:     tr.Topic,
			Timestamp: tr.Timestamp,
			Client:    "bench",
			TurnIndex: i + 1,
		}, entityID, i+1, prevHex, ts, redact.Policy{}, nil)
		if err != nil {
			t.Fatalf("buildSessionTurnV2: %v", err)
		}
		buf = append(buf, line...)
		buf = append(buf, '\n')
		prevHex = strings.TrimPrefix(built.ChainHash, "sha256:")
	}
	if err := os.WriteFile(filepath.Join(dir, sessionID+".jsonl"), buf, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestScaleV07FiftyThousandTurnsAndHygiene(t *testing.T) {
	svc, h, cfg := setupWorldTestLedger(t)
	ctx := context.Background()
	ledgerDir := h.Path()
	baseTime := time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)

	// 1. Add a grounded standing law mentioning CAS & TunnelGuardSpec.
	lawRec, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action:     "add",
		ExpectHead: EmptyLawsHead,
		OpID:       "scale-law-cas",
		Scope:      "core",
		Text:       "All law mutations require CAS head validation via TunnelGuardSpec.",
		Why:        "strict concurrency safety",
	})
	if err != nil {
		t.Fatal(err)
	}

	policy, err := svc.PolicyFor(h)
	if err != nil {
		t.Fatal(err)
	}
	policyID := policy.ID()

	// 2. Seed 1,000 entries (996 synthetic + 4 targeted entries for hygiene, CAS, anti-crowding, and trace).
	topics := []string{"architecture", "networking", "storage", "operations", "release", "security", "indexing", "runtime"}
	for i := 0; i < 996; i++ {
		ts := baseTime.Add(time.Duration(i) * time.Minute).Format(time.RFC3339Nano)
		key := fmt.Sprintf("scale-e-%04d", i)
		e := EntryV4{
			EntityID:    cfg.EntityID,
			KeyNS:       "client",
			Kind:        "fact",
			TemporalLaw: "state",
			Topic:       topics[i%len(topics)],
			Title:       fmt.Sprintf("Synthetic note %04d for subsystem %s", i, topics[i%len(topics)]),
			EventTime:   EventTime{Time: ts, Precision: "exact", Basis: "told"},
			RecordedAt:  ts,
			SourceType:  "told:agent",
			Provenance:  "told:agent",
			Confidence:  "reported",
			Actor:       "bench",
			Body:        fmt.Sprintf("Routine architecture detail #%04d referencing module_%02d and component %d.", i, i%40, i),
		}
		writeFastFixtureEntry(t, ledgerDir, e, key)
	}

	// Targeted entry A (hop=1 for FlClashRouter, bridges via TunnelGuardSpec to Entry B).
	entryA, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "networking",
		Title:          "FlClashRouter failover routing policy",
		Body:           "When `FlClashRouter` reconnects, validate `TunnelGuardSpec` before reopening sockets.",
		SourceType:     "told:human",
		IdempotencyKey: "scale-target-flclash-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Targeted entry B (hop=2 via TunnelGuardSpec, does NOT contain FlClashRouter).
	entryB, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "boundary",
		Topic:          "security",
		Title:          "TunnelGuardSpec strict loopback binding",
		Body:           "`TunnelGuardSpec` mandates loopback-only control listeners with zero external exposure.",
		SourceType:     "told:human",
		IdempotencyKey: "scale-target-tunnel-b",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Targeted entry C (grounded 3-letter acronym CAS in title).
	entryCAS, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		Title:          "CAS protocol invariants for law ledger",
		Body:           "Every law update checks CAS expect_head to prevent lost writes.",
		SourceType:     "told:human",
		IdempotencyKey: "scale-target-cas",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Targeted entry D (no explicit session: evidence, used to benchmark trace suggested_sessions).
	entryTrace, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "indexing",
		Title:          "CompactGraphInterner latency tuning",
		Body:           "Adopted `CompactGraphInterner` to keep derived index size under 15 MiB on 50k turns.",
		SourceType:     "told:human",
		IdempotencyKey: "scale-target-trace",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 3. Seed 2,000 sessions × 25 turns = 50,000 turns!
	const numSessions = 2000
	const turnsPerSession = 25
	genStart := time.Now()
	for sIdx := 0; sIdx < numSessions; sIdx++ {
		month := "2026-11"
		if sIdx >= 1000 {
			month = "2026-12"
		}
		sid := fmt.Sprintf("bench-sess-%04d", sIdx)
		turns := make([]SessionTurn, turnsPerSession)
		sessTopic := topics[sIdx%len(topics)]
		for tIdx := 0; tIdx < turnsPerSession; tIdx++ {
			ts := baseTime.Add(time.Duration(sIdx*30+tIdx) * time.Minute).Format(time.RFC3339Nano)
			role := "user"
			if tIdx%2 == 1 {
				role = "assistant"
			}
			var content string
			title := ""
			if tIdx == 0 {
				title = fmt.Sprintf("Session %04d %s log", sIdx, sessTopic)
			}
			switch {
			case sIdx < 35 && tIdx == 0:
				// 35 distinct hop=1 sessions hammering FlClashRouter to test anti-crowding!
				content = fmt.Sprintf("Live session log #%02d discussing `FlClashRouter` reconnect metrics and socket retry.", sIdx)
			case sIdx == 40 && tIdx == 3:
				// Ungrounded incidental 3-letter uppercase acronym JCL in raw session turn.
				content = "Random build output line mentioning JCL artifact code 42 without any entry or law."
			case sIdx == 41 && tIdx == 2:
				// Redaction markers, noisy hex IDs, timestamps, and UUIDs that must NEVER enter Anchors!
				content = "Leaked token [REDACTED:api_key] [REDACTED:credential] [REDACTED:bearer_token] in agy_b034e5cc90.jsonl file b034e5cc90ab.json at 2026-11-30T12:34:56Z uuid 745b48fc-2efe-4c80-9a78-cb4dc0c3c1c7."
			case sIdx == 42 && tIdx == 4:
				// Matching turn for trace & recall & session search tests.
				title = "CompactGraphInterner scale discussion"
				content = "Confirmed CompactGraphInterner reduces world_index.json from 49 MiB to under 10 MiB."
			default:
				content = fmt.Sprintf("Turn %d of session %04d checking subsystem %s status code %d and cache bucket %d.", tIdx+1, sIdx, sessTopic, (sIdx+tIdx)%97, sIdx%64)
			}
			turns[tIdx] = SessionTurn{
				Timestamp:  ts,
				RecordedAt: ts,
				Role:       role,
				Actor:      "bench",
				Title:      title,
				Topic:      sessTopic,
				Content:    content,
			}
		}
		writeFastFixtureSession(t, h.PrivatePath(), cfg.EntityID, policyID, month, sid, turns)
	}
	t.Logf("generated 1,000 entries + 2,000 sessions (50,000 turns) in %v", time.Since(genStart))

	// 4. Cold build via RebuildWorldIndex (warms both session_catalog@1 and world-index@3).
	coldStart := time.Now()
	idx, err := svc.RebuildWorldIndex(h, cfg)
	coldDur := time.Since(coldStart)
	if err != nil {
		t.Fatalf("RebuildWorldIndex failed: %v", err)
	}
	if idx.IndexVersion != WorldIndexVersion {
		t.Fatalf("expected %s, got %s", WorldIndexVersion, idx.IndexVersion)
	}
	if idx.Stats.IndexedEntries != 1000 || idx.Stats.IndexedSessions != numSessions || idx.Stats.IndexedTurns != numSessions*turnsPerSession {
		t.Fatalf("unexpected index stats: %+v", idx.Stats)
	}

	// Assert world_index.json size < 15 MiB.
	idxPath := filepath.Join(h.CachePath(), worldIndexFileName)
	idxInfo, err := os.Stat(idxPath)
	if err != nil {
		t.Fatalf("stat world_index.json: %v", err)
	}
	idxMiB := float64(idxInfo.Size()) / (1024 * 1024)
	catInfo, err := os.Stat(filepath.Join(h.CachePath(), sessionCatalogFileName))
	if err != nil {
		t.Fatalf("stat session_catalog.json: %v", err)
	}
	catMiB := float64(catInfo.Size()) / (1024 * 1024)
	t.Logf("cold rebuild=%v | world_index.json=%.2f MiB (nodes=%d anchors=%d edges=%d) | session_catalog.json=%.2f MiB",
		coldDur, idxMiB, len(idx.Nodes), len(idx.Anchors), idx.Stats.GraphEdges, catMiB)
	if idxInfo.Size() >= 15<<20 {
		t.Fatalf("world_index.json too large: %.2f MiB (must be < 15 MiB)", idxMiB)
	}

	// 5. Verify Anchor Hygiene: ZERO [REDACTED:...], ZERO hex filenames/IDs, ZERO timestamps/UUIDs!
	for _, a := range idx.Anchors {
		low := strings.ToLower(a)
		if strings.Contains(low, "redacted") ||
			strings.Contains(low, "b034e5cc90") ||
			strings.Contains(low, "745b48fc") ||
			strings.Contains(low, "2026-11-30t") {
			t.Fatalf("anchor hygiene breach: noisy/redacted anchor leaked into world-index@3: %q", a)
		}
	}

	// 6. Verify second LoadOrBuildWorldIndexFromCatalog is 100% cache hit (rebuilt == false)!
	entries, err := EnumerateEntries(h.Root(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	laws, err := ReadLawsTolerant(h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := svc.LoadOrBuildSessionCatalog(h, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	_, rebuilt, err := svc.LoadOrBuildWorldIndexFromCatalog(h, cfg, entries, laws, cat, true)
	if err != nil {
		t.Fatal(err)
	}
	if rebuilt {
		t.Fatalf("expected 100%% cache hit on second LoadOrBuildWorldIndexFromCatalog, got rebuilt=true")
	}

	// 7. Benchmark WARM read latencies on 50,000 turns!

	// 7a. describe (< 150 ms)
	tDesc := time.Now()
	descEntries, err := EnumerateEntries(h.Root(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	descLaws, _ := ReadLawsTolerant(h, cfg)
	sessOverview, _ := ListSessionsCached(h, cfg, descEntries, policy, 3, true)
	descText := DescribeWithSessions(cfg, descEntries, descLaws, "", "", 0, 3072, &sessOverview)
	descDur := time.Since(tDesc)
	if sessOverview.TotalSessions != numSessions || sessOverview.TotalTurns != numSessions*turnsPerSession || !strings.Contains(descText, "## Sessions") {
		t.Fatalf("describe sessions mismatch: total=%d/%d", sessOverview.TotalSessions, sessOverview.TotalTurns)
	}

	// 7b. default recall (< 300 ms)
	tRecall := time.Now()
	recPage, err := svc.RecallV3Cached(h, cfg, RecallOptions{Query: "CompactGraphInterner", Limit: 10}, true)
	recallDur := time.Since(tRecall)
	if err != nil {
		t.Fatal(err)
	}
	if len(recPage.Entries) == 0 || recPage.SessionHitsCount == 0 || len(recPage.SessionHints) == 0 {
		t.Fatalf("recall missed CompactGraphInterner: entries=%d sessHits=%d hints=%d", len(recPage.Entries), recPage.SessionHitsCount, len(recPage.SessionHints))
	}

	// 7c. session search (< 250 ms target)
	tSessSearch := time.Now()
	ssPage, err := svc.SessionSearchCached(h, cfg, SessionSearchOptions{Query: "CompactGraphInterner", Limit: 5}, true)
	sessSearchDur := time.Since(tSessSearch)
	if err != nil || len(ssPage.Hits) == 0 {
		t.Fatalf("session search failed: err=%v hits=%d", err, len(ssPage.Hits))
	}

	// 7d. associate (< 300 ms) + Anti-Crowding verification under default 1,536 B budget!
	tAssoc := time.Now()
	assocRes, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:        []string{"FlClashRouter"},
		Limit:       DefaultAssocLimit,
		BudgetBytes: DefaultAssocBudget,
	}, true)
	assocDur := time.Since(tAssoc)
	if err != nil {
		t.Fatal(err)
	}
	if assocRes.Quiet {
		t.Fatalf("associate(FlClashRouter) unexpectedly quiet")
	}
	foundA, foundB, foundLawOrSess := false, false, false
	for _, it := range assocRes.Items {
		if it.Kind == "entry" && it.ID == entryA.ID {
			foundA = true
		}
		if it.Kind == "entry" && it.ID == entryB.ID {
			foundB = true
		}
		if it.Kind == "session" || (it.Kind == "law" && it.ID == lawRec.ID) {
			foundLawOrSess = true
		}
	}
	if !foundA || !foundB || !foundLawOrSess {
		t.Fatalf("anti-crowding failed under 1536 B budget! foundA=%v foundB(hop=2)=%v foundLawOrSess=%v\nitems:\n%s",
			foundA, foundB, foundLawOrSess, assocRes.Text)
	}

	// 7e. trace without explicit session evidence (< 400 ms)
	tTrace := time.Now()
	trRes, err := svc.TraceCached(h, cfg, TraceOptions{Target: entryTrace.ID}, true)
	traceDur := time.Since(tTrace)
	if err != nil {
		t.Fatal(err)
	}
	if len(trRes.SuggestedSessions) == 0 {
		t.Fatalf("trace failed to suggest CompactGraphInterner session")
	}

	t.Logf("WARM 50k-turn latencies (race=%v): describe=%v | recall=%v | session_search=%v | associate=%v | trace=%v",
		raceDetectorEnabled, descDur, recallDur, sessSearchDur, assocDur, traceDur)

	if !raceDetectorEnabled {
		if descDur >= 150*time.Millisecond {
			t.Errorf("warm describe exceeded 150ms gate: %v", descDur)
		}
		if recallDur >= 300*time.Millisecond {
			t.Errorf("warm recall exceeded 300ms gate: %v", recallDur)
		}
		if assocDur >= 300*time.Millisecond {
			t.Errorf("warm associate exceeded 300ms gate: %v", assocDur)
		}
		if traceDur >= 400*time.Millisecond {
			t.Errorf("warm trace exceeded 400ms gate: %v", traceDur)
		}
	}

	// 8. Verify 3-letter uppercase acronym false-positive protection (JCL quiet, CAS hits)!
	for _, jclCues := range [][]string{{"JCL mainframe batch"}, {"JCL", "mainframe"}} {
		jclRes, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: jclCues}, true)
		if err != nil {
			t.Fatal(err)
		}
		if !jclRes.Quiet || len(jclRes.Items) != 0 {
			t.Fatalf("JCL false positive breached quiet gate for %v: quiet=%v items=%+v", jclCues, jclRes.Quiet, jclRes.Items)
		}
	}
	casRes, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: []string{"CAS protocol"}}, true)
	if err != nil || casRes.Quiet {
		t.Fatalf("grounded acronym CAS should recall cleanly, got quiet=%v err=%v", casRes.Quiet, err)
	}
	foundCAS := false
	for _, it := range casRes.Items {
		if (it.Kind == "entry" && it.ID == entryCAS.ID) || (it.Kind == "law" && it.ID == lawRec.ID) {
			foundCAS = true
		}
	}
	if !foundCAS {
		t.Fatalf("CAS recall missed expected entry/law:\n%s", casRes.Text)
	}

	// 9. Bounded O(1) delta persistence on 50k-turn ledger + forced-stale fallback verification (Q3).
	ResetIndexTelemetry()
	tWrite := time.Now()
	_, err = svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "fact",
		Topic:          "release",
		Title:          "Incremental cache verification note",
		Body:           "Adding one entry should persist a bounded delta without compacting 50k turns.",
		SourceType:     "told:agent",
		IdempotencyKey: "scale-inc-entry-1",
	})
	writeDur := time.Since(tWrite)
	if err != nil {
		t.Fatal(err)
	}
	telAfterWrite := ReadIndexTelemetry()
	if telAfterWrite.BaseCompactions != 0 {
		t.Fatalf("expected 0 base compactions on 50k single write, got %+v", telAfterWrite)
	}
	entries2, _ := EnumerateEntries(h.Root(), cfg)
	metaAfterWrite := InspectWorldIndex(h, cfg, LedgerHead(entries2), laws.Head, cat.SessionsDigest)
	if metaAfterWrite.Stale || !metaAfterWrite.BaseStale || metaAfterWrite.DeltaSegments != 1 {
		t.Fatalf("expected automatic bounded delta freshness on 50k ledger, got: %+v", metaAfterWrite)
	}
	// Verify a warm Associate hits the delta branch (DeltaHits >= 1) without compacting base!
	if _, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: []string{"Incremental"}, Limit: 5}, false); err != nil {
		t.Fatal(err)
	}
	telAfterRead := ReadIndexTelemetry()
	if telAfterRead.BaseCompactions != 0 || telAfterRead.DeltaHits < 1 {
		t.Fatalf("expected delta hit with 0 base compactions on 50k ledger, got %+v", telAfterRead)
	}
	t.Logf("50k-turn single entry write + bounded delta persist (0 compactions, delta_hits=%d): %v (delta_segments=%d base_stale=%v)",
		telAfterRead.DeltaHits, writeDur, metaAfterWrite.DeltaSegments, metaAfterWrite.BaseStale)

	// I4: 64 more consecutive single writes (total 65) on 50k ledger MUST trigger automatic
	// compaction catch-up upon hitting maxDeltaSegments=64 (delta_segments=0, base_stale=false, stale=false)!
	ResetIndexTelemetry()
	t64 := time.Now()
	for w := 2; w <= 65; w++ {
		if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
			Kind:           "fact",
			Topic:          "release",
			Title:          fmt.Sprintf("Delta cap auto-compaction probe #%02d", w),
			Body:           "Testing bounded delta cap automatic compaction catch-up on 50k ledger.",
			SourceType:     "told:agent",
			IdempotencyKey: fmt.Sprintf("scale-inc-entry-%02d", w),
		}); err != nil {
			t.Fatalf("write #%d: %v", w, err)
		}
	}
	dur64 := time.Since(t64)
	tel65 := ReadIndexTelemetry()
	entries65, _ := EnumerateEntries(h.Root(), cfg)
	meta65 := InspectWorldIndex(h, cfg, LedgerHead(entries65), laws.Head, cat.SessionsDigest)
	if tel65.BaseCompactions != 1 || meta65.Stale || meta65.BaseStale || meta65.DeltaSegments != 0 {
		t.Fatalf("I4 VIOLATION: expected automatic compaction catch-up after 65 writes (compactions=1, stale=false, base_stale=false, deltas=0), got tel=%+v meta=%+v", tel65, meta65)
	}
	t.Logf("50k-turn 64 consecutive writes + auto-compaction catch-up at #65: %v (compactions=%d deltas=%d stale=%v)", dur64, tel65.BaseCompactions, meta65.DeltaSegments, meta65.Stale)

	// Forced-stale fallback: remove manifest & base world index files so LoadOrBuildWorldIndexFromCatalog rebuilds from cached catalog.
	_ = os.Remove(filepath.Join(h.CachePath(), indexManifestFileName))
	_ = os.Remove(filepath.Join(h.CachePath(), worldIndexBinFileName))
	_ = os.Remove(filepath.Join(h.CachePath(), worldIndexFileName))
	tInc := time.Now()
	cat2, err := svc.LoadOrBuildSessionCatalog(h, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	_, rebuilt2, err := svc.LoadOrBuildWorldIndexFromCatalog(h, cfg, entries65, laws, cat2, false)
	incDur := time.Since(tInc)
	if err != nil || !rebuilt2 {
		t.Fatalf("forced-stale incremental rebuild failed: rebuilt=%v err=%v", rebuilt2, err)
	}
	t.Logf("forced-stale world-index@3 rebuild after +65 entries (reusing 50k-turn catalog): %v", incDur)
}

func TestV07ReadonlyZeroWriteAndDoctorRawIntegrity(t *testing.T) {
	svc, h, cfg := setupWorldTestLedger(t)
	ctx := context.Background()

	dec, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "security",
		Title:          "Readonly zero-write cache boundary",
		Body:           "Verify `ReadonlyBoundaryProbe` never creates derived caches in readonly mode.",
		SourceType:     "told:human",
		IdempotencyKey: "ro-v07-dec-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "ro-sess-01",
		Role:           "user",
		Title:          "Readonly session probe",
		Topic:          "security",
		Content:        "Checking ReadonlyBoundaryProbe zero-write invariant.",
		IdempotencyKey: "ro-turn-1",
	}); err != nil {
		t.Fatal(err)
	}

	// Remove local/ completely and verify ALL read paths with allowWriteCache=false write ZERO bytes.
	if err := os.RemoveAll(h.CachePath()); err != nil {
		t.Fatal(err)
	}
	policy, err := svc.PolicyFor(h)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := EnumerateEntries(h.Root(), cfg)
	if err != nil {
		t.Fatal(err)
	}

	ov, _ := ListSessionsCached(h, cfg, entries, policy, 5, false)
	if ov.TotalSessions != 1 || ov.TotalTurns != 1 {
		t.Fatalf("readonly ListSessionsCached mismatch: %+v", ov)
	}
	if rp, err := svc.RecallV3Cached(h, cfg, RecallOptions{Query: "ReadonlyBoundaryProbe"}, false); err != nil || len(rp.Entries) == 0 || rp.SessionHitsCount == 0 {
		t.Fatalf("readonly RecallV3Cached failed: %+v err=%v", rp, err)
	}
	if sp, err := svc.SessionSearchCached(h, cfg, SessionSearchOptions{Query: "ReadonlyBoundaryProbe"}, false); err != nil || len(sp.Hits) == 0 {
		t.Fatalf("readonly SessionSearchCached failed: %+v err=%v", sp, err)
	}
	if sh, err := svc.SessionShowCached(h, cfg, SessionShowOptions{Limit: 10}, false); err != nil || sh.TotalCount != 1 {
		t.Fatalf("readonly SessionShowCached failed: %+v err=%v", sh, err)
	}
	if tr, err := svc.TraceCached(h, cfg, TraceOptions{Target: dec.ID}, false); err != nil || len(tr.SuggestedSessions) == 0 {
		t.Fatalf("readonly TraceCached failed: %+v err=%v", tr, err)
	}
	if _, err := svc.World(h, cfg, WorldOptions{}, false); err != nil {
		t.Fatalf("readonly World failed: %v", err)
	}
	if ar, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: []string{"ReadonlyBoundaryProbe"}}, false); err != nil || ar.Quiet {
		t.Fatalf("readonly Associate failed: %+v err=%v", ar, err)
	}
	if _, err := os.Stat(h.CachePath()); !os.IsNotExist(err) {
		t.Fatalf("readonly read paths created local/ cache directory!")
	}

	// Warm caches and verify SessionsDigest matches EnumerateSessionFiles identically.
	cat, err := svc.LoadOrBuildSessionCatalog(h, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	rawRecs, err := EnumerateSessionFiles(h.SessionsRoot(), cfg)
	if err != nil || len(rawRecs) != 1 {
		t.Fatalf("EnumerateSessionFiles failed: %v", err)
	}
	if cat.SessionsDigest != SessionsDigest(rawRecs) {
		t.Fatalf("SessionsDigest mismatch: catalog=%s raw=%s", cat.SessionsDigest, SessionsDigest(rawRecs))
	}

	// Tamper 1 byte inside the session JSONL content (same file size!) while cache is warm.
	// Verify EnumerateSessionFiles (used by sula-bio doctor) STILL catches E_SESSION_CORRUPT via raw SHA-256!
	sessPath := filepath.Join(h.PrivatePath(), rawRecs[0].RelPath)
	origBytes, err := os.ReadFile(sessPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(origBytes), "ReadonlyBoundaryProbe", "ReadonlyBoundaryProbx", 1)
	if len(tampered) != len(origBytes) || tampered == string(origBytes) {
		t.Fatal("failed to craft same-length tampered session line")
	}
	if err := os.WriteFile(sessPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	checked, err := EnumerateSessionFiles(h.SessionsRoot(), cfg)
	if err != nil || len(checked) != 1 || checked[0].Err == nil || ErrorPayload(checked[0].Err).Code != "E_SESSION_CORRUPT" {
		t.Fatalf("doctor raw EnumerateSessionFiles failed to detect tampered session line: err=%v rec=%+v", err, checked)
	}
}

func TestBinaryCacheRoundTripAndInvalidation(t *testing.T) {
	svc, h, cfg := setupWorldTestLedger(t)
	ctx := context.Background()

	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		SourceType:     "told:agent",
		Title:          "Enable FlClash binary postings cache",
		Body:           "Verify world_index.bin and session_postings.bin fast paths stay consistent.",
		IdempotencyKey: "bin-cache-dec-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "sess-bin-1",
		Role:           "user",
		Title:          "FlClash Cache Check",
		Content:        "Investigating EXDEV and FlClash cache latency on macOS.",
		IdempotencyKey: "bin-cache-sess-1",
	}); err != nil {
		t.Fatal(err)
	}

	idx, err := svc.RebuildWorldIndex(h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Both binary sidecars must be present alongside JSON caches.
	for _, fn := range []string{worldIndexFileName, worldIndexBinFileName, sessionCatalogFileName, sessionMetaFileName, sessionPostingsBinFileName} {
		if _, err := os.Stat(filepath.Join(h.CachePath(), fn)); err != nil {
			t.Fatalf("expected derived cache file %s: %v", fn, err)
		}
	}
	// Warm binary read must match JSON index exactly.
	loaded, err := readCachedWorldIndex(h)
	if err != nil {
		t.Fatalf("readCachedWorldIndex: %v", err)
	}
	if loaded.IndexVersion != idx.IndexVersion || len(loaded.Nodes) != len(idx.Nodes) || len(loaded.Anchors) != len(idx.Anchors) {
		t.Fatalf("binary world index mismatch: got nodes=%d anchors=%d want nodes=%d anchors=%d",
			len(loaded.Nodes), len(loaded.Anchors), len(idx.Nodes), len(idx.Anchors))
	}
	// Fast session search must hit EXDEV via session_postings.bin without touching session_catalog.json.
	sp, err := svc.SessionSearchCached(h, cfg, SessionSearchOptions{Query: "EXDEV"}, false)
	if err != nil || len(sp.Hits) == 0 {
		t.Fatalf("expected fast binary postings search to match EXDEV, got %+v err=%v", sp, err)
	}
	// Overwriting world_index.json with a legacy v1 file must immediately invalidate world_index.bin!
	legacy := []byte(`{"index_version":"sula-bio/world-index@1","entity_id":"` + cfg.EntityID + `"}`)
	if err := os.WriteFile(filepath.Join(h.CachePath(), worldIndexFileName), legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	staleCheck, err := readCachedWorldIndex(h)
	if err == nil && staleCheck.IndexVersion == WorldIndexVersion {
		t.Fatalf("expected world_index.bin to invalidate when world_index.json was overwritten")
	}
}

func TestCaseVariantBlackHoleHubSuppressed(t *testing.T) {
	svc, h, cfg := setupWorldTestLedger(t)
	ctx := context.Background()

	policy, err := svc.PolicyFor(h)
	if err != nil {
		t.Fatal(err)
	}
	// Populate >700 session turns mixing macOS and MacOS so capitalization variants
	// have small individual counts (MacOS) alongside a massive primary hub (macOS).
	const totalSessions = 36
	const turnsPerSession = 22
	baseTime := time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC)
	for s := 0; s < totalSessions; s++ {
		sid := fmt.Sprintf("sess-hub-%03d", s)
		turns := make([]SessionTurn, 0, turnsPerSession)
		for k := 1; k <= turnsPerSession; k++ {
			content := fmt.Sprintf("Routine log line %d on macOS workstation.", k)
			if s == 0 && k <= 4 {
				content = fmt.Sprintf("Secondary note %d mentioning MacOS variant.", k)
			}
			ts := baseTime.Add(time.Duration(s*turnsPerSession+k) * time.Minute).Format(time.RFC3339Nano)
			turns = append(turns, SessionTurn{
				Timestamp: ts,
				Role:      "user",
				Actor:     "tester",
				Title:     "Hub test",
				Content:   content,
			})
		}
		writeFastFixtureSession(t, h.PrivatePath(), cfg.EntityID, policy.ID(), "2026-10", sid, turns)
	}
	if _, err := svc.RebuildWorldIndex(h, cfg); err != nil {
		t.Fatal(err)
	}
	ar, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: []string{"macOS"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !ar.Quiet || len(ar.Items) != 0 {
		t.Fatalf("expected ultra-high-degree macOS/MacOS black-hole hub to stay quiet, got quiet=%v items=%+v", ar.Quiet, ar.Items)
	}
}
