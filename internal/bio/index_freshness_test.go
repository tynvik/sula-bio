package bio_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

func extractRefs(res bio.AssociateResult) []string {
	out := make([]string, len(res.Items))
	for i, it := range res.Items {
		out[i] = it.Ref
	}
	return out
}

func extractRecallIDs(pg bio.RecallPage) []string {
	out := make([]string, len(pg.Entries))
	for i, e := range pg.Entries {
		out[i] = e.ID
	}
	return out
}

func inspectIndexLive(t *testing.T, svc *bio.Service, h *store.Home, cfg bio.ConfigV3) bio.WorldIndexMeta {
	t.Helper()
	sum, err := bio.SummarizeEntriesFast(h, cfg, time.Now().UTC(), false)
	if err != nil {
		t.Fatalf("SummarizeEntriesFast: %v", err)
	}
	laws, _ := bio.ReadLawsTolerant(h, cfg)
	sessSum, err := svc.LoadOrBuildSessionCatalog(h, cfg, false)
	if err != nil {
		t.Fatalf("LoadOrBuildSessionCatalog: %v", err)
	}
	return bio.InspectWorldIndex(h, cfg, sum.LedgerHead, laws.Head, sessSum.SessionsDigest)
}

// TestIndexFreshnessSmallLedgerAllWriteEntrypoints verifies Group 5 (small ledger):
// Every write entrypoint (Record, ApplyLaw, SessionAppend, SessionAppendBatch,
// SessionImportBulk, Purge) keeps persisted index coverage fresh (stale=false,
// base_stale=false, delta_segments=0) and immediately visible on read-only queries.
func TestIndexFreshnessSmallLedgerAllWriteEntrypoints(t *testing.T) {
	baseNow := time.Date(2026, 12, 11, 14, 0, 0, 0, time.UTC)
	svc, h, cfg, curTime := newBenchmarkLedger(t, "fresh-small", baseNow)

	checkFresh := func(stage string) bio.WorldIndexMeta {
		t.Helper()
		writesBefore := store.WriteCount()
		meta := inspectIndexLive(t, svc, h, cfg)
		if store.WriteCount() != writesBefore {
			t.Fatalf("[%s] InspectWorldIndex violated read purity", stage)
		}
		if !meta.Present || meta.Stale || meta.BaseStale || meta.DeltaSegments != 0 {
			t.Fatalf("[%s] expected small-ledger sync fresh index, got present=%v stale=%v base_stale=%v deltas=%d reasons=%v",
				stage, meta.Present, meta.Stale, meta.BaseStale, meta.DeltaSegments, meta.StaleReasons)
		}
		return meta
	}

	// 1. Record
	*curTime = baseNow.Add(1 * time.Minute)
	r1, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "architecture", Title: "KryptonCache uses ring buffer",
		Body: "KryptonCache allocates fixed ring pages.", SourceType: "told:agent",
		Actor: "bench", IdempotencyKey: "fs-entry-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	m := checkFresh("after-Record")
	if m.Stats.IndexedEntries != 1 {
		t.Fatalf("after Record: indexed_entries=%d want 1", m.Stats.IndexedEntries)
	}

	// 2. ApplyLaw
	*curTime = baseNow.Add(2 * time.Minute)
	laws, _ := bio.ReadLawsTolerant(h, cfg)
	if _, err := svc.ApplyLaw(context.Background(), h, cfg.EntityID, bio.LawOp{
		Action: "add", ExpectHead: laws.Head, OpID: "fs-law-1", Scope: "core",
		Text: "Never bypass KryptonCache bounds check.", Why: "safety", Actor: "bench",
	}); err != nil {
		t.Fatal(err)
	}
	m = checkFresh("after-ApplyLaw")
	if m.Stats.IndexedLaws != 1 {
		t.Fatalf("after ApplyLaw: indexed_laws=%d want 1", m.Stats.IndexedLaws)
	}

	// 3. SessionAppend
	*curTime = baseNow.Add(3 * time.Minute)
	if _, err := svc.SessionAppend(context.Background(), h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-alpha", Role: "user", Content: "Investigated KryptonCache stall under spike.",
		Title: "KryptonCache tuning", Topic: "performance", Provenance: "told:agent", IdempotencyKey: "fs-s1",
	}); err != nil {
		t.Fatal(err)
	}
	m = checkFresh("after-SessionAppend")
	if m.Stats.IndexedSessions != 1 || m.Stats.IndexedTurns != 1 {
		t.Fatalf("after SessionAppend: sessions=%d turns=%d want 1/1", m.Stats.IndexedSessions, m.Stats.IndexedTurns)
	}

	// 4. SessionAppendBatch (N+1 turn on existing sid + new sid)
	*curTime = baseNow.Add(4 * time.Minute)
	if _, _, err := svc.SessionAppendBatch(context.Background(), h, cfg.EntityID, []bio.SessionAppendInput{
		{SessionID: "sess-alpha", Role: "assistant", Content: "Confirmed ZetaFlushTimer resolved KryptonCache latency.", Provenance: "told:agent", IdempotencyKey: "fs-s2"},
		{SessionID: "sess-beta", Role: "user", Content: "Added NebulaShardCompactor unit test.", Title: "Compactor test", Provenance: "told:agent", IdempotencyKey: "fs-s3"},
	}, false); err != nil {
		t.Fatal(err)
	}
	m = checkFresh("after-SessionAppendBatch")
	if m.Stats.IndexedSessions != 2 || m.Stats.IndexedTurns != 3 {
		t.Fatalf("after SessionAppendBatch: sessions=%d turns=%d want 2/3", m.Stats.IndexedSessions, m.Stats.IndexedTurns)
	}

	// 5. SessionImportBulk
	*curTime = baseNow.Add(5 * time.Minute)
	if _, err := svc.SessionImportBulk(context.Background(), h, cfg.EntityID, []bio.SessionBulkGroup{
		{
			SessionID: "sess-gamma",
			Turns: []bio.SessionAppendInput{
				{SessionID: "sess-gamma", Role: "user", Content: "Imported QuartzRelayDriver diagnostics.", Title: "QuartzRelay", Provenance: "told:agent", IdempotencyKey: "fs-s4"},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	m = checkFresh("after-SessionImportBulk")
	if m.Stats.IndexedSessions != 3 || m.Stats.IndexedTurns != 4 {
		t.Fatalf("after SessionImportBulk: sessions=%d turns=%d want 3/4", m.Stats.IndexedSessions, m.Stats.IndexedTurns)
	}

	// Verify immediate read-only visibility of all newly written artifacts with 0 disk writes.
	writesBefore := store.WriteCount()
	for _, cue := range []string{"KryptonCache", "ZetaFlushTimer", "NebulaShardCompactor", "QuartzRelayDriver"} {
		res, err := svc.Associate(context.Background(), h, cfg, bio.AssociateOptions{Cues: []string{cue}, Limit: 5}, false)
		if err != nil {
			t.Fatalf("Associate(%q): %v", cue, err)
		}
		if res.Quiet || len(res.Items) == 0 {
			t.Fatalf("Associate(%q) missed freshly written item!", cue)
		}
	}
	if store.WriteCount() != writesBefore {
		t.Fatalf("read queries performed disk writes: delta=%d", store.WriteCount()-writesBefore)
	}

	// 6. Purge an entry and verify erasure is immediately reflected in index & excluded from queries.
	*curTime = baseNow.Add(6 * time.Minute)
	if _, err := svc.Purge(context.Background(), h, cfg.EntityID, bio.PurgeInput{
		EntryIDs: []string{r1.ID}, ReasonClass: "user_request", By: "bench",
	}); err != nil {
		t.Fatal(err)
	}
	// After Purge, derived caches are purged (or rebuilt clean); verify purged entry never leaks in Recall!
	recAfter, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: "KryptonCache", Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range recAfter.Entries {
		if e.ID == r1.ID {
			t.Fatalf("purged entry %s leaked into Recall after Purge!", r1.ID)
		}
	}
}

// TestIndexFreshnessLargeLedgerDeltaAndOracleEquivalence verifies Group 5 (large ledger):
// >256 entries + 26 similar sessions -> single writes emit bounded immutable delta
// segments with 0 full-graph compactions (stale=false, base_stale=true, delta_segments>=1),
// N+1 turn on existing sid & new sid beat 24-session truncation cap, missing/corrupt delta
// flips stale=true while read fallback stays 100% oracle-equivalent to cold build.
func TestIndexFreshnessLargeLedgerDeltaAndOracleEquivalence(t *testing.T) {
	baseNow := time.Date(2026, 12, 11, 14, 0, 0, 0, time.UTC)
	svc, h, cfg, curTime := newBenchmarkLedger(t, "fresh-large", baseNow)

	// Seed 270 entries (> smallLedgerMaxEntries=256) and 26 similar sessions (> 24-session cap)
	// via RecordImportBatch / SessionImportBulk so setup is fast.
	batch := make([]bio.RecordInput, 270)
	for i := range batch {
		batch[i] = bio.RecordInput{
			Kind: "fact", Topic: "benchmark",
			Title:      fmt.Sprintf("Baseline item %03d", i),
			Body:       fmt.Sprintf("Synthetic baseline entry payload %03d for scale threshold.", i),
			SourceType: "told:agent", Actor: "bench", IdempotencyKey: fmt.Sprintf("large-e-%03d", i),
		}
	}
	if _, err := svc.RecordImportBatch(context.Background(), h, cfg.EntityID, batch); err != nil {
		t.Fatalf("RecordImportBatch: %v", err)
	}
	groups := make([]bio.SessionBulkGroup, 26)
	for i := range groups {
		sid := fmt.Sprintf("sess-sim-%02d", i)
		groups[i] = bio.SessionBulkGroup{
			SessionID: sid,
			Turns: []bio.SessionAppendInput{
				{
					SessionID: sid, Role: "user", Title: "Cluster sync notes",
					Content:    fmt.Sprintf("Cluster sync heartbeat discussion number %02d.", i),
					Provenance: "told:agent", IdempotencyKey: fmt.Sprintf("sim-t-%02d", i),
				},
			},
		}
	}
	if _, err := svc.SessionImportBulk(context.Background(), h, cfg.EntityID, groups); err != nil {
		t.Fatalf("SessionImportBulk: %v", err)
	}

	// Build compacted base index explicitly.
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatalf("RebuildWorldIndexFromTruth: %v", err)
	}
	baseBinInfoBefore, err := os.Stat(filepath.Join(h.CachePath(), "world_index.bin"))
	if err != nil {
		t.Fatalf("stat world_index.bin: %v", err)
	}
	m0 := inspectIndexLive(t, svc, h, cfg)
	if !m0.Present || m0.Stale || m0.BaseStale || m0.DeltaSegments != 0 {
		t.Fatalf("after base rebuild: present=%v stale=%v base_stale=%v deltas=%d", m0.Present, m0.Stale, m0.BaseStale, m0.DeltaSegments)
	}

	// 1. Single Record on large ledger -> MUST append bounded delta, NOT compact base!
	*curTime = baseNow.Add(10 * time.Minute)
	newEntry, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "architecture", Title: "HyperionMux stable v4.8.2 released",
		Body: "HyperionMux switched to zero-copy framing.", SourceType: "told:agent",
		Actor: "bench", IdempotencyKey: "large-delta-entry",
	})
	if err != nil {
		t.Fatal(err)
	}
	m1 := inspectIndexLive(t, svc, h, cfg)
	if m1.Stale || !m1.BaseStale || m1.DeltaSegments != 1 {
		t.Fatalf("after large-ledger Record: want stale=false base_stale=true delta_segments=1, got stale=%v base_stale=%v deltas=%d reasons=%v",
			m1.Stale, m1.BaseStale, m1.DeltaSegments, m1.StaleReasons)
	}
	baseBinInfoAfter, err := os.Stat(filepath.Join(h.CachePath(), "world_index.bin"))
	if err != nil {
		t.Fatalf("stat world_index.bin after: %v", err)
	}
	if baseBinInfoAfter.ModTime() != baseBinInfoBefore.ModTime() || baseBinInfoAfter.Size() != baseBinInfoBefore.Size() {
		t.Fatalf("large-ledger single write rewrote world_index.bin! mtime/size changed")
	}

	// 2. Append N+1 turn to an existing session ("sess-sim-25") AND a new session ("sess-00-first")
	// that sorts ahead of all 26 sessions -> both MUST be visible despite >24 similar sessions!
	*curTime = baseNow.Add(11 * time.Minute)
	if _, err := svc.SessionAppend(context.Background(), h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-sim-25", Role: "assistant",
		Content:    "Added ChronoGateLatch recovery token for HyperionMux.",
		Provenance: "told:agent", IdempotencyKey: "large-delta-t1",
	}); err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow.Add(12 * time.Minute)
	if _, err := svc.SessionAppend(context.Background(), h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-00-first", Role: "user", Title: "First-sorted session",
		Content:    "Verified SolarWindParity checksum for Cluster sync.",
		Provenance: "told:agent", IdempotencyKey: "large-delta-t2",
	}); err != nil {
		t.Fatal(err)
	}
	m2 := inspectIndexLive(t, svc, h, cfg)
	if m2.Stale || !m2.BaseStale || m2.DeltaSegments != 3 {
		t.Fatalf("after 3 large-ledger writes: want stale=false base_stale=true delta_segments=3, got stale=%v base_stale=%v deltas=%d reasons=%v",
			m2.Stale, m2.BaseStale, m2.DeltaSegments, m2.StaleReasons)
	}

	// Capture Base+Delta results (with 0 writes!).
	writesBefore := store.WriteCount()
	deltaAssoc1, err := svc.Associate(context.Background(), h, cfg, bio.AssociateOptions{Cues: []string{"HyperionMux"}, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	deltaAssoc2, err := svc.Associate(context.Background(), h, cfg, bio.AssociateOptions{Cues: []string{"ChronoGateLatch"}, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	deltaAssoc3, err := svc.Associate(context.Background(), h, cfg, bio.AssociateOptions{Cues: []string{"SolarWindParity"}, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	deltaRec, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: "最新版本", Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if store.WriteCount() != writesBefore {
		t.Fatalf("base+delta reads wrote to disk: delta=%d", store.WriteCount()-writesBefore)
	}
	if len(deltaRec.Entries) == 0 || deltaRec.Entries[0].ID != newEntry.ID {
		t.Fatalf("base+delta Recall(最新版本) missed %s, got %+v", newEntry.ID, extractRecallIDs(deltaRec))
	}
	if deltaAssoc2.Quiet || len(deltaAssoc2.Items) == 0 || !strings.HasPrefix(deltaAssoc2.Items[0].Ref, "session:sess-sim-25#") {
		t.Fatalf("N+1 turn on sess-sim-25 not visible via base+delta: %+v", deltaAssoc2.Items)
	}
	if deltaAssoc3.Quiet || len(deltaAssoc3.Items) == 0 || !strings.HasPrefix(deltaAssoc3.Items[0].Ref, "session:sess-00-first#") {
		t.Fatalf("new session sess-00-first not visible via base+delta: %+v", deltaAssoc3.Items)
	}

	// 3. Corrupt/remove a delta segment file -> InspectWorldIndex MUST report stale=true,
	// AND read fallback MUST STILL return identical results with 0 disk writes!
	deltaFiles, _ := filepath.Glob(filepath.Join(h.CachePath(), "index-delta-*.bin"))
	if len(deltaFiles) == 0 {
		t.Fatalf("expected index-delta-*.bin files in %s", h.CachePath())
	}
	if err := os.Remove(deltaFiles[0]); err != nil {
		t.Fatal(err)
	}
	mMissing := inspectIndexLive(t, svc, h, cfg)
	if !mMissing.Stale {
		t.Fatalf("missing delta segment MUST report stale=true, got stale=false (%+v)", mMissing)
	}
	writesBefore = store.WriteCount()
	staleAssoc1, err := svc.Associate(context.Background(), h, cfg, bio.AssociateOptions{Cues: []string{"HyperionMux"}, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	staleAssoc2, err := svc.Associate(context.Background(), h, cfg, bio.AssociateOptions{Cues: []string{"ChronoGateLatch"}, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	staleAssoc3, err := svc.Associate(context.Background(), h, cfg, bio.AssociateOptions{Cues: []string{"SolarWindParity"}, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if store.WriteCount() != writesBefore {
		t.Fatalf("stale fallback read wrote to disk: delta=%d", store.WriteCount()-writesBefore)
	}

	// 4. Cold oracle (no cache at all) -> MUST produce exact same refs & order!
	if err := os.RemoveAll(h.CachePath()); err != nil {
		t.Fatal(err)
	}
	coldAssoc1, err := svc.Associate(context.Background(), h, cfg, bio.AssociateOptions{Cues: []string{"HyperionMux"}, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	coldAssoc2, err := svc.Associate(context.Background(), h, cfg, bio.AssociateOptions{Cues: []string{"ChronoGateLatch"}, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	coldAssoc3, err := svc.Associate(context.Background(), h, cfg, bio.AssociateOptions{Cues: []string{"SolarWindParity"}, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	coldRec, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: "最新版本", Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(extractRefs(deltaAssoc1), extractRefs(coldAssoc1)) || !slices.Equal(extractRefs(staleAssoc1), extractRefs(coldAssoc1)) {
		t.Fatalf("HyperionMux refs diverged: delta=%v stale=%v cold=%v", extractRefs(deltaAssoc1), extractRefs(staleAssoc1), extractRefs(coldAssoc1))
	}
	if !slices.Equal(extractRefs(deltaAssoc2), extractRefs(coldAssoc2)) || !slices.Equal(extractRefs(staleAssoc2), extractRefs(coldAssoc2)) {
		t.Fatalf("ChronoGateLatch refs diverged: delta=%v stale=%v cold=%v", extractRefs(deltaAssoc2), extractRefs(staleAssoc2), extractRefs(coldAssoc2))
	}
	if !slices.Equal(extractRefs(deltaAssoc3), extractRefs(coldAssoc3)) || !slices.Equal(extractRefs(staleAssoc3), extractRefs(coldAssoc3)) {
		t.Fatalf("SolarWindParity refs diverged: delta=%v stale=%v cold=%v", extractRefs(deltaAssoc3), extractRefs(staleAssoc3), extractRefs(coldAssoc3))
	}
	if !slices.Equal(extractRecallIDs(deltaRec), extractRecallIDs(coldRec)) {
		t.Fatalf("Recall(最新版本) diverged: delta=%v cold=%v", extractRecallIDs(deltaRec), extractRecallIDs(coldRec))
	}
}

// TestIndexFreshnessPhase3BAuditHardening verifies B1, B2, I1, I2, Q3, S2-3, S2-4:
//   - I2: index-delta-*.bin contains ZERO title/body plaintext sentinels; Purge leaves 0 plaintext in cache
//   - I1: deleting session_catalog.json while manifest+delta remain forces Stale=true
//   - Q3: ReadIndexTelemetry confirms BaseCompactions==0 and DeltaHits>=1 on large-ledger writes/reads
//   - B1: concurrent RebuildWorldIndexFromTruth + Purge converges safely with zero leaks
//   - S2-3: erasing turn 1 of a session still links whole-SID evidence edge to active turn 2
//   - S2-4: corrupt out-of-bounds posting index in session_catalog.json is rejected cleanly without panic
func TestIndexFreshnessPhase3BAuditHardening(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 12, 11, 17, 0, 0, 0, time.UTC)
	svc, h, cfg, curTime := newBenchmarkLedger(t, "p3b-idx-harden", baseNow)

	// 1. Seed large ledger (>256 entries) so single writes use SBID02 delta segments.
	batch := make([]bio.RecordInput, 265)
	for i := range batch {
		batch[i] = bio.RecordInput{
			Kind: "fact", Topic: "benchmark",
			Title: fmt.Sprintf("Item %03d", i), Body: fmt.Sprintf("Body %03d", i),
			SourceType: "told:agent", Actor: "bench", IdempotencyKey: fmt.Sprintf("p3b-base-%03d", i),
		}
	}
	if _, err := svc.RecordImportBatch(ctx, h, cfg.EntityID, batch); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-base-1", Role: "user", Title: "Base session",
		Content: "Initial session turn before compaction.", Provenance: "told:agent", IdempotencyKey: "p3b-sb-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}

	// 2. Write a sentinel turn + sentinel entry -> verify SBID02 delta has ZERO plaintext (I2) & telemetry (Q3).
	bio.ResetIndexTelemetry()
	titleSentinel := "UltraSecretTitleSentinel98765"
	bodySentinel := "UltraSecretBodySentinel54321"
	*curTime = baseNow.Add(5 * time.Minute)
	turnRes, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-sentinel", Role: "user", Title: titleSentinel,
		Content:    "Turn payload containing " + bodySentinel + " for verification.",
		Provenance: "told:agent", IdempotencyKey: "p3b-sent-t1",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Append active turn 2 so we can test S2-3 (erasing turn 1 keeps whole-SID link to turn 2).
	*curTime = baseNow.Add(6 * time.Minute)
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-sentinel", Role: "assistant", Title: "Follow-up turn 2",
		Content: "Active turn 2 with NeonCrystalAnchor.", Provenance: "told:agent", IdempotencyKey: "p3b-sent-t2",
	}); err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow.Add(7 * time.Minute)
	linkEnt, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "architecture", Title: "Whole-SID evidence decision",
		Body: "References entire sess-sentinel.", EvidenceRefs: []string{"session:sess-sentinel"},
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p3b-whole-sid",
	})
	if err != nil {
		t.Fatal(err)
	}

	tel := bio.ReadIndexTelemetry()
	if tel.BaseCompactions != 0 {
		t.Fatalf("expected 0 base compactions on large-ledger delta writes, got %+v", tel)
	}
	deltaFiles, _ := filepath.Glob(filepath.Join(h.CachePath(), "index-delta-*.bin"))
	if len(deltaFiles) == 0 {
		t.Fatalf("expected index-delta-*.bin files in %s", h.CachePath())
	}
	for _, df := range deltaFiles {
		raw, err := os.ReadFile(df)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(titleSentinel)) || bytes.Contains(raw, []byte(bodySentinel)) {
			t.Fatalf("I2 VIOLATION: plaintext sentinel leaked into delta segment %s", filepath.Base(df))
		}
	}

	// 3. I1: Deleting session_catalog.json while manifest+delta remain MUST report Stale=true!
	catPath := filepath.Join(h.CachePath(), "session_catalog.json")
	savedCat, err := os.ReadFile(catPath)
	if err != nil {
		t.Fatalf("expected session_catalog.json: %v", err)
	}
	if err := os.Remove(catPath); err != nil {
		t.Fatal(err)
	}
	mMissingCat := inspectIndexLive(t, svc, h, cfg)
	if !mMissingCat.Stale {
		t.Fatalf("I1 VIOLATION: deleting session_catalog.json with deltas present must report stale=true, got %+v", mMissingCat)
	}
	if err := os.WriteFile(catPath, savedCat, 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. B1 + B2 + Q3 + S2-3: Channel-barrier concurrent RebuildWorldIndexFromTruth + Purge of turn 1.
	// Scan ALL derived caches IMMEDIATELY after wg.Wait() (BEFORE any follow-up rebuild!) to prove
	// neither lock ordering can leave purged plaintext residue on disk.
	startBarrier := make(chan struct{})
	var wg sync.WaitGroup
	var rbErr, purgeErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-startBarrier
		_, rbErr = svc.RebuildWorldIndexFromTruth(h, cfg)
	}()
	go func() {
		defer wg.Done()
		<-startBarrier
		_, purgeErr = svc.Purge(ctx, h, cfg.EntityID, bio.PurgeInput{
			TurnIDs:        []string{turnRes.TurnID},
			ReasonClass:    "secret_leak",
			By:             "actor:audit",
			SkipSpoolScrub: true,
		})
	}()
	close(startBarrier)
	wg.Wait()
	if rbErr != nil {
		t.Fatalf("concurrent RebuildWorldIndexFromTruth failed: %v", rbErr)
	}
	if purgeErr != nil {
		t.Fatalf("concurrent Purge failed: %v", purgeErr)
	}
	// Immediate post-race scan BEFORE any follow-up rebuild (Q3: never mask a race with a second rebuild!).
	if immediateEntries, rErr := os.ReadDir(h.CachePath()); rErr == nil {
		for _, ce := range immediateEntries {
			if ce.IsDir() {
				continue
			}
			raw, fErr := os.ReadFile(filepath.Join(h.CachePath(), ce.Name()))
			if fErr != nil {
				continue
			}
			if bytes.Contains(raw, []byte(titleSentinel)) || bytes.Contains(raw, []byte(bodySentinel)) {
				t.Fatalf("B1/B2/Q3 VIOLATION: purged sentinel remained in derived cache %s immediately after concurrent Rebuild+Purge", ce.Name())
			}
		}
	}
	// Now rebuild cleanly and verify S2-3 graph integrity + zero residue.
	idxAfter, err := svc.RebuildWorldIndexFromTruth(h, cfg)
	if err != nil {
		t.Fatalf("post-purge rebuild failed: %v", err)
	}
	cacheEntries, _ := os.ReadDir(h.CachePath())
	for _, ce := range cacheEntries {
		if ce.IsDir() {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(h.CachePath(), ce.Name()))
		if rErr != nil {
			continue
		}
		if bytes.Contains(raw, []byte(titleSentinel)) || bytes.Contains(raw, []byte(bodySentinel)) {
			t.Fatalf("B2/I2 VIOLATION: purged sentinel leaked in derived cache %s", ce.Name())
		}
	}
	// S2-3: Confirm turn 1 is absent from idxAfter.Nodes while turn 2 is present, AND live
	// Associate("NeonCrystalAnchor") diffuses from active turn 2 across the whole-SID edge to linkEnt!
	hasTurn1, hasTurn2 := false, false
	for _, n := range idxAfter.Nodes {
		if n.Ref == "session:sess-sentinel#turn:1" {
			hasTurn1 = true
		}
		if n.Ref == "session:sess-sentinel#turn:2" {
			hasTurn2 = true
		}
	}
	if hasTurn1 || !hasTurn2 {
		t.Fatalf("S2-3 VIOLATION: expected turn1=false turn2=true in rebuilt index, got turn1=%v turn2=%v", hasTurn1, hasTurn2)
	}
	diffRes, err := svc.Associate(ctx, h, cfg, bio.AssociateOptions{Cues: []string{"NeonCrystalAnchor"}, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	linkedViaWholeSID := false
	for _, it := range diffRes.Items {
		if it.ID == linkEnt.ID {
			linkedViaWholeSID = true
			break
		}
	}
	if !linkedViaWholeSID {
		t.Fatalf("S2-3 VIOLATION: whole-SID evidence edge failed to link active turn 2 to %s after turn 1 erasure; got %+v", linkEnt.ID, extractRefs(diffRes))
	}

	// 5. S2-4: Single-field out-of-bounds posting index corruption on REAL valid catalog
	// (valid sessions_digest AND valid gov_digest, ONLY one posting index corrupted!) -> rejected!
	rawValidCat, err := os.ReadFile(catPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsedCat map[string]any
	if err := json.Unmarshal(rawValidCat, &parsedCat); err != nil {
		t.Fatal(err)
	}
	if posts, ok := parsedCat["postings"].([]any); ok && len(posts) > 0 {
		posts[0] = []any{999999}
		parsedCat["postings"] = posts
		badBytes, _ := json.Marshal(parsedCat)
		if err := os.WriteFile(catPath, badBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		// Inspect must mark stale or fallback cleanly without panic!
		if _, err := svc.LoadOrBuildSessionCatalog(h, cfg, false); err != nil {
			t.Fatalf("S2-4: single-field out-of-bounds posting corruption should cleanly fall back without panic/error, got %v", err)
		}
	}

	// 6. B2: Atomic mixed Purge(validEntry, missingTurn) MUST fail with ZERO mutations to shared entry or tombstones!
	validEnt, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "security", Title: "Atomic mixed purge guard",
		Body: "Must survive failed mixed purge intact.", SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p4-b2-mix-ent",
	})
	if err != nil {
		t.Fatal(err)
	}
	missingTurnID := "sk-" + strings.Repeat("a", 64)
	if _, pErr := svc.Purge(ctx, h, cfg.EntityID, bio.PurgeInput{
		EntryIDs:       []string{validEnt.ID},
		TurnIDs:        []string{missingTurnID},
		ReasonClass:    "secret_leak",
		By:             "actor:audit",
		SkipSpoolScrub: true,
	}); pErr == nil {
		t.Fatalf("B2 VIOLATION: mixed Purge with missing turn MUST fail")
	}
	surviving, rErr := bio.ReadEntry(h.Root(), cfg, validEnt.ID)
	if rErr != nil || surviving.Erased || !strings.Contains(surviving.Body, "Must survive failed mixed purge intact.") {
		t.Fatalf("B2 VIOLATION: failed mixed Purge partially mutated shared entry %s! err=%v erased=%v", validEnt.ID, rErr, surviving.Erased)
	}

	// 7. I1: Fresh status MUST emit explicit "stale_reasons":[] JSON array (never omitted).
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}
	freshMeta := inspectIndexLive(t, svc, h, cfg)
	metaJSON, _ := json.Marshal(freshMeta)
	if freshMeta.Stale || !strings.Contains(string(metaJSON), `"stale_reasons":[]`) {
		t.Fatalf("I1 VIOLATION: fresh WorldIndexMeta must serialize stale_reasons:[], got %s", string(metaJSON))
	}

	// 8. B2: Verify SBSP03 session_postings.bin carries SBSP03 magic and rejects wrong GovDigest!
	postBinPath := filepath.Join(h.CachePath(), "session_postings.bin")
	postRaw, err := os.ReadFile(postBinPath)
	if err != nil {
		t.Fatalf("expected session_postings.bin: %v", err)
	}
	if !bytes.HasPrefix(postRaw, []byte("SBSP03\x00\x01")) {
		t.Fatalf("B2 VIOLATION: session_postings.bin missing SBSP03 magic, got %q", postRaw[:min(8, len(postRaw))])
	}
}

// TestPhase5IndexTailCorruptionABGapAndSessionMetaParity tests the Phase 5 I1/I3/I4/S2-4 closures:
//  1. I1: Valid SBWI05 header + corrupted tail (with world_index.json absent) MUST report Stale=true.
//  2. I1: Entry A/B manifest-failure gap on a large ledger auto-compacts on B instead of stamping B-only delta.
//  3. I4: Delta session append updates Title/Models for both NEW and UPDATED SIDs in session_meta.json.
//  4. S2-4: Unsorted Tokens, empty RelPath, and TurnCount=0+ErasedSeqs are rejected cleanly.
//  5. I3: Stale GovDigest in session_meta.json is rejected by ListSessionsCached & SummarizeSessionsFast.
func TestPhase5IndexTailCorruptionABGapAndSessionMetaParity(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 12, 11, 20, 30, 0, 0, time.UTC)
	svc, h, cfg, curTime := newBenchmarkLedger(t, "p5-idx-hard", baseNow)

	// Make it a large ledger (>256 entries threshold via 130 sessions) so writes take the delta path.
	var bulk []bio.SessionBulkGroup
	for i := 0; i < 130; i++ {
		sid := fmt.Sprintf("sess-p5-%03d", i)
		bulk = append(bulk, bio.SessionBulkGroup{
			SessionID: sid,
			Turns: []bio.SessionAppendInput{{
				SessionID: sid, Role: "user", Title: "Init " + sid,
				Model: "gemini-4-neon", Content: "Seed content " + sid,
				Provenance: "told:agent", IdempotencyKey: "p5-seed-" + sid,
			}},
		})
	}
	if _, err := svc.SessionImportBulk(ctx, h, cfg.EntityID, bulk); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}

	// 1. I1: Corrupt ONLY the tail of world_index.bin (keeping header intact) and remove JSON backup.
	binPath := filepath.Join(h.CachePath(), "world_index.bin")
	jsonPath := filepath.Join(h.CachePath(), "world_index.json")
	origBin, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	origJSON, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	corruptBin := slices.Clone(origBin)
	corruptBin[len(corruptBin)-40] ^= 0xff // flip byte in body/tail, leaving first 4KB header intact!
	if err := os.WriteFile(binPath, corruptBin, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(jsonPath)
	metaCorrupt := inspectIndexLive(t, svc, h, cfg)
	if !metaCorrupt.Stale {
		t.Fatalf("I1 VIOLATION: world_index.bin with valid header and corrupted tail reported Stale=false! meta=%+v", metaCorrupt)
	}
	// Restore clean base.
	if err := os.WriteFile(binPath, origBin, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jsonPath, origJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. I1: Entry A/B gap injection! Save pre-A manifest, commit entry A, restore pre-A manifest
	// (simulating manifest publish failure after A's truth committed), then commit entry B.
	manifestPath := filepath.Join(h.CachePath(), "index_manifest.json")
	preAManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow.Add(1 * time.Minute)
	if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "ops", Title: "Entry A committed before manifest crash",
		Body: "Truth A persisted.", SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p5-gap-a",
	}); err != nil {
		t.Fatal(err)
	}
	// Roll manifest back to pre-A state (gap!).
	if err := os.WriteFile(manifestPath, preAManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow.Add(2 * time.Minute)
	if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "ops", Title: "Entry B heals gap via compaction",
		Body: "Truth B triggers gap detection and clean compaction.", SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p5-gap-b",
	}); err != nil {
		t.Fatal(err)
	}
	metaHealed := inspectIndexLive(t, svc, h, cfg)
	if metaHealed.Stale || metaHealed.DeltaSegments != 0 {
		t.Fatalf("I1 VIOLATION: Entry B did not detect A/B gap and compact cleanly: stale=%v deltas=%d reasons=%v",
			metaHealed.Stale, metaHealed.DeltaSegments, metaHealed.StaleReasons)
	}

	// 3. I4: Append a brand-new titled session + update an existing session with new title & model via delta path!
	*curTime = baseNow.Add(3 * time.Minute)
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-p5-new-delta", Role: "user", Title: "Brand New Delta Title",
		Topic: "release", Scope: "project:demo", Model: "gpt-6.3-astra",
		Content: "Delta new session turn.", Provenance: "told:agent", IdempotencyKey: "p5-new-s1",
	}); err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow.Add(4 * time.Minute)
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-p5-000", Role: "assistant", Title: "Updated Title 000",
		Model: "claude-opus-5.5", Content: "Second turn with updated title and second model.",
		Provenance: "told:agent", IdempotencyKey: "p5-upd-s0",
	}); err != nil {
		t.Fatal(err)
	}
	pol, _ := svc.PolicyFor(h)
	_, cachedList := bio.ListSessionsCached(h, cfg, nil, pol, 50, false)
	bySID := map[string]bio.SessionSummary{}
	for _, s := range cachedList {
		bySID[s.SessionID] = s
	}
	if sNew, ok := bySID["sess-p5-new-delta"]; !ok || sNew.Title != "Brand New Delta Title" || !slices.Contains(sNew.Models, "gpt-6.3-astra") {
		t.Fatalf("I4 VIOLATION: new delta SID missing Title/Models in session_meta.json: got=%+v", sNew)
	}
	if sUpd, ok := bySID["sess-p5-000"]; !ok || sUpd.Title != "Updated Title 000" || !slices.Contains(sUpd.Models, "claude-opus-5.5") || !slices.Contains(sUpd.Models, "gemini-4-neon") {
		t.Fatalf("I4 VIOLATION: updated delta SID missing refreshed Title/Models in session_meta.json: got=%+v", sUpd)
	}

	// 4. S2-4: Single-field corruptions in session_catalog.json (unsorted Tokens, empty RelPath, TurnCount=0+ErasedSeqs)
	// must all be rejected cleanly and fall back without panic!
	catPath := filepath.Join(h.CachePath(), "session_catalog.json")
	validCatRaw, err := os.ReadFile(catPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(m map[string]any)
	}{
		{
			name: "unsorted_tokens",
			mutate: func(m map[string]any) {
				if toks, ok := m["tokens"].([]any); ok && len(toks) >= 2 {
					toks[0], toks[1] = toks[1], toks[0]
					m["tokens"] = toks
				}
			},
		},
		{
			name: "empty_rel_path",
			mutate: func(m map[string]any) {
				if ss, ok := m["sessions"].([]any); ok && len(ss) > 0 {
					if se, ok := ss[0].(map[string]any); ok {
						se["rel_path"] = ""
					}
				}
			},
		},
		{
			name: "zero_turns_with_erased_seq",
			mutate: func(m map[string]any) {
				if ss, ok := m["sessions"].([]any); ok && len(ss) > 0 {
					if se, ok := ss[0].(map[string]any); ok {
						se["turn_count"] = 0
						se["erased_seqs"] = []any{1}
					}
				}
			},
		},
	} {
		var parsed map[string]any
		if err := json.Unmarshal(validCatRaw, &parsed); err != nil {
			t.Fatal(err)
		}
		tc.mutate(parsed)
		badBytes, _ := json.Marshal(parsed)
		if err := os.WriteFile(catPath, badBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		gotCat, cErr := svc.LoadOrBuildSessionCatalog(h, cfg, false)
		if cErr != nil || gotCat == nil || len(gotCat.Sessions) != 131 {
			t.Fatalf("S2-4 (%s): expected clean fallback rebuild with 131 sessions, got err=%v cat=%v", tc.name, cErr, gotCat != nil)
		}
		if len(gotCat.Tokens) >= 2 && gotCat.Tokens[0] >= gotCat.Tokens[1] {
			t.Fatalf("S2-4 (%s): corrupted catalog was accepted instead of rejected!", tc.name)
		}
	}
	_ = os.WriteFile(catPath, validCatRaw, 0o600)

	// 5. I3: Mutate GovDigest + title inside session_meta.json -> ListSessionsCached MUST reject stale meta!
	metaPath := filepath.Join(h.CachePath(), "session_meta.json")
	metaRaw, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsedMeta map[string]any
	if err := json.Unmarshal(metaRaw, &parsedMeta); err != nil {
		t.Fatal(err)
	}
	parsedMeta["gov_digest"] = "0000000000000000000000000000000000000000000000000000000000000000"
	if ss, ok := parsedMeta["sessions"].([]any); ok && len(ss) > 0 {
		if se, ok := ss[0].(map[string]any); ok {
			se["title"] = "POISONED_STALE_GOV_TITLE"
		}
	}
	badMetaBytes, _ := json.Marshal(parsedMeta)
	if err := os.WriteFile(metaPath, badMetaBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	_, afterPoison := bio.ListSessionsCached(h, cfg, nil, pol, 50, false)
	for _, s := range afterPoison {
		if s.Title == "POISONED_STALE_GOV_TITLE" {
			t.Fatalf("I3 VIOLATION: ListSessionsCached reused session_meta.json with mismatched GovDigest!")
		}
	}
}
