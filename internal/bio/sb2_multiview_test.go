package bio

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestR3ScopedFoldPreventsSupersededResurrection(t *testing.T) {
	// A is in allowed topic "public"; B is in forbidden topic "private" and supersedes A.
	// ScopedFold MUST fold globally FIRST so A does not resurrect!
	a := sb3StateEntry("k-r3-a", "svc.mode", "given", "", "Mode is legacy", "legacy", "2026-01-01T00:00:00Z")
	a.Topic = "public"
	b := sb3StateEntry("k-r3-b", "svc.mode", "given", "", "Mode is modern", "modern", "2026-01-02T00:00:00Z")
	b.Topic = "private"
	b.Supersedes = a.ID

	// Also C (public) conflicts with D (private): C must remain contested with CounterpartHidden=true,
	// and D's ID/title must NOT leak!
	c := sb3StateEntry("k-r3-c", "svc.tier", "given", "", "Tier A", "tier a", "2026-01-03T00:00:00Z")
	c.Topic = "public"
	d := sb3StateEntry("k-r3-d", "svc.tier", "given", "", "Secret Tier B", "tier b", "2026-01-03T00:00:00Z")
	d.Topic = "private"

	fold := FoldEntriesV4([]EntryV4{a, b, c, d})
	sf := ScopeFold(fold, AmendOverlay{}, &PeerScope{AllowTopics: []string{"public"}})

	for _, e := range sf.ActiveEntries() {
		if e.ID == a.ID || e.ID == b.ID || e.ID == d.ID {
			t.Fatalf("R3 FAILED: superseded or out-of-scope entry %q visible in ScopedFold", e.ID)
		}
	}
	if len(sf.ConflictGroups()) != 1 {
		t.Fatalf("expected 1 scoped conflict group for C, got %+v", sf.ConflictGroups())
	}
	cg := sf.ConflictGroups()[0]
	if !cg.CounterpartHidden || !slices.Equal(cg.VisibleEntryIDs, []string{c.ID}) {
		t.Fatalf("expected CounterpartHidden=true and only C visible, got %+v", cg)
	}
}

func TestR4ScopedFoldedIntoAndWarningsZeroLeak(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	// Visible state entry with review_at shadow-folded under a hidden out-of-scope head (different topic).
	vis := sb3StateEntry("k-r4-vis", "ops.check", "given", "", "Check ops", "check", "2026-01-01T00:00:00Z")
	vis.Topic = "public"
	vis.ReviewAt = "2026-03-02"

	hiddenHead := sb3StateEntry("k-r4-secret-head", "ops.check", "given", "", "Updated ops secret", "updated", "2026-01-05T00:00:00Z")
	hiddenHead.Topic = "private"
	hiddenHead.Scope = "self" // different scope prevents strict dismissal so FoldedInto would be populated if unscoped!

	// Out-of-scope grain entry carrying invisible Unicode tags.
	hiddenGrain := sb3StateEntry("k-r4-secret-grain", "", "", "", "Secret diary", "hidden\u200btext", "2026-01-06T00:00:00Z")
	hiddenGrain.TemporalLaw = "grain"
	hiddenGrain.Kind = "impression"
	hiddenGrain.Topic = "public"
	hiddenGrain.InvisibleTags = []string{"zwsp"}

	// Unknown temporal_law entry must also fail closed under state-only!
	unknownLaw := sb3StateEntry("k-r4-unknown", "ops.x", "given", "", "Unknown law", "body", "2026-01-07T00:00:00Z")
	unknownLaw.TemporalLaw = "ephemeral_future"
	unknownLaw.Topic = "public"

	scope := &PeerScope{
		ScopeMode:     PeerScopeStateOnly,
		AllowTopics:   []string{"public"},
		AllowSessions: true, // R4/§2.3: state-only MUST still forbid sessions!
		Restricted:    true,
	}
	if scope.SessionsAllowed() {
		t.Fatal("§2.3 FAILED: state-only PeerScope allowed sessions")
	}
	if scope.AllowsEntry(unknownLaw, "ops.x") {
		t.Fatal("§2.3 FAILED: state-only PeerScope allowed unknown temporal_law")
	}

	entries := []EntryV4{vis, hiddenHead, hiddenGrain, unknownLaw}
	fold := FoldEntriesV4(entries)
	si := BuildSlotIndex(fold.Canonical, AmendOverlay{})
	due := CollectDueReviewsWithOptions(fold.Canonical, fold.SupersededSet, si.ShadowFolded, now, DueReviewOptions{
		SlotIndex: si,
		PeerScope: scope,
	}, redact.Policy{})
	if len(due) != 1 || due[0].ID != vis.ID {
		t.Fatalf("expected 1 due review (vis), got %+v", due)
	}
	if due[0].FoldedInto != "" {
		t.Fatalf("R4 FAILED: FoldedInto leaked hidden head ID %q", due[0].FoldedInto)
	}

	sf := ScopeFold(fold, AmendOverlay{}, scope)
	raw, _ := json.Marshal(struct {
		Due      []DueReview `json:"due"`
		Warnings []string    `json:"warnings"`
		Active   []EntryV4   `json:"active"`
	}{Due: due, Warnings: sf.Warnings(), Active: sf.ActiveEntries()})
	for _, secret := range []string{hiddenHead.ID, hiddenGrain.ID, WarnInvisibleUnicode} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("R4 FAILED: scoped output leaks %q: %s", secret, string(raw))
		}
	}
}

func TestR7AsOfTimezoneMatrixAndWMC2Cursor(t *testing.T) {
	// 1. Multi-timezone matrix covering UTC, Shanghai, Los Angeles, Cairo (spring & autumn DST), Kathmandu (+05:45).
	zones := []struct {
		name  string
		probe time.Time
	}{
		{"UTC", time.Date(2026, 3, 10, 0, 0, 0, 0, time.UTC)},
		{"Asia/Shanghai", time.Date(2026, 3, 10, 15, 30, 0, 0, time.UTC)},
		{"America/Los_Angeles", time.Date(2026, 3, 8, 10, 0, 0, 0, time.UTC)}, // US spring forward
		{"Africa/Cairo", time.Date(2026, 4, 24, 21, 59, 59, 0, time.UTC)},     // Cairo spring midnight transition
		{"Africa/Cairo", time.Date(2026, 10, 29, 20, 59, 59, 0, time.UTC)},    // Cairo autumn midnight transition
		{"Asia/Kathmandu", time.Date(2026, 3, 10, 18, 20, 0, 0, time.UTC)},    // +05:45 quarter-hour offset
	}
	for _, z := range zones {
		loc, err := time.LoadLocation(z.name)
		if err != nil {
			t.Skipf("tzdata unavailable for %s: %v", z.name, err)
		}
		asOf, err := ParseWorldAsOf("", z.probe, loc)
		if err != nil {
			t.Fatalf("ParseWorldAsOf(%s): %v", z.name, err)
		}
		// Re-parsing echoed label must produce identical fixed-offset instant & label!
		roundTrip, err := ParseWorldAsOf(asOf.Label, time.Now(), time.UTC)
		if err != nil || roundTrip.Label != asOf.Label || !roundTrip.Instant.Equal(asOf.Instant) {
			t.Fatalf("zone %s round-trip drift: %+v vs %+v (err=%v)", z.name, asOf, roundTrip, err)
		}
	}

	// Reject IANA zone names & malformed dates.
	for _, bad := range []string{"Asia/Tokyo", "2026-13-01", "not-a-date", "2026-02-30"} {
		if _, err := ParseWorldAsOf(bad, time.Now(), time.UTC); err == nil {
			t.Fatalf("expected ParseWorldAsOf(%q) to fail", bad)
		}
	}

	// Date-only as_of anchors at UTC midnight.
	dAsOf, err := ParseWorldAsOf("2026-03-10", time.Now(), time.FixedZone("X", -7*3600))
	if err != nil || dAsOf.Label != "2026-03-10T00:00:00Z" || dAsOf.Zone != time.UTC {
		t.Fatalf("unexpected date-only as_of: %+v err=%v", dAsOf, err)
	}

	// Fixed-offset RFC3339 calibrates due_within independently of host TZ.
	e := sb3StateEntry("k-tz-1", "ops.tz", "given", "", "TZ check", "body", "2026-03-01T00:00:00Z")
	e.ReviewAt = "2026-03-10"
	fold := FoldEntriesV4([]EntryV4{e})
	zero := 0
	// At 2026-03-09T23:59:00+05:30, local day is 2026-03-09 -> review_at 2026-03-10 is 1 day away (NOT due with within=0).
	beforeMid, err := ParseWorldAsOf("2026-03-09T23:59:00+05:30", time.Now(), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	dueBefore := CollectEntityDueReviews(fold.Canonical, fold, ConfigV3{}, beforeMid.Instant, DueReviewOptions{
		DueWithin: &zero, Zone: beforeMid.Zone,
	}, redact.Policy{})
	if len(dueBefore) != 0 {
		t.Fatalf("expected 0 due at 23:59 before midnight with within=0, got %+v", dueBefore)
	}
	// At 2026-03-10T00:01:00+05:30, local day is 2026-03-10 -> review_at 2026-03-10 IS due!
	afterMid, err := ParseWorldAsOf("2026-03-10T00:01:00+05:30", time.Now(), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	dueAfter := CollectEntityDueReviews(fold.Canonical, fold, ConfigV3{}, afterMid.Instant, DueReviewOptions{
		DueWithin: &zero, Zone: afterMid.Zone,
	}, redact.Policy{})
	if len(dueAfter) != 1 || dueAfter[0].DaysUntil != 0 {
		t.Fatalf("expected 1 due at 00:01 after midnight with within=0, got %+v", dueAfter)
	}

	// wmc2: encode/decode round-trip, foreign wmc1: rejected, >512B rejected.
	views := []WorldViewSpec{{Name: "attention", Partitions: []WorldPartition{PartDue, PartContested}}}
	qDig := MultiViewQueryDigest("@peers", views, beforeMid.Label, FoldRev)
	tok, err := EncodeWorldCursorV2(WorldCursorV2{
		Q: qDig, D: beforeMid.Label, T: false, N: "peer-a", E: "e2aaaaaaaaaaaaaaaaaaaaaaaaaa",
		H: "0123456789abcdef", V: "attention", P: "due", O: 3,
	})
	if err != nil {
		t.Fatalf("EncodeWorldCursorV2: %v", err)
	}
	dec, err := DecodeWorldCursorV2(tok)
	if err != nil || dec.D != beforeMid.Label || dec.Q != qDig || dec.O != 3 {
		t.Fatalf("DecodeWorldCursorV2 mismatch: %+v err=%v", dec, err)
	}
	if _, err := DecodeWorldCursorV2("wmc1:eyJzIjoiKiJ9"); ErrorPayload(err).Code != ErrCursorMismatch {
		t.Fatalf("expected wmc1: rejected with E_CURSOR_MISMATCH, got %v", err)
	}
	if _, err := DecodeWorldCursorV2("wmc2:" + strings.Repeat("A", 600)); ErrorPayload(err).Code != ErrCursorMismatch {
		t.Fatalf("expected >512B cursor rejected, got %v", err)
	}
}

func TestR8SkeletonAbortOnConcurrentWriteAndCrossEntitySwap(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	callerHome, _, _, _ := sb1NewLedger(t, "r8-caller", now)
	peerHome, peerCfg, peerSvc, _ := sb1NewLedger(t, "r8-peer", now)
	otherHome, otherCfg, _, _ := sb1NewLedger(t, "r8-other", now)
	_ = otherHome

	if _, err := peerSvc.Record(context.Background(), peerHome, peerCfg.EntityID, RecordInput{
		Kind: "decision", TemporalLaw: "state", Topic: "infra", SubjectKey: "progress.alpha",
		Title: "Alpha active", Body: "Alpha.", SourceType: "told:human", IdempotencyKey: "r8-seed-1",
	}); err != nil {
		t.Fatal(err)
	}

	// R8: During cold scan, a concurrent write adds a new due entry before S2 is sampled.
	s1, listing1, cacheable1, err := ComputeStateRoot(context.Background(), peerHome, peerCfg)
	if err != nil || !cacheable1 {
		t.Fatalf("ComputeStateRoot: cacheable=%v err=%v", cacheable1, err)
	}
	led1, err := LoadLedger(context.Background(), peerHome, peerCfg)
	if err != nil {
		t.Fatal(err)
	}
	views := []WorldViewSpec{{Name: "att", Partitions: []WorldPartition{PartDue, PartActive}}}
	base1, err := peerSvc.BuildWorldBase(context.Background(), peerHome, peerCfg, led1, nil, views)
	if err != nil {
		t.Fatal(err)
	}

	hookFired := false
	hooks := &SkeletonTestHooks{
		AfterScan: func() {
			hookFired = true
			_, wErr := peerSvc.Record(context.Background(), peerHome, peerCfg.EntityID, RecordInput{
				Kind: "decision", TemporalLaw: "state", Topic: "infra", SubjectKey: "ops.due",
				Title: "Concurrent due", Body: "Must not be missed.", ReviewAt: "2026-03-10",
				SourceType: "told:human", IdempotencyKey: "r8-concurrent-due",
			})
			if wErr != nil {
				t.Errorf("concurrent write failed: %v", wErr)
			}
		},
	}
	if err := PersistWorldSkeleton(context.Background(), callerHome, peerHome, peerCfg, base1, s1, listing1, cacheable1, now, hooks); err != nil {
		t.Fatal(err)
	}
	if !hookFired {
		t.Fatal("AfterScan hook did not run")
	}
	// Because S1 != S2, NO skeleton file may exist for peerCfg!
	if keys, ok, _ := loadOrCreateSBWSKeys(callerHome, false); ok {
		if _, err := os.Stat(skeletonFilePath(callerHome, keys, peerCfg.EntityID)); !os.IsNotExist(err) {
			t.Fatal("R8 FAILED: skeleton persisted across a changing state_root!")
		}
	}

	// Clean scan (no concurrent write) DOES persist skeleton.
	s2, listing2, cacheable2, err := ComputeStateRoot(context.Background(), peerHome, peerCfg)
	if err != nil || !cacheable2 {
		t.Fatal(err)
	}
	led2, err := LoadLedger(context.Background(), peerHome, peerCfg)
	if err != nil {
		t.Fatal(err)
	}
	base2, err := peerSvc.BuildWorldBase(context.Background(), peerHome, peerCfg, led2, nil, views)
	if err != nil {
		t.Fatal(err)
	}
	if err := PersistWorldSkeleton(context.Background(), callerHome, peerHome, peerCfg, base2, s2, listing2, cacheable2, now, nil); err != nil {
		t.Fatal(err)
	}

	// Verify zero plaintext keys/titles in the raw SBWS01 file!
	keys, ok, err := loadOrCreateSBWSKeys(callerHome, false)
	if err != nil || !ok {
		t.Fatalf("expected master key created: %v", err)
	}
	skelPath := skeletonFilePath(callerHome, keys, peerCfg.EntityID)
	rawBin, err := os.ReadFile(skelPath)
	if err != nil {
		t.Fatalf("expected skeleton persisted at %s: %v", skelPath, err)
	}
	for _, leak := range []string{"progress.alpha", "ops.due", "Concurrent due", "Alpha active", ".md"} {
		if bytes.Contains(rawBin, []byte(leak)) {
			t.Fatalf("SBWS01 leaked plaintext %q in binary skeleton!", leak)
		}
	}

	// Cross-entity swap attack: copy peerCfg's skeleton to otherCfg's <eid2>.bin -> MUST quarantine!
	otherPath := skeletonFilePath(callerHome, keys, otherCfg.EntityID)
	if err := os.WriteFile(otherPath, rawBin, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, st := loadAndVerifySkeleton(callerHome, otherCfg.EntityID, s2, listing2, now); st != SkelQuarantined {
		t.Fatalf("R8 FAILED: swapped cross-entity skeleton state=%s, want QUARANTINED", st)
	}

	// Hot path works & matches cold path, including partial prefix "prog" NOT silently dropping "progress.alpha"!
	sv, st := loadAndVerifySkeleton(callerHome, peerCfg.EntityID, s2, listing2, now)
	if st != SkelValid || sv == nil {
		t.Fatalf("expected SkelValid on clean skeleton, got %s", st)
	}
	asOf, _ := ParseWorldAsOf("2026-03-10", now, time.UTC)
	hotViews := []WorldViewSpec{
		{Name: "due", Partitions: []WorldPartition{PartDue}},
		{Name: "nosep", Partitions: []WorldPartition{PartActive}, SubjectPrefix: "progress"},
		{Name: "fullseg", Partitions: []WorldPartition{PartActive}, SubjectPrefix: "progress."},
	}
	hotRes, _, _, hotOK, err := peerSvc.ProjectFromSkeleton(context.Background(), peerHome, peerCfg, sv, listing2, nil, hotViews, asOf)
	if err != nil || !hotOK {
		t.Fatalf("ProjectFromSkeleton failed: hotOK=%v err=%v", hotOK, err)
	}
	if len(hotRes[0].DueReviews) != 1 || hotRes[0].DueReviews[0].SubjectKey != "ops.due" {
		t.Fatalf("hot path missed concurrent due entry: %+v", hotRes[0].DueReviews)
	}
	if len(hotRes[1].Topics) != 1 || len(hotRes[2].Topics) != 1 {
		t.Fatalf("prefix 'progress' (no trailing sep) or full prefix 'progress.' missed progress.alpha: nosep=%+v full=%+v", hotRes[1].Topics, hotRes[2].Topics)
	}

	// FoldRev=1 mismatch in skeleton header (with valid CRCs + MAC) -> STALE!
	tamperedRev := slices.Clone(rawBin)
	binary.LittleEndian.PutUint32(tamperedRev[20:24], 1)
	hdrCRC := crc32.Checksum(tamperedRev[0:252], crc32Castagnoli)
	binary.LittleEndian.PutUint32(tamperedRev[252:256], hdrCRC)
	bodyEnd := len(tamperedRev) - sbws01MACLen
	mac := hmac32(keys.kMAC, tamperedRev[:bodyEnd])
	copy(tamperedRev[bodyEnd:], mac[:])
	if err := os.WriteFile(skelPath, tamperedRev, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, st := loadAndVerifySkeleton(callerHome, peerCfg.EntityID, s2, listing2, now); st != SkelStale {
		t.Fatalf("TestSkeletonFoldRevMismatch FAILED: expected SkelStale for fold_rev=1, got %s", st)
	}

	// Bit-flip corruption -> QUARANTINED!
	corrupt := slices.Clone(rawBin)
	corrupt[100] ^= 0xff
	if err := os.WriteFile(skelPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, st := loadAndVerifySkeleton(callerHome, peerCfg.EntityID, s2, listing2, now); st != SkelQuarantined {
		t.Fatalf("expected SkelQuarantined on corrupted skeleton, got %s", st)
	}
}

func TestR12MaxPeers128AndOver64OptIn(t *testing.T) {
	self := "e2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	makePeers := func(n int) []Peer {
		out := make([]Peer, n)
		const base32 = "abcdefghijklmnopqrstuvwxyz234567"
		for i := 0; i < n; i++ {
			id := fmt.Sprintf("e2%c%c%c%s", base32[i%32], base32[(i/32)%32], base32[(i/1024)%32], strings.Repeat("b", 29))
			out[i] = Peer{
				Alias:          fmt.Sprintf("peer-%03d", i),
				EntityID:       id,
				Path:           fmt.Sprintf("/tmp/fake-peer-%03d/.sula-bio", i),
				OutboundAccess: PeerAccessReadOnly,
				InboundGrant:   PeerAccessReadOnly,
				UpdatedAt:      "2026-03-10T00:00:00Z",
			}
		}
		return out
	}

	if err := ValidatePeersForSave(self, makePeers(65), false); err == nil {
		t.Fatal("R12 FAILED: over-64 peer config allowed without explicit opt-in")
	}
	if err := ValidatePeersForSave(self, makePeers(65), true); err != nil {
		t.Fatalf("R12 FAILED: over-64 peer config rejected even with opt-in: %v", err)
	}
	if err := ValidatePeers(self, makePeers(MaxPeers)); err != nil {
		t.Fatalf("R12 FAILED: %d peers rejected: %v", MaxPeers, err)
	}
	if err := ValidatePeers(self, makePeers(MaxPeers+1)); err == nil {
		t.Fatalf("R12 FAILED: %d peers accepted (ceiling is %d)", MaxPeers+1, MaxPeers)
	}
	leg := ExportLegacyPeers(makePeers(100))
	if len(leg) != LegacyMaxPeers {
		t.Fatalf("ExportLegacyPeers returned %d, want %d", len(leg), LegacyMaxPeers)
	}
}

func TestR13ForeignFilesNeverDisturbStateRoot(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	h, cfg, svc, _ := sb1NewLedger(t, "r13-state-root", now)
	if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "decision", TemporalLaw: "state", Topic: "infra", SubjectKey: "ops.host",
		Title: "Host ready", Body: "Ready.", SourceType: "told:human", IdempotencyKey: "r13-1",
	}); err != nil {
		t.Fatal(err)
	}

	r1, list1, _, err := ComputeStateRoot(context.Background(), h, cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Plant AppleDouble, .DS_Store, sync conflict, and temp files under entries/ab/.
	shardDir := filepath.Join(h.Path(), "entries", "ab")
	if err := os.MkdirAll(shardDir, 0o700); err != nil {
		t.Fatal(err)
	}
	foreigns := []string{
		filepath.Join(shardDir, "._k-0011.223344556677.md"),
		filepath.Join(shardDir, ".DS_Store"),
		filepath.Join(shardDir, "k-abcd.sync-conflict-20260310.md"),
		filepath.Join(shardDir, ".tmp-12345.md"),
	}
	for _, p := range foreigns {
		if err := os.WriteFile(p, []byte("noise"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	r2, list2, _, err := ComputeStateRoot(context.Background(), h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if r2 != r1 {
		t.Fatal("R13 FAILED: foreign OS/sync file changed state_root")
	}
	if !slices.Equal(list1.Files, list2.Files) {
		t.Fatalf("R13 FAILED: foreign file shifted LedgerListing: %v vs %v", list1.Files, list2.Files)
	}
}

func TestWorldBaseSingleFoldAcrossEightViews(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	h, cfg, svc, _ := sb1NewLedger(t, "sb2-8views", now)
	for i := 0; i < 10; i++ {
		if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
			Kind: "decision", TemporalLaw: "state", Topic: "infra",
			SubjectKey: fmt.Sprintf("progress.item%d", i), Title: fmt.Sprintf("Item %d", i),
			Body: "Details.", ReviewAt: "2026-03-11", SourceType: "told:human",
			IdempotencyKey: fmt.Sprintf("sb2-8v-%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	led, err := LoadLedger(context.Background(), h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	views := make([]WorldViewSpec, MaxWorldViews)
	for i := 0; i < MaxWorldViews; i++ {
		views[i] = WorldViewSpec{
			Name:       fmt.Sprintf("v%d", i),
			Partitions: []WorldPartition{PartDue, PartContested, PartActive},
		}
	}
	fBefore := FoldRuns.Load()
	aBefore := AmendApplyRuns.Load()
	base, err := svc.BuildWorldBase(context.Background(), h, cfg, led, nil, views)
	if err != nil {
		t.Fatal(err)
	}
	asOf, _ := ParseWorldAsOf("2026-03-10", now, time.UTC)
	for _, v := range views {
		vr, err := base.Project(context.Background(), v, asOf)
		if err != nil {
			t.Fatal(err)
		}
		if len(vr.DueReviews) != 10 {
			t.Fatalf("view %s expected 10 due reviews, got %d", v.Name, len(vr.DueReviews))
		}
	}
	if d := FoldRuns.Load() - fBefore; d != 1 {
		t.Fatalf("expected exactly 1 FoldRun across 8 views, got %d", d)
	}
	if d := AmendApplyRuns.Load() - aBefore; d != 1 {
		t.Fatalf("expected exactly 1 AmendApplyRun across 8 views, got %d", d)
	}
}

func FuzzSkeletonDecode(f *testing.F) {
	f.Add([]byte("SBWS01\x00\x01"))
	f.Add(make([]byte, sbws01HeaderLen+sbws01MACLen))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = DecodeSkeletonForFuzz(data)
	})
}

func FuzzWorldCursorV2(f *testing.F) {
	f.Add("wmc2:e30")
	f.Add("wmc1:e30")
	f.Add("")
	f.Fuzz(func(t *testing.T, tok string) {
		_, _ = DecodeWorldCursorV2(tok)
	})
}

func FuzzParseWorldView(f *testing.F) {
	f.Add("attention:due+contested,within=7")
	f.Add("progress:active,prefix=progress.,limit=50")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = ParseWorldViewArg(raw)
	})
}

// --- SB-2 Benchmarks (§2.5.6) ---

func BenchmarkStateRoot7k(b *testing.B) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	base := b.TempDir()
	h, cfg, _ := buildSB1BenchLedger(b, filepath.Join(base, "ledger", ".sula-bio"), filepath.Join(base, "home"), "sr-7k", 7000, "no_trigger", now)
	defer h.Close()
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, _, err := ComputeStateRoot(context.Background(), h, cfg); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSkeletonHot7k(b *testing.B) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	base := b.TempDir()
	userHome := filepath.Join(base, "home")
	callerDir := filepath.Join(base, "caller", ".sula-bio")
	_ = os.MkdirAll(filepath.Dir(callerDir), 0o700)
	cSvc := &Service{BlocklistPath: filepath.Join(base, "absent-bl"), Clock: func() time.Time { return now }}
	if _, err := cSvc.InitializeV3WithOptions(context.Background(), callerDir, Config{EntityKind: "project", DisplayName: "caller"}, InitV3Options{NoGit: true}); err != nil {
		b.Fatal(err)
	}
	callerHome, err := store.OpenHome(callerDir, true, userHome)
	if err != nil {
		b.Fatal(err)
	}
	defer callerHome.Close()

	h, cfg, svc := buildSB1BenchLedger(b, filepath.Join(base, "peer", ".sula-bio"), userHome, "skel-7k", 7000, "no_trigger", now)
	defer h.Close()

	views := []WorldViewSpec{
		{Name: "attention", Partitions: []WorldPartition{PartDue, PartContested}},
		{Name: "progress", Partitions: []WorldPartition{PartActive}, SubjectPrefix: "runtime."},
	}
	asOf, _ := ParseWorldAsOf("2026-03-01", now, time.UTC)

	s1, listing, cacheable, err := ComputeStateRoot(context.Background(), h, cfg)
	if err != nil || !cacheable {
		b.Fatalf("ComputeStateRoot: %v", err)
	}
	led, err := LoadLedger(context.Background(), h, cfg)
	if err != nil {
		b.Fatal(err)
	}
	wb, err := svc.BuildWorldBase(context.Background(), h, cfg, led, nil, views)
	if err != nil {
		b.Fatal(err)
	}
	if err := PersistWorldSkeleton(context.Background(), callerHome, h, cfg, wb, s1, listing, cacheable, now, nil); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sr, lst, ok, err := ComputeStateRoot(context.Background(), h, cfg)
		if err != nil || !ok {
			b.Fatal(err)
		}
		sv, st := loadAndVerifySkeleton(callerHome, cfg.EntityID, sr, lst, now)
		if st != SkelValid {
			b.Fatalf("expected SkelValid, got %s", st)
		}
		_, _, _, hotOK, err := svc.ProjectFromSkeleton(context.Background(), h, cfg, sv, lst, nil, views, asOf)
		if err != nil || !hotOK {
			b.Fatalf("expected hotOK=true, got %v err=%v", hotOK, err)
		}
	}
}

func BenchmarkWorldMultiView(b *testing.B) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	base := b.TempDir()
	h, cfg, svc := buildSB1BenchLedger(b, filepath.Join(base, "mv", ".sula-bio"), filepath.Join(base, "home"), "mv-7k", 7000, "no_trigger", now)
	defer h.Close()
	if _, err := LoadEntriesCataloged(h, cfg, true); err != nil {
		b.Fatal(err)
	}
	asOf, _ := ParseWorldAsOf("2026-03-01", now, time.UTC)

	for _, nViews := range []int{1, 2, 8} {
		b.Run(fmt.Sprintf("%dviews", nViews), func(b *testing.B) {
			views := make([]WorldViewSpec, nViews)
			for i := 0; i < nViews; i++ {
				views[i] = WorldViewSpec{
					Name:          fmt.Sprintf("v%d", i),
					Partitions:    []WorldPartition{PartDue, PartContested, PartActive},
					SubjectPrefix: "runtime.",
				}
			}
			b.ResetTimer()
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				led, err := LoadLedger(context.Background(), h, cfg)
				if err != nil {
					b.Fatal(err)
				}
				wb, err := svc.BuildWorldBase(context.Background(), h, cfg, led, nil, views)
				if err != nil {
					b.Fatal(err)
				}
				for _, v := range views {
					if _, err := wb.Project(context.Background(), v, asOf); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}

func TestBenchGateSB2MultiViewRatio(t *testing.T) {
	if os.Getenv("MEMLEDGER_BENCH_GATE") != "1" {
		t.Skip("set MEMLEDGER_BENCH_GATE=1 to run SB-2 multi-view ratio benchmark gate")
	}
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	base := t.TempDir()
	h, cfg, svc := buildSB1BenchLedger(t, filepath.Join(base, "mv-gate", ".sula-bio"), filepath.Join(base, "home"), "mv-gate", 7000, "no_trigger", now)
	t.Cleanup(func() { h.Close() })
	if _, err := LoadEntriesCataloged(h, cfg, true); err != nil {
		t.Fatal(err)
	}
	asOf, _ := ParseWorldAsOf("2026-03-01", now, time.UTC)
	runN := func(n int) testing.BenchmarkResult {
		views := make([]WorldViewSpec, n)
		for i := 0; i < n; i++ {
			views[i] = WorldViewSpec{Name: fmt.Sprintf("v%d", i), Partitions: []WorldPartition{PartDue, PartContested, PartActive}, SubjectPrefix: "runtime."}
		}
		return testing.Benchmark(func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				led, _ := LoadLedger(context.Background(), h, cfg)
				wb, _ := svc.BuildWorldBase(context.Background(), h, cfg, led, nil, views)
				for _, v := range views {
					_, _ = wb.Project(context.Background(), v, asOf)
				}
			}
		})
	}
	r1 := runN(1)
	r8 := runN(8)
	ratio := float64(r8.NsPerOp()) / float64(max(1, r1.NsPerOp()))
	t.Logf("SB-2 Gate: 1view=%dms 8views=%dms ratio=%.2f (<= 1.50)", r1.NsPerOp()/1e6, r8.NsPerOp()/1e6, ratio)
	if ratio > 1.50 {
		t.Fatalf("SB-2 Gate FAILED: 8 views (%d ns) > 1 view (%d ns) * 1.50", r8.NsPerOp(), r1.NsPerOp())
	}
}
