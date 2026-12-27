package bio

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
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

	// Hidden superseded parent (in forbidden topic "private") for visible child + supersede fork!
	hiddenParent := sb3StateEntry("k-r4-secret-parent", "ops.fork", "given", "", "Secret parent", "parent", "2026-01-01T00:00:00Z")
	hiddenParent.Topic = "private"

	// Visible state entry with review_at shadow-folded under a hidden out-of-scope head (different topic),
	// AND superseding hiddenParent (so unscoped Revisions==2, scoped VisibleRevisions==1),
	// AND referencing both a hidden entry: and a session: in EvidenceRefs!
	vis := sb3StateEntry("k-r4-vis", "ops.check", "given", "", "Check ops", "check", "2026-01-02T00:00:00Z")
	vis.Topic = "public"
	vis.ReviewAt = "2026-03-02"
	vis.Supersedes = hiddenParent.ID
	vis.EvidenceRefs = []string{"entry:" + hiddenParent.ID, "session:s-secret-01#turn:1", "git-commit:0123456789abcdef0123456789abcdef01234567"}

	// Visible sibling also superseding hiddenParent -> ConflictSupersedeFork with grp.Key == hiddenParent.ID!
	visFork := sb3StateEntry("k-r4-vis-fork", "ops.check2", "given", "", "Check ops fork", "fork", "2026-01-03T00:00:00Z")
	visFork.Topic = "public"
	visFork.Supersedes = hiddenParent.ID

	hiddenHead := sb3StateEntry("k-r4-secret-head", "ops.check", "given", "", "Updated ops secret", "updated", "2026-01-05T00:00:00Z")
	hiddenHead.Topic = "private"
	hiddenHead.Scope = "self" // different scope prevents strict dismissal so FoldedInto IS populated unscoped!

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

	entries := []EntryV4{hiddenParent, vis, visFork, hiddenHead, hiddenGrain, unknownLaw}
	fold := FoldEntriesV4(entries)
	si := BuildSlotIndex(fold.Canonical, AmendOverlay{})

	// Unscoped CONTROL (P1-7): prove FoldedInto, fork Key, hidden EvidenceRefs, and Revisions==2
	// ARE genuinely present unscoped before asserting they are stripped/recomputed under scope!
	dueUnscoped := CollectDueReviewsWithOptions(fold.Canonical, fold.SupersededSet, si.ShadowFolded, now, DueReviewOptions{
		SlotIndex: si,
	}, redact.Policy{})
	if len(dueUnscoped) != 1 || dueUnscoped[0].FoldedInto != hiddenHead.ID {
		t.Fatalf("R4 control FAILED: expected unscoped FoldedInto=%q, got %+v", hiddenHead.ID, dueUnscoped)
	}
	sfUnscoped := ScopeFold(fold, AmendOverlay{}, nil)
	if sfUnscoped.VisibleRevisions(vis.ID) != 2 {
		t.Fatalf("R4 control FAILED: expected unscoped Revisions=2, got %d", sfUnscoped.VisibleRevisions(vis.ID))
	}
	if len(sfUnscoped.ConflictGroups()) == 0 || sfUnscoped.ConflictGroups()[0].Key != hiddenParent.ID {
		t.Fatalf("R4 control FAILED: expected unscoped fork Key=%q, got %+v", hiddenParent.ID, sfUnscoped.ConflictGroups())
	}

	// Now enforce restricted state-only PeerScope!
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
	if gotRev := sf.VisibleRevisions(vis.ID); gotRev != 1 {
		t.Fatalf("R4/P1-7 FAILED: scoped VisibleRevisions=%d (leaked hidden parent), want 1", gotRev)
	}
	filteredRefs := sf.FilterEvidenceRefs(vis.EvidenceRefs)
	if !slices.Equal(filteredRefs, []string{"git-commit:0123456789abcdef0123456789abcdef01234567"}) {
		t.Fatalf("R4/P1-7 FAILED: FilterEvidenceRefs leaked hidden entry/session refs: %v", filteredRefs)
	}
	for _, cg := range sf.ConflictGroups() {
		if cg.Key != "" {
			t.Fatalf("R4/P1-7 FAILED: scoped conflict group leaked hidden parent Key=%q: %+v", cg.Key, cg)
		}
	}

	activeIDs := make([]string, 0, len(sf.ActiveEntries()))
	for _, ae := range sf.ActiveEntries() {
		activeIDs = append(activeIDs, ae.ID)
	}
	raw, _ := json.Marshal(struct {
		Due          []DueReview           `json:"due"`
		Warnings     []string              `json:"warnings"`
		Conflicts    []ScopedConflictGroup `json:"conflicts"`
		EvidenceRefs []string              `json:"evidence_refs"`
		ActiveIDs    []string              `json:"active_ids"`
	}{Due: due, Warnings: sf.Warnings(), Conflicts: sf.ConflictGroups(), EvidenceRefs: filteredRefs, ActiveIDs: activeIDs})
	for _, secret := range []string{hiddenHead.ID, hiddenParent.ID, hiddenGrain.ID, "s-secret-01", WarnInvisibleUnicode} {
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
		z := z
		t.Run(z.name, func(t *testing.T) {
			loc, err := time.LoadLocation(z.name)
			if err != nil {
				t.Skipf("tzdata unavailable for %s: %v", z.name, err)
			}
			asOf, err := ParseWorldAsOf("", z.probe, loc)
			if err != nil {
				t.Fatalf("ParseWorldAsOf(%s): %v", z.name, err)
			}
			// Re-parsing echoed label must produce identical fixed-offset instant, label, and zone offset!
			roundTrip, err := ParseWorldAsOf(asOf.Label, time.Now(), time.UTC)
			if err != nil || roundTrip.Label != asOf.Label || !roundTrip.Instant.Equal(asOf.Instant) {
				t.Fatalf("zone %s round-trip drift: %+v vs %+v (err=%v)", z.name, asOf, roundTrip, err)
			}
		})
	}

	// P1-4: Exact DST transition parity test (America/Los_Angeles spring-forward):
	// omitted as_of on page 1 MUST use fixed offset identically to page 2 re-parsed cur.D!
	t.Run("P1_4_DSTPaginationParity_LosAngeles", func(t *testing.T) {
		la, err := time.LoadLocation("America/Los_Angeles")
		if err != nil {
			t.Skipf("tzdata unavailable for America/Los_Angeles: %v", err)
		}
		probe := time.Date(2026, 3, 7, 12, 0, 0, 0, la) // 2026-03-07T12:00:00-08:00 (day before US spring-forward)
		page1AsOf, err := ParseWorldAsOf("", probe, la)
		if err != nil {
			t.Fatal(err)
		}
		page2AsOf, err := ParseWorldAsOf(page1AsOf.Label, time.Now(), time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		ev := sb3StateEntry("k-dst-1", "ops.dst", "given", "", "DST check", "body", "2026-03-01T00:00:00Z")
		ev.ReviewAt = "2026-03-09T07:30:00Z" // 23:30 -08:00 on Mar 8 (1 day away in fixed -08:00), vs 00:30 -07:00 on Mar 9 in DST-aware LA!
		foldDST := FoldEntriesV4([]EntryV4{ev})
		one := 1
		d1 := CollectEntityDueReviews(foldDST.Canonical, foldDST, ConfigV3{}, page1AsOf.Instant, DueReviewOptions{
			DueWithin: &one, Zone: page1AsOf.Zone,
		}, redact.Policy{})
		d2 := CollectEntityDueReviews(foldDST.Canonical, foldDST, ConfigV3{}, page2AsOf.Instant, DueReviewOptions{
			DueWithin: &one, Zone: page2AsOf.Zone,
		}, redact.Policy{})
		if !reflect.DeepEqual(d1, d2) || len(d1) != 1 || d1[0].DaysUntil != 1 {
			t.Fatalf("P1-4 FAILED: page 1 vs page 2 DST mismatch: page1=%+v page2=%+v", d1, d2)
		}
	})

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
	callerStore := SkeletonStoreFromHome(callerHome, true)
	if err := PersistWorldSkeleton(context.Background(), callerStore, peerHome, peerCfg, base1, s1, listing1, cacheable1, now, hooks); err != nil {
		t.Fatal(err)
	}
	if !hookFired {
		t.Fatal("AfterScan hook did not run")
	}
	// Because S1 != S2, NO skeleton file may exist for peerCfg!
	if keys, ok, _ := loadOrCreateSBWSKeys(callerStore, false); ok {
		if _, err := os.Stat(filepath.Join(callerStore.CachePath, sbws01DirName, skeletonFileName(keys, peerCfg.EntityID))); !os.IsNotExist(err) {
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
	if err := PersistWorldSkeleton(context.Background(), callerStore, peerHome, peerCfg, base2, s2, listing2, cacheable2, now, nil); err != nil {
		t.Fatal(err)
	}

	// Verify zero plaintext keys/titles in the raw SBWS01 file!
	keys, ok, err := loadOrCreateSBWSKeys(callerStore, false)
	if err != nil || !ok {
		t.Fatalf("expected master key created: %v", err)
	}
	skelPath := filepath.Join(callerStore.CachePath, sbws01DirName, skeletonFileName(keys, peerCfg.EntityID))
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
	otherPath := filepath.Join(callerStore.CachePath, sbws01DirName, skeletonFileName(keys, otherCfg.EntityID))
	if err := os.WriteFile(otherPath, rawBin, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, st := loadAndVerifySkeleton(callerStore, otherCfg.EntityID, s2, listing2, now); st != SkelQuarantined {
		t.Fatalf("R8 FAILED: swapped cross-entity skeleton state=%s, want QUARANTINED", st)
	}

	// Hot path works & matches cold path, including partial prefix "prog" NOT silently dropping "progress.alpha"!
	sv, st := loadAndVerifySkeleton(callerStore, peerCfg.EntityID, s2, listing2, now)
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
	if _, st := loadAndVerifySkeleton(callerStore, peerCfg.EntityID, s2, listing2, now); st != SkelStale {
		t.Fatalf("TestSkeletonFoldRevMismatch FAILED: expected SkelStale for fold_rev=1, got %s", st)
	}

	// ProjRev=1 (pre-fix v1 skeleton) with valid CRCs + MAC -> STALE!
	tamperedProj := slices.Clone(rawBin)
	binary.LittleEndian.PutUint32(tamperedProj[24:28], 1)
	// Clear proj_rev=2 TotalFolded bytes 216..220 so proj_rev=1 reserved check passes.
	binary.LittleEndian.PutUint32(tamperedProj[216:220], 0)
	hdrCRC2 := crc32.Checksum(tamperedProj[0:252], crc32Castagnoli)
	binary.LittleEndian.PutUint32(tamperedProj[252:256], hdrCRC2)
	mac2 := hmac32(keys.kMAC, tamperedProj[:bodyEnd])
	copy(tamperedProj[bodyEnd:], mac2[:])
	if err := os.WriteFile(skelPath, tamperedProj, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, st := loadAndVerifySkeleton(callerStore, peerCfg.EntityID, s2, listing2, now); st != SkelStale {
		t.Fatalf("TestSkeletonProjRevMismatch FAILED: expected SkelStale for proj_rev=1, got %s", st)
	}

	// Bit-flip corruption -> QUARANTINED!
	corrupt := slices.Clone(rawBin)
	corrupt[100] ^= 0xff
	if err := os.WriteFile(skelPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, st := loadAndVerifySkeleton(callerStore, peerCfg.EntityID, s2, listing2, now); st != SkelQuarantined {
		t.Fatalf("expected SkelQuarantined on corrupted skeleton, got %s", st)
	}
}

func TestR12MaxPeers128AndOver64OptIn(t *testing.T) {
	self := "e2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fakeRoot := t.TempDir()
	makePeers := func(n int) []Peer {
		out := make([]Peer, n)
		const base32 = "abcdefghijklmnopqrstuvwxyz234567"
		for i := 0; i < n; i++ {
			id := fmt.Sprintf("e2%c%c%c%s", base32[i%32], base32[(i/32)%32], base32[(i/1024)%32], strings.Repeat("b", 29))
			out[i] = Peer{
				Alias:          fmt.Sprintf("peer-%03d", i),
				EntityID:       id,
				Path:           filepath.Join(fakeRoot, fmt.Sprintf("fake-peer-%03d", i), ".sula-bio"),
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

	// R12 LinkPeers opt-in test: 65th peer rejected without AllowOver64Peers and accepted with it!
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)
	fromDir := filepath.Join(base, "from", ".sula-bio")
	toDir := filepath.Join(base, "to", ".sula-bio")
	_ = os.MkdirAll(filepath.Dir(fromDir), 0o700)
	_ = os.MkdirAll(filepath.Dir(toDir), 0o700)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent-bl"), Clock: func() time.Time { return now }}
	if _, err := svc.InitializeV3WithOptions(context.Background(), fromDir, Config{EntityKind: "project", DisplayName: "r12-from"}, InitV3Options{NoGit: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitializeV3WithOptions(context.Background(), toDir, Config{EntityKind: "project", DisplayName: "r12-to"}, InitV3Options{NoGit: true}); err != nil {
		t.Fatal(err)
	}
	// Seed 64 approved existing peers in fromDir's private/peers.json + trust.json.
	fh, err := store.OpenHome(fromDir, true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	seedPeers := makePeers(64)
	rawP, _ := json.Marshal(map[string]any{"format": "sula-bio/peers@1", "peers": seedPeers})
	if err := os.WriteFile(filepath.Join(fh.PrivatePath(), "peers.json"), rawP, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, sp := range seedPeers {
		if _, err := ApprovePeerTrust(fh, sp, "seed-64", now); err != nil {
			t.Fatal(err)
		}
	}
	fh.Close()
	if _, err := svc.LinkPeers(context.Background(), PeerLinkOptions{
		FromPath: fromDir, AsAlias: "peer-65", ToPath: toDir, Access: PeerAccessReadOnly, UserHome: userHome,
	}); err == nil {
		t.Fatal("R12 LinkPeers FAILED: 65th peer succeeded without AllowOver64Peers")
	}
	if _, err := svc.LinkPeers(context.Background(), PeerLinkOptions{
		FromPath: fromDir, AsAlias: "peer-65", ToPath: toDir, Access: PeerAccessReadOnly, AllowOver64Peers: true, UserHome: userHome,
	}); err != nil {
		t.Fatalf("R12 LinkPeers FAILED: 65th peer failed even with AllowOver64Peers=true: %v", err)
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
	// Valid-CRC + valid-MAC structured seeds so the fuzzer explores beyond CRC gates!
	var master [32]byte
	for i := range master {
		master[i] = byte(i + 1)
	}
	keys := deriveSBWSKeys(master)
	hdr := sbwsHeader{
		FoldRev:         FoldRev,
		ProjRev:         sbws01ProjRev,
		Flags:           sbwsFlagHasControllers,
		BuiltAtUnixNano: 1700000000000000000,
		KeyID:           keys.keyID,
		EIDHMAC:         keys.eidHMAC("e2fuzzseed0000000000000000000000"),
		ScopeHMAC:       keys.scopeHMAC(nil),
		LedgerHead:      "0123456789abcdef0123456789abcdef",
		ListingCount:    4,
		WarnBits:        sbwsWarnInvisibleUnicode,
	}
	cfgRefs := []sbwsConfigRef{{FileIdx: 0, Field: sbwsCfgTenant}}
	rows := []sbwsRow{
		{FileIdx: 1, RowFlags: sbwsRowActive | sbwsRowState, ShadowHeadRow: sbws01NoIdx, AmendFileIdx: 2},
		{FileIdx: 2, RowFlags: 0, ShadowHeadRow: sbws01NoIdx, AmendFileIdx: sbws01NoIdx},
	}
	if seed, err := encodeSkeleton(hdr, cfgRefs, rows, keys); err == nil {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = DecodeSkeletonForFuzz(data)
	})
}

func TestP0_2SkeletonAbortsWhenGovernanceRefsExceedCap(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	callerHome, _, _, _ := sb1NewLedger(t, "p02-caller", now)
	targetHome, targetCfg, targetSvc, _ := sb1NewLedger(t, "p02-target", now)
	callerStore := SkeletonStoreFromHome(callerHome, true)

	// Record 15 entity.anchors + 1 entity.tenant (= 16 active governance entries = exact cap).
	for i := 0; i < 15; i++ {
		if _, err := targetSvc.Record(context.Background(), targetHome, targetCfg.EntityID, RecordInput{
			Kind: "fact", TemporalLaw: "state", Topic: "infra", SubjectKey: "entity.anchors",
			Title: fmt.Sprintf("Anchor %02d", i), Body: fmt.Sprintf("anchor-%02d", i),
			SourceType: "told:human", IdempotencyKey: fmt.Sprintf("p02-anc-%02d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := targetSvc.Record(context.Background(), targetHome, targetCfg.EntityID, RecordInput{
		Kind: "boundary", TemporalLaw: "state", Topic: "governance", SubjectKey: "entity.tenant",
		Title: "Tenant alpha", Body: "tenant-alpha",
		SourceType: "told:human", IdempotencyKey: "p02-tenant",
	}); err != nil {
		t.Fatal(err)
	}

	views := []WorldViewSpec{{Name: "att", Partitions: []WorldPartition{PartDue}}}
	s1, lst1, c1, err := ComputeStateRoot(context.Background(), targetHome, targetCfg)
	if err != nil || !c1 {
		t.Fatalf("ComputeStateRoot(16): %v", err)
	}
	led1, err := LoadLedger(context.Background(), targetHome, targetCfg)
	if err != nil {
		t.Fatal(err)
	}
	wb1, err := targetSvc.BuildWorldBase(context.Background(), targetHome, targetCfg, led1, nil, views)
	if err != nil {
		t.Fatal(err)
	}
	if err := PersistWorldSkeleton(context.Background(), callerStore, targetHome, targetCfg, wb1, s1, lst1, c1, now, nil); err != nil {
		t.Fatal(err)
	}
	sv1, st1 := loadAndVerifySkeleton(callerStore, targetCfg.EntityID, s1, lst1, now)
	if st1 != SkelValid || sv1 == nil || len(sv1.ConfigRefs) != 16 || sv1.ConfigRefs[0].Field != sbwsCfgTenant {
		t.Fatalf("P0-2 FAILED at 16 refs: expected SkelValid with tenant first, got st=%s refs=%+v", st1, sv1)
	}
	// Warm hydration MUST restore tenant-alpha!
	warmCfg := targetCfg
	warmCfg.Tenant = ""
	if err := hydrateConfigFromSkeletonRefs(context.Background(), targetHome, &warmCfg, sv1, lst1); err != nil {
		t.Fatal(err)
	}
	if warmCfg.Tenant != "tenant-alpha" {
		t.Fatalf("P0-2 FAILED: warm hydration got tenant %q, want tenant-alpha", warmCfg.Tenant)
	}

	// Now add a 16th entity.anchors -> 17 total active entity.* entries (> cap 16)!
	// PersistWorldSkeleton MUST ABORT (never persist a partial ConfigRef set!).
	DeleteWorldSkeleton(callerStore, targetCfg.EntityID)
	if _, err := targetSvc.Record(context.Background(), targetHome, targetCfg.EntityID, RecordInput{
		Kind: "fact", TemporalLaw: "state", Topic: "infra", SubjectKey: "entity.anchors",
		Title: "Anchor 16", Body: "anchor-16",
		SourceType: "told:human", IdempotencyKey: "p02-anc-16",
	}); err != nil {
		t.Fatal(err)
	}
	s2, lst2, c2, err := ComputeStateRoot(context.Background(), targetHome, targetCfg)
	if err != nil || !c2 {
		t.Fatalf("ComputeStateRoot(17): %v", err)
	}
	led2, err := LoadLedger(context.Background(), targetHome, targetCfg)
	if err != nil {
		t.Fatal(err)
	}
	wb2, err := targetSvc.BuildWorldBase(context.Background(), targetHome, targetCfg, led2, nil, views)
	if err != nil {
		t.Fatal(err)
	}
	if err := PersistWorldSkeleton(context.Background(), callerStore, targetHome, targetCfg, wb2, s2, lst2, c2, now, nil); err != nil {
		t.Fatal(err)
	}
	if _, st2 := loadAndVerifySkeleton(callerStore, targetCfg.EntityID, s2, lst2, now); st2 != SkelAbsent {
		t.Fatalf("P0-2 FAILED: persisted partial skeleton with 17 governance entries (state=%s)", st2)
	}
	// SkeletonHydrator MUST fall back cold and still restore tenant-alpha!
	hydCfg := targetCfg
	hydCfg.Tenant = ""
	hyd, err := (SkeletonHydrator{Store: callerStore, Now: now}).Hydrate(context.Background(), targetHome, &hydCfg)
	if err != nil || hyd == nil || hyd.Skeleton != nil || hydCfg.Tenant != "tenant-alpha" {
		t.Fatalf("P0-2 FAILED: cold fallback did not preserve tenant-alpha: tenant=%q hyd=%+v err=%v", hydCfg.Tenant, hyd, err)
	}
}

func TestP1_1HotEqualsColdDifferentialAndAmendWinner(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	callerHome, _, _, _ := sb1NewLedger(t, "p11-caller", now)
	callerStore := SkeletonStoreFromHome(callerHome, true)

	// Build varied ledgers including:
	// - state entries, grain entries, due reviews, supersede chains (Revisions > 1),
	// - competing agent vs human amend.key (P1-2!),
	// - standing laws & contested laws,
	// - multi-group conflicts (conflict scenario),
	// - filtered views (topic, layer, scope, prefix, subject, model, role, limit).
	scenarios := []struct {
		name      string
		seed      uint64
		conflicts bool
		scope     *PeerScope
	}{
		{"clean_unscoped_seed1", 101, false, nil},
		{"clean_unscoped_seed2", 202, false, nil},
		{"clean_scoped_state_only", 303, false, &PeerScope{ScopeMode: PeerScopeStateOnly, AllowTopics: []string{"infra", "ops"}, Restricted: true}},
		{"conflicts_unscoped", 404, true, nil},
		{"conflicts_scoped", 505, true, &PeerScope{AllowTopics: []string{"infra"}, Restricted: true}},
	}

	for _, sc := range scenarios {
		sc := sc
		t.Run(sc.name, func(t *testing.T) {
			rng := rand.New(rand.NewPCG(sc.seed, sc.seed^0x9e3779b9))
			h, cfg, svc, _ := sb1NewLedger(t, "diff-"+sc.name, now)
			topics := []string{"infra", "ops", "architecture"}
			scopes := []string{"ops", "project:alpha", "self"}
			models := []string{"model-a", "model-b"}
			roles := []string{"executor", "reviewer"}

			var recordedIDs []string
			for i := 0; i < 18; i++ {
				tp := topics[rng.IntN(len(topics))]
				if i == 2 {
					tp = "infra" // ensure amended target is visible across all scoped/unscoped scenarios
				}
				sp := scopes[rng.IntN(len(scopes))]
				law := "state"
				kind := "decision"
				sk := fmt.Sprintf("svc.k%02d", i)
				rev := ""
				if i%4 == 0 {
					law = "grain"
					kind = "impression"
					sk = ""
				} else if i%3 == 0 {
					rev = "2026-03-11"
				}
				res, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
					Kind: kind, TemporalLaw: law, Topic: tp, SubjectKey: sk,
					Title: fmt.Sprintf("Entry %02d in %s", i, tp), Body: fmt.Sprintf("Body %02d", i),
					ReviewAt: rev, Scope: sp, Model: models[rng.IntN(len(models))],
					ActorRole: roles[rng.IntN(len(roles))], SourceType: "told:human",
					Concepts: []string{fmt.Sprintf("c%d", i%3)}, Anchors: []string{fmt.Sprintf("path:dir/f%d.go", i%4)},
					EvidenceRefs:   []string{"git-commit:0123456789abcdef0123456789abcdef01234567"},
					IdempotencyKey: fmt.Sprintf("%s-e-%02d", sc.name, i),
				})
				if err != nil {
					t.Fatal(err)
				}
				recordedIDs = append(recordedIDs, res.ID)
			}

			// Add a supersede chain (Revisions == 2) on a state entry!
			if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
				Kind: "correction", TemporalLaw: "state", Topic: "infra", SubjectKey: "svc.k01",
				Supersedes: recordedIDs[1], Title: "Entry 01 revised", Body: "Updated body",
				Scope: "ops", SourceType: "told:human", IdempotencyKey: sc.name + "-rev1",
			}); err != nil {
				t.Fatal(err)
			}

			// P1-1: Add an observation + superseded observation carrying invisible Unicode directly
			// as valid L1 files (tests TotalFolded & WarnInvisibleUnicode parity!).
			writeObs := func(ikey, supersedes, title, body string) EntryV4 {
				rec, raw, err := BuildEntryV4(BuildEntryV4Input{
					EntityID: cfg.EntityID, Namespace: "observer", IdempotencyKey: ikey,
					Kind: "observation", TemporalLaw: "state", Topic: "infra",
					Supersedes: supersedes, Title: title, Body: body,
					EventTime:  EventTime{Time: "2026-03-05T10:00:00Z", Basis: "exact"},
					RecordedAt: "2026-03-05T10:00:00Z", SourceType: "observed", Provenance: "observed:local",
					Confidence: "reported",
				})
				if err != nil {
					t.Fatal(err)
				}
				dst := filepath.Join(h.Path(), filepath.FromSlash(rec.RelPath))
				_ = os.MkdirAll(filepath.Dir(dst), 0o700)
				if err := os.WriteFile(dst, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				return rec
			}
			obs1 := writeObs(sc.name+"-obs1", "", "Obs one", "obs\u200bcarrier")
			_ = writeObs(sc.name+"-obs2", obs1.ID, "Obs two", "obs updated")

			// Add a real session (without session: entry links) so PartSessions runs on hot path & matches cold!
			if _, err := svc.SessionAppend(context.Background(), h, cfg.EntityID, SessionAppendInput{
				SessionID: "sess-diff-01", TurnIndex: 1, Role: "user", Topic: "infra",
				Title: "Session parity check", Content: "Testing session projection parity.",
				IdempotencyKey: sc.name + "-sess-1",
			}); err != nil {
				t.Fatal(err)
			}

			// P1-2: Add competing agent amend.key AND human amend.key on recordedIDs[2]!
			// Human amend MUST win regardless of hash order in fold.Canonical!
			if _, err := svc.RecordAmend(context.Background(), h, cfg.EntityID,
				AmendSpec{Target: recordedIDs[2], Key: "agent.wrong.key"},
				RecordInput{SourceType: "told:agent", IdempotencyKey: sc.name + "-am-agent"},
			); err != nil {
				t.Fatal(err)
			}
			if _, err := svc.RecordAmend(context.Background(), h, cfg.EntityID,
				AmendSpec{Target: recordedIDs[2], Key: "human.win.key"},
				RecordInput{SourceType: "told:human", IdempotencyKey: sc.name + "-am-human"},
			); err != nil {
				t.Fatal(err)
			}

			// Add a standing law.
			lawsInit, _ := ReadLawsTolerant(h, cfg)
			if _, err := svc.ApplyLaw(context.Background(), h, cfg.EntityID, LawOp{
				Action: "add", ExpectRev: lawsInit.Head, OpID: sc.name + "-law1",
				Scope: "infra", Text: "Always verify state root", Why: "safety",
			}); err != nil {
				t.Fatal(err)
			}

			// Add multi-group overlapping conflicts + BOTH visible-parent and hidden-parent supersede forks!
			if sc.conflicts {
				cA, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
					Kind: "decision", TemporalLaw: "state", Topic: "infra", SubjectKey: "conflict.slot",
					Title: "Conflict A", Body: "A", SourceType: "told:human", IdempotencyKey: sc.name + "-ca",
				})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
					Kind: "decision", TemporalLaw: "state", Topic: "infra", SubjectKey: "conflict.slot",
					Title: "Conflict B", Body: "B", ConflictsWith: []string{cA.ID},
					SourceType: "told:human", IdempotencyKey: sc.name + "-cb",
				}); err != nil {
					t.Fatal(err)
				}
				// Supersede fork with VISIBLE parent (topic=infra -> Key MUST equal parent ID even when scoped!)
				visParent, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
					Kind: "decision", TemporalLaw: "state", Topic: "infra", SubjectKey: "fork.vis",
					Title: "Visible fork parent", Body: "vp", SourceType: "told:human", IdempotencyKey: sc.name + "-vp",
				})
				if err != nil {
					t.Fatal(err)
				}
				for _, suffix := range []string{"a", "b"} {
					if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
						Kind: "correction", TemporalLaw: "state", Topic: "infra", SubjectKey: "fork.vis." + suffix,
						Supersedes: visParent.ID, Title: "Vis child " + suffix, Body: "vc",
						SourceType: "told:human", IdempotencyKey: sc.name + "-vc-" + suffix,
					}); err != nil {
						t.Fatal(err)
					}
				}
				// Supersede fork with HIDDEN parent (topic=architecture -> Key MUST be "" when scoped to infra!)
				hidParent, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
					Kind: "decision", TemporalLaw: "state", Topic: "architecture", SubjectKey: "fork.hid",
					Title: "Hidden fork parent", Body: "hp", SourceType: "told:human", IdempotencyKey: sc.name + "-hp",
				})
				if err != nil {
					t.Fatal(err)
				}
				for _, suffix := range []string{"a", "b"} {
					if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
						Kind: "correction", TemporalLaw: "state", Topic: "infra", SubjectKey: "fork.hid." + suffix,
						Supersedes: hidParent.ID, Title: "Hid child " + suffix, Body: "hc",
						SourceType: "told:human", IdempotencyKey: sc.name + "-hc-" + suffix,
					}); err != nil {
						t.Fatal(err)
					}
				}
			}

			views := []WorldViewSpec{
				{Name: "all_parts", Partitions: []WorldPartition{PartDue, PartContested, PartContestedLaws, PartActive, PartGrain, PartLaws, PartSessions}},
				{Name: "filtered_topic", Partitions: []WorldPartition{PartDue, PartActive, PartLaws}, Topic: "infra", Limit: 5},
				{Name: "filtered_prefix", Partitions: []WorldPartition{PartActive}, SubjectPrefix: "human."},
				{Name: "filtered_model", Partitions: []WorldPartition{PartActive}, Model: "model-a", Layer: "state"},
				{Name: "filtered_scope_wc", Partitions: []WorldPartition{PartActive}, Scope: "project:*"},
			}
			asOf, _ := ParseWorldAsOf("2026-03-10", now, time.UTC)

			s1, lst1, cache1, err := ComputeStateRoot(context.Background(), h, cfg)
			if err != nil || !cache1 {
				t.Fatalf("ComputeStateRoot: %v", err)
			}
			led, err := LoadLedger(context.Background(), h, cfg)
			if err != nil {
				t.Fatal(err)
			}
			wb, err := svc.BuildWorldBase(context.Background(), h, cfg, led, sc.scope, views)
			if err != nil {
				t.Fatal(err)
			}
			coldRes := make([]WorldViewResult, len(views))
			for i, v := range views {
				vr, err := wb.Project(context.Background(), v, asOf)
				if err != nil {
					t.Fatal(err)
				}
				coldRes[i] = vr
			}

			if err := PersistWorldSkeleton(context.Background(), callerStore, h, cfg, wb, s1, lst1, cache1, now, nil); err != nil {
				t.Fatal(err)
			}
			sv, st := loadAndVerifySkeleton(callerStore, cfg.EntityID, s1, lst1, now)
			if st != SkelValid || sv == nil {
				t.Fatalf("expected SkelValid, got %s", st)
			}
			hotRes, _, laws, hotOK, err := svc.ProjectFromSkeleton(context.Background(), h, cfg, sv, lst1, sc.scope, views, asOf)
			if err != nil {
				t.Fatal(err)
			}
			if !hotOK {
				t.Fatalf("expected hotOK=true for scenario %s (got cold fallback)", sc.name)
			}
			if !reflect.DeepEqual(hotRes, coldRes) {
				hb, _ := json.MarshalIndent(hotRes, "", "  ")
				cb, _ := json.MarshalIndent(coldRes, "", "  ")
				t.Fatalf("P1-1 FAILED (%s): hot != cold\nHOT:\n%s\nCOLD:\n%s", sc.name, string(hb), string(cb))
			}
			if !slices.Equal(sv.HotWarnings(laws, sc.scope), wb.Warnings()) {
				t.Fatalf("P1-1 FAILED (%s): warnings mismatch: hot=%v cold=%v", sc.name, sv.HotWarnings(laws, sc.scope), wb.Warnings())
			}
			// P1-2: Verify human.win.key won on the hot path!
			if len(hotRes[2].Topics) == 0 {
				t.Fatalf("P1-2 FAILED (%s): winning human.win.key amend not reflected on hot path", sc.name)
			}
		})
	}
}

func TestP1_3SkeletonAbortsOnMissingVisibleRow(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	callerHome, _, _, _ := sb1NewLedger(t, "p13-caller", now)
	targetHome, targetCfg, targetSvc, _ := sb1NewLedger(t, "p13-target", now)
	callerStore := SkeletonStoreFromHome(callerHome, true)

	if _, err := targetSvc.Record(context.Background(), targetHome, targetCfg.EntityID, RecordInput{
		Kind: "decision", TemporalLaw: "state", Topic: "infra", SubjectKey: "ops.one",
		Title: "One", Body: "one", SourceType: "told:human", IdempotencyKey: "p13-1",
	}); err != nil {
		t.Fatal(err)
	}
	s1, lst1, c1, err := ComputeStateRoot(context.Background(), targetHome, targetCfg)
	if err != nil || !c1 {
		t.Fatal(err)
	}
	led, err := LoadLedger(context.Background(), targetHome, targetCfg)
	if err != nil {
		t.Fatal(err)
	}
	views := []WorldViewSpec{{Name: "a", Partitions: []WorldPartition{PartActive}}}
	wb, err := targetSvc.BuildWorldBase(context.Background(), targetHome, targetCfg, led, nil, views)
	if err != nil {
		t.Fatal(err)
	}
	// Pass a truncated listing so entryFileIdx fails for the visible row -> MUST abort persistence!
	badListing := &LedgerListing{Files: nil}
	if err := PersistWorldSkeleton(context.Background(), callerStore, targetHome, targetCfg, wb, s1, badListing, c1, now, nil); err != nil {
		t.Fatal(err)
	}
	if _, st := loadAndVerifySkeleton(callerStore, targetCfg.EntityID, s1, lst1, now); st != SkelAbsent {
		t.Fatalf("P1-3 FAILED: persisted incomplete skeleton when visible row was unmapped (state=%s)", st)
	}
}

func TestP1_6DeletePurgesBinAndBadAndKeySelfHeal(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	callerHome, _, _, _ := sb1NewLedger(t, "p16-caller", now)
	targetHome, targetCfg, targetSvc, _ := sb1NewLedger(t, "p16-target", now)

	// P1-8: AllowWrite=false must write ZERO files (no key, no skeleton).
	roStore := SkeletonStoreFromHome(callerHome, false)
	if _, err := targetSvc.Record(context.Background(), targetHome, targetCfg.EntityID, RecordInput{
		Kind: "decision", TemporalLaw: "state", Topic: "infra", SubjectKey: "ops.a",
		Title: "A", Body: "a", SourceType: "told:human", IdempotencyKey: "p16-a",
	}); err != nil {
		t.Fatal(err)
	}
	s1, lst1, c1, err := ComputeStateRoot(context.Background(), targetHome, targetCfg)
	if err != nil || !c1 {
		t.Fatal(err)
	}
	led, err := LoadLedger(context.Background(), targetHome, targetCfg)
	if err != nil {
		t.Fatal(err)
	}
	wb, err := targetSvc.BuildWorldBase(context.Background(), targetHome, targetCfg, led, nil, []WorldViewSpec{{Name: "a", Partitions: []WorldPartition{PartActive}}})
	if err != nil {
		t.Fatal(err)
	}
	_ = PersistWorldSkeleton(context.Background(), roStore, targetHome, targetCfg, wb, s1, lst1, c1, now, nil)
	if _, err := os.Stat(filepath.Join(callerHome.PrivatePath(), sbws01KeyFileName)); !os.IsNotExist(err) {
		t.Fatal("P1-8 FAILED: world_skel.key created when AllowWrite=false")
	}

	// P2: Truncated world_skel.key must self-heal when AllowWrite=true!
	_ = os.MkdirAll(callerHome.PrivatePath(), 0o700)
	if err := os.WriteFile(filepath.Join(callerHome.PrivatePath(), sbws01KeyFileName), []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	rwStore := SkeletonStoreFromHome(callerHome, true)
	if err := PersistWorldSkeleton(context.Background(), rwStore, targetHome, targetCfg, wb, s1, lst1, c1, now, nil); err != nil {
		t.Fatal(err)
	}
	keys, ok, err := loadOrCreateSBWSKeys(rwStore, false)
	if err != nil || !ok {
		t.Fatalf("P2 FAILED: truncated world_skel.key did not self-heal: ok=%v err=%v", ok, err)
	}

	// Plant a .bad-* quarantine copy alongside the .bin file, then call DeleteWorldSkeleton.
	base := skeletonFileName(keys, targetCfg.EntityID)
	skelDir := filepath.Join(rwStore.CachePath, sbws01DirName)
	badFile := filepath.Join(skelDir, base+".bad-12345")
	if err := os.WriteFile(badFile, []byte("quarantined"), 0o600); err != nil {
		t.Fatal(err)
	}
	// P2 read-only quarantine: corrupting .bin and reading with AllowWrite=false must NOT rename/remove .bin on disk!
	corruptPath := filepath.Join(skelDir, base)
	if err := os.WriteFile(corruptPath, []byte("corrupt-ro-check"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, st := loadAndVerifySkeleton(roStore, targetCfg.EntityID, s1, lst1, now); st != SkelQuarantined {
		t.Fatalf("P2 RO quarantine FAILED: got %s, want SkelQuarantined", st)
	}
	if _, err := os.Stat(corruptPath); err != nil {
		t.Fatalf("P2 RO quarantine FAILED: AllowWrite=false renamed/removed .bin on disk: %v", err)
	}

	DeleteWorldSkeleton(rwStore, targetCfg.EntityID)
	if _, err := os.Stat(filepath.Join(skelDir, base)); !os.IsNotExist(err) {
		t.Fatal("P1-6 FAILED: .bin skeleton not deleted")
	}
	if _, err := os.Stat(badFile); !os.IsNotExist(err) {
		t.Fatal("P1-6 FAILED: .bad-* quarantine file not deleted")
	}
}

func TestP1_7HotPathEvidenceRefBareAndPrefixedHiddenIDs(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	callerHome, _, _, _ := sb1NewLedger(t, "p17-caller", now)
	h, cfg, svc, _ := sb1NewLedger(t, "p17-target", now)
	callerStore := SkeletonStoreFromHome(callerHome, true)

	hidden, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "decision", TemporalLaw: "state", Topic: "private", SubjectKey: "secret.key",
		Title: "Secret", Body: "secret", SourceType: "told:human", IdempotencyKey: "p17-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(context.Background(), h, cfg.EntityID, SessionAppendInput{
		SessionID: "s-p17", TurnIndex: 1, Role: "user", Topic: "public",
		Title: "Secret session turn", Content: "Session content", IdempotencyKey: "p17-sess-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "decision", TemporalLaw: "state", Topic: "public", SubjectKey: "pub.key",
		Title: "Public with hidden ref", Body: "body", SourceType: "told:human",
		EvidenceRefs:   []string{"entry:" + hidden.ID, "session:s-p17#turn:1", "git-commit:0123456789abcdef0123456789abcdef01234567"},
		IdempotencyKey: "p17-pub",
	}); err != nil {
		t.Fatal(err)
	}

	scope := &PeerScope{ScopeMode: PeerScopeStateOnly, AllowTopics: []string{"public"}, AllowSessions: true, Restricted: true}
	views := []WorldViewSpec{{Name: "act", Partitions: []WorldPartition{PartActive}}}
	asOf, _ := ParseWorldAsOf("2026-03-10", now, time.UTC)

	s1, lst1, c1, err := ComputeStateRoot(context.Background(), h, cfg)
	if err != nil || !c1 {
		t.Fatal(err)
	}
	led, err := LoadLedger(context.Background(), h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	wb, err := svc.BuildWorldBase(context.Background(), h, cfg, led, scope, views)
	if err != nil {
		t.Fatal(err)
	}
	coldRes, err := wb.Project(context.Background(), views[0], asOf)
	if err != nil {
		t.Fatal(err)
	}
	if err := PersistWorldSkeleton(context.Background(), callerStore, h, cfg, wb, s1, lst1, c1, now, nil); err != nil {
		t.Fatal(err)
	}
	sv, st := loadAndVerifySkeleton(callerStore, cfg.EntityID, s1, lst1, now)
	if st != SkelValid || sv == nil {
		t.Fatalf("expected SkelValid, got %s", st)
	}
	// On hot path, unresolved hidden entry: ref triggers safe cold fallback (hotOK==false) OR strips hidden ref.
	hotRes, _, _, hotOK, err := svc.ProjectFromSkeleton(context.Background(), h, cfg, sv, lst1, scope, views, asOf)
	if err != nil {
		t.Fatal(err)
	}
	if hotOK {
		if !reflect.DeepEqual(hotRes[0], coldRes) {
			t.Fatalf("P1-7 hot != cold: hot=%+v cold=%+v", hotRes[0], coldRes)
		}
	}
	// Also verify cold result strictly stripped BOTH entry:<hidden> AND session: refs!
	if len(coldRes.Topics) != 1 || !slices.Equal(coldRes.Topics[0].Claims[0].EvidenceRefs, []string{"git-commit:0123456789abcdef0123456789abcdef01234567"}) {
		t.Fatalf("P1-7 FAILED: unexpected scoped EvidenceRefs: %+v", coldRes.Topics)
	}
}

func TestP1_10RenderWorldMultiViewTextAllPartitionsAndPaginated(t *testing.T) {
	// 1. View with only standing laws MUST render laws and NOT say "No matching items."
	snapLaws := WorldMultiViewSnapshot{
		AsOf:     "2026-03-10T00:00:00Z",
		FoldRev:  FoldRev,
		Coverage: WorldCoverage{Targets: 1, OK: 1, Complete: true},
		Entities: []WorldEntityViews{{
			Handle: "@here", EntityID: "e2test", RoleKind: "primary",
			Views: []WorldViewResult{{
				Name: "rules",
				LawsByScope: map[string][]StandingLaw{
					"core": {{ID: "law-1", Scope: "core", Text: "Never drop tenant refs"}},
				},
			}},
		}},
	}
	txtLaws := RenderWorldMultiViewText(snapLaws)
	if !strings.Contains(txtLaws, "Never drop tenant refs") || strings.Contains(txtLaws, "No matching items.") {
		t.Fatalf("P1-10 FAILED on laws view:\n%s", txtLaws)
	}

	// 2. Empty current page WITH next_cursor MUST NOT say "No matching items."
	snapPaged := WorldMultiViewSnapshot{
		AsOf:       "2026-03-10T00:00:00Z",
		FoldRev:    FoldRev,
		Coverage:   WorldCoverage{Targets: 2, OK: 2, Complete: true},
		Entities:   []WorldEntityViews{},
		NextCursor: "wmc2:placeholder",
	}
	txtPaged := RenderWorldMultiViewText(snapPaged)
	if strings.Contains(txtPaged, "No matching items.") {
		t.Fatalf("P1-10 FAILED: paginated snapshot falsely emitted 'No matching items.':\n%s", txtPaged)
	}
}

func TestP1_14LoaderAndStateRootCanonicalMatcherParity(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	h, cfg, svc, _ := sb1NewLedger(t, "p14-parity", now)
	rec, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "decision", TemporalLaw: "state", Topic: "infra", SubjectKey: "ops.p14",
		Title: "Canonical entry", Body: "body", SourceType: "told:human", IdempotencyKey: "p14-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Plant OS/sync parasite files (ignored by BOTH ComputeStateRoot and LoadEntriesCataloged).
	hk := strings.TrimPrefix(rec.ID, "k-")
	shardDir := filepath.Join(h.Path(), "entries", hk[:2])
	for _, noise := range []string{"._k-bad.md", ".DS_Store", "k-x.sync-conflict-1.md", ".tmp-x.md"} {
		if err := os.WriteFile(filepath.Join(shardDir, noise), []byte("noise"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, lst, _, err := ComputeStateRoot(context.Background(), h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	enum, err := EnumerateEntries(h.Root(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := LoadEntriesCataloged(h, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(lst.Files) != 1 || len(enum) != 1 || len(cat) != 1 {
		t.Fatalf("P1-14 parity mismatch: stateRoot=%d enum=%d catalog=%d", len(lst.Files), len(enum), len(cat))
	}

	// Non-noise malformed .md file in shard: ComputeStateRoot excludes it from canonical listing,
	// the catalog leaves it out via the SAME IsCanonicalEntryFilename matcher, and the strict
	// loader still rejects it.
	badMD := filepath.Join(shardDir, "k-not64hex.1234567890ab.md")
	if err := os.WriteFile(badMD, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadEntriesCataloged(h, cfg, false); err != nil || len(got) != 1 {
		t.Fatalf("P1-14 FAILED: catalog must leave out a non-canonical filename: entries=%d err=%v", len(got), err)
	}
	if _, err := EnumerateEntries(h.Root(), cfg); ErrorPayload(err).Code != ErrCorruptEntry {
		t.Fatalf("P1-14 FAILED: strict loader did not reject non-canonical filename via shared matcher: %v", err)
	}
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

func reportBenchP95(b *testing.B, durs []time.Duration) {
	if len(durs) == 0 {
		return
	}
	slices.Sort(durs)
	p95Idx := min(len(durs)-1, int(math.Ceil(0.95*float64(len(durs))))-1)
	b.ReportMetric(float64(durs[p95Idx].Microseconds())/1000.0, "p95-ms/op")
}

func BenchmarkStateRoot7k(b *testing.B) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	base := b.TempDir()
	h, cfg, _ := buildSB1BenchLedger(b, filepath.Join(base, "ledger", ".sula-bio"), filepath.Join(base, "home"), "sr-7k", 7000, "no_trigger", now)
	defer h.Close()
	durs := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		t0 := time.Now()
		if _, _, _, err := ComputeStateRoot(context.Background(), h, cfg); err != nil {
			b.Fatal(err)
		}
		durs = append(durs, time.Since(t0))
	}
	reportBenchP95(b, durs)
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
	callerStore := SkeletonStoreFromHome(callerHome, true)
	if err := PersistWorldSkeleton(context.Background(), callerStore, h, cfg, wb, s1, listing, cacheable, now, nil); err != nil {
		b.Fatal(err)
	}

	durs := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		t0 := time.Now()
		sr, lst, ok, err := ComputeStateRoot(context.Background(), h, cfg)
		if err != nil || !ok {
			b.Fatal(err)
		}
		sv, st := loadAndVerifySkeleton(callerStore, cfg.EntityID, sr, lst, now)
		if st != SkelValid {
			b.Fatalf("expected SkelValid, got %s", st)
		}
		_, _, _, hotOK, err := svc.ProjectFromSkeleton(context.Background(), h, cfg, sv, lst, nil, views, asOf)
		if err != nil || !hotOK {
			b.Fatalf("expected hotOK=true, got %v err=%v", hotOK, err)
		}
		durs = append(durs, time.Since(t0))
	}
	reportBenchP95(b, durs)
}

func BenchmarkSkeletonRebuild7k(b *testing.B) {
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
	callerStore := SkeletonStoreFromHome(callerHome, true)

	h, cfg, svc := buildSB1BenchLedger(b, filepath.Join(base, "peer", ".sula-bio"), userHome, "skel-reb-7k", 7000, "no_trigger", now)
	defer h.Close()

	views := []WorldViewSpec{
		{Name: "attention", Partitions: []WorldPartition{PartDue, PartContested}},
		{Name: "progress", Partitions: []WorldPartition{PartActive}, SubjectPrefix: "runtime."},
	}
	durs := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		t0 := time.Now()
		s1, lst, cacheable, err := ComputeStateRoot(context.Background(), h, cfg)
		if err != nil || !cacheable {
			b.Fatal(err)
		}
		led, err := LoadLedger(context.Background(), h, cfg)
		if err != nil {
			b.Fatal(err)
		}
		wb, err := svc.BuildWorldBase(context.Background(), h, cfg, led, nil, views)
		if err != nil {
			b.Fatal(err)
		}
		if err := PersistWorldSkeleton(context.Background(), callerStore, h, cfg, wb, s1, lst, cacheable, now, nil); err != nil {
			b.Fatal(err)
		}
		durs = append(durs, time.Since(t0))
	}
	reportBenchP95(b, durs)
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
