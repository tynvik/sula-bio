package bio

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

func sb1NewLedger(t *testing.T, name string, now time.Time) (*store.Home, Config, *Service, string) {
	t.Helper()
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	_ = os.MkdirAll(userHome, 0o700)
	ledgerDir := filepath.Join(base, name, ".sula-bio")
	_ = os.MkdirAll(filepath.Dir(ledgerDir), 0o700)
	svc := &Service{
		BlocklistPath: filepath.Join(base, "absent-blocklist"),
		Clock:         func() time.Time { return now },
	}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, Config{
		EntityKind:  "project",
		DisplayName: name,
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, userHome)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, cfg, svc, userHome
}

func sb1WriteEntry(t *testing.T, h *store.Home, in BuildEntryV4Input) EntryV4 {
	t.Helper()
	rec, raw, err := BuildEntryV4(in)
	if err != nil {
		t.Fatal(err)
	}
	full := filepath.Join(h.Path(), filepath.FromSlash(rec.RelPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestDueOnlySupersededKeepsOldReviewAt(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	h, cfg, svc, _ := sb1NewLedger(t, "due-superseded", now)

	oldRec := sb1WriteEntry(t, h, BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "sup-old",
		Kind: "decision", TemporalLaw: "state", Topic: "operations", SubjectKey: "ops.backup.schedule",
		Title: "Backup runs daily at 02:00", Body: "Old schedule.",
		EventTime: EventTime{Time: "2026-03-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-03-01T00:00:00Z",
		ReviewAt: "2026-03-11", SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	sb1WriteEntry(t, h, BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "sup-new",
		Kind: "decision", TemporalLaw: "state", Topic: "operations", SubjectKey: "ops.backup.schedule",
		Title: "Backup runs hourly", Body: "New schedule without review_at.",
		Supersedes: oldRec.ID,
		EventTime:  EventTime{Time: "2026-03-05T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-03-05T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	snap, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, dr := range snap.DueReviews {
		if dr.ID == oldRec.ID {
			t.Fatalf("superseded entry %s leaked into DueReviews: %+v", oldRec.ID, snap.DueReviews)
		}
	}
	if len(snap.DueReviews) != 0 {
		t.Fatalf("expected 0 due reviews, got %+v", snap.DueReviews)
	}
}

func TestStrictShadowFoldMatrix(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	eid := "e2aaaaaaaaaaaaaaaaaaaaaaaaaa"
	mk := func(id, key, scope, prov, title, ts, reviewAt string, conflicts []string) EntryV4 {
		return EntryV4{
			ID: id, HK: id, ContentHex: id, EOpJCS: id, ContentJCS: id,
			EntityID: eid, Kind: "decision", TemporalLaw: "state",
			Topic: "operations", SubjectKey: key, Scope: scope,
			Provenance: prov, SourceType: "told", Title: title, Body: title,
			EventTime: EventTime{Time: ts, Basis: "exact"}, RecordedAt: ts,
			ReviewAt: reviewAt, ConflictsWith: conflicts,
		}
	}

	// Case 1: same key, same scope, equal/higher trust, not contested -> strictly dismissed.
	c1Old := mk("k-1001", "ops.db.engine", "project:alpha", "told:agent", "DB uses MySQL 8", "2026-01-01T00:00:00Z", "2026-03-11", nil)
	c1New := mk("k-1002", "ops.db.engine", "project:alpha", "told:human", "DB uses Postgres 17", "2026-02-01T00:00:00Z", "", nil)

	// Case 2: same key, DIFFERENT scope -> MUST remain with FoldedInto.
	c2Old := mk("k-2001", "ops.cache.engine", "project:alpha", "told:human", "Cache uses Memcached", "2026-01-01T00:00:00Z", "2026-03-11", nil)
	c2New := mk("k-2002", "ops.cache.engine", "project:beta", "told:human", "Cache uses Valkey", "2026-02-01T00:00:00Z", "", nil)

	// Case 3: same key, same scope, LOWER trust head (agent over human) -> MUST remain with FoldedInto.
	c3Old := mk("k-3001", "ops.queue.engine", "project:alpha", "told:human", "Queue uses RabbitMQ", "2026-01-01T00:00:00Z", "2026-03-11", nil)
	c3New := mk("k-3002", "ops.queue.engine", "project:alpha", "told:agent", "Queue uses NATS", "2026-02-01T00:00:00Z", "", nil)

	// Case 4: same key, same scope, trust OK, but EXPLICITLY CONTESTED -> MUST remain.
	c4Old := mk("k-4001", "ops.proxy.engine", "project:alpha", "told:human", "Proxy uses Envoy", "2026-01-01T00:00:00Z", "2026-03-11", []string{"k-4002"})
	c4New := mk("k-4002", "ops.proxy.engine", "project:alpha", "told:human", "Proxy uses HAProxy", "2026-02-01T00:00:00Z", "", []string{"k-4001"})

	entries := []EntryV4{c1Old, c1New, c2Old, c2New, c3Old, c3New, c4Old, c4New}
	fold := FoldEntriesV4(entries)
	due := CollectEntityDueReviews(entries, fold, Config{EntityID: eid}, now, DueReviewOptions{}, redact.Policy{})

	byID := map[string]DueReview{}
	for _, dr := range due {
		byID[dr.ID] = dr
	}
	if _, found := byID[c1Old.ID]; found {
		t.Fatalf("case 1 (same key/scope/trust, uncontested) should be strictly dismissed: %+v", byID[c1Old.ID])
	}
	if dr, found := byID[c2Old.ID]; !found || dr.FoldedInto != c2New.ID {
		t.Fatalf("case 2 (different scope) must remain with FoldedInto=%s, got found=%v dr=%+v", c2New.ID, found, dr)
	}
	if dr, found := byID[c3Old.ID]; !found || dr.FoldedInto != c3New.ID {
		t.Fatalf("case 3 (lower-trust head) must remain with FoldedInto=%s, got found=%v dr=%+v", c3New.ID, found, dr)
	}
	if dr, found := byID[c4Old.ID]; !found {
		t.Fatalf("case 4 (explicitly contested) must remain in due reviews, got %+v", due)
	} else if dr.FoldedInto != "" && dr.FoldedInto != c4New.ID {
		t.Fatalf("case 4 unexpected FoldedInto: %+v", dr)
	}
}

func TestDueOnlyAmendKeyHitsSubjectPrefix(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	h, cfg, svc, _ := sb1NewLedger(t, "due-amend-key", now)

	rec := sb1WriteEntry(t, h, BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "ak-1",
		Kind: "decision", TemporalLaw: "state", Topic: "operations", SubjectKey: "old.slot.key", KeyBy: "given",
		Title: "Check old slot", Body: "Original subject key.",
		EventTime: EventTime{Time: "2026-03-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-03-01T00:00:00Z",
		ReviewAt: "2026-03-11", SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	sb1WriteEntry(t, h, BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "ak-amend",
		Kind: "amend", TemporalLaw: "state", Topic: "operations",
		AmendTarget: rec.ID, AmendKey: "new.slot.key", AmendAt: "2026-03-02T00:00:00Z",
		Title: "Rename slot key", Body: "Amend key to new.slot.key.",
		EventTime: EventTime{Time: "2026-03-02T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-03-02T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	hitSnap, err := svc.World(h, cfg, WorldOptions{DueOnly: true, SubjectPrefix: "new."}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(hitSnap.DueReviews) != 1 || hitSnap.DueReviews[0].ID != rec.ID || hitSnap.DueReviews[0].SubjectKey != "new.slot.key" {
		t.Fatalf("expected amended entry under prefix new., got %+v", hitSnap.DueReviews)
	}

	missSnap, err := svc.World(h, cfg, WorldOptions{DueOnly: true, SubjectPrefix: "old."}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(missSnap.DueReviews) != 0 {
		t.Fatalf("old prefix must not match after amend.key remap, got %+v", missSnap.DueReviews)
	}
}

func TestDueOnlyErasedEntry(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	h, cfg, svc, _ := sb1NewLedger(t, "due-erased", now)

	// Write enough entries (>=32) to trigger SBEC01 catalog + hydrateMem caching.
	for i := 0; i < 36; i++ {
		sb1WriteEntry(t, h, BuildEntryV4Input{
			EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("pad-%02d", i),
			Kind: "impression", TemporalLaw: "grain", Topic: "journal",
			Title: fmt.Sprintf("Pad %d", i), Body: "Padding.",
			EventTime: EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
			SourceType: "told", Provenance: "told:human", Confidence: "reported",
		})
	}
	dueRec := sb1WriteEntry(t, h, BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "erase-due",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "sec.secret.rot",
		Title: "Rotate secret", Body: "Must rotate.",
		EventTime: EventTime{Time: "2026-03-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-03-01T00:00:00Z",
		ReviewAt: "2026-03-11", SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	nameRec := sb1WriteEntry(t, h, BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "erase-name",
		Kind: "decision", TemporalLaw: "state", Topic: "operations", SubjectKey: "entity.name", KeyBy: "given",
		Title: "TemporarySecretName", Body: "name: TemporarySecretName",
		EventTime: EventTime{Time: "2026-03-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-03-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	// Warm SBEC01 catalog and backdate > 3s so hydrateMem activates!
	if _, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, true); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-10 * time.Second)
	_ = filepath.Walk(h.Path(), func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, past, past)
		}
		return nil
	})
	cfgWarm, err := OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	if err := HydrateConfigChecked(h, &cfgWarm); err != nil {
		t.Fatal(err)
	}
	if cfgWarm.DisplayName != "TemporarySecretName" {
		t.Fatalf("expected hydrated DisplayName=TemporarySecretName, got %q", cfgWarm.DisplayName)
	}

	// Erase both entries via official Purge (writes erasure tombstones + rewrites entries).
	if _, err := svc.Purge(context.Background(), h, cfg.EntityID, PurgeInput{
		EntryIDs:    []string{dueRec.ID, nameRec.ID},
		ReasonClass: "user_request",
		By:          "human",
	}); err != nil {
		t.Fatal(err)
	}

	// Backdate entries/ again to prove govDigest (not just mtime) invalidates hydrateMem.
	_ = filepath.Walk(h.Path(), func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, past, past)
		}
		return nil
	})

	// Check twice in the same process (H5: govDigest must invalidate hydrateMem on both calls).
	for attempt := 1; attempt <= 2; attempt++ {
		cfgAfter, err := OpenConfig(h)
		if err != nil {
			t.Fatal(err)
		}
		if err := HydrateConfigChecked(h, &cfgAfter); err != nil {
			t.Fatal(err)
		}
		if cfgAfter.DisplayName == "TemporarySecretName" {
			t.Fatalf("attempt %d: erased entity.name leaked through hydrateMem: %q", attempt, cfgAfter.DisplayName)
		}
		snap, err := svc.World(h, cfgAfter, WorldOptions{DueOnly: true}, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.DueReviews) != 0 || len(snap.Contested) != 0 {
			t.Fatalf("attempt %d: erased entry leaked into DueOnly: due=%+v contested=%+v", attempt, snap.DueReviews, snap.Contested)
		}
	}
}

func TestDueOnlyConcurrentFork(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	eid := "e2bbbbbbbbbbbbbbbbbbbbbbbbbb"
	parent := EntryV4{
		ID: "k-parent", HK: "a1", ContentHex: "11", EntityID: eid, Kind: "decision", TemporalLaw: "state",
		Topic: "architecture", SubjectKey: "arch.db", Title: "Base DB", Body: "Base.",
		EventTime: EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		Provenance: "told:human", SourceType: "told",
	}
	forkA := EntryV4{
		ID: "k-fork-a", HK: "a2", ContentHex: "22", EntityID: eid, Kind: "decision", TemporalLaw: "state",
		Topic: "architecture", SubjectKey: "arch.db", Supersedes: parent.ID, Title: "Fork A Postgres", Body: "A.",
		EventTime: EventTime{Time: "2026-02-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-01T00:00:00Z",
		ReviewAt: "2026-03-11", Provenance: "told:human", SourceType: "told",
	}
	forkB := EntryV4{
		ID: "k-fork-b", HK: "a3", ContentHex: "33", EntityID: eid, Kind: "decision", TemporalLaw: "state",
		Topic: "architecture", SubjectKey: "arch.db", Supersedes: parent.ID, Title: "Fork B SQLite", Body: "B.",
		EventTime: EventTime{Time: "2026-02-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-01T00:00:00Z",
		ReviewAt: "2026-03-11", Provenance: "told:human", SourceType: "told",
	}

	base := []EntryV4{parent, forkA, forkB}
	baseFold := FoldEntriesV4(base)
	baseDue := CollectEntityDueReviews(base, baseFold, Config{EntityID: eid}, now, DueReviewOptions{}, redact.Policy{})
	if len(baseDue) != 2 || !baseFold.ContestedSet[forkA.ID] || !baseFold.ContestedSet[forkB.ID] {
		t.Fatalf("expected both fork branches preserved & contested, due=%+v contested=%v", baseDue, baseFold.Contested)
	}
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 100; i++ {
		perm := slices.Clone(base)
		rng.Shuffle(len(perm), func(a, b int) { perm[a], perm[b] = perm[b], perm[a] })
		f := FoldEntriesV4(perm)
		d := CollectEntityDueReviews(perm, f, Config{EntityID: eid}, now, DueReviewOptions{}, redact.Policy{})
		if !slices.Equal(f.Contested, baseFold.Contested) || len(d) != len(baseDue) || d[0].ID != baseDue[0].ID || d[1].ID != baseDue[1].ID {
			t.Fatalf("perm %d diverged: contested=%v due=%+v", i, f.Contested, d)
		}
	}
}

func TestDueOnlyEmptyLedger(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	h, cfg, svc, _ := sb1NewLedger(t, "due-empty", now)

	snap, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	if snap.TotalActive != 0 || snap.TotalFolded != 0 || len(snap.DueReviews) != 0 || len(snap.Contested) != 0 {
		t.Fatalf("unexpected counts on empty ledger: %+v", snap)
	}
	wantOmitted := []string{"laws", "topics", "grain", "focus"}
	if !slices.Equal(snap.OmittedPartitions, wantOmitted) {
		t.Fatalf("omitted_partitions=%v want %v", snap.OmittedPartitions, wantOmitted)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	// v1.1.6 golden: empty DueReviews is nil and omitted via omitempty; Topics is [].
	if strings.Contains(string(raw), `"due_reviews"`) {
		t.Fatalf("empty DueReviews should remain omitted in JSON (v1.1.6 compatibility): %s", string(raw))
	}
	if !strings.Contains(string(raw), `"omitted_partitions":["laws","topics","grain","focus"]`) {
		t.Fatalf("missing omitted_partitions in JSON: %s", string(raw))
	}
}

func TestDueWindowTimezoneMatrix(t *testing.T) {
	// Modifies time.Local — MUST NOT use t.Parallel().
	origLocal := time.Local
	t.Cleanup(func() { time.Local = origLocal })

	zones := []string{"UTC", "Asia/Shanghai", "America/Los_Angeles", "Africa/Cairo", "Asia/Kathmandu"}
	for _, z := range zones {
		loc, err := time.LoadLocation(z)
		if err != nil {
			t.Skipf("tzdata missing %s: %v", z, err)
		}
		time.Local = loc

		// 1. DST transition / midnight-transition safety: date-only due_before vs RFC3339 review_at
		// Cairo spring-forward happens on last Friday of April (2026-04-24 00:00 -> 01:00);
		// US spring-forward 2026-03-08. Test pure calendar day comparison across boundaries ±1s.
		now := time.Date(2026, 4, 24, 12, 0, 0, 0, loc)
		win, err := newDueReviewWindow(nil, "2026-04-24", now)
		if err != nil {
			t.Fatalf("%s newDueReviewWindow: %v", z, err)
		}
		lastSec := time.Date(2026, 4, 24, 23, 59, 59, 0, loc).Format(time.RFC3339)
		firstSecNext := time.Date(2026, 4, 25, 0, 0, 0, 0, loc).Format(time.RFC3339)
		if d, ok := win.match(lastSec); !ok || d != 0 {
			t.Fatalf("%s lastSec %s should match day 0: ok=%v d=%d", z, lastSec, ok, d)
		}
		if _, ok := win.match(firstSecNext); ok {
			t.Fatalf("%s firstSecNext %s must NOT match due_before=2026-04-24", z, firstSecNext)
		}
		if d, ok := win.match("2026-04-24"); !ok || d != 0 {
			t.Fatalf("%s date-only 2026-04-24 should match day 0: ok=%v d=%d", z, ok, d)
		}
		if _, ok := win.match("2026-04-25"); ok {
			t.Fatalf("%s date-only 2026-04-25 must NOT match due_before=2026-04-24", z)
		}

		// 2. due_before-only overrides default 7-day ceiling (matches 30 days ahead).
		winFar, err := newDueReviewWindow(nil, "2026-06-01", now)
		if err != nil {
			t.Fatal(err)
		}
		if d, ok := winFar.match("2026-05-24"); !ok || d != 30 {
			t.Fatalf("%s due_before-only should match +30d: ok=%v d=%d", z, ok, d)
		}

		// 3. due_within=0 + due_before intersection: only today or overdue AND <= due_before.
		zero := 0
		winZero, err := newDueReviewWindow(&zero, "2026-05-01", now)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := winZero.match("2026-04-24"); !ok {
			t.Fatalf("%s due_within=0+before should match today", z)
		}
		if _, ok := winZero.match("2026-04-25"); ok {
			t.Fatalf("%s due_within=0+before must reject tomorrow", z)
		}

		// 4. Extreme far future date (year 2500 > 292-year time.Duration limit) must NOT overflow daysUntil!
		winExtreme, err := newDueReviewWindow(nil, "2500-01-01", now)
		if err != nil {
			t.Fatal(err)
		}
		if d, ok := winExtreme.match("2500-01-01"); !ok || d < 170000 {
			t.Fatalf("%s far future 2500-01-01 overflowed or failed: ok=%v d=%d", z, ok, d)
		}
	}
}

func TestDueBeforeInvalidRejected(t *testing.T) {
	// Reads global EntryCatalogLoads — MUST NOT use t.Parallel().
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	h, cfg, svc, _ := sb1NewLedger(t, "due-invalid", now)
	sb1WriteEntry(t, h, BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "inv-1",
		Kind: "decision", TemporalLaw: "state", Topic: "operations",
		Title: "Valid entry", Body: "Body.",
		EventTime: EventTime{Time: "2026-03-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-03-01T00:00:00Z",
		ReviewAt: "2026-03-11", SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	beforeLoads := EntryCatalogLoads.Load()
	for _, bad := range []string{"2026-13-01", "not-a-date", "2026-02-30"} {
		_, err := svc.World(h, cfg, WorldOptions{DueOnly: true, DueBefore: bad}, false)
		if err == nil || ErrorPayload(err).Code != ErrInvalidInput {
			t.Fatalf("due_before=%q expected ErrInvalidInput, got %v", bad, err)
		}
	}
	if delta := EntryCatalogLoads.Load() - beforeLoads; delta != 0 {
		t.Fatalf("invalid due_before must fail before catalog load, got EntryCatalogLoads delta=%d", delta)
	}
	// Direct CollectDueReviewsWithOptions also fails closed (never falls back to 7-day window).
	entries, err := LoadEntriesCataloged(h, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := CollectDueReviewsWithOptions(entries, nil, nil, now, DueReviewOptions{DueBefore: "2026-13-01"}, redact.Policy{}); len(got) != 0 {
		t.Fatalf("CollectDueReviewsWithOptions silently fell back on invalid due_before: %+v", got)
	}
}

func TestDueOnlyRejectsForeignCursorPartition(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	h, cfg, svc, _ := sb1NewLedger(t, "due-cursor", now)
	sb1WriteEntry(t, h, BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "cur-1",
		Kind: "decision", TemporalLaw: "state", Topic: "operations",
		Title: "Check item", Body: "Body.",
		EventTime: EventTime{Time: "2026-03-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-03-01T00:00:00Z",
		ReviewAt: "2026-03-11", SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	full, err := svc.World(h, cfg, WorldOptions{}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, foreign := range []string{"state", "laws", "focus", "grain"} {
		cur := EncodeWorldCursor(foreign, 0, full.LedgerHead)
		_, err := svc.World(h, cfg, WorldOptions{DueOnly: true, Cursor: cur}, false)
		if err == nil || ErrorPayload(err).Code != ErrCursorMismatch {
			t.Fatalf("foreign cursor section %q must return ErrCursorMismatch under DueOnly, got %v", foreign, err)
		}
	}
	// Short head prefix (<12 hex chars) must be rejected by DecodeWorldCursor & World.
	shortRaw, _ := json.Marshal(WorldSectionCursor{Section: "due_reviews", Offset: 0, Head: full.LedgerHead[:4]})
	shortCur := "wc1:" + base64.RawURLEncoding.EncodeToString(shortRaw)
	if _, ok := DecodeWorldCursor(shortCur); ok {
		t.Fatalf("DecodeWorldCursor accepted <12-char head prefix %q", shortCur)
	}
	if _, err := svc.World(h, cfg, WorldOptions{DueOnly: true, Cursor: shortCur}, false); ErrorPayload(err).Code != ErrCursorMismatch {
		t.Fatalf("expected ErrCursorMismatch for short head prefix, got %v", err)
	}
	// Valid due_reviews cursor succeeds.
	validCur := EncodeWorldCursor("due_reviews", 0, full.LedgerHead)
	if _, err := svc.World(h, cfg, WorldOptions{DueOnly: true, Cursor: validCur}, false); err != nil {
		t.Fatalf("valid due_reviews cursor failed: %v", err)
	}
}

func TestDueOnlyEquivalentToFullProjection(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	h, cfg, svc, _ := sb1NewLedger(t, "due-equiv", now)

	// Seed standing law, contested state, superseded state, shadow-folded due, normal due, grain.
	if _, err := svc.ApplyLaw(context.Background(), h, cfg.EntityID, LawOp{
		Action: "add", Scope: "core", Text: "Always keep L1 immutable.", Why: "spec",
	}); err != nil {
		t.Fatal(err)
	}
	p1 := sb1WriteEntry(t, h, BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "eq-p1",
		Kind: "decision", TemporalLaw: "state", Topic: "architecture", SubjectKey: "arch.cache",
		Title: "Cache uses Redis 6", Body: "Old.",
		EventTime: EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		ReviewAt: "2026-03-11", SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	sb1WriteEntry(t, h, BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "eq-p2",
		Kind: "decision", TemporalLaw: "state", Topic: "architecture", SubjectKey: "arch.cache",
		Supersedes: p1.ID, Title: "Cache uses Valkey 8", Body: "New.",
		EventTime: EventTime{Time: "2026-02-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-01T00:00:00Z",
		ReviewAt: "2026-03-12", SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	sb1WriteEntry(t, h, BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "eq-c1",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "sec.tls",
		Title: "TLS 1.3 only", Body: "A.",
		EventTime: EventTime{Time: "2026-02-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	sb1WriteEntry(t, h, BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "eq-c2",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "sec.tls",
		Title: "TLS 1.2 + 1.3", Body: "B.",
		EventTime: EventTime{Time: "2026-02-02T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-02T00:00:00Z",
		SourceType: "told", Provenance: "told:agent", Confidence: "reported",
	})
	for i := 0; i < 40; i++ {
		sb1WriteEntry(t, h, BuildEntryV4Input{
			EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("eq-g-%02d", i),
			Kind: "impression", TemporalLaw: "grain", Topic: "journal",
			Title: fmt.Sprintf("Grain %d", i), Body: "Body.",
			EventTime:  EventTime{Time: fmt.Sprintf("2026-01-%02dT00:00:00Z", (i%28)+1), Basis: "exact"},
			RecordedAt: fmt.Sprintf("2026-01-%02dT00:00:00Z", (i%28)+1),
			SourceType: "told", Provenance: "told:human", Confidence: "reported",
		})
	}

	fullSnap, err := svc.World(h, cfg, WorldOptions{}, false)
	if err != nil {
		t.Fatal(err)
	}
	dueSnap, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, false)
	if err != nil {
		t.Fatal(err)
	}

	if dueSnap.LedgerHead != fullSnap.LedgerHead || dueSnap.LawsHead != fullSnap.LawsHead {
		t.Fatalf("head mismatch: due=(%s,%s) full=(%s,%s)", dueSnap.LedgerHead, dueSnap.LawsHead, fullSnap.LedgerHead, fullSnap.LawsHead)
	}
	if dueSnap.TotalActive != fullSnap.TotalActive || dueSnap.TotalFolded != fullSnap.TotalFolded {
		t.Fatalf("count mismatch: due=(%d,%d) full=(%d,%d)", dueSnap.TotalActive, dueSnap.TotalFolded, fullSnap.TotalActive, fullSnap.TotalFolded)
	}
	if !slices.Equal(dueSnap.Warnings, fullSnap.Warnings) {
		t.Fatalf("warnings mismatch: due=%v full=%v", dueSnap.Warnings, fullSnap.Warnings)
	}
	dueJSON, _ := json.Marshal(dueSnap.DueReviews)
	fullDueJSON, _ := json.Marshal(fullSnap.DueReviews)
	if string(dueJSON) != string(fullDueJSON) {
		t.Fatalf("DueReviews mismatch:\ndue:  %s\nfull: %s", dueJSON, fullDueJSON)
	}
	cDueJSON, _ := json.Marshal(dueSnap.Contested)
	cFullJSON, _ := json.Marshal(fullSnap.Contested)
	if string(cDueJSON) != string(cFullJSON) {
		t.Fatalf("Contested mismatch:\ndue:  %s\nfull: %s", cDueJSON, cFullJSON)
	}
	clDueJSON, _ := json.Marshal(dueSnap.ContestedLaws)
	clFullJSON, _ := json.Marshal(fullSnap.ContestedLaws)
	if string(clDueJSON) != string(clFullJSON) {
		t.Fatalf("ContestedLaws mismatch:\ndue:  %s\nfull: %s", clDueJSON, clFullJSON)
	}
	if len(dueSnap.Topics) != 0 || len(dueSnap.Grain) != 0 || len(dueSnap.LawsByScope) != 0 || len(dueSnap.Focus.HotAnchors) != 0 {
		t.Fatalf("DueOnly must omit non-due partitions")
	}
}

// referenceBuildSlotIndexEager mirrors the pre-SB-1 eager ExtractEntryAnchors implementation
// to prove bit-for-bit folding equivalence (R9).
func referenceBuildSlotIndexEager(entries []EntryV4, amend AmendOverlay, conceptAliases map[string]string, hasActiveControllers bool) *SlotIndex {
	fold := FoldEntriesV4(entries)
	anchorDF := make(map[string]int)
	entryAnchors := make(map[string][]string, len(fold.Canonical))
	for _, e := range fold.Canonical {
		if e.Erased || e.Kind == "amend" || e.Kind == "observation" {
			continue
		}
		anch := ExtractEntryAnchors(e)
		entryAnchors[e.ID] = anch
		for _, a := range anch {
			if !strings.HasPrefix(a, "topic:") && !strings.HasPrefix(a, "tag:") {
				anchorDF[a]++
			}
		}
	}
	totalDocs := max(1, len(fold.Canonical))
	isHighIDF := func(a string) bool {
		if strings.HasPrefix(a, "topic:") || strings.HasPrefix(a, "tag:") {
			return false
		}
		df := anchorDF[a]
		return df > 0 && float64(df) <= max(5.0, float64(totalDocs)*0.35)
	}
	// Verify oracle agrees on every pair of canonical entries!
	oracle := newAnchorOracle(fold.Canonical)
	for i := 0; i < len(fold.Canonical); i++ {
		for j := i; j < len(fold.Canonical); j++ {
			idA, idB := fold.Canonical[i].ID, fold.Canonical[j].ID
			want := sharesAnyAnchor(entryAnchors[idA], entryAnchors[idB], isHighIDF)
			got := oracle.sharesHighIDF(idA, idB)
			if got != want {
				panic(fmt.Sprintf("sharesHighIDF mismatch on (%s,%s): got=%v want=%v", idA, idB, got, want))
			}
		}
	}
	return BuildSlotIndexWithGovernance(entries, amend, conceptAliases, hasActiveControllers)
}

func TestAnchorOracleEquivalence(t *testing.T) {
	// R9: Differential check across 200 random mixed state/grain ledgers.
	eid := "e2cccccccccccccccccccccccccc"
	topics := []string{"architecture", "operations", "security", "runtime"}
	vals := []string{"Redis 6", "Valkey 8", "Postgres 17", "SQLite 3", "Envoy 1.30"}
	paths := []string{"/srv/alpha/cfg.yaml", "/srv/beta/app.toml", "/var/lib/shared.db", "/etc/common.conf"}

	for seed := int64(0); seed < 200; seed++ {
		rng := rand.New(rand.NewSource(seed))
		n := 6 + rng.Intn(30)
		entries := make([]EntryV4, 0, n)
		for i := 0; i < n; i++ {
			law := "state"
			kind := "decision"
			if rng.Intn(3) == 0 {
				law = "grain"
				kind = "impression"
			}
			subj := ""
			if law == "state" && rng.Intn(2) == 0 {
				subj = fmt.Sprintf("svc.slot%d", rng.Intn(4))
			}
			v1 := vals[rng.Intn(len(vals))]
			v2 := vals[rng.Intn(len(vals))]
			var title string
			switch rng.Intn(3) {
			case 0:
				title = fmt.Sprintf("svc%d uses %s", rng.Intn(3), v1)
			case 1:
				title = fmt.Sprintf("svc%d migrated from %s to %s", rng.Intn(3), v1, v2)
			default:
				title = fmt.Sprintf("x = %s", v1)
			}
			body := paths[rng.Intn(len(paths))]
			if rng.Intn(3) == 0 {
				body = fmt.Sprintf("unique_tok_%d_%d", seed, i)
			}
			ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Hour).Format(time.RFC3339)
			id := fmt.Sprintf("k-%04x%04x", seed, i)
			entries = append(entries, EntryV4{
				ID: id, HK: fmt.Sprintf("%04x%04x", seed, i), ContentHex: fmt.Sprintf("%04x", i),
				EntityID: eid, Kind: kind, TemporalLaw: law, Topic: topics[rng.Intn(len(topics))],
				SubjectKey: subj, Title: title, Body: body,
				EventTime: EventTime{Time: ts, Basis: "exact"}, RecordedAt: ts,
				Provenance: "told:human", SourceType: "told",
			})
		}
		fold := FoldEntriesV4(entries)
		amend := AmendOverlay{}
		ref := referenceBuildSlotIndexEager(entries, amend, nil, false)
		dueSI := buildSlotIndexForDueReviews(fold, amend, nil, false)
		if !maps.Equal(ref.ShadowFolded, dueSI.ShadowFolded) {
			t.Fatalf("seed %d: ShadowFolded diverged:\nref=%v\ndue=%v", seed, ref.ShadowFolded, dueSI.ShadowFolded)
		}
		if !maps.Equal(ref.ByKey, dueSI.ByKey) {
			t.Fatalf("seed %d: ByKey diverged:\nref=%v\ndue=%v", seed, ref.ByKey, dueSI.ByKey)
		}
		if !maps.Equal(ref.EntrySlotKey, dueSI.EntrySlotKey) {
			t.Fatalf("seed %d: EntrySlotKey diverged:\nref=%v\ndue=%v", seed, ref.EntrySlotKey, dueSI.EntrySlotKey)
		}
	}
}

func TestAnchorOraclePairLocal(t *testing.T) {
	// 7,000+ entries where an unkeyed transition triggers sharesHighIDF with ZERO common rankable anchors
	// (OldVal="8080" matches PrimaryVal="8080", numeric value is not a rankable concept anchor).
	eid := "e2dddddddddddddddddddddddddd"
	entries := make([]EntryV4, 0, 7002)
	entries = append(entries, EntryV4{
		ID: "k-exp1", HK: "e1", ContentHex: "01", EOpJCS: "e1", ContentJCS: "e1", EntityID: eid, Kind: "decision", TemporalLaw: "state",
		Topic: "runtime", SubjectKey: "runtime.port", Title: "alpha = 8080",
		Body:      "Config at /srv/alpha/config.yaml",
		EventTime: EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		Provenance: "told:human", SourceType: "told",
	})
	entries = append(entries, EntryV4{
		ID: "k-unk1", HK: "e2", ContentHex: "02", EOpJCS: "e2", ContentJCS: "e2", EntityID: eid, Kind: "decision", TemporalLaw: "state",
		Topic: "operations", Title: "zeta migrated from 8080 to 9090",
		Body:      "Unrelated prose.",
		EventTime: EventTime{Time: "2026-02-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-01T00:00:00Z",
		Provenance: "told:human", SourceType: "told",
	})
	baseTS := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 7000; i++ {
		ts := baseTS.Add(time.Duration(i) * time.Minute).Format(time.RFC3339)
		entries = append(entries, EntryV4{
			ID: fmt.Sprintf("k-g%05d", i), HK: fmt.Sprintf("g%05d", i), ContentHex: fmt.Sprintf("%05d", i),
			EntityID: eid, Kind: "impression", TemporalLaw: "grain", Topic: "journal",
			Title: fmt.Sprintf("Grain note #%05d", i), Body: fmt.Sprintf("Log /var/log/n_%03d.log", i%100),
			EventTime: EventTime{Time: ts, Basis: "exact"}, RecordedAt: ts,
			Provenance: "told:human", SourceType: "told",
		})
	}
	fold := FoldEntriesV4(entries)
	si, oracle := buildSlotIndexInternal(fold, AmendOverlay{}, nil, false, true)
	if !si.partial {
		t.Fatalf("expected skipCoreAnchors SlotIndex to be marked partial=true")
	}
	if oracle.df != nil {
		t.Fatalf("expected ensureDF NOT to run when there are zero common rankable anchors")
	}
	// Only the compared pair (k-exp1, k-unk1) should be extracted (<= 2).
	if oracle.extracts > 2 {
		t.Fatalf("expected pair-local extractions <= 2, got %d", oracle.extracts)
	}
}

func TestPartialSlotIndexNeverCached(t *testing.T) {
	ResetRuntimeCaches()
	eid := "e2eeeeeeeeeeeeeeeeeeeeeeeeee"
	entries := []EntryV4{
		{
			ID: "k-p1", HK: "p1", ContentHex: "01", EntityID: eid, Kind: "decision", TemporalLaw: "state",
			Topic: "operations", SubjectKey: "ops.mode", Title: "Mode uses fast", Body: "Fast.",
			EventTime: EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
			Provenance: "told:human", SourceType: "told",
		},
	}
	fold := FoldEntriesV4(entries)
	partial := buildSlotIndexForDueReviews(fold, AmendOverlay{}, nil, false)
	if !partial.partial {
		t.Fatal("expected partial=true on due-review SlotIndex")
	}
	putQuantizeMem("partial-test-key", AmendOverlay{}, partial, &ShapeIndex{})
	quantizeMemMu.RLock()
	_, found := quantizeMem["partial-test-key"]
	quantizeMemMu.RUnlock()
	if found {
		t.Fatal("partial SlotIndex MUST NEVER enter quantizeMem cache")
	}
}

func TestHydrateMemSubshardChange(t *testing.T) {
	// R1 + K3: Populate all 256 shard dirs so new entries never touch top-level entries/ mtime.
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	h, cfg, svc, _ := sb1NewLedger(t, "hydrate-subshard", now)

	for i := 0; i < 256; i++ {
		if err := os.MkdirAll(filepath.Join(h.Path(), "entries", fmt.Sprintf("%02x", i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 36; i++ {
		sb1WriteEntry(t, h, BuildEntryV4Input{
			EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("sub-pad-%02d", i),
			Kind: "impression", TemporalLaw: "grain", Topic: "journal",
			Title: fmt.Sprintf("Pad %d", i), Body: "Pad.",
			EventTime: EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
			SourceType: "told", Provenance: "told:human", Confidence: "reported",
		})
	}
	sb1WriteEntry(t, h, BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "tenant-a",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-a", Body: "tenant: tenant-a",
		EventTime: EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	// Warm SBEC01 catalog and backdate everything >10s so hydrateMem caches tenant-a.
	if _, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, true); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-10 * time.Second)
	_ = filepath.Walk(h.Path(), func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, past, past)
		}
		return nil
	})

	cfg1, err := OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	if err := HydrateConfigChecked(h, &cfg1); err != nil {
		t.Fatal(err)
	}
	if cfg1.Tenant != "tenant-a" {
		t.Fatalf("expected initial tenant-a, got %q", cfg1.Tenant)
	}

	// K3 check: HydrateConfigFromEntries == hydrateConfigFromFold(FoldEntriesV4(x)).
	entries, err := LoadEntriesCataloged(h, cfg1, false)
	if err != nil {
		t.Fatal(err)
	}
	cA, _ := OpenConfig(h)
	cB, _ := OpenConfig(h)
	HydrateConfigFromEntries(&cA, entries)
	hydrateConfigFromFold(&cB, FoldEntriesV4(entries))
	if cA.Tenant != cB.Tenant || cA.DisplayName != cB.DisplayName || cA.Lifecycle != cB.Lifecycle || !slices.Equal(cA.Topics, cB.Topics) {
		t.Fatalf("K3 mismatch: entries=%+v fold=%+v", cA, cB)
	}

	// Record top-level entries/ mtime, write tenant-b into an EXISTING sub-shard, and restore top-level mtime!
	topPath := filepath.Join(h.Path(), "entries")
	topInfo, err := os.Stat(topPath)
	if err != nil {
		t.Fatal(err)
	}
	sb1WriteEntry(t, h, BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "tenant-b",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-b", Body: "tenant: tenant-b",
		EventTime: EventTime{Time: "2026-02-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	_ = os.Chtimes(topPath, topInfo.ModTime(), topInfo.ModTime())

	// Even with top-level entries/ mtime unchanged, HydrateConfigChecked MUST immediately read tenant-b!
	cfg2, err := OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	if err := HydrateConfigChecked(h, &cfg2); err != nil {
		t.Fatal(err)
	}
	if cfg2.Tenant != "tenant-b" {
		t.Fatalf("R1 FAILED: stale hydrateMem returned %q instead of tenant-b", cfg2.Tenant)
	}
}

func TestReservedEntityKeyAliasBlocked(t *testing.T) {
	// R6: concept.alias.<reserved> or amend.alias MUST NEVER canonicalize an ordinary write to entity.*
	amend := AmendOverlay{
		AliasGroups: [][]string{
			{"entity.tenant", "custom.very.long.tenant.alias"},
			{"concept.alias.foo", "custom.very.long.concept.alias"},
		},
	}
	aliases := map[string]string{
		"custom.very.long.tenant.alias": "entity.tenant",
	}
	got := CompleteSlotKeyOnWrite(RecordInput{
		Kind: "decision", TemporalLaw: "state", SubjectKey: "custom.very.long.tenant.alias",
		Title: "Ordinary write", Body: "tenant: evil-tenant",
	}, nil, amend, aliases)
	if isReservedEntitySubjectKey(got.Key) {
		t.Fatalf("R6 FAILED: ordinary write canonicalized to reserved key %q", got.Key)
	}
	if got.Key != "custom.very.long.tenant.alias" || got.KeyBy != "given" {
		t.Fatalf("expected original given key preserved, got %+v", got)
	}

	gotConcept := CompleteSlotKeyOnWrite(RecordInput{
		Kind: "decision", TemporalLaw: "state", SubjectKey: "custom.very.long.concept.alias",
		Title: "Ordinary write", Body: "body",
	}, nil, amend, nil)
	if strings.HasPrefix(gotConcept.Key, "concept.alias.") {
		t.Fatalf("R6 FAILED: ordinary write canonicalized to concept.alias.* key %q", gotConcept.Key)
	}

	// Defense-in-depth: hydrateConfigFromFold also ignores any historical KeyBy=="canon" reserved entity.* entry.
	cfg := Config{DisplayName: "safe", Lifecycle: "active"}
	hydrateConfigFromFold(&cfg, FoldEntriesV4([]EntryV4{
		{
			ID: "k-spoof", HK: "s1", ContentHex: "01", Kind: "decision", TemporalLaw: "state",
			SubjectKey: "entity.tenant", KeyBy: "canon", KeyGiven: "custom.alias",
			Provenance: "told:human", SourceType: "told", Title: "evil", Body: "tenant: evil",
			RecordedAt: "2026-03-01T00:00:00Z",
		},
	}))
	if cfg.Tenant != "" {
		t.Fatalf("R6 FAILED: hydrateConfigFromFold accepted KeyBy=canon entity.tenant: %q", cfg.Tenant)
	}
}
