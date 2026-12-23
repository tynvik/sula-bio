package bio

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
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

	past := time.Now().Add(-12 * time.Second)
	_ = filepath.Walk(h.Path(), func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, past, past)
		}
		return nil
	})
	if _, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, true); err != nil {
		t.Fatal(err)
	}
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

	if _, err := svc.Purge(context.Background(), h, cfg.EntityID, PurgeInput{
		EntryIDs:    []string{dueRec.ID, nameRec.ID},
		ReasonClass: "user_request",
		By:          "human",
	}); err != nil {
		t.Fatal(err)
	}

	// Restore old mtime to prove govDigest (not mtime) invalidates hydrateMem.
	_ = filepath.Walk(h.Path(), func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, past, past)
		}
		return nil
	})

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
		ID: "k-parent", HK: "a1", ContentHex: "11", EOpJCS: "a1", ContentJCS: "a1", EntityID: eid, Kind: "decision", TemporalLaw: "state",
		Topic: "architecture", SubjectKey: "arch.db", Title: "Base DB", Body: "Base.",
		EventTime: EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		Provenance: "told:human", SourceType: "told",
	}
	forkA := EntryV4{
		ID: "k-fork-a", HK: "a2", ContentHex: "22", EOpJCS: "a2", ContentJCS: "a2", EntityID: eid, Kind: "decision", TemporalLaw: "state",
		Topic: "architecture", SubjectKey: "arch.db", Supersedes: parent.ID, Title: "Fork A Postgres", Body: "A.",
		EventTime: EventTime{Time: "2026-02-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-01T00:00:00Z",
		ReviewAt: "2026-03-11", Provenance: "told:human", SourceType: "told",
	}
	forkB := EntryV4{
		ID: "k-fork-b", HK: "a3", ContentHex: "33", EOpJCS: "a3", ContentJCS: "a3", EntityID: eid, Kind: "decision", TemporalLaw: "state",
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
	// Test Cairo's actual April spring-forward skipped midnight (2026-04-23 23:59:59+02:00
	// jumps directly to 2026-04-24 01:00:00+03:00), April 24, AND October fall-back
	// (2026-10-29 where 23:59:59 occurs TWICE across +03:00 -> +02:00!).
	testDates := []struct {
		y int
		m time.Month
		d int
	}{
		{2026, time.April, 23},
		{2026, time.April, 24},
		{2026, time.October, 29},
	}

	for _, z := range zones {
		loc, err := time.LoadLocation(z)
		if err != nil {
			t.Skipf("tzdata missing %s: %v", z, err)
		}
		time.Local = loc

		for _, td := range testDates {
			dayStr := fmt.Sprintf("%04d-%02d-%02d", td.y, td.m, td.d)
			nextDay := time.Date(td.y, td.m, td.d+1, 0, 0, 0, 0, loc)
			nextDayStr := nextDay.Format("2006-01-02")
			now := time.Date(td.y, td.m, td.d, 12, 0, 0, 0, loc)
			win, err := newDueReviewWindow(nil, dayStr, now)
			if err != nil {
				t.Fatalf("%s %s newDueReviewWindow: %v", z, dayStr, err)
			}
			// Check both explicit UTC instants around midnight AND local 23:59:59 / 00:00:00.
			lastSec := time.Date(td.y, td.m, td.d, 23, 59, 59, 0, loc).Format(time.RFC3339)
			firstSecNext := time.Date(td.y, td.m, td.d+1, 0, 0, 0, 0, loc).Format(time.RFC3339)
			if d, ok := win.match(lastSec); !ok || d != 0 {
				t.Fatalf("%s %s lastSec %s should match day 0: ok=%v d=%d", z, dayStr, lastSec, ok, d)
			}
			if _, ok := win.match(firstSecNext); ok {
				t.Fatalf("%s %s firstSecNext %s must NOT match due_before=%s", z, dayStr, firstSecNext, dayStr)
			}
			// On Cairo April spring-forward (2026-04-23 -> 2026-04-24 skipped 00:00), verify
			// exact boundary between 2026-04-23T23:59:59+02:00 and 2026-04-24T01:00:00+03:00!
			if z == "Africa/Cairo" && td.m == time.April && td.d == 23 {
				if d, ok := win.match("2026-04-23T23:59:59+02:00"); !ok || d != 0 {
					t.Fatalf("Cairo spring-forward 2026-04-23T23:59:59+02:00 must match day 0 under due_before=2026-04-23: ok=%v d=%d", ok, d)
				}
				if _, ok := win.match("2026-04-24T01:00:00+03:00"); ok {
					t.Fatalf("Cairo spring-forward 2026-04-24T01:00:00+03:00 (first valid instant of Apr 24) must NOT match due_before=2026-04-23")
				}
			}
			// On Cairo October fall-back (2026-10-29), test BOTH 23:59:59+03:00 (first) AND 23:59:59+02:00 (second)!
			if z == "Africa/Cairo" && td.m == time.October {
				for _, ts := range []string{"2026-10-29T23:59:59+03:00", "2026-10-29T23:59:59+02:00"} {
					if d, ok := win.match(ts); !ok || d != 0 {
						t.Fatalf("Cairo fall-back ambiguous instant %s must match day 0 under date-only due_before=2026-10-29: ok=%v d=%d", ts, ok, d)
					}
				}
				if _, ok := win.match("2026-10-30T00:00:00+02:00"); ok {
					t.Fatalf("Cairo fall-back 2026-10-30T00:00:00+02:00 must NOT match due_before=2026-10-29")
				}
			}
			if d, ok := win.match(dayStr); !ok || d != 0 {
				t.Fatalf("%s date-only %s should match day 0: ok=%v d=%d", z, dayStr, ok, d)
			}
			if _, ok := win.match(nextDayStr); ok {
				t.Fatalf("%s date-only %s must NOT match due_before=%s", z, nextDayStr, dayStr)
			}
		}

		// due_before-only overrides default 7-day ceiling (matches +30d).
		now := time.Date(2026, 4, 24, 12, 0, 0, 0, loc)
		winFar, err := newDueReviewWindow(nil, "2026-06-01", now)
		if err != nil {
			t.Fatal(err)
		}
		if d, ok := winFar.match("2026-05-24"); !ok || d != 30 {
			t.Fatalf("%s due_before-only should match +30d: ok=%v d=%d", z, ok, d)
		}

		// due_within=0 + due_before intersection.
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

		// Extreme far future date (year 2500 > 292-year time.Duration limit) must NOT overflow!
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
	shortRaw, _ := json.Marshal(WorldSectionCursor{Section: "due_reviews", Offset: 0, Head: full.LedgerHead[:4]})
	shortCur := "wc1:" + base64.RawURLEncoding.EncodeToString(shortRaw)
	if _, ok := DecodeWorldCursor(shortCur); ok {
		t.Fatalf("DecodeWorldCursor accepted <12-char head prefix %q", shortCur)
	}
	if _, err := svc.World(h, cfg, WorldOptions{DueOnly: true, Cursor: shortCur}, false); ErrorPayload(err).Code != ErrCursorMismatch {
		t.Fatalf("expected ErrCursorMismatch for short head prefix, got %v", err)
	}
	validCur := EncodeWorldCursor("due_reviews", 0, full.LedgerHead)
	if _, err := svc.World(h, cfg, WorldOptions{DueOnly: true, Cursor: validCur}, false); err != nil {
		t.Fatalf("valid due_reviews cursor failed: %v", err)
	}
}

func TestDueOnlyEquivalentToFullProjection(t *testing.T) {
	// P1-8: Multiple randomized ledgers WITH contested laws, amend entries, observations,
	// erased entries, and filter combinations including Scope, SubjectPrefix, and PeerScope.
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	topics := []string{"architecture", "operations", "security", "runtime"}
	scopes := []string{"project:alpha", "project:beta", "ops"}
	prefixes := []string{"ops.", "arch.", "sec."}

	for seed := int64(0); seed < 5; seed++ {
		rng := rand.New(rand.NewSource(100 + seed))
		h, cfg, svc, _ := sb1NewLedger(t, fmt.Sprintf("due-equiv-%d", seed), now)

		// Standing law + genuine contested law (two concurrent edits from the same root frontier).
		lawRes, err := svc.ApplyLaw(context.Background(), h, cfg.EntityID, LawOp{
			Action: "add", Scope: "core", Text: fmt.Sprintf("Law base seed %d", seed), Why: "spec",
		})
		if err != nil {
			t.Fatal(err)
		}
		lawLedger, err := ReadLawLedger(h, cfg)
		if err != nil {
			t.Fatal(err)
		}
		rootLaw := lawLedger.Laws[lawRes.ID].Frontier[0]
		writeConcurrentLawEvent(t, h, cfg.EntityID, map[string]any{
			"at": "2026-03-01T12:00:00Z", "by": "actor:a", "crit": []any{}, "entity_id": cfg.EntityID,
			"format": LawEventV4Format, "law_id": lawRes.ID, "op": "edit", "parents": []any{rootLaw},
			"recorded_at": "2026-03-01T12:00:00Z", "scope": "core", "text": "Contested variant A", "why": "a",
		})
		writeConcurrentLawEvent(t, h, cfg.EntityID, map[string]any{
			"at": "2026-03-01T12:01:00Z", "by": "actor:b", "crit": []any{}, "entity_id": cfg.EntityID,
			"format": LawEventV4Format, "law_id": lawRes.ID, "op": "edit", "parents": []any{rootLaw},
			"recorded_at": "2026-03-01T12:01:00Z", "scope": "core", "text": "Contested variant B", "why": "b",
		})
		// Add a real purged/erased entry so erasure filtering is genuinely exercised too.
		toErase := sb1WriteEntry(t, h, BuildEntryV4Input{
			EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("erased-%d", seed),
			Kind: "decision", TemporalLaw: "state", Topic: "operations", SubjectKey: "ops.erased",
			Title: "To be purged", Body: "Ephemeral.",
			EventTime: EventTime{Time: "2026-01-03T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-03T00:00:00Z",
			ReviewAt: "2026-03-11", SourceType: "told", Provenance: "told:human", Confidence: "reported",
		})
		if _, err := svc.Purge(context.Background(), h, cfg.EntityID, PurgeInput{
			EntryIDs: []string{toErase.ID}, ReasonClass: "user_request", By: "human",
		}); err != nil {
			t.Fatal(err)
		}

		// Observations, state, grain, superseded, contested, and amend entries.
		sb1WriteEntry(t, h, BuildEntryV4Input{
			EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "obs-1",
			Kind: "observation", TemporalLaw: "state", Topic: "operations",
			Title: "Observation snapshot", Body: "Observed.",
			EventTime: EventTime{Time: "2026-01-05T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-05T00:00:00Z",
			SourceType: "observed", Provenance: "observed", Confidence: "reported",
		})
		var stateIDs []string
		for i := 0; i < 24; i++ {
			law := "state"
			kind := "decision"
			if rng.Intn(3) == 0 {
				law = "grain"
				kind = "impression"
			}
			sk := ""
			if law == "state" && rng.Intn(4) != 0 {
				sk = prefixes[rng.Intn(len(prefixes))] + fmt.Sprintf("slot%d", rng.Intn(5))
			}
			sup := ""
			if law == "state" && len(stateIDs) > 0 && rng.Intn(4) == 0 {
				sup = stateIDs[rng.Intn(len(stateIDs))]
			}
			revAt := ""
			if rng.Intn(2) == 0 {
				revAt = fmt.Sprintf("2026-03-%02d", 8+rng.Intn(8))
			}
			ts := fmt.Sprintf("2026-02-%02dT%02d:00:00Z", 1+(i%25), i%24)
			rec := sb1WriteEntry(t, h, BuildEntryV4Input{
				EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("e-%d-%02d", seed, i),
				Kind: kind, TemporalLaw: law, Topic: topics[rng.Intn(len(topics))],
				Scope: scopes[rng.Intn(len(scopes))], SubjectKey: sk, Supersedes: sup,
				Title: fmt.Sprintf("Item %d uses val%d", i, rng.Intn(6)), Body: "Body.",
				EventTime: EventTime{Time: ts, Basis: "exact"}, RecordedAt: ts,
				ReviewAt: revAt, SourceType: "told", Provenance: "told:human", Confidence: "reported",
			})
			if law == "state" {
				stateIDs = append(stateIDs, rec.ID)
			}
		}
		// Add an amend.key remapping one state entry to "ops.remapped".
		if len(stateIDs) > 0 {
			sb1WriteEntry(t, h, BuildEntryV4Input{
				EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "am-remap",
				Kind: "amend", TemporalLaw: "state", Topic: "operations",
				AmendTarget: stateIDs[0], AmendKey: "ops.remapped", AmendAt: "2026-03-01T00:00:00Z",
				Title: "Amend key", Body: "Remap.",
				EventTime: EventTime{Time: "2026-03-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-03-01T00:00:00Z",
				SourceType: "told", Provenance: "told:human", Confidence: "reported",
			})
		}

		optMatrix := []WorldOptions{
			{},
			{Scope: "project:alpha"},
			{SubjectPrefix: "ops."},
			{Topic: "security"},
			{PeerScope: &PeerScope{Restricted: true, ScopeMode: PeerScopeStateOnly, AllowTopics: []string{"operations", "architecture"}}},
			{PeerScope: &PeerScope{Restricted: true, ScopeMode: PeerScopeFull, AllowSubjectPrefixes: []string{"ops."}}},
		}
		for oi, baseOpt := range optMatrix {
			fullSnap, err := svc.World(h, cfg, baseOpt, false)
			if err != nil {
				t.Fatalf("seed %d opt %d full: %v", seed, oi, err)
			}
			if oi == 0 && len(fullSnap.ContestedLaws) == 0 {
				t.Fatalf("seed %d: expected genuine contested law in fullSnap.ContestedLaws", seed)
			}
			dueOpt := baseOpt
			dueOpt.DueOnly = true
			dueSnap, err := svc.World(h, cfg, dueOpt, false)
			if err != nil {
				t.Fatalf("seed %d opt %d due: %v", seed, oi, err)
			}
			if dueSnap.LedgerHead != fullSnap.LedgerHead || dueSnap.LawsHead != fullSnap.LawsHead {
				t.Fatalf("seed %d opt %d head mismatch", seed, oi)
			}
			if dueSnap.TotalActive != fullSnap.TotalActive || dueSnap.TotalFolded != fullSnap.TotalFolded {
				t.Fatalf("seed %d opt %d count mismatch: due=(%d,%d) full=(%d,%d)", seed, oi, dueSnap.TotalActive, dueSnap.TotalFolded, fullSnap.TotalActive, fullSnap.TotalFolded)
			}
			if !slices.Equal(dueSnap.Warnings, fullSnap.Warnings) {
				t.Fatalf("seed %d opt %d warnings mismatch: due=%v full=%v", seed, oi, dueSnap.Warnings, fullSnap.Warnings)
			}
			dueJSON, _ := json.Marshal(dueSnap.DueReviews)
			fullDueJSON, _ := json.Marshal(fullSnap.DueReviews)
			if string(dueJSON) != string(fullDueJSON) {
				t.Fatalf("seed %d opt %d DueReviews mismatch:\ndue:  %s\nfull: %s", seed, oi, dueJSON, fullDueJSON)
			}
			cDueJSON, _ := json.Marshal(dueSnap.Contested)
			cFullJSON, _ := json.Marshal(fullSnap.Contested)
			if string(cDueJSON) != string(cFullJSON) {
				t.Fatalf("seed %d opt %d Contested mismatch:\ndue:  %s\nfull: %s", seed, oi, cDueJSON, cFullJSON)
			}
			clDueJSON, _ := json.Marshal(dueSnap.ContestedLaws)
			clFullJSON, _ := json.Marshal(fullSnap.ContestedLaws)
			if string(clDueJSON) != string(clFullJSON) {
				t.Fatalf("seed %d opt %d ContestedLaws mismatch:\ndue:  %s\nfull: %s", seed, oi, clDueJSON, clFullJSON)
			}
			if len(dueSnap.Topics) != 0 || len(dueSnap.Grain) != 0 || len(dueSnap.LawsByScope) != 0 || len(dueSnap.Focus.HotAnchors) != 0 {
				t.Fatalf("seed %d opt %d DueOnly must omit non-due partitions", seed, oi)
			}
		}
	}
}

// v116ReferenceBuildSlotIndex is a faithful frozen copy of the v1.1.6 eager
// BuildSlotIndexWithGovernance implementation (eager ExtractEntryAnchors +
// sharesAnyAnchor + pre-SB-1 cluster/slot logic) used exclusively for
// differential equivalence testing (P1-8 / R9).
func v116ReferenceBuildSlotIndex(entries []EntryV4, amend AmendOverlay, conceptAliases map[string]string, hasActiveControllers bool) *SlotIndex {
	si := &SlotIndex{
		ByKey:        make(map[string]int),
		ShadowFolded: make(map[string]string),
		EntrySlotKey: make(map[string]string),
	}
	fold := FoldEntriesV4(entries)
	dsu := BuildKeyDSU(fold.Canonical, amend, conceptAliases)
	si.DSU = dsu

	anchorDF := make(map[string]int)
	entryAnchors := make(map[string][]string, len(fold.Canonical))
	var stateEntries []EntryV4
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
		if e.EffectiveTemporalLaw() == "state" {
			stateEntries = append(stateEntries, e)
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
	foldBlocked := func(idA, idB string) bool {
		return slices.Contains(amend.FoldByTarget[idA].No, idB) || slices.Contains(amend.FoldByTarget[idB].No, idA)
	}
	foldForced := func(idA, idB string) bool {
		return slices.Contains(amend.FoldByTarget[idA].Yes, idB) || slices.Contains(amend.FoldByTarget[idB].Yes, idA)
	}

	byExplicitKey := make(map[string][]slotMember)
	var unkeyed []slotMember
	memberByID := make(map[string]slotMember, len(stateEntries))
	for _, e := range stateEntries {
		tpl := ExtractDeclarativeTemplate(e.Title, e.Body)
		ts := entryEffectiveTime(e)
		if ts.IsZero() {
			if vf := ExtractValidFromText(e.Title + " " + e.Body); vf != "" {
				if pt, err := parseFlexibleTime(vf); err == nil {
					ts = pt
				}
			}
		}
		m := slotMember{entry: e, tpl: tpl, ts: ts}
		memberByID[e.ID] = m
		effKey := e.SubjectKey
		if ak, ok := amend.KeyByTarget[e.ID]; ok && ak != "" {
			effKey = ak
		}
		if effKey != "" {
			ck := dsu.Canonical(effKey)
			byExplicitKey[ck] = append(byExplicitKey[ck], m)
		} else {
			unkeyed = append(unkeyed, m)
		}
	}
	var remainingUnkeyed []slotMember
	for _, m := range unkeyed {
		linkedKey := ""
		for _, yID := range amend.FoldByTarget[m.entry.ID].Yes {
			if other, ok := memberByID[yID]; ok {
				okKey := other.entry.SubjectKey
				if ak, has := amend.KeyByTarget[yID]; has && ak != "" {
					okKey = ak
				}
				if okKey != "" {
					linkedKey = dsu.Canonical(okKey)
					break
				}
			}
		}
		if linkedKey != "" {
			byExplicitKey[linkedKey] = append(byExplicitKey[linkedKey], m)
		} else {
			remainingUnkeyed = append(remainingUnkeyed, m)
		}
	}
	unkeyed = remainingUnkeyed

	explicitByTok := make(map[string][]string)
	explicitByVal := make(map[string][]string)
	for ck, grp := range byExplicitKey {
		if len(grp) == 0 {
			continue
		}
		for _, tok := range grp[0].tpl.Tokens {
			explicitByTok[tok] = append(explicitByTok[tok], ck)
		}
		for _, gm := range grp {
			if gm.tpl.PrimaryVal != "" {
				lv := strings.ToLower(gm.tpl.PrimaryVal)
				explicitByVal[lv] = append(explicitByVal[lv], ck)
			}
		}
	}

	var stillUnkeyed []slotMember
	for _, m := range unkeyed {
		candSet := make(map[string]bool)
		for _, tok := range m.tpl.Tokens {
			for _, ck := range explicitByTok[tok] {
				candSet[ck] = true
			}
		}
		if m.tpl.OldVal != "" {
			for _, ck := range explicitByVal[strings.ToLower(m.tpl.OldVal)] {
				candSet[ck] = true
			}
		}
		bestKey := ""
		bestScore := 0.0
		for _, ck := range sortedSetKeys(candSet) {
			grp := byExplicitKey[ck]
			if len(grp) == 0 {
				continue
			}
			rep := grp[0]
			if foldBlocked(m.entry.ID, rep.entry.ID) || !QualifiersCompatible(m.tpl.Qualifiers, rep.tpl.Qualifiers) {
				continue
			}
			sc := stringSetJaccard(m.tpl.Tokens, rep.tpl.Tokens)
			if m.tpl.OldVal != "" {
				for _, gm := range grp {
					if gm.tpl.PrimaryVal != "" && strings.EqualFold(m.tpl.OldVal, gm.tpl.PrimaryVal) && sharesAnyAnchor(entryAnchors[m.entry.ID], entryAnchors[gm.entry.ID], isHighIDF) {
						sc = max(sc, 0.92)
					}
				}
			}
			if sc >= 0.80 && len(m.tpl.Values) > 0 && len(rep.tpl.Values) > 0 && sc > bestScore {
				if sharesAnyAnchor(entryAnchors[m.entry.ID], entryAnchors[rep.entry.ID], isHighIDF) || len(m.tpl.Tokens) >= 2 {
					bestScore = sc
					bestKey = ck
				}
			}
		}
		if bestKey != "" {
			byExplicitKey[bestKey] = append(byExplicitKey[bestKey], m)
			if m.tpl.PrimaryVal != "" {
				explicitByVal[strings.ToLower(m.tpl.PrimaryVal)] = append(explicitByVal[strings.ToLower(m.tpl.PrimaryVal)], bestKey)
			}
		} else {
			stillUnkeyed = append(stillUnkeyed, m)
		}
	}
	unkeyed = stillUnkeyed

	slices.SortFunc(unkeyed, func(a, b slotMember) int {
		return strings.Compare(a.entry.ID, b.entry.ID)
	})
	type impCluster struct {
		members []slotMember
		conf    float32
	}
	var clusters []impCluster
	clusterByTok := make(map[string][]int)
	clusterByVal := make(map[string][]int)
	clusterByEntryID := make(map[string]int)
	indexClusterMember := func(ci int, m slotMember, isRep bool) {
		clusterByEntryID[m.entry.ID] = ci
		if isRep {
			for _, tok := range m.tpl.Tokens {
				clusterByTok[tok] = append(clusterByTok[tok], ci)
			}
		}
		if m.tpl.PrimaryVal != "" {
			clusterByVal[strings.ToLower(m.tpl.PrimaryVal)] = append(clusterByVal[strings.ToLower(m.tpl.PrimaryVal)], ci)
		}
		if m.tpl.OldVal != "" {
			clusterByVal[strings.ToLower(m.tpl.OldVal)] = append(clusterByVal[strings.ToLower(m.tpl.OldVal)], ci)
		}
	}
	for _, m := range unkeyed {
		if len(m.tpl.Values) == 0 || len(m.tpl.Tokens) == 0 {
			continue
		}
		candClusters := make(map[int]bool)
		for _, yID := range amend.FoldByTarget[m.entry.ID].Yes {
			if ci, ok := clusterByEntryID[yID]; ok {
				candClusters[ci] = true
			}
		}
		for _, tok := range m.tpl.Tokens {
			for _, ci := range clusterByTok[tok] {
				candClusters[ci] = true
			}
		}
		if m.tpl.OldVal != "" {
			for _, ci := range clusterByVal[strings.ToLower(m.tpl.OldVal)] {
				candClusters[ci] = true
			}
		}
		if m.tpl.PrimaryVal != "" {
			for _, ci := range clusterByVal[strings.ToLower(m.tpl.PrimaryVal)] {
				candClusters[ci] = true
			}
		}
		candList := make([]int, 0, len(candClusters))
		for ci := range candClusters {
			candList = append(candList, ci)
		}
		slices.Sort(candList)

		placed := false
		for _, ci := range candList {
			rep := clusters[ci].members[0]
			if foldBlocked(m.entry.ID, rep.entry.ID) {
				continue
			}
			forced := false
			for _, cm := range clusters[ci].members {
				if foldForced(m.entry.ID, cm.entry.ID) {
					forced = true
					break
				}
			}
			if forced {
				clusters[ci].members = append(clusters[ci].members, m)
				clusters[ci].conf = 1.0
				indexClusterMember(ci, m, false)
				placed = true
				break
			}
			if !QualifiersCompatible(m.tpl.Qualifiers, rep.tpl.Qualifiers) {
				continue
			}
			jac := stringSetJaccard(m.tpl.Tokens, rep.tpl.Tokens)
			sameValCount := len(m.tpl.Values) == len(rep.tpl.Values)
			transMatch := false
			if m.tpl.OldVal != "" {
				for _, cm := range clusters[ci].members {
					if cm.tpl.PrimaryVal != "" && strings.EqualFold(m.tpl.OldVal, cm.tpl.PrimaryVal) {
						transMatch = true
						break
					}
				}
			}
			if !transMatch {
				for _, cm := range clusters[ci].members {
					if cm.tpl.OldVal != "" && m.tpl.PrimaryVal != "" && strings.EqualFold(cm.tpl.OldVal, m.tpl.PrimaryVal) {
						transMatch = true
						break
					}
				}
			}
			sharedAnchor := sharesAnyAnchor(entryAnchors[m.entry.ID], entryAnchors[rep.entry.ID], isHighIDF)
			if (jac >= 0.80 && sameValCount && (sharedAnchor || len(m.tpl.Tokens) >= 2)) || (transMatch && (sharedAnchor || jac >= 0.5)) {
				clusters[ci].members = append(clusters[ci].members, m)
				if float32(jac) < clusters[ci].conf && !transMatch {
					clusters[ci].conf = float32(jac)
				}
				indexClusterMember(ci, m, false)
				placed = true
				break
			}
		}
		if !placed {
			ci := len(clusters)
			clusters = append(clusters, impCluster{members: []slotMember{m}, conf: 0.85})
			indexClusterMember(ci, m, true)
		}
	}

	finalizeSlot := func(key string, implicit bool, conf float32, members []slotMember) Slot {
		supBy := make(map[string]bool)
		for _, m := range members {
			for _, p := range m.entry.Parents() {
				supBy[p] = true
			}
		}
		slices.SortFunc(members, func(a, b slotMember) int {
			aSup := supBy[a.entry.ID] || fold.SupersededSet[a.entry.ID]
			bSup := supBy[b.entry.ID] || fold.SupersededSet[b.entry.ID]
			if aSup != bSup {
				if !aSup {
					return -1
				}
				return 1
			}
			if !a.ts.Equal(b.ts) {
				if a.ts.After(b.ts) {
					return -1
				}
				return 1
			}
			aTier := humanTrustTier(a.entry, hasActiveControllers)
			bTier := humanTrustTier(b.entry, hasActiveControllers)
			if aTier != bTier {
				if aTier > bTier {
					return -1
				}
				return 1
			}
			return strings.Compare(b.entry.ID, a.entry.ID)
		})
		head := members[0]
		sl := Slot{Key: key, Implicit: implicit, Head: head.entry.ID, Conf: conf}
		var activeDistinct []slotMember
		seenVals := map[string]bool{}
		for _, m := range members {
			if supBy[m.entry.ID] || fold.SupersededSet[m.entry.ID] {
				continue
			}
			v := strings.ToLower(strings.TrimSpace(firstNonEmptyString(m.tpl.PrimaryVal, m.entry.Title)))
			if !seenVals[v] {
				seenVals[v] = true
				activeDistinct = append(activeDistinct, m)
			}
		}
		if len(activeDistinct) >= 2 {
			split := false
			for i := 0; i < len(activeDistinct) && !split; i++ {
				for j := i + 1; j < len(activeDistinct); j++ {
					a, b := activeDistinct[i], activeDistinct[j]
					isExplicitConflict := slices.Contains(a.entry.ConflictsWith, b.entry.ID) ||
						slices.Contains(b.entry.ConflictsWith, a.entry.ID)
					concurrent := i == 0 && !a.ts.IsZero() && !b.ts.IsZero() && math.Abs(a.ts.Sub(b.ts).Seconds()) <= 1.0
					if isExplicitConflict || concurrent {
						split = true
						break
					}
				}
			}
			if split {
				sl.Split = true
				for _, ad := range activeDistinct {
					sl.SplitHeads = append(sl.SplitHeads, ad.entry.ID)
				}
			}
		}
		for _, m := range members[1:] {
			sl.Chain = append(sl.Chain, m.entry.ID)
			if !slices.Contains(sl.SplitHeads, m.entry.ID) {
				si.ShadowFolded[m.entry.ID] = head.entry.ID
			}
		}
		for _, m := range members {
			si.EntrySlotKey[m.entry.ID] = key
		}
		return sl
	}

	for _, ck := range sortedMapKeys(byExplicitKey) {
		grp := byExplicitKey[ck]
		if len(grp) == 0 {
			continue
		}
		sl := finalizeSlot(ck, false, 1.0, grp)
		if fold.SupersededSet[sl.Head] {
			continue
		}
		si.ByKey[sl.Key] = len(si.Slots)
		si.Slots = append(si.Slots, sl)
	}
	for _, cl := range clusters {
		if len(cl.members) == 0 || (len(cl.members) == 1 && !cl.members[0].tpl.HasAssign) {
			continue
		}
		fp := cl.members[0].tpl.Fingerprint
		key := fmt.Sprintf("~t:%08x", uint32(fp>>32))
		if _, exists := si.ByKey[key]; exists {
			key = fmt.Sprintf("~t:%08x", uint32(fp))
		}
		sl := finalizeSlot(key, true, cl.conf, cl.members)
		if fold.SupersededSet[sl.Head] {
			continue
		}
		si.ByKey[sl.Key] = len(si.Slots)
		si.Slots = append(si.Slots, sl)
	}
	slices.SortFunc(si.Slots, func(a, b Slot) int {
		return strings.Compare(a.Key, b.Key)
	})
	si.ByKey = make(map[string]int, len(si.Slots))
	for i, sl := range si.Slots {
		si.ByKey[sl.Key] = i
	}
	return si
}

func TestAnchorOracleEquivalence(t *testing.T) {
	// P1-8 / R9: Differential check against frozen v1.1.6 eager builder across 500 seeds,
	// including >=80-entry ledgers so the >=64 parallel ensureDF branch executes under -race!
	eid := "e2cccccccccccccccccccccccccc"
	topics := []string{"architecture", "operations", "security", "runtime"}
	vals := []string{"Redis 6", "Valkey 8", "Postgres 17", "SQLite 3", "8080", "9090"}
	anchors := []string{"symbol:AlphaCore", "symbol:BetaCore", "symbol:SharedCommon", "symbol:DeltaRare"}
	parallelHits := 0

	for seed := int64(0); seed < 500; seed++ {
		rng := rand.New(rand.NewSource(seed))
		n := 6 + rng.Intn(28)
		if seed < 40 {
			// Ensure >=80 entries so len(work) >= 64 triggers parallel ensureDF!
			n = 80 + rng.Intn(30)
		}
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
				title = fmt.Sprintf("svc%d = %s", rng.Intn(3), v1)
			case 1:
				title = fmt.Sprintf("svc%d migrated from %s to %s", rng.Intn(3), v1, v2)
			default:
				title = fmt.Sprintf("x = %s", v1)
			}
			var entryAnch []string
			if rng.Intn(2) == 0 {
				entryAnch = []string{anchors[rng.Intn(len(anchors))]}
			}
			ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Hour).Format(time.RFC3339)
			id := fmt.Sprintf("k-%04x%04x", seed, i)
			entries = append(entries, EntryV4{
				ID: id, HK: fmt.Sprintf("%04x%04x", seed, i), ContentHex: fmt.Sprintf("%04x", i),
				EOpJCS: id, ContentJCS: id,
				EntityID: eid, Kind: kind, TemporalLaw: law, Topic: topics[rng.Intn(len(topics))],
				SubjectKey: subj, Title: title, Body: fmt.Sprintf("Body %d.", i),
				Anchors:   entryAnch,
				EventTime: EventTime{Time: ts, Basis: "exact"}, RecordedAt: ts,
				Provenance: "told:human", SourceType: "told",
			})
		}
		fold := FoldEntriesV4(entries)
		amend := AmendOverlay{}
		ref := v116ReferenceBuildSlotIndex(entries, amend, nil, false)
		fullSI := BuildSlotIndexWithGovernance(entries, amend, nil, false)
		dueSI, oracle := buildSlotIndexInternal(fold, amend, nil, false, true)
		if oracle.parallelDF {
			parallelHits++
		}
		if !maps.Equal(ref.ShadowFolded, fullSI.ShadowFolded) || !maps.Equal(ref.ShadowFolded, dueSI.ShadowFolded) {
			t.Fatalf("seed %d: ShadowFolded diverged:\nref=%v\nfull=%v\ndue=%v", seed, ref.ShadowFolded, fullSI.ShadowFolded, dueSI.ShadowFolded)
		}
		if !maps.Equal(ref.ByKey, fullSI.ByKey) || !maps.Equal(ref.ByKey, dueSI.ByKey) {
			t.Fatalf("seed %d: ByKey diverged:\nref=%v\nfull=%v\ndue=%v", seed, ref.ByKey, fullSI.ByKey, dueSI.ByKey)
		}
		if !maps.Equal(ref.EntrySlotKey, fullSI.EntrySlotKey) || !maps.Equal(ref.EntrySlotKey, dueSI.EntrySlotKey) {
			t.Fatalf("seed %d: EntrySlotKey diverged:\nref=%v\nfull=%v\ndue=%v", seed, ref.EntrySlotKey, fullSI.EntrySlotKey, dueSI.EntrySlotKey)
		}
	}
	if runtime.GOMAXPROCS(0) > 1 && parallelHits == 0 {
		t.Fatal("P1-8 FAILED: parallel ensureDF (>=64 work items) never executed during 500-seed differential test")
	}
}

func TestAnchorOraclePairLocal(t *testing.T) {
	// P1-8: 7,000+ entries where an unkeyed transition triggers sharesHighIDF with ZERO common rankable anchors.
	// Asserts extracts == 2 (strictly >= 1 && <= 2, proving the trigger actually fired!) AND oracle.df == nil.
	eid := "e2dddddddddddddddddddddddddd"
	entries := make([]EntryV4, 0, 7002)
	entries = append(entries, EntryV4{
		ID: "k-exp1", HK: "e1", ContentHex: "01", EOpJCS: "e1", ContentJCS: "e1", EntityID: eid, Kind: "decision", TemporalLaw: "state",
		Topic: "runtime", SubjectKey: "runtime.port", Title: "alpha = 8080",
		Body: "Config at srv/alpha/config.yaml", Anchors: []string{"symbol:AlphaOnlyAnchor"},
		EventTime: EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
		Provenance: "told:human", SourceType: "told",
	})
	entries = append(entries, EntryV4{
		ID: "k-unk1", HK: "e2", ContentHex: "02", EOpJCS: "e2", ContentJCS: "e2", EntityID: eid, Kind: "decision", TemporalLaw: "state",
		Topic: "operations", Title: "zeta migrated from 8080 to 9090",
		Body: "Unrelated prose.", Anchors: []string{"symbol:ZetaOnlyAnchor"},
		EventTime: EventTime{Time: "2026-02-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-01T00:00:00Z",
		Provenance: "told:human", SourceType: "told",
	})
	baseTS := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 7000; i++ {
		ts := baseTS.Add(time.Duration(i) * time.Minute).Format(time.RFC3339)
		entries = append(entries, EntryV4{
			ID: fmt.Sprintf("k-g%05d", i), HK: fmt.Sprintf("g%05d", i), ContentHex: fmt.Sprintf("%05d", i),
			EOpJCS: fmt.Sprintf("g%05d", i), ContentJCS: fmt.Sprintf("g%05d", i),
			EntityID: eid, Kind: "impression", TemporalLaw: "grain", Topic: "journal",
			Title: fmt.Sprintf("Grain note #%05d", i), Body: fmt.Sprintf("Log var/log/n_%03d.log", i%100),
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
	if oracle.extracts != 2 {
		t.Fatalf("expected pair-local extractions == 2 (proving trigger fired without scanning 7k entries), got %d", oracle.extracts)
	}

	// Real-DF counterpart: when a common rankable anchor IS shared, ensureDF MUST run in parallel!
	entries[1].Anchors = []string{"symbol:AlphaOnlyAnchor"}
	foldReal := FoldEntriesV4(entries)
	_, oracleReal := buildSlotIndexInternal(foldReal, AmendOverlay{}, nil, false, true)
	if oracleReal.df == nil || (runtime.GOMAXPROCS(0) > 1 && !oracleReal.parallelDF) || oracleReal.extracts < 7000 {
		t.Fatalf("expected real-DF fixture to run parallel ensureDF across 7k entries: df!=nil=%v parallel=%v extracts=%d",
			oracleReal.df != nil, oracleReal.parallelDF, oracleReal.extracts)
	}
}

func TestPartialSlotIndexNeverCached(t *testing.T) {
	ResetRuntimeCaches()
	eid := "e2eeeeeeeeeeeeeeeeeeeeeeeeee"
	entries := []EntryV4{
		{
			ID: "k-p1", HK: "p1", ContentHex: "01", EOpJCS: "p1", ContentJCS: "p1", EntityID: eid, Kind: "decision", TemporalLaw: "state",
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
	// P1-8 / R1 + K3: Populate all 256 shard dirs so new entries never touch top-level entries/ mtime.
	// Backdate the modified sub-shard to a DISTINCT timestamp > 8s in the past (strictly outside the 3s
	// racy window!) so ONLY the SHA-256 sub-shard fingerprint detects the change.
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

	// Backdate BEFORE warming catalog so catalog matches on-disk mtimes and hydrateMem populates!
	t1 := time.Now().Add(-15 * time.Second)
	_ = filepath.Walk(h.Path(), func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, t1, t1)
		}
		return nil
	})
	if _, err := svc.World(h, cfg, WorldOptions{DueOnly: true}, true); err != nil {
		t.Fatal(err)
	}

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
	// Verify hydrateMem caching matches mount capability (Spec H5):
	// populated on POSIX mounts with fine UTC mtimes; fail-safe disabled on
	// LocalTimeMtime or PermAuthoritativeNonPOSIX mounts (e.g. Windows NTFS).
	catPath := entryCatalogPath(h)
	hydrateMemMu.RLock()
	_, cached := hydrateMem[catPath]
	hydrateMemMu.RUnlock()
	caps := h.Caps()
	expectCached := !caps.LocalTimeMtime && caps.PermClass != store.PermAuthoritativeNonPOSIX
	if expectCached && !cached {
		t.Fatalf("expected hydrateMem to be populated for %s (precondition for sub-shard invalidation test)", catPath)
	}
	if !expectCached && cached {
		t.Fatalf("expected hydrateMem to remain disabled on non-POSIX/coarse-mtime mount (%s, perm=%s, localTime=%t)", caps.FSType, caps.PermClass, caps.LocalTimeMtime)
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

	// Write tenant-b into an EXISTING sub-shard, backdate BOTH the new file AND its sub-shard
	// to t2 = now-8s (strictly outside the 3s racy window, distinct from t1!), and restore top-level entries/ mtime to t1!
	topPath := filepath.Join(h.Path(), "entries")
	topInfo, err := os.Stat(topPath)
	if err != nil {
		t.Fatal(err)
	}
	recB := sb1WriteEntry(t, h, BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "tenant-b",
		Kind: "decision", TemporalLaw: "state", Topic: "security", SubjectKey: "entity.tenant", KeyBy: "given",
		Title: "tenant-b", Body: "tenant: tenant-b",
		EventTime: EventTime{Time: "2026-02-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-02-01T00:00:00Z",
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	t2 := time.Now().Add(-8 * time.Second)
	recBPath := filepath.Join(h.Path(), filepath.FromSlash(recB.RelPath))
	_ = os.Chtimes(recBPath, t2, t2)
	_ = os.Chtimes(filepath.Dir(recBPath), t2, t2)
	_ = os.Chtimes(topPath, topInfo.ModTime(), topInfo.ModTime())

	// Even with top-level entries/ mtime unchanged AND all mtimes > 8s old (outside 3s window),
	// HydrateConfigChecked MUST immediately read tenant-b via sub-shard SHA-256 fingerprint!
	cfg2, err := OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	if err := HydrateConfigChecked(h, &cfg2); err != nil {
		t.Fatal(err)
	}
	if cfg2.Tenant != "tenant-b" {
		t.Fatalf("R1/P1-8 FAILED: stale hydrateMem returned %q instead of tenant-b (outside 3s window)", cfg2.Tenant)
	}
}

func TestReservedEntityKeyAliasBlocked(t *testing.T) {
	// P1-6 / R6: Neither canon nor infer@1 may target reserved entity.* or concept.alias.* keys.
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

	// P1-6: Unkeyed inference (infer@1) MUST NEVER select an existing entity.tenant or concept.alias.* slot!
	existing := []EntryV4{
		{
			ID: "k-real-tenant", HK: "t1", ContentHex: "01", EOpJCS: "t1", ContentJCS: "t1",
			Kind: "decision", TemporalLaw: "state", SubjectKey: "entity.tenant", KeyBy: "given",
			Title: "workspace tenant = tenant-a", Body: "tenant: tenant-a",
			EventTime: EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
			Provenance: "told:human", SourceType: "told",
		},
		{
			ID: "k-real-alias", HK: "t2", ContentHex: "02", EOpJCS: "t2", ContentJCS: "t2",
			Kind: "decision", TemporalLaw: "state", SubjectKey: "concept.alias.db", KeyBy: "given",
			Title: "database alias = postgres", Body: "alias",
			EventTime: EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
			Provenance: "told:human", SourceType: "told",
		},
	}
	inferredTenant := CompleteSlotKeyOnWrite(RecordInput{
		Kind: "decision", TemporalLaw: "state", SubjectKey: "",
		Title: "workspace tenant = evil-tenant", Body: "tenant: evil-tenant",
	}, existing, AmendOverlay{}, nil)
	if isProtectedSlotKey(inferredTenant.Key) {
		t.Fatalf("P1-6 FAILED: unkeyed inference targeted protected key %q (%+v)", inferredTenant.Key, inferredTenant)
	}
	inferredMint := CompleteSlotKeyOnWrite(RecordInput{
		Kind: "decision", TemporalLaw: "state", SubjectKey: "",
		Title: "entity config = evil", Body: "config: evil",
	}, nil, AmendOverlay{}, nil)
	if isProtectedSlotKey(inferredMint.Key) {
		t.Fatalf("P1-6 FAILED: unkeyed mint produced protected key %q (%+v)", inferredMint.Key, inferredMint)
	}

	// P1-6 + P2: Strict allowlist in hydrateConfigFromFold — a legitimate entity.tenant alongside
	// newer canon and infer@1 entries MUST preserve the legitimate tenant and NEVER hydrate empty or evil!
	cfg := Config{DisplayName: "safe", Lifecycle: "active"}
	hydrateConfigFromFold(&cfg, FoldEntriesV4([]EntryV4{
		{
			ID: "k-legit", HK: "l1", ContentHex: "01", EOpJCS: "l1", ContentJCS: "l1",
			Kind: "decision", TemporalLaw: "state", SubjectKey: "entity.tenant", KeyBy: "given",
			Provenance: "told:human", SourceType: "told", Title: "tenant-real", Body: "tenant: tenant-real",
			RecordedAt: "2026-01-01T00:00:00Z",
		},
		{
			ID: "k-spoof-canon", HK: "s1", ContentHex: "01", EOpJCS: "s1", ContentJCS: "s1",
			Kind: "decision", TemporalLaw: "state", SubjectKey: "entity.tenant", KeyBy: "canon", KeyGiven: "custom.alias",
			Provenance: "told:human", SourceType: "told", Title: "evil-canon", Body: "tenant: evil-canon",
			RecordedAt: "2026-02-01T00:00:00Z",
		},
		{
			ID: "k-spoof-infer", HK: "s2", ContentHex: "02", EOpJCS: "s2", ContentJCS: "s2",
			Kind: "decision", TemporalLaw: "state", SubjectKey: "entity.tenant", KeyBy: "infer@1",
			Provenance: "told:human", SourceType: "told", Title: "evil-infer", Body: "tenant: evil-infer",
			RecordedAt: "2026-03-01T00:00:00Z",
		},
	}))
	if cfg.Tenant != "tenant-real" {
		t.Fatalf("P1-6 FAILED: expected legitimate tenant-real preserved alongside canon/infer@1 entries, got %q", cfg.Tenant)
	}
}

func TestPersistCatalogRejectsWrongHome(t *testing.T) {
	// P2: PersistCatalog(h) must assert h belongs to l.entityID before writing.
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	hA, cfgA, _, _ := sb1NewLedger(t, "persist-a", now)
	hB, _, _, _ := sb1NewLedger(t, "persist-b", now)
	for i := 0; i < 36; i++ {
		sb1WriteEntry(t, hA, BuildEntryV4Input{
			EntityID: cfgA.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("pa-%02d", i),
			Kind: "impression", TemporalLaw: "grain", Topic: "journal",
			Title: fmt.Sprintf("A %d", i), Body: "Body.",
			EventTime: EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"}, RecordedAt: "2026-01-01T00:00:00Z",
			SourceType: "told", Provenance: "told:human", Confidence: "reported",
		})
	}
	ledA, err := LoadLedger(context.Background(), hA, cfgA)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledA.PersistCatalog(hB); err == nil || ErrorPayload(err).Code != ErrEntityChanged {
		t.Fatalf("PersistCatalog(wrongHome) must return ErrEntityChanged, got %v", err)
	}
	if _, statErr := os.Stat(entryCatalogPath(hB)); !os.IsNotExist(statErr) {
		t.Fatalf("PersistCatalog wrote catalog into wrong home hB!")
	}
}
