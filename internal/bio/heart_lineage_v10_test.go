package bio

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

func setupV10TestLedger(t *testing.T, now time.Time) (*Service, *store.Home, ConfigV3) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "bio")
	svc := &Service{Clock: func() time.Time { return now }}
	cfg, err := svc.InitializeV3(context.Background(), dir, ConfigV3{
		EntityKind:  "project",
		DisplayName: "v10-heart-test",
		AttachedTo:  Attachment{Type: "proxy"},
		Policy:      DefaultPolicy(),
		Topics:      []string{"architecture", "operations", "design", "journal", "acme"},
	}, true)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	h, err := store.OpenHome(dir, true, t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { h.Close() })
	return svc, h, cfg
}

func TestHeartAndBoneCoexistenceAndDueReviews(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	svc, h, cfg := setupV10TestLedger(t, now)
	ctx := context.Background()

	// 1. Record multiple grain entries under the SAME topic and subject_key.
	// Even with AdditionalParents pointing to earlier grain entries, they MUST coexist
	// and NEVER supersede one another.
	r1, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "ethos",
		Topic:          "design",
		SubjectKey:     "product-taste",
		Title:          "Restrained industrial clarity over decoration",
		Body:           "Keep interfaces sharp, calm, and legible without hype.",
		SourceType:     "told:human",
		ActorRole:      "owner",
		Harness:        "cli-harness",
		Machine:        "devbox",
		Scope:          "self",
		IdempotencyKey: "grain-ethos-0001",
		EventTime:      EventTime{Time: "2026-11-01T00:00:00Z", Precision: "day", Basis: "told"},
	})
	if err != nil {
		t.Fatalf("record ethos: %v", err)
	}
	r2, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "impression",
		Topic:          "design",
		SubjectKey:     "product-taste",
		Title:          "Felt calm seeing minimal CLI surface",
		Body:           "The fewer flags on the surface, the clearer the mental model feels.",
		SourceType:     "told:human",
		ActorRole:      "owner",
		Voice:          "owner-direct",
		Scope:          "self",
		IdempotencyKey: "grain-imp-0001",
		EventTime:      EventTime{Time: "2026-11-10T00:00:00Z", Precision: "day", Basis: "told"},
	})
	if err != nil {
		t.Fatalf("record impression: %v", err)
	}
	r3, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:              "reflection",
		Topic:             "design",
		SubjectKey:        "product-taste",
		Title:             "Second thought on surface restraint",
		Body:              "Porcelain stays razor-thin while plumbing remains accessible.",
		SourceType:        "told:human",
		ActorRole:         "owner",
		Scope:             "self",
		AdditionalParents: []string{r2.ID}, // Must NOT fold grain r2!
		IdempotencyKey:    "grain-ref-0001",
		EventTime:         EventTime{Time: "2026-11-20T00:00:00Z", Precision: "day", Basis: "told"},
	})
	if err != nil {
		t.Fatalf("record reflection: %v", err)
	}
	r4, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "question",
		Topic:          "design",
		SubjectKey:     "product-taste",
		Title:          "How should memory age across decades?",
		Body:           "Open question about long-horizon readability.",
		SourceType:     "told:human",
		ActorRole:      "owner",
		Scope:          "self",
		IdempotencyKey: "grain-q-0001",
		EventTime:      EventTime{Time: "2026-11-25T00:00:00Z", Precision: "day", Basis: "told"},
	})
	if err != nil {
		t.Fatalf("record question: %v", err)
	}

	// 2. Record a state decision with review_at due in 3 days, plus an overdue one,
	// plus a far-future one (should NOT trigger yet), plus an already-reviewed one.
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		Title:          "Overdue calibration decision",
		Body:           "Verify storage layout after 30 days.",
		ReviewAt:       "2026-12-01",
		SourceType:     "told:human",
		ActorRole:      "coordinator",
		Model:          "gemini-4-carbon-high",
		Harness:        "cli-harness",
		Machine:        "devbox",
		Scope:          "self",
		IdempotencyKey: "state-dec-overdue",
		EventTime:      EventTime{Time: "2026-11-01T00:00:00Z", Precision: "day", Basis: "told"},
	}); err != nil {
		t.Fatalf("record overdue: %v", err)
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		Title:          "Upcoming calibration decision",
		Body:           "Check within a week.",
		ReviewAt:       "2026-12-08",
		SourceType:     "told:human",
		Scope:          "self",
		IdempotencyKey: "state-dec-upcoming",
		EventTime:      EventTime{Time: "2026-11-15T00:00:00Z", Precision: "day", Basis: "told"},
	}); err != nil {
		t.Fatalf("record upcoming: %v", err)
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		Title:          "Far future decision",
		Body:           "Not due until next year.",
		ReviewAt:       "2027-06-01",
		SourceType:     "told:human",
		Scope:          "self",
		IdempotencyKey: "state-dec-future",
		EventTime:      EventTime{Time: "2026-11-15T00:00:00Z", Precision: "day", Basis: "told"},
	}); err != nil {
		t.Fatalf("record future: %v", err)
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		Title:          "Already reviewed decision",
		Body:           "Already done.",
		Tags:           []string{"reviewed"},
		ReviewAt:       "2026-12-01",
		SourceType:     "told:human",
		Scope:          "self",
		IdempotencyKey: "state-dec-reviewed",
		EventTime:      EventTime{Time: "2026-11-15T00:00:00Z", Precision: "day", Basis: "told"},
	}); err != nil {
		t.Fatalf("record reviewed: %v", err)
	}

	// Verify World keeps all 4 grain entries coexisting and surfaces exactly 2 due reviews.
	snap, err := svc.World(h, cfg, WorldOptions{}, true)
	if err != nil {
		t.Fatalf("world: %v", err)
	}
	if len(snap.Grain) != 4 {
		t.Fatalf("expected 4 coexisting grain claims (r2 must NOT be folded by r3), got %d", len(snap.Grain))
	}
	if snap.Grain[0].ID != r1.ID {
		t.Fatalf("expected ethos first in grain list, got %s (%s)", snap.Grain[0].ID, snap.Grain[0].Kind)
	}
	if len(snap.DueReviews) != 2 {
		t.Fatalf("expected 2 due reviews (overdue + upcoming), got %d: %+v", len(snap.DueReviews), snap.DueReviews)
	}
	if !snap.DueReviews[0].Overdue || snap.DueReviews[0].ReviewAt != "2026-12-01" {
		t.Fatalf("expected overdue review first, got %+v", snap.DueReviews[0])
	}
	if !strings.Contains(snap.Text, "## Due Reviews") || !strings.Contains(snap.Text, "## Grain") {
		t.Fatalf("expected Due Reviews and Grain sections in world text:\n%s", snap.Text)
	}

	// Verify Recall returns all 4 grain entries under --layer grain.
	page, err := svc.RecallV3(h, cfg, RecallOptions{Layer: "grain"})
	if err != nil {
		t.Fatalf("recall grain: %v", err)
	}
	if len(page.Entries) != 4 {
		t.Fatalf("expected 4 grain entries in recall, got %d", len(page.Entries))
	}
	ids := map[string]bool{}
	for _, hit := range page.Entries {
		ids[hit.ID] = true
	}
	for _, want := range []string{r1.ID, r2.ID, r3.ID, r4.ID} {
		if !ids[want] {
			t.Fatalf("grain entry %s missing from recall", want)
		}
	}

	// Verify Describe renders both ## Due reviews and ## Grain.
	entries, _ := EnumerateEntries(h.Root(), cfg)
	laws, _ := ReadLawsTolerant(h, cfg)
	desc := DescribeWithNow(cfg, entries, laws, "", "", 0, 4096, nil, now)
	if !strings.Contains(desc, "## Due reviews") || !strings.Contains(desc, "## Grain") {
		t.Fatalf("expected Due reviews and Grain in describe:\n%s", desc)
	}

	// Verify explicit human typo correction DOES supersede a grain entry when intended.
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "correction",
		Topic:          "design",
		Title:          "Typo fix for impression",
		Body:           "Corrected spelling only.",
		Supersedes:     r2.ID,
		SourceType:     "told:human",
		IdempotencyKey: "fix-typo-r2-0001",
		EventTime:      EventTime{Time: "2026-12-04T00:00:00Z", Precision: "day", Basis: "told"},
	}); err != nil {
		t.Fatalf("record correction: %v", err)
	}
	snap2, err := svc.World(h, cfg, WorldOptions{Layer: "grain"}, true)
	if err != nil {
		t.Fatalf("world after correction: %v", err)
	}
	if len(snap2.Grain) != 3 {
		t.Fatalf("expected 3 active grain entries after explicit correction of r2, got %d", len(snap2.Grain))
	}
}

func TestDualFrequencySplattingAndScopeIsolation(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	svc, h, cfg := setupV10TestLedger(t, now)
	ctx := context.Background()

	// Engineering state entry touching internal/store/fscaps_linux.go and E_FS_UNSAFE.
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "incident",
		Topic:          "architecture",
		Title:          "Guard E_FS_UNSAFE in internal/store/fscaps_linux.go",
		Body:           "Reject non-POSIX mounts in internal/store/fscaps_linux.go with E_FS_UNSAFE.",
		SourceType:     "told:agent",
		ActorRole:      "executor",
		Model:          "gemini-4-neon-high",
		Harness:        "cli-harness",
		Machine:        "devbox",
		Scope:          "project:tynvik",
		IdempotencyKey: "eng-fscaps-0001",
		EventTime:      EventTime{Time: "2026-12-01T00:00:00Z", Precision: "day", Basis: "told"},
	}); err != nil {
		t.Fatalf("record eng: %v", err)
	}

	// Grain impression mentioning the same file path (should stay SILENT during pure code debug!).
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "impression",
		Topic:          "journal",
		Title:          "Late night feeling while editing internal/store/fscaps_linux.go",
		Body:           "Felt exhausted chasing E_FS_UNSAFE edge cases late at night.",
		SourceType:     "told:human",
		ActorRole:      "owner",
		Scope:          "self",
		IdempotencyKey: "imp-fscaps-0001",
		EventTime:      EventTime{Time: "2026-12-01T00:00:00Z", Precision: "day", Basis: "told"},
	}); err != nil {
		t.Fatalf("record imp: %v", err)
	}

	// Grain ethos explicitly anchored to internal/store/fscaps_linux.go AND natural language taste.
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "ethos",
		Topic:          "design",
		Title:          "造物初衷与产品审美：克制冷峻的边界设计",
		Body:           "产品审美坚持单晶刀片般的克制与零侵入安全边界，绝不以装饰替代清晰。",
		SourceType:     "told:human",
		ActorRole:      "owner",
		Scope:          "self",
		IdempotencyKey: "ethos-taste-0001",
		EventTime:      EventTime{Time: "2026-11-01T00:00:00Z", Precision: "day", Basis: "told"},
	}); err != nil {
		t.Fatalf("record ethos: %v", err)
	}

	// Client project entry under project:acme (must be 100% excluded by --scope self!).
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "fact",
		Topic:          "acme",
		Title:          "外部客户项目排期与产品审美讨论",
		Body:           "外部客户视频脚本的产品审美偏好与交付节奏。",
		SourceType:     "told:agent",
		ActorRole:      "executor",
		Model:          "claude-opus-5-5-high",
		Scope:          "project:acme",
		IdempotencyKey: "client-acme-0001",
		EventTime:      EventTime{Time: "2026-12-02T00:00:00Z", Precision: "day", Basis: "told"},
	}); err != nil {
		t.Fatalf("record client: %v", err)
	}

	// Test 1: Pure code/error debugging -> impression MUST be silent!
	techRes, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues: []string{"internal/store/fscaps_linux.go", "E_FS_UNSAFE"},
	}, true)
	if err != nil {
		t.Fatalf("associate tech: %v", err)
	}
	if techRes.Quiet {
		t.Fatalf("expected non-quiet engineering association")
	}
	for _, it := range techRes.Items {
		if it.TemporalLaw == "grain" && it.EntryKind != "ethos" {
			t.Fatalf("grain entry %s (%s) leaked into pure technical query!", it.ID, it.EntryKind)
		}
	}

	// Test 2: Natural language aesthetic/design query with scope=self -> ethos resonates, client excluded!
	tasteRes, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:  []string{"产品审美与造物初衷"},
		Scope: "self",
	}, true)
	if err != nil {
		t.Fatalf("associate taste: %v", err)
	}
	if tasteRes.Quiet {
		t.Fatalf("expected grain ethos resonance for aesthetic query")
	}
	foundEthos := false
	for _, it := range tasteRes.Items {
		if it.Scope == "project:acme" {
			t.Fatalf("scope=self leaked project:acme item: %+v", it)
		}
		if it.EntryKind == "ethos" {
			foundEthos = true
		}
	}
	if !foundEthos {
		t.Fatalf("expected ethos entry to resonate, got %+v", tasteRes.Items)
	}

	// Test 3: Recall --scope self 100% excludes project:acme; --model filters exact model.
	selfPage, err := svc.RecallV3(h, cfg, RecallOptions{Scope: "self"})
	if err != nil {
		t.Fatalf("recall self: %v", err)
	}
	for _, hit := range selfPage.Entries {
		if hit.Scope != "self" {
			t.Fatalf("scope=self returned non-self entry: %s (%s)", hit.ID, hit.Scope)
		}
	}
	opusPage, err := svc.RecallV3(h, cfg, RecallOptions{Model: "opus-5-5"})
	if err != nil {
		t.Fatalf("recall model: %v", err)
	}
	if len(opusPage.Entries) != 1 || opusPage.Entries[0].Model != "claude-opus-5-5-high" {
		t.Fatalf("expected 1 opus entry, got %+v", opusPage.Entries)
	}
}
