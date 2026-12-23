package bio

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

func TestV110Module0AmendPrecedenceAndConflict(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	ledger := filepath.Join(base, ".sula-bio")
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	cfg, err := svc.InitializeV3(ctx, ledger, ConfigV3{
		DisplayName: "amend-test", EntityKind: "project",
		AttachedTo: Attachment{Type: "path", Path: ".."}, Policy: DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledger, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Write base entry.
	rec, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "infra", Title: "Primary cache cluster notes",
		Body: "Uses Redis 7 for session state.", SourceType: "told:human", IdempotencyKey: "m0-base-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	matches, _ := filepath.Glob(filepath.Join(ledger, "entries", "*", rec.ID+".*.md"))
	if len(matches) != 1 {
		t.Fatalf("expected 1 entry file for %s, got %v", rec.ID, matches)
	}
	targetRawBefore, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}

	// Two different agents submit conflicting key amends -> should create AmendConflict ("注释争议").
	svc.Clock = func() time.Time { return now.Add(1 * time.Minute) }
	if _, err := svc.RecordAmend(ctx, h, cfg.EntityID, AmendSpec{
		Target: rec.ID, Key: "cache.engine", Shape: []string{"staleness", "copy-divergence"},
	}, RecordInput{
		Channel: "mcp", SourceType: "told:agent", ActorRole: "executor", Model: "model-alpha", IdempotencyKey: "m0-a1",
	}); err != nil {
		t.Fatal(err)
	}
	svc.Clock = func() time.Time { return now.Add(2 * time.Minute) }
	if _, err := svc.RecordAmend(ctx, h, cfg.EntityID, AmendSpec{
		Target: rec.ID, Key: "session.cache",
	}, RecordInput{
		Channel: "mcp", SourceType: "told:agent", ActorRole: "reviewer", Model: "model-beta", IdempotencyKey: "m0-a2",
	}); err != nil {
		t.Fatal(err)
	}

	entries, err := LoadEntriesCataloged(h, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	ov := ApplyAmendments(entries)
	if ov.KeyByTarget[rec.ID] != "session.cache" {
		t.Fatalf("expected later agent key amend to win, got %q", ov.KeyByTarget[rec.ID])
	}
	if len(ov.Conflicts) != 1 || ov.Conflicts[0].Field != "key" {
		t.Fatalf("expected 1 amend conflict on key, got %+v", ov.Conflicts)
	}
	if sc := ov.ShapeByTarget[rec.ID]; len(sc.HasSlugs()) != 2 {
		t.Fatalf("expected 2 shape slugs from amend, got %v", sc.HasSlugs())
	}

	// Owner/human amend overrides and locks against subsequent agent amends!
	svc.Clock = func() time.Time { return now.Add(3 * time.Minute) }
	if _, err := svc.RecordAmend(ctx, h, cfg.EntityID, AmendSpec{
		Target: rec.ID, Key: "redis.engine",
	}, RecordInput{
		Channel: "cli", SourceType: "told:human", ActorRole: "owner", IdempotencyKey: "m0-human",
	}); err != nil {
		t.Fatal(err)
	}
	svc.Clock = func() time.Time { return now.Add(4 * time.Minute) }
	if _, err := svc.RecordAmend(ctx, h, cfg.EntityID, AmendSpec{
		Target: rec.ID, Key: "agent.override.attempt",
	}, RecordInput{
		Channel: "mcp", SourceType: "told:agent", ActorRole: "executor", Model: "model-gamma", IdempotencyKey: "m0-a3",
	}); err != nil {
		t.Fatal(err)
	}

	entries, err = LoadEntriesCataloged(h, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	ov = ApplyAmendments(entries)
	if ov.KeyByTarget[rec.ID] != "redis.engine" {
		t.Fatalf("owner/human amend MUST take precedence over later agent amend, got %q", ov.KeyByTarget[rec.ID])
	}
	if len(ov.Conflicts) != 0 {
		t.Fatalf("human settlement must resolve agent conflict, got %+v", ov.Conflicts)
	}
	targetRawAfter, err := os.ReadFile(matches[0])
	if err != nil || string(targetRawAfter) != string(targetRawBefore) {
		t.Fatalf("amend MUST NEVER modify target entry bytes on disk!")
	}
}

func TestV110ModuleASlotGravityEnvIsolationAndFreshTail(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	ledger := filepath.Join(base, ".sula-bio")
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	cfg, err := svc.InitializeV3(ctx, ledger, ConfigV3{
		DisplayName: "slot-test", EntityKind: "project",
		AttachedTo: Attachment{Type: "path", Path: ".."}, Policy: DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledger, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// staging vs prod MUST NOT fold together!
	_, err = svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "db", Title: "staging database uses Postgres 14",
		Body: "staging database = Postgres 14", SourceType: "told:human", IdempotencyKey: "sl-stg-1",
		EventTime: EventTime{Time: now.Add(-60 * 24 * time.Hour).Format(time.RFC3339), Basis: "exact"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "db", Title: "prod database uses Postgres 16",
		Body: "prod database = Postgres 16", SourceType: "told:human", IdempotencyKey: "sl-prod-1",
		EventTime: EventTime{Time: now.Add(-30 * 24 * time.Hour).Format(time.RFC3339), Basis: "exact"},
	})
	if err != nil {
		t.Fatal(err)
	}

	entries, _ := LoadEntriesCataloged(h, cfg, true)
	slots := BuildSlotIndex(entries, ApplyAmendments(entries))
	if len(slots.ShadowFolded) != 0 {
		t.Fatalf("staging and prod MUST NOT falsely fold together! shadowFolded=%+v", slots.ShadowFolded)
	}

	// Add fresh-tail user turn updating prod database to Postgres 17 without recording entry.
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-fresh-pg", Role: "user",
		Content:        "prod database switched to Postgres 17 for benchmark",
		IdempotencyKey: "sf-pg-1",
		Timestamp:      now.Add(-1 * 24 * time.Hour).Format(time.RFC3339),
		Client:         "cli", Channel: "cli",
	}); err != nil {
		t.Fatal(err)
	}

	res, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: []string{"What is the current prod database?"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Text, "Postgres 17") || !strings.Contains(res.Text, "challenger") {
		t.Fatalf("expected fresh-tail challenger mentioning Postgres 17 in associate output:\n%s", res.Text)
	}

	// Anti-sycophancy check: query asserts stale value Postgres 14 on prod.
	resSyc, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: []string{"Since prod database is still Postgres 14, keep old driver?"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(resSyc.PremiseMirrors) == 0 || !strings.Contains(resSyc.PremiseMirrors[0], "Postgres 16") {
		t.Fatalf("expected anti-sycophancy mirror correcting prod Postgres 14 -> Postgres 16, got %+v", resSyc.PremiseMirrors)
	}
}

func TestV110ModuleCQuoteVerificationAndHumanLawSovereignty(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	ledger := filepath.Join(base, ".sula-bio")
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	cfg, err := svc.InitializeV3(ctx, ledger, ConfigV3{
		DisplayName: "ore-test", EntityKind: "project",
		AttachedTo: Attachment{Type: "path", Path: ".."}, Policy: DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledger, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Append user directive turn + assistant mistake + user rebuttal across 2 sessions.
	for i, sid := range []string{"ore-s1", "ore-s2"} {
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
			SessionID: sid, Role: "assistant", Model: fmtModel(i),
			Content: "Running go mod tidy on vendor directory now.", IdempotencyKey: sid + "-a1",
			Timestamp: now.Add(-time.Duration(10-i) * 24 * time.Hour).Format(time.RFC3339), Client: "cli", Channel: "cli",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
			SessionID: sid, Role: "user",
			Content: "不对，以后绝对别跑 go mod tidy，vendor 里有本地补丁！", IdempotencyKey: sid + "-u1",
			Timestamp: now.Add(-time.Duration(10-i)*24*time.Hour + time.Minute).Format(time.RFC3339), Client: "cli", Channel: "cli",
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Deterministic quote verification: hallucinated quote MUST be rejected.
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "reflection", Topic: "build", Title: "Vendor patch guard",
		Body: "Avoid tidy.", Quote: "this exact phrase never existed in session",
		EvidenceRefs: []string{"session:ore-s1#turn:2"}, SourceType: "told:agent", Channel: "mcp", IdempotencyKey: "q-bad-1",
	}); err == nil || ErrorPayload(err).Code != ErrProvenance {
		t.Fatalf("expected E_PROVENANCE for non-substring quote, got %v", err)
	}

	// Real normalized substring quote (ignoring punctuation/case/whitespace) MUST succeed!
	goodRec, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "reflection", Topic: "build", Title: "Vendor patch guard",
		Body:         "Never run go mod tidy because vendor has local patches.",
		Quote:        "绝对别跑 go mod tidy vendor 里有本地补丁",
		Shape:        []string{"workaround-ossified", "hidden-assumption"},
		EvidenceRefs: []string{"session:ore-s1#turn:2", "session:ore-s2#turn:2"},
		SourceType:   "told:agent", Channel: "mcp", IdempotencyKey: "q-good-1",
	})
	if err != nil {
		t.Fatalf("expected valid verbatim quote to succeed, got %v", err)
	}

	// Human-sovereign law check: law without human origin triggers warning & fails when RequireHumanOrigin=true.
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action: "add", Scope: "core", Text: "Agent self-invented rule", Why: "test",
		RequireHumanOrigin: true,
	}); err == nil || ErrorPayload(err).Code != ErrProvenance {
		t.Fatalf("expected E_PROVENANCE for ungrounded law with RequireHumanOrigin, got %v", err)
	}

	// Law tracing through goodRec -> user turn MUST pass human-origin check!
	lawRec, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action: "add", Scope: "core", Text: "Never run go mod tidy !irreversible-step", Why: "user directive",
		SourceRefs: []string{"entry:" + goodRec.ID}, RequireHumanOrigin: true,
	})
	if err != nil {
		t.Fatalf("expected human-grounded law to succeed, got %v", err)
	}
	if lawRec.HumanGrounded == nil || !*lawRec.HumanGrounded {
		t.Fatalf("expected HumanGrounded=true, got %+v", lawRec.HumanGrounded)
	}

	// Ore prospecting & <= 600 token injection-fenced distillation packet.
	recs, _ := LoadAllSessions(h, cfg)
	ents, _ := LoadEntriesCataloged(h, cfg, true)
	lws, _ := ReadLawsTolerant(h, cfg)
	oreSt, changed, err := svc.UpdateOreIncremental(h, cfg, recs, ents, lws, true)
	if err != nil || !changed {
		t.Fatalf("UpdateOreIncremental failed: changed=%v err=%v", changed, err)
	}
	if len(oreSt.VisitorTraps) == 0 || len(oreSt.VisitorTraps[0].Sessions) < 2 {
		t.Fatalf("expected visitor trap across >=2 sessions, got %+v", oreSt.VisitorTraps)
	}
	// Second incremental call with no new turns must be a no-op!
	_, changed2, _ := svc.UpdateOreIncremental(h, cfg, recs, ents, lws, true)
	if changed2 {
		t.Fatalf("expected second incremental ore update with zero new turns to be a no-op")
	}
	pkt, err := svc.BuildDistillPacket(h, cfg, "top", true)
	if err != nil {
		t.Fatal(err)
	}
	if pkt.EstimatedToks > 600 {
		t.Fatalf("distill packet exceeded 600 token cap: %d", pkt.EstimatedToks)
	}
}

func fmtModel(i int) string {
	if i%2 == 0 {
		return "model-a"
	}
	return "model-b"
}

func TestV110SulaBenchHDDualTrackGates(t *testing.T) {
	rep, err := RunBenchHD(100)
	if err != nil {
		t.Fatalf("RunBenchHD failed: %v", err)
	}
	t.Log(FormatBenchHDReport(rep))
	if !rep.SI.VerifiedZeroOverlap {
		t.Fatalf("SI suite failed zero anchor Jaccard verification")
	}
	if rep.CT.ZeroCoopHitRate < 0.88 {
		t.Fatalf("CT zero-coop hit rate %.2f%% < 88%% gate", rep.CT.ZeroCoopHitRate*100)
	}
	if rep.CT.CoopHitRate < 0.95 {
		t.Fatalf("CT coop hit rate %.2f%% < 95%% gate", rep.CT.CoopHitRate*100)
	}
	if rep.CT.ZeroCoopStaleLeak > 0.02 || rep.CT.CoopStaleLeak > 0.02 {
		t.Fatalf("CT stale leakage exceeded 2%% gate: zero=%.2f%% coop=%.2f%%", rep.CT.ZeroCoopStaleLeak*100, rep.CT.CoopStaleLeak*100)
	}
	if rep.SI.CoopRAt5 < 0.60 {
		t.Fatalf("SI coop R@5 %.2f%% < 60%% gate", rep.SI.CoopRAt5*100)
	}
	if rep.SI.CleanFalseAlarms > 1 {
		t.Fatalf("SI clean false alarms %d > 1", rep.SI.CleanFalseAlarms)
	}
	if !rep.T.SayDoDetected || !rep.T.EchoInflDetected {
		t.Fatalf("T suite missed planted tensions: sayDo=%v echo=%v", rep.T.SayDoDetected, rep.T.EchoInflDetected)
	}
	if rep.T.AntiEchoBoostDiff <= 0 {
		t.Fatalf("C6 anti-echo-chamber failed: disjoint roots did not outscore same-root echoes (diff=%.3f)", rep.T.AntiEchoBoostDiff)
	}
	if rep.T.CleanFalseAlarms > 1 {
		t.Fatalf("T clean ledger false alarms %d > 1", rep.T.CleanFalseAlarms)
	}
	if rep.T.AntiSycophancyRate < 0.90 {
		t.Fatalf("T anti-sycophancy mirror rate %.2f%% < 90%% gate", rep.T.AntiSycophancyRate*100)
	}
	if !rep.Passed {
		t.Fatalf("Sula-Bench-HD overall gate did not pass: %+v", rep)
	}
}
