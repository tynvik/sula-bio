package bio

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

func initPhase2Ledger(t *testing.T, now time.Time) (*Service, *store.Home, ConfigV3, string) {
	t.Helper()
	base := t.TempDir()
	svc := &Service{
		BlocklistPath: filepath.Join(base, "absent"),
		Clock:         func() time.Time { return now },
	}
	dir := filepath.Join(base, "proj", ".sula-bio")
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), dir, ConfigV3{
		DisplayName: "v14-p2",
		EntityKind:  "project",
		AttachedTo:  Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(dir, true, filepath.Join(base, "home"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return svc, h, cfg, base
}

// TestCardMergeEqualsRebuild (P2.9):
// Base plus delta equals full rebuild at EVERY line split k = 0..N.
func TestCardMergeEqualsRebuild(t *testing.T) {
	baseTS := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	turns := make([]IndexedTurn, 0, 12)
	echo := NewEchoWindow()
	for i := 1; i <= 12; i++ {
		role := "user"
		content := fmt.Sprintf("Owner turn %d discussing CobaltRing shard_%d rebalance and latency budget.", i, i%4)
		title := ""
		if i == 1 {
			title = "CobaltRing shard rebalance planning"
		}
		if i == 3 {
			content = "ok" // short non-substantive (<6 tok)
		}
		if i%4 == 0 {
			role = "assistant"
			content = fmt.Sprintf("Assistant analysis %d reviewing CobaltRing shard telemetry.", i)
		}
		if i == 7 {
			content = "```go\nfunc pasteBlock() {}\n```\nOwner follow-up on CobaltRing quorum fence."
		}
		turn := SessionTurn{
			SessionID: "sess-split-check",
			TurnSeq:   i,
			Role:      role,
			Client:    "codex",
			Title:     title,
			Content:   content,
			Timestamp: baseTS.Add(time.Duration(i) * time.Minute).Format(time.RFC3339),
		}
		spans := ClassifyTurn(&turn, echo)
		echo.RecordTurn(&turn, spans)
		turns = append(turns, IndexedTurn{
			File:  "2026-12/sess-split-check.jsonl",
			Off:   int64((i - 1) * 256),
			Len:   250,
			Turn:  turn,
			Spans: spans,
		})
	}

	full := BuildCard(turns)
	// Strip unexported helper maps before comparing exported fields.
	normalize := func(c SessionCard) SessionCard {
		c.anchorTF = nil
		c.spanTok = nil
		return c
	}
	want := normalize(full)

	for k := 0; k <= len(turns); k++ {
		left := BuildCard(turns[:k])
		right := BuildCard(turns[k:])
		merged := normalize(MergeCard(left, right))
		if !reflect.DeepEqual(merged, want) {
			t.Fatalf("split k=%d mismatch:\ngot:  %+v\nwant: %+v", k, merged, want)
		}
	}
}

// TestDeltaPartialLine (P2.9):
// A partial final line (without trailing '\n') is ignored (not an error); complete lines before it are seen.
func TestDeltaPartialLine(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, _ := initPhase2Ledger(t, now)
	ctx := context.Background()

	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-partial", Role: "user", Client: "claude",
		Content: "Baseline turn with AmberSignal token.", Provenance: "told:agent",
		Timestamp: now.Add(-2 * time.Minute).Format(time.RFC3339), IdempotencyKey: "part-1",
	}); err != nil {
		t.Fatal(err)
	}
	ri, err := svc.BuildRecallIndex(ctx, h, cfg)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-partial", Role: "user", Client: "claude",
		Content: "Second complete turn with QuartzDeltaToken.", Provenance: "told:agent",
		Timestamp: now.Add(-1 * time.Minute).Format(time.RFC3339), IdempotencyKey: "part-2",
	}); err != nil {
		t.Fatal(err)
	}
	// Append an incomplete partial JSON fragment (no newline).
	rels, err := discoverSessionRelFiles(sessionsDirPath(h))
	if err != nil || len(rels) != 1 {
		t.Fatalf("expected 1 session file, got %v err=%v", rels, err)
	}
	fullPath := filepath.Join(sessionsDirPath(h), filepath.FromSlash(rels[0]))
	f, err := os.OpenFile(fullPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"env":{"format":"sula-bio/session-turn@2","turn_seq":3,"partial":true`)
	_ = f.Close()

	man := ri.Manifest
	ov, stats, err := ReadSessionDelta(sessionsDirPath(h), &man, DefaultDeltaMaxBytes)
	if err != nil {
		t.Fatalf("ReadSessionDelta errored on partial line: %v", err)
	}
	if stats.BadLines != 0 {
		t.Fatalf("partial final line must be ignored, not counted as bad-lines: got %d", stats.BadLines)
	}
	dc, ok := ov.AppendedCards["sess-partial"]
	if !ok || dc.Turns != 1 {
		t.Fatalf("expected 1 newly appended complete turn in delta, got ok=%v card=%+v", ok, dc)
	}
	if ov.DeltaPostings["sess-partial"]["o:quartzdeltatoken"] == 0 {
		t.Fatalf("expected QuartzDeltaToken in delta postings, got %+v", ov.DeltaPostings["sess-partial"])
	}
}

// TestDeltaTruncated (P2.9):
// Truncating a session file drops its base contributions and re-reads from offset 0 with no duplicates or stale docs.
func TestDeltaTruncated(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, _ := initPhase2Ledger(t, now)
	ctx := context.Background()

	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-trunc", Role: "user", Client: "codex",
		Content: "Turn one with TopazKeepAnchor.", Provenance: "told:agent",
		Timestamp: now.Add(-2 * time.Minute).Format(time.RFC3339), IdempotencyKey: "trunc-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-trunc", Role: "user", Client: "codex",
		Content: "Turn two with ObsoleteStaleAnchor.", Provenance: "told:agent",
		Timestamp: now.Add(-1 * time.Minute).Format(time.RFC3339), IdempotencyKey: "trunc-2",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BuildRecallIndex(ctx, h, cfg); err != nil {
		t.Fatal(err)
	}

	// Truncate the JSONL file back to only the first line.
	rels, _ := discoverSessionRelFiles(sessionsDirPath(h))
	fullPath := filepath.Join(sessionsDirPath(h), filepath.FromSlash(rels[0]))
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		t.Fatal(err)
	}
	nl := bytes.IndexByte(raw, '\n')
	if nl <= 0 {
		t.Fatal("missing newline")
	}
	if err := os.WriteFile(fullPath, raw[:nl+1], 0o600); err != nil {
		t.Fatal(err)
	}

	view, err := LoadEffectiveRecallView(h, cfg, DefaultDeltaMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if view.Delta.Rewritten != 1 {
		t.Fatalf("expected Rewritten=1 on truncated file, got %+v", view.Delta)
	}
	if len(view.Cards) != 1 || view.Cards[0].Turns != 1 {
		t.Fatalf("expected 1 card with 1 turn (no duplicates), got %+v", view.Cards)
	}
	if len(view.LookupPostings("o:obsoletestaleanchor")) != 0 {
		t.Fatalf("stale posting survived truncation: %+v", view.LookupPostings("o:obsoletestaleanchor"))
	}
	if len(view.LookupPostings("o:topazkeepanchor")) != 1 {
		t.Fatalf("expected TopazKeepAnchor posting once, got %+v", view.LookupPostings("o:topazkeepanchor"))
	}
}

// TestDeltaRewritten (P2.9):
// Rewriting a file in place (same or larger size, different head/tail hash) drops base contributions
// and rebuilds from offset 0 with no duplicates or stale documents.
func TestDeltaRewritten(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, _ := initPhase2Ledger(t, now)
	ctx := context.Background()

	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-rw", Role: "user", Client: "agy",
		Content: "Original content with OldGhostSymbol.", Provenance: "told:agent",
		Timestamp: now.Add(-2 * time.Minute).Format(time.RFC3339), IdempotencyKey: "rw-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BuildRecallIndex(ctx, h, cfg); err != nil {
		t.Fatal(err)
	}

	// Build a fresh valid line for a different session content and overwrite the file with >= original size.
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-rw-src", Role: "user", Client: "agy",
		Content: "Completely rewritten replacement text with FreshPhoenixSymbol and extra padding words.", Provenance: "told:agent",
		Timestamp: now.Add(-1 * time.Minute).Format(time.RFC3339), IdempotencyKey: "rw-2",
	}); err != nil {
		t.Fatal(err)
	}
	rels, _ := discoverSessionRelFiles(sessionsDirPath(h))
	var dstPath, srcPath string
	for _, r := range rels {
		p := filepath.Join(sessionsDirPath(h), filepath.FromSlash(r))
		if strings.Contains(r, "sess-rw-src") {
			srcPath = p
		} else if strings.Contains(r, "sess-rw") {
			dstPath = p
		}
	}
	srcRaw, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dstPath, srcRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(srcPath)

	view, err := LoadEffectiveRecallView(h, cfg, DefaultDeltaMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if view.Delta.Rewritten < 1 {
		t.Fatalf("expected Rewritten>=1, got %+v", view.Delta)
	}
	if len(view.LookupPostings("o:oldghostsymbol")) != 0 {
		t.Fatalf("stale OldGhostSymbol survived rewrite: %+v", view.LookupPostings("o:oldghostsymbol"))
	}
	if len(view.LookupPostings("o:freshphoenixsymbol")) != 1 {
		t.Fatalf("expected FreshPhoenixSymbol once after rewrite, got %+v", view.LookupPostings("o:freshphoenixsymbol"))
	}
}

// TestDeltaSeesAppendImmediately (P2.9):
// An appended turn is found immediately via Associate without running harvest or BuildRecallIndex,
// and the query path NEVER writes to PrivateRoot/local/recall-v1/.
func TestDeltaSeesAppendImmediately(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, _ := initPhase2Ledger(t, now)
	ctx := context.Background()

	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-live-delta", Role: "user", Client: "claude",
		Content: "Initial baseline turn on OpalRouter.", Provenance: "told:agent",
		Timestamp: now.Add(-5 * time.Minute).Format(time.RFC3339), IdempotencyKey: "live-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BuildRecallIndex(ctx, h, cfg); err != nil {
		t.Fatal(err)
	}
	curBefore, err := os.ReadFile(filepath.Join(RecallV1Dir(h), RecallCurrentFile))
	if err != nil {
		t.Fatal(err)
	}

	// Append a brand new turn WITHOUT rebuilding recall-v1 or world index!
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-live-delta", Role: "user", Client: "claude",
		Content: "Urgent unharvested update mentioning ZirconDeltaBeacon failover rule.", Provenance: "told:agent",
		Timestamp: now.Add(-10 * time.Second).Format(time.RFC3339), IdempotencyKey: "live-2",
	}); err != nil {
		t.Fatal(err)
	}

	res, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:            []string{"ZirconDeltaBeacon"},
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil {
		t.Fatalf("Associate failed: %v", err)
	}
	if res.Quiet || len(res.Items) == 0 {
		t.Fatalf("expected immediate delta recall of ZirconDeltaBeacon, got quiet=%v items=%+v", res.Quiet, res.Items)
	}
	found := false
	for _, it := range res.Items {
		if strings.Contains(it.Ref, "sess-live-delta#turn:2") || strings.Contains(it.Snippet, "ZirconDeltaBeacon") {
			found = true
		}
	}
	if !found {
		t.Fatalf("appended turn not found in Associate items: %+v", res.Items)
	}
	// Verify queries NEVER write the base (CURRENT unchanged).
	curAfter, err := os.ReadFile(filepath.Join(RecallV1Dir(h), RecallCurrentFile))
	if err != nil || string(curAfter) != string(curBefore) {
		t.Fatalf("query mutated recall-v1 CURRENT: before=%q after=%q err=%v", curBefore, curAfter, err)
	}
}

// TestGenerationCrashSafety (P2.9):
// Injecting a failure at every generation write step leaves the old generation (or no base) intact.
func TestGenerationCrashSafety(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, _ := initPhase2Ledger(t, now)
	ctx := context.Background()

	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-crash", Role: "user", Client: "claude",
		Content: "Initial turn for crash-safety generation one.", Provenance: "told:agent",
		Timestamp: now.Add(-2 * time.Minute).Format(time.RFC3339), IdempotencyKey: "crash-1",
	}); err != nil {
		t.Fatal(err)
	}
	gen1, err := svc.BuildRecallIndex(ctx, h, cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Add a second turn so a new build has new content.
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-crash", Role: "user", Client: "claude",
		Content: "Second turn for failed generation attempt.", Provenance: "told:agent",
		Timestamp: now.Add(-1 * time.Minute).Format(time.RFC3339), IdempotencyKey: "crash-2",
	}); err != nil {
		t.Fatal(err)
	}

	steps := []string{"cards", "postings", "manifest", "current_tmp", "current_rename"}
	for _, failStep := range steps {
		testHookRecallGenStep = func(step string) error {
			if step == failStep {
				return errors.New("injected crash at " + step)
			}
			return nil
		}
		_, bErr := svc.BuildRecallIndex(ctx, h, cfg)
		testHookRecallGenStep = nil
		if bErr == nil {
			t.Fatalf("expected injected error at step %s", failStep)
		}
		// Previous generation MUST remain intact and loadable!
		InvalidateRecallIndexCache(h)
		loaded, lErr := LoadRecallIndex(h)
		if lErr != nil || loaded == nil || loaded.GenName != gen1.GenName {
			t.Fatalf("after crash at %s: old generation damaged! got=%v err=%v want=%s", failStep, loaded, lErr, gen1.GenName)
		}
	}
}

// TestPurgeClearsRecallV1 (P2.9):
// Purged strings are absent from PrivateRoot/local/ (including recall-v1/) and from live Associate responses.
func TestPurgeClearsRecallV1(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, _ := initPhase2Ledger(t, now)
	ctx := context.Background()

	secret := "UltraSecretCobaltCipher998877"
	appRes, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-purge-p2", Role: "user", Client: "claude",
		Content: "Confidential note mentioning " + secret + " token.", Provenance: "told:agent",
		Timestamp: now.Add(-2 * time.Minute).Format(time.RFC3339), IdempotencyKey: "p2-purge-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-purge-p2", Role: "user", Client: "claude",
		Content: "Safe turn mentioning SafeAnchorKeep.", Provenance: "told:agent",
		Timestamp: now.Add(-1 * time.Minute).Format(time.RFC3339), IdempotencyKey: "p2-purge-2",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BuildRecallIndex(ctx, h, cfg); err != nil {
		t.Fatal(err)
	}
	// Warm the live in-memory cache BEFORE purge.
	if _, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: []string{secret}, ExcludeLowTrust: true, BudgetTokens: 1200}, false); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
		TurnIDs:        []string{appRes.TurnID},
		ReasonClass:    "secret_leak",
		By:             "actor:owner",
		SkipSpoolScrub: true,
	}); err != nil {
		t.Fatalf("Purge failed: %v", err)
	}

	// Scan EVERY file under PrivateRoot/local/ (recursively, including recall-v1/).
	localDir := filepath.Join(h.PrivatePath(), "local")
	_ = filepath.WalkDir(localDir, func(p string, d os.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		if bytes.Contains(bytes.ToLower(raw), bytes.ToLower([]byte(secret))) {
			t.Fatalf("purged secret leaked in derived cache %s", p)
		}
		return nil
	})

	// Live query MUST return quiet=true and zero mention of secret.
	afterRes, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:            []string{secret},
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil {
		t.Fatalf("post-purge Associate failed: %v", err)
	}
	if !afterRes.Quiet || len(afterRes.Items) != 0 || strings.Contains(afterRes.Text, secret) {
		t.Fatalf("purged secret surfaced in live response: quiet=%v items=%+v text=%s", afterRes.Quiet, afterRes.Items, afterRes.Text)
	}
}

// TestPurgeRacesHarvest (P2.9):
// When Purge commits while a harvest BuildRecallIndex is mid-flight (before flipping CURRENT),
// the stale generation is discarded and NEVER becomes CURRENT.
func TestPurgeRacesHarvest(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, _ := initPhase2Ledger(t, now)
	ctx := context.Background()

	secret := "RacedPurgeSentinelAlpha7711"
	appRes, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-race", Role: "user", Client: "claude",
		Content: "Turn containing " + secret + " before race.", Provenance: "told:agent",
		Timestamp: now.Add(-2 * time.Minute).Format(time.RFC3339), IdempotencyKey: "race-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-race", Role: "user", Client: "claude",
		Content: "Surviving turn with CleanRaceSurvivor.", Provenance: "told:agent",
		Timestamp: now.Add(-1 * time.Minute).Format(time.RFC3339), IdempotencyKey: "race-2",
	}); err != nil {
		t.Fatal(err)
	}

	var purgeErr error
	testHookRecallBeforeCommit = func() {
		testHookRecallBeforeCommit = nil
		_, purgeErr = svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
			TurnIDs:        []string{appRes.TurnID},
			ReasonClass:    "secret_leak",
			By:             "actor:owner",
			SkipSpoolScrub: true,
		})
	}
	defer func() { testHookRecallBeforeCommit = nil }()

	_, buildErr := svc.BuildRecallIndex(ctx, h, cfg)
	if purgeErr != nil {
		t.Fatalf("interleaved Purge failed: %v", purgeErr)
	}
	if buildErr == nil {
		t.Fatalf("expected stale BuildRecallIndex to fail and discard after concurrent Purge")
	}

	// Verify CURRENT (if present from post-purge rebuild) has the post-purge ErasuresDigest and ZERO secret tokens.
	loaded, err := LoadRecallIndex(h)
	if err != nil {
		t.Fatal(err)
	}
	if loaded != nil {
		if loaded.Manifest.ErasuresDigest != ComputeErasuresDigest(h) {
			t.Fatalf("stale generation became CURRENT! manifest=%s live=%s", loaded.Manifest.ErasuresDigest, ComputeErasuresDigest(h))
		}
		if len(loaded.LookupBasePostings("o:"+strings.ToLower(secret))) > 0 {
			t.Fatalf("purged token present in active recall-v1 postings after race!")
		}
	}
}

// TestComposeBreadthFirst (P2.9):
// 8 distinct groups receive an L1/L0 line before ANY group gets upgraded to an L2 body.
func TestComposeBreadthFirst(t *testing.T) {
	cands := make([]Candidate, 10)
	for i := 0; i < 10; i++ {
		cands[i] = Candidate{
			ID:    fmt.Sprintf("item-%02d", i),
			Group: fmt.Sprintf("grp-%02d", i),
			Kind:  "session",
			Rank:  float64(100 - i),
			R:     []float64{0.8, 0.8},
			Cost: [4]Budget{
				{Tokens: 20},  // L0
				{Tokens: 40},  // L1
				{Tokens: 220}, // L2 body
				{},
			},
		}
	}
	// Tight budget: 8 * 40 = 320 tokens for breadth pass (40% of 800 = 320), room for 1-2 bodies after.
	// With budget = 360 (40% = 144 -> 7 L0 = 140), test budget = 800: all 8 groups placed before any body.
	// Also test tight budget = 400 (40% = 160 -> 8 * L0(20) = 160!): all 8 groups get a line, 0 bodies!
	placements, cons := Compose(cands, nil, Budget{Tokens: 400})
	if err := cons.Check(); err != nil {
		t.Fatalf("conservation check failed: %v", err)
	}
	shownGroups := 0
	for i := 0; i < 8; i++ {
		if placements[i].Disp == DispShown && placements[i].Level >= 0 {
			shownGroups++
		}
	}
	if shownGroups < 8 {
		t.Fatalf("expected all 8 top groups to receive a line before bodies, got %d (%+v)", shownGroups, placements)
	}
}

// TestComposeGrainNeverSuperseded (P2.9):
// A grain candidate with SupersededBy set is NEVER marked DispSuperseded; a state candidate IS.
func TestComposeGrainNeverSuperseded(t *testing.T) {
	cands := []Candidate{
		{
			ID:           "entry:state-old",
			Group:        "subj:db",
			Kind:         "state",
			Rank:         20,
			R:            []float64{1.0, 1.0},
			SupersededBy: "entry:state-new",
			Cost:         [4]Budget{{Tokens: 20}, {Tokens: 40}, {Tokens: 80}, {}},
		},
		{
			ID:           "entry:grain-ethos",
			Group:        "subj:ethos",
			Kind:         "grain",
			Rank:         18,
			R:            []float64{1.0, 0.9},
			SupersededBy: "entry:grain-later",
			Cost:         [4]Budget{{Tokens: 20}, {Tokens: 40}, {Tokens: 80}, {}},
		},
	}
	placements, cons := Compose(cands, nil, Budget{Tokens: 500})
	if err := cons.Check(); err != nil {
		t.Fatal(err)
	}
	if placements[0].Disp != DispSuperseded {
		t.Fatalf("expected superseded state item to be DispSuperseded, got %+v", placements[0])
	}
	if placements[1].Disp == DispSuperseded || placements[1].Level < 0 {
		t.Fatalf("grain item must NEVER be superseded: got %+v", placements[1])
	}
}

// TestComposeLengthNeverOccludes (P2.9):
// An oversized verbose item cannot occlude a concise high-relevance candidate.
func TestComposeLengthNeverOccludes(t *testing.T) {
	cands := []Candidate{
		{
			ID:    "entry:huge",
			Group: "g-huge",
			Kind:  "state",
			Rank:  30,
			R:     []float64{0.9, 1.0},
			Cost:  [4]Budget{{Tokens: 35}, {Tokens: 80}, {Tokens: 250}, {}},
		},
		{
			ID:    "session:concise-target",
			Group: "g-target",
			Kind:  "session",
			Rank:  28,
			R:     []float64{1.0, 0.95},
			Cost:  [4]Budget{{Tokens: 20}, {Tokens: 35}, {Tokens: 60}, {}},
		},
	}
	placements, cons := Compose(cands, nil, Budget{Tokens: 300})
	if err := cons.Check(); err != nil {
		t.Fatal(err)
	}
	if placements[1].Disp != DispShown || placements[1].Level < 1 {
		t.Fatalf("concise target occluded by verbose item: placements=%+v", placements)
	}
}

// TestFacetSynonymsNoCoherence (P2.9):
// Adding OR-synonyms inside the same facet does NOT raise splat coherence or channel count,
// whereas adding a second distinct facet DOES.
func TestFacetSynonymsNoCoherence(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, _ := initPhase2Ledger(t, now)
	ctx := context.Background()

	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "decision", Topic: "infra",
		Title:          "CobaltCache memoization with LatticeFlush",
		Body:           "Use CobaltCache memoization layer and LatticeFlush invalidation hook.",
		SourceType:     "told:human",
		IdempotencyKey: "syn-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}

	singleAlt, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Facets:          [][]string{{"CobaltCache"}},
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil || len(singleAlt.Items) == 0 {
		t.Fatalf("singleAlt failed: err=%v items=%+v", err, singleAlt.Items)
	}

	// Same facet with an added synonym ("memoization"): score & channels must NOT jump via coherence!
	twoSynsSameFacet, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Facets:          [][]string{{"CobaltCache", "memoization"}},
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil || len(twoSynsSameFacet.Items) == 0 {
		t.Fatalf("twoSynsSameFacet failed: err=%v items=%+v", err, twoSynsSameFacet.Items)
	}
	if twoSynsSameFacet.Items[0].Channels > singleAlt.Items[0].Channels {
		t.Fatalf("synonyms within one facet inflated coherence channels: single=%d twoSyns=%d",
			singleAlt.Items[0].Channels, twoSynsSameFacet.Items[0].Channels)
	}
	if quantizeScore(twoSynsSameFacet.Items[0].Score) > quantizeScore(singleAlt.Items[0].Score) {
		t.Fatalf("synonyms within one facet raised score via coherence: single=%.3f twoSyns=%.3f",
			singleAlt.Items[0].Score, twoSynsSameFacet.Items[0].Score)
	}

	// Two distinct facets: SHOULD raise channels & score via +0.20x coherent superposition!
	twoDistinctFacets, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Facets:          [][]string{{"CobaltCache"}, {"LatticeFlush"}},
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil || len(twoDistinctFacets.Items) == 0 {
		t.Fatalf("twoDistinctFacets failed: err=%v items=%+v", err, twoDistinctFacets.Items)
	}
	if twoDistinctFacets.Items[0].Channels < 2 {
		t.Fatalf("expected >= 2 coherent channels for 2 distinct facets, got %d", twoDistinctFacets.Items[0].Channels)
	}
}

// TestExplicitHubSeedKeepsMass (P2.9):
// An explicit hub seed keeps full seed mass (no directAnchorHubScale), while its
// outflow across high-degree anchors still takes HubPenalty (NormalizedHubFactor).
func TestExplicitHubSeedKeepsMass(t *testing.T) {
	// 1. Verify splatSeedMassWithExplicit preserves 100% weight when explicitSeed=true,
	//    while non-explicit hub degree 50 is strongly attenuated.
	const baseW = 20.0
	explicitMass := splatSeedMassWithExplicit("topic:general-hub", 50, true, baseW)
	implicitMass := splatSeedMassWithExplicit("topic:general-hub", 50, false, baseW)
	if explicitMass != baseW {
		t.Fatalf("explicit hub seed lost mass: got %.3f want %.3f", explicitMass, baseW)
	}
	if implicitMass >= baseW*0.3 {
		t.Fatalf("expected implicit hub degree 50 to be strongly attenuated, got %.3f", implicitMass)
	}

	// 2. Verify outflow from an explicit hub seed across a degree-50 anchor STILL takes HubPenalty.
	nodes := make([]IndexedNode, 51)
	nodeAnchors := make([][]int32, 51)
	members := make([]int32, 51)
	for i := 0; i < 51; i++ {
		nodes[i] = IndexedNode{Kind: NodeKindEntry, Ref: fmt.Sprintf("k-hub-%02d", i)}
		nodeAnchors[i] = []int32{0}
		members[i] = int32(i)
	}
	idx := WorldIndex{
		Nodes:       nodes,
		Anchors:     []string{"topic:mega-hub"},
		NodeAnchors: nodeAnchors,
		AnchorNodes: [][]int32{members},
	}
	entries := make([]EntryV3, 51)
	for i := 0; i < 51; i++ {
		entries[i] = EntryV3{ID: fmt.Sprintf("k-hub-%02d", i), Kind: "fact", Topic: "mega-hub", Title: fmt.Sprintf("Hub item %d", i)}
	}
	g := buildSplatGraphWithSpans(idx, entries, map[string]bool{}, LawLedger{}, nil, nil)
	g.nodes[0].explicitSeed = true

	field := g.runSplatDiffusion([]splatSeed{{
		channelKey: "explicit:0",
		nodeID:     0,
		energy:     explicitMass,
		cueRaw:     "entry:k-hub-00",
		explicit:   true,
	}}, time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC))

	seedOut := field[0]
	if seedOut == nil || seedOut.directEnergy != baseW {
		t.Fatalf("explicit hub seed did not keep full mass: got %+v", seedOut)
	}
	// Outflow across degree-51 anchor is penalized by NormalizedHubFactor(51) (~0.095) * cond(0.25) * damping(0.62) < 1.2 -> pruned!
	if neighbor := field[1]; neighbor != nil && neighbor.totalEnergy >= baseW*0.15 {
		t.Fatalf("explicit hub seed outflow was not penalized by HubPenalty: neighbor=%.3f", neighbor.totalEnergy)
	}
}

// BenchmarkRecall6700Sessions (P2.9):
// Records cold and warm recall-v1 + card-scoring latency across 6,700 sessions (not a CI gate).
func BenchmarkRecall6700Sessions(b *testing.B) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	base := b.TempDir()
	svc := &Service{
		BlocklistPath: filepath.Join(base, "absent"),
		Clock:         func() time.Time { return now },
	}
	dir := filepath.Join(base, "proj", ".sula-bio")
	_ = os.MkdirAll(filepath.Dir(dir), 0o700)
	cfg, err := svc.InitializeV3WithOptions(context.Background(), dir, ConfigV3{
		DisplayName: "bench-6700",
		EntityKind:  "project",
		AttachedTo:  Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		b.Fatal(err)
	}
	h, err := store.OpenHome(dir, true, filepath.Join(base, "home"))
	if err != nil {
		b.Fatal(err)
	}
	defer h.Close()

	const numSessions = 6700
	bulk := make([]SessionBulkGroup, 0, numSessions)
	for i := 0; i < numSessions; i++ {
		sid := fmt.Sprintf("bench-s-%05d", i)
		content := fmt.Sprintf("Routine session %d reviewing storage shard_%d latency budget.", i, i%97)
		if i == 3333 {
			content = "Needle session discussing HyperionQuorum failover lease calibration."
		}
		bulk = append(bulk, SessionBulkGroup{
			SessionID: sid,
			Turns: []SessionAppendInput{{
				SessionID:      sid,
				Role:           "user",
				Client:         "codex",
				Content:        content,
				Provenance:     "told:agent",
				Timestamp:      now.Add(-time.Duration(i) * time.Minute).Format(time.RFC3339),
				IdempotencyKey: fmt.Sprintf("b6700-%05d", i),
			}},
		})
	}
	if _, err := svc.SessionImportBulk(context.Background(), h, cfg.EntityID, bulk); err != nil {
		b.Fatal(err)
	}
	if _, err := svc.BuildRecallIndex(context.Background(), h, cfg); err != nil {
		b.Fatal(err)
	}

	facets := [][]string{{"HyperionQuorum", "failover"}, {"lease"}}

	// Measure cold load (empty in-memory cache).
	InvalidateRecallIndexCache(h)
	tCold := time.Now()
	coldView, err := LoadEffectiveRecallView(h, cfg, DefaultDeltaMaxBytes)
	if err != nil {
		b.Fatal(err)
	}
	coldRes := ScoreRecallCards(coldView, facets, true)
	coldDur := time.Since(tCold)
	if len(coldRes.Cards) == 0 || coldRes.Cards[0].Card.SID != "bench-s-03333" {
		b.Fatalf("cold 6700-session search missed needle: got %+v", coldRes.Cards)
	}

	// Measure warm query (in-memory base cache + zero-delta fstat/hash verification).
	b.ResetTimer()
	var totalWarm time.Duration
	for i := 0; i < b.N; i++ {
		t0 := time.Now()
		v, err := LoadEffectiveRecallView(h, cfg, DefaultDeltaMaxBytes)
		if err != nil {
			b.Fatal(err)
		}
		r := ScoreRecallCards(v, facets, true)
		totalWarm += time.Since(t0)
		if len(r.Cards) == 0 || r.Cards[0].Card.SID != "bench-s-03333" {
			b.Fatalf("warm search missed needle")
		}
	}
	b.ReportMetric(float64(coldDur.Microseconds())/1000.0, "cold_ms")
	b.ReportMetric(float64(totalWarm.Microseconds())/float64(max(1, b.N))/1000.0, "warm_ms")
}

// TestRecallDeltaZeroCopyParityAndLatency builds a 6,700-session base recall-v1 index,
// appends 1 live turn to an existing session and 1 brand-new session (forcing the live
// delta overlay path), and asserts:
//  1. Zero-copy overlay never clones base.Postings (view.Postings == nil on delta path).
//  2. Exact LookupPostings, DocFreq, and ScoreRecallCards parity against full rebuild.
//  3. Warm delta merge + query runs in < 250 ms (and CardsOnly skips postings.bin completely).
func TestRecallDeltaZeroCopyParityAndLatency(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, _ := initPhase2Ledger(t, now)
	ctx := context.Background()

	const numSessions = 6700
	bulk := make([]SessionBulkGroup, 0, numSessions)
	for i := 0; i < numSessions; i++ {
		sid := fmt.Sprintf("zc-s-%05d", i)
		content := fmt.Sprintf("Routine session %d reviewing storage shard_%d latency budget.", i, i%97)
		if i == 3333 {
			content = "Needle session discussing HyperionQuorum failover lease calibration."
		}
		bulk = append(bulk, SessionBulkGroup{
			SessionID: sid,
			Turns: []SessionAppendInput{{
				SessionID:      sid,
				Role:           "user",
				Client:         "codex",
				Content:        content,
				Provenance:     "told:agent",
				Timestamp:      now.Add(-time.Duration(i+10) * time.Minute).Format(time.RFC3339),
				IdempotencyKey: fmt.Sprintf("zc-%05d", i),
			}},
		})
	}
	if _, err := svc.SessionImportBulk(ctx, h, cfg.EntityID, bulk); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BuildRecallIndex(ctx, h, cfg); err != nil {
		t.Fatal(err)
	}

	// Backdate session files slightly so unchanged files sit outside the racy-mtime window,
	// matching real production ledgers where historical sessions are older than the manifest.
	oldMtime := time.Now().Add(-5 * time.Minute)
	sDir := sessionsDirPath(h)
	rels, err := discoverSessionRelFiles(sDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range rels {
		_ = os.Chtimes(filepath.Join(sDir, filepath.FromSlash(rel)), oldMtime, oldMtime)
	}
	if _, err := svc.BuildRecallIndex(ctx, h, cfg); err != nil {
		t.Fatal(err)
	}

	// Append 1 live turn to existing needle session AND 1 new session (live delta!).
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "zc-s-03333", Role: "user", Client: "codex",
		Content:    "Follow-up on HyperionQuorum adding EmeraldDeltaToken live verification.",
		Provenance: "told:agent", Timestamp: now.Format(time.RFC3339), IdempotencyKey: "zc-delta-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "zc-s-live-new", Role: "user", Client: "claude",
		Content:    "Brand new live session discussing ObsidianLiveDelta and HyperionQuorum.",
		Provenance: "told:agent", Timestamp: now.Add(time.Minute).Format(time.RFC3339), IdempotencyKey: "zc-delta-2",
	}); err != nil {
		t.Fatal(err)
	}

	pol, err := svc.PolicyFor(h)
	if err != nil {
		t.Fatal(err)
	}
	facets := [][]string{{"HyperionQuorum", "failover"}, {"EmeraldDeltaToken", "ObsidianLiveDelta"}}

	// Warm delta query (base already in recallIdxCache from BuildRecallIndex).
	t0 := time.Now()
	deltaView, err := LoadEffectiveRecallViewWithPolicy(h, cfg, DefaultDeltaMaxBytes, pol)
	if err != nil {
		t.Fatal(err)
	}
	deltaRes := ScoreRecallCards(deltaView, facets, true)
	warmDur := time.Since(t0)

	if deltaView.Postings != nil {
		t.Fatalf("expected zero-copy delta overlay (view.Postings == nil), got materialized map of %d terms", len(deltaView.Postings))
	}
	if len(deltaView.Cards) != numSessions+1 {
		t.Fatalf("expected %d merged cards, got %d", numSessions+1, len(deltaView.Cards))
	}

	// Verify cards-only fast path skips postings.bin completely even on cold cache.
	InvalidateRecallIndexCache(h)
	tCards := time.Now()
	cardsOnly, err := LoadEffectiveRecallCardsOnly(h, cfg, DefaultDeltaMaxBytes, pol)
	if err != nil {
		t.Fatal(err)
	}
	cardsOnlyDur := time.Since(tCards)
	if len(cardsOnly.Cards) != numSessions+1 || cardsOnly.Postings != nil || cardsOnly.base != nil {
		t.Fatalf("cards-only view mismatch: cards=%d postings=%v base=%v", len(cardsOnly.Cards), cardsOnly.Postings != nil, cardsOnly.base != nil)
	}

	// Capture delta postings & docfreqs BEFORE full rebuild to assert 100% exact parity.
	checkTerms := []string{"o:hyperionquorum", "o:emeralddeltatoken", "o:obsidianlivedelta", "o:latency", "o:shard_42"}
	gotPostings := make(map[string][]RecallPosting, len(checkTerms))
	gotDF := make(map[string]int, len(checkTerms))
	for _, term := range checkTerms {
		gotPostings[term] = deltaView.LookupPostings(term)
		gotDF[term] = deltaView.DocFreq(term)
	}

	// Full rebuild and verify exact parity!
	if _, err := svc.BuildRecallIndex(ctx, h, cfg); err != nil {
		t.Fatal(err)
	}
	fullView, err := LoadEffectiveRecallViewWithPolicy(h, cfg, DefaultDeltaMaxBytes, pol)
	if err != nil {
		t.Fatal(err)
	}
	fullRes := ScoreRecallCards(fullView, facets, true)

	for _, term := range checkTerms {
		wantP := fullView.LookupPostings(term)
		wantDF := fullView.DocFreq(term)
		if !reflect.DeepEqual(gotPostings[term], wantP) {
			t.Fatalf("LookupPostings(%q) mismatch:\ndelta: %+v\nfull:  %+v", term, gotPostings[term], wantP)
		}
		if gotDF[term] != wantDF {
			t.Fatalf("DocFreq(%q) mismatch: delta=%d full=%d", term, gotDF[term], wantDF)
		}
	}
	if len(deltaRes.Cards) != len(fullRes.Cards) || len(deltaRes.Cards) < 2 {
		t.Fatalf("ScoreRecallCards count mismatch: delta=%d full=%d", len(deltaRes.Cards), len(fullRes.Cards))
	}
	for i := range deltaRes.Cards {
		if deltaRes.Cards[i].Card.SID != fullRes.Cards[i].Card.SID ||
			quantizeScore(deltaRes.Cards[i].Score) != quantizeScore(fullRes.Cards[i].Score) {
			t.Fatalf("ScoreRecallCards[%d] parity mismatch: delta=(%s, %.6f) full=(%s, %.6f)",
				i, deltaRes.Cards[i].Card.SID, deltaRes.Cards[i].Score, fullRes.Cards[i].Card.SID, fullRes.Cards[i].Score)
		}
	}
	maxWarm := 250 * time.Millisecond
	if raceDetectorEnabled {
		maxWarm = 2 * time.Second
	}
	t.Logf("6700-session zero-copy delta warm=%v cards_only=%v (limit <%v, race=%t)", warmDur, cardsOnlyDur, maxWarm, raceDetectorEnabled)
	if warmDur > maxWarm {
		t.Fatalf("warm 6700-session delta merge + query exceeded %v budget (race=%t): %v", maxWarm, raceDetectorEnabled, warmDur)
	}
}

// BenchmarkRecall6700SessionsWithDelta measures cold, warm-delta, and cards-only
// latency + allocations on 6,700 sessions with 1 live appended turn (production hot path).
func BenchmarkRecall6700SessionsWithDelta(b *testing.B) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	base := b.TempDir()
	svc := &Service{
		BlocklistPath: filepath.Join(base, "absent"),
		Clock:         func() time.Time { return now },
	}
	dir := filepath.Join(base, "proj", ".sula-bio")
	_ = os.MkdirAll(filepath.Dir(dir), 0o700)
	cfg, err := svc.InitializeV3WithOptions(context.Background(), dir, ConfigV3{
		DisplayName: "bench-6700-delta",
		EntityKind:  "project",
		AttachedTo:  Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		b.Fatal(err)
	}
	h, err := store.OpenHome(dir, true, filepath.Join(base, "home"))
	if err != nil {
		b.Fatal(err)
	}
	defer h.Close()

	const numSessions = 6700
	bulk := make([]SessionBulkGroup, 0, numSessions)
	for i := 0; i < numSessions; i++ {
		sid := fmt.Sprintf("bd-s-%05d", i)
		content := fmt.Sprintf("Routine session %d reviewing storage shard_%d latency budget.", i, i%97)
		if i == 3333 {
			content = "Needle session discussing HyperionQuorum failover lease calibration."
		}
		bulk = append(bulk, SessionBulkGroup{
			SessionID: sid,
			Turns: []SessionAppendInput{{
				SessionID:      sid,
				Role:           "user",
				Client:         "codex",
				Content:        content,
				Provenance:     "told:agent",
				Timestamp:      now.Add(-time.Duration(i+10) * time.Minute).Format(time.RFC3339),
				IdempotencyKey: fmt.Sprintf("bd-%05d", i),
			}},
		})
	}
	if _, err := svc.SessionImportBulk(context.Background(), h, cfg.EntityID, bulk); err != nil {
		b.Fatal(err)
	}
	oldMtime := time.Now().Add(-5 * time.Minute)
	sDir := sessionsDirPath(h)
	rels, _ := discoverSessionRelFiles(sDir)
	for _, rel := range rels {
		_ = os.Chtimes(filepath.Join(sDir, filepath.FromSlash(rel)), oldMtime, oldMtime)
	}
	if _, err := svc.BuildRecallIndex(context.Background(), h, cfg); err != nil {
		b.Fatal(err)
	}

	// Append 1 live turn to trigger the non-empty delta overlay path on every iteration.
	if _, err := svc.SessionAppend(context.Background(), h, cfg.EntityID, SessionAppendInput{
		SessionID: "bd-s-03333", Role: "user", Client: "codex",
		Content:    "Live appended turn referencing HyperionQuorum and EmeraldBenchNeedle.",
		Provenance: "told:agent", Timestamp: now.Format(time.RFC3339), IdempotencyKey: "bd-live-1",
	}); err != nil {
		b.Fatal(err)
	}

	pol, _ := svc.PolicyFor(h)
	facets := [][]string{{"HyperionQuorum", "failover"}, {"EmeraldBenchNeedle"}}

	// Measure cold load (empty cache -> reads cards.jsonl + postings.bin + 1 live delta turn).
	InvalidateRecallIndexCache(h)
	tCold := time.Now()
	coldView, err := LoadEffectiveRecallViewWithPolicy(h, cfg, DefaultDeltaMaxBytes, pol)
	if err != nil {
		b.Fatal(err)
	}
	coldRes := ScoreRecallCards(coldView, facets, true)
	coldDur := time.Since(tCold)
	if len(coldRes.Cards) == 0 || coldRes.Cards[0].Card.SID != "bd-s-03333" {
		b.Fatalf("cold delta search missed needle: %+v", coldRes.Cards)
	}

	// Measure cold cards-only load (Portrait v2 Thread Map fast path -> skips postings.bin).
	InvalidateRecallIndexCache(h)
	tCards := time.Now()
	cardsView, err := LoadEffectiveRecallCardsOnly(h, cfg, DefaultDeltaMaxBytes, pol)
	if err != nil {
		b.Fatal(err)
	}
	cardsDur := time.Since(tCards)
	if len(cardsView.Cards) != numSessions {
		b.Fatalf("cards-only count mismatch: %d", len(cardsView.Cards))
	}

	// Prime full index cache once, then benchmark warm delta merge + query.
	if _, err := LoadEffectiveRecallViewWithPolicy(h, cfg, DefaultDeltaMaxBytes, pol); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	var totalWarm time.Duration
	for i := 0; i < b.N; i++ {
		t0 := time.Now()
		v, err := LoadEffectiveRecallViewWithPolicy(h, cfg, DefaultDeltaMaxBytes, pol)
		if err != nil {
			b.Fatal(err)
		}
		r := ScoreRecallCards(v, facets, true)
		totalWarm += time.Since(t0)
		if len(r.Cards) == 0 || r.Cards[0].Card.SID != "bd-s-03333" {
			b.Fatalf("warm delta search missed needle")
		}
	}
	b.ReportMetric(float64(coldDur.Microseconds())/1000.0, "cold_ms")
	b.ReportMetric(float64(cardsDur.Microseconds())/1000.0, "cards_only_cold_ms")
	b.ReportMetric(float64(totalWarm.Microseconds())/float64(max(1, b.N))/1000.0, "warm_ms")
}
