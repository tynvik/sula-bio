package bio

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestV14FacetsCuratedOnlyLedgerCounts verifies that FACETS counts tally matched
// curated entries and standing laws on a curated-only ledger (zero sessions),
// preserve redact parity, and also work when layer="grain".
func TestV14FacetsCuratedOnlyLedgerCounts(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	base := t.TempDir()
	ledger := filepath.Join(base, ".sula-bio")
	svc := &Service{
		BlocklistPath: filepath.Join(base, "absent"),
		Clock:         func() time.Time { return now },
	}
	ctx := context.Background()
	cfg, err := svc.InitializeV3WithOptions(ctx, ledger, ConfigV3{
		DisplayName: "curated-only",
		EntityKind:  "project",
		AttachedTo:  Attachment{Type: "path", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledger, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Entry 1 matches facet 1 ("ObsidianQuorum") and facet 2 ("checkpoint").
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		SourceType:     "told:human",
		Title:          "ObsidianQuorum uses deterministic checkpoint rotation",
		Body:           "ObsidianQuorum enforces atomic checkpoint snapshots before failover.",
		IdempotencyKey: "cur-f-1",
	}); err != nil {
		t.Fatal(err)
	}
	// Entry 2 matches only facet 1 ("ObsidianQuorum").
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "fact",
		Topic:          "ops",
		SourceType:     "told:human",
		Title:          "ObsidianQuorum shard lease timeout",
		Body:           "ObsidianQuorum lease window stays fixed at 30 seconds.",
		IdempotencyKey: "cur-f-2",
	}); err != nil {
		t.Fatal(err)
	}
	// Standing law matches facet 2 ("checkpoint") and mentions a secret shape for redact parity.
	laws, err := ReadLawsTolerant(h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action:     "add",
		ExpectHead: laws.Head,
		OpID:       "law-f-1",
		Scope:      "core",
		Text:       "Always verify checkpoint checksums before promoting a replica.",
		Why:        "prevent silent corruption",
	}); err != nil {
		t.Fatal(err)
	}
	// Curated ethos (grain layer) for layer="grain" facet tally check.
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "ethos",
		Topic:          "ethos",
		SourceType:     "told:human",
		Title:          "ObsidianQuorum craft ethos",
		Body:           "Keep every checkpoint auditable and deterministic.",
		IdempotencyKey: "cur-f-3",
	}); err != nil {
		t.Fatal(err)
	}
	// Curated entry containing a secret token; querying the redacted secret must NOT increment FACETS.
	const secretTok = "ghp_1234567890abcdefghijklmnopqrstuvwx99"
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "note",
		Topic:          "ops",
		SourceType:     "told:human",
		Title:          "ObsidianQuorum credential rotation note",
		Body:           "Rotated leaked key " + secretTok + " during drill.",
		IdempotencyKey: "cur-f-4",
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}

	// Zero sessions exist; curated entries + law must increment matching facet counters.
	res, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Facets: [][]string{
			{"ObsidianQuorum", "unused-syn"},
			{"checkpoint"},
			{"NonExistentFacetTermXYZ"},
		},
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil {
		t.Fatalf("Associate failed: %v", err)
	}
	if res.Quiet || len(res.Items) == 0 {
		t.Fatalf("expected non-quiet curated matches, got quiet=%v items=%d", res.Quiet, len(res.Items))
	}
	if len(res.FacetCounts) != 3 {
		t.Fatalf("expected 3 facet counts, got %v", res.FacetCounts)
	}
	// f1 matches 4 curated entries (cur-f-1, cur-f-2, cur-f-3, cur-f-4); f2 matches 3 (cur-f-1, law-f-1, cur-f-3); f3 matches 0.
	if res.FacetCounts[0] < 3 || res.FacetCounts[1] < 2 || res.FacetCounts[2] != 0 {
		t.Fatalf("unexpected curated FacetCounts=%v (want f1>=3, f2>=2, f3==0)", res.FacetCounts)
	}
	chrome := FormatFacetsChrome(res.FacetCounts)
	if !strings.HasPrefix(chrome, "FACETS f1=") || !strings.HasSuffix(chrome, " f3=0") {
		t.Fatalf("unexpected FACETS chrome: %q", chrome)
	}

	// Redact parity: a facet matching only a redacted secret must stay 0.
	secRes, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Facets: [][]string{
			{"ObsidianQuorum"},
			{secretTok},
		},
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil {
		t.Fatalf("Associate(secret) failed: %v", err)
	}
	if len(secRes.FacetCounts) != 2 || secRes.FacetCounts[0] == 0 || secRes.FacetCounts[1] != 0 {
		t.Fatalf("redact parity violated in FacetCounts=%v (secret facet must be 0)", secRes.FacetCounts)
	}

	// Layer="grain": sessions are skipped, yet matched curated grain entries still tally FACETS.
	grainRes, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Facets: [][]string{
			{"ObsidianQuorum"},
			{"NonExistentGrainTerm"},
		},
		Layer:           "grain",
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil {
		t.Fatalf("Associate(grain) failed: %v", err)
	}
	if len(grainRes.FacetCounts) != 2 || grainRes.FacetCounts[0] < 1 || grainRes.FacetCounts[1] != 0 {
		t.Fatalf("grain FacetCounts=%v (want f1>=1, f2==0)", grainRes.FacetCounts)
	}
}

// TestV14HarnessPreambleStripLegacySplatAndRecallPreview verifies that
// <SYSTEM_MESSAGE> (with optional lead-in), [Agent mail. ...], and ──── From: ...
// harness preambles are stripped/filtered on BOTH recall-v1 and legacy
// session_catalog/splat preview paths without mutating raw session JSONL files
// or breaking redact parity.
func TestV14HarnessPreambleStripLegacySplatAndRecallPreview(t *testing.T) {
	// 1. Unit hygiene checks for ClassifyTurn and StripSessionPreviewPreambles.
	agentMailTurn := &SessionTurn{
		Role: "user",
		Content: "[Agent mail. 1 unread message from coordinator. Check inbox with `dispatch check`.]\n" +
			"──── From: coordinator (session_id:test-coord) ────\n" +
			"Subject: Internal Dispatch\nAutomated dispatch body DispatchNoiseToken\n" +
			"────────────────────────────────────────\n\n" +
			"Ship the QuartzRelay snapshot verifier today.",
	}
	spans := ClassifyTurn(agentMailTurn, nil)
	ownerTxt := OwnerText(agentMailTurn, spans)
	if ownerTxt != "Ship the QuartzRelay snapshot verifier today." {
		t.Fatalf("OwnerText=%q, want clean owner prompt only", ownerTxt)
	}
	for _, bad := range []string{"[Agent mail.", "──── From:", "DispatchNoiseToken"} {
		if strings.Contains(ownerTxt, bad) {
			t.Fatalf("OwnerText leaked harness preamble %q: %q", bad, ownerTxt)
		}
	}

	// Inline closed bracket preserves trailing user prose and user [TODO] is untouched.
	inlineOut := StripSessionPreviewPreambles("[Agent mail. Check inbox.] [TODO] verify QuartzRelay locks")
	if inlineOut != "[TODO] verify QuartzRelay locks" {
		t.Fatalf("inline StripSessionPreviewPreambles=%q, want %q", inlineOut, "[TODO] verify QuartzRelay locks")
	}

	// 2. End-to-end test across recall-v1, legacy session_catalog/splat, and SearchSessions.
	now := time.Date(2026, 12, 28, 12, 30, 0, 0, time.UTC)
	base := t.TempDir()
	ledger := filepath.Join(base, ".sula-bio")
	svc := &Service{
		BlocklistPath: filepath.Join(base, "absent"),
		Clock:         func() time.Time { return now },
	}
	ctx := context.Background()
	cfg, err := svc.InitializeV3WithOptions(ctx, ledger, ConfigV3{
		DisplayName: "preamble-proj",
		EntityKind:  "project",
		AttachedTo:  Attachment{Type: "path", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledger, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	const leakedSecret = "sk-proj-1234567890abcdefghijklmnopqrstuvwxyz1234"
	// Session 1: mixed user turn with <SYSTEM_MESSAGE> lead-in + real owner prose (with secret for redact parity).
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-preamble-sys",
		Role:      "user",
		Client:    "codex",
		Title:     "The following is a <SYSTEM_MESSAGE> not actually sent by the user.",
		Content: "The following is a <SYSTEM_MESSAGE> not actually sent by the user.\n" +
			"<SYSTEM_MESSAGE>\nBackground daemon ping SysMsgNoiseToken\n</SYSTEM_MESSAGE>\n\n" +
			"Verify QuartzRelay manifest checksum after rotating " + leakedSecret + " cleanly.",
		Provenance:     "told:agent",
		Timestamp:      now.Add(-10 * time.Minute).Format(time.RFC3339),
		IdempotencyKey: "pre-1",
	}); err != nil {
		t.Fatal(err)
	}
	// Session 2: mixed user turn with [Agent mail. ...] + ──── From: ... + real owner prose,
	// plus an assistant turn also prefixed with [Agent mail. ...] + <SYSTEM_MESSAGE>.
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-preamble-mail",
		Role:      "user",
		Client:    "claude",
		Title:     "[Agent mail. 1 unread message from coordinator.]",
		Content: "[Agent mail. 1 unread message from coordinator.]\n" +
			"──── From: coordinator (session_id:coord-1) ────\n" +
			"Subject: QuartzRelay ping\nInternal mail body MailNoiseToken\n" +
			"────────────────────────────────────────\n\n" +
			"Keep QuartzRelay replay deterministic across platforms.",
		Provenance:     "told:agent",
		Timestamp:      now.Add(-8 * time.Minute).Format(time.RFC3339),
		IdempotencyKey: "pre-2",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-preamble-mail",
		Role:      "assistant",
		Client:    "claude",
		Content: "[Agent mail. Status sync.]\n<SYSTEM_MESSAGE>\nAssistantSysNoise\n</SYSTEM_MESSAGE>\n\n" +
			"QuartzRelay replay verified with zero byte drift.",
		Provenance:     "told:agent",
		Timestamp:      now.Add(-7 * time.Minute).Format(time.RFC3339),
		IdempotencyKey: "pre-3",
	}); err != nil {
		t.Fatal(err)
	}
	// Session 3: pure harness preamble turn (must never surface as a session snippet).
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "sess-preamble-pure",
		Role:           "user",
		Client:         "codex",
		Content:        "[Agent mail. 2 unread messages about QuartzRelay PureMailOnlyNoise.]",
		Provenance:     "told:agent",
		Timestamp:      now.Add(-5 * time.Minute).Format(time.RFC3339),
		IdempotencyKey: "pre-4",
	}); err != nil {
		t.Fatal(err)
	}

	// Snapshot raw JSONL bytes on disk before indexing/querying.
	rawSnapshots := map[string][]byte{}
	err = filepath.Walk(sessionsDirPath(h), func(p string, info os.FileInfo, wErr error) error {
		if wErr != nil || info.IsDir() || !strings.HasSuffix(p, ".jsonl") {
			return wErr
		}
		b, rErr := os.ReadFile(p)
		if rErr != nil {
			return rErr
		}
		rawSnapshots[p] = b
		return nil
	})
	if err != nil || len(rawSnapshots) != 3 {
		t.Fatalf("failed to snapshot 3 session files: err=%v count=%d", err, len(rawSnapshots))
	}

	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}

	forbidden := []string{
		"<SYSTEM_MESSAGE>",
		"The following is a <SYSTEM_MESSAGE>",
		"SysMsgNoiseToken",
		"[Agent mail.",
		"──── From:",
		"MailNoiseToken",
		"AssistantSysNoise",
		"PureMailOnlyNoise",
		leakedSecret,
	}
	assertClean := func(label, s string) {
		t.Helper()
		for _, bad := range forbidden {
			if strings.Contains(s, bad) {
				t.Fatalf("%s leaked forbidden preamble/secret %q:\n%s", label, bad, s)
			}
		}
	}

	// 2a. Recall-v1 + card rendering path (L1 & L2).
	rv, err := LoadEffectiveRecallViewWithPolicy(h, cfg, DefaultDeltaMaxBytes, mustPolicy(t, svc, h))
	if err != nil {
		t.Fatal(err)
	}
	pol := mustPolicy(t, svc, h)
	redFn := func(v string) string { return pol.Redact(v).Text }
	for _, sid := range []string{"sess-preamble-sys", "sess-preamble-mail"} {
		docID, ok := rv.BySID[sid]
		if !ok {
			t.Fatalf("missing card for %s", sid)
		}
		l2, err := RenderSessionCardLevel(h, cfg, rv.Cards[docID], 2, false, nil, now, nil, redFn)
		if err != nil {
			t.Fatalf("RenderSessionCardLevel(%s): %v", sid, err)
		}
		assertClean("RenderSessionCardLevel("+sid+")", l2)
		if !strings.Contains(l2, "QuartzRelay") {
			t.Fatalf("RenderSessionCardLevel(%s) lost genuine owner prose:\n%s", sid, l2)
		}
	}

	// 2b. Associate on recall-v1 path.
	resV1, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:            []string{"QuartzRelay"},
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil {
		t.Fatalf("Associate(recall-v1): %v", err)
	}
	if len(resV1.Items) < 2 {
		t.Fatalf("expected >=2 session hits on recall-v1 path, got %d", len(resV1.Items))
	}
	assertClean("Associate(recall-v1).Text", resV1.Text)
	for _, it := range resV1.Items {
		assertClean("Associate(recall-v1).Title", it.Title)
		assertClean("Associate(recall-v1).Snippet", it.Snippet)
		if strings.Contains(it.Ref, "sess-preamble-pure") {
			t.Fatalf("pure harness session surfaced in recall-v1 Associate: %+v", it)
		}
	}

	// 2c. Legacy session_catalog / splat path (remove local/recall-v1 so splat handles everything,
	// testing BOTH excludeLowTrust=true AND includeLowTrust=true).
	if err := os.RemoveAll(RecallV1Dir(h)); err != nil {
		t.Fatal(err)
	}
	for _, incLow := range []bool{false, true} {
		label := "legacy-splat(excludeLowTrust)"
		if incLow {
			label = "legacy-splat(includeLowTrust)"
		}
		resLegacy, err := svc.Associate(ctx, h, cfg, AssociateOptions{
			Cues:            []string{"QuartzRelay"},
			ExcludeLowTrust: !incLow,
			IncludeLowTrust: incLow,
			BudgetTokens:    1200,
		}, false)
		if err != nil {
			t.Fatalf("%s failed: %v", label, err)
		}
		if len(resLegacy.Items) == 0 {
			t.Fatalf("%s returned zero items", label)
		}
		assertClean(label+".Text", resLegacy.Text)
		foundGenuine := false
		for _, it := range resLegacy.Items {
			assertClean(label+".Title", it.Title)
			assertClean(label+".Snippet", it.Snippet)
			if strings.Contains(it.Ref, "sess-preamble-pure") {
				t.Fatalf("%s surfaced pure harness session: %+v", label, it)
			}
			if strings.Contains(it.Snippet, "QuartzRelay") {
				foundGenuine = true
			}
		}
		if !foundGenuine {
			t.Fatalf("%s lost genuine QuartzRelay snippet: %+v", label, resLegacy.Items)
		}
	}

	// 2d. Session search preview path (SessionSearchCached).
	sp, err := svc.SessionSearchCached(h, cfg, SessionSearchOptions{Query: "QuartzRelay", Limit: 10}, false)
	if err != nil {
		t.Fatalf("SessionSearchCached: %v", err)
	}
	for _, hit := range sp.Hits {
		assertClean("SearchSessions.Title", hit.Title)
		assertClean("SearchSessions.Snippet", hit.Snippet)
	}

	// 3. Verify raw stored session JSONL files were NOT mutated.
	for p, before := range rawSnapshots {
		after, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read session file after queries: %v", err)
		}
		if !bytes.Equal(before, after) {
			t.Fatalf("raw session file %s was mutated by preview stripping!", p)
		}
	}
}

func mustPolicy(t *testing.T, svc *Service, h *store.Home) redact.Policy {
	t.Helper()
	pol, err := svc.PolicyFor(h)
	if err != nil {
		t.Fatal(err)
	}
	return pol
}
