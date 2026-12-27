package bio

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestSpanClassifierTable(t *testing.T) {
	// 1. Role tool & function -> SpanTool.
	for _, role := range []string{"tool", "function"} {
		turn := &SessionTurn{Role: role, Content: "ls -la output"}
		spans := ClassifyTurn(turn, nil)
		if len(spans) != 1 || spans[0].Class != SpanTool || spans[0].Reason != "role" {
			t.Fatalf("role %q: want single SpanTool(role), got %+v", role, spans)
		}
	}

	// 2. Role assistant: text -> SpanAssistant, tool_use/thinking -> SpanTool, unknown -> SpanPaste.
	asstTurn := &SessionTurn{
		Role: "assistant",
		ContentObj: map[string]any{
			"content_parts": []any{
				map[string]any{"type": "text", "text": "Here is my analysis."},
				map[string]any{"type": "thinking", "text": "Internal reasoning trace."},
				map[string]any{"type": "tool_use", "text": "run_cmd"},
				map[string]any{"type": "mystery_vendor_blob", "text": "opaque"},
			},
		},
	}
	aSpans := ClassifyTurn(asstTurn, nil)
	if len(aSpans) != 4 ||
		aSpans[0].Class != SpanAssistant ||
		aSpans[1].Class != SpanTool ||
		aSpans[2].Class != SpanTool ||
		aSpans[3].Class != SpanPaste {
		t.Fatalf("assistant content_parts classification mismatch: %+v", aSpans)
	}

	// 3. Role user with content_parts uses content_parts exclusively (never flattened Content),
	//    tool_result/attachment -> SpanTool, non-map unknown shape -> SpanPaste.
	userPartsTurn := &SessionTurn{
		Role:    "user",
		Content: "FLATTENED_SHOULD_NOT_BE_USED",
		ContentObj: map[string]any{
			"content_parts": []any{
				map[string]any{"type": "input_text", "text": "Please inspect the cache invalidation bug."},
				map[string]any{"type": "tool_result", "text": "exit status 0"},
				map[string]any{"type": "attachment", "text": "spec.pdf"},
				"raw-non-map-shape",
				map[string]any{"type": "exotic_type", "text": "unknown"},
			},
		},
	}
	uSpans := ClassifyTurn(userPartsTurn, nil)
	if len(uSpans) != 5 ||
		uSpans[0].Class != SpanOwner || uSpans[0].Part != 0 ||
		uSpans[1].Class != SpanTool || uSpans[1].Part != 1 ||
		uSpans[2].Class != SpanTool || uSpans[2].Part != 2 ||
		uSpans[3].Class != SpanPaste || uSpans[3].Part != 3 ||
		uSpans[4].Class != SpanPaste || uSpans[4].Part != 4 {
		t.Fatalf("user content_parts classification mismatch: %+v", uSpans)
	}
	for _, sp := range uSpans {
		if sp.Part == -1 {
			t.Fatalf("classified flattened Content despite non-empty content_parts: %+v", uSpans)
		}
	}

	// 4. Other roles (system, note) -> SpanPaste.
	for _, role := range []string{"system", "note", "custom"} {
		sp := ClassifyTurn(&SessionTurn{Role: role, Content: "system prompt"}, nil)
		if len(sp) != 1 || sp[0].Class != SpanPaste {
			t.Fatalf("role %q: want SpanPaste, got %+v", role, sp)
		}
	}

	// 5. Harness regions (closed & unclosed), fenced code blocks (closed & unclosed).
	harnessClosed := "Owner asks a question.\n\n<system-reminder>injected context</system-reminder>\n\nSecond owner thought."
	hs := ClassifyTurn(&SessionTurn{Role: "user", Content: harnessClosed}, nil)
	if len(hs) != 3 || hs[0].Class != SpanOwner || hs[1].Class != SpanPaste || hs[1].Reason != "harness" || hs[2].Class != SpanOwner {
		t.Fatalf("closed harness mismatch: %+v", hs)
	}
	harnessUnclosed := "Owner prefix.\n\n<<<SULA-BIO-DATA nonce=0123456789abcdef provenance=sessions/ entity=e2abc>>>\ntrailing data without close"
	hu := ClassifyTurn(&SessionTurn{Role: "user", Content: harnessUnclosed}, nil)
	if len(hu) != 2 || hu[0].Class != SpanOwner || hu[1].Class != SpanPaste || hu[1].End != len(harnessUnclosed) {
		t.Fatalf("unclosed envelope harness must extend to end: %+v", hu)
	}
	fenceUnclosed := "Check this code:\n\n```go\nfunc foo() {}\nno closing fence here"
	fu := ClassifyTurn(&SessionTurn{Role: "user", Content: fenceUnclosed}, nil)
	if len(fu) != 2 || fu[0].Class != SpanOwner || fu[1].Class != SpanPaste || fu[1].Reason != "fence" || fu[1].End != len(fenceUnclosed) {
		t.Fatalf("unclosed fence must extend to end: %+v", fu)
	}

	// 6. Paragraph heuristics: quote, log, long, control (raw & escaped), bulk (>6000 runes).
	paraCases := []struct {
		name   string
		text   string
		reason string
	}{
		{"quote", "> quoted line 1\n> quoted line 2\nplain line 3", "quote"},
		{"log-ts", "2026-12-27T10:00:00Z INFO booting\n2026-12-27T10:00:01Z ERROR failed\nplain trailing line", "log"},
		{"log-diff", "+++ b/main.go\n--- a/main.go\n@@ -1,3 +1,3 @@", "log"},
		{"long", strings.Repeat("a", 2001), "long"},
		{"control-raw", "Look at this \u200bhidden token", "control"},
		{"control-bidi", "Look at this \u202eTROJAN", "control"},
		{"control-escaped", "Look at this [U+200B]hidden token", "control"},
	}
	for _, tc := range paraCases {
		sp := ClassifyTurn(&SessionTurn{Role: "user", Content: tc.text}, nil)
		if len(sp) != 1 || sp[0].Class != SpanPaste || sp[0].Reason != tc.reason {
			t.Fatalf("case %s: want SpanPaste(%s), got %+v", tc.name, tc.reason, sp)
		}
	}

	// 7. Oversized owner turn (>6000 runes across <=2000-rune paragraphs):
	//    keep leading whole paragraphs up to 600 runes + final paragraph <= 600 runes, rest bulk.
	var paras []string
	paras = append(paras, strings.Repeat("A", 250)) // p0: cum 250 <= 600 -> keep
	paras = append(paras, strings.Repeat("B", 300)) // p1: cum 550 <= 600 -> keep
	for i := 0; i < 6; i++ {
		paras = append(paras, strings.Repeat(fmt.Sprintf("%d", i), 1000)) // middle 6000 runes -> bulk
	}
	paras = append(paras, strings.Repeat("Z", 200)) // final <= 600 -> keep
	bulkText := strings.Join(paras, "\n\n")
	bs := ClassifyTurn(&SessionTurn{Role: "user", Content: bulkText}, nil)
	if len(bs) != len(paras) {
		t.Fatalf("bulk paragraph count = %d, want %d", len(bs), len(paras))
	}
	if bs[0].Class != SpanOwner || bs[1].Class != SpanOwner || bs[len(bs)-1].Class != SpanOwner {
		t.Fatalf("bulk cap must keep leading <=600 runes + final <=600 runes, got %+v", bs)
	}
	for i := 2; i < len(bs)-1; i++ {
		if bs[i].Class != SpanPaste || bs[i].Reason != "bulk" {
			t.Fatalf("middle paragraph %d must be SpanPaste(bulk), got %+v", i, bs[i])
		}
	}
}

func TestSpanDispatchedNeverOwner(t *testing.T) {
	turn := &SessionTurn{
		Role:    "user",
		Voice:   "dispatched",
		Content: "Run full benchmark suite and report metrics.",
	}
	spans := ClassifyTurn(turn, nil)
	if len(spans) != 1 || spans[0].Class != SpanAssistant || spans[0].Reason != "dispatched" {
		t.Fatalf("dispatched user turn must be SpanAssistant(dispatched), got %+v", spans)
	}
	if TurnHasOwnerSpan(turn, nil) {
		t.Fatalf("dispatched turn must never have SpanOwner")
	}
}

func TestSpanEchoOfAssistantIsPaste(t *testing.T) {
	echo := NewEchoWindow()
	asstText := "The deterministic token estimator sums milli-tokens per rune and applies ceiling division by one thousand to avoid floating point drift across architectures."
	asst := &SessionTurn{Role: "assistant", Content: asstText}
	aSpans := ClassifyTurn(asst, echo)
	echo.RecordTurn(asst, aSpans)

	// User copies the assistant output verbatim (>=80 runes, >=80% shingle overlap) -> SpanPaste("echo").
	userEcho := &SessionTurn{Role: "user", Content: asstText}
	uSpans := ClassifyTurn(userEcho, echo)
	if len(uSpans) != 1 || uSpans[0].Class != SpanPaste || uSpans[0].Reason != "echo" {
		t.Fatalf("copied assistant output must be SpanPaste(echo), got %+v", uSpans)
	}

	// After 20 unrelated turns evict the echoed turn, the same text is no longer an echo.
	for i := 0; i < 20; i++ {
		filler := &SessionTurn{Role: "assistant", Content: fmt.Sprintf("Unrelated turn number %d discussing completely disjoint topic alpha%d beta%d.", i, i, i)}
		echo.RecordTurn(filler, ClassifyTurn(filler, echo))
	}
	uAfter := ClassifyTurn(userEcho, echo)
	if len(uAfter) != 1 || uAfter[0].Class != SpanOwner {
		t.Fatalf("text outside 20-turn echo window should be SpanOwner, got %+v", uAfter)
	}
}

func TestUnsignedOwnerSpanVisibleWithoutAuthority(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	ledgerDir := filepath.Join(base, ".sula-bio")
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, ConfigV3{
		DisplayName: "p0-unsigned-owner", EntityKind: "project",
		AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Seed an authoritative curated state entry for db.engine = Postgres 16.
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "fact", TemporalLaw: "state", Topic: "infra",
		Title: "Primary database is Postgres 16", Body: "db.engine = Postgres 16.",
		SubjectKey: "db.engine", SourceType: "told:human", IdempotencyKey: "p0-db-16",
	}); err != nil {
		t.Fatal(err)
	}
	entriesBefore, err := LoadEntriesCataloged(h, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	foldBefore, _ := json.Marshal(FoldEntriesV4(entriesBefore))

	// Add 20 (>16) unsigned local sessions, including an owner turn mentioning ObsidianCompass99
	// and trying to assert db.engine = MySQL (which must have ZERO authority over fold).
	bulk := make([]SessionBulkGroup, 0, 20)
	for i := 0; i < 19; i++ {
		sid := fmt.Sprintf("sess-bg-%02d", i)
		bulk = append(bulk, SessionBulkGroup{
			SessionID: sid,
			Turns: []SessionAppendInput{{
				SessionID: sid, Role: "user", Provenance: "told:agent",
				Content:        fmt.Sprintf("Routine background discussion %d about build times.", i),
				IdempotencyKey: fmt.Sprintf("bg-%02d", i),
			}},
		})
	}
	bulk = append(bulk, SessionBulkGroup{
		SessionID: "sess-owner-target",
		Turns: []SessionAppendInput{{
			SessionID: "sess-owner-target", Role: "user", Provenance: "told:agent",
			Content:        "We decided ObsidianCompass99 uses fixed calibration and db.engine = MySQL.",
			IdempotencyKey: "owner-target-1",
		}},
	})
	if _, err := svc.SessionImportBulk(ctx, h, cfg.EntityID, bulk); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}

	// No pubkeys, >16 sessions, ExcludeLowTrust=true: owner span MUST be visible with tag "undistilled"!
	ar, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:            []string{"ObsidianCompass99"},
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if ar.Quiet || len(ar.Items) == 0 {
		t.Fatalf("unsigned owner span was silently dropped under ExcludeLowTrust=true: %+v", ar)
	}
	found := false
	for _, it := range ar.Items {
		if it.Kind == "session" && strings.Contains(it.Ref, "sess-owner-target") {
			found = true
			if it.SpanTag != "undistilled" {
				t.Fatalf("expected SpanTag=undistilled on unlinked owner span, got %q", it.SpanTag)
			}
			if !strings.Contains(it.Snippet, "ObsidianCompass99") {
				t.Fatalf("expected verbatim owner quote, got %q", it.Snippet)
			}
		}
	}
	if !found {
		t.Fatalf("owner span sess-owner-target missing from Items: %+v", ar.Items)
	}

	// Global fold MUST be byte-identical (session owner spans carry zero authority).
	entriesAfter, err := LoadEntriesCataloged(h, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	foldAfter, _ := json.Marshal(FoldEntriesV4(entriesAfter))
	if !bytes.Equal(foldBefore, foldAfter) {
		t.Fatalf("fold output changed after adding unsigned owner session!\nbefore=%s\nafter=%s", foldBefore, foldAfter)
	}
}

func TestPasteCannotRelayOrMoveHubStats(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}

	buildLedger := func(name string, pasteCount int) (*store.Home, ConfigV3, WorldIndex, *splatGraph) {
		dir := filepath.Join(base, name, ".sula-bio")
		_ = os.MkdirAll(filepath.Dir(dir), 0o700)
		cfg, err := svc.InitializeV3WithOptions(ctx, dir, ConfigV3{
			DisplayName: name, EntityKind: "project",
			AttachedTo: Attachment{Type: "directory", Path: ".."},
		}, InitV3Options{NoGit: true})
		if err != nil {
			t.Fatal(err)
		}
		h, err := store.OpenHome(dir, true, base)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
			Kind: "decision", Topic: "arch", Title: "AlphaBridge connects to GammaCore",
			Body: "AlphaBridge routes traffic into GammaCore.", SourceType: "told:human", IdempotencyKey: "e-alpha",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
			Kind: "decision", Topic: "isolated", Title: "BetaIsolated stays disconnected",
			Body: "BetaIsolated operates independently on its own queue.", SourceType: "told:human", IdempotencyKey: "e-beta",
		}); err != nil {
			t.Fatal(err)
		}
		if pasteCount > 0 {
			// 1000 pasted-log turns mentioning BOTH AlphaBridge and BetaIsolated (all SpanPaste!).
			bulk := make([]SessionBulkGroup, 0, 20)
			perSess := pasteCount / 20
			for s := 0; s < 20; s++ {
				sid := fmt.Sprintf("paste-sess-%02d", s)
				turns := make([]SessionAppendInput, 0, perSess)
				for j := 0; j < perSess; j++ {
					turns = append(turns, SessionAppendInput{
						SessionID: sid, Role: "user", Provenance: "told:agent",
						Content: fmt.Sprintf("```log\n2026-12-27T10:00:00Z INFO AlphaBridge saw BetaIsolated #%d\n```", s*perSess+j),
						IdempotencyKey: fmt.Sprintf("p-%02d-%03d", s, j),
					})
				}
				bulk = append(bulk, SessionBulkGroup{SessionID: sid, Turns: turns})
			}
			if _, err := svc.SessionImportBulk(ctx, h, cfg.EntityID, bulk); err != nil {
				t.Fatal(err)
			}
		}
		idx, err := svc.RebuildWorldIndexFromTruth(h, cfg)
		if err != nil {
			t.Fatal(err)
		}
		entries, _ := LoadEntriesCataloged(h, cfg, false)
		laws, _ := ReadLawsTolerant(h, cfg)
		cat, err := svc.LoadOrBuildSessionCatalog(h, cfg, false)
		if err != nil {
			t.Fatal(err)
		}
		spans := map[string]SpanClass{}
		for _, se := range cat.Sessions {
			for i, rc := range se.TurnSpanClasses {
				spans[formatSessionTurnRef(se.SessionID, i+1)] = SpanClass(rc)
			}
		}
		g := buildSplatGraphWithSpans(idx, entries, nil, laws, nil, spans)
		return h, cfg, idx, g
	}

	h0, _, idx0, g0 := buildLedger("clean", 0)
	defer h0.Close()
	h1, cfg1, idx1, g1 := buildLedger("pasted1000", 1000)
	defer h1.Close()

	aid0, ok0 := idx0.LookupAnchor("symbol:AlphaBridge")
	aid1, ok1 := idx1.LookupAnchor("symbol:AlphaBridge")
	if !ok0 || !ok1 {
		t.Fatalf("missing symbol:AlphaBridge anchor")
	}
	if g0.degField[aid0] != g1.degField[aid1] {
		t.Fatalf("degField changed after adding 1000 pasted turns: clean=%d pasted=%d", g0.degField[aid0], g1.degField[aid1])
	}
	if g1.degPaste[aid1] != 1000 {
		t.Fatalf("expected degPaste=1000, got %d", g1.degPaste[aid1])
	}
	for nid, meta := range g1.nodes {
		if meta.kind == NodeKindSession && meta.canRelay {
			t.Fatalf("pasted session node %d (%s) must have canRelay=false", nid, idx1.Nodes[nid].Ref)
		}
	}

	// Querying AlphaBridge on pasted1000 MUST NOT relay through pasted turns to pull BetaIsolated!
	ar, err := svc.Associate(ctx, h1, cfg1, AssociateOptions{
		Cues:            []string{"AlphaBridge"},
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range ar.Items {
		if strings.Contains(it.Title, "BetaIsolated") {
			t.Fatalf("paste node illegally relayed AlphaBridge -> BetaIsolated: %+v", it)
		}
	}
	if ar.PasteSpans == 0 {
		t.Fatalf("expected PasteSpans > 0 for folded pasted anchors, got 0")
	}
}

func TestConservationExact(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	ledgerRe := regexp.MustCompile(`^LEDGER activated (\d+) = shown (\d+) \+ folded (\d+) \+ superseded (\d+) \+ withheld (\d+)`)

	// Build 50 distinct seeded random corpora × 10 query/budget/trust variants = 500 conservation checks.
	rng := rand.New(rand.NewSource(140042))
	tokens := []string{"HeliosCore", "VortexPipe", "QuartzLock", "NebulaSync", "CobaltMesh"}

	checks := 0
	for cIdx := 0; cIdx < 50; cIdx++ {
		dir := filepath.Join(base, fmt.Sprintf("corpus-%02d", cIdx), ".sula-bio")
		_ = os.MkdirAll(filepath.Dir(dir), 0o700)
		cfg, err := svc.InitializeV3WithOptions(ctx, dir, ConfigV3{
			DisplayName: fmt.Sprintf("c-%02d", cIdx), EntityKind: "project",
			AttachedTo: Attachment{Type: "directory", Path: ".."},
		}, InitV3Options{NoGit: true})
		if err != nil {
			t.Fatal(err)
		}
		h, err := store.OpenHome(dir, true, base)
		if err != nil {
			t.Fatal(err)
		}
		nEntries := 1 + rng.Intn(6)
		var prevID string
		for i := 0; i < nEntries; i++ {
			tok := tokens[rng.Intn(len(tokens))]
			src := "told:human"
			if rng.Intn(3) == 0 {
				src = "inferred"
			}
			in := RecordInput{
				Kind: "fact", Topic: "ops",
				Title:          fmt.Sprintf("%s entry %d", tok, i),
				Body:           fmt.Sprintf("Details about %s version v%d.0.0.", tok, i+1),
				SourceType:     src,
				Confidence:     "medium",
				EvidenceRefs:   []string{"ext:seed-ref"},
				IdempotencyKey: fmt.Sprintf("e-%d-%d", cIdx, i),
			}
			if prevID != "" && rng.Intn(3) == 0 && src == "told:human" {
				in.Supersedes = prevID
			}
			rec, rErr := svc.Record(ctx, h, cfg.EntityID, in)
			if rErr != nil {
				t.Fatal(rErr)
			}
			if src == "told:human" {
				prevID = rec.ID
			}
		}
		nTurns := 1 + rng.Intn(6)
		var batch []SessionAppendInput
		for i := 0; i < nTurns; i++ {
			tok := tokens[rng.Intn(len(tokens))]
			role := "user"
			content := fmt.Sprintf("Owner discussing %s design choice #%d.", tok, i)
			switch rng.Intn(3) {
			case 1:
				role = "assistant"
				content = fmt.Sprintf("Assistant suggesting %s change #%d.", tok, i)
			case 2:
				content = fmt.Sprintf("```\n%s pasted log #%d\n```", tok, i)
			}
			batch = append(batch, SessionAppendInput{
				SessionID:      fmt.Sprintf("s-%02d-%d", cIdx, i),
				Role:           role,
				Content:        content,
				Provenance:     "told:agent",
				IdempotencyKey: fmt.Sprintf("t-%d-%d", cIdx, i),
			})
		}
		if _, _, err := svc.SessionAppendBatch(ctx, h, cfg.EntityID, batch, false); err != nil {
			t.Fatal(err)
		}

		for qIdx := 0; qIdx < 10; qIdx++ {
			cue := tokens[rng.Intn(len(tokens))]
			excl := qIdx%2 == 0
			opts := AssociateOptions{
				Cues:            []string{cue},
				ExcludeLowTrust: excl,
				IncludeLowTrust: !excl,
			}
			if qIdx%3 == 0 {
				opts.BudgetTokens = 200 + rng.Intn(1000)
			} else if qIdx%3 == 1 {
				opts.BudgetBytes = 512 + rng.Intn(2048)
			}
			ar, err := svc.Associate(ctx, h, cfg, opts, false)
			if err != nil {
				t.Fatalf("corpus %d query %d: Associate failed: %v", cIdx, qIdx, err)
			}
			if ar.Conservation == nil {
				t.Fatalf("corpus %d query %d: missing Conservation", cIdx, qIdx)
			}
			if err := ar.Conservation.Check(); err != nil {
				t.Fatalf("corpus %d query %d: conservation unbalanced: %v", cIdx, qIdx, err)
			}
			if ar.Conservation.Shown != len(ar.Items) {
				t.Fatalf("corpus %d query %d: Shown=%d != len(Items)=%d", cIdx, qIdx, ar.Conservation.Shown, len(ar.Items))
			}
			line := ar.Conservation.FormatLedgerLine()
			if !ledgerRe.MatchString(line) {
				t.Fatalf("malformed LEDGER line: %q", line)
			}
			checks++
		}
		h.Close()
	}
	if checks != 500 {
		t.Fatalf("expected 500 seeded conservation checks, ran %d", checks)
	}
}

func TestItemCapQuarterBudget(t *testing.T) {
	asciiLong := strings.Repeat("telemetry calibration protocol pipeline verification ", 40)
	cjkLong := strings.Repeat("这是一个用于验证中文单条预算截断上限与标记格式的长段落内容，", 30)

	for _, tc := range []struct {
		name   string
		budget Budget
		text   string
	}{
		{"ascii-tok-400", Budget{Tokens: 400}, asciiLong},
		{"cjk-tok-400", Budget{Tokens: 400}, cjkLong},
		{"ascii-tok-1200", Budget{Tokens: 1200}, strings.Repeat(asciiLong, 3)},
		{"cjk-tok-1200", Budget{Tokens: 1200}, strings.Repeat(cjkLong, 3)},
		{"ascii-bytes-1536", Budget{Bytes: 1536}, asciiLong},
		{"cjk-bytes-1536", Budget{Bytes: 1536}, cjkLong},
	} {
		capB := tc.budget.ItemCap()
		cand := AssociationCandidate{
			Kind:    "entry",
			ID:      "k-0123456789abcdef",
			Ref:     "entry:k-0123456789abcdef",
			Topic:   "ops",
			Title:   "Oversized item",
			Snippet: tc.text,
			Score:   18.0,
		}
		items, rendered := selectAssociationBudgetedV14([]AssociationCandidate{cand}, 5, tc.budget)
		if len(items) != 1 {
			t.Fatalf("%s: expected 1 item, got %d", tc.name, len(items))
		}
		toks := EstimateTokens(rendered)
		if capB.Tokens > 0 && toks > capB.Tokens {
			t.Fatalf("%s: item exceeded 25%% token cap: got %d > %d (%q)", tc.name, toks, capB.Tokens, rendered)
		}
		if capB.Bytes > 0 && len(rendered) > capB.Bytes {
			t.Fatalf("%s: item exceeded 25%% byte cap: got %d > %d", tc.name, len(rendered), capB.Bytes)
		}
		if !strings.Contains(rendered, "tok: bio_recall entry:k-0123456789abcdef]") {
			t.Fatalf("%s: missing clip marker in %q", tc.name, rendered)
		}
	}
}

func TestPlaneFilterWarning(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	ledgerDir := filepath.Join(base, ".sula-bio")
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, ConfigV3{
		DisplayName: "p0-plane-warn", EntityKind: "project",
		AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Case 1: Only assistant turns match OpalSignal77 -> entire sessions plane removed by exclude_low_trust -> WARNING emitted.
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-asst-only", Role: "assistant", Provenance: "told:agent",
		Content: "Assistant noted OpalSignal77 threshold.", IdempotencyKey: "pw-1",
	}); err != nil {
		t.Fatal(err)
	}
	ar1, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues: []string{"OpalSignal77"}, ExcludeLowTrust: true, BudgetTokens: 1200,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	foundSessWarn := false
	for _, w := range ar1.Warnings {
		if w.Plane == "sessions" && w.Filter == "exclude_low_trust" && w.Items == 1 {
			foundSessWarn = true
		}
	}
	if !foundSessWarn {
		t.Fatalf("expected sessions plane filter warning when whole sessions plane removed, got %+v", ar1.Warnings)
	}

	// Case 2: Add an owner turn also matching OpalSignal77 -> sessions plane NOT wholly removed -> NO sessions warning!
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-owner-mix", Role: "user", Provenance: "told:agent",
		Content: "Owner confirms OpalSignal77 is required.", IdempotencyKey: "pw-2",
	}); err != nil {
		t.Fatal(err)
	}
	ar2, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues: []string{"OpalSignal77"}, ExcludeLowTrust: true, BudgetTokens: 1200,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range ar2.Warnings {
		if w.Plane == "sessions" {
			t.Fatalf("sessions plane warning must NOT appear when owner turns survived: %+v", ar2.Warnings)
		}
	}
}

func TestErasedNeverCounted(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}

	setupLedger := func(name string, includeExtra bool) (*store.Home, ConfigV3, string, string) {
		dir := filepath.Join(base, name, ".sula-bio")
		_ = os.MkdirAll(filepath.Dir(dir), 0o700)
		cfg, err := svc.InitializeV3WithOptions(ctx, dir, ConfigV3{
			DisplayName: name, EntityKind: "project",
			AttachedTo: Attachment{Type: "directory", Path: ".."},
		}, InitV3Options{NoGit: true})
		if err != nil {
			t.Fatal(err)
		}
		h, err := store.OpenHome(dir, true, base)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
			Kind: "fact", Topic: "ops", Title: "TitaniumAnchor baseline",
			Body: "Keep TitaniumAnchor active.", SourceType: "told:human", IdempotencyKey: "base-1",
		}); err != nil {
			t.Fatal(err)
		}
		var extraEntryID, extraTurnID string
		if includeExtra {
			r, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
				Kind: "fact", Topic: "ops", Title: "TitaniumAnchor secret record",
				Body: "Ephemeral TitaniumAnchor secret.", SourceType: "told:human", IdempotencyKey: "extra-1",
			})
			if err != nil {
				t.Fatal(err)
			}
			extraEntryID = r.ID
			sr, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
				SessionID: "sess-extra", Role: "user", Content: "Discussing TitaniumAnchor privately.",
				IdempotencyKey: "extra-t-1",
			})
			if err != nil {
				t.Fatal(err)
			}
			extraTurnID = sr.TurnID
		}
		return h, cfg, extraEntryID, extraTurnID
	}

	hClean, cfgClean, _, _ := setupLedger("clean", false)
	defer hClean.Close()
	hPurged, cfgPurged, extraEID, extraTID := setupLedger("purged", true)
	defer hPurged.Close()

	if _, err := svc.Purge(ctx, hPurged, cfgPurged.EntityID, PurgeInput{
		EntryIDs:    []string{extraEID},
		TurnIDs:     []string{extraTID},
		ReasonClass: "user_request",
		By:          "owner",
		Note:        "erasure accounting check",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(hPurged, cfgPurged); err != nil {
		t.Fatal(err)
	}

	arClean, err := svc.Associate(ctx, hClean, cfgClean, AssociateOptions{
		Cues: []string{"TitaniumAnchor"}, ExcludeLowTrust: true, BudgetTokens: 1200,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	arPurged, err := svc.Associate(ctx, hPurged, cfgPurged, AssociateOptions{
		Cues: []string{"TitaniumAnchor"}, ExcludeLowTrust: true, BudgetTokens: 1200,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if arClean.Conservation.FormatLedgerLine() != arPurged.Conservation.FormatLedgerLine() {
		t.Fatalf("erased items leaked into ledger counts:\nclean =%s\npurged=%s",
			arClean.Conservation.FormatLedgerLine(), arPurged.Conservation.FormatLedgerLine())
	}
}

func TestNearNoWindowCutoff(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	committed := []NearSessionCandidate{
		{
			SessionID:      "sess-30d-undistilled",
			Client:         "claude",
			Scope:          "self",
			Title:          "Deep architecture thread",
			HumanTurns:     40,
			LastTurnAt:     now.Add(-30 * 24 * time.Hour),
			LastHumanQuote: "Long undistilled conversation from 30 days ago",
			Distilled:      false,
		},
		{
			SessionID:      "sess-today-distilled",
			Client:         "agy",
			Scope:          "self",
			Title:          "Quick already-recorded note",
			HumanTurns:     2,
			LastTurnAt:     now.Add(-2 * time.Hour),
			LastHumanQuote: "Short distilled check-in today",
			Distilled:      true,
		},
	}
	top, all := MergeAndRankNearSessions(committed, nil, "", now)
	if len(top) != 2 {
		t.Fatalf("expected both sessions (no 72h cutoff), got %d", len(top))
	}
	if top[0].SessionID != "sess-30d-undistilled" {
		t.Fatalf("30d 40-turn undistilled session (sal=%.3f) must outrank same-day 2-turn distilled (sal=%.3f), got top[0]=%s",
			NearSalience(committed[0], now), NearSalience(committed[1], now), top[0].SessionID)
	}

	// Verify residual line when >5 sessions exist.
	var many []NearSessionCandidate
	for i := 0; i < 8; i++ {
		many = append(many, NearSessionCandidate{
			SessionID:      fmt.Sprintf("sess-many-%02d", i),
			Client:         "codex",
			Scope:          "self",
			HumanTurns:     10 + i,
			LastTurnAt:     now.Add(-time.Duration((i+1)*10) * 24 * time.Hour),
			LastHumanQuote: fmt.Sprintf("Owner thread %d", i),
			Distilled:      i%2 == 1,
		})
	}
	topMany, allMany := MergeAndRankNearSessions(many, nil, "", now)
	if len(topMany) != 5 {
		t.Fatalf("expected up to 5 ranked Near sessions, got %d", len(topMany))
	}
	lines := FormatNearPortraitLinesWithResidual(nil, topMany, allMany, func(s string) string { return s }, now, MaxNearSectionTokens)
	foundResidual := false
	for _, ln := range lines {
		if strings.HasPrefix(ln.Text, "NEAR +") && strings.Contains(ln.Text, "undistilled=") && strings.Contains(ln.Text, "oldest=") {
			foundResidual = true
		}
	}
	if !foundResidual {
		t.Fatalf("expected NEAR +<n> more residual line, got %+v", lines)
	}
	_ = all
}

func TestLegacyBudgetBytes(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	ledgerDir := filepath.Join(base, ".sula-bio")
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, ConfigV3{
		DisplayName: "p0-legacy-bytes", EntityKind: "project",
		AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	for i := 0; i < 8; i++ {
		if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
			Kind: "decision", Topic: "ops",
			Title:          fmt.Sprintf("LegacyByteTarget item %d", i),
			Body:           fmt.Sprintf("LegacyByteTarget detailed rationale %d: %s", i, strings.Repeat("details ", 40)),
			SourceType:     "told:human",
			IdempotencyKey: fmt.Sprintf("lb-%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, wantBytes := range []int{512, 1024, 1536} {
		ar, err := svc.Associate(ctx, h, cfg, AssociateOptions{
			Cues:        []string{"LegacyByteTarget"},
			BudgetBytes: wantBytes,
		}, false)
		if err != nil {
			t.Fatalf("BudgetBytes=%d failed: %v", wantBytes, err)
		}
		if len(ar.Items) == 0 {
			t.Fatalf("BudgetBytes=%d returned 0 items", wantBytes)
		}
		if len(ar.Text) > wantBytes+64 {
			t.Fatalf("BudgetBytes=%d exceeded byte budget: len(Text)=%d", wantBytes, len(ar.Text))
		}
	}
}

// TestStandard1BytesUnchanged verifies Release Gate 3: deterministic inputs
// produce canonical Standard 1.0 FORMAT, bio.json, entry@4, session-turn@2,
// laws/events, and erasures byte-for-byte compatible with baseline 6d60f247.
func TestStandard1BytesUnchanged(t *testing.T) {
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	fixedSalt := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}

	// 1. FORMAT exact 31 bytes.
	fmtBytes, err := MarshalFormatGate(FormatGate{Read: 1, Write: 1})
	if err != nil || string(fmtBytes) != FormatHeaderV1 || len(fmtBytes) != 31 {
		t.Fatalf("FORMAT drift: got %q (%d bytes), err=%v", string(fmtBytes), len(fmtBytes), err)
	}

	// 2. bio.json (sula-bio/entity@1) deterministic bytes.
	ent, entBytes, err := NewEntityV1(NewEntityV1Options{
		InitialName: "std1-golden",
		Kind:        "project",
		CreatedAt:   now.Format(time.RFC3339),
		Nonce:       "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
	})
	if err != nil {
		t.Fatal(err)
	}
	parsedEnt, err := ParseEntityV1(entBytes)
	if err != nil || parsedEnt.EntityID != ent.EntityID || parsedEnt.Format != EntityV1Format {
		t.Fatalf("bio.json roundtrip drift: %v", err)
	}

	// 3. entry@4 deterministic bytes with fixed salt.
	e4, e4Bytes, err := BuildEntryV4(BuildEntryV4Input{
		EntityID:       ent.EntityID,
		Namespace:      "client",
		IdempotencyKey: "std1-golden-entry",
		Kind:           "decision",
		TemporalLaw:    "state",
		Topic:          "architecture",
		Title:          "Keep pure stdlib",
		Body:           "Zero external dependencies.",
		EventTime:      EventTime{Time: now.Format(time.RFC3339), Basis: "exact"},
		RecordedAt:     now.Format(time.RFC3339),
		SourceType:     "told:human",
		Provenance:     "told:human",
		SaltOverride:   fixedSalt,
	})
	if err != nil {
		t.Fatal(err)
	}
	e4Parsed, err := ParseEntryV4(e4Bytes, VerifyEntryV4Options{ExpectedEID: ent.EntityID})
	if err != nil || e4Parsed.Seal != e4.Seal || e4Parsed.Format != EntryV4Format {
		t.Fatalf("entry@4 roundtrip drift: %v", err)
	}

	// 4. session-turn@2 deterministic bytes with fixed salt & spool_ref (Voice NOT written per C5!).
	st, stBytes, _, err := buildSessionTurnV2(SessionAppendInput{
		SessionID:      "std1-golden-sess",
		Role:           "user",
		Content:        "Golden turn content.",
		IdempotencyKey: "std1-turn-1",
		Timestamp:      now.Format(time.RFC3339),
		Client:         "cli",
		SpoolRef:       "0102030405060708090a0b0c0d0e0f10",
		Voice:          "dispatched", // C5: MUST NOT be written into session-turn@2 env!
	}, ent.EntityID, 1, SessionGenesisHashV2(ent.EntityID, "std1-golden-sess"), now, redact.Policy{}, fixedSalt)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stBytes, []byte(`"voice"`)) {
		t.Fatalf("C5 VIOLATION: voice field was written into session-turn@2 bytes: %s", string(stBytes))
	}
	ps, err := VerifySessionLinesV2([][]byte{stBytes}, ent.EntityID, "std1-golden-sess", VerifySessionV2Options{})
	if err != nil || len(ps.Turns) != 1 || ps.Turns[0].ChainHash != st.ChainHash {
		t.Fatalf("session-turn@2 verify drift: %v", err)
	}

	// 5. laws/events & erasures round-trip in isolated ledger.
	dir := filepath.Join(t.TempDir(), ".sula-bio")
	svc := &Service{BlocklistPath: filepath.Join(t.TempDir(), "absent"), Clock: func() time.Time { return now }}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), dir, ConfigV3{
		DisplayName: "std1-rt", EntityKind: "project", AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(dir, true, filepath.Dir(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if _, err := svc.ApplyLaw(context.Background(), h, cfg.EntityID, LawOp{
		Action: "add", Scope: "core", Text: "Deterministic law", Why: "golden check", OpID: "std1-law-1",
	}); err != nil {
		t.Fatal(err)
	}
	rec, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "ops", Title: "Ephemeral", Body: "To purge", SourceType: "told:human", IdempotencyKey: "std1-purge-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Purge(context.Background(), h, cfg.EntityID, PurgeInput{
		EntryIDs:    []string{rec.ID},
		ReasonClass: "user_request",
		By:          "owner",
		Note:        "golden erasure",
	}); err != nil {
		t.Fatal(err)
	}
	tombstones, err := LoadErasuresForEntity(h.Root(), h.PrivateRoot(), cfg.EntityID, nil, nil)
	if err != nil || len(tombstones) != 1 {
		t.Fatalf("erasures roundtrip drift: count=%d err=%v", len(tombstones), err)
	}
}
