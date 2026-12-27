package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

func containsCJKOrFullwidth(s string) (bool, rune) {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) ||
			unicode.Is(unicode.Hiragana, r) ||
			unicode.Is(unicode.Katakana, r) ||
			unicode.Is(unicode.Hangul, r) ||
			(r >= 0x3000 && r <= 0x303F) || // CJK Symbols and Punctuation (「」, 。, 、, etc.)
			(r >= 0xFF00 && r <= 0xFFEF) { // Fullwidth forms (｜, ：, （, ）, etc.)
			return true, r
		}
	}
	return false, 0
}

// TestV111PureEnglishWireChromeAndCoreSchema enforces zero CJK/fullwidth characters
// in ALL system-generated wire chrome across bio_describe, bio_associate, bio_recall
// (regular + ore="top"), bio_record echo, and DetectTensions on a pure English ledger,
// while verifying the 6-tool core MCP profile stays <= 4,300 bytes.
func TestV111PureEnglishWireChromeAndCoreSchema(t *testing.T) {
	e := setup(t)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	e.svc.Clock = func() time.Time { return now }

	eng := e.engine(t, route.Core)

	// 1. Assert default core MCP profile has exactly 6 tools and tools/list <= 4,300 bytes.
	defs := registryDefinitions(route.Core)
	if len(defs) != 6 {
		t.Fatalf("core MCP tool count = %d, want 6", len(defs))
	}
	rawTools, err := json.Marshal(map[string]any{"tools": defs})
	if err != nil {
		t.Fatal(err)
	}
	if len(rawTools) > 4300 {
		t.Fatalf("core tools/list payload = %d bytes, exceeds 4,300 byte ceiling", len(rawTools))
	}
	if bad, r := containsCJKOrFullwidth(string(rawTools)); bad {
		t.Fatalf("core tools/list contains CJK/fullwidth rune %q", r)
	}

	// 2. Seed pure-English ledger with laws, folded slots, split slot, challenger, traps,
	//    tensions, isomorphic mirrors, aged question, and ore directives.
	h, err := store.OpenHome(e.project+"/.sula-bio", true, e.project)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := e.svc.ApplyLaw(context.Background(), h, cfg.EntityID, bio.LawOp{
		Action: "add", Scope: "core",
		Text: "Never perform destructive schema drops without rollback !irreversible-step",
		Why:  "Safety baseline",
	}); err != nil {
		t.Fatal(err)
	}

	// Seed entries via Service.Record (pure English).
	recInput := func(key, kind, topic, title, body, skey string, shape []string, daysAgo int) bio.Receipt {
		ts := now.Add(-time.Duration(daysAgo) * 24 * time.Hour).Format(time.RFC3339)
		r, err := e.svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
			Kind:           kind,
			Topic:          topic,
			Title:          title,
			Body:           body,
			SubjectKey:     skey,
			Shape:          shape,
			EventTime:      bio.EventTime{Time: ts, Basis: "exact"},
			SourceType:     "told:human",
			IdempotencyKey: key,
		})
		if err != nil {
			t.Fatalf("record %s: %v", key, err)
		}
		return r
	}

	rOld := recInput("en-db-1", "fact", "infra", "Primary database is Postgres 15", "Database version = Postgres 15.", "db.engine", nil, 120)
	_ = rOld
	recInput("en-db-2", "fact", "infra", "Primary database is Postgres 17", "Database migrated from Postgres 15 to Postgres 17.", "db.engine", nil, 10)
	// Trigger say-do-gap tension
	recInput("en-inc-1", "incident", "ops", "Dropped staging table without rollback", "Ran irreversible destructive drop.", "", []string{"irreversible-step", "unobserved-state", "silent-default"}, 5)
	// Cross-domain isomorphic mirror > 90d apart
	recInput("en-iso-1", "incident", "payments", "Ledger billing settlement stalled", "Billing queue dropped audit checkpoint.", "", []string{"irreversible-step", "unobserved-state", "silent-default"}, 210)
	// Aged open question > 180d
	recInput("en-q-1", "question", "architecture", "Should storage shards split by tenant?", "Open architectural question on shard layout.", "", nil, 220)
	// Recent grain reflection
	recInput("en-ref-1", "reflection", "craft", "Prefer simple single-binary designs", "Zero external dependencies reduce operational drift.", "", nil, 2)

	// Seed session turns: fresh-tail challenger + orphan directive + visitor trap across 2 sessions.
	for i := 0; i < 2; i++ {
		sid := fmt.Sprintf("en-sess-%d", i+1)
		if _, err := e.svc.SessionAppend(context.Background(), h, cfg.EntityID, bio.SessionAppendInput{
			SessionID: sid, Role: "assistant", Model: fmt.Sprintf("model-%d", i+1),
			Content:        "I configured cache.ttl using unsafe defaults on shard layout.",
			IdempotencyKey: fmt.Sprintf("en-s-%d-a", i),
			Timestamp:      now.Add(-time.Duration(3-i) * 24 * time.Hour).Format(time.RFC3339),
			Client:         "test", Channel: "cli",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.SessionAppend(context.Background(), h, cfg.EntityID, bio.SessionAppendInput{
			SessionID: sid, Role: "user",
			Content:        "Wrong! Never use unsafe defaults on cache.ttl; always verify shard layout first.",
			IdempotencyKey: fmt.Sprintf("en-s-%d-u", i),
			Timestamp:      now.Add(-time.Duration(3-i)*24*time.Hour + time.Minute).Format(time.RFC3339),
			Client:         "test", Channel: "cli",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.SessionAppend(context.Background(), h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "en-sess-fresh", Role: "user",
		Content:        "Primary database switched to Postgres 18 today.",
		IdempotencyKey: "en-s-fresh-1",
		Timestamp:      now.Add(-1 * time.Hour).Format(time.RFC3339),
		Client:         "test", Channel: "cli",
	}); err != nil {
		t.Fatal(err)
	}

	// Pre-prospect ore so Portrait v2 & bio_recall(ore="top") both exercise ore chrome.
	recs, _ := bio.LoadAllSessions(h, cfg)
	ents, _ := bio.LoadEntriesCataloged(h, cfg, true)
	lws, _ := bio.ReadLawsTolerant(h, cfg)
	if _, _, err := e.svc.UpdateOreIncremental(h, cfg, recs, ents, lws, true); err != nil {
		t.Fatal(err)
	}

	assertNoCJK := func(label, out string) {
		t.Helper()
		if bad, r := containsCJKOrFullwidth(out); bad {
			t.Fatalf("%s wire chrome contains CJK/fullwidth rune %q (U+%04X):\n%s", label, r, r, out)
		}
	}

	// A. bio_describe
	descRaw, err := eng.Call(context.Background(), "bio_describe", json.RawMessage(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("bio_describe: %v", err)
	}
	descTxt := descRaw.(string)
	assertNoCJK("bio_describe", descTxt)
	if !strings.Contains(descTxt, "§ Laws") || !strings.Contains(descTxt, "= State") {
		t.Fatalf("bio_describe missing English section headers:\n%s", descTxt)
	}

	// B. bio_associate (with outdated premise to trigger anti-sycophancy + slot card + challenger + mirror + hitchhike)
	assocRaw, err := eng.Call(context.Background(), "bio_associate", json.RawMessage(`{"entity":"@here","cues":["Since primary database is still Postgres 15, what is the current db engine?"],"shape":["irreversible-step","unobserved-state","silent-default"]}`))
	if err != nil {
		t.Fatalf("bio_associate: %v", err)
	}
	assertNoCJK("bio_associate", assocRaw.(string))

	// C. bio_recall (regular + include_sessions)
	recCallRaw, err := eng.Call(context.Background(), "bio_recall", json.RawMessage(`{"entity":"@here","query":"Postgres 15 current db engine","include_sessions":true}`))
	if err != nil {
		t.Fatalf("bio_recall(regular): %v", err)
	}
	assertNoCJK("bio_recall(regular)", recCallRaw.(string))

	// D. bio_recall(ore="top")
	oreRaw, err := eng.Call(context.Background(), "bio_recall", json.RawMessage(`{"entity":"@here","ore":"top"}`))
	if err != nil {
		t.Fatalf("bio_recall(ore=top): %v", err)
	}
	assertNoCJK("bio_recall(ore=top)", oreRaw.(string))

	// E. bio_record echo (inferred key + weak shape suggestion)
	recRes, err := eng.Call(context.Background(), "bio_record", json.RawMessage(`{
		"entity":"@here","kind":"fact","topic":"infra",
		"title":"Primary database is Postgres 18",
		"body":"Upgraded from Postgres 17 to Postgres 18 after temporary hack.",
		"source_type":"told:agent","idempotency_key":"en-echo-1"
	}`))
	if err != nil {
		t.Fatalf("bio_record: %v", err)
	}
	assertNoCJK("bio_record echo", recRes.(bio.Receipt).Echo)

	// F. DetectTensions
	ents2, _ := bio.LoadEntriesCataloged(h, cfg, true)
	rep := bio.DetectTensions(cfg.EntityID, ents2, lws, bio.ApplyAmendments(ents2), nil, nil, nil, now)
	for _, tn := range rep.Tensions {
		assertNoCJK("DetectTensions."+tn.Kind, tn.Summary)
	}

	// G. Phase 0 new wire chrome lines (LEDGER, WARNING, PASTE, NOT SEARCHED, NEAR residual, harvest_age).
	if !strings.Contains(assocRaw.(string), "LEDGER activated ") {
		t.Fatalf("bio_associate missing LEDGER chrome line:\n%s", assocRaw.(string))
	}
	sampleAge := 42
	sampleChrome := formatAssociateChromeLines(bio.AssociateResult{
		Conservation: &bio.Conservation{
			Activated:  10,
			Shown:      4,
			Folded:     3,
			Superseded: 1,
			Withheld:   2,
			WithheldBy: map[string]int{"low-trust": 2},
		},
		FacetCounts:         []int{12, 0},
		Warnings:            []bio.PlaneWarning{{Plane: "sessions", Filter: "exclude_low_trust", Items: 2, Hint: "set include_low_trust=true"}},
		PasteSpans:          3,
		NotSearchedSessions: 5,
		NotSearchedReason:   "index-stale",
		DeltaStats: &bio.DeltaStats{
			BadLines:     2,
			DeltaCapped:  true,
			SkippedFiles: 3,
			SkippedBytes: 4096,
		},
		ModeChrome: "MODE survey (auto: all-hub)",
		SurveyPeriods: []bio.SurveyPeriodLine{
			{Month: "2026-12", Sessions: 12, OwnerTurns: 230, Entries: 4, Laws: 1},
		},
		SurveyInventory: &bio.SurveyInventory{
			Undistilled: 37,
			OldestDate:  "2026-03-02",
			Proposals:   2,
		},
		HarvestAgeSec: &sampleAge,
	})
	for _, cl := range sampleChrome {
		assertNoCJK("v14.p3.chrome", cl)
	}
	assertNoCJK("v14.p3.thread.residual", bio.FormatThreadResidualLine(4, 15, 9))
	assertNoCJK("v14.p2.fed.none", route.FormatNotSearchedFederation(nil))
	assertNoCJK("v14.p2.fed.list", route.FormatNotSearchedFederation([]string{"alpha", "beta", "中文vault"}))
	var manyNear []bio.NearSessionCandidate
	for i := 0; i < 7; i++ {
		manyNear = append(manyNear, bio.NearSessionCandidate{
			SessionID:      fmt.Sprintf("near-en-%02d", i),
			Client:         "claude",
			Scope:          "self",
			HumanTurns:     5 + i,
			LastTurnAt:     now.Add(-time.Duration(i+1) * 24 * time.Hour),
			LastHumanQuote: fmt.Sprintf("Pure English thread %d", i),
		})
	}
	nearLines := bio.FormatNearPortraitLinesWithResidual(nil, manyNear[:5], manyNear, func(s string) string { return s }, now, bio.MaxNearSectionTokens)
	for _, nl := range nearLines {
		assertNoCJK("v14.p0.near", nl.Text)
	}
}
