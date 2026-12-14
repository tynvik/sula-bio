package bio

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestV112GovernanceAmendAndAntiEcho(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	svc := &Service{Clock: func() time.Time { return now }}
	ledgerDir := filepath.Join(t.TempDir(), ".sula-bio")
	cfg, err := svc.InitializeV3(context.Background(), ledgerDir, ConfigV3{
		EntityKind: "project",
		AttachedTo: Attachment{Type: "proxy"},
		Policy:     DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// 1. Self-reported ActorRole="owner" with Provenance="told:agent" MUST NOT get humanLocked privilege.
	fakeOwnerAmend := EntryV4{
		ID:         "k-fakeowner111",
		Kind:       "amend",
		Provenance: "told:agent",
		SourceType: "told:agent",
		Lineage:    &LineageV4{Role: "owner"},
		Title:      "amend k-target111 key=db.fake",
		Body:       `{"target":"k-target111","key":"db.fake"}`,
		RecordedAt: now.Add(-2 * time.Hour).Format(time.RFC3339),
	}
	if isHumanAmendEntry(fakeOwnerAmend, false) {
		t.Fatal("agent entry with self-reported actor_role=owner must NOT be treated as human amend")
	}

	// 2. Active controllers downgrade unsigned told:human; only told:human✓ retains human amend privilege.
	unsignedHuman := EntryV4{
		ID:         "k-unsigned111",
		Kind:       "amend",
		Provenance: "told:human",
		SourceType: "told:human",
		Title:      "amend k-target111 key=db.unsigned",
		Body:       `{"target":"k-target111","key":"db.unsigned"}`,
		RecordedAt: now.Add(-1 * time.Hour).Format(time.RFC3339),
	}
	signedHuman := EntryV4{
		ID:         "k-signed111",
		Kind:       "amend",
		Provenance: "told:human✓",
		SourceType: "told:human",
		Title:      "amend k-target111 key=db.signed",
		Body:       `{"target":"k-target111","key":"db.signed"}`,
		RecordedAt: now.Add(-30 * time.Minute).Format(time.RFC3339),
	}
	if !isHumanAmendEntry(unsignedHuman, false) {
		t.Fatal("ungoverned ledger should accept told:human")
	}
	if isHumanAmendEntry(unsignedHuman, true) {
		t.Fatal("controller-governed ledger must downgrade unsigned told:human")
	}
	if !isHumanAmendEntry(signedHuman, true) {
		t.Fatal("controller-governed ledger must accept told:human✓")
	}
	if humanTrustTier(signedHuman, true) != 2 || humanTrustTier(unsignedHuman, true) != 0 || humanTrustTier(unsignedHuman, false) != 1 {
		t.Fatalf("unexpected humanTrustTier gradient: signed=%d unsigned(ctrl)=%d unsigned(noctrl)=%d",
			humanTrustTier(signedHuman, true), humanTrustTier(unsignedHuman, true), humanTrustTier(unsignedHuman, false))
	}

	// 3. Agent verdict="false" cannot dismiss tensions; human verdict="false" CAN dismiss.
	lawRes, err := svc.ApplyLaw(context.Background(), h, cfg.EntityID, LawOp{
		Action: "add",
		OpID:   "law-old-no-cite",
		Scope:  "core",
		Text:   "Never introduce silent defaults !silent-default",
		Why:    "test anti-goodhart dormant-law removal",
		Actor:  "owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind:           "incident",
		Topic:          "architecture",
		SourceType:     "told:agent",
		Title:          "Silent fallback default caused outage",
		Body:           "Silently falls back to unverified default configuration.",
		Shape:          []string{"silent-default"},
		IdempotencyKey: "v112-say-do-1",
	}); err != nil {
		t.Fatal(err)
	}

	entries, err := LoadEntriesCataloged(h, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	laws, err := ReadLawsTolerant(h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Backdate law UpdatedAt to 90 days ago so old dormant-law detector WOULD have fired.
	for i := range laws.Rules {
		laws.Rules[i].UpdatedAt = now.Add(-90 * 24 * time.Hour).Format(time.RFC3339)
	}

	// Provide a 10-session catalog touching the law's anchor so legacy 60d dormant-law WOULD have fired.
	synthCat := &SessionCatalog{
		Sessions: make([]SessionCatalogEntry, 10),
		Tokens:   []string{"defaults", "silent"},
		Postings: [][]int32{{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}},
	}
	for i := range synthCat.Sessions {
		synthCat.Sessions[i] = SessionCatalogEntry{SessionID: fmt.Sprintf("s-%02d", i), LastTS: now.Add(-time.Duration(i) * time.Hour).Format(time.RFC3339)}
	}

	am0 := ApplyAmendmentsForConfig(cfg, entries)
	si0 := BuildSlotIndexWithGovernance(entries, am0, nil, false)
	sh0 := BuildShapeIndex(cfg.EntityID, entries, am0.ShapeByTarget)
	tensions0 := DetectTensions(cfg.EntityID, entries, laws, am0, si0, sh0, synthCat, now)
	var sayDoID string
	for _, tn := range tensions0.Tensions {
		if tn.Kind == "dormant-law" {
			t.Fatalf("default DetectTensions must not emit dormant-law, got %+v", tn)
		}
		if tn.Kind == "say-do-gap" {
			sayDoID = tn.ID
		}
	}
	if sayDoID == "" {
		t.Fatalf("expected say-do-gap tension for law %s, got %+v", lawRes.ID, tensions0.Tensions)
	}
	// Offline audit helper DetectDormantLaws still detects it when explicitly called.
	if dormant := DetectDormantLaws(entries, laws, synthCat, now); len(dormant) == 0 {
		t.Fatal("expected offline DetectDormantLaws helper to detect 90d uncited law")
	}

	// Agent writes verdict="false" against sayDoID -> MUST NOT dismiss tension; MUST append [agent:false?].
	agentDismiss := EntryV4{
		ID:           "k-agentverdict1",
		Kind:         "amend",
		Provenance:   "told:agent",
		SourceType:   "told:agent",
		Lineage:      &LineageV4{Role: "owner"},
		AmendTarget:  sayDoID,
		AmendVerdict: "false",
		Title:        "amend " + sayDoID + " verdict=false",
		RecordedAt:   now.Format(time.RFC3339),
	}
	amAgent := ApplyAmendmentsForConfig(cfg, append(slices.Clone(entries), agentDismiss))
	if amAgent.VerdictByTarget[sayDoID] != "" {
		t.Fatalf("agent verdict must not populate authoritative VerdictByTarget: %+v", amAgent.VerdictByTarget)
	}
	if amAgent.AgentVerdictByTarget[sayDoID] != "false" {
		t.Fatalf("expected AgentVerdictByTarget[%s]=false, got %+v", sayDoID, amAgent.AgentVerdictByTarget)
	}
	tensionsAfterAgent := DetectTensions(cfg.EntityID, entries, laws, amAgent, si0, sh0, nil, now)
	foundAfterAgent := false
	for _, tn := range tensionsAfterAgent.Tensions {
		if tn.ID == sayDoID {
			foundAfterAgent = true
			if !strings.Contains(tn.Summary, "[agent:false?]") {
				t.Fatalf("expected advisory [agent:false?] on tension summary, got %q", tn.Summary)
			}
		}
	}
	if !foundAfterAgent {
		t.Fatalf("agent verdict=false illegally dismissed tension %s", sayDoID)
	}

	// Human writes verdict="false" -> DOES dismiss tension!
	humanDismiss := EntryV4{
		ID:           "k-humanverdict1",
		Kind:         "amend",
		Provenance:   "told:human",
		SourceType:   "told:human",
		AmendTarget:  sayDoID,
		AmendVerdict: "false",
		Title:        "amend " + sayDoID + " verdict=false",
		RecordedAt:   now.Add(time.Minute).Format(time.RFC3339),
	}
	amHuman := ApplyAmendmentsForConfig(cfg, append(slices.Clone(entries), agentDismiss, humanDismiss))
	tensionsAfterHuman := DetectTensions(cfg.EntityID, entries, laws, amHuman, si0, sh0, nil, now)
	for _, tn := range tensionsAfterHuman.Tensions {
		if tn.ID == sayDoID {
			t.Fatalf("human verdict=false should have dismissed tension %s, still found %+v", sayDoID, tn)
		}
	}

	// 4. Portrait v2 must contain NO `↳ adjudicate` EVI line and NO dormant-law.
	pv := AssemblePortraitV2(cfg, entries, laws, nil, OreState{}, nil, "", "", redact.Policy{}, now, DefaultPortraitTokenBudget)
	plain := pv.RenderPlain()
	if strings.Contains(plain, "adjudicate") {
		t.Fatalf("Portrait v2 must not invite agent to adjudicate tensions:\n%s", plain)
	}
	if strings.Contains(plain, "0 citations") || strings.Contains(plain, "dormant") {
		t.Fatalf("Portrait v2 must not emit dormant-law false alarms:\n%s", plain)
	}
}

func TestV112ExplicitVsInferredFoldAndContested(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	svc := &Service{Clock: func() time.Time { return now }}
	ledgerDir := filepath.Join(t.TempDir(), ".sula-bio")
	cfg, err := svc.InitializeV3(context.Background(), ledgerDir, ConfigV3{
		EntityKind: "project",
		AttachedTo: Attachment{Type: "proxy"},
		Policy:     DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Explicit supersession slot: db.engine Postgres 15 -> Postgres 16
	svc.Clock = func() time.Time { return now.Add(-2 * time.Hour) }
	r1, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "architecture", SourceType: "told:human",
		SubjectKey: "db.engine", Title: "Primary db engine uses Postgres 15", Body: "Postgres 15",
		IdempotencyKey: "exp-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.Clock = func() time.Time { return now.Add(-1 * time.Hour) }
	if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "correction", Topic: "architecture", SourceType: "told:human",
		SubjectKey: "db.engine", Supersedes: r1.ID, Title: "Primary db engine uses Postgres 16", Body: "Upgraded to Postgres 16",
		IdempotencyKey: "exp-2",
	}); err != nil {
		t.Fatal(err)
	}

	// Inferred shadow-fold slot (same subject_key WITHOUT supersedes, different timestamps) -> L1 Contested + L2 [⊃~1]
	svc.Clock = func() time.Time { return now.Add(-2 * time.Hour) }
	if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "architecture", SourceType: "told:agent",
		SubjectKey: "cache.backend", Title: "Cache backend uses Redis 6", Body: "Redis 6",
		IdempotencyKey: "inf-1",
	}); err != nil {
		t.Fatal(err)
	}
	svc.Clock = func() time.Time { return now.Add(-30 * time.Minute) }
	if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "architecture", SourceType: "told:agent",
		SubjectKey: "cache.backend", Title: "Cache backend uses Valkey 8", Body: "Valkey 8",
		IdempotencyKey: "inf-2",
	}); err != nil {
		t.Fatal(err)
	}

	// Explicit conflict (ConflictsWith) -> top-level ⚠ Contested in Portrait v2
	svc.Clock = func() time.Time { return now.Add(-20 * time.Minute) }
	c1, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "decision", Topic: "architecture", SourceType: "told:agent",
		SubjectKey: "queue.mode", Title: "Queue mode is pull", Body: "Use pull consumers.",
		IdempotencyKey: "conf-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "decision", Topic: "architecture", SourceType: "told:agent",
		SubjectKey: "queue.mode", ConflictsWith: []string{c1.ID}, Title: "Queue mode is push", Body: "Use push webhooks.",
		IdempotencyKey: "conf-2",
	}); err != nil {
		t.Fatal(err)
	}

	svc.Clock = func() time.Time { return now }
	entries, err := LoadEntriesCataloged(h, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	am := ApplyAmendmentsForConfig(cfg, entries)
	si := BuildSlotIndexWithGovernance(entries, am, nil, false)

	expIdx, ok := si.ByKey["db.engine"]
	if !ok {
		t.Fatalf("expected explicit slot for db.engine, got keys=%v", si.ByKey)
	}
	expSlot := si.Slots[expIdx]
	if expSlot.InferredFold || len(expSlot.Chain) != 1 {
		t.Fatalf("expected explicit fold slot for db.engine (InferredFold=false, Chain=1), got %+v", expSlot)
	}
	if card := FormatSlotAnswerCard(expSlot, ""); !strings.Contains(card, "⊃ folded 1:") {
		t.Fatalf("expected explicit slot card '⊃ folded 1:', got %q", card)
	}

	infIdx, ok := si.ByKey["cache.engine"]
	if !ok {
		t.Fatalf("expected inferred slot for cache.engine, got keys=%v", si.ByKey)
	}
	infSlot := si.Slots[infIdx]
	if !infSlot.InferredFold || len(infSlot.Chain) != 1 {
		t.Fatalf("expected inferred fold slot for cache.backend (InferredFold=true, Chain=1), got %+v", infSlot)
	}
	if card := FormatSlotAnswerCard(infSlot, ""); !strings.Contains(card, "⊃~ inferred 1:") {
		t.Fatalf("expected inferred slot card '⊃~ inferred 1:', got %q", card)
	}

	pv := AssemblePortraitV2(cfg, entries, LawLedger{}, nil, OreState{}, nil, "", "", redact.Policy{}, now, DefaultPortraitTokenBudget)
	plain := pv.RenderPlain()
	if !strings.Contains(plain, "⚠ Contested") {
		t.Fatalf("expected top-level ⚠ Contested section in Portrait v2:\n%s", plain)
	}
	if !strings.Contains(plain, "[⊃1]") {
		t.Fatalf("expected explicit fold marker [⊃1] in Portrait v2:\n%s", plain)
	}
	if !strings.Contains(plain, "[⊃~1]") {
		t.Fatalf("expected inferred fold marker [⊃~1] in Portrait v2:\n%s", plain)
	}

	// Associate MUST surface [contested] badge on contested entries.
	assocRes, err := svc.Associate(context.Background(), h, cfg, AssociateOptions{Cues: []string{"queue.mode", "Valkey", "cache.backend"}, Limit: 10}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(assocRes.Text, "[contested]") {
		t.Fatalf("expected [contested] badge in Associate output:\n%s", assocRes.Text)
	}
}

func TestV112WANDCoordinationUpperBoundAndRecall(t *testing.T) {
	makeDoc := func(i int, text string) TurnIndexInputDoc {
		toks := map[string]int{}
		for _, w := range strings.Fields(text) {
			toks[w]++
		}
		return TurnIndexInputDoc{
			FileID:     0,
			TurnSeq:    uint32((i % 10) + 1),
			ByteOffset: uint64(i * 128),
			ByteLen:    100,
			TSUnix:     1765000000 + int64(i),
			BodyTokens: toks,
		}
	}
	var docs []TurnIndexInputDoc
	for i := 0; i < 300; i++ {
		text := fmt.Sprintf("filler document number %d discussing routine networking and storage maintenance", i)
		if i < 25 {
			text = "alpha alpha alpha"
		} else if i == 280 {
			text = "alpha beta gamma plus extra neutral context words making doc length moderate for bm25 scoring across multiple terms in this paragraph"
		}
		docs = append(docs, makeDoc(i, text))
	}
	files := []TurnFileRec{{RelPath: "2026-12/s.jsonl", SessionID: "s-001", Month: "2026-12"}}
	rawIdx, err := BuildTurnIndexBytes(TurnIndexMeta{EntityID: "e26v112wandtest0000000000000000000", SessionsDigest: "fp-wand"}, files, docs)
	if err != nil {
		t.Fatal(err)
	}
	r, err := OpenTurnIndexReaderAt(bytes.NewReader(rawIdx), int64(len(rawIdx)))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	hits, _, err := r.QueryTopK([]string{"alpha", "beta", "gamma"}, 10, TurnDocFilter{})
	if err != nil {
		t.Fatal(err)
	}
	found280 := false
	for _, h := range hits {
		if h.DocID == 280 {
			found280 = true
			break
		}
	}
	if !found280 {
		t.Fatalf("WAND coordination upper-bound pruned 3-term co-occurring doc 280! top hits=%+v", hits)
	}

	// Measure Recall@10 of Bounded-Budget WAND vs exact exhaustive BM25 over a 500-doc corpus.
	var evalDocs []TurnIndexInputDoc
	var evalTexts []string
	vocab := []string{"ledger", "crypto", "wand", "block", "index", "session", "commit", "purge", "salt", "merkle"}
	for i := 0; i < 500; i++ {
		var words []string
		words = append(words, vocab[i%len(vocab)])
		if i%3 == 0 {
			words = append(words, vocab[(i*7+1)%len(vocab)])
		}
		if i%5 == 0 {
			words = append(words, vocab[(i*13+2)%len(vocab)])
		}
		if i%17 == 0 {
			words = append(words, "ledger", "crypto", "merkle")
		}
		txt := strings.Join(words, " ")
		evalTexts = append(evalTexts, txt)
		evalDocs = append(evalDocs, makeDoc(i, txt))
	}
	rawEval, err := BuildTurnIndexBytes(TurnIndexMeta{EntityID: "e26v112wandtest0000000000000000000", SessionsDigest: "fp-eval"}, files, evalDocs)
	if err != nil {
		t.Fatal(err)
	}
	er, err := OpenTurnIndexReaderAt(bytes.NewReader(rawEval), int64(len(rawEval)))
	if err != nil {
		t.Fatal(err)
	}
	defer er.Close()

	qTerms := []string{"ledger", "crypto", "merkle"}
	totalDocs := float64(er.Header.NumDocs)
	totalToks := 0
	for _, txt := range evalTexts {
		totalToks += len(strings.Fields(txt))
	}
	avgDL := float64(totalToks) / max(1.0, totalDocs)
	df := map[string]int{}
	for _, txt := range evalTexts {
		seen := map[string]bool{}
		for _, w := range strings.Fields(txt) {
			if !seen[w] {
				seen[w] = true
				df[w]++
			}
		}
	}
	type scoredDoc struct {
		id    uint32
		score float64
	}
	var exact []scoredDoc
	for i, txt := range evalTexts {
		tf := map[string]int{}
		toks := strings.Fields(txt)
		for _, w := range toks {
			tf[w]++
		}
		sum := 0.0
		matched := 0
		for _, qt := range qTerms {
			c := tf[qt]
			if c == 0 {
				continue
			}
			matched++
			idf := math.Log(1.0 + (totalDocs-float64(df[qt])+0.5)/(float64(df[qt])+0.5))
			denom := float64(c) + 1.2*(1.0-0.75+0.75*(float64(len(toks))/max(1.0, avgDL)))
			sum += idf * (float64(c) * 2.2) / denom
		}
		if matched > 0 {
			if matched > 1 {
				sum *= 1.0 + 0.35*float64(matched-1)
			}
			exact = append(exact, scoredDoc{id: uint32(i), score: sum})
		}
	}
	slices.SortFunc(exact, func(a, b scoredDoc) int {
		if a.score != b.score {
			if a.score > b.score {
				return -1
			}
			return 1
		}
		return int(a.id) - int(b.id)
	})
	top10Exact := map[uint32]bool{}
	cutoffScore := exact[9].score
	for _, e := range exact {
		if e.score >= cutoffScore-1e-6 {
			top10Exact[e.id] = true
		}
	}
	wandHits, _, err := er.QueryTopK(qTerms, 10, TurnDocFilter{})
	if err != nil {
		t.Fatal(err)
	}
	overlap := 0
	for _, h := range wandHits {
		if top10Exact[h.DocID] {
			overlap++
		}
	}
	recall10 := float64(overlap) / 10.0
	t.Logf("Bounded-Budget WAND Recall@10 vs exhaustive BM25 (500 docs, 3 terms): %.2f (%d/10)", recall10, overlap)
	if recall10 < 1.0 {
		t.Fatalf("expected Recall@10 == 1.00 on 500-doc 3-term query, got %.2f", recall10)
	}
}

func TestV112PreadLineCommitmentTamperDetected(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	svc := &Service{Clock: func() time.Time { return now }}
	ledgerDir := filepath.Join(t.TempDir(), ".sula-bio")
	cfg, err := svc.InitializeV3(context.Background(), ledgerDir, ConfigV3{
		EntityKind: "project",
		AttachedTo: Attachment{Type: "proxy"},
		Policy:     DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	if _, err := svc.SessionAppend(context.Background(), h, cfg.EntityID, SessionAppendInput{
		SessionID:      "tamper-sess",
		Role:           "user",
		Content:        "Deploy quantumflux pipeline to production cluster alpha",
		IdempotencyKey: "t-tamper-1",
	}); err != nil {
		t.Fatal(err)
	}
	sessFile := filepath.Join(h.PrivatePath(), "sessions", now.Format("2006-01"), "tamper-sess.jsonl")
	// Backdate session file mtime outside the fine/coarse racy-mtime window before
	// building session_meta.json so fast Linux runners never classify it as racy.
	pastMtime := time.Now().UTC().Add(-10 * time.Second)
	if err := os.Chtimes(sessFile, pastMtime, pastMtime); err != nil {
		t.Fatal(err)
	}
	if err := svc.CompactOrRefreshIndex(context.Background(), h, cfg); err != nil {
		t.Fatal(err)
	}

	// Sanity: clean search succeeds via turn_index.bin pread!
	hits, usedIdx, err := svc.searchSessionsViaTurnIndex(h, cfg, SessionSearchOptions{Query: "quantumflux", Limit: 5}, time.Time{}, time.Time{}, 5, 16384, redact.Policy{}, nil, true)
	if err != nil || !usedIdx || len(hits.Hits) == 0 {
		t.Fatalf("expected clean turn_index pread hit, usedIdx=%t hits=%d err=%v", usedIdx, len(hits.Hits), err)
	}

	// Same-size 1-byte tamper in raw session JSONL + restore exact mtime (bypassing mtime/size fingerprint).
	stBefore, err := os.Stat(sessFile)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(sessFile)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), "alpha", "brav0", 1)
	if len(tampered) != len(raw) || tampered == string(raw) {
		t.Fatalf("failed to craft same-size 1-byte tamper")
	}
	if err := os.WriteFile(sessFile, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(sessFile, stBefore.ModTime(), stBefore.ModTime()); err != nil {
		t.Fatal(err)
	}

	// Direct pread search MUST detect the c_i commitment mismatch and fail closed with E_SESSION_CORRUPT!
	_, _, sErr := svc.searchSessionsViaTurnIndex(h, cfg, SessionSearchOptions{Query: "quantumflux", Limit: 5}, time.Time{}, time.Time{}, 5, 16384, redact.Policy{}, nil, true)
	if sErr == nil || ErrorPayload(sErr).Code != ErrSessionCorrupt {
		t.Fatalf("expected E_SESSION_CORRUPT on same-size c_i tamper with restored mtime, got err=%v", sErr)
	}
}

func TestV112PurgeWipesUnknownDerivedCacheAndRejectsSymlink(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	svc := &Service{Clock: func() time.Time { return now }}
	ledgerDir := filepath.Join(t.TempDir(), ".sula-bio")
	cfg, err := svc.InitializeV3(context.Background(), ledgerDir, ConfigV3{
		EntityKind: "project",
		AttachedTo: Attachment{Type: "proxy"},
		Policy:     DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	rec, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "architecture", SourceType: "told:human",
		Title: "Temp secret note", Body: "Remove me on purge", IdempotencyKey: "purge-v112-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	unknownCache := filepath.Join(h.CachePath(), "future_v9.cache")
	if err := os.MkdirAll(h.CachePath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unknownCache, []byte("derived-v9-payload"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.Purge(context.Background(), h, cfg.EntityID, PurgeInput{
		EntryIDs:    []string{rec.ID},
		ReasonClass: "secret_leak",
	}); err != nil {
		t.Fatalf("purge failed: %v", err)
	}
	if _, err := os.Stat(unknownCache); !os.IsNotExist(err) {
		t.Fatalf("expected O(1) wipe of unknown cache file local/future_v9.cache, err=%v", err)
	}

	rec2, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "architecture", SourceType: "told:human",
		Title: "Second secret note", Body: "Symlink guard test", IdempotencyKey: "purge-v112-2",
	})
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.txt")
	_ = os.WriteFile(outside, []byte("keep"), 0o600)
	symPath := filepath.Join(h.CachePath(), "evil.cache")
	if err := os.Symlink(outside, symPath); err == nil {
		_, pErr := svc.Purge(context.Background(), h, cfg.EntityID, PurgeInput{
			EntryIDs:    []string{rec2.ID},
			ReasonClass: "secret_leak",
		})
		if pErr == nil || ErrorPayload(pErr).Code != ErrFSUnsafe {
			t.Fatalf("expected E_FS_UNSAFE when symlink planted in local/, got err=%v", pErr)
		}
		_ = os.Remove(symPath)
	}
}

func TestV112DomainNeutralLexiconAndWordBoundaries(t *testing.T) {
	if got := NormalizeSlotKey("db.client.timeout"); got != "db.client.timeout" {
		t.Fatalf("db.client.timeout mangled to %q", got)
	}
	if NormalizeSlotKey("rig.camera") == NormalizeSlotKey("rig.lens") {
		t.Fatalf("camera and lens must not be aliased in core lexicon")
	}
	for _, word := range []string{"environment", "nodejs", "servers", "hosting", "clustering", "boxes", "regional"} {
		tpl := ExtractDeclarativeTemplate("Using "+word+" for builds", "")
		if len(tpl.Qualifiers) > 0 {
			t.Fatalf("ordinary word %q falsely produced host qualifiers: %v", word, tpl.Qualifiers)
		}
	}
	for _, validHost := range []string{"server-1", "node_a", "host02", "env-prod"} {
		tpl := ExtractDeclarativeTemplate("Running on "+validHost+" with Go 1.24", "")
		if !slices.Contains(tpl.Qualifiers, validHost) {
			t.Fatalf("expected valid host qualifier %q, got %v", validHost, tpl.Qualifiers)
		}
	}
	tplDesc := ExtractDeclarativeTemplate("The cache is warm today", "")
	if tplDesc.HasAssign {
		t.Fatalf("ordinary description should have HasAssign=false, got %+v", tplDesc)
	}
	staleSlugs := SuggestShapesFromText("Chess match ended in a stalemate after 40 moves", 5)
	if slices.Contains(staleSlugs, "stale-context") || slices.Contains(staleSlugs, "staleness") {
		t.Fatalf("word 'stalemate' falsely triggered stale shape: %v", staleSlugs)
	}
	trustOverdraw := SuggestShapesFromText("反复违约导致团队信任透支", 5)
	if slices.Contains(trustOverdraw, "overcommitment") || slices.Contains(trustOverdraw, "burnout") || slices.Contains(trustOverdraw, "resource-overdraw") {
		t.Fatalf("'信任透支' falsely triggered overdraw/overcommitment shape: %v", trustOverdraw)
	}
}
