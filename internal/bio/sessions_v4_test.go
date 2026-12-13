package bio

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestSessionsConcurrentAppendIdempotencyAndRedaction(t *testing.T) {
	h, cfg, svc := freshLedger(t, "sess-conc")
	blockPath := filepath.Join(t.TempDir(), "private", "blocklist")
	if err := redact.AddBlockedToken(blockPath, "topsecretcodename"); err != nil {
		t.Fatal(err)
	}
	svc.BlocklistPath = blockPath
	ctx := context.Background()

	// Concurrent appends under -race must preserve monotonic turn_seq and unbroken hash chain.
	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
				SessionID:      "sess-race-01",
				Role:           "user",
				Content:        fmt.Sprintf("turn %d with secret token=sk-proj-1234567890abcdef1234567890abcdef and topsecretcodename", i),
				IdempotencyKey: fmt.Sprintf("race-key-%04d", i),
				Title:          "Concurrent session test",
				Topic:          "architecture",
				Channel:        "mcp",
			})
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent append failed: %v", err)
		}
	}

	ps, err := ReadSession(h.SessionsRoot(), cfg, "sess-race-01")
	if err != nil {
		t.Fatalf("ReadSession: %v", err)
	}
	if len(ps.Turns) != workers {
		t.Fatalf("expected %d turns, got %d", workers, len(ps.Turns))
	}
	rawFile, err := os.ReadFile(filepath.Join(h.PrivatePath(), ps.RelPath))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawFile), "1234567890abcdef") || strings.Contains(string(rawFile), "topsecretcodename") {
		t.Fatalf("raw secret leaked into session file: %s", string(rawFile))
	}

	// Verify strict 0700/0600 permissions on sessions/ dir, month dir, and file (POSIX mounts).
	if runtime.GOOS != "windows" {
		for _, p := range []struct {
			rel  string
			want os.FileMode
		}{
			{"sessions", 0o700},
			{filepath.Dir(ps.RelPath), 0o700},
			{ps.RelPath, 0o600},
		} {
			st, err := os.Stat(filepath.Join(h.PrivatePath(), p.rel))
			if err != nil {
				t.Fatal(err)
			}
			if st.Mode().Perm() != p.want {
				t.Fatalf("%s perm = %o, want %o", p.rel, st.Mode().Perm(), p.want)
			}
		}
	}

	// Idempotent replay with identical payload returns replayed=true without adding a turn.
	replay, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "sess-race-01",
		Role:           "user",
		Content:        "turn 0 with secret token=sk-proj-1234567890abcdef1234567890abcdef and topsecretcodename",
		IdempotencyKey: "race-key-0000",
		Title:          "Concurrent session test",
		Topic:          "architecture",
		Channel:        "mcp",
	})
	if err != nil || !replay.Replayed {
		t.Fatalf("expected idempotent replay, got %+v err=%v", replay, err)
	}
	ps2, err := ReadSession(h.SessionsRoot(), cfg, "sess-race-01")
	if err != nil || len(ps2.Turns) != workers {
		t.Fatalf("replay changed turn count: %d err=%v", len(ps2.Turns), err)
	}

	// Same key with different payload returns E_IDEMPOTENCY_CONFLICT.
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "sess-race-01",
		Role:           "user",
		Content:        "DIFFERENT PAYLOAD",
		IdempotencyKey: "race-key-0000",
		Title:          "Concurrent session test",
		Topic:          "architecture",
		Channel:        "mcp",
	}); ErrorPayload(err).Code != "E_IDEMPOTENCY_CONFLICT" {
		t.Fatalf("expected E_IDEMPOTENCY_CONFLICT, got %v", err)
	}

	// Secret in idempotency_key or session_id is rejected.
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "sess-race-01",
		Role:           "user",
		Content:        "ok",
		IdempotencyKey: "ghp_" + strings.Repeat("a", 36),
		Channel:        "mcp",
	}); err == nil {
		t.Fatal("secret in idempotency_key accepted")
	}

	// MCP channel requires idempotency_key.
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-race-01",
		Role:      "user",
		Content:   "missing key",
		Channel:   "mcp",
	}); err == nil {
		t.Fatal("MCP session append without idempotency_key accepted")
	}
}

func TestSessionHashChainTamperAndCorruptWriteFreeze(t *testing.T) {
	h, cfg, svc := freshLedger(t, "sess-tamper")
	ctx := context.Background()

	for i := 1; i <= 3; i++ {
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
			SessionID:      "sess-chain-01",
			Role:           "user",
			Content:        fmt.Sprintf("turn number %d", i),
			IdempotencyKey: fmt.Sprintf("chain-k-%d", i),
			Channel:        "mcp",
		}); err != nil {
			t.Fatal(err)
		}
	}
	ps, err := ReadSession(h.SessionsRoot(), cfg, "sess-chain-01")
	if err != nil || len(ps.Turns) != 3 {
		t.Fatalf("ReadSession: %+v %v", ps, err)
	}
	fullPath := filepath.Join(h.PrivatePath(), ps.RelPath)
	goodBytes, _ := os.ReadFile(fullPath)

	// 1. Corrupt torn tail -> RecoverableTail == true, subsequent writes frozen.
	torn := append(append([]byte{}, goodBytes...), []byte(`{"format":"sula-bio/session-turn@1","turn_seq":4`)...)
	if err := os.WriteFile(fullPath, torn, 0o600); err != nil {
		t.Fatal(err)
	}
	parsedTorn, err := ReadSession(h.SessionsRoot(), cfg, "sess-chain-01")
	if ErrorPayload(err).Code != "E_SESSION_CORRUPT" || !parsedTorn.RecoverableTail || len(parsedTorn.Turns) != 3 {
		t.Fatalf("expected recoverable torn tail with 3 valid turns, got turns=%d rec=%v err=%v", len(parsedTorn.Turns), parsedTorn.RecoverableTail, err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-chain-01", Role: "assistant", Content: "must freeze", IdempotencyKey: "chain-k-4", Channel: "mcp",
	}); ErrorPayload(err).Code != "E_SESSION_CORRUPT" {
		t.Fatalf("expected frozen write on corrupt session, got %v", err)
	}

	// 2. Tamper middle turn -> RecoverableTail == false.
	tampered := strings.Replace(string(goodBytes), "turn number 1", "turn number X", 1)
	if err := os.WriteFile(fullPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	parsedMid, err := ReadSession(h.SessionsRoot(), cfg, "sess-chain-01")
	if ErrorPayload(err).Code != "E_SESSION_CORRUPT" || parsedMid.RecoverableTail {
		t.Fatalf("expected unrecoverable middle tamper, got rec=%v err=%v", parsedMid.RecoverableTail, err)
	}
}

func TestBilingualPrecisionSearchRankingAndPerceivability(t *testing.T) {
	h, cfg, svc := freshLedger(t, "search-v4")
	ctx := context.Background()
	base := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	svc.Clock = func() time.Time { return base }

	// Seed entries with varying relevance signals (exact phrase, multi-term coverage, title vs body, active vs superseded).
	eLow, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "operations", Title: "常规网络巡检记录",
		Body: "今天只提到了出口节点，没有讨论其他策略。", SourceType: "told:agent", IdempotencyKey: "rank-low-01",
		EventTime: EventTime{Time: "2026-12-03T10:00:00Z", Precision: "second", Basis: "told"},
	})
	if err != nil {
		t.Fatal(err)
	}
	eBody, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "decision", Topic: "operations", Title: "运维备忘录",
		Body: "本文详细记录了 tailscale 出口 策略 的落地配置细节。", SourceType: "told:agent", IdempotencyKey: "rank-body-01",
		EventTime: EventTime{Time: "2026-12-03T10:01:00Z", Precision: "second", Basis: "told"},
	})
	if err != nil {
		t.Fatal(err)
	}
	eTitleOld, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "decision", Topic: "architecture", Title: "tailscale 出口 策略 初版",
		Body: "初版使用直连模式，确认 tailscale 出口 策略 生效。", SourceType: "told:human", IdempotencyKey: "rank-old-01",
		EventTime: EventTime{Time: "2026-12-03T10:02:00Z", Precision: "second", Basis: "told"},
	})
	if err != nil {
		t.Fatal(err)
	}
	eTitleActive, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "correction", Topic: "architecture", Title: "tailscale 出口 策略 终版",
		Body: "终版使用 tailscale 出口 策略 固定首尔中转。", SourceType: "told:human", Supersedes: eTitleOld.ID, IdempotencyKey: "rank-act-01",
		EventTime: EventTime{Time: "2026-12-03T10:03:00Z", Precision: "second", Basis: "told"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify ranking: active title+exact-phrase > superseded title > body-only > partial coverage.
	page, err := svc.RecallV3(h, cfg, RecallOptions{Query: "tailscale 出口 策略", IncludeSuperseded: true, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != 4 {
		t.Fatalf("expected 4 ranked entries, got %d", len(page.Entries))
	}
	gotOrder := []string{page.Entries[0].ID, page.Entries[1].ID, page.Entries[2].ID, page.Entries[3].ID}
	wantOrder := []string{eTitleActive.ID, eTitleOld.ID, eBody.ID, eLow.ID}
	for i := range wantOrder {
		if gotOrder[i] != wantOrder[i] {
			t.Fatalf("rank[%d] = %s (score=%.4f), want %s; full=%v", i, gotOrder[i], page.Entries[i].Score, wantOrder[i], gotOrder)
		}
	}

	// Describe before any sessions must have zero ## Sessions noise.
	entries, _ := EnumerateEntries(h.Root(), cfg)
	laws, _ := ReadLawsTolerant(h, cfg)
	descNoSess := DescribeWithSessions(cfg, entries, laws, "", "", 0, 3072, nil)
	if strings.Contains(descNoSess, "## Sessions") {
		t.Fatalf("describe without sessions should not contain ## Sessions: %s", descNoSess)
	}

	// Now append a multi-turn bilingual session.
	turns := []struct{ role, content string }{
		{"user", "我们今天来讨论一下 tailscale 出口 策略 和蓝牙配对问题。"},
		{"assistant", "好的，先看 tailscale 出口 策略：建议默认走首尔节点并固定 MTU 1280，避免分片丢包。"},
		{"user", "确认采用这个方案，顺便测试一下双向精准溯源功能。"},
	}
	for idx, tr := range turns {
		svc.Clock = func() time.Time { return base.Add(time.Duration(idx) * time.Minute) }
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
			SessionID:      "sess-net-20261203",
			Role:           tr.role,
			Content:        tr.content,
			IdempotencyKey: fmt.Sprintf("net-turn-%d", idx+1),
			Title:          "Tailscale 出口策略讨论",
			Topic:          "architecture",
			Channel:        "mcp",
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Default recall returns pure entries + session_hits_count & session_hints (perceivability).
	recallDef, err := svc.RecallV3(h, cfg, RecallOptions{Query: "MTU 1280", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(recallDef.Entries) != 0 || recallDef.SessionHitsCount == 0 || len(recallDef.SessionHints) == 0 || len(recallDef.SessionHits) != 0 {
		t.Fatalf("expected session_hints on default recall without mixing entries: %+v", recallDef)
	}
	if recallDef.SessionHints[0].Ref != "session:sess-net-20261203#turn:2" {
		t.Fatalf("unexpected hint ref: %+v", recallDef.SessionHints[0])
	}

	// Recall with IncludeSessions returns full session_hits with ±1 context window.
	recallInc, err := svc.RecallV3(h, cfg, RecallOptions{Query: "MTU 1280", IncludeSessions: true, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(recallInc.SessionHits) != 1 || len(recallInc.SessionHits[0].Context) != 3 {
		t.Fatalf("expected 1 session hit with 3 context turns (#1, #2, #3), got %+v", recallInc.SessionHits)
	}
	if !recallInc.SessionHits[0].Context[1].IsTarget || recallInc.SessionHits[0].Context[1].TurnSeq != 2 {
		t.Fatalf("expected target turn #2 in context: %+v", recallInc.SessionHits[0].Context)
	}

	// DescribeWithSessions renders ## Sessions within budget and keeps host red lines intact.
	p, _ := svc.PolicyFor(h)
	overview, _ := ListSessions(h.SessionsRoot(), cfg, entries, p, 3)
	descWithSess := DescribeWithSessions(cfg, entries, laws, "", "## Host @host (box)\n- Host red line\n", 0, 3072, &overview)
	if !strings.Contains(descWithSess, "## Sessions") || !strings.Contains(descWithSess, "sess-net-20261203") || !strings.Contains(descWithSess, "Host red line") {
		t.Fatalf("describe with sessions missing expected sections:\n%s", descWithSess)
	}
	if len(descWithSess) > 3072 {
		t.Fatalf("describe exceeded 3072 byte budget: %d", len(descWithSess))
	}
}

func TestBidirectionalTraceAndSmartSessionSuggestions(t *testing.T) {
	h, cfg, svc := freshLedger(t, "trace-v4")
	ctx := context.Background()
	t0 := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	svc.Clock = func() time.Time { return t0 }

	// 1. Append 3 turns to a session.
	for i, msg := range []string{
		"我们需要决定数据库连接池的最大连接数。",
		"经过压测，PostgreSQL 连接池上限设为 64 最稳妥，既不耗尽内存也能扛住峰值。",
		"好的，就按 64 落盘为正式架构决策。",
	} {
		svc.Clock = func() time.Time { return t0.Add(time.Duration(i) * time.Minute) }
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
			SessionID:      "sess-db-pool",
			Role:           []string{"user", "assistant", "user"}[i],
			Content:        msg,
			IdempotencyKey: fmt.Sprintf("db-turn-%d", i+1),
			Title:          "数据库连接池上限讨论",
			Topic:          "architecture",
			Channel:        "mcp",
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Invalid session evidence ref format or out-of-range turn must be rejected on Record.
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "decision", Topic: "architecture", Title: "bad ref", Body: "x",
		SourceType: "told:human", EvidenceRefs: []string{"session:../escape"}, IdempotencyKey: "trace-bad-1",
	}); ErrorPayload(err).Code != "E_PROVENANCE" {
		t.Fatalf("invalid session ref accepted: %v", err)
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "decision", Topic: "architecture", Title: "oor ref", Body: "x",
		SourceType: "told:human", EvidenceRefs: []string{"session:sess-db-pool#turn:99"}, IdempotencyKey: "trace-bad-2",
	}); ErrorPayload(err).Code != "E_PROVENANCE" {
		t.Fatalf("out-of-range session turn accepted: %v", err)
	}

	// 2. Record initial decision citing session:sess-db-pool#turn:2, then a correction superseding it, plus a standing law.
	e1, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "decision", Topic: "architecture", Title: "PostgreSQL 连接池上限设为 64",
		Body: "压测确认连接池上限为 64。", SourceType: "told:human",
		EvidenceRefs: []string{"session:sess-db-pool#turn:2"}, IdempotencyKey: "trace-e1-001",
		EventTime: EventTime{Time: "2026-12-03T12:05:00Z", Precision: "second", Basis: "told"},
	})
	if err != nil {
		t.Fatal(err)
	}
	e2, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "correction", Topic: "architecture", Title: "PostgreSQL 连接池上限微调为 80",
		Body: "扩容后上限调至 80。", SourceType: "told:human", Supersedes: e1.ID,
		EvidenceRefs: []string{"session:sess-db-pool#turn:2-3"}, IdempotencyKey: "trace-e2-001",
		EventTime: EventTime{Time: "2026-12-03T12:10:00Z", Precision: "second", Basis: "told"},
	})
	if err != nil {
		t.Fatal(err)
	}
	lawRec, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action: "add", ExpectHead: EmptyLawsHead, OpID: "trace-law-001", Scope: "core",
		Text: "Never raise PostgreSQL pool above tested memory budget", Why: "stability",
		SourceRefs: []string{"entry:" + e2.ID},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Direction A: Trace e2 by ID prefix -> predecessors (e1), related_laws (lawRec), session_evidence (turns 1..3 with context), NO suggested_sessions because explicit evidence exists.
	trA, err := svc.Trace(h, cfg, TraceOptions{Target: e2.ID[:16]})
	if err != nil {
		t.Fatalf("Trace Direction A: %v", err)
	}
	if trA.Direction != "entry" || trA.Entry == nil || trA.Entry.ID != e2.ID {
		t.Fatalf("unexpected Direction A target: %+v", trA)
	}
	if len(trA.Predecessors) != 1 || trA.Predecessors[0].ID != e1.ID {
		t.Fatalf("missing predecessor e1: %+v", trA.Predecessors)
	}
	if len(trA.RelatedLaws) != 1 || trA.RelatedLaws[0].ID != lawRec.ID {
		t.Fatalf("missing related law: %+v", trA.RelatedLaws)
	}
	if len(trA.SessionEvidence) != 1 || len(trA.SessionEvidence[0].Turns) != 3 {
		t.Fatalf("expected session evidence with 3 turns (turn 2-3 + ±1 context), got %+v", trA.SessionEvidence)
	}
	if len(trA.SuggestedSessions) != 0 {
		t.Fatalf("explicitly grounded entry should not emit suggested_sessions by default: %+v", trA.SuggestedSessions)
	}

	// Direction A on e1 also shows e2 as successor!
	trE1, err := svc.Trace(h, cfg, TraceOptions{Target: e1.ID})
	if err != nil || len(trE1.Successors) != 1 || trE1.Successors[0].ID != e2.ID {
		t.Fatalf("expected successor e2 for e1: %+v err=%v", trE1.Successors, err)
	}

	// Direction A on an UNLINKED historical entry -> automatically populates Top 2 SuggestedSessions!
	eUnlinked, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "architecture", Title: "历史记录：PostgreSQL 连接池压测",
		Body: "未填写 evidence_refs 的历史条目。", SourceType: "told:agent", IdempotencyKey: "trace-unlinked-1",
		EventTime: EventTime{Time: "2026-12-03T12:06:00Z", Precision: "second", Basis: "told"},
	})
	if err != nil {
		t.Fatal(err)
	}
	trSuggest, err := svc.Trace(h, cfg, TraceOptions{Target: eUnlinked.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(trSuggest.SessionEvidence) != 0 || len(trSuggest.SuggestedSessions) == 0 || len(trSuggest.SuggestedSessions) > 2 {
		t.Fatalf("expected 1..2 suggested_sessions for unlinked entry, got evidence=%d suggested=%+v", len(trSuggest.SessionEvidence), trSuggest.SuggestedSessions)
	}
	if trSuggest.SuggestedSessions[0].SessionID != "sess-db-pool" {
		t.Fatalf("expected top suggestion from sess-db-pool, got %+v", trSuggest.SuggestedSessions[0])
	}

	// Direction B: Reverse trace from session:sess-db-pool#turn:2 -> turns + derived entries (e1, e2) + affected law!
	trB, err := svc.Trace(h, cfg, TraceOptions{Target: "session:sess-db-pool#turn:2"})
	if err != nil {
		t.Fatalf("Trace Direction B: %v", err)
	}
	if trB.Direction != "session" || trB.Session == nil || trB.Session.SessionID != "sess-db-pool" {
		t.Fatalf("unexpected Direction B header: %+v", trB)
	}
	if len(trB.SessionTurns) != 3 || !trB.SessionTurns[1].IsTarget {
		t.Fatalf("expected 3 turns with #2 marked target, got %+v", trB.SessionTurns)
	}
	if len(trB.DerivedEntries) != 2 {
		t.Fatalf("expected 2 derived entries (e1 & e2), got %+v", trB.DerivedEntries)
	}
	if len(trB.RelatedLaws) != 1 || trB.RelatedLaws[0].ID != lawRec.ID {
		t.Fatalf("expected affected law propagated from derived entry, got %+v", trB.RelatedLaws)
	}
}

func TestConfigGitTrackSessionsBackwardCompat(t *testing.T) {
	// Standard 1.0 .gitignore always excludes private/, local/, locks/, views/, sessions/.
	h, cfg, _ := freshLedger(t, "cfg-compat")
	raw, err := os.ReadFile(filepath.Join(h.Path(), ".gitignore"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "sessions/\n") || !strings.Contains(string(raw), "private/\n") {
		t.Fatalf("default .gitignore must exclude sessions/ and private/: %q", string(raw))
	}
	_ = cfg
	_ = store.ModePersonal
}

func TestSessionAppendBatchHarvestTitleBackfillReplay(t *testing.T) {
	h, cfg, svc := freshLedger(t, "harvest-title-replay")
	ctx := context.Background()

	base := SessionAppendInput{
		SessionID:      "agy-title-replay-1",
		Role:           "user",
		Content:        "Initial prompt before async title generation",
		IdempotencyKey: "harvest:agy:title-replay-1:step-0",
		Timestamp:      "2026-12-06T12:00:00Z",
		Actor:          "user",
		Agent:          "agy",
		Harness:        "agy",
		Channel:        "harvest",
	}
	if _, ok, err := svc.SessionAppendBatch(ctx, h, cfg.EntityID, []SessionAppendInput{base}, false); err != nil || !ok {
		t.Fatalf("initial append: ok=%v err=%v", ok, err)
	}

	// Harvest channel replay with newly populated Title (empty -> non-empty) must succeed cleanly!
	withTitle := base
	withTitle.Title = "Generated Conversation Title"
	receipts, ok, err := svc.SessionAppendBatch(ctx, h, cfg.EntityID, []SessionAppendInput{withTitle}, false)
	if err != nil || !ok || len(receipts) != 1 || !receipts[0].Replayed {
		t.Fatalf("harvest empty->non-empty title replay failed: ok=%v receipts=%+v err=%v", ok, receipts, err)
	}

	// Non-harvest (cli) channel must still enforce strict Title equality!
	cliWithTitle := withTitle
	cliWithTitle.Channel = "cli"
	if _, _, err := svc.SessionAppendBatch(ctx, h, cfg.EntityID, []SessionAppendInput{cliWithTitle}, false); err == nil {
		t.Fatal("expected cli channel replay with different title to return E_IDEMPOTENCY_CONFLICT")
	}

	// Harvest channel replay with mutated Content must still fail with E_IDEMPOTENCY_CONFLICT!
	mutated := withTitle
	mutated.Content = "Mutated content must conflict"
	if _, _, err := svc.SessionAppendBatch(ctx, h, cfg.EntityID, []SessionAppendInput{mutated}, false); err == nil {
		t.Fatal("expected harvest replay with mutated content to return E_IDEMPOTENCY_CONFLICT")
	}
}
