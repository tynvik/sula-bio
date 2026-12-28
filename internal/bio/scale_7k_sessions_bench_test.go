package bio

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"testing"
	"time"
)

// TestScale7000SessionsDescribeAndAssociate builds an isolated 7,000-session,
// 70,000-turn synthetic ledger (with realistic low-trust assistant/tool/paste
// noise turns, bilingual English+CJK high-value owner turns, 500 curated entries,
// and uncommitted live delta turns appended after index build) and benchmarks:
//  1. describe (BuildPortraitV2 cold cache & warm cache)
//  2. associate precise phrase query ("sula-bio backup")
//  3. associate broad CJK queries (["进度", "发布"] and ["进度 发布"])
//
// Gated by SULA_BIO_SCALE_BENCH=1 so routine `go test ./...` remains fast.
func TestScale7000SessionsDescribeAndAssociate(t *testing.T) {
	if os.Getenv("SULA_BIO_SCALE_BENCH") != "1" {
		t.Skip("set SULA_BIO_SCALE_BENCH=1 to run 7,000-session / 70,000-turn scale benchmark")
	}

	svc, h, cfg := setupWorldTestLedger(t)
	ctx := context.Background()
	ledgerDir := h.Path()
	baseTime := time.Date(2026, 10, 1, 8, 0, 0, 0, time.UTC)

	// 1. Seed 4 standing laws.
	head := EmptyLawsHead
	for i, txt := range []string{
		"All writable filesystems use Hybrid Lock v2 and atomic publication.",
		"Product name is always Sula Bio and CLI command is sula-bio.",
		"go.mod must remain pure Go standard library with zero third-party dependencies.",
		"Off-site backup verification requires deterministic SHA-256 manifest checks.",
	} {
		if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
			Action:     "add",
			ExpectHead: head,
			OpID:       fmt.Sprintf("scale7k-law-%d", i+1),
			Scope:      "core",
			Text:       txt,
			Why:        "baseline standing law",
		}); err != nil {
			t.Fatal(err)
		}
		lws, err := ReadLawsTolerant(h, cfg)
		if err != nil {
			t.Fatal(err)
		}
		head = lws.Head
	}

	policy, err := svc.PolicyFor(h)
	if err != nil {
		t.Fatal(err)
	}
	policyID := policy.ID()

	// 2. Seed 500 curated entries (including targeted entries for backup and release progress).
	topics := []string{"architecture", "operations", "release", "security", "storage", "indexing", "runtime", "backup"}
	for i := 0; i < 496; i++ {
		ts := baseTime.Add(time.Duration(i) * time.Minute).Format(time.RFC3339Nano)
		e := EntryV4{
			EntityID:    cfg.EntityID,
			KeyNS:       "client",
			Kind:        "fact",
			TemporalLaw: "state",
			Topic:       topics[i%len(topics)],
			Title:       fmt.Sprintf("Subsystem %s operational record #%04d", topics[i%len(topics)], i),
			EventTime:   EventTime{Time: ts, Precision: "exact", Basis: "told"},
			RecordedAt:  ts,
			SourceType:  "told:agent",
			Provenance:  "told:agent",
			Confidence:  "reported",
			Actor:       "bench",
			Body:        fmt.Sprintf("Verified shard_%02d latency and storage compaction check #%04d.", i%64, i),
		}
		writeFastFixtureEntry(t, ledgerDir, e, fmt.Sprintf("scale7k-e-%04d", i))
	}
	backupEntry, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "backup",
		Title:          "sula-bio backup bundle verification policy",
		Body:           "Run `sula-bio backup` bundle export weekly and verify archive checksums before off-site rotation.",
		SourceType:     "told:human",
		IdempotencyKey: "scale7k-target-backup-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	releaseEntry, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "release",
		Title:          "v1.4 进度与发布门禁清单",
		Body:           "确认 v1.4 索引性能达标后再进入正式发布流程，当前进度已完成安全审计与回放门禁。",
		SourceType:     "told:human",
		IdempotencyKey: "scale7k-target-release-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
			Kind:           "fact",
			Topic:          "release",
			Title:          fmt.Sprintf("里程碑 #%d 进度同步与发布排期", i+1),
			Body:           fmt.Sprintf("阶段 %d 进度正常，预计按计划推进下一轮发布回归测试。", i+1),
			SourceType:     "told:agent",
			IdempotencyKey: fmt.Sprintf("scale7k-target-rel-aux-%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 3. Seed 7,000 indexed sessions × 10 turns = 70,000 turns.
	// Realistic noise distribution matching 7k-session production coding ledgers:
	//  - ~900 sessions mention "sula-bio" and "backup" ONLY in low-trust assistant/tool/paste turns;
	//  - ~1,600 sessions mention "进度" and "发布" ONLY in low-trust assistant/agent-mail/paste turns;
	//  - 3 sessions have genuine SpanOwner turns discussing "sula-bio backup";
	//  - 12 sessions have genuine SpanOwner turns discussing "进度" and "发布".
	const numSessions = 7000
	const turnsPerSession = 10
	tGen := time.Now()
	longPad := strings.Repeat(" verify module_state check_latency cache_guard worker_slot_07", 14)

	for sIdx := 0; sIdx < numSessions; sIdx++ {
		month := "2026-10"
		switch {
		case sIdx >= 4600:
			month = "2026-12"
		case sIdx >= 2300:
			month = "2026-11"
		}
		sid := fmt.Sprintf("agy-scale7k-%05d", sIdx)
		sessTopic := topics[sIdx%len(topics)]
		turns := make([]SessionTurn, turnsPerSession)

		hasLowTrustBackupNoise := sIdx%8 == 1   // ~875 sessions
		hasLowTrustProgressNoise := sIdx%4 == 2 // ~1,750 sessions
		isOwnerBackupNeedle := sIdx == 1200 || sIdx == 3800 || sIdx == 6400
		isOwnerProgressNeedle := sIdx >= 6800 && sIdx < 6812

		for tIdx := 0; tIdx < turnsPerSession; tIdx++ {
			ts := baseTime.Add(time.Duration(sIdx*12+tIdx) * time.Minute).Format(time.RFC3339Nano)
			role := "assistant"
			if tIdx%2 == 0 {
				role = "user"
			}
			title := ""
			if tIdx == 0 {
				title = fmt.Sprintf("Workspace %s task %05d", sessTopic, sIdx)
			}
			var content string
			switch {
			case isOwnerBackupNeedle && tIdx == 0:
				content = fmt.Sprintf("请检查 sula-bio backup 离线归档快照的校验逻辑（批次 #%d），确保恢复演练零损坏。", sIdx)
			case isOwnerProgressNeedle && tIdx == 0:
				content = fmt.Sprintf("同步一下本周 v1.4 核心模块进度，评估周末发布窗口与回归测试安排（编号 %d）。", sIdx)
			case tIdx == 0 || tIdx == 4:
				// Genuine human owner prompt without needle terms.
				content = fmt.Sprintf("Check handler_%03d edge cases for %s batch %d and run unit verification.", sIdx%200, sessTopic, tIdx)
			case tIdx == 2:
				// User turn containing harness <SYSTEM_MESSAGE> / tool output (SpanPaste).
				noise := "background runner completed step cleanly"
				if hasLowTrustBackupNoise {
					noise = "sula-bio backup preflight log dir=/var/tmp/archive_check status=skipped"
				} else if hasLowTrustProgressNoise {
					noise = "自动化构建进度 85%：候选包待发布队列检查完成"
				}
				content = "<SYSTEM_MESSAGE>\n" + noise + longPad + "\n</SYSTEM_MESSAGE>"
			case tIdx == 6 || tIdx == 8:
				// User turn containing pasted log / agent mail header (SpanPaste).
				mailBody := "Routine CI worker health report all shards green."
				if hasLowTrustProgressNoise && tIdx == 6 {
					mailBody = "阶段进度播报：子任务构建完成，等待总控确认发布标签。"
				}
				content = "──── From: RUN:WORKER_01 (status) ────\nSubject: Status\n" + mailBody + longPad + "\n────────────────────────────────────────"
			case tIdx == 1 && hasLowTrustBackupNoise:
				// Assistant reply mentioning sula-bio and backup (SpanAssistant -> low-trust!).
				content = fmt.Sprintf("Completed routine inspection #%05d; `sula-bio` CLI left untouched and no `backup` snapshot rotation was needed.%s", sIdx, longPad)
			case tIdx == 3 && hasLowTrustProgressNoise:
				// Assistant reply mentioning 进度 and 发布 (SpanAssistant -> low-trust!).
				content = fmt.Sprintf("当前子模块 #%05d 代码改动已就绪，整体进度符合预期，暂不触发发布脚本。%s", sIdx, longPad)
			default:
				content = fmt.Sprintf("Assistant analysis turn %d for session %05d on %s shard_%02d.%s", tIdx, sIdx, sessTopic, sIdx%64, longPad)
			}
			turns[tIdx] = SessionTurn{
				Timestamp:  ts,
				RecordedAt: ts,
				Role:       role,
				Actor:      "bench",
				Title:      title,
				Topic:      sessTopic,
				Content:    content,
			}
		}
		writeFastFixtureSession(t, h.PrivatePath(), cfg.EntityID, policyID, month, sid, turns)
	}
	genDur := time.Since(tGen)

	// Backdate historical session & entry files past the 3s racy-mtime window, then build indexes.
	past := time.Now().Add(-30 * time.Second)
	_ = filepath.Walk(ledgerDir, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, past, past)
		}
		return nil
	})
	if h.PrivatePath() != ledgerDir {
		_ = filepath.Walk(h.PrivatePath(), func(p string, info os.FileInfo, err error) error {
			if err == nil {
				_ = os.Chtimes(p, past, past)
			}
			return nil
		})
	}

	tIdx := time.Now()
	if _, err := svc.RebuildWorldIndex(h, cfg); err != nil {
		t.Fatalf("RebuildWorldIndex: %v", err)
	}
	if _, err := svc.EnsureTurnIndexFresh(ctx, h, cfg); err != nil {
		t.Fatalf("EnsureTurnIndexFresh: %v", err)
	}
	idxDur := time.Since(tIdx)

	runAssocBenchPhase := func(phaseLabel string) {
		type assocCase struct {
			name              string
			cues              []string
			excludeLowTrust   bool
			wantEntryID       string
			wantSessionSubstr string
		}
		cases := []assocCase{
			{
				name:              "precise_mcp_exclude_low_trust",
				cues:              []string{"sula-bio backup"},
				excludeLowTrust:   true,
				wantEntryID:       backupEntry.ID,
				wantSessionSubstr: "agy-live-delta-01",
			},
			{
				name:              "precise_cli_include_low_trust",
				cues:              []string{"sula-bio backup"},
				excludeLowTrust:   false,
				wantEntryID:       backupEntry.ID,
				wantSessionSubstr: "agy-live-delta-01",
			},
			{
				name:              "broad_cjk_2cues_mcp_exclude_low_trust",
				cues:              []string{"进度", "发布"},
				excludeLowTrust:   true,
				wantEntryID:       releaseEntry.ID,
				wantSessionSubstr: "agy-scale7k-068",
			},
			{
				name:              "broad_cjk_1cue_mcp_exclude_low_trust",
				cues:              []string{"进度 发布"},
				excludeLowTrust:   true,
				wantEntryID:       releaseEntry.ID,
				wantSessionSubstr: "agy-scale7k-068",
			},
			{
				name:              "broad_cjk_2cues_cli_include_low_trust",
				cues:              []string{"进度", "发布"},
				excludeLowTrust:   false,
				wantEntryID:       releaseEntry.ID,
				wantSessionSubstr: "agy-scale7k-068",
			},
		}
		for _, tc := range cases {
			ResetRuntimeCaches()
			var coldEvents []string
			tCold := time.Now()
			resCold, err := svc.Associate(ctx, h, cfg, AssociateOptions{
				Cues:            tc.cues,
				Limit:           DefaultAssocLimit,
				BudgetTokens:    DefaultMCPAssocBudgetTokens,
				ExcludeLowTrust: tc.excludeLowTrust,
				IncludeLowTrust: !tc.excludeLowTrust,
				testLoopEvents:  &coldEvents,
			}, true)
			coldDur := time.Since(tCold)
			if err != nil {
				t.Fatalf("[%s] %s cold Associate error: %v", phaseLabel, tc.name, err)
			}

			var warmEvents []string
			tWarm := time.Now()
			resWarm, err := svc.Associate(ctx, h, cfg, AssociateOptions{
				Cues:            tc.cues,
				Limit:           DefaultAssocLimit,
				BudgetTokens:    DefaultMCPAssocBudgetTokens,
				ExcludeLowTrust: tc.excludeLowTrust,
				IncludeLowTrust: !tc.excludeLowTrust,
				testLoopEvents:  &warmEvents,
			}, true)
			warmDur := time.Since(tWarm)
			if err != nil {
				t.Fatalf("[%s] %s warm Associate error: %v", phaseLabel, tc.name, err)
			}

			planScores, planDenies, lexScores := 0, 0, 0
			for _, ev := range coldEvents {
				switch {
				case strings.HasPrefix(ev, "plan:score:"):
					planScores++
				case strings.HasPrefix(ev, "plan:deny:"):
					planDenies++
				case strings.HasPrefix(ev, "lex:score:"):
					lexScores++
				}
			}

			foundTarget := false
			for _, it := range resCold.Items {
				if (it.Kind == "entry" && it.ID == tc.wantEntryID) ||
					(tc.wantSessionSubstr != "" && strings.Contains(it.Ref, tc.wantSessionSubstr)) {
					foundTarget = true
				}
			}
			if resCold.Quiet || !foundTarget || resWarm.Quiet {
				t.Fatalf("[%s] %s missed target entry %s: quiet=%v items=%d\n%s",
					phaseLabel, tc.name, tc.wantEntryID, resCold.Quiet, len(resCold.Items), resCold.Text)
			}

			t.Logf("[%s] ASSOCIATE %-38s cues=%v: cold=%v | warm=%v | items=%d | activated=%d | not_searched=%d | loop(plan_score=%d plan_deny=%d lex_score=%d)",
				phaseLabel, tc.name, tc.cues, coldDur, warmDur, len(resCold.Items),
				resCold.Conservation.Activated, resCold.NotSearchedSessions, planScores, planDenies, lexScores)
		}
	}

	var stopProf func()
	if profPath := strings.TrimSpace(os.Getenv("SULA_BIO_ASSOC_CPUPROF")); profPath != "" {
		pf, pErr := os.Create(profPath)
		if pErr != nil {
			t.Fatal(pErr)
		}
		if err := pprof.StartCPUProfile(pf); err != nil {
			_ = pf.Close()
			t.Fatal(err)
		}
		stopProf = func() {
			pprof.StopCPUProfile()
			_ = pf.Close()
		}
		defer func() {
			if stopProf != nil {
				stopProf()
			}
		}()
	}

	// Phase A: Steady-state fresh indexes (7,000 sessions / 70,000 turns, 0 uncommitted delta).
	runAssocBenchPhase("fresh-7k")

	// 4. Append 3 uncommitted live delta sessions (12 new turns) AFTER index build
	// so every describe/associate query exercises the live delta overlay path!
	liveBase := baseTime.Add(90 * 24 * time.Hour)
	liveSessions := []struct {
		sid   string
		turns []struct{ role, content string }
	}{
		{
			sid: "agy-live-delta-01",
			turns: []struct{ role, content string }{
				{"user", "刚补充了一轮 sula-bio backup 增量归档实测，把这个进度也纳入本次发布说明。"},
				{"assistant", "已记录 sula-bio backup 增量归档实测结论，准备更新发布检查单。"},
				{"user", "<SYSTEM_MESSAGE>\nBackground check finished.\n</SYSTEM_MESSAGE>\n继续核对剩余门禁。"},
				{"assistant", "正在核对剩余门禁测试。"},
			},
		},
		{
			sid: "agy-live-delta-02",
			turns: []struct{ role, content string }{
				{"user", "排查一下 worker 锁超时日志。"},
				{"assistant", "已定位 flock 非阻塞退避分支。"},
				{"user", "确认退出码为 0。"},
				{"assistant", "测试已覆盖退出码校验。"},
			},
		},
		{
			sid: "agy-live-delta-03",
			turns: []struct{ role, content string }{
				{"user", "检查跨租户隔离测试。"},
				{"assistant", "HydrateConfigChecked 已开启 fail-closed 校验。"},
				{"user", "跑一遍 race 测试。"},
				{"assistant", "race 测试全部通过。"},
			},
		},
	}
	for si, ls := range liveSessions {
		for ti, tr := range ls.turns {
			if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
				SessionID:      ls.sid,
				Role:           tr.role,
				Client:         "agy",
				Content:        tr.content,
				Provenance:     "told:agent",
				Timestamp:      liveBase.Add(time.Duration(si*10+ti) * time.Minute).Format(time.RFC3339),
				IdempotencyKey: fmt.Sprintf("scale7k-live-%d-%d", si, ti),
			}); err != nil {
				t.Fatalf("SessionAppend live delta: %v", err)
			}
		}
	}

	// Age the live delta files 5s ago (still 25s newer than index build so they remain
	// uncommitted delta turns, while outside the 3s filesystem racy-mtime window).
	deltaTime := time.Now().Add(-5 * time.Second)
	for _, ls := range liveSessions {
		_ = filepath.Walk(filepath.Join(h.PrivatePath(), "sessions"), func(p string, info os.FileInfo, err error) error {
			if err == nil && strings.Contains(filepath.Base(p), ls.sid) {
				_ = os.Chtimes(p, deltaTime, deltaTime)
			}
			return nil
		})
	}

	t.Logf("SETUP 7,003 sessions / 70,012 turns (incl. 3 uncommitted delta sessions) + 500 entries: gen=%v index_build=%v",
		genDur, idxDur)

	// --- Benchmark 1: describe (cold runtime + cold portrait.cache vs warm portrait.cache) ---
	InvalidatePortraitCache(h)
	ResetRuntimeCaches()
	tDescCold := time.Now()
	pvCold, err := svc.BuildPortraitV2(h, cfg, "", "", DefaultPortraitTokenBudget, true)
	descColdDur := time.Since(tDescCold)
	if err != nil || pvCold.Header == "" {
		t.Fatalf("cold BuildPortraitV2 failed: err=%v", err)
	}

	tDescWarm := time.Now()
	pvWarm, err := svc.BuildPortraitV2(h, cfg, "", "", DefaultPortraitTokenBudget, true)
	descWarmDur := time.Since(tDescWarm)
	if err != nil || pvWarm.Header == "" {
		t.Fatalf("warm BuildPortraitV2 failed: err=%v", err)
	}
	t.Logf("DESCRIBE 7k/70k: cold=%v (cache_hit=%v) | warm=%v (cache_hit=%v)",
		descColdDur, pvCold.CacheHit, descWarmDur, pvWarm.CacheHit)

	// --- Benchmark 2: associate queries WITH uncommitted live delta ---
	runAssocBenchPhase("delta-7k+3")
	if stopProf != nil {
		stopProf()
		stopProf = nil
	}
}
