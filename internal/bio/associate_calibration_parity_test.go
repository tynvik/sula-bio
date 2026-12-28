package bio

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

// TestAssociateLexicographicAntiStarvation2025VsAgyZ verifies that 140+ early
// lexicographically smaller '2025-*' matching sessions (including bilingual
// sessions touching multiple expanded concept synonyms) NEVER starve recent
// high-score 'agy-*' and 'z-*' sessions across CLI (IncludeLowTrust) and MCP
// (ExcludeLowTrust) Associate queries.
func TestAssociateLexicographicAntiStarvation2025VsAgyZ(t *testing.T) {
	base := t.TempDir()
	projDir := filepath.Join(base, "proj")
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc := &Service{
		BlocklistPath: filepath.Join(base, "blocklist.txt"),
		Clock:         func() time.Time { return now },
	}
	ctx := context.Background()
	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, Config{
		DisplayName: "anti-starvation-test",
		EntityKind:  "project",
		AttachedTo:  Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	pol, err := svc.PolicyFor(h)
	if err != nil {
		t.Fatal(err)
	}
	policyID := pol.ID()

	earlyBase := time.Date(2025, 3, 1, 9, 0, 0, 0, time.UTC)
	longFiller := strings.Repeat(" routine_module_check telemetry_ok build_green_status", 18)

	// 1. Seed 140 early '2025-*' matching sessions (ASCII '2' < 'a' < 'z').
	// Even though they casually mention multiple synonyms ("进度", "进展", "progress", "发布",
	// and "sula-bio backup") inside diluted turns, they are older and lower-signal than
	// the recent focused 'agy-*' and 'z-*' sessions below.
	for i := 0; i < 140; i++ {
		sid := fmt.Sprintf("2025-03-%04d", i)
		ts0 := earlyBase.Add(time.Duration(i*30) * time.Minute).Format(time.RFC3339Nano)
		ts1 := earlyBase.Add(time.Duration(i*30+2) * time.Minute).Format(time.RFC3339Nano)
		turns := []SessionTurn{
			{
				Timestamp:  ts0,
				RecordedAt: ts0,
				Role:       "user",
				Actor:      "human",
				Title:      fmt.Sprintf("Legacy maintenance log %04d", i),
				Topic:      "operations",
				Content:    fmt.Sprintf("早期例行巡检 #%04d：顺带记录普通进度与进展 progress 备注，暂不涉及核心发布；以及旧版 sula-bio 归档与 backup 检查。%s", i, longFiller),
			},
			{
				Timestamp:  ts1,
				RecordedAt: ts1,
				Role:       "assistant",
				Actor:      "agent",
				Topic:      "operations",
				Content:    fmt.Sprintf("已完成早期巡检 #%04d：当前进度 progress 正常，候选包未发布，sula-bio 旧目录与 backup 脚本无改动。%s", i, longFiller),
			},
		}
		writeFastFixtureSession(t, h.PrivatePath(), cfg.EntityID, policyID, "2025-03", sid, turns)
	}

	// 2. Seed recent high-score 'agy-*' and 'z-*' sessions (ASCII after '2025-*').
	recentProgressTargets := []string{"agy-recent-progress-01", "z-recent-progress-02"}
	for idx, sid := range recentProgressTargets {
		tBase := now.Add(-time.Duration(idx+1) * time.Hour)
		var turns []SessionTurn
		for k := 0; k < 4; k++ {
			ts := tBase.Add(time.Duration(k) * time.Minute).Format(time.RFC3339Nano)
			role := "user"
			actor := "human"
			if k%2 == 1 {
				role = "assistant"
				actor = "agent"
			}
			title := ""
			if k == 0 {
				title = fmt.Sprintf("v1.4 核心进度总览与正式发布窗口定稿 (%s)", sid)
			}
			turns = append(turns, SessionTurn{
				Timestamp:  ts,
				RecordedAt: ts,
				Role:       role,
				Actor:      actor,
				Title:      title,
				Topic:      "release",
				Content:    fmt.Sprintf("[%s turn %d] 重点核对本周 v1.4 进度里程碑，确认压测达标后今晚执行正式发布流程与发布核验。", sid, k+1),
			})
		}
		writeFastFixtureSession(t, h.PrivatePath(), cfg.EntityID, policyID, "2026-12", sid, turns)
	}

	recentBackupTargets := []string{"agy-recent-backup-01", "z-recent-backup-02"}
	for idx, sid := range recentBackupTargets {
		tBase := now.Add(-time.Duration(idx+3) * time.Hour)
		ts0 := tBase.Format(time.RFC3339Nano)
		ts1 := tBase.Add(time.Minute).Format(time.RFC3339Nano)
		turns := []SessionTurn{
			{
				Timestamp:  ts0,
				RecordedAt: ts0,
				Role:       "user",
				Actor:      "human",
				Title:      fmt.Sprintf("sula-bio backup 离线快照一致性校验 (%s)", sid),
				Topic:      "operations",
				Content:    fmt.Sprintf("请针对 %s 执行 sula-bio backup 完整归档校验，确保 sula-bio backup 快照恢复零损坏。", sid),
			},
			{
				Timestamp:  ts1,
				RecordedAt: ts1,
				Role:       "assistant",
				Actor:      "agent",
				Topic:      "operations",
				Content:    fmt.Sprintf("已完成 %s 的 sula-bio backup 快照哈希核对与恢复演练，全部校验通过。", sid),
			},
		}
		writeFastFixtureSession(t, h.PrivatePath(), cfg.EntityID, policyID, "2026-12", sid, turns)
	}

	past := now.Add(-30 * time.Second)
	_ = filepath.Walk(ledgerDir, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, past, past)
		}
		return nil
	})
	cfg, err = OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndex(h, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnsureTurnIndexFresh(ctx, h, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BuildRecallIndex(ctx, h, cfg); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name            string
		cues            []string
		includeLowTrust bool
		wantSIDs        []string
	}{
		{
			name:            "progress_release_cli_include_low_trust",
			cues:            []string{"进度", "发布"},
			includeLowTrust: true,
			wantSIDs:        recentProgressTargets,
		},
		{
			name:            "progress_release_mcp_exclude_low_trust",
			cues:            []string{"进度", "发布"},
			includeLowTrust: false,
			wantSIDs:        recentProgressTargets,
		},
		{
			name:            "phrase_backup_cli_include_low_trust",
			cues:            []string{"sula-bio backup"},
			includeLowTrust: true,
			wantSIDs:        recentBackupTargets,
		},
		{
			name:            "phrase_backup_mcp_exclude_low_trust",
			cues:            []string{"sula-bio backup"},
			includeLowTrust: false,
			wantSIDs:        recentBackupTargets,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ResetRuntimeCaches()
			res, err := svc.Associate(ctx, h, cfg, AssociateOptions{
				Cues:            tc.cues,
				Limit:           5,
				BudgetTokens:    DefaultMCPAssocBudgetTokens,
				IncludeLowTrust: tc.includeLowTrust,
				ExcludeLowTrust: !tc.includeLowTrust,
			}, true)
			if err != nil {
				t.Fatalf("Associate(%v): %v", tc.cues, err)
			}
			for _, wantSID := range tc.wantSIDs {
				found := false
				for _, it := range res.Items {
					if strings.Contains(it.Ref, wantSID) {
						found = true
						break
					}
				}
				if !found {
					var gotRefs []string
					for _, it := range res.Items {
						gotRefs = append(gotRefs, fmt.Sprintf("%s(%.3f)", it.Ref, it.Score))
					}
					t.Fatalf("recent high-score session %q was starved by '2025-*' sessions! Top-5=%v", wantSID, gotRefs)
				}
			}
		})
	}
}

// TestAssociateCalibrationParityWithReferenceFullEval compares the production
// optimized Associate path against the non-shortlisted / non-pruned reference
// scoring path across exact English phrase queries ("sula-bio backup") and broad
// CJK queries (["进度", "发布"]) on a mixed ledger containing curated entries
// (including entries citing distilled sessions in EvidenceRefs), high-signal
// sessions, and 90+ background sessions where "sula-bio" appears without "backup".
func TestAssociateCalibrationParityWithReferenceFullEval(t *testing.T) {
	base := t.TempDir()
	projDir := filepath.Join(base, "proj")
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
	svc := &Service{
		BlocklistPath: filepath.Join(base, "blocklist.txt"),
		Clock:         func() time.Time { return now },
	}
	ctx := context.Background()
	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, Config{
		DisplayName: "calibration-parity-test",
		EntityKind:  "project",
		AttachedTo:  Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	pol, err := svc.PolicyFor(h)
	if err != nil {
		t.Fatal(err)
	}
	policyID := pol.ID()

	// 1. Seed 3 distilled historical backup sessions + 3 curated entries citing them
	// (sharing sidToEntryGroup in selectAssociationCompositorV14), plus 2 standalone
	// high-signal backup sessions — mirroring the real frozen ledger topology!
	var backupEntryIDs []string
	for i := 0; i < 3; i++ {
		distilledSID := fmt.Sprintf("2026-07-distilled-bkp-%02d", i+1)
		ts := now.AddDate(0, -3, -i).Format(time.RFC3339Nano)
		writeFastFixtureSession(t, h.PrivatePath(), cfg.EntityID, policyID, "2026-07", distilledSID, []SessionTurn{
			{
				Timestamp:  ts,
				RecordedAt: ts,
				Role:       "user",
				Actor:      "human",
				Title:      fmt.Sprintf("Draft notes %d", i+1),
				Topic:      "operations",
				Content:    fmt.Sprintf("记录离线归档检查步骤 #%d：sula-bio 快照目录读取正常。", i+1),
			},
		})
		rec, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
			Kind:           "decision",
			Topic:          "operations",
			SubjectKey:     fmt.Sprintf("ops.backup.policy.%d", i+1),
			Title:          fmt.Sprintf("sula-bio backup 离线快照一致性与校验规范 #%d", i+1),
			Body:           fmt.Sprintf("执行 sula-bio backup 时必须校验 manifest 哈希与冷备快照完整性（规范条款 #%d）。", i+1),
			SourceType:     "told:human",
			EvidenceRefs:   []string{"session:" + distilledSID + "#turn:1"},
			IdempotencyKey: fmt.Sprintf("calib-bkp-entry-%d", i+1),
		})
		if err != nil {
			t.Fatal(err)
		}
		backupEntryIDs = append(backupEntryIDs, rec.ID)
	}

	for i := 0; i < 2; i++ {
		sid := fmt.Sprintf("agy-backup-focus-%02d", i+1)
		t0 := now.Add(-time.Duration(i+2) * time.Hour)
		var turns []SessionTurn
		for k := 0; k < 4; k++ {
			ts := t0.Add(time.Duration(k) * time.Minute).Format(time.RFC3339Nano)
			role := "user"
			if k%2 == 1 {
				role = "assistant"
			}
			title := ""
			if k == 0 {
				title = fmt.Sprintf("sula-bio backup 演练记录 #%d", i+1)
			}
			turns = append(turns, SessionTurn{
				Timestamp:  ts,
				RecordedAt: ts,
				Role:       role,
				Actor:      "human",
				Title:      title,
				Topic:      "operations",
				Content:    fmt.Sprintf("演练批次 #%d（轮次 %d）：验证 sula-bio backup 归档包在只读介质上的完整性与恢复耗时。", i+1, k+1),
			})
		}
		writeFastFixtureSession(t, h.PrivatePath(), cfg.EntityID, policyID, "2026-12", sid, turns)
	}

	// 2. Seed curated release/progress entries + recent 'agy-*' sessions + 90 background
	// sessions mentioning "sula-bio" on the owner plane (without "backup") and 30 assistant
	// logs mentioning both "sula-bio" and "backup".
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "release",
		SubjectKey:     "release.v14.gate",
		Title:          "v1.4 进度里程碑与发布门禁决议",
		Body:           "当前 v1.4 核心进度已完成合线校验，通过全套门禁后进入正式发布。",
		SourceType:     "told:human",
		IdempotencyKey: "calib-rel-entry-1",
	}); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 3; i++ {
		sid := fmt.Sprintf("agy-rel-focus-%02d", i+1)
		t0 := now.Add(-time.Duration(i+1) * time.Hour)
		ts0 := t0.Format(time.RFC3339Nano)
		ts1 := t0.Add(time.Minute).Format(time.RFC3339Nano)
		writeFastFixtureSession(t, h.PrivatePath(), cfg.EntityID, policyID, "2026-12", sid, []SessionTurn{
			{
				Timestamp:  ts0,
				RecordedAt: ts0,
				Role:       "user",
				Actor:      "human",
				Title:      fmt.Sprintf("v1.4 阶段进度复盘与发布确认 #%d", i+1),
				Topic:      "release",
				Content:    fmt.Sprintf("同步第 %d 批压测进度，确认全套回归绿灯后安排今晚正式发布。", i+1),
			},
			{
				Timestamp:  ts1,
				RecordedAt: ts1,
				Role:       "assistant",
				Actor:      "agent",
				Topic:      "release",
				Content:    fmt.Sprintf("第 %d 批进度已核实完毕，各项指标满足发布标准。", i+1),
			},
		})
	}

	pad := strings.Repeat(" check_index_latency verify_merkle_seal", 14)
	for i := 0; i < 90; i++ {
		sid := fmt.Sprintf("2025-11-bg-%04d", i)
		ts0 := now.AddDate(0, -2, -i%25).Format(time.RFC3339Nano)
		ts1 := now.AddDate(0, -2, -i%25).Add(time.Minute).Format(time.RFC3339Nano)
		asstContent := fmt.Sprintf("常规模块编译检查 #%04d，sula-bio 构建状态正常。%s", i, pad)
		if i < 12 {
			// Assistant-only mention of backup + 进度/发布 in background logs (below max(20, 0.05*N) hub threshold).
			asstContent = fmt.Sprintf("后台日志 #%04d：sula-bio 巡检完成，backup 目录未变动，普通构建进度正常、未触发发布。%s", i, pad)
		}
		writeFastFixtureSession(t, h.PrivatePath(), cfg.EntityID, policyID, "2025-11", sid, []SessionTurn{
			{
				Timestamp:  ts0,
				RecordedAt: ts0,
				Role:       "user",
				Actor:      "human",
				Title:      fmt.Sprintf("Routine sula-bio dev task %04d", i),
				Topic:      "architecture",
				Content:    fmt.Sprintf("检查 sula-bio 子模块 #%04d 的静态检查与单测输出。", i),
			},
			{
				Timestamp:  ts1,
				RecordedAt: ts1,
				Role:       "assistant",
				Actor:      "agent",
				Topic:      "architecture",
				Content:    asstContent,
			},
		})
	}

	past := now.Add(-30 * time.Second)
	_ = filepath.Walk(ledgerDir, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, past, past)
		}
		return nil
	})
	cfg, err = OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndex(h, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnsureTurnIndexFresh(ctx, h, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BuildRecallIndex(ctx, h, cfg); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name              string
		cues              []string
		includeLowTrust   bool
		minCuratedEntries int
	}{
		{
			name:              "sula_bio_backup_cli_include_low_trust",
			cues:              []string{"sula-bio backup"},
			includeLowTrust:   true,
			minCuratedEntries: 2,
		},
		{
			name:              "sula_bio_backup_mcp_exclude_low_trust",
			cues:              []string{"sula-bio backup"},
			includeLowTrust:   false,
			minCuratedEntries: 2,
		},
		{
			name:              "progress_release_cli_include_low_trust",
			cues:              []string{"进度", "发布"},
			includeLowTrust:   true,
			minCuratedEntries: 1,
		},
		{
			name:              "progress_release_mcp_exclude_low_trust",
			cues:              []string{"进度", "发布"},
			includeLowTrust:   false,
			minCuratedEntries: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ResetRuntimeCaches()
			got, err := svc.Associate(ctx, h, cfg, AssociateOptions{
				Cues:            tc.cues,
				Limit:           5,
				BudgetTokens:    DefaultMCPAssocBudgetTokens,
				IncludeLowTrust: tc.includeLowTrust,
				ExcludeLowTrust: !tc.includeLowTrust,
			}, true)
			if err != nil {
				t.Fatalf("optimized Associate: %v", err)
			}

			ResetRuntimeCaches()
			ref, err := svc.Associate(ctx, h, cfg, AssociateOptions{
				Cues:                     tc.cues,
				Limit:                    5,
				BudgetTokens:             DefaultMCPAssocBudgetTokens,
				IncludeLowTrust:          tc.includeLowTrust,
				ExcludeLowTrust:          !tc.includeLowTrust,
				referenceFullEvalForTest: true,
			}, true)
			if err != nil {
				t.Fatalf("reference Associate: %v", err)
			}

			ResetRuntimeCaches()
			unboundedRef, err := svc.Associate(ctx, h, cfg, AssociateOptions{
				Cues:                      tc.cues,
				Limit:                     5,
				BudgetTokens:              DefaultMCPAssocBudgetTokens,
				IncludeLowTrust:           tc.includeLowTrust,
				ExcludeLowTrust:           !tc.includeLowTrust,
				referenceFullEvalForTest:  true,
				referenceMaxWindowForTest: 256,
			}, true)
			if err != nil {
				t.Fatalf("unbounded reference Associate: %v", err)
			}

			if len(got.Items) == 0 || len(got.Items) != len(ref.Items) {
				t.Fatalf("item count mismatch: got %d, ref %d", len(got.Items), len(ref.Items))
			}

			unboundedSet := map[string]bool{}
			for _, it := range unboundedRef.Items {
				unboundedSet[it.Ref] = true
			}
			unboundedOverlap := 0
			for _, it := range got.Items {
				if unboundedSet[it.Ref] {
					unboundedOverlap++
				}
			}
			if unboundedOverlap < len(unboundedRef.Items)-1 {
				t.Fatalf("Top-5 overlap vs unbounded full-corpus evaluation too low: got %d/%d",
					unboundedOverlap, len(unboundedRef.Items))
			}

			gotCurated, refCurated := 0, 0
			refByRef := map[string]float64{}
			for _, it := range ref.Items {
				refByRef[it.Ref] = it.Score
				if it.Kind == "entry" {
					refCurated++
				}
			}
			overlap := 0
			for i, it := range got.Items {
				if it.Kind == "entry" {
					gotCurated++
				}
				if refSc, ok := refByRef[it.Ref]; ok {
					overlap++
					// Score scale must remain calibrated (never 1.7x inflated by shrunk BM25 N).
					if tc.includeLowTrust && math.Abs(it.Score-refSc) > 1e-3 {
						t.Fatalf("CLI item[%d] %s score drift: got %.3f, ref %.3f", i, it.Ref, it.Score, refSc)
					}
					if !tc.includeLowTrust && refSc > 0 && math.Abs(it.Score-refSc)/refSc > 0.15 {
						t.Fatalf("MCP item[%d] %s score scale drift >15%%: got %.3f, ref %.3f", i, it.Ref, it.Score, refSc)
					}
				} else if tc.includeLowTrust {
					t.Fatalf("CLI item[%d] mismatch vs reference: got %s(%.3f), ref %s(%.3f)",
						i, it.Ref, it.Score, ref.Items[i].Ref, ref.Items[i].Score)
				}
			}
			if overlap < len(ref.Items)-1 {
				t.Fatalf("Top-5 overlap too low: got %d/%d", overlap, len(ref.Items))
			}
			if gotCurated < tc.minCuratedEntries || gotCurated < refCurated {
				t.Fatalf("curated entries crowded out of Top-5: gotCurated=%d, refCurated=%d (min=%d)",
					gotCurated, refCurated, tc.minCuratedEntries)
			}
		})
	}
}
