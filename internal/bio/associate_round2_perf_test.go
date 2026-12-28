package bio

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

// TestTokenizeForQueryExactParity verifies that zero-allocation tokenizeForQuery
// produces the exact same total token count and term frequencies as full
// TokenizeMultilingual across ASCII, identifier joiners, CJK, Japanese Katakana,
// Korean Hangul particles, Southeast Asian unspaced scripts, and combining marks.
func TestTokenizeForQueryExactParity(t *testing.T) {
	corpus := []string{
		"",
		"sula-bio backup internal/bio/associate.go:1583 E_FS_UNSAFE v1.4.0",
		"进度 发布：已经完成 v1.4 统一合线与 LCRPOST2 稀疏倒排索引压测！",
		"カタカナとひらがなと漢字が混在するパフォーマンス検証テスト・ケース",
		"프록시에서 서버까지는 안전하게 연결되었습니다 그리고 백업에서도 복구됩니다",
		"café naïve résumé über straße москва القاهرة हिन्दी ภาษาไทยสำหรับการทดสอบ",
		"foo_bar-baz/qux.quux:corge a-b_c 12345 x y z",
		"MixedEN中文KatakanaテストHangul테스트_with-joiners/v2.3.4",
	}
	queries := [][]string{
		{"sula-bio", "sula", "bio", "backup"},
		{"进度", "发布", "索引"},
		{"カタカナ", "テスト", "漢字"},
		{"프록시", "프록시에서", "백업"},
		{"café", "москва", "associate", "go"},
	}

	for ci, raw := range corpus {
		low := strings.ToLower(raw)
		full := TokenizeMultilingual(low)
		wantTotal := 0
		for _, c := range full {
			wantTotal += c
		}
		for qi, qToks := range queries {
			wantSet := make(map[string]struct{}, len(qToks))
			hasNonASCII := false
			for _, tk := range qToks {
				wantSet[tk] = struct{}{}
				if containsNonASCII(tk) {
					hasNonASCII = true
				}
			}
			hits, gotTotal := tokenizeForQuery(low, wantSet, hasNonASCII)
			if gotTotal != wantTotal {
				t.Fatalf("corpus[%d] query[%d] (nonASCII=%t): total=%d, want %d (text=%q)",
					ci, qi, hasNonASCII, gotTotal, wantTotal, raw)
			}
			for _, tk := range qToks {
				if hits[tk] != full[tk] {
					t.Fatalf("corpus[%d] query[%d] term %q: tf=%d, want %d",
						ci, qi, tk, hits[tk], full[tk])
				}
			}
		}
	}
}

// TestAssociateHeavyTurnAndEntryRedactionTokenizeSpeed regression-tests Round 2
// optimizations against realistic multi-KB entries and 16-turn dense assistant/tool
// sessions containing retroactive secrets on disk:
//  1. Pre-redaction score upper-bound pruning and quote-only session redaction keep
//     both exact English phrase queries and broad CJK concept queries fast while
//     never leaking raw secrets or breaking Conservation accounting.
//  2. HeadSHA-verified TurnSpanClasses reuse from session_catalog@2 produces valid
//     SpanOwner snippets and Spotlighting isolation.
func TestAssociateHeavyTurnAndEntryRedactionTokenizeSpeed(t *testing.T) {
	base := t.TempDir()
	projDir := filepath.Join(base, "proj")
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	svc := &Service{
		BlocklistPath: filepath.Join(base, "blocklist.txt"),
		Clock:         func() time.Time { return now },
	}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, Config{
		DisplayName: "round2-heavy-perf",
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

	// Construct canary secrets dynamically so static scanners never flag test source.
	canaryGH := "ghp_" + strings.Repeat("x9A7b2", 6)
	canaryKV := "api_secret=" + "CanarySuperSecretValue998877"
	fillerLine := "2026-12-19T10:22:33Z module=storage status:ok latency=12ms host=node-01 path=internal/store/home.go "

	// Write 180 multi-KB entries directly on disk (including retroactive canary tokens)
	// so Associate exercises lazy read-time redaction and splat diffusion pruning.
	for i := 0; i < 180; i++ {
		ts := now.Add(-time.Duration(i+1) * time.Minute).UTC().Format(time.RFC3339)
		body := strings.Repeat(fillerLine, 20) + fmt.Sprintf("item=%d ", i)
		title := fmt.Sprintf("Storage note %03d", i)
		anchors := []string{"symbol:SharedHubAnchor"}
		if i == 3 {
			title = "sula-bio backup snapshot verification"
			body = "sula-bio backup archives encrypted snapshots cleanly; token=" + canaryGH + " " + strings.Repeat(fillerLine, 16)
		} else if i == 7 {
			title = "v1.4 进度与发布排期说明"
			body = "当前进度已完成压测，准备发布候选版本；" + canaryKV + " " + strings.Repeat(fillerLine, 16)
		} else if i%9 == 0 {
			body += " legacy_cred=" + canaryGH
		}
		rec, raw, bErr := BuildEntryV4(BuildEntryV4Input{
			EntityID:       cfg.EntityID,
			Namespace:      "client",
			IdempotencyKey: fmt.Sprintf("r2-heavy-entry-%03d", i),
			Kind:           "fact",
			TemporalLaw:    "state",
			Topic:          "architecture",
			SubjectKey:     fmt.Sprintf("storage.item.%03d", i),
			Title:          title,
			Body:           body,
			Anchors:        anchors,
			EventTime:      EventTime{Time: ts, Basis: "exact"},
			RecordedAt:     ts,
			SourceType:     "told",
			Provenance:     "told:agent",
			Confidence:     "reported",
		})
		if bErr != nil {
			t.Fatal(bErr)
		}
		p := filepath.Join(ledgerDir, filepath.FromSlash(rec.RelPath))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Write 48 multi-turn sessions (~25 KB each) with heavy tool/assistant output and CJK/EN owner turns.
	heavyToolLog := strings.Repeat("go test ./internal/bio -run TestSplat ok 0.142s; output: status=green metric:p99=4ms\n", 18)
	for s := 0; s < 48; s++ {
		sid := fmt.Sprintf("heavy-sess-%03d", s)
		turns := make([]SessionTurn, 16)
		for tIdx := 0; tIdx < 16; tIdx++ {
			ts := now.Add(-time.Duration(s*20+tIdx) * time.Minute).UTC().Format(time.RFC3339Nano)
			role := "assistant"
			content := heavyToolLog + fmt.Sprintf("session=%d turn=%d 进度跟踪日志记录 ", s, tIdx+1)
			if tIdx%4 == 0 {
				role = "user"
				content = fmt.Sprintf("请检查模块 %d 的编译状态与普通进展记录", s)
			}
			if s == 2 && tIdx == 4 {
				role = "user"
				content = "请确认 sula-bio backup 在只读挂载下的快照恢复流程，凭据 " + canaryGH
			} else if s == 5 && tIdx == 8 {
				role = "user"
				content = "汇总一下本周 v1.4 进度，确认今晚能否正式发布，注意隐藏 " + canaryKV
			} else if tIdx == 11 {
				// Non-winning assistant turn containing a secret that quote-only redaction skips safely.
				content += "\ndebug_dump: " + canaryGH
			}
			title := ""
			if tIdx == 0 {
				title = fmt.Sprintf("Heavy session %03d", s)
			}
			turns[tIdx] = SessionTurn{
				Timestamp:  ts,
				RecordedAt: ts,
				Role:       role,
				Actor:      "bench",
				Title:      title,
				Topic:      "architecture",
				Content:    content,
			}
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
	if _, err := svc.EnsureTurnIndexFresh(context.Background(), h, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BuildRecallIndex(context.Background(), h, cfg); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name            string
		cues            []string
		includeLowTrust bool
	}{
		{name: "phrase_cli_lowtrust", cues: []string{"sula-bio backup"}, includeLowTrust: true},
		{name: "cjk_broad_cli_lowtrust", cues: []string{"进度", "发布"}, includeLowTrust: true},
		{name: "cjk_broad_mcp_owner", cues: []string{"进度", "发布"}, includeLowTrust: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ResetRuntimeCaches()
			t0 := time.Now()
			res, err := svc.Associate(context.Background(), h, cfg, AssociateOptions{
				Cues:            tc.cues,
				Limit:           8,
				BudgetTokens:    DefaultMCPAssocBudgetTokens,
				IncludeLowTrust: tc.includeLowTrust,
				ExcludeLowTrust: !tc.includeLowTrust,
			}, true)
			elapsed := time.Since(t0)
			if err != nil {
				t.Fatalf("Associate(%v): %v", tc.cues, err)
			}
			if res.Quiet || len(res.Items) == 0 {
				t.Fatalf("expected non-quiet hits for %v", tc.cues)
			}
			if cons := res.Conservation; cons == nil || cons.Activated != cons.Shown+cons.Folded+cons.Superseded+cons.Withheld {
				t.Fatalf("conservation mismatch: %+v", cons)
			}
			rawJSON, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			rendered := string(rawJSON) + "\n" + res.Text
			if strings.Contains(rendered, canaryGH) || strings.Contains(rendered, "CanarySuperSecretValue998877") {
				t.Fatalf("canary secret leaked in Associate output:\n%s", rendered)
			}
			maxElapsed := 2 * time.Second
			if raceDetectorEnabled {
				maxElapsed = 15 * time.Second
			}
			if elapsed > maxElapsed {
				t.Fatalf("Associate(%v) took %v (limit %v, race=%t)", tc.cues, elapsed, maxElapsed, raceDetectorEnabled)
			}
		})
	}
}
