package bio_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/guard"
	"github.com/tynvik/sula-bio/internal/mcp"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

type syntheticTopicSpec struct {
	SID      string
	Client   string
	Lang     string
	Title    string
	OwnerMsg string
	Long     bool // >= 210 turns
}

func syntheticReplayTopics() []syntheticTopicSpec {
	return []syntheticTopicSpec{
		// 14 English sessions (indices 0, 5 are >= 210 turns)
		{"sess-rep-00", "claude", "en", "CobaltRing retry jitter", "We configured CobaltRing backoff jitter with decorrelated cap at 30 seconds.", true},
		{"sess-rep-01", "codex", "en", "VesperQueue dead letter", "Route poisoned payloads from VesperQueue into the dead letter bucket after three failures.", false},
		{"sess-rep-02", "agy", "en", "TundraCache write-through", "Keep TundraCache in write-through mode so restarts never lose dirty keys.", false},
		{"sess-rep-03", "claude", "en", "HelixRouter canary weight", "Step HelixRouter canary weight from five percent to twenty percent after error budget holds.", false},
		{"sess-rep-04", "codex", "en", "BasaltStore wal compaction", "Schedule BasaltStore wal compaction during low write windows with checksum verification.", false},
		{"sess-rep-05", "agy", "en", "QuasarProxy tls stapling", "Enable QuasarProxy tls stapling to avoid ocsp lookup stalls on cold handshakes.", true},
		{"sess-rep-06", "claude", "en", "SaffronMesh split brain", "Prevent SaffronMesh split brain by requiring majority lease epochs before promotion.", false},
		{"sess-rep-07", "codex", "en", "OnyxLedger merkle proof", "Every checkpoint in OnyxLedger exports a verifiable merkle proof for audit replay.", false},
		{"sess-rep-08", "agy", "en", "KestrelSync clock skew", "Guard KestrelSync against clock skew by anchoring sequence ordering to monotonic counters.", false},
		{"sess-rep-09", "claude", "en", "LichenBuild hermetic sandbox", "Run LichenBuild inside a hermetic sandbox with network disabled and pinned toolchains.", false},
		{"sess-rep-10", "codex", "en", "PrismTrace tail sampling", "Use PrismTrace tail sampling so slow or errored spans are retained at one hundred percent.", false},
		{"sess-rep-11", "agy", "en", "FossilFS inode quota", "Raise FossilFS inode quota warnings at eighty percent before sharding triggers.", false},
		{"sess-rep-12", "claude", "en", "ZephyrBus backpressure", "Propagate ZephyrBus backpressure upstream instead of dropping consumer frames silently.", false},
		{"sess-rep-13", "codex", "en", "CinderAuth key rotation", "Automate CinderAuth key rotation every ninety days with dual-key overlap windows.", false},
		// 13 CJK sessions (indices 14, 20 are >= 210 turns)
		{"sess-rep-14", "agy", "zh", "青铜网关限流策略", "青铜网关必须采用限流令牌桶并在突发超过两倍基线时平滑退避。", true},
		{"sess-rep-15", "claude", "zh", "霜降索引压缩方案", "霜降索引的倒排压缩优先选择差值变长编码以降低磁盘读取放大。", false},
		{"sess-rep-16", "codex", "zh", "松烟调度优先级", "松烟调度启用抢占优先级确保核心交互任务不被批量后台作业饿死。", false},
		{"sess-rep-17", "agy", "zh", "赤陶备份分层策略", "赤陶备份实施冷热分层，超过九十天的历史快照自动下沉到归档盘。", false},
		{"sess-rep-18", "claude", "zh", "墨玉鉴权凭证周期", "墨玉鉴权全部切换为短效凭证，严禁在本地配置文件留存永久密钥。", false},
		{"sess-rep-19", "codex", "zh", "云母监控告警收敛", "云母监控开启告警收敛，同一机房网络抖动只触发一条聚合事件。", false},
		{"sess-rep-20", "agy", "zh", "琥珀流水线幂等设计", "琥珀流水线强制幂等重放，每条消息按业务主键去重写入。", true},
		{"sess-rep-21", "claude", "zh", "琉璃渲染离屏合成", "琉璃渲染改为离屏合成管线以消除高刷新率屏幕的撕裂现象。", false},
		{"sess-rep-22", "codex", "zh", "白桦配置灰度回滚", "白桦配置每次发布必须保留一键灰度回滚句柄并自动校验摘要。", false},
		{"sess-rep-23", "agy", "zh", "寒铁存储纠删码校验", "寒铁存储周期性运行纠删码校验并在发现静默位翻转时即时修复。", false},
		{"sess-rep-24", "claude", "zh", "朱砂日志脱敏规范", "朱砂日志在落盘前执行结构化脱敏，自动掩码手机号和访问令牌。", false},
		{"sess-rep-25", "codex", "zh", "沧海同步断点续传", "沧海同步针对大体积镜像启用增量断点续传，避免弱网反复重传。", false},
		{"sess-rep-26", "agy", "zh", "翠竹沙箱只读挂载", "翠竹沙箱默认采用只读挂载宿主目录，任何未授权写入立即拒绝。", false},
		// 13 Mixed CJK+EN sessions
		{"sess-rep-27", "claude", "mix", "BorealCodec 帧内压缩", "BorealCodec 的帧内压缩档位固定在高质量档以保障剪辑回放流畅。", false},
		{"sess-rep-28", "codex", "mix", "GneissDB 只读副本", "GneissDB 只读副本延迟超过五百毫秒时自动摘除读流量。", false},
		{"sess-rep-29", "agy", "mix", "SolarisRPC 连接池预热", "SolarisRPC 在服务就绪探针前完成连接池预热避免冷启动超时。", false},
		{"sess-rep-30", "claude", "mix", "AlabasterUI 暗色对比度", "AlabasterUI 暗色对比度必须满足 AA 级文本可读性门槛。", false},
		{"sess-rep-31", "codex", "mix", "GraniteKV 布隆过滤器", "GraniteKV 为每个数据文件内置布隆过滤器拦截无效点查穿透。", false},
		{"sess-rep-32", "agy", "mix", "NimbusCron 错峰抖动", "NimbusCron 对所有周期任务注入错峰抖动防止整点雷群冲击。", false},
		{"sess-rep-33", "claude", "mix", "TopazLint 静态门禁", "TopazLint 静态门禁在合入主干前拦截一切未收口的外部进程调用。", false},
		{"sess-rep-34", "codex", "mix", "VelvetStream 零拷贝转发", "VelvetStream 启用零拷贝转发降低高吞吐代理场景的用户态内存拷贝。", false},
		{"sess-rep-35", "agy", "mix", "CorundumLock 租约续期", "CorundumLock 租约续期失败两次立即释放执行权防止双写脑裂。", false},
		{"sess-rep-36", "claude", "mix", "BerylIndex 前缀树裁剪", "BerylIndex 前缀树裁剪把冷门低频词项压缩到块目录节省常驻内存。", false},
		{"sess-rep-37", "codex", "mix", "OchreIngest 乱序水位线", "OchreIngest 乱序水位线容忍两分钟迟到事件再关闭统计窗口。", false},
		{"sess-rep-38", "agy", "mix", "FlintArchive 冷存校验和", "FlintArchive 冷存校验和每月初巡检一次并记录完整审计轨迹。", false},
		{"sess-rep-39", "claude", "mix", "AetherMesh 熔断半开探针", "AetherMesh 熔断半开探针每次仅放行单条探测请求验证下游恢复。", false},
	}
}

func openCoreMCPEngine(t *testing.T, svc *bio.Service, proj, home, cfgDir string) *mcp.Engine {
	t.Helper()
	sess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Core,
		WorkspaceCWD: proj,
		UserHome:     home,
		UserConfig:   cfgDir,
		SystemRoot:   filepath.Join(home, "no-sys"),
		EnvHome:      filepath.Join(home, "no-env"),
	})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	return &mcp.Engine{
		Session: sess,
		Bio:     svc,
		Guard:   &guard.Engine{Bio: svc},
		Version: "1.3.2",
	}
}

// TestRecallIncidentCrossClientLongSession (P1.5):
// A 300-turn undistilled session from client B (codex) is found by a real MCP
// query from client A (claude) under default trust with >16 sessions and no pubkeys.
func TestRecallIncidentCrossClientLongSession(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	proj := filepath.Join(base, "proj")
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(home, "cfg")
	for _, d := range []string{proj, home, cfgDir} {
		_ = os.MkdirAll(d, 0o700)
	}
	now := time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	cfg, err := svc.InitializeV3WithOptions(ctx, filepath.Join(proj, ".sula-bio"), bio.ConfigV3{
		DisplayName: "incident-long-sess", EntityKind: "project",
		AttachedTo: bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(filepath.Join(proj, ".sula-bio"), true, home)
	if err != nil {
		t.Fatal(err)
	}

	// 20 background sessions (>16 threshold that previously triggered skipUnverifiedSessionOpens).
	bulk := make([]bio.SessionBulkGroup, 0, 21)
	for i := 0; i < 20; i++ {
		sid := fmt.Sprintf("claude-bg-%02d", i)
		bulk = append(bulk, bio.SessionBulkGroup{
			SessionID: sid,
			Turns: []bio.SessionAppendInput{{
				SessionID: sid, Role: "user", Client: "claude", Provenance: "told:agent",
				Content:        fmt.Sprintf("Background claude check #%d on routine CI queue.", i),
				Timestamp:      now.Add(-time.Duration(i+2) * time.Hour).Format(time.RFC3339),
				IdempotencyKey: fmt.Sprintf("bg-c-%02d", i),
			}},
		})
	}

	// 300-turn undistilled session from client B ("codex") with target owner span buried at turn 185.
	longTurns := make([]bio.SessionAppendInput, 0, 300)
	for i := 1; i <= 300; i++ {
		ts := now.Add(-48*time.Hour + time.Duration(i)*time.Minute).Format(time.RFC3339)
		var role, content string
		switch {
		case i == 185:
			role = "user"
			content = "We must enforce ZephyrQuorum strict leader lease before snapshot export."
		case i%3 == 0:
			role = "assistant"
			content = fmt.Sprintf("Assistant step %d inspecting intermediate build artifact.", i)
		case i%5 == 0:
			role = "user"
			content = fmt.Sprintf("```log\n2026-12-25T10:%02d:00Z INFO build step %d ok\n```", i%60, i)
		default:
			role = "user"
			content = fmt.Sprintf("Routine iteration note #%d reviewing module wiring.", i)
		}
		longTurns = append(longTurns, bio.SessionAppendInput{
			SessionID:      "codex-long-300",
			Role:           role,
			Client:         "codex",
			Harness:        "codex",
			Title:          "Codex marathon refactor",
			Content:        content,
			Provenance:     "told:agent",
			Timestamp:      ts,
			IdempotencyKey: fmt.Sprintf("long-300-%03d", i),
		})
	}
	bulk = append(bulk, bio.SessionBulkGroup{SessionID: "codex-long-300", Turns: longTurns})
	if _, err := svc.SessionImportBulk(ctx, h, cfg.EntityID, bulk); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}
	h.Close()

	// Real Core MCP bio_associate query from client A ("claude") under default trust (no include_low_trust).
	eng := openCoreMCPEngine(t, svc, proj, home, cfgDir)
	rawOut, err := eng.Call(ctx, "bio_associate", json.RawMessage(`{"entity":"@here","cues":["ZephyrQuorum","leader lease"]}`))
	if err != nil {
		t.Fatalf("MCP bio_associate failed: %v", err)
	}
	out := rawOut.(string)
	if !strings.Contains(out, "codex-long-300#turn:185") {
		t.Fatalf("300-turn cross-client undistilled session missed:\n%s", out)
	}
	if !strings.Contains(out, "undistilled") || !strings.Contains(out, "LEDGER activated ") {
		t.Fatalf("missing undistilled tag or LEDGER chrome:\n%s", out)
	}
}

// TestRecallIncident113Occlusion (P1.5):
// 113 activated candidates with one massive oversized item. The target session
// is rendered, at least 8 items are shown, and LEDGER sums strictly to 113.
func TestRecallIncident113Occlusion(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	proj := filepath.Join(base, "proj")
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(home, "cfg")
	for _, d := range []string{proj, home, cfgDir} {
		_ = os.MkdirAll(d, 0o700)
	}
	now := time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	cfg, err := svc.InitializeV3WithOptions(ctx, filepath.Join(proj, ".sula-bio"), bio.ConfigV3{
		DisplayName: "incident-113", EntityKind: "project",
		AttachedTo: bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(filepath.Join(proj, ".sula-bio"), true, home)
	if err != nil {
		t.Fatal(err)
	}

	// 1 oversized curated entry (previously occluded the entire 1536B budget!).
	if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "infra",
		Title:          "MeridianCore monolithic architecture specification",
		Body:           "MeridianCore overview: " + strings.Repeat("detailed subsystem telemetry notes and calibration notes ", 50),
		SourceType:     "told:human",
		IdempotencyKey: "m113-huge-1",
	}); err != nil {
		t.Fatal(err)
	}

	// 111 normal owner sessions + 1 target owner session = 112 sessions + 1 entry = 113 activated!
	bulk := make([]bio.SessionBulkGroup, 0, 112)
	for i := 0; i < 111; i++ {
		sid := fmt.Sprintf("sess-meridian-%03d", i)
		bulk = append(bulk, bio.SessionBulkGroup{
			SessionID: sid,
			Turns: []bio.SessionAppendInput{{
				SessionID: sid, Role: "user", Client: "agy", Provenance: "told:agent",
				Content:        fmt.Sprintf("Owner check #%03d on MeridianCore worker pool.", i),
				Timestamp:      now.Add(-time.Duration(i+2) * time.Hour).Format(time.RFC3339),
				IdempotencyKey: fmt.Sprintf("m113-s-%03d", i),
			}},
		})
	}
	bulk = append(bulk, bio.SessionBulkGroup{
		SessionID: "sess-meridian-target",
		Turns: []bio.SessionAppendInput{{
			SessionID: "sess-meridian-target", Role: "user", Client: "codex", Provenance: "told:agent",
			Title:          "MeridianCore failover target",
			Content:        "MeridianCore failover protocol requires dual quorum verification before switchover.",
			Timestamp:      now.Add(-10 * time.Minute).Format(time.RFC3339),
			IdempotencyKey: "m113-target",
		}},
	})
	if _, err := svc.SessionImportBulk(ctx, h, cfg.EntityID, bulk); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}
	h.Close()

	eng := openCoreMCPEngine(t, svc, proj, home, cfgDir)
	rawOut, err := eng.Call(ctx, "bio_associate", json.RawMessage(`{"entity":"@here","cues":["MeridianCore","failover"]}`))
	if err != nil {
		t.Fatalf("MCP bio_associate failed: %v", err)
	}
	out := rawOut.(string)

	if !strings.Contains(out, "sess-meridian-target") {
		t.Fatalf("target session sess-meridian-target occluded:\n%s", out)
	}
	ledgerRe := regexp.MustCompile(`LEDGER activated (\d+) = shown (\d+) \+ folded (\d+) \+ superseded (\d+) \+ withheld (\d+)`)
	m := ledgerRe.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("missing LEDGER line in output:\n%s", out)
	}
	var act, shown, folded, sup, wh int
	_, _ = fmt.Sscanf(m[1]+" "+m[2]+" "+m[3]+" "+m[4]+" "+m[5], "%d %d %d %d %d", &act, &shown, &folded, &sup, &wh)
	if act != 113 {
		t.Fatalf("expected LEDGER activated=113, got %d (%s)", act, m[0])
	}
	if shown+folded+sup+wh != 113 {
		t.Fatalf("LEDGER imbalance: %s", m[0])
	}
	if shown < 8 {
		t.Fatalf("113-occlusion regression: expected >= 8 items shown, got %d\n%s", shown, out)
	}
}

func buildReplayVault(t *testing.T) (*bio.Service, *mcp.Engine, string) {
	t.Helper()
	ctx := context.Background()
	base := t.TempDir()
	proj := filepath.Join(base, "proj")
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(home, "cfg")
	for _, d := range []string{proj, home, cfgDir} {
		_ = os.MkdirAll(d, 0o700)
	}
	now := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}
	cfg, err := svc.InitializeV3WithOptions(ctx, filepath.Join(proj, ".sula-bio"), bio.ConfigV3{
		DisplayName: "replay-bench-vault", EntityKind: "project",
		AttachedTo: bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(filepath.Join(proj, ".sula-bio"), true, home)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Seed 5 distractor sessions + 40 synthetic target sessions (EN, CJK, Mixed; 3 clients;
	//    4 sessions >= 210 turns). All gold entries are strictly ABSENT!
	var bulk []bio.SessionBulkGroup
	for i := 0; i < 5; i++ {
		dsid := fmt.Sprintf("sess-dist-ref-%02d", i)
		bulk = append(bulk, bio.SessionBulkGroup{
			SessionID: dsid,
			Turns: []bio.SessionAppendInput{{
				SessionID: dsid, Role: "user", Client: "claude", Provenance: "told:agent",
				Content:        fmt.Sprintf("Distractor planning discussion #%d about office ergonomics and desks.", i),
				Timestamp:      now.Add(-time.Duration(40+i) * 24 * time.Hour).Format(time.RFC3339),
				IdempotencyKey: fmt.Sprintf("dist-s-%02d", i),
			}},
		})
	}
	for idx, spec := range syntheticReplayTopics() {
		nTurns := 6
		targetTurn := 3
		if spec.Long {
			nTurns = 212
			targetTurn = 137
		}
		turns := make([]bio.SessionAppendInput, 0, nTurns)
		for seq := 1; seq <= nTurns; seq++ {
			ts := now.Add(-time.Duration(idx+1)*24*time.Hour + time.Duration(seq)*time.Minute).Format(time.RFC3339)
			role := "user"
			content := fmt.Sprintf("Background turn %d in thread %02d reviewing general checklist.", seq, idx)
			switch {
			case seq == targetTurn:
				role = "user"
				content = spec.OwnerMsg
			case seq%3 == 0:
				role = "assistant"
				content = fmt.Sprintf("Assistant acknowledging step %d in thread %02d.", seq, idx)
			case seq%5 == 0:
				role = "user"
				content = fmt.Sprintf("```log\n2026-12-01T00:%02d:00Z INFO heartbeat %d\n```", seq%60, seq)
			}
			turns = append(turns, bio.SessionAppendInput{
				SessionID:      spec.SID,
				Role:           role,
				Client:         spec.Client,
				Harness:        spec.Client,
				Title:          spec.Title,
				Content:        content,
				Provenance:     "told:agent",
				Timestamp:      ts,
				IdempotencyKey: fmt.Sprintf("rep-%02d-%03d", idx, seq),
			})
		}
		bulk = append(bulk, bio.SessionBulkGroup{SessionID: spec.SID, Turns: turns})
	}
	if _, err := svc.SessionImportBulk(ctx, h, cfg.EntityID, bulk); err != nil {
		t.Fatal(err)
	}

	// 2. Seed 25 distractor curated entries citing ONLY distractor sessions via entries/ evidence_refs.
	for i := 0; i < 25; i++ {
		ref := fmt.Sprintf("session:sess-dist-ref-%02d#turn:1", i%5)
		if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
			Kind: "fact", Topic: "general",
			Title:          fmt.Sprintf("Distractor note %02d on quarterly logistics", i),
			Body:           fmt.Sprintf("Routine administrative logistics item %02d unrelated to engineering topics.", i),
			EvidenceRefs:   []string{ref},
			SourceType:     "told:human",
			IdempotencyKey: fmt.Sprintf("dist-e-%02d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}
	h.Close()

	eng := openCoreMCPEngine(t, svc, proj, home, cfgDir)
	return svc, eng, proj
}

// TestRecallReplayGates (P1.2/P1.3/P1.5):
// Runs all 160 synthetic replay cases (40 per slice: topic, paraphrase, xling_raw, xling_facets)
// through the real Core MCP bio_associate render path with StageTrace, logs full per-stage
// conditional rates, and enforces Phase 1 gates (topic >= 0.90).
func TestRecallReplayGates(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "recall_replay", "cases.json"))
	if err != nil {
		t.Fatalf("read cases.json: %v", err)
	}
	var cases []bio.ReplayCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("unmarshal cases.json: %v", err)
	}

	_, eng, _ := buildReplayVault(t)

	sliceOrder := []string{"topic", "paraphrase", "xling_raw", "xling_facets"}
	reports := make(map[string]*bio.StageReport, len(sliceOrder))
	for _, sl := range sliceOrder {
		reports[sl] = &bio.StageReport{Slice: sl}
	}

	for _, c := range cases {
		rep, ok := reports[c.Slice]
		if !ok {
			t.Fatalf("unknown slice %q in case %s", c.Slice, c.ID)
		}
		rep.N++

		// Phase 2 onward (P1.3/P2.5): pass real 2D facets when present; legacy cues otherwise.
		payload := map[string]any{"entity": "@here"}
		if len(c.Facets) > 0 {
			payload["facets"] = c.Facets
		}
		if len(c.Cues) > 0 {
			payload["cues"] = c.Cues
		}
		trace := bio.NewStageTrace()
		callCtx := bio.WithStageTrace(context.Background(), trace)
		reqBytes, _ := json.Marshal(payload)
		resAny, err := eng.Call(callCtx, "bio_associate", reqBytes)
		if err != nil {
			t.Fatalf("case %s (%s): MCP bio_associate failed: %v", c.ID, c.Slice, err)
		}
		renderedText := resAny.(string)

		stage := trace.Reached[c.Target]
		// Verify Rendered strictly against the actual MCP wire output containing target handle.
		inWire := strings.Contains(renderedText, c.Target)
		if inWire && stage < bio.StageRendered {
			stage = bio.StageRendered
		}
		if !inWire && stage >= bio.StageRendered {
			stage = bio.StageActivated
		}

		if stage >= bio.StageIndexed {
			rep.Indexed++
		}
		if stage >= bio.StageAdmitted {
			rep.Admitted++
		}
		if stage >= bio.StageActivated {
			rep.Activated++
		}
		if stage >= bio.StageRendered {
			rep.Rendered++
		}
	}

	for _, sl := range sliceOrder {
		rep := reports[sl]
		if rep.N < 40 {
			t.Fatalf("slice %s has %d cases, want >= 40", sl, rep.N)
		}
		t.Log(rep.String())
	}

	// Phase 2 onward hard gates (P1.3):
	//   topic >= 0.95
	//   paraphrase >= 0.80 and >= Phase 1 baseline (0.4500)
	//   xling_facets >= 0.80 (using real 2D facets)
	//   xling_raw: report only
	if got := reports["topic"].EndToEndRecall(); got < 0.95 {
		t.Fatalf("Phase 2 topic gate FAILED: Rend/N=%.4f < 0.95 (%s)", got, reports["topic"].String())
	}
	if got := reports["paraphrase"].EndToEndRecall(); got < 0.80 || got < 0.4500 {
		t.Fatalf("Phase 2 paraphrase gate FAILED: Rend/N=%.4f < 0.80 (%s)", got, reports["paraphrase"].String())
	}
	if got := reports["xling_facets"].EndToEndRecall(); got < 0.80 {
		t.Fatalf("Phase 2 xling_facets gate FAILED: Rend/N=%.4f < 0.80 (%s)", got, reports["xling_facets"].String())
	}
}

// TestStageTraceIsInert (P1.5):
// Verifies that attaching a StageTrace does not alter a single byte of the
// MCP bio_associate output (after normalizing per-response CSPRNG nonces).
func TestStageTraceIsInert(t *testing.T) {
	_, eng, _ := buildReplayVault(t)
	nonceRe := regexp.MustCompile(`nonce=[0-9a-f]{16}`)
	req := json.RawMessage(`{"entity":"@here","cues":["CobaltRing","backoff jitter"]}`)

	resNoTrace, err := eng.Call(context.Background(), "bio_associate", req)
	if err != nil {
		t.Fatalf("bio_associate (no trace): %v", err)
	}
	trace := bio.NewStageTrace()
	resWithTrace, err := eng.Call(bio.WithStageTrace(context.Background(), trace), "bio_associate", req)
	if err != nil {
		t.Fatalf("bio_associate (with trace): %v", err)
	}

	normNo := nonceRe.ReplaceAllString(resNoTrace.(string), "nonce=FIXED")
	normWith := nonceRe.ReplaceAllString(resWithTrace.(string), "nonce=FIXED")
	if normNo != normWith {
		t.Fatalf("StageTrace altered output!\n--- without trace ---\n%s\n--- with trace ---\n%s", normNo, normWith)
	}
	if trace.Reached["sess-rep-00"] != bio.StageRendered {
		t.Fatalf("expected sess-rep-00 to reach StageRendered, got %s", trace.Reached["sess-rep-00"])
	}
}
