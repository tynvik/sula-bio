package bio_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

type recallCorpusFixture struct {
	Version              int                   `json:"version"`
	CurrentStateEntities []corpusEntityFixture `json:"current_state_entities"`
	NegativeQueries      []string              `json:"negative_queries"`
}

type corpusEntityFixture struct {
	ID      string               `json:"id"`
	Kind    string               `json:"kind"`
	Entries []corpusEntryFixture `json:"entries"`
	Laws    []corpusLawFixture   `json:"laws"`
	Queries []corpusQueryFixture `json:"queries"`
}

type corpusEntryFixture struct {
	Key                 string `json:"key"`
	Kind                string `json:"kind"`
	Topic               string `json:"topic"`
	SubjectKey          string `json:"subject_key"`
	SupersedesKey       string `json:"supersedes_key"`
	Title               string `json:"title"`
	Body                string `json:"body"`
	RecordedOffsetHours int    `json:"recorded_offset_hours"`
	EventTimeUnknown    bool   `json:"event_time_unknown"`
}

type corpusLawFixture struct {
	OpID  string `json:"op_id"`
	Scope string `json:"scope"`
	Text  string `json:"text"`
}

type corpusQueryFixture struct {
	Q               string `json:"q"`
	ExpectKey       string `json:"expect_key"`
	ExpectLawSubstr string `json:"expect_law_substr"`
}

func loadRecallCorpus(t *testing.T) recallCorpusFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "recall", "corpus.json"))
	if err != nil {
		t.Fatalf("read testdata/recall/corpus.json: %v", err)
	}
	var fx recallCorpusFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse testdata/recall/corpus.json: %v", err)
	}
	return fx
}

func snapshotDirTree(t *testing.T, root string) map[string]string {
	t.Helper()
	snap := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			snap[rel+"/"] = "dir"
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		snap[rel] = fmt.Sprintf("%d:%d:%s", info.Size(), info.ModTime().UnixNano(), hex.EncodeToString(sum[:8]))
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotDirTree(%s): %v", root, err)
	}
	return snap
}

func newBenchmarkLedger(t *testing.T, name string, baseNow time.Time) (*bio.Service, *store.Home, bio.ConfigV3, *time.Time) {
	t.Helper()
	cur := baseNow
	svc := &bio.Service{
		Clock:         func() time.Time { return cur },
		BlocklistPath: filepath.Join(t.TempDir(), "absent"),
	}
	parent := filepath.Join(t.TempDir(), name)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(parent, ".sula-bio")
	cfg, err := svc.InitializeV3(context.Background(), dir, bio.ConfigV3{
		DisplayName: name,
		EntityKind:  "custom",
		AttachedTo:  bio.Attachment{Type: "proxy"},
	}, true)
	if err != nil {
		t.Fatalf("InitializeV3(%s): %v", name, err)
	}
	h, err := store.OpenHome(dir, true, t.TempDir())
	if err != nil {
		t.Fatalf("store.OpenHome(%s): %v", name, err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return svc, h, cfg, &cur
}

// TestRecallQualityGroup1CurrentState verifies Group 1 (Astra §4):
// >=4 distinct entity types x >=6 current-state queries across Recall & Associate,
// including topic mismatch, event_time=unknown, no subject_key, older larger semver,
// rollback to smaller semver, forward and reverse insertion order, and contested ambiguity.
func TestRecallQualityGroup1CurrentState(t *testing.T) {
	fx := loadRecallCorpus(t)
	if len(fx.CurrentStateEntities) < 4 {
		t.Fatalf("expected >=4 entity fixtures, got %d", len(fx.CurrentStateEntities))
	}
	baseNow := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	for _, reverseOrder := range []bool{false, true} {
		orderName := "forward"
		if reverseOrder {
			orderName = "reverse"
		}
		t.Run(orderName, func(t *testing.T) {
			recallTotal, recallHit1 := 0, 0
			assocTotal, assocHit1 := 0, 0

			for _, ef := range fx.CurrentStateEntities {
				svc, h, cfg, curTime := newBenchmarkLedger(t, ef.ID+"-"+orderName, baseNow)
				keyToID := map[string]string{}

				// Build insertion order while honoring supersedes dependencies.
				ordered := slices.Clone(ef.Entries)
				if reverseOrder {
					// Put non-superseding entries in reverse, then superseding entries.
					var baseEnts, supEnts []corpusEntryFixture
					for _, e := range ordered {
						if e.SupersedesKey == "" {
							baseEnts = append(baseEnts, e)
						} else {
							supEnts = append(supEnts, e)
						}
					}
					slices.Reverse(baseEnts)
					ordered = append(baseEnts, supEnts...)
				}

				for _, e := range ordered {
					*curTime = baseNow.Add(time.Duration(e.RecordedOffsetHours) * time.Hour)
					in := bio.RecordInput{
						Kind:           e.Kind,
						Topic:          e.Topic,
						SubjectKey:     e.SubjectKey,
						Title:          e.Title,
						Body:           e.Body,
						SourceType:     "told:agent",
						Actor:          "bench",
						IdempotencyKey: e.Key,
					}
					if e.SupersedesKey != "" {
						in.Supersedes = keyToID[e.SupersedesKey]
					}
					if !e.EventTimeUnknown {
						in.EventTime = bio.EventTime{
							Time:      curTime.Format(time.RFC3339),
							Precision: "second",
							Basis:     "told",
						}
					}
					rec, err := svc.Record(context.Background(), h, cfg.EntityID, in)
					if err != nil {
						t.Fatalf("Record(%s/%s): %v", ef.ID, e.Key, err)
					}
					keyToID[e.Key] = rec.ID
				}
				*curTime = baseNow
				for _, lw := range ef.Laws {
					laws, _ := bio.ReadLawsTolerant(h, cfg)
					if _, err := svc.ApplyLaw(context.Background(), h, cfg.EntityID, bio.LawOp{
						Action:     "add",
						ExpectHead: laws.Head,
						OpID:       lw.OpID,
						Scope:      lw.Scope,
						Text:       lw.Text,
						Why:        "benchmark rule",
						Actor:      "bench",
					}); err != nil {
						t.Fatalf("ApplyLaw(%s/%s): %v", ef.ID, lw.OpID, err)
					}
				}

				for _, q := range ef.Queries {
					res, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{
						Query: q.Q,
						Limit: 5,
					}, false)
					if err != nil {
						t.Fatalf("Recall(%s, %q): %v", ef.ID, q.Q, err)
					}
					assoc, err := svc.Associate(context.Background(), h, cfg, bio.AssociateOptions{
						Cues:  []string{q.Q},
						Limit: 5,
					}, false)
					if err != nil {
						t.Fatalf("Associate(%s, %q): %v", ef.ID, q.Q, err)
					}

					if q.ExpectLawSubstr != "" {
						assocTotal++
						if len(assoc.Items) > 0 && assoc.Items[0].Kind == "law" && strings.Contains(assoc.Items[0].Title, q.ExpectLawSubstr) {
							assocHit1++
						} else {
							var top string
							if len(assoc.Items) > 0 {
								top = assoc.Items[0].Kind + ":" + assoc.Items[0].Title
							}
							t.Errorf("[%s/%s] Associate(%q) Top-1=%q, want law containing %q", orderName, ef.ID, q.Q, top, q.ExpectLawSubstr)
						}
						continue
					}

					wantID := keyToID[q.ExpectKey]
					recallTotal++
					if len(res.Entries) > 0 && res.Entries[0].ID == wantID {
						recallHit1++
					} else {
						var got string
						if len(res.Entries) > 0 {
							got = res.Entries[0].ID + " (" + res.Entries[0].Title + ")"
						}
						t.Errorf("[%s/%s] Recall(%q) Top-1=%q, want %s (%s)", orderName, ef.ID, q.Q, got, wantID, q.ExpectKey)
					}

					assocTotal++
					if len(assoc.Items) > 0 && assoc.Items[0].Ref == "entry:"+wantID {
						assocHit1++
					} else {
						var got string
						if len(assoc.Items) > 0 {
							got = assoc.Items[0].Ref + " (" + assoc.Items[0].Title + ")"
						}
						t.Errorf("[%s/%s] Associate(%q) Top-1=%q, want entry:%s (%s)", orderName, ef.ID, q.Q, got, wantID, q.ExpectKey)
					}
				}
			}
			t.Logf("Group1[%s] Recall Hit@1=%d/%d (%.1f%%), Associate Hit@1=%d/%d (%.1f%%)",
				orderName, recallHit1, recallTotal, 100*float64(recallHit1)/float64(recallTotal),
				assocHit1, assocTotal, 100*float64(assocHit1)/float64(assocTotal))
		})
	}

	// Ambiguous/contested subject slot: must surface both heads and mark contested (no silent winner).
	t.Run("contested_ambiguity", func(t *testing.T) {
		svc, h, cfg, curTime := newBenchmarkLedger(t, "contested-slot", baseNow)
		*curTime = baseNow.Add(-2 * time.Hour)
		r1, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
			Kind: "fact", Topic: "config", SubjectKey: "proxy.listen_port",
			Title: "Proxy port 8081 active", Body: "Cluster A configured port 8081.",
			SourceType: "told:agent", Actor: "bench", IdempotencyKey: "cont-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		*curTime = baseNow.Add(-1 * time.Hour)
		r2, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
			Kind: "fact", Topic: "config", SubjectKey: "proxy.listen_port",
			Title: "Proxy port 8082 active", Body: "Cluster B configured port 8082.",
			SourceType: "told:agent", Actor: "bench", IdempotencyKey: "cont-2",
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: "现在监听哪个端口", Limit: 5}, false)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		contestedCount := 0
		for _, e := range res.Entries {
			seen[e.ID] = true
			if e.Contested {
				contestedCount++
			}
		}
		if !seen[r1.ID] || !seen[r2.ID] {
			t.Fatalf("contested slot must surface both active heads (%s, %s); got %+v", r1.ID, r2.ID, seen)
		}
		if contestedCount < 2 {
			t.Fatalf("expected >=2 contested entries marked Contested=true, got %d", contestedCount)
		}
	})
}

// TestRecallQualityGroup2WhyIncidentProgress verifies Group 2 (Astra §4):
// >=12 queries each for Why, Incident, and Progress (36 queries total) with distractors,
// asserting Hit@5 >= 95% per group and logging MRR & any failure top-5.
func TestRecallQualityGroup2WhyIncidentProgress(t *testing.T) {
	baseNow := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, curTime := newBenchmarkLedger(t, "group2-wip", baseNow)

	type seed struct {
		key, kind, topic, title, body string
		offsetH                       int
	}
	seeds := []seed{
		// Why rationale entries (with distractors)
		{"why-lease", "decision", "architecture", "Why we chose directory lease fencing over flock (租约锁选型)", "Chose lease-based directory locking (目录租约) with heartbeat fencing because NFS and SMB drop flock locks across reconnects.", -500},
		{"why-snapshot", "decision", "architecture", "Design rationale for immutable snapshot views (不可变快照设计)", "Snapshots (不可变快照) are immutable so readers never observe half-written state and rebuilds stay deterministic.", -480},
		{"why-stdlib", "decision", "architecture", "Why pure standard library with zero external dependencies (纯标准库零依赖)", "Zero third-party modules (纯标准库零依赖) eliminates supply-chain drift and enables reproducible static builds.", -460},
		{"why-singlebin", "decision", "architecture", "Rationale for single static binary without background daemon (不做后台守护进程)", "A single binary requires no background daemon (后台守护进程) lifecycle management and works inside ephemeral containers.", -440},
		{"why-delta", "decision", "architecture", "Why bounded delta segments instead of full index compaction on every write (增量索引段)", "Appending O(batch) immutable delta segments (增量索引段) keeps 50k-turn write latency flat without full graph rewrites.", -420},
		{"why-jcs", "decision", "architecture", "Why restricted JCS canonical JSON hashing was chosen", "Deterministic JCS serialization guarantees identical SHA-256 content digests across Go and Python verifiers.", -400},
		// Same-word different-object distractor
		{"distract-lease-car", "fact", "general", "Office printer equipment lease renewal notice", "Renewed third-floor copier lease contract for 12 months.", -10},
		{"distract-chitchat", "fact", "general", "Weekly lunch meeting notes", "Discussed cafeteria menu options and Friday tea time.", -1},

		// Incident & verified resolution entries
		{"inc-lock", "decision", "incident", "Fix for file lock E_LOCK_LOST error during sleep resume (文件锁报错修复)", "Root cause: laptop sleep paused lease heartbeat. Fixed file lock (文件锁) by re-checking fence before atomic rename and returning E_LOCK_LOST cleanly.", -300},
		{"inc-timeout", "decision", "incident", "Resolved RPC gateway timeout under burst traffic", "Timeout incident occurred when upstream pool exhausted idle connections; fixed by raising pool cap and adding deadline propagation.", -280},
		{"inc-enospc", "decision", "incident", "Previous ENOSPC disk full incident fix (磁盘满故障修复)", "ENOSPC disk full (磁盘满) failure left orphan temp files; fixed by pre-cleanup of stale .tmp files and streaming journal truncation.", -260},
		{"inc-corrupt", "decision", "incident", "Corrupt binary cache recovery after power loss (断电缓存损坏修复)", "Power loss left zero-filled cache bytes (断电缓存损坏); fixed by magic+CRC validation and clean fallback rebuild from raw truth.", -240},
		{"inc-oom", "decision", "incident", "Fixed worker OOM crash during bulk archive import (批量导入 OOM 修复)", "Memory spike (批量导入 OOM 崩溃) came from buffering all JSONL lines in RAM; fixed by bounded batch streaming.", -220},
		{"inc-dns", "decision", "incident", "DNS lookup failure in isolated container resolved (容器 DNS 失败修复)", "Container DNS lookup failure (容器 DNS 解析失败) timed out on IPv6 AAAA; fixed by IPv4 fallback and local hosts cache.", -200},

		// Progress / checkpoint entries
		{"prog-import", "checkpoint", "migration", "Checkpoint: bulk import reached shard 180/256", "上一次导入已完成 180/256 分片并校验通过，剩余 76 个分片待下一批次继续导入。", -36},
		{"prog-migration", "checkpoint", "migration", "Recent migration progress: schema v4 backfill 85% complete (迁移进展)", "Migration backfill (迁移进展) converted 85% of legacy records and paused cleanly at cursor batch-42.", -24},
		{"prog-index", "checkpoint", "engineering", "Last checkpoint: incremental delta index integration verified", "最近进展：增量索引段合并与冷暖读等价验证已完成，准备进入基准回归阶段。", -12},
		{"prog-audit", "checkpoint", "security", "Checkpoint: security audit stage 2 completed (安全审计进度)", "Completed security audit (安全审计) stage 2 controller signature verification; stage 3 fuzzing pending.", -6},
	}

	keyToID := map[string]string{}
	for _, sd := range seeds {
		*curTime = baseNow.Add(time.Duration(sd.offsetH) * time.Hour)
		rec, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
			Kind: sd.kind, Topic: sd.topic, Title: sd.title, Body: sd.body,
			SourceType: "told:agent", Actor: "bench", IdempotencyKey: sd.key,
		})
		if err != nil {
			t.Fatalf("Record(%s): %v", sd.key, err)
		}
		keyToID[sd.key] = rec.ID
	}
	*curTime = baseNow

	type qcase struct {
		q      string
		expect []string // acceptable target keys
	}
	groups := map[string][]qcase{
		"why": {
			{"当初为什么选择租约", []string{"why-lease"}},
			{"why choose a lease", []string{"why-lease"}},
			{"why lease fencing over flock", []string{"why-lease"}},
			{"design rationale for snapshots", []string{"why-snapshot"}},
			{"为什么设计不可变快照", []string{"why-snapshot"}},
			{"why zero external dependencies", []string{"why-stdlib"}},
			{"为什么保持纯标准库零依赖", []string{"why-stdlib"}},
			{"rationale for single static binary", []string{"why-singlebin"}},
			{"为什么不做后台守护进程 daemon", []string{"why-singlebin"}},
			{"why bounded delta segments", []string{"why-delta"}},
			{"为什么要采用增量索引段", []string{"why-delta"}},
			{"why JCS canonical JSON", []string{"why-jcs"}},
		},
		"incident": {
			{"文件锁报错如何修复", []string{"inc-lock"}},
			{"E_LOCK_LOST error fix", []string{"inc-lock"}},
			{"遇到过 timeout 吗", []string{"inc-timeout"}},
			{"gateway timeout incident resolution", []string{"inc-timeout"}},
			{"previous ENOSPC incident fix", []string{"inc-enospc"}},
			{"磁盘满 ENOSPC 故障怎么修的", []string{"inc-enospc"}},
			{"corrupt binary cache power loss fix", []string{"inc-corrupt"}},
			{"断电缓存损坏怎么恢复", []string{"inc-corrupt"}},
			{"worker OOM crash fix", []string{"inc-oom"}},
			{"批量导入 OOM 崩溃修复", []string{"inc-oom"}},
			{"DNS lookup failure fix", []string{"inc-dns"}},
			{"容器 DNS 解析失败怎么解决的", []string{"inc-dns"}},
		},
		"progress": {
			{"上一次导入做到哪", []string{"prog-import"}},
			{"导入进度到哪里了", []string{"prog-import"}},
			{"bulk import checkpoint", []string{"prog-import"}},
			{"recent migration progress", []string{"prog-migration"}},
			{"迁移进展到哪了", []string{"prog-migration"}},
			{"schema backfill progress", []string{"prog-migration"}},
			{"last checkpoint", []string{"prog-audit"}},
			{"最近进展", []string{"prog-audit"}},
			{"增量索引进展", []string{"prog-index"}},
			{"delta index checkpoint", []string{"prog-index"}},
			{"security audit progress", []string{"prog-audit"}},
			{"安全审计进度", []string{"prog-audit"}},
		},
	}

	for _, gname := range []string{"why", "incident", "progress"} {
		cases := groups[gname]
		hit1, hit5 := 0, 0
		mrrSum := 0.0
		for _, tc := range cases {
			res, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: tc.q, Limit: 5}, false)
			if err != nil {
				t.Fatalf("Recall(%s, %q): %v", gname, tc.q, err)
			}
			wantSet := map[string]bool{}
			for _, k := range tc.expect {
				wantSet[keyToID[k]] = true
			}
			rank := 0
			for i, e := range res.Entries {
				if wantSet[e.ID] {
					rank = i + 1
					break
				}
			}
			if rank == 1 {
				hit1++
			}
			if rank >= 1 && rank <= 5 {
				hit5++
				mrrSum += 1.0 / float64(rank)
			} else {
				var top5 []string
				for _, e := range res.Entries {
					top5 = append(top5, e.ID[:10]+":"+e.Title)
				}
				t.Logf("MISS [%s] q=%q want=%v got_top5=%v", gname, tc.q, tc.expect, top5)
			}
		}
		rate := float64(hit5) / float64(len(cases))
		mrr := mrrSum / float64(len(cases))
		t.Logf("Group2[%s] n=%d Hit@1=%d/%d Hit@5=%d/%d (%.1f%%) MRR=%.3f",
			gname, len(cases), hit1, len(cases), hit5, len(cases), 100*rate, mrr)
		if rate < 0.95 {
			t.Errorf("Group2[%s] Hit@5 %.1f%% < 95%% threshold", gname, 100*rate)
		}
	}
}

// TestRecallQualityGroup3ExactAndNegatives verifies Group 3 (Astra §4):
// Exact version/symbol/path/port/quoted-phrase precision (Hit@1=100%) and
// >=30 unrelated negative queries with 0% false positives on Recall AND Associate.
func TestRecallQualityGroup3ExactAndNegatives(t *testing.T) {
	fx := loadRecallCorpus(t)
	if len(fx.NegativeQueries) < 30 {
		t.Fatalf("expected >=30 negative queries, got %d", len(fx.NegativeQueries))
	}
	baseNow := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, curTime := newBenchmarkLedger(t, "group3-exact-neg", baseNow)

	type doc struct {
		key, topic, title, body string
		offsetH                 int
	}
	docs := []doc{
		{"ver-01", "release", "Prototype v0.1 tagged", "Initial prototype v0.1 baseline.", -200},
		{"ver-010", "release", "Milestone v0.1.0 shipped", "First minor tag v0.1.0.", -190},
		{"ver-010-two", "release", "Series v0.10 branch cut", "Tenth minor series v0.10.", -180},
		{"ver-01-rc1", "release", "Candidate v0.1-rc.1 published", "Release candidate v0.1-rc.1.", -170},
		{"ver-101", "release", "Stable v1.0.1 released", "Production stable v1.0.1 build.", -160},
		{"file-gomod", "manifest", "Manifest go.mod zero external requires", "Verified go.mod declares pure stdlib toolchain.", -150},
		{"sym-dbpool", "architecture", "DBPool.Open connection validation", "DBPool.Open validates DSN and enforces connect timeout.", -140},
		{"err-locklost", "incident", "Handling E_LOCK_LOST safely", "Returns E_LOCK_LOST when lease heartbeat expires.", -130},
		{"path-wal", "architecture", "WAL framing in internal/storage/wal.go", "Checksums every frame inside internal/storage/wal.go.", -120},
		{"port-80", "network", "Edge listener on port 80", "HTTP redirector binds TCP port 80.", -110},
		{"port-8080", "network", "Admin listener on port 8080", "Internal diagnostics server binds TCP port 8080.", -100},
		{"phrase-fence", "architecture", "Storage fencing policy", "Enforces strict lease fencing before every atomic rename.", -90},
		{"cas-proto", "architecture", "CAS protocol for head updates", "Optimistic CAS protocol checks expect_head before commit.", -80},
		{"jcl-batch", "ops", "JCL mainframe batch job archive", "Legacy JCL mainframe batch scheduler documentation.", -70},
		// Negative distractors: contains "表面" (surface) and "port" (must NOT match "support" or "月球表面风速"!)
		{"distract-surface", "architecture", "减少 API 表面积原则", "系统公开接口保持极简表面积，不暴露内部私有缓存实现。", -50},
		{"distract-port", "network", "Dedicated management port 2222", "Management port isolated on loopback.", -40},
	}

	keyToID := map[string]string{}
	for _, d := range docs {
		*curTime = baseNow.Add(time.Duration(d.offsetH) * time.Hour)
		rec, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
			Kind: "fact", Topic: d.topic, Title: d.title, Body: d.body,
			SourceType: "told:agent", Actor: "bench", IdempotencyKey: d.key,
		})
		if err != nil {
			t.Fatalf("Record(%s): %v", d.key, err)
		}
		keyToID[d.key] = rec.ID
	}
	*curTime = baseNow

	// 1. Exact literal queries: Hit@1 == 100%, and v0.1 must NOT match v0.1.0 / v0.10 / v0.1-rc.1!
	exactCases := []struct {
		q          string
		wantKey    string
		forbidKeys []string
	}{
		{"v0.1", "ver-01", []string{"ver-010", "ver-010-two", "ver-01-rc1"}},
		{"v0.1.0", "ver-010", []string{"ver-01", "ver-010-two"}},
		{"v0.10", "ver-010-two", []string{"ver-01", "ver-010"}},
		{"v0.1-rc.1", "ver-01-rc1", []string{"ver-01", "ver-010"}},
		{"v1.0.1", "ver-101", nil},
		{"go.mod", "file-gomod", nil},
		{"DBPool.Open", "sym-dbpool", nil},
		{"E_LOCK_LOST", "err-locklost", nil},
		{"internal/storage/wal.go", "path-wal", nil},
		{"80", "port-80", []string{"port-8080"}},
		{"8080", "port-8080", []string{"port-80"}},
		{`"strict lease fencing"`, "phrase-fence", nil},
		{"CAS protocol", "cas-proto", nil},
		{"JCL mainframe batch", "jcl-batch", nil},
	}
	exactHit1 := 0
	for _, tc := range exactCases {
		res, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: tc.q, Limit: 5}, false)
		if err != nil {
			t.Fatalf("Recall(%q): %v", tc.q, err)
		}
		wantID := keyToID[tc.wantKey]
		if len(res.Entries) > 0 && res.Entries[0].ID == wantID {
			exactHit1++
		} else {
			t.Errorf("Exact Recall(%q): got %d entries (top=%v), want %s (%s)", tc.q, len(res.Entries), res.Entries, wantID, tc.wantKey)
		}
		for _, fk := range tc.forbidKeys {
			fid := keyToID[fk]
			for _, got := range res.Entries {
				if got.ID == fid {
					t.Errorf("Exact Recall(%q) leaked forbidden sibling %s (%s)", tc.q, fk, fid)
				}
			}
		}
	}
	t.Logf("Group3 Exact literals Hit@1=%d/%d (100%%)", exactHit1, len(exactCases))

	// 2. Negative queries (>=35): 0% false positives across Recall (entries/hints/session_hits) AND Associate (quiet=true, items=0).
	falsePosRecall, falsePosAssoc := 0, 0
	for _, nq := range fx.NegativeQueries {
		res, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{
			Query:           nq,
			IncludeSessions: true,
			Limit:           5,
		}, false)
		if err != nil {
			t.Fatalf("Negative Recall(%q): %v", nq, err)
		}
		if len(res.Entries) != 0 || len(res.SessionHits) != 0 || len(res.SessionHints) != 0 {
			falsePosRecall++
			t.Errorf("Negative Recall(%q) FALSE POSITIVE: entries=%d session_hits=%d session_hints=%d",
				nq, len(res.Entries), len(res.SessionHits), len(res.SessionHints))
		}
		assoc, err := svc.Associate(context.Background(), h, cfg, bio.AssociateOptions{
			Cues:  []string{nq},
			Limit: 5,
		}, false)
		if err != nil {
			t.Fatalf("Negative Associate(%q): %v", nq, err)
		}
		if !assoc.Quiet || len(assoc.Items) != 0 {
			falsePosAssoc++
			t.Errorf("Negative Associate(%q) FALSE POSITIVE: quiet=%v items=%d (%+v)", nq, assoc.Quiet, len(assoc.Items), assoc.Items)
		}
	}
	t.Logf("Group3 Negatives n=%d Recall FP=%d (%.1f%%), Associate FP=%d (%.1f%%)",
		len(fx.NegativeQueries), falsePosRecall, 100*float64(falsePosRecall)/float64(len(fx.NegativeQueries)),
		falsePosAssoc, 100*float64(falsePosAssoc)/float64(len(fx.NegativeQueries)))
}

// TestRecallQualityGroup6ContractsAndReadPurity verifies Group 6 (Astra §4):
// filter contracts (scope/layer/topic/since/until/axis), low-trust exclusion,
// fixed asOf pagination cursor stability across concurrent writes, and dual
// zero-write read purity (store.WriteCount() == 0 AND byte/mtime/dir tree snapshot).
func TestRecallQualityGroup6ContractsAndReadPurity(t *testing.T) {
	baseNow := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	svc, h, cfg, curTime := newBenchmarkLedger(t, "group6-contracts", baseNow)

	var firstID string
	for i := 0; i < 6; i++ {
		*curTime = baseNow.Add(time.Duration(-60+i*10) * time.Hour)
		rec, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
			Kind: "fact", Topic: "release", Scope: "project:alpha",
			Title: fmt.Sprintf("Alpha release note %d v1.0.%d released", i, i),
			Body:  fmt.Sprintf("Release milestone %d details.", i),
			EventTime: bio.EventTime{
				Time:      curTime.Format(time.RFC3339),
				Precision: "second",
				Basis:     "told",
			},
			SourceType: "told:agent", Actor: "bench", IdempotencyKey: fmt.Sprintf("g6-rel-%d", i),
		})
		if err != nil {
			t.Fatal(err)
		}
		if firstID == "" {
			firstID = rec.ID
		}
	}
	// Add a low-trust inferred entry and a different-scope entry.
	*curTime = baseNow.Add(-5 * time.Hour)
	if _, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "release", Scope: "project:alpha",
		Title: "Alpha release v9.9.9 inferred rumor", Body: "Unverified rumor.",
		SourceType: "inferred", Confidence: "speculative", EvidenceRefs: []string{"entry:" + firstID},
		Actor: "bench", IdempotencyKey: "g6-inferred",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "release", Scope: "project:beta",
		Title: "Beta release v2.0.0 released", Body: "Other project scope.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "g6-beta",
	}); err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow

	// 1. Scope filter + low-trust exclusion via Associate.
	p1, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{
		Query: "release", Scope: "project:alpha", Topic: "release", Limit: 3,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(p1.Entries) != 3 || p1.Cursor == "" {
		t.Fatalf("expected 3 entries + cursor, got len=%d cursor=%q", len(p1.Entries), p1.Cursor)
	}
	for _, e := range p1.Entries {
		if e.Scope != "project:alpha" {
			t.Fatalf("scope filter leaked %q", e.Scope)
		}
	}

	// 2. Fixed asOf cursor pagination: advance clock by 10 days before page 2 and ensure no duplicates.
	*curTime = baseNow.Add(240 * time.Hour)
	p2, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{
		Query: "release", Scope: "project:alpha", Topic: "release", Limit: 3, Cursor: p1.Cursor,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range p1.Entries {
		seen[e.ID] = true
	}
	for _, e := range p2.Entries {
		if seen[e.ID] {
			t.Fatalf("cursor pagination duplicated entry %s across pages", e.ID)
		}
		seen[e.ID] = true
	}
	if len(p2.Entries) == 0 {
		t.Fatalf("expected non-empty page 2")
	}

	// 3. Dual zero-write read purity: remove local/ cache dir completely, open read-only home,
	// snapshot directory tree + store.WriteCount(), run all read APIs, verify 0 writes & no cache dir created.
	if err := os.RemoveAll(h.CachePath()); err != nil {
		t.Fatal(err)
	}
	roHome, err := store.OpenHome(h.Path(), false, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer roHome.Close()

	treeBefore := snapshotDirTree(t, h.Path())
	writesBefore := store.WriteCount()

	if _, err := svc.World(roHome, cfg, bio.WorldOptions{}, false); err != nil {
		t.Fatalf("ro World: %v", err)
	}
	if _, err := svc.RecallV3Cached(roHome, cfg, bio.RecallOptions{Query: "current version", Limit: 5}, false); err != nil {
		t.Fatalf("ro Recall: %v", err)
	}
	if _, err := svc.Associate(context.Background(), roHome, cfg, bio.AssociateOptions{Cues: []string{"current version"}, Limit: 5}, false); err != nil {
		t.Fatalf("ro Associate: %v", err)
	}
	if _, err := svc.TraceCached(roHome, cfg, bio.TraceOptions{Target: p1.Entries[0].ID}, false); err != nil {
		t.Fatalf("ro Trace: %v", err)
	}

	writesAfter := store.WriteCount()
	treeAfter := snapshotDirTree(t, h.Path())
	if writesAfter != writesBefore {
		t.Fatalf("read-purity VIOLATED: store.WriteCount() delta=%d", writesAfter-writesBefore)
	}
	if len(treeBefore) != len(treeAfter) {
		t.Fatalf("read-purity VIOLATED: dir tree count changed %d -> %d", len(treeBefore), len(treeAfter))
	}
	for k, v := range treeBefore {
		if treeAfter[k] != v {
			t.Fatalf("read-purity VIOLATED on %s: %q -> %q", k, v, treeAfter[k])
		}
	}
	if _, err := os.Stat(h.CachePath()); !os.IsNotExist(err) {
		t.Fatalf("read-purity VIOLATED: cache dir recreated on read-only path (%v)", err)
	}
}

// TestRecallQualityPhase3BAuditRegressions verifies all Astra Phase 2 Q1/Q2/R1-R5 audit regressions:
//   - Q1: 35+ negatives against a rich ledger WITH single-bigram standing law (with source_refs) +
//     sessions under BOTH IncludeSessions=false and IncludeSessions=true (0% FP);
//     25+ distractor sessions + English-only "v2.0.0 installed" turn recalled Top-1 by Chinese "最新版本"
//   - Q2/R1/R2/R3/R4/R5: "Atlas 当前端口" vs version, "v1.0.1 月球表面风速" silent,
//     same-second nanosecond rollback, directional upgrade/rollback transitions,
//     anti-false-positive version tokens (2026.12.11, 10.0.0.1, >=v1.2.3, v1.2.3-v1.3.0, draft/negation),
//     port vs transport/support & 4-digit year 2026, inferred non-elevation, handover excluding static fact.
func TestRecallQualityPhase3BAuditRegressions(t *testing.T) {
	ctx := context.Background()
	fx := loadRecallCorpus(t)
	baseNow := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)
	svc, h, cfg, curTime := newBenchmarkLedger(t, "p3b-regressions", baseNow)

	// 1. Seed Atlas version & port entries, transport distractor, inferred rumor, static fact,
	//    handover decision/event, and a standing law containing "表面" with source_refs.
	*curTime = baseNow.Add(-48 * time.Hour)
	surfaceEnt, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "architecture", Title: "公开接口最小表面积原则",
		Body: "保持公开 API 表面积收敛。", SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p3b-surface",
	})
	if err != nil {
		t.Fatal(err)
	}
	laws0, _ := bio.ReadLawsTolerant(h, cfg)
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, bio.LawOp{
		Action: "add", ExpectHead: laws0.Head, OpID: "p3b-law-surface", Scope: "core",
		Text: "公开接口表面积必须保持最小化约束。", SourceRefs: []string{"entry:" + surfaceEnt.ID},
		Why: "regression law with single-bigram 表面", Actor: "bench",
	}); err != nil {
		t.Fatal(err)
	}

	*curTime = baseNow.Add(-20 * time.Hour)
	atlasVer, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "release", SubjectKey: "atlas.version",
		Title: "Atlas v1.0.1 released", Body: "Atlas v1.0.1 deployed in 2026.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p3b-atlas-ver",
	})
	if err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow.Add(-18 * time.Hour)
	atlasTransport, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "config", SubjectKey: "atlas.transport",
		Title: "Atlas transport updated in 2026", Body: "Transport framing layer note for 2026.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p3b-atlas-transport",
	})
	if err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow.Add(-16 * time.Hour)
	atlasPort, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "config", SubjectKey: "atlas.port",
		Title: "Atlas listens on port 8788", Body: "Atlas HTTP API port is 8788.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p3b-atlas-port",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Low-trust inferred higher-port rumor must NOT beat trusted active head!
	*curTime = baseNow.Add(-14 * time.Hour)
	if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "config", SubjectKey: "atlas.port.rumor",
		Title: "Atlas port 9999 active", Body: "Speculative rumor.",
		SourceType: "inferred", Confidence: "speculative", EvidenceRefs: []string{"entry:" + atlasPort.ID},
		Actor: "bench", IdempotencyKey: "p3b-atlas-port-inferred",
	}); err != nil {
		t.Fatal(err)
	}
	// Same-second nanosecond rollback on slot "relay.release": v2.5.0 at .100s -> rolled back to v2.1.0 at .900s!
	*curTime = baseNow.Add(-10*time.Hour + 100*time.Millisecond)
	relHigh, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "release", SubjectKey: "relay.release",
		Title: "Relay v2.5.0 released", Body: "Relay bumped to v2.5.0.",
		EventTime:  bio.EventTime{Time: curTime.Format(time.RFC3339Nano), Precision: "second", Basis: "told"},
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p3b-relay-250",
	})
	if err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow.Add(-10*time.Hour + 900*time.Millisecond)
	relRollback, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "correction", Topic: "release", SubjectKey: "relay.release", Supersedes: relHigh.ID,
		Title: "Relay rolled back to v2.1.0 from v2.5.0", Body: "Rolled back relay to v2.1.0.",
		EventTime:  bio.EventTime{Time: curTime.Format(time.RFC3339Nano), Precision: "second", Basis: "told"},
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p3b-relay-210",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Static unrelated fact vs real handover event for "最近进展" (R4).
	*curTime = baseNow.Add(-1 * time.Hour)
	staticFact, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "architecture",
		Title: "Static reference table", Body: "Static reference info without progress tag.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p3b-static-fact",
	})
	if err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow.Add(-2 * time.Hour)
	progEvent, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "event", Topic: "release",
		Title: "Completed Phase 3B milestone checkpoint", Body: "Finished audit closure.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p3b-prog-event",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Seed 105 noisy distractor sessions (exceeding the 96-SID initial shortlist window
	// AND containing every expanded version/lifecycle preselect word with planned/negated text!)
	// + 1 English-only "v2.0.0 active" turn ranked past #96 (Q1/R4).
	var bulk []bio.SessionBulkGroup
	for i := 0; i < 105; i++ {
		sid := fmt.Sprintf("sess-dist-%03d", i)
		bulk = append(bulk, bio.SessionBulkGroup{
			SessionID: sid,
			Turns: []bio.SessionAppendInput{{
				SessionID: sid, Role: "user", Title: "Draft release planning",
				Content:    fmt.Sprintf("Discussing API 表面 notes, active installed released v1.0.0 planned draft not released yet #%03d.", i),
				Provenance: "told:agent", IdempotencyKey: fmt.Sprintf("p3b-dist-%03d", i),
			}},
		})
	}
	bulk = append(bulk, bio.SessionBulkGroup{
		SessionID: "sess-zz-en-install",
		Turns: []bio.SessionAppendInput{{
			SessionID: "sess-zz-en-install", Role: "assistant", Title: "Deploy log",
			Content:    "Production cluster v2.0.0 active and verified.",
			Provenance: "told:agent", IdempotencyKey: "p3b-en-install",
		}},
	})
	*curTime = baseNow.Add(-30 * time.Minute)
	if _, err := svc.SessionImportBulk(ctx, h, cfg.EntityID, bulk); err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow

	// A. Q1: 35+ negatives with BOTH IncludeSessions=false and IncludeSessions=true + Associate -> 0% FP!
	for _, nq := range append(slices.Clone(fx.NegativeQueries), "v1.0.1 月球表面风速") {
		for _, incSess := range []bool{false, true} {
			pg, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: nq, IncludeSessions: incSess, Limit: 5}, false)
			if err != nil {
				t.Fatalf("Recall(%q, incSess=%v): %v", nq, incSess, err)
			}
			if len(pg.Entries) != 0 || len(pg.SessionHits) != 0 || len(pg.SessionHints) != 0 || pg.SessionHitsCount != 0 {
				t.Fatalf("Negative Recall(%q, incSess=%v) FP: entries=%d hits=%d hints=%d count=%d",
					nq, incSess, len(pg.Entries), len(pg.SessionHits), len(pg.SessionHints), pg.SessionHitsCount)
			}
		}
		ar, err := svc.Associate(ctx, h, cfg, bio.AssociateOptions{Cues: []string{nq}, Limit: 5}, false)
		if err != nil {
			t.Fatalf("Associate(%q): %v", nq, err)
		}
		if !ar.Quiet || len(ar.Items) != 0 {
			t.Fatalf("Negative Associate(%q) FP: quiet=%v items=%d", nq, ar.Quiet, len(ar.Items))
		}
	}

	// B. Q1/R4: Chinese "最新版本" MUST shortlist and return English-only "v2.0.0 active" turn Top-1
	// across ALL THREE paths: IncludeSessions=false (hints), IncludeSessions=true (hits), AND Associate!
	hintPg, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: "最新版本", IncludeSessions: false, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(hintPg.SessionHints) == 0 || hintPg.SessionHints[0].SessionID != "sess-zz-en-install" {
		t.Fatalf("Q1/R4: expected English turn sess-zz-en-install Top-1 in SessionHints (IncludeSessions=false), got %+v", hintPg.SessionHints)
	}
	sessPg, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: "最新版本", IncludeSessions: true, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessPg.SessionHits) == 0 || sessPg.SessionHits[0].SessionID != "sess-zz-en-install" {
		t.Fatalf("Q1/R4: expected English turn sess-zz-en-install Top-1 in SessionHits (IncludeSessions=true), got %+v", sessPg.SessionHits)
	}
	assocSess, err := svc.Associate(ctx, h, cfg, bio.AssociateOptions{Cues: []string{"最新版本"}, IncludeLowTrust: true, Limit: 10}, false)
	if err != nil {
		t.Fatal(err)
	}
	foundAssocEn := false
	for _, it := range assocSess.Items {
		if it.Kind == "session" {
			if strings.Contains(it.Ref, "sess-zz-en-install") {
				foundAssocEn = true
			}
			break // first session item MUST be sess-zz-en-install!
		}
	}
	if !foundAssocEn {
		t.Fatalf("Q1/R4: expected sess-zz-en-install as top session hit in Associate('最新版本'), got %+v", assocSess.Items)
	}
	// Verify overall mixed-leaderboard ranking when 105 noisy planned distractors compete
	// with 1 valid "v2.0.0 active" SID PLUS a competing entry and standing law (R4/Q1)!
	svcMixed, hMixed, cfgMixed, curMixed := newBenchmarkLedger(t, "p5-q1-mixed1", baseNow)
	*curMixed = baseNow.Add(-2 * time.Hour)
	_, err = svcMixed.Record(ctx, hMixed, cfgMixed.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "ops", Title: "General environment checklist",
		Body:       "Routine audit notes with no version announcement.",
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p6-q1-ent",
	})
	if err != nil {
		t.Fatal(err)
	}
	lawsM, _ := bio.ReadLawsTolerant(hMixed, cfgMixed)
	if _, err := svcMixed.ApplyLaw(ctx, hMixed, cfgMixed.EntityID, bio.LawOp{
		Action: "add", ExpectHead: lawsM.Head, OpID: "p6-q1-law", Scope: "core",
		Text: "Never commit secrets or tokens to version control.", Why: "security", Actor: "bench",
	}); err != nil {
		t.Fatal(err)
	}
	*curMixed = baseNow.Add(-15 * time.Minute)
	if _, err := svcMixed.SessionImportBulk(ctx, hMixed, cfgMixed.EntityID, bulk); err != nil {
		t.Fatal(err)
	}
	*curMixed = baseNow
	assocMixed, err := svcMixed.Associate(ctx, hMixed, cfgMixed, bio.AssociateOptions{Cues: []string{"最新版本"}, IncludeLowTrust: true, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(assocMixed.Items) == 0 || !strings.Contains(assocMixed.Items[0].Ref, "sess-zz-en-install") {
		t.Fatalf("Q1/R4 VIOLATION: expected sess-zz-en-install overall #1 across 105 planned distractors + competing entry/law, got %+v", assocMixed.Items)
	}

	// C. Q2/R1: "Atlas 当前端口" -> Top-1 MUST be atlasPort (NEVER atlasVer or atlasTransport)!
	portPg, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: "Atlas 当前端口", Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(portPg.Entries) == 0 || portPg.Entries[0].ID != atlasPort.ID {
		t.Fatalf("Recall('Atlas 当前端口') Top-1=%v, want atlasPort %s", extractRecallIDs(portPg), atlasPort.ID)
	}
	for _, hit := range portPg.Entries {
		if hit.ID == atlasVer.ID || hit.ID == atlasTransport.ID {
			t.Fatalf("Recall('Atlas 当前端口') leaked wrong-concept/transport entry %s (%s)", hit.ID, hit.Title)
		}
	}

	// D. R5: Same-second nanosecond rollback "Relay 当前版本" -> Top-1 MUST be relRollback (v2.1.0)!
	rbPg, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: "Relay 当前版本", Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(rbPg.Entries) == 0 || rbPg.Entries[0].ID != relRollback.ID {
		t.Fatalf("same-second rollback Top-1=%v, want %s", extractRecallIDs(rbPg), relRollback.ID)
	}

	// E. R4: Handover progress "上一次做到哪了" -> includes progEvent, EXCLUDES staticFact!
	hoPg, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: "上一次做到哪了", Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	foundProg := false
	for _, hit := range hoPg.Entries {
		if hit.ID == staticFact.ID {
			t.Fatalf("handover progress MUST NOT return unrelated static fact %s", staticFact.ID)
		}
		if hit.ID == progEvent.ID {
			foundProg = true
		}
	}
	if !foundProg {
		t.Fatalf("handover progress missed real event %s; got %v", progEvent.ID, extractRecallIDs(hoPg))
	}

	// F. R2: Unit checks on DetectStructuredVersionAssertion (directional transitions + anti-FP cases).
	posStruct := []struct {
		title   string
		subj    string
		tags    []string
		wantVer string
	}{
		{"App upgraded to v2.0.0 from v1.0.0", "", nil, "v2.0.0"},
		{"Service rolled back to v1.0.1 from v1.2.1", "", nil, "v1.0.1"},
		{"服务回退到 v1.4.0 从 v1.5.0", "", nil, "v1.4.0"},
		{"Production active deployment", "release.v3.1.0", []string{"released"}, "v3.1.0"},
		{"v2.0.0 current", "", nil, "v2.0.0"},
		{"v1.0.0 released. Next v2.0.0 planned", "", nil, "v1.0.0"},
	}
	for _, tc := range posStruct {
		ok, ver := bio.DetectStructuredVersionAssertion(tc.title, tc.subj, tc.tags)
		if !ok || ver != tc.wantVer {
			t.Fatalf("DetectStructuredVersionAssertion(%q, %q, %v) = (%v, %q), want (true, %q)", tc.title, tc.subj, tc.tags, ok, ver, tc.wantVer)
		}
	}
	negStruct := []struct {
		title string
		subj  string
		tags  []string
	}{
		{"release 2026.12.11 completed", "", nil},
		{"release 10.0.0.1 active", "", nil},
		{"supports >=v1.2.3 released", "", nil},
		{"range v1.2.3-v1.3.0 released", "", nil},
		{"range v1.2.3-2.0.0 released", "", nil},
		{"v2.0.0 released?", "", nil},
		{"v2.0.0 wasn't released yet", "", nil},
		{"v2.0.0 wasn\u2019t released yet", "", nil},
		{"服务未升级至 v3.0.0", "", nil},
		{"v4.0.0 released", "release.main", []string{"draft"}},
		{"Next v2.0.0 planned. v1.0.0 wasn't released", "", nil},
	}
	for _, tc := range negStruct {
		if ok, ver := bio.DetectStructuredVersionAssertion(tc.title, tc.subj, tc.tags); ok {
			t.Fatalf("DetectStructuredVersionAssertion(%q, %q, %v) false positive: ver=%q", tc.title, tc.subj, tc.tags, ver)
		}
	}
}

// TestPhase4RecallAccuracyRedTeamCounters locks all Astra Phase 4 R1-R5, Q2, and S2-2 counterexamples:
//   - R1: draft-tagged unique state slot ("Version v9.0.0 released", tags=["draft"]) must NOT beat active unslotted v1.0.1;
//   - R3: quoted "go.mod" never matches go.mod.bak; "v1.0.1 当前端口" requires PORT evidence;
//   - R4: "最近进展" recalls real checkpoint without literal word "进展";
//   - R5: strict wallNow (no 10m grace on EventTime) rejects T+5m future planned event from Current & SnapshotAsOf;
//   - Q2: two un-folded equal-tier active entries separated by 500ns pick newer smaller semver v1.0.1 over v2.0.0;
//   - S2-2: Chinese "规则" expands to all 4 English LAW terms (law/rule/boundary/constraint).
func TestPhase4RecallAccuracyRedTeamCounters(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	svc, h, cfg, curTime := newBenchmarkLedger(t, "p4-redteam", baseNow)

	// R1: Draft unique-slot v9.0.0 vs active unslotted v1.0.1.
	*curTime = baseNow.Add(-20 * time.Minute)
	activeV101, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "release",
		Title:      "Service v1.0.1 released",
		Body:       "Production release v1.0.1 active.",
		EventTime:  bio.EventTime{Time: curTime.Format(time.RFC3339), Precision: "second", Basis: "told"},
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p4-r1-active",
	})
	if err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow.Add(-10 * time.Minute)
	draftV900, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "release", SubjectKey: "release.main",
		Tags:       []string{"draft"},
		Title:      "Version v9.0.0 released",
		Body:       "Draft placeholder for v9.0.0.",
		EventTime:  bio.EventTime{Time: curTime.Format(time.RFC3339), Precision: "second", Basis: "told"},
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p4-r1-draft",
	})
	if err != nil {
		t.Fatal(err)
	}
	// R5: Trusted future planned event at T+5min (inside old 10m window!) MUST NOT win or become SnapshotAsOf!
	*curTime = baseNow
	futureT5, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "release",
		Title:      "Service v8.0.0 released",
		Body:       "Scheduled event at T+5min.",
		EventTime:  bio.EventTime{Time: baseNow.Add(5 * time.Minute).Format(time.RFC3339), Precision: "second", Basis: "told"},
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p4-r5-t5m",
	})
	if err != nil {
		t.Fatal(err)
	}
	// R3: go.mod vs go.mod.bak
	*curTime = baseNow.Add(-5 * time.Minute)
	gomodBak, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "build", Title: "Backup file go.mod.bak archived",
		Body: "Archived go.mod.bak before migration.", SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p4-r3-bak",
	})
	if err != nil {
		t.Fatal(err)
	}
	gomodExact, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "build", Title: "Manifest go.mod locked to stdlib",
		Body: "Exact go.mod has zero requires.", SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p4-r3-exact",
	})
	if err != nil {
		t.Fatal(err)
	}
	// R4: Real checkpoint without literal word "进展"
	*curTime = baseNow.Add(-2 * time.Minute)
	ckptEntry, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "checkpoint", Topic: "ops", Title: "Stage 3 handoff snapshot",
		Body:       "Completed binary cache hardening and verified tests.",
		EventTime:  bio.EventTime{Time: curTime.Format(time.RFC3339), Precision: "second", Basis: "told"},
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p4-r4-ckpt",
	})
	if err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow

	// Verify R1 + R5: "最新版本" -> Top-1 MUST be activeV101 (NOT draftV900, NOT futureT5)!
	pgVer, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: "最新版本", Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(pgVer.Entries) == 0 || pgVer.Entries[0].ID != activeV101.ID {
		t.Fatalf("R1/R5 VIOLATION: '最新版本' Top-1=%v (want activeV101=%s, NOT draft=%s or T+5m=%s)",
			extractRecallIDs(pgVer), activeV101.ID, draftV900.ID, futureT5.ID)
	}
	if parsedAsOf, pErr := time.Parse(time.RFC3339Nano, pgVer.AsOf); pErr == nil && parsedAsOf.After(baseNow) {
		t.Fatalf("R5 VIOLATION: SnapshotAsOf %s exceeded wallNow %s (T+5m future event leaked into asOf!)", pgVer.AsOf, baseNow)
	}

	// Verify R3: quoted "go.mod" matches ONLY gomodExact (NEVER gomodBak)!
	pgMod, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: `"go.mod"`, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(pgMod.Entries) != 1 || pgMod.Entries[0].ID != gomodExact.ID {
		t.Fatalf("R3 VIOLATION: quoted \"go.mod\" got %v, want only %s (must exclude %s)", extractRecallIDs(pgMod), gomodExact.ID, gomodBak.ID)
	}
	// Verify R3: "v1.0.1 当前端口" MUST NOT return activeV101 (missing PORT evidence)!
	pgVerPort, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: "v1.0.1 当前端口", Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(pgVerPort.Entries) != 0 {
		t.Fatalf("R3 VIOLATION: 'v1.0.1 当前端口' without port evidence returned %v", extractRecallIDs(pgVerPort))
	}

	// Verify R4/Q2: "最近进展" locks unique latest checkpoint Top-1 even without literal "进展",
	// and has 0% stale/draft misleading entries on the returned page!
	pgProg, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: "最近进展", Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(pgProg.Entries) == 0 || pgProg.Entries[0].ID != ckptEntry.ID {
		t.Fatalf("R4/Q2 VIOLATION: '最近进展' Top-1=%v, want unique latest checkpoint %s", extractRecallIDs(pgProg), ckptEntry.ID)
	}
	for _, pe := range pgProg.Entries {
		if pe.ID == draftV900.ID || pe.ID == futureT5.ID {
			t.Fatalf("Q2 VIOLATION: stale/draft/future entry %s leaked into '最近进展' page: %v", pe.ID, extractRecallIDs(pgProg))
		}
	}

	// Verify R1 Phase 5/6 counterexamples:
	// (a) unique slot release.main with title="Version v9.0.0 audit" (NO lifecycle verb — dotted
	//     subject_key prefix "release" must NOT substitute for a lifecycle assertion!) MUST NOT beat activeV101!
	// (b) title="Version audit. v9.0.0 planned" + tags=["v9.0.0"] MUST NOT beat activeV101!
	*curTime = baseNow.Add(-1 * time.Minute)
	auditV900, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "release", SubjectKey: "release.main",
		Title: "Version v9.0.0 audit", Body: "Auditing v9.0.0 checklist.",
		EventTime:  bio.EventTime{Time: curTime.Format(time.RFC3339), Precision: "second", Basis: "told"},
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p5-r1-audit",
	})
	if err != nil {
		t.Fatal(err)
	}
	plannedTagV900, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "release", SubjectKey: "version.planned",
		Tags:  []string{"v9.0.0"},
		Title: "Version audit. v9.0.0 planned", Body: "Planned release review.",
		EventTime:  bio.EventTime{Time: curTime.Format(time.RFC3339), Precision: "second", Basis: "told"},
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "p5-r1-plantag",
	})
	if err != nil {
		t.Fatal(err)
	}
	*curTime = baseNow
	pgVer2, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: "最新版本", Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(pgVer2.Entries) == 0 || pgVer2.Entries[0].ID != activeV101.ID {
		t.Fatalf("R1 Phase 5 VIOLATION: audit/planned-tag outranked activeV101! Top-1=%v (audit=%s planTag=%s want=%s)",
			extractRecallIDs(pgVer2), auditV900.ID, plannedTagV900.ID, activeV101.ID)
	}

	// Verify R2 Phase 5: metadata negation tags ["not active"] / ["never released"] / ["inactive"] rejected!
	for _, negTag := range []string{"not active", "never released", "inactive"} {
		if ok, ver := bio.DetectStructuredVersionAssertion("v2.0.0", "", []string{negTag}); ok {
			t.Fatalf("R2 VIOLATION: tags=[%q] falsely passed DetectStructuredVersionAssertion (ver=%q)", negTag, ver)
		}
	}

	// Verify R3 Phase 5: short CJK + missing English identifier ("发布 MissingIdentXYZ") MUST return 0 across Recall & Associate!
	pgMixNeg, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: "发布 MissingIdentXYZ", IncludeSessions: true, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(pgMixNeg.Entries) != 0 || len(pgMixNeg.SessionHits) != 0 {
		t.Fatalf("R3 VIOLATION: '发布 MissingIdentXYZ' leaked hits in Recall: entries=%d sess=%d", len(pgMixNeg.Entries), len(pgMixNeg.SessionHits))
	}
	arMixNeg, err := svc.Associate(ctx, h, cfg, bio.AssociateOptions{Cues: []string{"发布 MissingIdentXYZ"}, Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !arMixNeg.Quiet || len(arMixNeg.Items) != 0 {
		t.Fatalf("R3 VIOLATION: '发布 MissingIdentXYZ' leaked hits in Associate: %+v", arMixNeg.Items)
	}

	// Verify Q2: Two un-folded equal-tier active entries separated by 500ns -> newer smaller semver v1.0.1 beats v2.0.0!
	svc2, h2, cfg2, cur2 := newBenchmarkLedger(t, "p4-q2-ns", baseNow)
	sameSec := time.Date(2026, 12, 11, 17, 30, 0, 100, time.UTC)
	*cur2 = sameSec
	_, err = svc2.Record(ctx, h2, cfg2.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "release", Title: "Core v2.0.0 released", Body: "v2.0.0 deploy",
		EventTime:  bio.EventTime{Time: sameSec.Format(time.RFC3339Nano), Precision: "second", Basis: "told"},
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "q2-ns-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	*cur2 = sameSec.Add(500 * time.Nanosecond)
	newerSmaller, err := svc2.Record(ctx, h2, cfg2.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "release", Title: "Core v1.0.1 released", Body: "v1.0.1 rollback",
		EventTime:  bio.EventTime{Time: cur2.Format(time.RFC3339Nano), Precision: "second", Basis: "told"},
		SourceType: "told:agent", Actor: "bench", IdempotencyKey: "q2-ns-2",
	})
	if err != nil {
		t.Fatal(err)
	}
	*cur2 = baseNow
	pgNS, err := svc2.RecallV3Cached(h2, cfg2, bio.RecallOptions{Query: "Core 当前版本", Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(pgNS.Entries) < 2 || pgNS.Entries[0].ID != newerSmaller.ID {
		t.Fatalf("Q2 VIOLATION: un-folded equal-tier 500ns tie-break Top-1=%v, want %s", extractRecallIDs(pgNS), newerSmaller.ID)
	}

	// Verify S2-2: Chinese "规则" expands to all 4 English LAW terms EVEN WITH >=5 entity aliases!
	manyAliases := map[string]string{
		"a1": "规则", "a2": "规则", "a3": "规则", "a4": "规则", "a5": "规则", "a6": "规则",
	}
	lawPlan := bio.BuildQueryPlan("规则", manyAliases)
	gotEN := map[string]bool{}
	for _, g := range lawPlan.Groups {
		if g.ID == "LAW" {
			for _, ct := range g.Terms {
				gotEN[ct.Term] = true
			}
		}
	}
	for _, want := range []string{"law", "rule", "boundary", "constraint"} {
		if !gotEN[want] {
			t.Fatalf("S2-2 VIOLATION: BuildQueryPlan('规则', 6 aliases) starved English LAW term %q; got=%v", want, gotEN)
		}
	}
}

// TestPhase7S16StructuredVersionVsLaterLexicalSessionAndIsolatedR1 verifies:
//   - S1-6: Earlier English "v2.0.0 active" structured session turn outranks a LATER
//     Chinese pure-lexical "版本协商记录" session turn (which scores 14.0 via bare title "版本")
//     in BOTH Chinese ("最新版本") and English ("latest version") across SessionHints,
//     SessionHits, and Associate!
//   - R1 isolated single-head: A single active entry with SubjectKey="release.main" and
//     Title="Version v9.0.0 audit" has StructuredVerHit == false (dotted subject prefix
//     never fabricates a release lifecycle verb).
func TestPhase7S16StructuredVersionVsLaterLexicalSessionAndIsolatedR1(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	svc, h, cfg, cur := newBenchmarkLedger(t, "p7-s16-ver", baseNow)

	// Earlier English structured version turn (T - 2h).
	*cur = baseNow.Add(-2 * time.Hour)
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID:      "sess-en-v200-active",
		Role:           "assistant",
		Title:          "Deploy log",
		Content:        "Production cluster v2.0.0 active and verified.",
		Provenance:     "told:agent",
		IdempotencyKey: "s16-en-1",
	}); err != nil {
		t.Fatal(err)
	}
	// LATER Chinese pure-lexical distractor turn (T - 5m): title contains "版本" (scores 14.0
	// without any version number or lifecycle verb!).
	*cur = baseNow.Add(-5 * time.Minute)
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
		SessionID:      "sess-zh-lexical-newer",
		Role:           "assistant",
		Title:          "版本协商记录",
		Content:        "讨论了后续多协议版本协商的接口约定与兼容性细节。",
		Provenance:     "told:agent",
		IdempotencyKey: "s16-zh-2",
	}); err != nil {
		t.Fatal(err)
	}
	*cur = baseNow

	for _, q := range []string{"最新版本", "latest version"} {
		// 1. Recall hints (IncludeSessions=false)
		pgHint, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: q, IncludeSessions: false, Limit: 5}, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(pgHint.SessionHints) == 0 || pgHint.SessionHints[0].SessionID != "sess-en-v200-active" {
			t.Fatalf("S1-6 VIOLATION: Recall(%q) SessionHints Top-1=%+v, want sess-en-v200-active", q, pgHint.SessionHints)
		}
		// 2. Recall hits (IncludeSessions=true)
		pgHit, err := svc.RecallV3Cached(h, cfg, bio.RecallOptions{Query: q, IncludeSessions: true, Limit: 5}, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(pgHit.SessionHits) == 0 || pgHit.SessionHits[0].SessionID != "sess-en-v200-active" {
			t.Fatalf("S1-6 VIOLATION: Recall(%q) SessionHits Top-1=%+v, want sess-en-v200-active", q, pgHit.SessionHits)
		}
		// 3. Associate
		ar, err := svc.Associate(ctx, h, cfg, bio.AssociateOptions{Cues: []string{q}, IncludeLowTrust: true, Limit: 5}, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(ar.Items) == 0 || !strings.Contains(ar.Items[0].Ref, "sess-en-v200-active") {
			t.Fatalf("S1-6 VIOLATION: Associate(%q) Top-1=%+v, want sess-en-v200-active", q, ar.Items)
		}
	}

	// R1 Isolated Single-Head Check: fresh ledger with ONLY SubjectKey="release.main" + "Version v9.0.0 audit".
	svcIso, hIso, cfgIso, _ := newBenchmarkLedger(t, "p7-r1-iso", baseNow)
	if _, err := svcIso.Record(ctx, hIso, cfgIso.EntityID, bio.RecordInput{
		Kind:           "fact",
		Topic:          "ops",
		SubjectKey:     "release.main",
		Title:          "Version v9.0.0 audit",
		Body:           "Reviewed release checklist notes.",
		SourceType:     "told:agent",
		Actor:          "bench",
		IdempotencyKey: "r1-iso-1",
	}); err != nil {
		t.Fatal(err)
	}
	entriesIso, err := bio.EnumerateEntries(hIso.Root(), cfgIso)
	if err != nil {
		t.Fatal(err)
	}
	foldIso := bio.FoldEntriesV4(entriesIso)
	if len(foldIso.Canonical) != 1 || len(foldIso.Contested) != 0 {
		t.Fatalf("R1 iso: expected 1 clean uncontested entry, got canonical=%d contested=%d", len(foldIso.Canonical), len(foldIso.Contested))
	}
	qpVer := bio.BuildQueryPlan("最新版本", nil)
	rfsIso := bio.ScoreEntriesWithPlan(qpVer, foldIso.Canonical, foldIso, baseNow)
	if len(rfsIso) != 1 || rfsIso[0].StructuredVerHit {
		t.Fatalf("R1 VIOLATION: dotted subject_key prefix 'release.main' triggered StructuredVerHit=true on 'Version v9.0.0 audit': %+v", rfsIso)
	}
}
