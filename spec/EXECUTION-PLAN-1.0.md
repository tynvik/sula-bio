# Sula Bio Standard 1.0 工程施工总蓝图（WP1–WP7）

- **状态**：待主人审阅拍板（严格执行“先规范与蓝图、批准后再动生产代码”门禁）
- **对应规范**：[`spec/SPEC-1.0.md`](SPEC-1.0.md)（`sula-bio/standard@1`）
- **基线代码统计**：当前工作树 `cmd/` + `internal/` 共 **57,034 LOC**，`site/` 共 **521 LOC**，合计 **57,555 LOC**（纯 Go 标准库 `go 1.27.4`，`CGO_ENABLED=0`）。
- **已锁定不可变决策**：
  1. 独立单行门禁 `.sula-bio/FORMAT`（`sula-bio/format read=1 write=1\n`）+ 字节级永久不可变 `.sula-bio/bio.json`（`sula-bio/entity@1` + 自证明 `eid2`）。
  2. 私有旧仓封存不动；公开仓以 **Clean Public Genesis Commit** 根提交发版，自带经脱敏的 Standard 1.0 自举账本 `.sula-bio/`。
  3. 公开二进制彻底清零 v3 遗产、私有个人导入器、厂商硬编码 Go 抓取器与内部主机名；旧账本由独立私有工具 `migrate-v3` 一次性离线迁移。

---

## 第一部分：减法与剥离清册（v1.2.1 → Standard 1.0）

先做减法、清空历史包袱与个人化耦合，再叠加 Standard 1.0 协议内核。以下精确列明所有需整包删除、剥离迁移或字段剔除的既有文件与行数影响：

### 1.1 整包 / 整文件移除与外迁清单

| 目标路径 | 实测行数 / 体积 | 处置动作 | 原因与替代去向 |
|---|---:|---|---|
| 旧版个人笔记导入包 | 1,659 LOC | **彻底移出公开仓** | 含个人分类规则与私有代理分发启发式；留存私有封存仓，公开仓改由开放 `imported_from: "<reverse-dns>:<key>"` + 通用导入接口承接。 |
| 旧版原型导入包 | 913 LOC | **彻底移出公开仓** | 私有旧版原型导入器；留存私有封存仓。 |
| `internal/bio/legacy_v02.go` | 313 LOC | **删除** | schema `0.1`/`0.2` 解析、`newRandomHex` 的 `time.Now()` 回退、`currentActor()` 读取 OS 用户名污染共享面。 |
| `internal/bio/legacy_entry.go` | 46 LOC | **删除** | 旧版 entry 兼容结构体，公开 1.0 只认 `entry@4`。 |
| `internal/bio/law_commit_legacy.go` | 99 LOC | **删除** | 旧版线性法律提交兼容逻辑。 |
| `internal/bio/legacy_fixture_test.go` | 1,127 LOC | **删除** | v0.1/v0.2 夹具测试，由 `spec/vectors/` 黄金向量替代。 |
| `internal/bio/migration.go`（v0.2→v0.3 段）+ `migration_cut_test.go` + `cmd/sula-bio/migration_test.go` | 947 LOC | **拆解剥离** | `InitializeV3` 重写为 Standard 1.0 `InitEntity1`（写 `FORMAT` + 不可变 `bio.json`）；v3 升级逻辑迁至私有独立工具 `migrate-v3`（WP7），公开二进制不再包含 `migrate` 旧格式升级代码。 |
| `site/`（`site.go`、`cmd/build/main.go`、`site_test.go`、`*.tmpl`） | 521 LOC | **迁出为独立模块/仓库** | 硬编码特定发行域名与站点模板；核心开源仓仅保留通用 `scripts/install.sh` 与 `scripts/install.ps1`（带 `SSHSIG` 验签）。 |
| `docs/`（含 `docs/design-pipeline/`） | 520 KB（含 364 KB 规划日志） | **留存私有封存仓，不进公开仓** | 含历史 v0.1/v0.2 过时文档、多模型内部规划日志、工作站主机名与本地路径；公开仓以 `spec/SPEC-1.0.md`、`SECURITY.md`、`CONTRIBUTING.md`、`GOVERNANCE.md`、`README.md` 为唯一权威文档。 |

> **直接减法净削减**：仅整包/整文件移除即可剥离 **~5,625 LOC Go 代码 + 520 KB 内部文档**，显著缩小攻击面与审计半径。

### 1.2 现有核心文件内的剔除与重构清单

| 现有文件 | 实测行数 | 必须剔除的旧机制 / 缺陷 | Standard 1.0 替代机制 |
|---|---:|---|---|
| `cmd/sula-bio/main.go` | 2,184 LOC | 旧版私有导入一级子命令；旧 `migrate`；硬编码本地时区偏移 | 新增 `purge`、`recover`、`journal apply`、`reattribute`、`ingest`、`run`、`trust`、`controllers`、`bundle` 子命令。 |
| `internal/bio/config.go` | 412 LOC | `sula-bio/config@3`、`DisallowUnknownFields`、`topics`/`peers`/`policy`/`acknowledged_broken_refs`/`attached_to.path` | 拆分为 `FORMAT` 门禁 + 字节级不可变 `bio.json`（`sula-bio/entity@1`）+ `eid2` 推导 + 私有面 `peers.json`/`trust.json` + `entity.*` 状态条目。 |
| `internal/bio/canon.go` | 201 LOC | `FrameTuple` 使用 `uint32`；旧 `entry-key@3`/`op-digest@3`；无 Restricted JCS 浮点数拦截 | 升级 `FrameTuple` 为 `u64be`；实现严格 Restricted JCS（禁浮点、ASCII 键、重复键拒绝、NFC）与不可见 Unicode 可见转义器。 |
| `internal/bio/entry_v3.go` | 511 LOC | 无盐正文 `sha256`；对明文计算的 `operation_digest`；`DisallowUnknownFields`；硬编码私有导入器前缀与时间戳字段 | 替换为 `entry@4`（`internal/bio/entry_v4.go`）：6 条加盐承诺方程、未知字段保真、`crit` 检查、强制 `temporal_law`、4 态幂等重放、零 Oracle `E_ERASED`、开放 `<reverse-dns>:<key>` 命名空间。 |
| `internal/bio/laws.go` + `law_commit.go` | 578 LOC | `laws.history.jsonl` 线性链、`seq`/`prev_head`、序号 `L-123`、被跟踪的 `laws.md` | 替换为 `laws@4` 内容寻址 DAG（`laws/events/<2hex>/<hash>.json`）、内容派生 `law_id`、OR-Set Add-Wins、按 law 粒度的 `expect_rev`、控制者签名门控、gitignored `views/laws.md`。 |
| `internal/bio/sessions.go` | 1,555 LOC | 无盐 `session-turn@1`、工作树 `.sula-bio/sessions/` 易失存储、`syscall.ENOSPC` 未隔离 | 替换为 `session-turn@2`（加盐承诺 + `attrib_evidence` 入可擦除区 + 周期性链头 `SSHSIG` 检查点）并迁入 `PrivateRoot(eid)/sessions/`。 |
| `internal/bio/world.go` + `views.go` + `entries.go` | 2,637 LOC | 每次请求全量 `EnumerateEntries`；`RenderWorld` 拼接后截断饿死 `Contested`/`Focus`；手动 `conflicts_with` 才算 contested；`signal ingest` 每条写 1 个 entry | 引入 `SBEC01` 分片 `mtime` 增量目录；优先级瀑布流 `world` 预算分配；自动结构化 `contested` 检测；`signals/<source>/<YYYY-MM>.jsonl` 独立遥测层；`concepts:[]` + `vocab_hint`。 |
| `internal/harvest/adapters.go` + `agy.go` + `harvest.go` + `stat_unix.go` | 3,220 LOC | 4 个厂商专用 Go 抓取器、私有分发启发式、未知 JSONL 默认按 `agy` 解析、`workspace_uris[0]` 单值截断、永久负缓存、硬依赖 `sqlite3`、`--format claude-hook`、`darwin\|\|linux` 构建标签 | 替换为 4 层无守护进程捕获契约（Tier A `spool/inbox/` `turn@1`/OTLP-JSON、Tier B 通用 `ingest --hook`、Tier C 签名/哈希批准的声明式 `adapters/*.json` + OS 定时器、Tier D `bio_checkpoint`/`trace@1`）+ 按 turn 多投影 `attrib@1` + 跨 `tenant` 硬阻断 + `capture_health`。 |
| `internal/mcp/router.go` + `roots.go` + `transport.go` + `profiles.go` | 1,831 LOC | 连接级 `@here` 静默绑定 `roots[0]`；读路径调用 `MaybeHarvest`；`bio_world` 倾倒完整 JSON；接受 `Content-Length` 帧；`bio://` URI；`file:///C:/` 缺陷；MCP 可自报 `told:human` | 每次调用按 `cwd`/`workspace` 消歧 + `E_HERE_AMBIGUOUS` + `@root:<n>`；`tenant` 防火墙；读路径零写入 + `readOnlyHint: true`；纯 NDJSON；`sula-bio://`；默认 `text` 返回；通道盖章来源 + 随机 nonce Spotlighting 信封。 |
| `internal/store/`（16 文件） | 3,773 LOC | 硬编码系统全局路径与固定系统组；缺少 Windows/BSD 垫片；未隔离 `syscall.O_NOFOLLOW`/`ENOTSUP`；`isPrivateRel` 依赖 `/` 而调用方用 `filepath.Join` | 落实内部 `/` 路径铁律；补齐 `*_windows.go`（`LockFileEx`、NTFS 共享冲突退避重试、ACL）与 `*_bsd.go`；FAT/exFAT 降级警告与 racy-clean 窗口；实现 `PrivateRoot(eid)` 三模式纯函数与 `journal/` WAL。 |
| `internal/redact/blocklist.go` + `redact.go` | 621 LOC | 未隔离 `syscall.O_NOFOLLOW`/`Stat_t`/`Flock` 导致 Windows 编译直接中断；漏掉 PGP/Stripe-test/Twilio/SendGrid/GCP/Azure/Discord/Slack 规则；blocklist 拒绝标点符号 | 拆分 OS 锁/文件垫片使 Windows/BSD 可编译；扩展全球标准脱敏规则包 + 白名单排除 64-hex ID 的高熵检测器；放宽 blocklist 支持含标点完整凭据。 |
| `internal/upgrade/manifest.go` + `upgrade.go` | 850 LOC | 无内嵌公钥导致默认静默跳过验签；先执行 `<tmp> version` 后安装；无防回滚/防冻结字段；Windows 覆盖运行中 `.exe` 失败 | 切换为统一 `SSHSIG` 签名 `release@1`（含单调 `release_seq`、`expires`、`next_digest`）；内嵌根公钥默认 fail-closed；零执行静态校验（`debug/buildinfo` + `debug/elf\|macho\|pe`）；Windows `.old` 改名自升级。 |
| `internal/safeexec/` + `internal/observe/` | 2,206 LOC | 未加 build tag 的 `Setpgid`/`SIGKILL`/`Statfs`；核心强依赖 `sqlite3`/`df`/`sysctl`/`tailscale` | 拆分平台垫片（Windows Job/TerminateProcess、各 OS `Statfs`）；将外部 CLI 降级为可选观察器，缺失时显式标记 `degraded`。 |

---

## 第二部分：七大工程分包（WP1–WP7）依赖拓扑与施工细节

### 2.1 分包依赖 DAG

```mermaid
flowchart TD
    WP1["WP1: 规范向量 + sbverify.py + 核心原语(FORMAT/entity@1/JCS/Unicode)"]
    WP2["WP2: PrivateRoot 三模式 + journal WAL + Windows/BSD 平台垫片"]
    WP3["WP3: entry@4 + session-turn@2 + purge + laws@4 DAG + SBEC01 + world + signals"]
    WP4["WP4: 4 层通用捕获(turn@1/OTLP/adapters) + Spool attrib@1 + capture_health"]
    WP5["WP5: MCP 多 root/Spotlighting + 统一 SSHSIG/Controllers/Trust/Bundle/Upgrade"]
    WP6["WP6: 6-OS CI 矩阵 + Fuzz + govulncheck + 可复现构建 + 治理文档"]
    WP7["WP7: 私有 migrate-v3 + <15min 离线切账与回补 + 公开仓全新根提交打包"]

    WP1 --> WP2
    WP1 --> WP3
    WP2 --> WP3
    WP2 --> WP4
    WP3 --> WP4
    WP3 --> WP5
    WP4 --> WP5
    WP5 --> WP6
    WP5 --> WP7
    WP6 --> WP7
```

### 2.2 模型分层路由策略（遵循 20x 双池规范）

- **主力执行层（`Gemini 4 Neon High`）**：`WP1`–`WP7` 全部 Go 代码实现、重构、测试向量生成、`sbverify.py` 编写、CI 配置与迁移工具开发统一由 `Neon High` 并行/分阶段执行。
- **独立交叉验收**：`WP1` 的 `verifiers/python/sbverify.py` 必须严格依据 `spec/SPEC-1.0.md` 独立编写，严禁直接照搬 Go 源码中的常量或捷径，在 CI 中充当独立零依赖第二实现（`Reader-L1`）。
- **受控升级兜底**：仅在遇到 `Neon High` 实测 ≥1 次未能根治的跨平台锁/密码学边界硬骨头，或最终发版前高风险红队安全审计时，单拆最小范围子任务升档 `Carbon High`。

---

### 2.3 分包施工细则

#### WP1：黄金测试向量、Python 第二校验器与核心协议原语
- **目标包 / 新增文件**：
  - 新增：`spec/registry/`（`kinds.json`、`domain_tags.json`、`errors.json`）、`spec/vectors/`（≥300 例）、`verifiers/python/sbverify.py`（≤300 LOC 纯 Python stdlib `Reader-L1`）。
  - 新增/重构：`internal/bio/format_gate.go`、`internal/bio/jcs.go`、`internal/bio/unicode_norm.go`、`internal/bio/entity_v1.go`、`internal/bio/canon.go`、`internal/bio/errors.go`。
  - 清理：删除旧版私有导入包、`internal/bio/legacy_v02.go`、`legacy_entry.go`、`law_commit_legacy.go`、`legacy_fixture_test.go`。
- **核心数据结构与关键边界**：
  - `FormatGate{Read int, Write int}`：读取 `.sula-bio/FORMAT` 严格匹配 `^sula-bio/format read=([0-9]+) write=([0-9]+)\n$`；缺失返回 `E_FORMAT_TOO_OLD` 且禁止 `doctor --fix` 触碰；`read > 1` 报 `E_FORMAT_TOO_NEW`；`read <= 1 && write > 1` 自动降级只读（写操作报 `E_FORMAT_READONLY_DOWNGRADE`）。
  - `EntityV1`（`sula-bio/entity@1`）：字节级不可变 `bio.json`，`eid2 = "e2" + base32_lower_nopad(SHA-256(FrameTuple("sula-bio/genesis@1", JCS(genesis))))[:32]`；校验 `raw_bytes == JCS(bio) + "\n"` 与 `eid2 == derive(genesis)`；支持未知字段原样保留与 `crit:[]` 检查；删除 `newRandomHex` 的 `time.Now()` 回退（CSPRNG 失败直接返回 `E_CRYPTO_RNG`）。
  - `RestrictedJCS`：自定义严格解析/编码器（禁止任何浮点字面量 `E_CANON_FLOAT_FORBIDDEN`、禁止重复键 `E_CANON_DUPLICATE_KEY`、信封键限 ASCII、UTF-8 NFC、无 HTML 转义、保留未知扩展字段）。
  - `FrameTuple(parts ...[]byte)`：全量切换 `u64be` 长度前缀。
  - `NormalizeInvisibleUnicode(s string) (clean string, tags []string)`：将 `U+E0000..E007F`、`U+061C`/`U+202A..202E`/`U+2066..2069`/`U+200E..200F`、`U+200B..200D`/`U+2060..2064`/`U+FEFF`、`U+FE00..FE0F`/`U+E0100..E01EF` 转为 `[U+XXXX]` 并记录 `normalized:[]`。
- **可执行验收标准**：
  - `go test -count=1 -race ./internal/bio` 全绿；
  - `python3 verifiers/python/sbverify.py --vectors spec/vectors/` 与 Go 向量测试结果 100% 逐项一致；
  - `wc -l verifiers/python/sbverify.py <= 300` 且零第三方依赖；
  - 公开仓泄露扫描门禁（`cmd/sula-bio/arch_test.go`）返回 0 命中。

#### WP2：三模式 `PrivateRoot` 存储拓扑、`journal/` WAL 与全平台 OS 垫片
- **目标包 / 文件**：
  - 重构/新增：`internal/store/private_root.go`、`internal/store/journal.go`、`internal/store/lock_windows.go`、`internal/store/fscaps_windows.go`、`internal/store/fscaps_bsd.go`、`internal/store/perms_windows.go`、`internal/store/perms_bsd.go`、`internal/store/stat_windows.go`、`internal/store/stat_bsd.go`、`internal/store/publish_windows.go`、`internal/store/path_slash.go`。
  - 重构：`internal/store/store.go`、`publish.go`、`read.go`、`lock_unix.go`、`internal/redact/blocklist_unix.go` + `blocklist_windows.go`、`internal/safeexec/runner_unix.go` + `runner_windows.go`、`git_guard_unix.go` + `git_guard_windows.go`、`internal/observe/carriers_unix.go` + `carriers_windows.go`、`internal/route/session.go`、`internal/route/link.go`、`internal/route/registry.go`。
- **核心机制与关键边界**：
  - `ResolvePrivateRoot(entityDir, eid, hostConfigDir, hostDataDir)` 纯文件系统函数（零子进程）：严格按 `placement.json` 覆写 > Git `<git-common-dir>/sula-bio/e/<eid>/` > 非 Git `.sula-bio/private/`（预写 `.gitignore`）解析。
  - 删除同 `git-common-dir` 下多 worktree 的 `duplicate-primary` 误判，改认兄弟副本（`sibling-worktree`）。
  - `PrivateRoot/journal/<YYYY-MM>.jsonl`：写共享面前先落盘 WAL；纯文件检测 detached HEAD / rebase / bisect / merge 状态，遇写共享面落 `status: "pending"` 并返回 `E_DETACHED_HEAD`；实现 `sula-bio recover` 与 `sula-bio journal apply`；`doctor --provenance` 识别 `W_FORGED_OR_FOREIGN`。
  - 平台垫片：
    - Windows：`LockFileEx`/`UnlockFileEx`（`syscall.NewLazyDLL("kernel32.dll")`）、`MoveFileExW` 遇 `ERROR_SHARING_VIOLATION` 指数退避重试（≤5 次 / 500 ms）、`file:///C:/...` 去前导 `/` 与 UNC `file://server/share` 解析、全局账本内 `/` 路径铁律（彻底修复 `entryPath` 与 `isPrivateRel` 分隔符不一致）。
    - FAT / exFAT：权限三态 `unsupported` 时个人模式降级可写 + `W_FS_NO_POSIX_PERMS`，增量缓存执行 3s racy-clean 窗口。
    - 剔除硬编码系统全局路径与默认组名，改由配置或平台标准目录注入。
- **可执行验收标准**：
  - `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./cmd/sula-bio`、`GOOS=windows GOARCH=arm64`、`GOOS=freebsd GOARCH=amd64`、`GOOS=openbsd`、`GOOS=netbsd` 全部 EXIT 0；
  - 新增 worktree 集成测试：`git worktree add` → 写会话与条目 → `git clean -fdx` / `git worktree remove` → 会话零丢失、`recover` 恢复未提交条目；detached HEAD 写 → 切回分支 `journal apply` 零丢失；
  - Windows `file:///C:/` 与 UNC 单元测试全绿。

#### WP3：`entry@4`、`session-turn@2`、可擦除承诺 `purge`、`laws@4` DAG、`SBEC01`、`world` 与 `signals/`
- **目标包 / 文件**：
  - 新增/重构：`internal/bio/entry_v4.go`、`internal/bio/erasure.go`、`internal/bio/laws_dag.go`、`internal/bio/sessions_v2.go`、`internal/bio/entry_catalog.go`（`SBEC01`）、`internal/bio/world.go`、`internal/bio/associate.go`、`internal/bio/signals.go`、`internal/doctor/doctor.go`。
- **核心机制与关键边界**：
  - `entry@4`：6 条方程落地，文件名 `entries/<hk[:2]>/k-<hk>.<c[:12]>.md`，严格双射 frontmatter（保留未知信封与 `content_meta` 字段参与 `seal`/`c` 计算），实现 4 态幂等重放（复读盘上 `salt`，已擦除恒返零 Oracle `E_ERASED`）；跨分支同键同正文按最小 `c` 去重、同键异正文自动标 `contested`；支持逻辑 ID `k-<hk>` 覆盖；悬空引用降为 `W_DANGLING_REF`；复制继承检测（`genesis.anchors` 与实时载体锚点不相交 → `E_IDENTITY_COPIED`）。
  - 自动结构化 `contested`：并发同父 `supersedes` 分叉、同 `subject_key` ≥2 条活跃无链 `state` 记录、同键异正文、显式 `conflicts_with` 统一归入 `Contested`。
  - `purge` + `erasure@1`：原地剥离 `content_meta`/`salt`（或 `content_obj`/`salt`），写 `erasures/<2hex>/<hash>.json` 墓碑，级联清空 `local/`、匹配 spool、`cursors/` `HeaderSHA` 与 `journal/` 载荷；检测 Git 历史并输出 `W_PURGE_IN_GIT_HISTORY`（绝不自动改写历史）。
  - `laws@4` DAG：`laws/events/<2hex>/<event_hash>.json`、内容派生 `law_id = "L-" + base32[:10]`、前沿 `Fr(L)`、OR-Set Add-Wins（并发撤回永不压过并发新增/修改，多变体同时生效并在 `world` 置顶告警）、按 law 粒度 `expect_rev`（`add` 免令牌，`resolve` 须涵盖完整 `Fr(L)`）、拓扑 + `event_hash` 字典序审计全序、gitignored `views/laws.md`。
  - `SBEC01` 增量目录：`PrivateRoot/local/entry_catalog.bin`（magic `SBEC01\x00\x01` + 尾部 32B SHA-256），按 256 分片目录 `mtime`（含 racy-clean 窗口）跳过未变更分片。
  - `world` 优先级瀑布流：`Contested → Standing Laws → Due Reviews → Active Focus → Active State → Grain`，剩余额度顺延，每节输出 `+N more` 与游标。
  - `concepts:[]` 双语概念锚 + `describe` 展示前 24 个活跃概念 + `associate` 返回 `quiet: true` 时附带 ≤8 个 `vocab_hint` 与 `expand` 参数。
  - `signals/<source>/<YYYY-MM>.jsonl` 独立遥测存储，仅去抖状态迁移升格 `entry@4`。
- **可执行验收标准**：
  - 7,000 条 `grain` 压测：`bio_world` 响应时间 `< 200ms`（命中 `SBEC01`），输出严格受预算上限约束，且 `Contested` 与 `Standing Laws` 100% 完整保留；
  - `laws@4` 双分支 `add`/`edit`/`retract` 全组合合并测试后 `doctor` 0 错误、`sbverify.py` 交叉校验通过；
  - `purge` 后低熵 4 位 PIN 暴力穷举测试证明所有残留字段（`seal`、`content`、`op_digest`、`erasure@1`、`local/`）均无法区分真假猜测。

#### WP4：四层客户端无关捕获、Spool 归属投影与 `capture_health` 死人开关
- **目标包 / 文件**：
  - 重构/新增：`internal/capture/`（或重构 `internal/harvest/`）：`turn_v1.go`、`otlp_json.go`、`spool.go`、`attrib.go`、`descriptor.go`、`hook.go`、`health.go`、`timer_install.go`（`launchd`/`systemd`/`schtasks` 定时任务生成）。
  - 新增内嵌数据目录：`adapters/*.json`（通过 `//go:embed` 内嵌并随发布签名，零厂商 Go 抓取逻辑）。
  - 清理：彻底移除 `internal/mcp/router.go` 全部读路径中的 `MaybeHarvest` 调用。
- **核心机制与关键边界**：
  - **Tier A**：监视/读取 `$SULA_BIO_DATA/spool/inbox/` 原子改名投递的 `turn@1` 与 OTLP-JSON（OTLP 固定标 `completeness: "partial"`）。
  - **Tier B**：通用 `sula-bio ingest --hook <adapter>`（stdin 接收标准 JSON 含 `transcript_path`）。
  - **Tier C**：声明式 JSON 描述符执行器（v1 支持 `jsonl`/`json` + JSON Pointer + 行选择器 + `workspace_from`；核心零 SQLite 依赖，声明 `requires: ["sqlite3"]` 缺失时自动降级为 `cwd`/路径证据并标记 `degraded`；严禁从被跟踪仓库加载，外置 `$SULA_BIO_CONFIG/adapters/*.json` 须经 `trust.json` 哈希批准）；`setup --timer` 安装非守护 OS 定时器（每小时跑 `sula-bio harvest --due`）。
  - **Tier D**：`bio_checkpoint`、`session append`、无锁 `O_APPEND` 主机级 `spool/mcp/<YYYY-MM-DD>.jsonl` 的 `trace@1` 遥测面包屑（只读介质丢弃计数、经脱敏、恒为 `told:agent`）。
  - **`sula-bio run -- <cmd>`**：零 MITM 进程包装，注入 `SULA_BIO_ENTITY`、`SULA_BIO_CWD`、`OTEL_RESOURCE_ATTRIBUTES`；`SULA_BIO_ENTITY` 仅作有界归属证据，永不授予跨实体写权限。
  - **Spool → `attrib@1` 投影**：按 turn 综合全部 `workspace_uris`（根治 `uris[0]` 截断）打分；无永久负缓存（绑定 `attrib@N` 版本号）；不同非空 `tenant` 间**硬阻断**自动多投，改入 `@host` 未归属收件箱；将 `attrib_evidence` 存入可擦除 `content_obj` 以支持 `sula-bio reattribute`；默认保留期（已投影 7d、未归属 90d）。
  - **`capture_health` 死人开关**：写进 `bio_context` 首行，仅在任一条件命中（源文件 `mtime` 领先末次捕获 >24h、未归属积压 >72h、距厂商保留期 <7d）时输出单行 `W_CAPTURE_HEALTH` 告警。
- **可执行验收标准**：
  - 复现 Anomaly B（`workspace_uris[0]` 为 `$HOME`、`workspace_uris[1]` 为目标仓库/worktree）：100% 精准归属并投影至目标实体；模拟捕获停摆 >24h 时 `bio_context` 首行必现 `capture_health` 告警；
  - 跨 `tenant` 编排器会话测试：绝不跨租户污染目标账本，准确落入 `@host` 待裁决收件箱；
  - 全量 MCP 只读调用测试验证底层 `os.Root` 写入计数恒为 `0`。

#### WP5：MCP 多 Root 消歧、Spotlighting、统一 `SSHSIG` 信任层、离线联邦与安全自升级
- **目标包 / 文件**：
  - 重构/新增：`internal/mcp/router.go`、`roots.go`、`transport.go`、`profiles.go`、`spotlighting.go`。
  - 新增：`internal/trust/sshsig.go`（纯 Go stdlib Ed25519 + SHA-512 + SSH 线格式验签，覆盖 `ssh-ed25519` 与 `sk-ssh-ed25519@openssh.com`）、`internal/trust/controllers.go`（DAG + `next_digest` 预轮换 + 无时钟 `honored` 集合吊销）、`internal/trust/workspace_trust.go`（`PrivateRoot/trust.json`）、`internal/bundle/bundle.go`（`bundle@1`）。
  - 重构：`internal/upgrade/manifest.go`、`upgrade.go`、`upgrade_windows.go`、`upgrade_unix.go`；`internal/redact/` 扩展全球规则包 + 白名单熵检测。
- **核心机制与关键边界**：
  - **MCP 协议面**：严格 NDJSON（移除 `Content-Length` 宽容解析）；URI 迁至 `sula-bio://`；只读工具全部标 `readOnlyHint: true`；每次调用独立解析 `@here`，多 root 下注册 `@root:<n>`，缺 `cwd`/`workspace` 时读返候选菜单、写 fail-closed 报 `E_HERE_AMBIGUOUS`；`tenant` 防火墙；`bio_world` 默认 `format: "text"`（`json` 强制 `limit <= 200`）；通道盖章来源（MCP 封顶 `told:agent`，TTY CLI 允许 `told:human`，有效 `SSHSIG` 升 `✓`）；非可信历史内容强制包裹随机 nonce Spotlighting 信封。
  - **统一 `SSHSIG` 与控制者治理**：私钥永不进 `sula-bio`（经 `safeexec` 调 `ssh-keygen -Y sign` / `ssh-agent`）；有控制者时未签名 law 事件仅作 `proposal` 显示、支持 `require_fido_for_laws`；无时钟吊销通过 `controllers/honored/<fp>.txt` + `honor_root` 实现（集合内永久有效、集合外降级不删、可 `endorse` 补签）；`trust.json` 哈希锁定扩大权限配置。
  - **离线联邦 `bundle@1`**：`archive/tar`（可选传输层 `.tar.gz`）+ `MANIFEST.json` + `SSHSIG`，单向可验导入，零双向同步。
  - **安全自升级 `release@1`**：内嵌根 SSH 公钥 + `next_digest`，强制验签（仅 `--insecure-skip-signature` 可绕过并告警），校验 `release_seq` 单调递增与 `expires` 未过期，用 `debug/buildinfo` + `debug/elf|macho|pe` 零执行静态查验，Windows 走 `.exe -> .exe.old` 原子改名。
- **可执行验收标准**：
  - 复现 Anomaly A（10 个 roots 多项目共享 MCP 后端）：未传 `cwd` 写 `@here` 必返 `E_HERE_AMBIGUOUS`，传 `@root:k` 或 `cwd` 精确写入目标实体；
  - `SSHSIG` 测试：Go stdlib 验证器与本机 `ssh-keygen -Y verify` 对全部 7 个命名空间 100% 互通；
  - 升级安全负例测试：篡改二进制、未签名 manifest、旧 `release_seq` 回滚攻击、过期 `expires` 冻结攻击 100% 拒绝且全程零执行候选二进制。

#### WP6：6-OS 跨平台 CI、Fuzzing、可复现构建与开源治理包
- **目标文件**：
  - `.github/workflows/ci.yml`、`.github/workflows/release.yml`、`Makefile`、`cmd/sula-bio/arch_test.go`（升级检查范围）。
  - 新增：`scripts/install.sh`（内置 `ssh-keygen -Y verify`）、`scripts/install.ps1`、`SECURITY.md`、`CONTRIBUTING.md`、`GOVERNANCE.md`、`LICENSE-SPEC`（CC-BY-4.0 或 OWFa 1.0）、修正版 `NOTICE` 与 `README.md` / `README.zh-CN.md`。
  - 新增 fuzz 测试：`internal/bio/fuzz_test.go`、`internal/mcp/fuzz_test.go`、`internal/capture/fuzz_test.go`、`internal/trust/fuzz_test.go`。
- **可执行验收标准**：
  - 三大 OS（`ubuntu-latest`、`macos-latest`、`windows-latest`）CI 全量单元测试 + `-race` + Python `sbverify.py` 向量交叉校验全绿；
  - `*BSD`（`freebsd/amd64`、`openbsd/amd64`、`netbsd/amd64`）与 `linux/riscv64` 交叉编译全绿；
  - 5 个不可信解析器 fuzz 冒烟（frontmatter、JSON-RPC NDJSON、URI、`turn@1`、JSON 描述符）+ `govulncheck` 零漏洞；
  - 同一提交两次 `CGO_ENABLED=0 -trimpath -buildvcs` 构建产出 SHA-256 字节级一致。

#### WP7：私有离线迁徙工具 `migrate-v3`、实机切账回补手册与 Clean Public Genesis 打包
- **目标产物**：
  - 私有仓库（不入公开仓）：`cmd/migrate-v3/main.go`（独立一次性离线迁移二进制）。
  - 公开仓打包脚本与门禁校验：构造全新无历史污染根提交仓库 + 脱敏自举 `.sula-bio/` + 全仓/全历史敏感词与路径泄露扫描器。
- **可执行验收标准**：
  - 模拟 70 个异构账本（含多 worktree、laws、sessions、peers）离线演练耗时 `< 15 分钟`，全数通过 `sula-bio doctor` 与 `sbverify.py` 双重校验；
  - Anomaly B 丢失会话全量回补后 `capture_health` 归零；
  - 公开仓全历史泄露扫描（私有主机名、绝对路径、旧项目名、个人邮箱/密钥模式）**0 命中**。

---

## 第三部分：黄金测试向量矩阵（`spec/vectors/`）与 Python 第二校验器设计

### 3.1 `spec/vectors/` 矩阵（目标 ≥320 例）

| 目录 | 向量数 | 覆盖要点（正例 + 负例） |
|---|---:|---|
| `spec/vectors/format/` | 20 | 合法 `FORMAT`、`FORMAT` 缺失（`E_FORMAT_TOO_OLD`）、`read=2` 拒读（`E_FORMAT_TOO_NEW`）、`read=1 write=2` 只读降级、CRLF/尾随空格非法。 |
| `spec/vectors/jcs/` | 35 | Restricted JCS ASCII 键排序、CJK/Emoji 原样 UTF-8、无 HTML 转义、最大安全整数边界 `±(2^53-1)`；负例：浮点 `1.0`/`1e3`、`E_CANON_DUPLICATE_KEY`、非规范空白、BOM。 |
| `spec/vectors/entity/` | 25 | `eid2` 推导与 `bio.json` 逐字节不可变校验、带 `inception` 与不带 `inception`、未知扩展字段保真、未知 `crit` 拒绝、模板复制锚点失配（`E_IDENTITY_COPIED`）。 |
| `spec/vectors/unicode/` | 25 | `U+E0000..E007F` Tags、Bidi Trojan Source、零宽字符、变体选择符 → `[U+XXXX]` 规范化与 `normalized:[]` 标记；未转义原始共享文件触发 `W_INVISIBLE_UNICODE`。 |
| `spec/vectors/entry/` | 60 | 6 条方程逐项校验（`hk`/`salt`/`c`/`od`/`env`/`seal`）、4 态幂等重放（首写、盘盐重放命中、`E_IDEMPOTENCY_CONFLICT`、已擦除零 Oracle `E_ERASED`）、跨分支同键同文去重 vs 同键异文 `contested`、并发同父 `supersedes` 与同 `subject_key` 自动 `contested`、`grain` 仅被 `correction` 覆盖、悬空引用 `W_DANGLING_REF`。 |
| `spec/vectors/grease/` | 20 | 含 `x-grease-*` 未知信封字段、未知 `content_meta` 字段、未知 `kind` 按 `temporal_law: state\|grain` 正确折叠；确保读回验签 100% 通过。 |
| `spec/vectors/purge/` | 25 | `entry@4` 与 `session-turn@2` 原地擦除后 `seal`/`chain_hash` 仍合法、`erasure@1` 墓碑校验、缺墓碑或无控制者签名报 `E_UNAUTHORIZED_PURGE`、擦除后低熵内容不可确认证明。 |
| `spec/vectors/laws-merge/` | 35 | `add`/`edit`/`retract`/`resolve` 双分支全组合合并、OR-Set Add-Wins 4 种前沿态、按 law `expect_rev` 令牌校验、`E_LAWS_CONTESTED`、环检测 `E_LAWS_CYCLE`、拓扑+哈希审计全序、控制者签名门控（未签变 `proposal`）。 |
| `spec/vectors/sessions/` | 25 | `session-turn@2` 哈希链 `h_0..h_k`、加盐 `c_i`、含 `attrib_evidence`、检查点 `SSHSIG`、中段单轮 `purge` 后链保持完整、篡改/截断检测。 |
| `spec/vectors/trust/` | 25 | `SSHSIG` Ed25519 与 FIDO `sk-ssh-ed25519` 验签、`controllers` `rotate` `next_digest` 预轮换、无时钟 `honored` 集合吊销（集合内 `✓` vs 集合外降级）、`endorse` 补签。 |
| `spec/vectors/paths/` | 25 | Windows `file:///C:/Users/alice/repo`、UNC `file://server/share/repo`、相对锚点 `\` → `/` 归一、符号链接/路径穿越拦截、exFAT 2s mtime racy-clean 边界。 |
| **合计** | **320** | **覆盖 Standard 1.0 全部核心密码学、折叠、冲突、跨平台与安全边界** |

### 3.2 独立第二校验器 `verifiers/python/sbverify.py`（≤300 LOC，零外部依赖）

- **依赖限制**：仅导入 Python 3.10+ 标准库（`base64`, `hashlib`, `json`, `pathlib`, `re`, `subprocess`, `sys`, `unicodedata`）。
- **模块结构（约 260–290 行）**：
  1. **原语区（~45 行）**：`frame_tuple(*parts)`（`u64be` 拼接）、`jcs(obj)`（严格校验无 float、ASCII 键、`json.dumps(..., ensure_ascii=False, separators=(",", ":"), sort_keys=True)`，外加 `object_pairs_hook` 拒绝重复键）、`b32_lower_nopad(b)`、`sha256_hex(b)`。
  2. **门禁与身份校验（~35 行）**：校验 `.sula-bio/FORMAT`、`bio.json` 逐字节 `raw == jcs(bio) + "\n"`、`eid2` 推导与 `crit` 检查。
  3. **条目与擦除校验（~65 行）**：双射解析 `entries/<2hex>/k-*.md` frontmatter、保留未知字段校验 `seal`/`c`/`od`、已擦除记录校验 `erasure@1` 墓碑与零 `salt`/`content_meta` 残留、计算 `state`/`grain` 折叠与自动 `contested` 集合。
  4. **法律 DAG 校验（~55 行）**：解析 `laws/events/<2hex>/*.json`、验 `event_hash` 与 `add` 的 `law_id`、环检测、计算每个 `law_id` 的前沿 `Fr(L)`、输出 OR-Set Add-Wins 生效集合与 `expect_rev`。
  5. **会话链与签名桥接（~55 行）**：验证 `session-turn@2` 链 `h_0..h_k` 与 `c_i`；遇 `sig` 字段时调用系统 `ssh-keygen -Y verify` 做独立跨实现密码学验签；CLI 入口支持 `--vectors <dir>` 与 `--ledger <path>` 两种运行模式。

---

## 第四部分：6-OS 跨平台 CI 矩阵、Fuzzing 与供应链门禁方案

### 4.1 平台分级与 CI 流水线（`.github/workflows/ci.yml`）

| 级别 | 目标平台 | Runner | CI 强制门禁 |
|---|---|---|---|
| **T1（主力全测）** | `darwin/arm64`、`linux/amd64`、`linux/arm64`、`windows/amd64` | `macos-latest`、`ubuntu-latest`、`windows-latest` | `go vet`（含 `-tags=faultinject`）+ `go test -count=1 -race ./...` + `sbverify.py` 320 例黄金向量全量交叉验证 + 5 个解析器 `go test -fuzz`（每项 15s 冒烟）。 |
| **T2（编译 + 冒烟）** | `darwin/amd64`、`windows/arm64`、`freebsd/amd64` | `ubuntu-latest` / `macos-latest` | `CGO_ENABLED=0` 交叉编译 + `go vet` + 产物静态头校验（`Mach-O`/`PE`/`ELF`）。 |
| **T3（编译保底）** | `openbsd/amd64`、`netbsd/amd64`、`linux/riscv64` | `ubuntu-latest` | `CGO_ENABLED=0` 交叉编译通过。 |

### 4.2 安全与可复现构建门禁

- **依赖与架构门禁**：`cmd/sula-bio/arch_test.go` 持续锁定零第三方依赖、零 CGO、`os/exec` 唯一收口 `internal/safeexec/`、禁止核心引入个人化关键词。
- **漏洞扫描**：CI 集成 `govulncheck ./...` 阻断已知 Go stdlib CVE。
- **可复现构建配方**：`CGO_ENABLED=0 GOOS=<os> GOARCH=<arch> go build -trimpath -buildvcs=true -ldflags="-s -w -X main.version=<ver> -X main.releaseSeq=<seq>"`，CI 跑双次干净构建比对 SHA-256 一致性，并以 `go version -m` 输出内置 SBOM。
- **签发链**：发布流水线用离线硬件/受保护 Ed25519 根密钥经 `ssh-keygen -Y sign -n sula-bio-release@1` 签署 `release@1` manifest，附带 `release_seq` 与 `expires`（例如 90 天窗口）；`install.sh` / `install.ps1` 内置同一根公钥并强制验签。

---

## 第五部分：离线迁徙（`migrate-v3`）、<15 分钟原子切账与公开仓发版手册

> 本部分操作全部在私有运维侧执行，**不进入公开二进制**。

### 5.1 前置停机与二进制替换（T+0 至 T+2 分钟）
1. 在所有挂载旧账本的主机（本机及远程节点）停止所有 `sula-bio mcp` 进程与定时任务。
2. 全量替换为 Standard 1.0 `sula-bio` 二进制（确认旧版 `v1.2.1` 已彻底移除，避免任何旧进程误读 `@4` 或误触发 `doctor --fix`）。
3. 抽检任一旧账本运行 `sula-bio status`，确认稳定返回 `E_FORMAT_TOO_OLD`（fail-closed 生效）。

### 5.2 离线批量迁徙流水线 `migrate-v3`（T+2 至 T+11 分钟）
对全机 ~70 个既有 v3 账本串行/并发执行（每个账本在同级临时目录 `.sula-bio.v4.tmp/` 构造，零破坏原地文件）：
1. **严格预检**：以 v3 严格模式运行完整一致性检查，必须 0 错误；任一账本异常则跳过并记录清单，绝不带病迁移。
2. **身份与门禁重铸**：
   - 写入 `.sula-bio/FORMAT`（`sula-bio/format read=1 write=1\n`）。
   - 生成全新不可变 `bio.json`（`sula-bio/entity@1`），铸造自证明 `eid2`，在 `genesis.migrated_from` 记录旧 ID（如 `page.sula.legacy-v3:<old_eid>`）；如需启用控制者签名，借机写入主人硬件/SSH 公钥 `inception`。
   - 将旧 `bio.json` 中可变 `display_name`/`tenant` 转为初始 `entity.name`/`entity.tenant` 状态条目；将 `peers` 与已批准 `policy` 迁入 `PrivateRoot(eid2)/peers.json` 与 `trust.json`。
3. **账本对象转换**：
   - `entries/`：`entry@3` → `entry@4`，逐条生成新 16B CSPRNG `salt`，建立 `old_id → k-<hk>` 完整映射表，重写全部 `parents`/`supersedes`/`resolves`/`evidence_refs`，来源记入 `imported_from: "page.sula.legacy-v3:<old_id>"`，删除无盐正文 `sha256`。
   - `laws.history.jsonl` → `laws/events/<2hex>/<hash>.json` 单链 DAG（剥离被跟踪的 `laws.md`）。
   - `sessions/`（含汇聚同一 Git 仓库所有既有 worktree 下的分散 `sessions/`）：转为 `session-turn@2` 加盐重新封链，统一落盘至 `PrivateRoot(eid2)/sessions/`（Git 仓落入 `<git-common-dir>/sula-bio/e/<eid2>/`）。
4. **全局外部引用重写**：依据 `old_eid → eid2` 映射表一次性更新 `registry.json`、所有 `.sula-bio-link` 与 `peers.json` 中的双向引用。
5. **双重校验与原子切账**：
   - 对新临时目录依次运行 `sula-bio doctor` 与 `python3 verifiers/python/sbverify.py --ledger <tmp>`，**双绿后**将旧 `.sula-bio` 打包离线 tar 备份至外部归档目录，再原子 `rename` 切换生效。
6. **Git 提交**：每个 Git 实体生成单一干净提交 `sula-bio: migrate to Standard 1.0`。

### 5.3 Anomaly B 丢失会话全量回补（T+11 至 T+14 分钟）
1. 启用 Standard 1.0 内嵌声明式 `adapters/*.json` 与无永久负缓存的 `attrib@1` 归属器。
2. 对仍在各客户端保留期内的原始对话日志（含多 `workspace_uris` 对话与历史 worktree 日志）执行一次性全量 `sula-bio harvest --backfill`。
3. 核查 `sula-bio context` 首行确认无 `capture_health` 告警，所有滞留未归属轮次清零或已人工裁决。

### 5.4 Clean Public Genesis 公开仓打包与泄露清零检查（发版前最终门禁）
1. 在全新空目录执行 `git init -b main` 创建**全新根提交**（绝不携带私有仓 Git 历史）。
2. 仅复制干净的公开源码树：`spec/`、`verifiers/python/sbverify.py`、`cmd/`、`internal/`、`adapters/`、`scripts/`、`.github/`、`Makefile`、`go.mod`、`SECURITY.md`、`CONTRIBUTING.md`、`GOVERNANCE.md`、`LICENSE`、`LICENSE-SPEC`、`NOTICE`、`README.md`、`README.zh-CN.md`。
3. 在公开仓内初始化全新的、经脱敏的 Standard 1.0 自举账本 `.sula-bio/`（仅含项目公开架构决策、两条器物之心与常驻工程铁律，零个人会话、零私钥、零内部路径），并用 `sula-bio doctor` + `sbverify.py` 双重验真。
4. 运行自动化全仓 + 全历史泄露扫描器（扫描个人主机名、绝对路径、旧个人项目名、私有域名、密钥模式、硬编码本地时区），要求 **0 命中** 方可推送公开发布与签发 `v1.0.0` tag。

---

## 第六部分：待主人最终确认的参数拍板清单

以下两项核心架构已按主人前期裁决直接锁定进 `spec/SPEC-1.0.md` 与本蓝图：
- ✅ **格式门槛位置**：已锁定独立单行 `.sula-bio/FORMAT`（`sula-bio/format read=1 write=1\n`），`bio.json` 字节级永久不可变。
- ✅ **公开仓策略**：已锁定全新根提交 + 脱敏自举 Standard 1.0 `.sula-bio/`，私有仓封存不动。

开工 `WP1` 前，仅剩以下 **2 项默认策略参数**请主人一句话确认（若无异议，默认按推荐值冻结进 `WP4`/`WP5` 代码）：

1. **Spool 保留期与 `capture_health` 告警阈值**：
   - 默认值：已投影原始 spool 保留 **7 天**，未归属 spool 保留 **90 天**（满 45 天告警）；`capture_health` 死人开关触发条件为：源文件 `mtime` 领先末次捕获 **> 24 小时**、未归属积压 **> 72 小时**、或距厂商保留期 **< 7 天**。是否直接采用？
2. **控制者签名门控（未签名 law 降为 `proposal`）的默认生效范围**：
   - 推荐默认：**仅当账本在 `genesis.inception` 或 `controllers/events/` 中显式声明了控制者时自动开启**；个人零配置账本无控制者时所有合法 law 事件直接生效（零摩擦）。是否确认？
