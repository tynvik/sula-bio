# AGENTS.md — Sula Bio 仓库开发与代理协作协议

本仓库（`github.com/tynvik/sula-bio`）已完全切换为**以自身的 `.sula-bio/`（Sula Bio v1.2）作为唯一项目记忆体**，并已铭刻本项目的两条 `ethos` 器物之心与 `v0.1.0`–`v1.0.0` 多模型协同血统。所有在本仓库工作的 Agent 与开发者均按本协议执行开工读取、按需联想、开发记录与交付校验。

---

## 1. 开工读取（Boot）

新会话进入本仓库后，优先使用本机已安装的 `sula-bio` 读取项目画像、折叠后的当前世界状态与常驻铁律（显式指定 `--entity @here`，避免与主机 `@host` 混淆）：

```bash
sula-bio --entity @here describe
sula-bio --entity @here world
sula-bio --entity @here laws show
sula-bio --entity @here status
```

修改具体文件、排查特定错误码、检索项目理念或追溯既有因果链时，按需调用 `associate`（双频共振联想：技术排障默认静默 `grain`，概念/审美 cue 精准浮现 `ethos`，无高信噪比命中时静默返回 `quiet: true`）、`recall` 或 `trace`：

```bash
sula-bio --entity @here associate cmd/sula-bio/arch_test.go internal/safeexec
sula-bio --entity @here associate "器物之心 单晶体 美学"
sula-bio --entity @here recall --query "<关键词>" [--layer state|grain] [--scope project:sula-bio] --include-sessions
sula-bio --entity @here recall --topic architecture --limit 20
sula-bio --entity @here session search --query "<关键词>"
sula-bio --entity @here trace <entry-id-prefix | session:<id>#turn:<n>>
```

> 本仓库的 `.sula-bio/bio.json` 使用相对主体路径 `attached_to.path: ".."` 且默认 `policy.read_refresh: false`。在主仓或任意 Git worktree 下运行只读查询及旁路会话收割（仅写入被 `.gitignore` 排除的 `sessions/` 与 `local/`）均不会污染 `git status`。

---

## 2. 开发中的记忆与铁律维护

- **零心智负担会话收割（自动旁路进行，无需每轮手动调用 `session append`）**：
  - MCP `full` 档在 `bio_context` / `bio_describe` / `bio_associate` 时自动按冷却与预算静默增量收割归属本工作区的本地客户端会话至 `.sula-bio/sessions/`（严格按 `cwd` 归属隔离并经 `r3+bl` 写前脱敏）；也可按需手动触发或重建派生索引：

```bash
sula-bio --entity @here harvest --dry-run
sula-bio --entity @here harvest
sula-bio --entity @here index rebuild
```

- **记录重要决策、结论、阶段事实或器物之心**（务必传 `--entity @here`、`--source agent|human`、血统参数 `--role` / `--model` / `--scope` 与幂等键 `--idempotency-key`；若有对应讨论原话，用 `--evidence "session:<id>#turn:<n>"` 建立双向溯源链）：

```bash
sula-bio --entity @here tell \
  --kind decision --topic architecture --source agent \
  --role executor --model "<model-id>" --harness cli --scope project:sula-bio \
  --title "<一句话标题>" \
  --text "<决策背景、取舍与验证依据>" \
  --evidence "session:<id>#turn:<n>" \
  --idempotency-key "<唯一稳定键，如 2026-12-04-xxx>"
```

- **一键挂载或升级本机 Agent 客户端规则与插件**：

```bash
sula-bio setup --dry-run
sula-bio setup
```

- **修正既有记录**（绝不手改历史 `entries/` 文件，用 `correct` 追加修正链）：

```bash
sula-bio --entity @here correct \
  --supersedes <entry-id> --source agent \
  --title "<修正标题>" --text "<原错误与现结论>" \
  --idempotency-key "<唯一稳定键>"
```

- **变更常驻铁律**（先通过 `laws show --json` 获取精确 `head`，严格走 CAS）：

```bash
sula-bio --entity @here laws add \
  --expect-head <laws_head> \
  --op-id "<唯一 op_id>" \
  --scope core \
  --text "<可执行单行铁律>" \
  --why "<变更原因>"
```

- **观测载体变化**：仓库结构或清单出现关键变化后，可用 `sula-bio --entity @here observe` 预览，确需落账时再运行 `sula-bio --entity @here observe --apply`。

---

## 3. 项目硬红线

1. **零第三方依赖与运行时隔离**：`go.mod` 必须保持纯 Go 标准库零外部依赖；`cmd/` 与 `internal/` 严禁引入第三方依赖或 CGO，外部进程调用一律收口至 `internal/safeexec/`（由 `cmd/sula-bio/arch_test.go` 静态门禁强制校验）。
2. **品牌纪律**：产品名统一写作 **`Sula Bio`**，命令写作 **`sula-bio`**，严禁写作固件式末尾加 `S` 变体；文档与 CLI 输出保持冷峻、克制、工程直给，禁堆砌廉价营销词或生物隐喻。
3. **载体与架构红线**：所有可写文件系统（APFS/HFS+/ext4/btrfs/xfs/zfs/overlayfs/FAT32/exFAT/SMB/NFS/9p/FUSE）按内核三态权限与 Hybrid Lock v2 能力自适应直写；真正只读介质（`E_FS_READONLY`）与无存储物理硬件严格不写入，由 `local_proxy` 代持；`--system` 多人共享模式要求 POSIX 权限（`E_FS_NO_POSIX_PERMS`）；产品维持单静态二进制、零重型 Daemon，永不做跨机双向文件同步。
4. **绝不提交瞬态文件、会话日志与密钥**：`.sula-bio/.gitignore` 排除 `local/`、`locks/`、`views/`、`sessions/`、`*.tmp`、`*.corrupt-*`；严禁向仓库、记忆条目或会话日志写入真实密钥、Token 或口令。

---

## 4. 交付前必跑校验

提交前必须确认以下检查全部通过：

```bash
go test -count=1 -race ./...
make vet
sula-bio --entity @here doctor
```
