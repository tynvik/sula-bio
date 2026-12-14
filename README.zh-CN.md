# Sula Bio

[English](README.md) · [Standard 1.0 规范](spec/SPEC-1.0.md) · [安全策略](SECURITY.md) · [贡献指南](CONTRIBUTING.md) · [治理与演进](GOVERNANCE.md)

**Sula Bio**（命令：`sula-bio`，规范标识：`sula-bio/standard@1`）是一套面向代码仓库、主机、存储卷与长期项目的**本地优先、纯文本、密码学可验证**记忆账本协议与 MCP（Model Context Protocol）服务端参考实现。

**本体定位**：*求真先于相似，主体自持连续性，无状态模型只是来访书记员（Validity over similarity; subject-owned continuity; stateless models as visiting clerks）。*

参考实现为单静态二进制文件（`CGO_ENABLED=0`、纯 Go 标准库零第三方依赖、零常驻守护进程、零云端绑定）。

---

## 三层架构（`L1 × L2 × L3`）

- **L1 — 规范级密码学账本内核（Normative Cryptographic Ledger Core）**：不可变纯文本格式（`FORMAT read=1 write=1`、字节终生不可变 `bio.json`、`entry@4`、`law-event@4`、`session-turn@2`、`controller-event@1`、`erasure@1`）、受限 JCS、`FrameTuple`、加盐内容承诺、`SSHSIG` 控制者预轮换与顺序无关 DAG 折叠（`state` × `grain`、`Contested` 检测）。任意独立校验器（如 `verifiers/python/sbverify.py`）须在 L1 状态上逐位一致。
- **L2 — 确定性离散量化代数（Deterministic Discrete Quantization Algebra）**：零模型、完全可复现的 L1 派生层——治理主权门控的 `amend` 叠层（`told:human✓` > `told:human` > `told:agent`）、`Shape@1` 结构指纹、`KeyDSU` 槽位等价类以及显式取代（`[⊃n]`）与推断折叠（`[⊃~n]`）的诚实 provenance 标注。
- **L3 — 非规范参考认知启发式（Non-Normative Reference Cognitive Heuristics）**：可随时丢弃重建的预算受限排序与综合层——`Portrait v2`、Drain 风格声明聚类、Challenger 与张力检测、`ore@2` 会话矿脉提炼以及 `turn_index.bin` 有界预算 Block-Max WAND 检索。

---

## 六条架构铁律

1. **自证明通用主权身份（`eid2`）**：每个账本以单行 fail-closed 门禁文件 `.sula-bio/FORMAT`（`sula-bio/format read=1 write=1`）和字节级永久不可变的 `.sula-bio/bio.json`（`sula-bio/entity@1`）为根；`entity_id`（`eid2`）由 `genesis` 密码学推导，与宿主机路径、VCS 分支及操作系统用户名解耦。
2. **纯文本胶片与可丢弃暗房**：权威真相严格以未压缩 UTF-8 纯文本（`.md`、`.json`、`.jsonl`、`.txt`）落盘；二进制增量目录（`SBEC01`）与渲染视图（`views/`）均为可随时删除并确定性重建的派生缓存。
3. **一事实一不可变文件**：所有共享面变更（`entry@4`、`law-event@4`、`erasure@1`、`controller-event@1`）均创建新的内容寻址文件；Git 多分支合并无需自定义 merge driver，亦无线性序号锁冲突。
4. **双时间律（骨 `state` × 心 `grain`）**：每条 `entry@4` 显式声明 `temporal_law`：
   - **骨（`state`）**：可演进的事实、决策、边界、事件与结论，新记录通过 `supersedes` 折叠覆盖旧状态。
   - **心（`grain`）**：跨时间并存的准则、印象、反思与未决问题，仅被显式 `correction` 修正。
5. **客户端无关捕获与读路径纯粹性**：所有只读命令与 MCP 读工具执行零账本写入，严禁在读路径触发日志抓取；原始轮次捕获通过主机级暂存池（`$SULA_BIO_DATA/spool/`）与实体归属投影彻底解耦。
6. **零守护进程与零时钟信任内核**：核心密码学校验不依赖本机时钟信任、外部时间戳机构（TSA）或常驻后台服务。

---

## 安装与构建

### POSIX（macOS / Linux / FreeBSD / OpenBSD / NetBSD）

`scripts/install.sh` 内置官方发布根 SSH Ed25519 公钥，强制调用系统 `ssh-keygen -Y verify -n sula-bio-release@1` 校验 `sula-bio/release@1` 清单签名、有效期与制品 SHA-256 后原子安装：

```sh
./scripts/install.sh --bindir "$HOME/.local/bin"
```

### Windows（PowerShell）

`scripts/install.ps1` 内置同一根 SSH 公钥，调用 Windows 内置 OpenSSH `ssh-keygen -Y verify` 与 `Get-FileHash -Algorithm SHA256` 校验，并通过 `.exe.old` 安全原子改名安装：

```powershell
.\scripts\install.ps1
```

### 源码可复现构建（纯 Go 标准库）

```sh
CGO_ENABLED=0 go build -trimpath -buildvcs=true \
  -ldflags="-s -w -X main.version=1.1.4 -X main.releaseSeq=9" \
  -o bin/sula-bio ./cmd/sula-bio
```

查看版本与内嵌零第三方依赖 SBOM：

```sh
./bin/sula-bio version --json
go version -m ./bin/sula-bio
```

---

## 快速上手（60 秒非空冷启动）

```sh
# 1. 一键冷启动：初始化（或复用）.sula-bio、挂载本机客户端 Harness、提取高信号 Git 里程碑、
#    增量收割本机与当前工作区匹配的既有 Agent 对话、提炼踩坑陷阱（ore@2）并当场输出首张老兵画像
sula-bio onboard

# 2. 记录一条持久化决策（state）与一条常驻铁律（laws@4 DAG）
sula-bio --entity @here tell \
  --source human --kind decision --topic architecture \
  --title "保持运行时零第三方依赖" \
  --text "所有生产构建均使用 CGO_ENABLED=0 与纯 Go 标准库。" \
  --idempotency-key "2026-arch-zero-deps"

sula-bio --entity @here laws add \
  --op-id "law-no-cgo" \
  --text "严禁在 go.mod 中引入 CGO 或外部模块依赖。" \
  --why "保证 10 个目标平台的可复现构建"

# 3. 查看折叠后的世界画像、提炼的陷阱与指令、联想检索与全量自检
sula-bio --entity @here describe
sula-bio --entity @here recall --ore top
sula-bio --entity @here associate "go.mod CGO"
sula-bio --entity @here doctor
```

---

## 核心能力总览

### 写时量化，读时算术（`v1.1.2`：L1/L2/L3 单晶收敛 · 60 秒冷启动 · MCP 活跃见证 · 数学上界闭合）

在不引入任何本地向量模型、外部数据库、后台守护进程或内置 LLM API Key 的前提下，`v1.1.2` 在 100% 兼容 Standard 1.0（`FORMAT read=1 write=1`、`bio.json` 字节不可变、可读 $O(n)$ `sbverify.py <= 650` 行）之上完成 L1/L2/L3 分层收敛、治理主权闭环与 60 秒非空冷启动：

- **规模无关 `O(k)` 会话与矿脉读路径（`local/turn_index.bin` `SBTI02 format v1` + `ore@2`）**：采用 64 词稀疏词典目录（`O(log V)` `ReadAt`）、协调因子数学上界严格闭合的 128 轮 Block-Max WAND 倒排、精确 `(file_id, byte_offset, byte_len)` `pread` 切片与实时单行加盐承诺（`c_i`）核验及窗口脱敏，从 1,000 轮到 1,000,000 轮保持亚毫秒至低毫秒查询；`ore@2` 在 `harvest --due` 按 `O(Δ)` 增量字节推进并持久化定位快照，`bio_recall(ore="top")` 实现 `O(1)` 毫秒直出。
- **纯英文低税协议外壳与言行合一折叠**：全部系统分节头、槽位卡（明确区分显式取代 `[⊃n]` 与推断影子折叠 `[⊃~n]`、`⟂ ledger=...`、`⟂ challenger`）、顶层 `⚠ Contested`、EVI `↳` 微提示与 `<<<EVIDENCE-DATA>>>` 蒸馏围栏统一收口为极简英文电报体（外壳 Token 降幅 `-57.1%`，内置 0-CJK 自动化门禁），用户条目与原话 100% 原样透传。
- **治理主权硬闭环（`sula-bio amend`、`bio_record.amend`）**：仅认通道硬盖章 `Provenance`（`told:human✓` > 无控制器 `told:human` > `told:agent`，彻底封堵自报 `actor_role` 越权）；来访 Agent 写入的张力裁决仅作为待审附注，绝不静默抹除张力；默认 `Portrait v2` 移除基于引用次数的 `dormant-law` 假阳性。
- **槽位引力 `Slot Gravity` 与鲜尾挑战者**：内置领域中立双语属性同义表与等价并查集（`KeyDSU`），采用 Drain 风格声明模板掩码折叠存量无键状态（严格隔离 `staging`/`prod` 与真实主机编号如 `host-1`，绝不误伤普通英文单词），探测未入账最新聊天更新（`⟂ challenger`）并执行反谄媚过期前提镜像核对（`⟂ ledger=...`）。
- **形码 `Shape@1` 存量冷启动融合与跨域共振（36 原语 `uint64` 位图）**：采用 **语料自适应 IDF 共振阈值（Corpus-Adaptive IDF Resonance Threshold）** 与严格 ASCII 词界匹配，在未标存量账本上执行正向叠加融合（含 `QuerySoftResonance` 软线索兜底），确保 `bio_associate(cues, shape)` 永不冲刷 Rank #1 `told:human` 核心条目，同时识别零词面重叠的跨领域同形回路（`↻ iso`）与盲点指纹。
- **双时间流 `Portrait v2` 与 `Sula-Bench-HD`（`sula-bio bench`）**：`bio_describe` 默认紧凑视图控制在 `<= 750 Tokens` 内并经 `local/portrait.cache` 达 `< 20 ms` 缓存命中——顶层暴露结构性 `⚠ Contested`，彻底剔除无 `event_time` 批量 `imported` 的虚假近期时间与归档概览霸榜，为近期高权重 `grain`（优先 `told:human✓` / `told:human`）保留专门 `◇ Pulse` 席位，维持 6 个默认 MCP 核心工具（`tools/list <= 4.2 KiB (4,304 B)`），内置 5 套件回归基准（`CT` / `SI` / `T` / `Portrait` / `HybridShape`）。

### 双平面存储与 `git worktree` 安全

- **共享面（`.sula-bio/`）**：随 Git 跟踪的便携纯文本真相（`FORMAT`、`bio.json`、`entries/`、`laws/events/`、`erasures/`、`controllers/events/`、`signals/`）。
- **私有面（`PrivateRoot(eid)`）**：
  - **Git 仓库（Mode i）**：落盘至 `<git-common-dir>/sula-bio/e/<eid2>/`，同一仓库的多个 `git worktree` 安全共享 `sessions/`、`local/`、`locks/`、`cursors/`、`journal/`、`peers.json` 与 `trust.json`，彻底免疫 `git clean -fdx` 与 worktree 删除。
  - **非 Git 目录（Mode ii）**：落盘至 `.sula-bio/private/`（默认 gitignore）。
  - **沙箱显式覆写（Mode iii）**：通过 `$SULA_BIO_CONFIG/placement.json` 指定隔离目录。
- **预写日志（`journal/` WAL）**：共享面写入前先写 WAL；在 detached `HEAD` / rebase / bisect 状态下安全暂存为 `pending` 并返回 `E_DETACHED_HEAD`，切回分支后通过 `sula-bio journal apply` 或 `sula-bio recover` 无损落盘。

### 自动争议检测、预算瀑布流与 `SBEC01`

- 同 `subject_key` 并发无链活跃 `state` 条目、同父并发 `supersedes` 分叉、同键异正文及显式 `conflicts_with` 自动归入 `Contested`。
- `sula-bio world` 按严格优先级瀑布流分配字节预算：
  `Contested → Standing Laws → Due Reviews → Active Focus → Active State → Grain`，并由可丢弃分片增量目录 `SBEC01`（`PrivateRoot/local/entry_catalog.bin`）加速大规模账本读取。
- 高频遥测写入 `signals/<source>/<YYYY-MM>.jsonl`，仅在状态去抖迁移时升格为 `entry@4`。

### 无合并冲突常驻铁律 DAG（`laws@4`）

- 铁律变更以内容寻址事件写入 `laws/events/<2hex>/<event_hash>.json`，采用内容派生 `law_id`（`L-<base32[:10]>`）。
- 跨分支并发 `add`/`edit`/`retract` 采用故障安全 **OR-Set Add-Wins** 语义：并发撤回永不压过并发新增或修改，多变体前沿在 `world` 置顶告警，需通过完整 `expect_rev` 执行 `resolve` 统一裁决。

### 加盐承诺与密码学擦除（`purge`）

- `entry@4` 与 `session-turn@2` 为每条记录生成独立 128-bit OS CSPRNG `salt` 计算内容承诺。
- `sula-bio purge` 原地剥离 `content_meta`/`salt`、替换正文为 `[ERASED]\n` 并写入不可变 `erasure@1` 墓碑，级联清理 `PrivateRoot/local/`、spool、cursors 与 `journal/`，对重放恒定返回零 Oracle 错误 `E_ERASED`；若文件仍留存于 Git 历史则告警 `W_PURGE_IN_GIT_HISTORY`（绝不自动改写 Git 历史）。

### 四层客户端无关捕获与 `attrib@1`

- **Tier A**：向 `$SULA_BIO_DATA/spool/inbox/` 原子投递 `sula-bio/turn@1` JSONL 或 OTLP-JSON。
- **Tier B**：通用客户端钩子通过 `sula-bio ingest --hook auto|<adapter>` 接入（支持厂商无关通用结构提取或具名适配器）。
- **Tier C**：声明式 `sula-bio/adapter@1` JSON 描述符（内置 `adapters/*.json`、经 `trust.json` 哈希批准的外部描述符，以及 `sula-bio harvest --discover` / `--adopt` 结构化自发现与一键纳管），由非守护 OS 定时器（`sula-bio setup --timer`）定期执行。
- **Tier D**：`sula-bio run -- <cmd>`（零 MITM 环境变量注入）、`bio_checkpoint` 与 `session append`。
- 按 turn 综合全部 `workspace_uris` 评分投影（`attrib@1`），不同非空 `tenant` 间硬隔离防串库，支持 `sula-bio reattribute`、统一 `.sula-bio-link` / `$SULA_BIO_CONFIG/links.json` 路由（`sula-bio link|unlink`）与双时钟暂存池治理（`sula-bio spool status|triage|assign|dismiss`），并通过 `capture_health` 死人开关与 **实时事件驱动 MCP/Hook 活跃见证对账（Real-Time Live Witness Reconciliation）**（`W_CAPTURE_HEALTH`）主动预警静默漏收与捕获停摆。

### MCP 协议配置（`mcp-profile@1`）与主体主权

- 严格 stdio **NDJSON**（拒绝 `Content-Length` 帧）、专用 `sula-bio://` 资源 URI、全部只读工具声明 `readOnlyHint: true` 且零真相层写入。
- **默认精简 `--profile core`（6 工具，`tools/list <= 4.2 KiB (4,304 B)`）**：默认暴露 `bio_describe`、`bio_associate`、`bio_recall`、`bio_trace`、`bio_record`、`bio_laws`（完整治理与隔离模式仍保留 `--profile full|readonly|guard`），单次 `bio_describe` 即可完成进门（含 `@here`、`@host` 核心铁律及异常时单行 `W_CAPTURE_HEALTH`）。
- **免挂载按需跨目录只读对话与 `hide`/`unhide`**：无需提前注册或 `peer link`，可通过 `--entity <dir>` / `path:<dir>`（CLI）或 `entity: "<dir>"`（MCP）直接对其他账本目录发起只读查询，跨目录写入硬拦截返回 `E_READONLY_CROSS_ENTITY`。任意主体可通过 `sula-bio hide` / `unhide`（落盘 `PrivateRoot(eid)/visibility.json`，`0600`，不改动 `bio.json`）自主隐藏：仅在其自身目录树与同仓 Git worktree 内正常服务，外部路径/别名/`@id`/通配扫描统一拒止，仅对已显式配置入站 `peer` 授权的主体放行。
- **按调用多 Root 消歧**：多 root 会话自动注册 `@root:<n>`；未传 `cwd`/`workspace` 访问 `@here` 时读返候选菜单、写 fail-closed 报 `E_HERE_AMBIGUOUS`。
- **租户防火墙与同源合并聚光灯隔离**：阻断跨租户自动检索与跨目录访问；连续同源非可信历史文本合并包裹随机 nonce `<<<SULA-BIO-DATA ...>>>` 隔离信封；MCP 写入来源严格封顶 `told:agent`。

### 统一 `SSHSIG`、控制者治理、工作区信任、离线联邦与自升级

- `sula-bio controllers`：门限控制者 DAG，支持 KERI `next_digest` 预轮换、可选 FIDO2 `sk-ssh-ed25519@openssh.com` 硬件门禁，以及无时钟 `honored` 集合吊销（`controllers/honored/<fp>.txt`）。
- `sula-bio trust`：在 `PrivateRoot/trust.json` 中对外部捕获适配器、Peer 授权、观察器与扩展目录执行哈希锁定审批。
- `sula-bio bundle export|import`：单向自校验 `sula-bio/bundle@1` 离线归档（`ustar` / 可选 `.tar.gz`），永不做跨机双向同步引擎。
- `sula-bio upgrade`：强制校验 `SSHSIG`、`release_seq` 单调递增防回滚、`expires` 防冻结，并在零执行前提下通过 `debug/buildinfo` 与 `ELF`/`Mach-O`/`PE` 静态查验后原子替换二进制。

---

## 一致性校验与测试

仓库内置 **351 例黄金测试向量**（覆盖 11 个分类，`spec/vectors/`）以及独立零依赖、PEP-8 可读 $O(n)$ Python `Reader-L1` 第二校验器（`verifiers/python/sbverify.py`，≤ 650 行）：

```sh
# 双实现交叉验证 351 例黄金向量（Python sbverify.py + Go）
make vectors

# 使用独立 Python 校验器验证任意 Standard 1.0 账本
python3 verifiers/python/sbverify.py --ledger /path/to/repo/.sula-bio

# 全量竞态测试、跨平台静态检查、5 解析器模糊测试与可复现构建校验
make test
make vet
make fuzz-smoke FUZZTIME=10s
make repro-check
```

---

## 开源许可

- **软件源码**（`cmd/`、`internal/`、`adapters/`、`scripts/`、`verifiers/`）：[Apache License 2.0](LICENSE)
- **标准规范与一致性向量**（`spec/`、`spec/vectors/`、`spec/registry/`）：[CC-BY-4.0](LICENSE-SPEC)
- **归属与商标声明**：[NOTICE](NOTICE)
