# Sula Bio

[English](README.md) · [30 秒上手](#30-秒上手) · [缘起](#缘起一份-2002-年的旧档与一次-945-kb-的推倒重来) · [实证](#从-sula-到-sula-bio四纪元淬炼与-24-年异构实盘) · [Standard 1.0 规范](spec/SPEC-1.0.md) · [更新日志](CHANGELOG.md) · [安全策略](SECURITY.md) · [贡献指南](CONTRIBUTING.md) · [治理与演进](GOVERNANCE.md) · [前身](https://github.com/irihiyahnj/sula-vector)

**归主体所有的纯文本哈希链记忆——不归模型，也不归向量库。**

Sula Bio 是一份开放规范（`sula-bio/standard@1`，SPEC-1.0），也是一个零依赖的单一 Go 二进制：它把一个长期存续的主体——仓库、机器、卷、设备，或一个人——的记忆，存成一本不可变纯文本账本，用 `cat` 就能读，用一个 648 行的独立纯标准库 Python 校验器（`verifiers/python/sbverify.py`）就能验。

**有效，重于相似。连续性归主体所有；无状态的模型，只是来访的书吏。**

> **血统**　`Sula`（v0.11–v0.18.15）→ `Sula Vector`（v1.0–v1.7.0）→ `Sula Bio`（`standard@1`）。2026 年 5 月 23 日，那个 945 KB 的单文件前身被诊断为「错在层，不在功能」（*wrong-layer accumulation, not wrong-feature accumulation*），随即推倒；此后的一切，都从那个决定里长出来。标签与设计谱系见 [`irihiyahnj/sula-vector`](https://github.com/irihiyahnj/sula-vector)。

---

## 30 秒上手

安装经官方内置 OpenSSH Ed25519 `SSHSIG` 签名与 SHA-256 核验的静态二进制，并对任意项目一键冷启动：

```sh
# macOS / Linux / *BSD
curl -fsSL https://bio.sula.page/install.sh | sh

# Windows (PowerShell)
irm https://bio.sula.page/install.ps1 | iex

# 初始化 .sula-bio、挂载本机客户端 Harness、提取 Git 里程碑与归属历史对话
cd /path/to/your-repo
sula-bio onboard
```

Agent 进门看到的世界画像（`sula-bio --entity @here describe` / MCP `bio_describe`）与召回输出（`bio_associate`）：

```text
$ sula-bio --entity @here describe
◎ payments-api | project · 2026-04→now · 42e · 18s/410t · git.branch=main
⚠ Contested
  db.pool.max: 64 (k-8a1f2c90) vs 128 (k-3d9e1b04)
§ Laws
  - Never disable idempotency keys on charge retries.
= State
  runtime.deps=zero-stdlib [⊃2] · db.engine=postgres-17
◉ Near
  [2h ago] "Keep checkout webhook timeout at 5s until retry jitter fix lands"

# MCP bio_associate（v1.4 零静默漏检透射泼溅）
LEDGER activated 12 = shown 5 + folded 3 + superseded 2 + withheld 2 (budget 2)
FACETS f1=4 f2=2 f3=1
```

零守护进程、零外部数据库、二进制内零 LLM API Key。用 `sula-bio --entity @here tell` 记下关键决策，用 `sula-bio --entity @here doctor` 验账，或直接 `cat .sula-bio/bio.json` 检查底片本身。

---

## 缘起：一份 2002 年的旧档与一次 945 KB 的推倒重来

这个项目背后的账本里，最早的一条记录写于 2002 年 8 月，最新的一条写于 2026 年 12 月。

中间这二十四年的东西，本来就没打算住在一处：

- **早年旧档**：2002–2015 年的 1,633 条文字、笔记与旧档。
- **近年记录**：2024–2026 年的 60,540 条。其中有路上口述的语音转写、几台机器各自导出的文件、Markdown 笔记库、Git 历史，还有与 Claude、Codex、Gemini、Antigravity、Hermes 往来的数万轮对话。

合起来，是 17 个活跃年份，135 个不同的月份。

把它们往后带，每次都栽在同两个地方。平台几年一死，模型半年一换；每换一次，就得从头把自己再讲一遍。更糟的是向量库。把二十四年整个倒进去，2007 年早已放弃的念头、上个月已被取代的服务器配置，只因为「听起来像」今天的问题，就被捞上来，不声不响地替今天拿了主意。

于是本体得倒过来。仍然成立的，要压过听起来相似的。记忆归它的主体——项目、机器、卷、人；不归来访的模型，也不归租来的数据库。模型是书吏：能干，无状态，半年一换。

第一版就叫 `Sula`，定位是「AI 原生的项目操作系统」。到 v0.18.x，它长成了一个 945 KB 的单文件 `sula.py`，背后是 12 个并行的 `.sula/` 状态目录和 30 多个子命令。2026 年 5 月 23 日，我们停手诊断。结论只有一句：错在层，不在功能。功能本身未必错，错的是它们一层层堆上去的那一层。

同一天，两个重写方案被当场否掉：

- **`events.jsonl` 加适配器**：换了一套词汇，底下仍是一层自己发明的基座。
- **以 git + markdown 为锚**：一个问题就让它站不住——公司治理、客户工作、根本没有代码的领域，怎么办？

第三次，945 KB 收成了一个纯函数：`project_view = render(fragments, conventions)`。底下是一个只增不改的文件夹，装着带类型的纯文本片段，以显式的 `supersedes` 链前后相连。它只用 Python 标准库，没有守护进程，没有数据库。这就是 `Sula Vector`。

到了 11 月，记忆要越出代码仓库，伸向机器、卷、设备，伸向那份 24 年、62,173 轮的语料，脚本走到了头。Sula Bio 是那一炉窑火里留下来的东西：一个 Go 二进制，一份冻结的规范，一种纯文本格式。它是一整块单晶，不是一摞拼起来的层；没有接缝，故障便无处蔓延。

---

## 为什么它与同质化记忆工具不同

每一项机制，都对应一次真实数据上的具体失败。先写伤痕，再写对策。

1. **仍然成立的，压过刚刚导入的；刚说过的话，也不会在收割前隐身。** *2002–2015 年的 1,633 条旧档批量导入时，导入那一刻让它们显得比昨天刚立的规矩还新；而在定时收割到来前，十分钟前刚敲定的约定又容易在未落盘的对话尾部里失踪。* Sula Bio 用两条时间律分治：Bone（骨，`state`）与 Heart（心，`grain`）。Portrait v2（画像）沿两条时间线排序并剥掉批量导入带来的虚假新近度，同时在严格只读的前提下合并 72 小时近场工作记忆（`◉ Near` 与半重叠 `near-cross` 碰撞线索），零磁盘写入。一幅画像不超过 750 tokens，热命中约 3 ms。

2. **矛盾与截断都亮在明处，不暗中调和，也不静默丢弃。** *几十年的主张会演变，会翻转，会彼此打架。记忆若悄悄替你选边、为了塞进 Token 预算静默扔掉一半命中，或者顺着提问里默认的过期版本点头，过期的记录就成了笃定的答案。*
   - 显式取代记作 `[⊃n]`，推断出的影子折叠记作 `[⊃~n]`，两者从不混淆。
   - 未决的冲突升到顶层，标为 `⚠ Contested`。
   - 问题若建立在过期前提上，反谄媚镜面照回的是当前记录，不是附和。
   - `v1.4` 零静默漏检透射泼溅（transmittance splatting）用显式 `LEDGER` 守恒方程交代每一条激活记录的去向（`activated = shown + folded + superseded + withheld`），输出二维 `FACETS` 命中计数，并明确披露未检索范围（`NOT SEARCHED`），绝不悄悄截断。

3. **靠算术，不靠模型。** *模型半年一换；一份要靠模型才能读懂的记忆，也会跟着半年一换。* Sula Bio 的代数不调用任何 LLM：`L1 × L2 × L3`，写时量化，读时算术。
   - Slot Gravity（槽位引力，`KeyDSU`）把指向同一槽位的键并到一处。
   - `Shape@1` 把 36 种结构原语压进一个 `uint64`；跨领域的共振凭结构找到，哪怕两条记录字面上一个词都不重合。
   - 在 Sula-Bench-HD（500 槽位，双轨）上：当前事实命中 100%，过期泄漏 0%，Jaccard = 0 时 R@5 共振 100%，反谄媚 100%。这是项目自己的基准，不是与他人的比较；`sula-bio bench --score` 可以重跑。
   - 默认 MCP 只有 6 个工具，`tools/list` 不超过 4.2 KiB。

4. **无事则静。** *在 62,173 轮上，召回曾卡顿 11 秒；采集依赖不断漂移的客户端日志，和无论有没有事都在空转的轮询。*
   - **召回**：零依赖纯 Go 的 `SBTI02` Block-Max WAND 与磁盘稀疏 `LCRPOST2` `pread` 倒排（配零拷贝增量叠层与有界内存）。在这份 24 年的账本上，热召回低于 100 ms；在 1,000,000 轮规模上，单个词项 84 µs，多词项 WAND 2.06 ms。
   - **采集**：四级主机缓冲（spool），加上对 MCP 进程生死的实时见证与生命周期钩子。代价随事件增长（O(events)），空转轮询为零，覆盖 10 个操作系统/架构目标。

5. **钥匙在主体手里，包括遗忘的那一把。** *24 年的私人记录里，有必须藏起来的，有必须能随时抹去的，也有绝不能被当成指令来读的文字。*
   - 记录以 128 位 CSPRNG 加盐承诺入链；`sula-bio purge` 的擦除可以证明，靠的是密码学，不是口头保证。
   - 召回的每个字段单独做 Spotlighting（逐字段聚光标记），抵御提示注入。
   - 渠道来源上限（channel provenance caps）约束每个渠道能主张多少。
   - `sula-bio hide` / `unhide` 把可见与否，交还给主体自己。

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
  -ldflags="-s -w -X main.version=1.4.3 -X main.releaseSeq=18" \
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
- **槽位折叠解耦（`FoldRev=2`）与检索侧 `ConceptGraph`**：`KeyDSU` 仅按规范槽位键与显式 `amend` 别名折叠（彻底与 `concept.alias.*` 解耦，后者收口为仅用于检索的单跳 `ConceptGraph`），配套 `world-index@5` / `quantize-cache@3`、只读迁移诊断 `sula-bio migrate keys --suggest` 与构建标签工具 `folddiff`。
- **联邦多视图 `world`（`wmc2:`、`SBWS01`、`MaxPeers=128`）**：支持在单一固定 `as_of` 时间点下跨 8 个正交分区（`due`、`contested`、`contested_laws`、`active`、`grain`、`laws`、`sessions`、`focus`）并行投影最多 8 个具名视图，具备类型级先折叠后过滤的 `ScopedFold`、双泳道 `worldGate` 并发隔离（独立 `@here` 泳道与按根路径 `stuck_io` 快速失败）、跨午夜零漂移 `wmc2:` 游标，以及仅存调用方侧的 HMAC 鉴权零明文 `SBWS01` 骨架缓存。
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

## 从 Sula 到 Sula Bio：四纪元淬炼与 24 年异构实盘

本仓库的 Git 历史始于 2026 年 12 月。这是选择，不是缺失。Tynvik Works 从一次洁净室式的单根公开创世中冻结了 `sula-bio/standard@1`（SPEC-1.0），此前多年积累的内部基础设施路径，一条也没有带进来。代码以 Apache-2.0 授权，规范以 CC-BY-4.0 授权。没带进来的那段历史，由前身的公开记录和账本本身作证。下面每一条，都不需要你相信我们。

| 纪元 | 名称 | 时间 | 版本 | 留下了什么 |
|---|---|---|---|---|
| 0 | `Sula` | 2026 年 4–5 月 | `v0.11.0` – `v0.18.15` | 945 KB 单文件、12 个状态目录、30+ 子命令，以及 5 月 23 日那次诊断。标签 `0.12.0`–`v0.18.15` 留存于前身仓库。 |
| 1 | `Sula Vector` | 2026 年 5 月 23 日 – 11 月 7 日 | `v1.0` – `v1.7.0` | `project_view = render(fragments, conventions)`；纯标准库，无守护进程，无数据库；67 次公开提交。 |
| 2 | Sula Bio 预标准 Go 原型 | 2026 年 11 月 – 12 月 8 日 | `v0.1.0` – `v1.2.1` | 上文全部核心机制，由机器（`@host`）、卷、设备与 24 年语料逼出。内部版本。 |
| 3 | Sula Bio 标准版 1.0 | 2026 年 12 月 10 日至今 | `v1.0.0` – `v1.4.3`（`release_seq` 1–18） | 冻结 `sula-bio/standard@1`；洁净室公开创世；70+ 账本无损迁入。 |

内部原型的版本号与公开版本号有重叠，二者不可比较。公开编号从 `v1.0.0`、`release_seq=1` 重新开始。

Sula Vector 的成绩单来自六个月的日常使用，和一次在 444 条现行判断的项目上做的闭卷盲测。盲测用两套独立试卷，两路盲评在 250 项评分中有 248 项一致。结果：

- 规则遵从从 5/14 升到 **14/14**。
- 任务场景从 3–4/16 升到 **16/16**。
- 启动上下文缩小 **63%**（130.7 KB → 48 KB）。

**生产足迹（2026 年 12 月）**

- 8 台 macOS 与 Linux 工作站和服务器，日常在用。
- 70+ 个活跃实体账本，其中有：
  - 16,000+ 条不可变的 `entry@4` 记录
  - 约 100 条 `law-event@4` 常设法则事件
  - 60,000+ 个已缓冲并完成归属的轮次
- 一份 24 年的个人与工程账本（2002 年 8 月 – 2026 年 12 月）：
  - 6,468 个会话，62,173 个哈希链接的轮次
  - 1,378 条提炼条目
  - 2002–2015 年 1,633 条，2024–2026 年 60,540 条
  - 17 个活跃年份，135 个不同月份
- 全部 70+ 个账本无损迁入 `FORMAT read=1 write=1`，同时通过 `sula-bio doctor` 与独立的 648 行纯标准库校验器 `verifiers/python/sbverify.py`（351/351 黄金测试向量）。本仓库自己的 `.sula-bio/bio.json` 带有 `migrated_from` 创世标记。

**三个 60 秒验证**

1. 前身真实存在，决定性的那一天以纯文本留档：

   ```sh
   git ls-remote --tags https://github.com/irihiyahnj/sula-vector
   git clone https://github.com/irihiyahnj/sula-vector
   cat sula-vector/fragments/2026-05-23T05-42-48Z--chronicle-sula-vector-v1-0-design-genealogy.md
   ```

   标签从 `0.12.0` 一直到 `v1.7.0`。

2. 账本不依赖写它的二进制，也能校验：

   ```sh
   git clone https://github.com/tynvik/sula-bio && cd sula-bio
   python3 verifiers/python/sbverify.py --ledger .sula-bio
   ```

3. 数字可以复现：

   ```sh
   sula-bio bench --score
   go test -v ./internal/bio -run TestV111
   ```

---

## 终极愿景：万物自证明身份与跨代际底片

条形码（EAN/UPC）标识的是一类商品，不是你架上的那一件；IP 与域名标识的是网络上的一个位置，不是位置上的那台机器；云账户归发放它的厂商所有。计算世界至今缺一个根协议，让一个具体而长期存续的主体拥有自证明的身份（`eid2`），和一卷属于它自己的记忆底片。这个主体可以是一个仓库、一台机器、一个卷、一台设备、一间工作室，或一段绵延数十年的作品。那卷底片是纯文本，用 `cat` 就能读，几十年后仍能用密码学验证。Sula Bio 是朝这一层迈出的一步。底片永恒，暗房随代际复利。

---

## 开源许可

- **软件源码**（`cmd/`、`internal/`、`adapters/`、`scripts/`、`verifiers/`）：[Apache License 2.0](LICENSE)
- **标准规范与一致性向量**（`spec/`、`spec/vectors/`、`spec/registry/`）：[CC-BY-4.0](LICENSE-SPEC)
- **归属与商标声明**：[NOTICE](NOTICE)
