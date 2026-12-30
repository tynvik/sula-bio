# Sula Bio

[简体中文](README.zh-CN.md) · [30-Second Quickstart](#30-second-quickstart) · [Why it exists](#why-sula-bio-exists) · [Proof](#lineage-four-ascents--24-year-production-proof) · [Standard 1.0 Specification](spec/SPEC-1.0.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Governance](GOVERNANCE.md) · [Predecessor](https://github.com/irihiyahnj/sula-vector)

**Plain-text, hash-chained memory that belongs to its subject — not to a model, not to a vector database.**

Sula Bio is an open specification (`sula-bio/standard@1`, SPEC-1.0) and a zero-dependency single Go binary that keeps the memory of a long-lived subject (a repository, a machine, a volume, a device, a person) as an immutable plain-text ledger readable with `cat` and verifiable by an independent 648-line stdlib-only Python verifier (`verifiers/python/sbverify.py`).

**Validity over similarity. Subject-owned continuity; stateless models as visiting clerks.**

> **Lineage** · `Sula` (v0.11.0–v0.18.15) → `Sula Vector` (v1.0–v1.7.0) → `Sula Bio` (`standard@1`). On May 23, 2026, the 945 KB single-file predecessor was diagnosed with *wrong-layer accumulation, not wrong-feature accumulation* and burned down; everything in this repository descends from that decision. Tags and design genealogy: [`irihiyahnj/sula-vector`](https://github.com/irihiyahnj/sula-vector).

---

## 30-Second Quickstart

Install the signed static binary (verified via pinned OpenSSH Ed25519 `SSHSIG` + SHA-256) and cold-start a repository:

```sh
# macOS / Linux / *BSD
curl -fsSL https://bio.sula.page/install.sh | sh

# Windows (PowerShell)
irm https://bio.sula.page/install.ps1 | iex

# Initialize .sula-bio, wire local agent harnesses, extract Git milestones & matching transcripts
cd /path/to/your-repo
sula-bio onboard
```

What an agent sees on entry (`sula-bio --entity @here describe` / MCP `bio_describe`) and on recall (`bio_associate`):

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

# MCP bio_associate (v1.4 zero-silent-omission transmittance splatting)
LEDGER activated 12 = shown 5 + folded 3 + superseded 2 + withheld 2 (budget 2)
FACETS f1=4 f2=2 f3=1
```

No daemon, no database, no LLM API key inside `sula-bio`. Record decisions with `sula-bio --entity @here tell`, inspect integrity with `sula-bio --entity @here doctor`, or inspect the ledger directly with `cat .sula-bio/bio.json`.

---

## Why Sula Bio Exists

The oldest record in the ledger behind this project is dated August 2002. The newest is from December 2026.

None of it was made to live in one place. There are 1,633 writings, notes, and early archives from 2002–2015. There are 60,540 records from 2024–2026: voice transcripts recorded on the road, exports from different machines, Markdown vaults, Git histories, and tens of thousands of dialogue turns with Claude, Codex, Gemini, Antigravity, and Hermes. In all, 17 of those years are active, across 135 distinct months.

Carrying that material forward failed in two ways. First, platforms die every few years and models turn over every six months, and each switch meant explaining yourself again from the beginning. Second, when the archive was poured into a vector database, an idea abandoned in 2007, or a server configuration superseded last month, came back because it resembled today's question. Then it quietly decided the answer.

So the ontology had to be inverted. What still holds must outrank what sounds alike. Memory must belong to its subject (the project, the machine, the volume, the person), not to the model that happens to be visiting and not to a database rented from someone else. Models are clerks who visit: capable, stateless, and replaced every six months.

The first attempt was called simply `Sula`, an "AI-native project operating system." By v0.18.x it had grown into a 945 KB single file, `sula.py`. That file wrote to 12 parallel `.sula/` state directories through more than 30 subcommands. On May 23, 2026, we stopped adding features and diagnosed what had gone wrong. The diagnosis was *wrong-layer accumulation, not wrong-feature accumulation*: the problem was not which features had been built but the layer they had been built on.

We rejected two rewrites the same day:

- **`events.jsonl` plus adapters.** This only renamed the problem; it was still a substrate of our own invention.
- **Anchoring everything on Git and Markdown.** This failed on one question: what about company governance, client work, or domains with no code at all?

The third attempt reduced 945 KB to one pure function, `project_view = render(fragments, conventions)`. Its storage is an append-only folder of typed plain-text fragments linked by explicit `supersedes` chains. It used the Python stdlib only, with no daemon and no database. That was `Sula Vector`.

By November, memory had to reach past repositories to machines, volumes, devices, and the full 24-year, 62,173-turn corpus, and scripts reached their limit. Sula Bio is what came out: one Go binary, one frozen specification, one plain-text format. It is grown as a single crystal rather than assembled from layers, so there are no seams for a failure to travel along.

---

## What Makes It Different

Each property below exists because something specific broke on real data. The break is stated first, in italics.

1. **What still holds outranks what was imported last — while fresh working memory stays visible.** *When 1,633 records from 2002–2015 were imported in bulk, the import made them look newer than a rule written the day before; meanwhile, decisions made ten minutes ago in an unharvested chat tail could vanish until the next timer tick.* Sula Bio keeps two temporal laws, Bone (`state`) and Heart (`grain`). Portrait v2 ranks along both timelines with bulk-import recency stripped and merges a strictly read-only 72-hour near-field tail (`◉ Near`, plus half-overlap `near-cross` collision clues) without writing a single byte to disk. A portrait fits in at most 750 tokens and takes about 3 ms on a warm hit.

2. **Contradiction and omission stay visible.** *Two decades of claims evolve, reverse, and contradict each other. If memory silently picks a winner, drops half the matches to fit a token cap, or agrees with whichever version a question assumes, a stale record becomes a confident answer.*
   - Explicit supersession (`[⊃n]`) is never confused with an inferred shadow fold (`[⊃~n]`).
   - Unresolved conflict is raised to a top-level `⚠ Contested`.
   - When a question rests on a stale premise, an anti-sycophancy mirror returns the current record instead of agreeing.
   - Zero-silent-omission transmittance splatting (`v1.4`) accounts for every activated record in an explicit `LEDGER` conservation equation (`activated = shown + folded + superseded + withheld`), reports 2D `FACETS` hit tallies, and discloses unsearched scopes (`NOT SEARCHED`) rather than dropping matches quietly.

3. **Arithmetic, not inference.** *Models turn over every six months. A memory that needs a model to interpret it turns over with them.* Sula Bio's algebra uses no LLM: `L1 × L2 × L3`, Quantize on Write, Arithmetic on Read.
   - Slot Gravity (`KeyDSU`) merges keys that name the same slot.
   - `Shape@1` packs 36 structural primitives into a `uint64`. Resonance across domains is then found by structure, even when two records share no words at all.
   - On Sula-Bench-HD (500 slots, dual-track), the results are: 100% current-truth hit, 0% stale leak, 100% R@5 resonance at Jaccard = 0, and 100% anti-sycophancy. Sula-Bench-HD is the project's own benchmark, not a comparison with other systems; `sula-bio bench --score` reruns it.
   - The default MCP surface is six tools, and `tools/list` fits in 4.2 KiB.

4. **Nothing runs while nothing happens.** *Recall across 62,173 turns once stalled for 11 seconds. Capture depended on client logs that kept drifting and on polling that ran whether or not anything happened.*
   - **Recall** uses pure-Go `SBTI02` Block-Max WAND and on-disk sparse `LCRPOST2` pread postings with zero-copy delta overlays and bounded RAM. On the 24-year ledger, warm recall takes under 100 ms. At 1,000,000 turns, a single-term query takes 84 µs and a multi-term WAND query takes 2.06 ms.
   - **Capture** is a four-tier host spool, a real-time witness of MCP process birth and death, and lifecycle hooks. Cost is O(events), with zero idle polling, on 10 OS/arch targets.

5. **The subject holds every key, including the one for forgetting.** *Twenty-four years of personal records include what must stay private, what must be erasable on demand, and text that must never be read as an instruction.*
   - Records are bound by 128-bit CSPRNG salted commitments, so `sula-bio purge` erases content provably, by cryptography rather than by assurance.
   - Each recalled field is spotlighted against prompt injection.
   - Channel provenance caps limit what any one channel may assert.
   - `sula-bio hide` and `unhide` leave visibility to the subject.

---

## Three-Layer Architecture (`L1 × L2 × L3`)

- **L1 — Normative Cryptographic Ledger Core**: Immutable plain-text format (`FORMAT read=1 write=1`, byte-immutable `bio.json`, `entry@4`, `law-event@4`, `session-turn@2`, `controller-event@1`, `erasure@1`), Restricted JCS, `FrameTuple`, salted content commitments, `SSHSIG` controller pre-rotation, and order-independent DAG folding (`state` × `grain`, `Contested` detection). Independent verifiers (`verifiers/python/sbverify.py`) agree bit-for-bit on L1 state.
- **L2 — Deterministic Discrete Quantization Algebra**: Reproducible, zero-LLM projections over L1 — governance-gated `amend` overlays (`told:human✓` > `told:human` > `told:agent`), `Shape@1` structural fingerprints, `KeyDSU` slot equivalence classes, and explicit (`[⊃n]`) vs inferred (`[⊃~n]`) fold provenance tags.
- **L3 — Non-Normative Reference Cognitive Heuristics**: Disposable, budget-bounded ranking and synthesis — `Portrait v2`, Drain-style declarative clustering, Challenger / tension detection, `ore@2` session prospecting, and Bounded-Budget Block-Max WAND search over `turn_index.bin`.

---

## Architectural Invariants

1. **Universal Self-Certifying Identity (`eid2`)**: Every entity begins with a fail-closed `.sula-bio/FORMAT` gatekeeper (`sula-bio/format read=1 write=1`) and a byte-immutable `.sula-bio/bio.json` (`sula-bio/entity@1`). Its `entity_id` (`eid2`) is cryptographically derived from `genesis` and independent of host paths, VCS branches, or OS usernames.
2. **Plain-Text Source of Truth, Disposable Caches**: Canonical truth is stored strictly as uncompressed UTF-8 plain text (`.md`, `.json`, `.jsonl`, `.txt`). Binary indexes (`SBEC01`) and rendered views (`views/`) are disposable caches that can be deleted and deterministically rebuilt.
3. **One Fact, One Immutable File**: Every shared-plane mutation (`entry@4`, `law-event@4`, `erasure@1`, `controller-event@1`) writes a new content-addressed file. Git merges require no custom merge driver and no linear sequence lock.
4. **Dual Temporal Law (`Bone × Heart`)**: Every `entry@4` carries an explicit `temporal_law`:
   - `state` (**Bone**): mutable operational assertions (`fact`, `decision`, `boundary`, `observation`, `event`, `incident`, `resolution`) where superseding entries fold older claims out of the active view.
   - `grain` (**Heart**): enduring qualitative records (`ethos`, `impression`, `reflection`, `question`) that coexist across time and are superseded only by explicit `correction` entries.
5. **Client-Agnostic Capture & Read Purity**: Read operations perform zero ledger writes and never scrape transcripts. Capture is decoupled from attribution through a host spool (`$SULA_BIO_DATA/spool/`).
6. **Zero-Daemon, Zero-Clock-Trust Verification**: Verification depends neither on trusted wall clocks nor on external timestamp authorities or cloud services.

---

## Installation

### POSIX (macOS, Linux, FreeBSD, OpenBSD, NetBSD)

`scripts/install.sh` pins the official release root SSH Ed25519 public key, verifies the `sula-bio/release@1` manifest via `ssh-keygen -Y verify -n sula-bio-release@1`, checks expiry and SHA-256, and installs atomically:

```sh
./scripts/install.sh --bindir "$HOME/.local/bin"
```

### Windows (PowerShell)

`scripts/install.ps1` pins the same root SSH Ed25519 public key, verifies `sula-bio/release@1` via Windows OpenSSH `ssh-keygen -Y verify`, checks `Get-FileHash -Algorithm SHA256`, and performs safe `.exe.old` atomic installation:

```powershell
.\scripts\install.ps1
```

### Build from Source (Pure Go Standard Library)

```sh
CGO_ENABLED=0 go build -trimpath -buildvcs=true \
  -ldflags="-s -w -X main.version=1.4.3 -X main.releaseSeq=18" \
  -o bin/sula-bio ./cmd/sula-bio
```

Check version and embedded zero-dependency SBOM:

```sh
./bin/sula-bio version --json
go version -m ./bin/sula-bio
```

---

## Quickstart (60-Second Cold Start)

```sh
# 1. One-click bootstrap: initialize (or reuse) .sula-bio, wire local agent harnesses,
#    extract high-signal Git milestones, harvest matching local agent transcripts,
#    prospect visitor traps & orphan directives (ore@2), and print Portrait v2
sula-bio onboard

# 2. Record a durable decision (state) and a standing law (laws@4 DAG)
sula-bio --entity @here tell \
  --source human --kind decision --topic architecture \
  --title "Keep runtime zero-dependency" \
  --text "All production builds compile with CGO_ENABLED=0 and pure Go stdlib." \
  --idempotency-key "2026-arch-zero-deps"

sula-bio --entity @here laws add \
  --op-id "law-no-cgo" \
  --text "Never introduce CGO or external module dependencies in go.mod." \
  --why "Reproducible cross-OS builds across 10 targets"

# 3. Inspect active world state, extracted traps/directives, associations, and verify integrity
sula-bio --entity @here describe
sula-bio --entity @here recall --ore top
sula-bio --entity @here associate "go.mod CGO"
sula-bio --entity @here doctor
```

---

## Core Capabilities

### Quantize on Write, Arithmetic on Read (`v1.1.2`: L1/L2/L3 Convergence · 60s Onboard · MCP Live Witness · Hardened Bounds)

Without introducing embeddings, external databases, background daemons, or LLM API keys inside `sula-bio`, v1.1.2 converges L1/L2/L3 cleanly on top of Standard 1.0 (`FORMAT read=1 write=1`, byte-immutable `bio.json`, readable `O(n)` `sbverify.py <= 650` lines) with scale-agnostic `O(k)` read paths, governance-sovereign folding, and 60-second cold-start onboarding:

- **Scale-Agnostic `O(k)` Session & Ore Reads (`local/turn_index.bin` `SBTI02 format v1` + `ore@2`)**: Seekable binary turn-level inverted index with 64-term sparse dictionary directory (`O(log V)` `ReadAt`), mathematically closed multi-term Block-Max WAND coordination upper bounds, exact `(file_id, byte_offset, byte_len)` `pread` with real-time per-line salted commitment (`c_i`) verification, and windowed redaction — keeping retrieval sub-millisecond to low-millisecond from 1k to 1,000,000 turns. `ore@2` prospects incrementally in `O(Δ new bytes)` with `O(1)` snapshot reads for `bio_recall(ore="top")`.
- **Pure English Low-Tax Wire Chrome**: System headers, slot cards (`[⊃n]` explicit vs `[⊃~n]` inferred fold, `⟂ ledger=...`, `⟂ challenger`), top-level `⚠ Contested`, EVI `↳` hints, tension summaries, and `<<<EVIDENCE-DATA>>>` distillation fences use terse English telegraph style (`-57.1%` wire-chrome tokens, automated 0-CJK chrome gate) while preserving 100% of user text verbatim.
- **Governance-Sovereign `amend` & Anti-Echo Closure (`sula-bio amend`, `bio_record.amend`)**: Strictly enforces channel-stamped `Provenance` (`told:human✓` > ungoverned `told:human` > `told:agent`; self-reported `actor_role` never escalates privilege). Visiting agents cannot silently dismiss tensions (`verdict` is recorded only as an advisory note; only human verdicts dismiss), and default `Portrait v2` eliminates citation-count `dormant-law` false alarms.
- **Slot Gravity & Fresh-Tail Challenger**: Normalizes keys via domain-neutral bilingual attribute synonyms and Union-Find (`KeyDSU`), folds unkeyed declarative statements via Drain-style value masking while strictly isolating environment/host qualifiers (`staging` vs `prod`, `host-1` without matching ordinary English words), surfaces newer unrecorded session updates (`⟂ challenger`), and checks user queries against current slot heads to counter stale-premise sycophancy (`⟂ ledger=...`).
- **Shape@1 Structural Resonance (`uint64`, 6 families × 6 primitives = 36 primitives)**: Encodes domain-independent failure/decision structures as 36-primitive bitmaps (`Has` and `!Avoid`) plus optional `x-<slug>` local extensions, calibrated via a **Corpus-Adaptive IDF Resonance Threshold** with word-bounded ASCII cues and additive cold-start fusion (`QuerySoftResonance`) so `bio_associate(cues, shape)` never washes out Rank #1 `told:human` hits while surfacing zero-overlap cross-domain recurrences (`↻ iso`).
- **Dual-Timeline `Portrait v2` (`bio_describe`, `<= 750` tokens, `< 20 ms` warm hit) & `Sula-Bench-HD` (`sula-bio bench`)**: Submodular greedy compact portrait cached in `local/portrait.cache` — surfaces structural `⚠ Contested` at top, strips false `recorded_at` recency from undated/bulk-`imported` entries, demotes archived/overview imports, reserves a dedicated `◇ Pulse` seat for recent high-value `grain` entries (`told:human✓` / `told:human`), preserves the 6-tool core MCP profile (`tools/list <= 4.2 KiB (4,304 B)`), and verifies all 5 regression suites (`CT`, `SI`, `T`, `Portrait`, `HybridShape`) via `sula-bio bench --score`.

### Two-Plane Storage & `git worktree` Safety

- **Shared Plane (`.sula-bio/`)**: Tracked in Git (`FORMAT`, `bio.json`, `entries/`, `laws/events/`, `erasures/`, `controllers/events/`, `signals/`).
- **Private Plane (`PrivateRoot(eid)`)**:
  - **Git repositories (Mode i)**: Stored at `<git-common-dir>/sula-bio/e/<eid2>/` so `sessions/`, `local/`, `locks/`, `cursors/`, `journal/`, `peers.json`, and `trust.json` are shared safely across sibling `git worktree` checkouts and survive `git clean -fdx` and `git worktree remove`.
  - **Non-Git directories (Mode ii)**: Stored under `.sula-bio/private/` (gitignored).
  - **Sandbox/explicit placement (Mode iii)**: Overridden via `$SULA_BIO_CONFIG/placement.json`.
- **Write-Ahead Journal (`journal/`)**: Every shared-plane write records to `PrivateRoot/journal/` first. Writes during detached `HEAD` / rebase / bisect stage safely as `pending` (`E_DETACHED_HEAD`) and can be replayed with `sula-bio journal apply` or recovered with `sula-bio recover`.

### Knowledge Folding, Automatic `contested` Detection & `SBEC01`

- Concurrent unlinked active `state` records sharing a `subject_key`, concurrent `supersedes` forks from the same parent, same-key divergent bodies, and explicit `conflicts_with` edges are surfaced automatically in `Contested`.
- `sula-bio world` allocates output bytes in strict priority waterfall order:
  `Contested → Standing Laws → Due Reviews → Active Focus → Active State → Grain`, backed by the disposable `SBEC01` sharded incremental entry catalog (`PrivateRoot/local/entry_catalog.bin`).
- **Decoupled Slot Folding (`FoldRev=2`) & Retrieval `ConceptGraph`**: `KeyDSU` folds strictly on canonical slot keys and explicit `amend` aliases (decoupled from `concept.alias.*`, which now lives solely in a retrieval-only single-hop `ConceptGraph`), backed by `world-index@5` / `quantize-cache@3`, read-only `sula-bio migrate keys --suggest`, and the build-tagged `folddiff` comparator.
- **Federated Multi-View `world` (`wmc2:`, `SBWS01`, `MaxPeers=128`)**: Projects up to 8 named views across 8 orthogonal partitions (`due`, `contested`, `contested_laws`, `active`, `grain`, `laws`, `sessions`, `focus`) under a single fixed `as_of` instant, type-level fold-before-filter `ScopedFold`, dual-lane `worldGate` concurrency isolation (dedicated `@here` lane + per-root `stuck_io` fast-fail), drift-free `wmc2:` cursors, and reader-side HMAC-authenticated zero-plaintext `SBWS01` skeleton caches.
- High-frequency telemetry writes to `signals/<source>/<YYYY-MM>.jsonl` and promotes debounced state transitions to `entry@4`.

### Merge-Free Standing Laws DAG (`laws@4`)

- Law mutations write content-addressed events to `laws/events/<2hex>/<event_hash>.json` with content-derived `law_id` (`L-<base32[:10]>`).
- Concurrent `add`/`edit`/`retract` operations across branches merge cleanly under fail-safe **OR-Set Add-Wins** semantics: a concurrent retraction never suppresses a concurrent addition or edit, and multi-variant frontiers surface at the top of `world` until unified via `resolve` with full per-law `expect_rev`.

### Salted Commitments & Cryptographic Erasure (`purge`)

- `entry@4` and `session-turn@2` commit plaintext with a per-record 128-bit OS CSPRNG `salt`.
- `sula-bio purge` strips `content_meta`/`salt`, writes `[ERASED]\n` and an immutable `erasure@1` tombstone, cascades cleanup across `PrivateRoot/local/`, spool, cursors, and `journal/`, enforces zero-oracle constant `E_ERASED` on replay, and warns `W_PURGE_IN_GIT_HISTORY` if the file remains reachable in Git history.

### 4-Tier Client-Agnostic Capture & `attrib@1`

- **Tier A**: Drop `sula-bio/turn@1` JSONL or OTLP-JSON payloads atomically into `$SULA_BIO_DATA/spool/inbox/`.
- **Tier B**: Pipe generic client hooks into `sula-bio ingest --hook auto|<adapter>` (vendor-agnostic structural auto-extraction or named adapter).
- **Tier C**: Declarative `sula-bio/adapter@1` JSON descriptors (`adapters/*.json` built-in, plus `trust.json`-approved external descriptors and structural auto-discovery via `sula-bio harvest --discover` / `--adopt`) driven by non-daemon OS timers (`sula-bio setup --timer`).
- **Tier D**: `sula-bio run -- <cmd>` (zero-MITM env injection), `bio_checkpoint`, and `session append`.
- Per-turn multi-projection (`attrib@1`) evaluates all `workspace_uris`, isolates distinct non-empty `tenant` boundaries automatically, supports `sula-bio reattribute`, unified `.sula-bio-link` / `$SULA_BIO_CONFIG/links.json` directory routing (`sula-bio link|unlink`), two-clock spool governance (`sula-bio spool status|triage|assign|dismiss`), and detects both adapter lag and silent capture outages via the `capture_health` dead-man's switch + **Real-Time MCP/Hook Live Witness Reconciliation** (`W_CAPTURE_HEALTH`).

### MCP Server (`mcp-profile@1`) & Subject Sovereignty

- Strictly stdio **NDJSON** (`Content-Length` rejected), dedicated `sula-bio://` resource URIs, `readOnlyHint: true` and zero truth-layer writes on all read tools.
- **Lean default `--profile core` (6 tools, `tools/list <= 4.2 KiB (4,304 B)`)**: Exposes `bio_describe`, `bio_associate`, `bio_recall`, `bio_trace`, `bio_record`, and `bio_laws` by default (`--profile full|readonly|guard` retained for full governance and quarantine), with single-call `bio_describe` onboarding (`@here` + `@host` core laws + conditional `W_CAPTURE_HEALTH`) and single-payload rendering.
- **On-demand cross-directory read-only queries & `hide`/`unhide`**: Any directory carrying `.sula-bio` can be queried read-only without pre-registration via `--entity <dir>` / `path:<dir>` (CLI) or `entity: "<dir>"` (MCP); cross-directory writes fail closed with `E_READONLY_CROSS_ENTITY`. Entities may opt out of external discovery and cross-directory access via `sula-bio hide` / `unhide` (`PrivateRoot(eid)/visibility.json`, `0600`, `bio.json` untouched), remaining fully active inside their own directory/worktree or for explicitly authorized inbound peers.
- **Per-call multi-root disambiguation**: Multi-root sessions register `@root:<n>` handles; ambiguous `@here` reads return a candidate menu and ambiguous `@here` writes fail closed with `E_HERE_AMBIGUOUS`.
- **Tenant firewall & merged Spotlighting**: Cross-tenant `associate`, cross-directory queries, and wildcard `recall` are blocked (`E_TENANT_ISOLATION`); consecutive same-provenance untrusted historical outputs are enclosed in shared CSPRNG-nonce `<<<SULA-BIO-DATA ...>>>` Spotlighting envelopes; MCP writes are channel-capped at `told:agent`.

### Unified `SSHSIG`, Controllers, Workspace Trust, Bundles & Upgrade

- `sula-bio controllers`: Threshold controller DAG with KERI `next_digest` pre-rotation, optional FIDO2 `sk-ssh-ed25519@openssh.com` gating, and clockless `honored` set revocation (`controllers/honored/<fp>.txt`).
- `sula-bio trust`: Hash-locked local approvals (`PrivateRoot/trust.json`) for external adapters, peer grants, observers, and extra directories.
- `sula-bio bundle export|import`: Self-verifying `sula-bio/bundle@1` `ustar` (optional `.tar.gz`) archives for unidirectional cross-machine transfer.
- `sula-bio upgrade`: Fail-closed `SSHSIG`-verified `release@1` upgrades with `release_seq` rollback protection, `expires` freeze protection, and zero-execution static `debug/buildinfo` + ELF/Mach-O/PE verification.

---

## Conformance & Verification

Sula Bio Standard 1.0 ships with **351 golden test vectors** across 11 categories (`spec/vectors/`) and an independent, zero-dependency, PEP-8 `O(n)` Python `Reader-L1` verifier (`verifiers/python/sbverify.py`, <= 650 lines):

```sh
# Run dual-verifier golden vector suite (Python sbverify.py + Go)
make vectors

# Verify any ledger independently with sbverify.py
python3 verifiers/python/sbverify.py --ledger /path/to/repo/.sula-bio

# Run full race-detected test suite, cross-OS vet, fuzz smoke, and reproducible build check
make test
make vet
make fuzz-smoke FUZZTIME=10s
make repro-check
```

---

## Lineage, Four Ascents & 24-Year Production Proof

The Git history of this repository begins in December 2026. That is a decision, not an omission. Tynvik Works froze `sula-bio/standard@1` (SPEC-1.0) from a clean-room, single-root public genesis that carries none of the internal infrastructure paths built up in the years before it. The code is licensed Apache-2.0 and the specification CC-BY-4.0. The predecessor's public record and the ledgers themselves prove the history that this repository does not carry. Nothing below has to be taken on trust.

| Epoch | Name | Window | Versions | What it left behind |
|---|---|---|---|---|
| 0 | `Sula` | Apr – May 2026 | `v0.11.0` – `v0.18.15` | A 945 KB single file, 12 state directories, 30+ subcommands, and the May 23 diagnosis. Tags `0.12.0`–`v0.18.15` preserved. |
| 1 | `Sula Vector` | May 23 – Nov 7, 2026 | `v1.0` – `v1.7.0` | `project_view = render(fragments, conventions)`; Python stdlib, no daemon, no database; 67 public commits. |
| 2 | Sula Bio, pre-standard (Go) | Nov – Dec 8, 2026 | `v0.1.0` – `v1.2.1` | The mechanisms described above, forced by machines (`@host`), volumes, devices, and the 24-year corpus. Internal. |
| 3 | Sula Bio Standard Edition 1.0 | Dec 10, 2026 – present | `v1.0.0` – `v1.4.3` (`release_seq` 1–18) | `sula-bio/standard@1` frozen; clean-room public genesis; 70+ ledgers migrated losslessly. |

The internal prototype's version numbers overlap the public ones and are not comparable with them. Public numbering restarts at `v1.0.0`, `release_seq=1`.

Sula Vector was tested before Sula Bio existed. The test covered six months of daily use and a blind closed-book evaluation on a project with 444 active judgments. The evaluation used two independent exams, and two blind graders agreed on 248 of 250 grades. Results:

- Rule adherence rose from 5/14 to **14/14**.
- Task scenarios rose from 3–4/16 to **16/16**.
- Boot context shrank **63%**, from 130.7 KB to 48 KB.

**Production footprint, December 2026**

- 8 macOS and Linux workstations and servers in daily use.
- 70+ active entity ledgers, holding:
  - 16,000+ immutable `entry@4` records
  - ~100 `law-event@4` standing-law events
  - 60,000+ spooled and attributed turns
- A single 24-year personal and engineering ledger, August 2002 – December 2026:
  - 62,173 hash-chained turns across 6,468 sessions
  - 1,378 distilled entries
  - 1,633 records from 2002–2015 and 60,540 from 2024–2026
  - 17 active years, 135 distinct months
- All 70+ ledgers migrated losslessly into `FORMAT read=1 write=1`. They pass `sula-bio doctor` and the independent 648-line, stdlib-only verifier `verifiers/python/sbverify.py` (351/351 golden vectors). This repository's own `.sula-bio/bio.json` carries its `migrated_from` genesis marker.

**Three 60-second checks**

1. The predecessor is real, and its decisive day is on record in plain text:

   ```sh
   git ls-remote --tags https://github.com/irihiyahnj/sula-vector
   git clone https://github.com/irihiyahnj/sula-vector
   cat sula-vector/fragments/2026-05-23T05-42-48Z--chronicle-sula-vector-v1-0-design-genealogy.md
   ```

   Tags run from `0.12.0` to `v1.7.0`.

2. The ledger verifies without the binary that wrote it:

   ```sh
   git clone https://github.com/tynvik/sula-bio && cd sula-bio
   python3 verifiers/python/sbverify.py --ledger .sula-bio
   ```

3. The numbers reproduce:

   ```sh
   sula-bio bench --score
   go test -v ./internal/bio -run TestV111
   ```

---

## Horizon

A barcode identifies a kind of product, not the particular one on your shelf. An IP address or a domain identifies a place on a network, not the thing that sits there. A cloud account belongs to the vendor that issued it. Computing still has no root protocol that gives a concrete, long-lived subject a self-certifying identity (`eid2`) and a memory of its own. That subject might be a repository, a machine, a volume, a device, a studio, or a body of work that spans decades. Its memory should be plain text you can read with `cat` and verify by cryptography decades from now. Sula Bio is an attempt at that layer. The negative stays; every generation of models is a better darkroom.

---

## Licensing

- **Code** (`cmd/`, `internal/`, `adapters/`, `scripts/`, `verifiers/`): [Apache License 2.0](LICENSE)
- **Specification & Conformance Vectors** (`spec/`, `spec/vectors/`, `spec/registry/`): [CC-BY-4.0](LICENSE-SPEC)
- **Attribution & Trademark Notice**: [NOTICE](NOTICE)
