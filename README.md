# Sula Bio

[中文文档](README.zh-CN.md) · [Standard 1.0 Specification](spec/SPEC-1.0.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Governance](GOVERNANCE.md)

**Sula Bio** (`sula-bio`, `sula-bio/standard@1`) is a portable, plain-text, cryptographically verifiable, local-first memory ledger and Model Context Protocol (MCP) server for software repositories, machines, volumes, and long-lived projects.

**Ontology**: *Validity over similarity; subject-owned continuity; stateless models as visiting clerks.*

It ships as a single static binary (`CGO_ENABLED=0`, zero external Go dependencies, zero background daemon, zero cloud lock-in).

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
  -ldflags="-s -w -X main.version=1.1.4 -X main.releaseSeq=9" \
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

## Licensing

- **Code** (`cmd/`, `internal/`, `adapters/`, `scripts/`, `verifiers/`): [Apache License 2.0](LICENSE)
- **Specification & Conformance Vectors** (`spec/`, `spec/vectors/`, `spec/registry/`): [CC-BY-4.0](LICENSE-SPEC)
- **Attribution & Trademark Notice**: [NOTICE](NOTICE)
