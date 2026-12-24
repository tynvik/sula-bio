# Sula Bio Standard 1.0 — Normative Format, Cryptography, Storage, and Protocol Specification

- **Status**: Standard 1.0 (1.0.1)
- **Revision 1.0.1**: adds damage isolation (§5.8), journal mirrors, volumes and torn-tail repair (§3.4), identity copies (§4.2), clock-independent lease reclaim (§3.5). No wire format, hash equation, or folding rule changes; `FORMAT` stays `read=1 write=1`.
- **Identifier**: `sula-bio/standard@1`
- **Normative Language**: RFC 2119 / RFC 8174 (`MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, `MAY`)
- **Encoding**: UTF-8 (NFC normalized for identifiers and canonical text), LF (`0x0A`) line endings
- **Timestamps**: RFC 3339 UTC (`Z` suffix REQUIRED in canonical envelopes)

---

## Table of Contents

- [§0 Terminology & Bilingual Glossary](#0-terminology--bilingual-glossary)
- [§1 Scope, Design Philosophy & Conformance Levels](#1-scope-design-philosophy--conformance-levels)
- [§2 Cryptographic Primitives, Restricted JCS, Framing & Unicode Normalization](#2-cryptographic-primitives-restricted-jcs-framing--unicode-normalization)
- [§3 Storage Topology, PrivateRoot Resolution, Journal WAL & Locking](#3-storage-topology-privateroot-resolution-journal-wal--locking)
- [§4 Format Gatekeeper (`FORMAT`), Immutable Genesis (`entity@1`) & Reader Tolerance Law](#4-format-gatekeeper-format-immutable-genesis-entity1--reader-tolerance-law)
- [§5 Knowledge Records (`entry@4`), Folding Semantics, Contested Detection & Erasure (`erasure@1`)](#5-knowledge-records-entry4-folding-semantics-contested-detection--erasure-erasure1)
- [§6 Standing Laws DAG (`law-event@4`)](#6-standing-laws-dag-law-event4)
- [§7 Session Cabin (`session-turn@2`) & Universal Client-Agnostic Capture (`turn@1`, `attrib@1`)](#7-session-cabin-session-turn2--universal-client-agnostic-capture-turn1-attrib1)
- [§8 Trust, Unified SSHSIG, Controllers DAG, Clockless Revocation, Workspace Trust & Bundles](#8-trust-unified-sshsig-controllers-dag-clockless-revocation-workspace-trust--bundles)
- [§9 MCP Protocol Profile (`mcp-profile@1`) & Release Supply Chain (`release@1`)](#9-mcp-protocol-profile-mcp-profile1--release-supply-chain-release1)
- [Appendix A (Normative): Frozen Streamable HTTP 1.1 Security Boundary](#appendix-a-normative-frozen-streamable-http-11-security-boundary)
- [Appendix B (Normative): Complete Error Code Registry](#appendix-b-normative-complete-error-code-registry)

---

## §0 Terminology & Bilingual Glossary

The keywords **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **NOT RECOMMENDED**, **MAY**, and **OPTIONAL** in this specification are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

| English Term | 中文术语 | Normative Definition |
|---|---|---|
| **Entity** | 实体 | A sovereign subject (repository, directory, machine, volume, physical device, person, or logical project) owning an immutable identity (`eid2`) and ledger. |
| **Shared Plane** | 共享面 | Portable, plain-text, content-addressed ledger artifacts stored under `.sula-bio/` suitable for VCS tracking and replication; contains zero host absolute paths or OS usernames. |
| **Private Plane (`PrivateRoot`)** | 私有面 | Host-local or repository-private state (`sessions/`, `local/`, `locks/`, `cursors/`, `journal/`, `peers.json`, `trust.json`) resolved deterministically by `PrivateRoot(eid)`. |
| **Darkroom** | 暗房（派生缓存） | Disposable, rebuildable derived indexes and views under `PrivateRoot/local/` and `.sula-bio/views/`. Never a source of truth. |
| **Bone (`state`)** | 骨（状态律） | Temporal law for mutable assertions (`fact`, `decision`, `boundary`, `observation`, `event`, `incident`, `resolution`, etc.) where newer superseding entries fold older ones out of the active view. |
| **Heart (`grain`)** | 心（纹理律） | Temporal law for enduring qualitative/value records (`ethos`, `impression`, `reflection`, `question`) that coexist across time and are only superseded by explicit `correction` entries. |
| **Contested** | 争议态 | Structural state where two or more concurrent, unlinked active claims or standing-law variants coexist without a unifying `resolution` or `resolve` event. |
| **Standing Law** | 常驻铁律 | A high-priority, enforceable invariant governed by a merge-free content-addressed DAG (`laws/events/`) under fail-safe OR-Set Add-Wins semantics. |
| **Session Cabin** | 会话舱 | Per-entity private append-only, hash-chained transcript store (`PrivateRoot/sessions/`) projected from the host capture spool. |
| **Host Spool** | 主机捕获暂存池 | Host-level write-ahead capture staging area (`$SULA_BIO_DATA/spool/`) decoupling raw turn capture from entity attribution. |
| **Salted Commitment** | 加盐承诺 | A SHA-256 commitment binding a 128-bit CSPRNG salt and canonical content object so that erasure (`purge`) destroys plaintext and salt without breaking outer hash chains or leaking low-entropy oracles. |
| **Reader Tolerance Law** | 读者宽容律 | Forward-compatibility mandate requiring readers to preserve unknown fields inside integrity seals, enforce `crit` extensions, and fold unknown entry kinds via mandatory `temporal_law`. |
| **Spotlighting** | 聚光灯隔离信封 | Nonce-delimited structural framing applied to untrusted historical or external payloads returned to language models to defend against indirect prompt injection. |
| **Honored Set** | 显式背书集合 | Clockless cryptographic revocation mechanism listing exact record seals signed by a revoked key that remain permanently valid. |

---

## §1 Scope, Design Philosophy & Conformance Levels

### 1.1 Scope

Sula Bio Standard 1.0 defines a portable, plain-text, cryptographically verifiable, local-first memory ledger and agent-interaction protocol. It specifies:

1. Canonical serialization, domain-separated hashing, and invisible Unicode sanitization (§2).
2. Cross-platform filesystem topology, three-mode private storage placement, write-ahead journaling, and fencing leases (§3).
3. Fail-closed format gating, write-once self-certifying entity genesis, and forward-compatible reader rules (§4).
4. Immutable knowledge entries, dual temporal folding (`state` × `grain`), automatic structural conflict detection, salted erasable commitments, and telemetry signals (§5).
5. Content-addressed standing-law DAGs with fail-safe add-wins conflict resolution (§6).
6. Hash-chained session logs and a four-tier client-agnostic capture & attribution contract (§7).
7. Unified OpenSSH `SSHSIG` authentication, KERI-style controller pre-rotation, clockless key revocation, workspace trust approvals, and offline signed bundles (§8).
8. An MCP stdio profile with multi-root disambiguation, tenant isolation, budgeted world synthesis, and signed binary release verification (§9).

### 1.2 Architectural Invariants

All conforming implementations **MUST** uphold six non-negotiable invariants:

1. **Universal Sovereignty**: An entity's canonical identity (`eid2`) is cryptographically self-certifying and independent of host directory paths, VCS branches, or operating system usernames.
2. **Eternal Plaintext Film, Disposable Darkroom**: Canonical truth is stored strictly as uncompressed UTF-8 plain text (`.md`, `.json`, `.jsonl`, `.txt`). Binary indexes (`local/`) and rendered summaries (`views/`) are disposable caches that **MUST** be safely deletable and deterministically rebuildable from plain text.
3. **One Fact, One Immutable File**: Every shared-plane mutation (knowledge entry, law event, erasure tombstone, controller event) creates a new content-addressed file. Shared-plane merges **MUST NOT** require custom Git merge drivers or linear sequence locks.
4. **Dual Temporal Law (`Bone × Heart`)**: Every knowledge entry carries an explicit `temporal_law` (`"state"` or `"grain"`). Folding is a pure, order-independent set function over the entry DAG and **MUST NEVER** depend on filesystem `mtime` or ingestion order.
5. **Client-Agnostic Capture & Read Purity**: Read operations **MUST NOT** trigger ledger writes or transcript scraping. Capture is decoupled from attribution via a host spool so improved attribution rules can re-project historical turns.
6. **Zero-Daemon, Zero-Clock-Trust Core**: Core protocol verification **MUST NOT** depend on wall-clock trust, external timestamp authorities (TSAs), cloud services, or persistent background daemons.

### 1.3 Three-Layer Architecture (`L1 × L2 × L3`)

Sula Bio separates normative protocol truth from deterministic quantization and non-normative cognitive heuristics:

- **L1 — Normative Cryptographic Ledger Core**: Immutable plain-text format (`FORMAT`, `bio.json`, `entry@4`, `law-event@4`, `session-turn@2`, `controller-event@1`, `erasure@1`), Restricted JCS, `FrameTuple`, salted content commitments, `SSHSIG` controller pre-rotation, and order-independent DAG folding (`state` × `grain`, `Contested` detection). Any conforming reader or independent verifier (`sbverify.py`) **MUST** agree bit-for-bit on L1 state.
- **L2 — Deterministic Discrete Quantization Algebra**: Pure, reproducible projections over L1 entries that require no wall-clock trust or probabilistic models — governance-gated `amend` overlays (`told:human✓` / `told:human` vs `told:agent`), `Shape@1` structural fingerprints, `KeyDSU` slot equivalence classes, and explicit (`[⊃n]`) vs inferred (`[⊃~n]`) fold provenance tags.
- **L3 — Non-Normative Reference Cognitive Heuristics**: Disposable, budget-bounded ranking and synthesis over L1+L2 — `Portrait v2` synthesis, Drain-style declarative template clustering, Challenger / tension detection, `ore@2` session prospecting, and Bounded-Budget Block-Max WAND search over `turn_index.bin`. Implementations **MAY** improve or replace L3 heuristics without affecting L1 validity.

### 1.4 Conformance Levels

Implementations declare conformance against one or more cumulative profiles:

| Level | Identifier | Required Capabilities |
|---|---|---|
| **Level 1 Reader** | `Reader-L1` | Parse and verify `FORMAT`, `entity@1` (`eid2`), Restricted JCS, `FrameTuple`, `entry@4` (seals, salted commitments, `erasure@1` tombstones, Reader Tolerance Law, `crit`, GREASE), `law-event@4` DAG frontier/add-wins evaluation, `session-turn@2` chain verification, and `state`/`grain` folding. |
| **Level 1 Writer** | `Writer-L1` | All of `Reader-L1`, plus `PrivateRoot(eid)` resolution, Hybrid Lock v2 (`lock-lease@1`), `journal/` WAL, atomic publish, 4-state idempotent replay, `purge` with cascading cleanup, Unicode normalization, and GREASE emission. |
| **Level 2 Capture** | `Capture-L2` | All of `Writer-L1`, plus `turn@1` / OTLP-JSON spool ingestion, `ingest --hook`, declarative `adapters/*.json` execution under `trust@1`, `attrib@1` per-turn multi-projection with cross-tenant isolation, `reattribute`, and `capture_health` telemetry. |
| **Level 2 Trust** | `Trust-L2` | All of `Writer-L1`, plus `SSHSIG` signing/verification, `controller-event@1` threshold DAG with `next_digest` pre-rotation, clockless `honored` set revocation, controller-gated law enforcement, and `trust@1` local approvals. |
| **Level 3 Federation** | `Federation-L3` | All of `Writer-L1` and `Trust-L2`, plus `bundle@1` signed offline archive export/import and `mcp-profile@1` multi-root server conformance. |

A `Reader-L1` implementation **MAY** delegate `SSHSIG` verification to system `ssh-keygen -Y verify` when `Trust-L2` is not claimed.

---

## §2 Cryptographic Primitives, Restricted JCS, Framing & Unicode Normalization

### 2.1 Hash Functions and Notation

1. **Primary Hash**: SHA-256 (FIPS 180-4).
2. **Algorithm-Prefixed Hash Notation**: All cryptographic digests in Standard 1.0 JSON/frontmatter fields **MUST** be formatted as `<alg>:<lowercase-hex>`, where `<alg>` in Standard 1.0 is `"sha256"` and `<lowercase-hex>` is 64 lowercase hexadecimal characters (`[0-9a-f]{64}`).
   - Bare 64-hex strings without the `"sha256:"` prefix **MUST** be rejected in Standard 1.0 fields expecting a hash digest (filename components `<hk>` and `<c12>` omit the prefix for filesystem compatibility).
3. **Randomness**: All salts, nonces, lease tokens, and spool record IDs **MUST** be drawn from the operating system's cryptographically secure pseudorandom number generator (CSPRNG). If the CSPRNG returns an error, the implementation **MUST** fail closed (`E_CRYPTO_RNG`) and **MUST NOT** fall back to system time, PIDs, or deterministic PRNGs.
4. **Base32 Encoding**: Whenever `base32_lower_nopad(bytes)` is referenced, implementations **MUST** use RFC 4648 Section 6 standard alphabet (`a`–`z`, `2`–`7`) in lowercase with no `=` padding.

### 2.2 Length-Prefixed Framing (`FrameTuple`)

All domain-separated hash inputs **MUST** use `FrameTuple` to guarantee injective serialization with zero concatenation ambiguity:

```
u64be(n)            = 8-byte big-endian unsigned integer representation of n
FrameTuple(p0..pk)  = u64be(|p0|) || p0 || u64be(|p1|) || p1 || ... || u64be(|pk|) || pk
F(tag, x1..xn)      = FrameTuple(UTF8(tag), x1, ..., xn)
```

Where:
- `|p|` is the exact byte length of octet sequence `p`.
- `tag` is an ASCII domain tag string from §2.3, encoded as UTF-8 bytes.
- Every element `x_i` is an explicitly typed octet sequence (UTF-8 string bytes or raw binary bytes as defined by each equation).
- When `n = 0`, `F(tag)` equals `u64be(|tag|) || UTF8(tag)`.

### 2.3 Normative Domain-Tag Registry

Every cryptographic hash and signature namespace in Standard 1.0 **MUST** use the exact domain tag below. Tags are case-sensitive ASCII strings.

| Domain Tag | Inputs `(x1, ..., xn)` | Purpose |
|---|---|---|
| `sula-bio/genesis@1` | `(JCS(genesis))` | Self-certifying `eid2` derivation (§4.2) |
| `sula-bio/idem-key@4` | `(UTF8(eid), UTF8(ns), UTF8(K))` | Entry logical key hash `hk` (§5.2) |
| `sula-bio/content@4` | `(salt16, JCS(C))` | Salted entry content commitment `c` (§5.2) |
| `sula-bio/op@4` | `(UTF8(hk), JCS(E_op), UTF8("sha256:"\|\|c))` | Entry operation digest `od` for replay (§5.2) |
| `sula-bio/entry@4` | `(env)` | Entry outer `seal` (§5.2) |
| `sula-bio/erasure@1` | `(JCS(tombstone_env))` | Erasure tombstone `seal` (§5.5) |
| `sula-bio/erasure-note@1` | `(salt16, JCS(note_obj))` | Optional salted erasure note commitment (§5.5) |
| `sula-bio/law-event@4` | `(JCS(event))` | Standing law event hash & `add` `law_id` derivation (§6.2) |
| `sula-bio/law-rev@4` | `(UTF8(eh_1), ..., UTF8(eh_m))` | Per-law CAS token `expect_rev` over sorted `Fr(L)` (§6.4) |
| `sula-bio/turn-key@2` | `(UTF8(eid), UTF8(client), UTF8(conv_id), UTF8(dec(turn_index)))` | Session turn deterministic key `tk` (§7.1) |
| `sula-bio/turn-content@2` | `(salt16, JCS(content_obj))` | Salted session turn content commitment `c_i` (§7.1) |
| `sula-bio/session-genesis@2` | `(UTF8(eid), UTF8(sid))` | Session chain genesis `h_0` (§7.1) |
| `sula-bio/session-turn@2` | `(UTF8("sha256:"\|\|hex(h_{i-1})), env_i)` | Session turn chain hash `h_i` (§7.1) |
| `sula-bio/controller-event@1` | `(JCS(ctrl_event))` | Controller DAG event hash (§8.2) |
| `sula-bio/next-keys@1` | `(JCS(next_keys_obj))` | Pre-rotation `next_digest` commitment (§8.2) |
| `sula-bio/honored-set@1` | `(raw_honored_txt_bytes)` | Revocation `honor_root` commitment (§8.3) |
| `sula-bio/bundle@1` | `(JCS(bundle_manifest_env))` | Offline bundle manifest digest (§8.5) |
| `sula-bio/release@1` | `(JCS(release_manifest_env))` | Release manifest digest (§9.5) |
| `sula-bio/trust-item@1` | `(UTF8(kind), raw_artifact_bytes)` | Workspace trust approval hash (§8.4) |

**SSHSIG Signature Namespaces** (passed to `SSHSIG` `namespace` field; payload is always the ASCII `"sha256:<64hex>"` digest):
- `sula-bio-entry@4`
- `sula-bio-erasure@1`
- `sula-bio-law-event@4`
- `sula-bio-session@2`
- `sula-bio-controller@1`
- `sula-bio-bundle@1`
- `sula-bio-release@1`

### 2.4 Restricted JCS (Canonical JSON Subset)

To guarantee byte-identical canonicalization across Go, Python, Rust, TypeScript, and C with ≤15 lines of standard-library code, Standard 1.0 defines **Restricted JCS**, a strict subset of RFC 8785 (JSON Canonicalization Scheme):

1. **Encoding**: Valid UTF-8 with no BOM (`EF BB BF`) and no unpaired surrogates.
2. **Whitespace**: Zero insignificant whitespace outside string literals (no spaces after `:` or `,`, no newlines).
3. **Numbers (No Floats in Envelopes)**:
   - All numeric values inside canonical envelopes (`entity@1`, `entry@4` envelope, `law-event@4`, `session-turn@2` envelope, `erasure@1`, `controller-event@1`, `bundle@1`, `release@1`) **MUST** be JSON integers within IEEE-754 exact safe integer range `[-9007199254740991, 9007199254740991]` (`-(2^53 - 1)` to `2^53 - 1`), serialized without fractional parts, exponents, leading `+`, or leading zeros (except `0`).
   - Floating-point numbers (`1.5`, `1e5`, `-0.0`) **MUST** be rejected in canonical envelopes (`E_CANON_FLOAT_FORBIDDEN`). Decimal quantities that require fractional precision (e.g., scores or telemetry) **MUST** be encoded as canonical decimal strings or integer milli-units.
4. **Object Keys**:
   - Every object key inside canonical envelopes **MUST** consist exclusively of printable ASCII characters (`0x20`–`0x7E`), and duplicate keys **MUST** be rejected (`E_CANON_DUPLICATE_KEY`).
   - Object keys **MUST** be sorted in strict ascending lexicographical order by UTF-8 byte value (identical to UTF-16 code-unit order for ASCII keys).
   - For objects inside erasable content objects (`C`, `content_obj`) that may hold non-ASCII keys, keys **MUST** be sorted by UTF-16 code unit order per RFC 8785 §3.2.3.
5. **String Escaping**:
   - Minimal escaping per RFC 8785 §3.2.2.2: `"` → `\"`, `\` → `\\`, `0x08` → `\b`, `0x09` → `\t`, `0x0A` → `\n`, `0x0C` → `\f`, `0x0D` → `\r`, and other control characters `0x00`–`0x1F` → lowercase `\u00xx`.
   - HTML characters (`<`, `>`, `&`) and `/` **MUST NOT** be escaped (e.g., Go encoders MUST call `SetEscapeHTML(false)`).
   - Non-ASCII printable UTF-8 characters **MUST** be emitted verbatim as UTF-8 bytes, never as `\uXXXX` escapes (e.g., Python MUST pass `ensure_ascii=False, separators=(",", ":"), sort_keys=True`).
6. **Unicode Normalization**: Canonical identifiers, tags, concepts, and keys **MUST** be UTF-8 NFC normalized on write (ASCII envelope keys are trivially NFC; pure-stdlib implementations MUST at minimum canonically compose Hangul Jamo `U+1100`–`U+11C2`, Latin-1 / Latin-Extended-A combining mark sequences, and Kana dakuten/handakuten `U+3099`/`U+309A` to NFC). Consistent with RFC 8785, JCS serialization hashes UTF-8 string bytes verbatim and readers **MUST NOT** re-normalize already-sealed strings during integrity verification.

### 2.5 Invisible Unicode Sanitization & Visible Escaping

To neutralize Trojan Source (CVE-2021-42574), ASCII smuggling via Unicode Tags, and hidden prompt-injection instructions in human-reviewed plain text:

1. On ingestion (`tell`, `correct`, `laws`, `session append`, `ingest`, `harvest`), writers **MUST** scan all string fields for the following hazardous Unicode classes:
   - **Unicode Tags**: `U+E0000`–`U+E007F` (tag `unicode-tags`)
   - **Bidirectional Controls**: `U+061C`, `U+202A`–`U+202E`, `U+2066`–`U+2069`, `U+200E`–`U+200F` (tag `bidi-controls`)
   - **Zero-Width & Format Invisibles**: `U+200B`–`U+200D` (except legitimate ZWJ inside standard emoji sequences when explicitly permitted; default escapes standalone), `U+2060`–`U+2064`, `U+FEFF` (in-body BOM) (tag `zero-width`)
   - **Variation Selectors (Smuggling Range)**: `U+FE00`–`U+FE0F`, `U+E0100`–`U+E01EF` (tag `variation-selectors`)
2. Every matching code point `U+XXXX` (4–6 uppercase hex digits) **MUST** be replaced verbatim with the visible ASCII escape sequence `[U+XXXX]` BEFORE computing `C` and `c`.
3. Whenever one or more replacements occur, the writer **MUST** record the distinct deduplicated sorted class tags in the envelope field `normalized: ["bidi-controls", "unicode-tags", ...]` (omitted when empty).
4. Readers and `doctor` **MUST** flag any unescaped code point from the above ranges found inside canonical shared-plane files (`entries/`, `laws/`, `bio.json`) with warning `W_INVISIBLE_UNICODE` and **MUST** render them visibly escaped when displaying text to humans or models.

---

## §3 Storage Topology, PrivateRoot Resolution, Journal WAL & Locking

### 3.1 Two-Plane Separation & `PrivateRoot(eid)` Pure Function

Sula Bio separates every ledger into two distinct planes:

| Plane | Location | Contents | Portability |
|---|---|---|---|
| **Shared Plane** | `<entity_root>/.sula-bio/` | `FORMAT`, `bio.json`, `entries/`, `laws/events/`, `erasures/`, `proposals/`, `controllers/`, `signals/`, `.gitignore`, `.gitattributes`, `.ignore` | Trackable in Git, safe to copy/replicate; **MUST NOT** contain OS absolute paths or OS usernames. |
| **Private Plane** | `PrivateRoot(eid)` | `sessions/`, `local/`, `locks/`, `cursors/`, `journal/`, `erasures/` (private), `peers.json`, `trust.json` | Host/clone private; never committed to VCS. |

#### Deterministic Resolution Order of `PrivateRoot(eid)`

Given an entity's shared directory `<entity_root>/.sula-bio` and its `eid` (read from `bio.json`), `PrivateRoot(eid)` **MUST** be resolved as a pure filesystem-inspection function (executing ZERO subprocesses) in strict precedence order:

1. **Mode (iii) — Host Sandbox Override (`placement.json`)**:
   - Inspect `$SULA_BIO_CONFIG/placement.json` (default: `$XDG_CONFIG_HOME/sula-bio/placement.json` on Unix, `%APPDATA%\sula-bio\placement.json` on Windows, `~/Library/Application Support/sula-bio/placement.json` on macOS if `XDG_CONFIG_HOME` is unset).
   - If an entry matches `eid` (or the canonicalized `<entity_root>` path prefix) with `mode: "external"`, then:
     `PrivateRoot(eid) = $SULA_BIO_DATA/e/<eid>/` (or the explicit path in `placement.json`).
   - **Security Rule**: External placement **MUST ONLY** be declared in host-local `$SULA_BIO_CONFIG/placement.json`. Tracked repository files **MUST NEVER** override `PrivateRoot`. This guarantees OS sandboxes (Seatbelt, Landlock, bubblewrap, AppContainer) that grant workspace-write access cannot read or tamper with `PrivateRoot`.
2. **Mode (i) — Git Common-Dir Placement**:
   - Walk upward from `<entity_root>` looking for `.git` (stopping at filesystem boundary or configured ceiling).
   - If `.git` is a directory, `git_common_dir = <repo>/.git`.
   - If `.git` is a regular file containing `gitdir: <path>`, resolve `<gitdir>` relative to `<repo>`, then inspect `<gitdir>/commondir`: if present, resolve its contents relative to `<gitdir>` to obtain `git_common_dir`; otherwise `git_common_dir = <gitdir>`.
   - Then `PrivateRoot(eid) = <git_common_dir>/sula-bio/e/<eid>/`.
   - **Sibling Worktree Semantics**: All `git worktree` checkouts sharing the same `git_common_dir` share one `PrivateRoot(eid)` (sessions, locks, caches, journal). Multiple checkouts sharing a `git_common_dir` are **sibling replicas** and **MUST NOT** trigger `E_ENTITY_DUPLICATE_PRIMARY`. Running `git clean -fdx` or `git worktree remove` on a worktree never deletes `PrivateRoot(eid)`.
3. **Mode (ii) — Colocated Placement (Non-Git / Removable Media / NAS)**:
   - If neither Mode (iii) nor Mode (i) applies, `PrivateRoot(eid) = <entity_root>/.sula-bio/private/`.
   - Writers initializing Mode (ii) **MUST** pre-seed `<entity_root>/.sula-bio/.gitignore` with `private/` and `views/` so a subsequent `git init` never commits private state.
   - Moving or copying a non-Git folder or removable drive (`cp -a`, `rsync`, USB drive) automatically preserves both Shared and Private planes.

### 3.2 Shared Plane Scaffolding Hygiene

To prevent ledger files from polluting code search and PR diffs, `init` **SHOULD** write:
- `.sula-bio/.gitignore`: ignores `private/`, `views/`, `*.tmp`, `*.corrupt-*`.
- `.sula-bio/.gitattributes`: marks `.sula-bio/** linguist-generated=true` and `* -text`.
- `.sula-bio/.ignore`: ignores `entries/`, `laws/`, `signals/`, `erasures/`, `proposals/` for standard code-search tools (`rg`, `fd`).

### 3.3 Cross-Platform Path & Filesystem Invariants

1. **Internal Forward-Slash Invariant**: Every relative path inside ledger files, `anchors`, `PrivateRoot` checks, `os.Root` calls, and canonical hashes **MUST** use POSIX forward slash `/` as separator on all operating systems (including Windows). Backslash `\` in relative anchor paths **MUST** be normalized to `/` on ingest and rejected in canonical shared-plane files.
2. **Pinned Root I/O**: All ledger filesystem reads and writes **MUST** traverse a root-pinned handle (`os.Root` or equivalent `openat`/`O_NOFOLLOW` traversal) rejecting symlinks and hardlinks (`nlink > 1`) for ledger files (`E_FS_UNSAFE`).
3. **RFC 8089 Windows `file://` & UNC URIs**:
   - `file:///C:/Users/alice/repo` **MUST** strip the leading `/` before `[A-Za-z]:/` to yield `C:\Users\alice\repo` on Windows.
   - `file://server/share/path` **MUST** map to UNC `\\server\share\path` on Windows.
4. **FAT / exFAT Compatibility**:
   - When filesystem permission capability probes report POSIX permissions as `unsupported` (FAT32, exFAT, SMB/FUSE without POSIX ACLs), personal-mode ledgers **MUST** downgrade cleanly to writable with warning `W_FS_NO_POSIX_PERMS` (never failing closed on removable drives). `--system` multi-user shared mode still fails closed with `E_FS_NO_POSIX_PERMS`.
   - Incremental mtime caches **MUST** apply the Git racy-clean rule with a 3-second granularity window on FAT/exFAT (2-second mtime resolution): any shard or file whose `mtime >= cache_built_at - 3s` **MUST** be re-verified rather than trusted by mtime alone.
5. **Windows NTFS Sharing-Violation Retry**: Atomic rename publication (`MoveFileExW(MOVEFILE_REPLACE_EXISTING)`) **MUST** retry with bounded exponential backoff (e.g., 5 attempts over ≤500 ms) on `ERROR_SHARING_VIOLATION` / `ERROR_ACCESS_DENIED` caused by antivirus or search indexers.
6. **Cloud-Sync Folders**: Implementations **MUST** document that third-party multi-master sync engines (iCloud Drive, OneDrive, Dropbox, Syncthing) do not preserve `O_EXCL` lock leases across hosts and are supported for single-writer use only; readers **SHOULD** detect conflict-copy filename patterns and surface warnings in `doctor`.

### 3.4 Private Write-Ahead Journal (`PrivateRoot/journal/`)

Before publishing any new file to the Shared Plane (`entries/`, `laws/events/`, `erasures/`, `controllers/events/`), a `Writer-L1` **MUST** append a staged JSONL record (`sula-bio/journal-rec@1`) containing `{ts, eid, rel_path, seal, raw_b64, status, published}` plus optional checkout context (`worktree`, `git_dir`, `git_branch`, `git_head`) to `PrivateRoot/journal/<YYYY-MM>.jsonl` and `fsync`, publish the file to the working tree, and then append a committed record with `published: true`.

This single WAL solves three failure modes:

1. **Untracked Deletion & Crash Recovery (Worktree/Branch-Scoped)**: If a write crashes before atomic publish (`published: false`) or `git clean -fd` / `git stash -u` deletes uncommitted shared-plane files on the same worktree/branch/HEAD before commit, `doctor` and `journal status` report `W_JOURNAL_UNPUBLISHED` and explicit `sula-bio recover` restores them. Because sibling Git worktrees share `<git_common_dir>/sula-bio/e/<eid>/journal/`, already-published records (`published: true`) are strictly scoped to their originating `(worktree/git_dir, git_branch, git_head)` and **MUST NOT** be reported as unpublished or recovered into a different worktree, a different checked-out branch/HEAD, or a detached/bisecting checkout. Recovery **MUST** be explicit (`sula-bio recover`) — never automatic — so intentionally deleted records are not silently resurrected.
2. **Detached HEAD / History / Bisect Staging**:
   - Detection (pure file inspection, zero subprocesses): `.git/HEAD` does not begin with `ref:`, OR any of `rebase-merge/`, `rebase-apply/`, `MERGE_HEAD`, `BISECT_LOG` exists in `<gitdir>`.
   - **Reads**: Allowed normally; `describe` and `world` emit a header banner `detached @ <short-sha>: historical memory view`.
   - **Shared-Plane Writes**: **MUST NOT** write to the working tree. Writers append to `PrivateRoot/journal/<YYYY-MM>.jsonl` with `status: "pending"` and return `{status: "journaled", reason: "E_DETACHED_HEAD"}`. Once back on a branch, the user explicitly runs `sula-bio journal apply` to materialize pending content-addressed files losslessly and idempotently.
   - **Private-Plane Writes** (`sessions/`): Unaffected and proceed normally.
3. **Out-of-Band Tampering / Forgery Heuristic (`doctor --provenance`)**:
   - Any shared-plane record claiming local `sula-bio` authorship (matching local host/actor fingerprint) that is absent from `PrivateRoot/journal/` (in Mode iii sandbox isolation) is flagged `W_FORGED_OR_FOREIGN`.
   - Note: Same-UID unsandboxed processes can also write `journal/`; cryptographic authorship proof requires a verified `SSHSIG` signature (`✓`, §8).

4. **Damage Repair (Mirrors)**: A journal record **MAY** carry `"mirror": true` to mark a redundant copy of an already-published record (for example one that arrived through Git and was never written locally). Writers **SHOULD** ensure every healthy `entries/` and `laws/events/` file has at least one journal copy. A mirror **MUST NOT** be treated as an unpublished write (item 1) or as evidence of local authorship (item 3), and `purge` **MUST** scrub it like any other payload.

**Journal Integrity**:
- A final line without its terminating LF is a torn append that was never acknowledged. Before appending, a writer **MUST** remove it. Appending after it would corrupt the next record.
- Readers **MUST** skip an unreadable line, report it, and keep using every other line. `purge` remains fail-closed on unreadable lines, because it cannot prove they hold no purged content.
- When a monthly file would outgrow the implementation's read limit, writers continue in `<YYYY-MM>.r<NNNN>.jsonl`. Volume names sort in write order.

### 3.5 Hybrid Lock v2 (`PrivateRoot/locks/`)

A single lock directory `PrivateRoot/locks/` serializes both Shared-Plane and Private-Plane writes for an entity:

- **Optional Advisory Lock**: `write.lock` (`flock` on Unix; `LockFileEx` via `kernel32.dll` on Windows).
- **Authoritative Fencing Lease**: `write.lease` (`sula-bio/lock-lease@1`), acquired via atomic `O_CREAT | O_EXCL` (`CREATE_NEW` on Windows):
  `{"acquired_utc":"...","format":"sula-bio/lock-lease@1","heartbeat_utc":"...","host_id":"...","pid":1234,"seq":42,"token":"<32hex>","ttl_sec":60}`
- **Heartbeat & Fence**: Active holders refresh `heartbeat_utc` every 10 s via atomic temp-file rename. Before every atomic publish to the Shared Plane, the writer **MUST** invoke `CheckFence()` verifying its `(token, seq)` still owns `write.lease` and remaining TTL ≥ 20 s; otherwise it **MUST** abort with `E_LOCK_LOST`.
- **Stale Reclaim**: Expired leases (`now > heartbeat_utc + ttl_sec`) are reclaimed atomically under `.reclaim.lock` with strictly incremented `seq`.
- **Untrustworthy Clocks**: When `heartbeat_utc` lies in the future, cannot be parsed, or disagrees with filesystem time, timestamps **MUST NOT** decide liveness. A contender instead watches `(token, seq)` on its own monotonic clock. A live holder advances `seq` every heartbeat, so a lease unchanged for at least 2.5 heartbeat intervals is dead and **MUST** be reclaimable.

---

## §4 Format Gatekeeper (`FORMAT`), Immutable Genesis (`entity@1`) & Reader Tolerance Law

### 4.1 Standalone `.sula-bio/FORMAT` Gatekeeper

Every Standard 1.0 ledger **MUST** contain `.sula-bio/FORMAT`, a single-line ASCII file checked **BEFORE** opening or parsing `bio.json` or any other JSON/Markdown artifact:

```abnf
format-file = "sula-bio/format read=" 1*DIGIT " write=" 1*DIGIT LF
```

For Standard 1.0, the exact content is:

```
sula-bio/format read=1 write=1
```

(terminated by a single `0x0A` byte, total 31 bytes).

**Mandatory Gating Matrix** (given an implementation's `SupportedReadVersion` and `SupportedWriteVersion`, both `1` for Standard 1.0):

| Condition | Required Behavior | Error Code |
|---|---|---|
| `.sula-bio/FORMAT` missing (e.g., pre-1.0 legacy ledger) | Fail closed on all reads and writes. `doctor --fix` **MUST NOT** modify or migrate the directory. | `E_FORMAT_TOO_OLD` |
| `.sula-bio/FORMAT` malformed | Fail closed on all reads and writes. | `E_FORMAT_INVALID` |
| `read > SupportedReadVersion` | Refuse all reads and writes. | `E_FORMAT_TOO_NEW` |
| `read <= SupportedReadVersion` AND `write > SupportedWriteVersion` | Automatically downgrade session to **read-only**. All writes **MUST** fail closed. | `E_FORMAT_READONLY_DOWNGRADE` (on write) |
| `read <= SupportedReadVersion` AND `write <= SupportedWriteVersion` | Full read/write operation permitted. | — |

Format version upgrades (e.g., future `read=1 write=2`) mutate ONLY `.sula-bio/FORMAT` monotonically (`max` on conflict), leaving `bio.json` permanently untouched.

### 4.2 Forever-Immutable `bio.json` (`sula-bio/entity@1`)

`.sula-bio/bio.json` is **100% write-once and byte-immutable forever** from entity creation.

- It **MUST** be encoded as `JCS(bio_obj) || LF` (Restricted JCS per §2.4 terminated by a single `0x0A` byte). Verifiers **MUST** assert `raw_bytes == JCS(parsed_bio) || 0x0A`.
- It **MUST NOT** contain mutable configuration (`topics`, `peers`, `policy`, `requires`, `acknowledged_broken_refs`, `attached_to.path`, or any OS absolute path).
- Mutable entity attributes (display name rename, retirement `retired` / `succeeded_by`, `tenant` tag, additional anchors) **MUST** be recorded as regular `state`-law `entry@4` records with reserved `subject_key`s:
  - `entity.name`
  - `entity.lifecycle` (`active` | `retired`, optional `succeeded_by: <eid2>`)
  - `entity.tenant`
  - `entity.anchors`

#### Schema of `bio.json` (`sula-bio/entity@1`)

```json
{
  "crit": [],
  "entity_id": "e2<32-base32-chars>",
  "extensions": {},
  "format": "sula-bio/entity@1",
  "genesis": {
    "anchors": {
      "git_root_commits": ["<40-or-64-hex>"],
      "hardware_serial": "<optional>",
      "volume_uuid": "<optional>"
    },
    "created_at": "2026-12-09T12:00:00Z",
    "forked_from": {
      "entity_id": "e2...",
      "forked_at": "2026-12-09T12:00:00Z",
      "why": "optional reason"
    },
    "inception": {
      "keys": ["SHA256:<ssh-ed25519-fingerprint>"],
      "next_digest": "sha256:<64hex>",
      "require_fido_for_laws": false,
      "threshold": 1
    },
    "initial_name": "my-service",
    "kind": "project",
    "nonce": "<64hex-from-32B-CSPRNG>"
  }
}
```

- Required `genesis` fields: `created_at` (RFC 3339 UTC `Z`), `initial_name` (non-empty single-line UTF-8, ≤128 B), `kind` (`project` | `directory` | `machine` | `server` | `volume` | `device` | `object` | `person` | `signal-source` | `custom`), `nonce` (64 lowercase hex chars from 32-byte CSPRNG).
- Optional `genesis` fields: `anchors`, `forked_from`, `inception`, `migrated_from` (open `<reverse-dns>:<legacy-id>` string for provenance of offline-migrated ledgers).

#### Self-Certifying Identity (`eid2`) Derivation

```
eid2 = "e2" || base32_lower_nopad(SHA-256(F("sula-bio/genesis@1", JCS(genesis))))[:32]
```

- `eid2` is exactly 34 ASCII characters matching `^e2[a-z2-7]{32}$` (160 bits of cryptographic binding to `genesis`).
- `doctor` and every `Reader-L1` **MUST** verify both:
  1. `raw_bytes == JCS(bio) + "\n"` (byte-exact canonical immutability), and
  2. `bio.entity_id == derive_eid2(bio.genesis)` (mismatch → `E_ENTITY_IDENTITY_INVALID`).
- **Legacy 32-hex IDs**: Standard 1.0 native ledgers **MUST** mint `eid2`. Offline migrations from pre-1.0 formats **SHOULD** re-mint a fresh `eid2` and record original lineage in `genesis.migrated_from` and entry `imported_from`. Legacy 32-hex IDs (`^[0-9a-f]{32}$`) are **NOT** valid in `sula-bio/entity@1` unless an implementation explicitly opts into a read-only external migration tool outside the Standard 1.0 runtime.

#### Identity Copies

`genesis.nonce` is random, so a lost `bio.json` cannot be rebuilt from the records. Writers **SHOULD** keep byte-exact copies of `FORMAT` and `bio.json` in `PrivateRoot/identity/`. Restoring them is an explicit operation (`sula-bio recover`) that **MUST**:
- leave any file that still verifies untouched, and refuse when `FORMAT` states a newer `read` version;
- accept a `bio.json` copy only if it verifies and names the same `entity_id` as the surviving records;
- when no `FORMAT` copy exists, write `read=1 write=1` only after every entry and law event verifies under Standard 1.0.

`doctor --fix` still **MUST NOT** create or change `FORMAT` (§4.1).

#### Copy-Inheritance Detection

When opening a ledger whose `genesis.anchors` contains carrier anchors (e.g., `git_root_commits`, `volume_uuid`, `hardware_serial`) and live carrier observation reports a non-empty anchor set that is **disjoint** from `genesis.anchors` (for instance, after `git clone` of a template repository or `cp -a` to a different project/volume):
- Readers **MUST** emit warning `E_IDENTITY_COPIED` (read allowed with prominent warning).
- Writers **MUST** fail closed with `E_IDENTITY_COPIED` and instruct the user either to mint a forked identity (`sula-bio init --fork-from`) or explicitly confirm legitimate carrier relocation via a signed/approved `entity.anchors` state entry.

### 4.3 Reader Tolerance Law & Forward Compatibility

To prevent protocol ossification when Standard 1.1+ introduces new fields or kinds:

1. **Unknown Field Preservation**: Readers **MUST NOT** reject unknown JSON keys in `bio.json`, `entry@4` envelopes or `content_meta`, `law-event@4`, `session-turn@2`, `erasure@1`, `controller-event@1`, `turn@1`, `bundle@1`, or `release@1`. Readers **MUST** preserve unknown fields verbatim in memory and include them when computing `JCS(...)` for `seal` / `c` / `event_hash` verification.
2. **Critical Extensions (`crit`)**: Every extensible object carries `crit: [...]` (array of ASCII field/extension names, sorted lexicographically, empty `[]` by default).
   - If `crit` contains any name the reader does not implement:
     - For read operations: if the unknown critical extension alters cryptographic verification or access control, refuse read (`E_UNSUPPORTED_CRIT`); otherwise downgrade to read-only and refuse writes (`E_UNSUPPORTED_CRIT_WRITE`).
     - Specifically for Standard 1.0, any unrecognized string in `crit` **MUST** fail writes (`E_UNSUPPORTED_CRIT`) and fail `doctor` verification unless explicitly marked read-safe by a future spec.
3. **Mandatory `temporal_law` for Unknown Kinds**: Every `entry@4` **MUST** carry explicit `temporal_law: "state" | "grain"`. If a reader encounters an unrecognized `kind` string, it **MUST** accept the entry and fold it strictly according to its declared `temporal_law`.
4. **Extension Namespaces**: Third-party optional fields **MUST** use either `x-<reverse-dns>-<name>` (e.g., `x-org.example-ticket`) or the `extensions` object keyed by `<reverse-dns>` (e.g., `extensions["org.example"]`).
5. **GREASE (RFC 8701 Discipline)**: Reference `Writer-L1` implementations **SHOULD** periodically emit benign reserved `x-grease-<4hex>` fields in test suites and conformance vectors (and MAY emit in non-deterministic opt-in mode) so downstream parsers cannot silently ossify into `DisallowUnknownFields`.

---

## §5 Knowledge Records (`entry@4`), Folding Semantics, Contested Detection & Erasure (`erasure@1`)

### 5.1 Storage Layout & Bijective Markdown Format

Entries live in the Shared Plane under 256 content-addressed shards:

```
.sula-bio/entries/<hk[0:2]>/k-<hk>.<c[0:12]>.md
```

Where `hk` is the 64-hex key hash and `c[0:12]` is the first 12 hex characters of the salted content commitment `c`.

Each `.md` file uses a strict bijective frontmatter + body format:

```markdown
---
<envelope_key_1>: <Restricted-JCS-value>
...
content_meta: <Restricted-JCS-object>
salt: "<32-lowercase-hex>"
seal: "sha256:<64-lowercase-hex>"
sig: "<optional-SSHSIG-string>"
---

<LF-normalized UTF-8 Markdown body ending with single LF>
```

**Frontmatter Parsing & Canonicalization Rules**:
1. File **MUST** begin with `---\n` and contain a closing delimiter `\n---\n\n`.
2. Every line in the frontmatter block **MUST** have the form `<ascii-key>: <Restricted-JCS-value>` with no leading/trailing spaces, no duplicate keys, and keys sorted in strict ascending ASCII lexicographical order across the entire frontmatter block.
3. Reserved non-envelope keys: `{"content_meta", "erased", "salt", "seal", "sig"}`.
   - All other frontmatter keys form the **Envelope Map** `E_full`.
   - Unknown keys in frontmatter are automatically part of `E_full` and therefore protected by `seal`.
4. **Body Normalization**: `\r\n` and `\r` are converted to `\n`, trailing newlines trimmed to exactly one `\n`.
5. **Erasable Content Object `C`**:
   - When `erased` is absent (live entry): `salt` (32 lowercase hex = 16 bytes) and `content_meta` (JSON object not containing `"body"`) **MUST** be present.
   - `C = content_meta ∪ {"body": normalized_body}`.
   - Standard `content_meta` keys: `title` (required string, ≤256 B), `anchors` (`[]string`, optional), `concepts` (`[]string`, optional), `quotes` (`[]string`, optional), `attrib_evidence` (object, optional), plus any preserved unknown content keys.
   - When `erased` is `true` (purged entry): `salt` and `content_meta` **MUST** be absent, and the body after `\n---\n\n` **MUST** be `[ERASED]\n`.

### 5.2 Cryptographic Equations (`entry@4`)

Let:
- `eid` = entity's `eid2` (34-char ASCII string)
- `ns` = key namespace (`"client"`, `"auto"`, `"import"`, `"signal"`, or `<reverse-dns>`)
- `K` = caller's idempotency key (for unkeyed CLI writes, `ns = "auto"` and `K = hex(CSPRNG(16))`; **`K` is NEVER stored on disk**)
- `E_op = E_full \ {"content", "op_digest", "recorded_at", "signer"}` (note `seal`, `sig`, `salt`, `content_meta`, `erased` are never in `E_full`)

The six normative equations are:

```
(1) hk   = hex(SHA-256(F("sula-bio/idem-key@4", UTF8(eid), UTF8(ns), UTF8(K))))
(2) salt16 ← CSPRNG(16)                      [first write only; replay MUST reuse on-disk rec.salt]
(3) c    = hex(SHA-256(F("sula-bio/content@4", salt16, JCS(C))))
(4) od   = hex(SHA-256(F("sula-bio/op@4", UTF8(hk), JCS(E_op), UTF8("sha256:" || c))))
(5) env  = JCS(E_op ∪ {"content": "sha256:" || c, "op_digest": "sha256:" || od,
                       "recorded_at": recorded_at [, "signer": signer]})
(6) seal = hex(SHA-256(F("sula-bio/entry@4", env)))
    [optional] sig = SSHSIG(namespace="sula-bio-entry@4", payload=UTF8("sha256:" || seal))
```

**Mandatory Envelope Fields (`E_full`)**:
- `format`: `"sula-bio/entry@4"`
- `entity_id`: `<eid2>`
- `id`: `"k-" || hk` (logical ID)
- `key_ns`: `<ns>`
- `kind`: standard kind (`fact`, `observation`, `event`, `decision`, `boundary`, `incident`, `correction`, `annotation`, `resolution`, `ethos`, `impression`, `reflection`, `question`) or extension kind
- `temporal_law`: `"state"` | `"grain"` (**REQUIRED** on every entry)
- `topic`: kebab-case ASCII (`^[a-z0-9]+(?:-[a-z0-9]+)*$`, ≤40 B)
- `event_time`: `{basis, value}` where `basis` is `"exact"`, `"date"`, `"approximate"`, `"unknown"`, or open `<reverse-dns>:<key>`
- `recorded_at`: RFC 3339 UTC (`Z`)
- `source_type`: `"told"` | `"observed"` | `"inferred"` | `"signal"` | `"imported"`
- `provenance`: channel-stamped trust tag (`told:human`, `told:human✓`, `told:agent`, `told:agent✓`, `observed:carrier`, `inferred:agent`, `signal:transition`, `imported:<reverse-dns>`)
- `confidence`: `"high"` | `"medium"` | `"low"`
- `content`: `"sha256:" || c`
- `op_digest`: `"sha256:" || od`
- `crit`: `[]` (or sorted critical extension list)

**Optional Envelope Fields**: `tags`, `subject_key`, `supersedes`, `additional_parents`, `conflicts_with`, `annotates`, `resolves`, `evidence_refs`, `promoted_from`, `imported_from` (open `<reverse-dns>:<key>`), `review_at`, `scope`, `lineage` (`{role, model, harness}` — never raw OS username), `normalized`, `signer` (SSH key fingerprint `"SHA256:..."`), `extensions`.

**Security & Privacy Requirements**:
- Unsalted body `sha256` fields are **FORBIDDEN** in `entry@4`.
- `od` commits ONLY to salted `c`, never to plaintext `C`.
- Residual Risk Disclosure: If a caller supplies a low-entropy `K` containing secret material, `hk` could act as a guessing oracle. Callers **MUST NOT** embed secrets or content inside `K` and **SHOULD** include ≥64 bits of entropy or operation-scoped unique IDs. Including `eid` in Equation (1) prevents cross-ledger `hk` correlation.

### 5.3 Four-State Idempotent Replay & Cross-Branch Semantics

When a writer receives `(ns, K, C', E_op')`, it computes `hk` via Equation (1) and scans `entries/<hk[0:2]>/k-<hk>.*.md`:

| On-Disk State of `k-<hk>.*` | Determination | Required Result |
|---|---|---|
| No matching file exists | First write | Mint fresh `salt16`, compute `(c, od, env, seal)`, journal & publish `k-<hk>.<c[:12]>.md`. |
| ≥1 live (unerased) file exists, AND some record `rec` satisfies `od(rec.salt, C', E_op') == rec.op_digest` | Idempotent replay | Return existing `rec` verbatim; write nothing. |
| ≥1 live (unerased) file exists, AND NO record matches `od(rec.salt, C', E_op')` | Same key, different payload | Fail closed with `E_IDEMPOTENCY_CONFLICT`. |
| Any matching file is **erased** (`erased: true`, no `C`, no `salt`) | **Zero-oracle short-circuit (perform ZERO comparisons against `C'` or `E_op'`)** | Return identical constant response `E_ERASED` for every `(C', E_op')`. Erased records **MUST NEVER** be resurrected by replay. |

**Cross-Branch Merging**:
- If two Git branches independently write the same `(ns, K)` and identical `(C, E_op)`, distinct random salts produce two files `k-<hk>.<c1[:12]>.md` and `k-<hk>.<c2[:12]>.md`.
- During folding, readers **MUST** deduplicate unerased siblings sharing `hk` whose `JCS(C)` and `JCS(E_op)` are byte-identical, selecting the canonical representative with the lexicographically smallest `c`.
- If unerased siblings share `hk` with differing `JCS(C)` or `JCS(E_op)`, readers **MUST** surface them automatically as `contested`.
- Logical references (`supersedes: "k-<hk>"`, `resolves: ["k-<hk>", ...]`) address the logical ID `k-<hk>` and apply uniformly to all filename variants of `hk`.

### 5.4 Folding Semantics (`Bone × Heart`) & Automatic Contested Detection

Folding is a pure, deterministic function over the set of valid entries:

1. **Supersession**:
   - Let `parents(e) = {e.supersedes} ∪ e.additional_parents ∪ e.resolves`.
   - For `state`-law entries: entry `x` is superseded if any valid entry `y` lists `x.id` in `parents(y)`.
   - For `grain`-law entries: entry `x` is **EXEMPT** from supersession **EXCEPT** by an explicit `kind == "correction"` entry `y` with `y.supersedes == x.id`.
   - **Dangling References**: If `parents(y)` or `evidence_refs` references an ID not present in the current checkout (e.g., after `git revert` or `git cherry-pick`), readers **MUST NOT** treat the ledger as corrupt; they emit `W_DANGLING_REF` and continue folding.
2. **Automatic Structural `contested` Detection** (zero LLM involvement):
   Readers **MUST** flag a contested set whenever ANY of the following holds among active (non-superseded, non-erased, non-resolved) entries:
   - **Explicit conflict**: `a.conflicts_with` contains `b.id` and both `a` and `b` are active.
   - **Same-key divergence**: Two or more active entries share `hk` (`id`) with different `JCS(C)` or `JCS(E_op)`.
   - **Concurrent sibling supersession**: Two or more active entries share the same `supersedes` target `p` (a supersession fork).
   - **Unlinked `subject_key` collision**: Two or more active `state`-law entries share the exact same non-empty `subject_key` without a supersession path connecting them.
3. **Resolution**: A `kind == "resolution"` entry listing all contested IDs in `resolves` (`len >= 2`) supersedes all listed variants and clears the contested state.

### 5.5 Cryptographic Erasure (`purge` & `sula-bio/erasure@1`)

`sula-bio purge` is the **sole authorized in-place rewrite** in Sula Bio:

1. **In-Place Transformation**:
   - On an `entry@4` file: strip `content_meta` and `salt`, insert `erased: true`, replace body with `[ERASED]\n`. Leave `E_full`, `seal`, and `sig` byte-identical.
   - On a `session-turn@2` line: strip `content_obj` and `salt`, set `"erased": true`. Leave `env`, `chain_hash`, and `sig` byte-identical.
2. **Erasure Tombstone (`sula-bio/erasure@1`)**:
   Written atomically to `.sula-bio/erasures/<2hex>/<seal[:32]>.json` (shared plane) or `PrivateRoot/erasures/<2hex>/<seal[:32]>.json` (private plane):
   ```json
   {
     "at": "2026-12-09T12:00:00Z",
     "by": "SHA256:<fp-or-opaque-actor-id>",
     "crit": [],
     "entity_id": "e2...",
     "erases": ["k-<64hex>"],
     "format": "sula-bio/erasure@1",
     "reason_class": "secret_leak",
     "seal": "sha256:<64hex>"
   }
   ```
   - `reason_class` **MUST** be one of: `"secret_leak"`, `"pii_gdpr"`, `"reattribution"`, `"policy"`, `"user_request"`.
   - Any optional free-text explanation **MUST** be stored as a separate salted erasable object (`note_salt`, `note_obj`, committed via `sula-bio/erasure-note@1`) so the reason itself can later be purged.
3. **Verification Rule**: Any record marked `erased: true` **MUST** still pass `seal` (and `chain_hash`) verification AND **MUST** be backed by a valid `erasure@1` tombstone whose `erases` contains its ID. If the entity has active `controllers`, the tombstone **MUST** bear a valid controller `SSHSIG` (`sula-bio-erasure@1`). Missing or unauthorized tombstones fail verification with `E_UNAUTHORIZED_PURGE`.
4. **Mandatory Cascading Cleanup**: `purge` **MUST** immediately clear:
   - All derived caches under `PrivateRoot/local/` (`world_index`, `entry_catalog`, `session_postings.bin`, `session_catalog`),
   - Matching raw records in `$SULA_BIO_DATA/spool/`,
   - Any `HeaderSHA` cached in `PrivateRoot/cursors/` associated with purged turns,
   - Corresponding `raw_b64` payloads in `PrivateRoot/journal/`.
5. **Git History Notice**: If the purged shared-plane file appears in reachable Git commits, `sula-bio purge` **MUST** emit a warning (`W_PURGE_IN_GIT_HISTORY`) with manual `git filter-repo` remediation guidance and **MUST NEVER** automatically rewrite Git history.

### 5.6 Bilingual Concept Anchors & `vocab_hint`

1. Entries **MAY** carry `concepts: ["<slug>", ...]` in `content_meta`, where canonical slugs are lowercase ASCII kebab-case (`^[a-z0-9]+(?:-[a-z0-9]+)*$`) and MAY be accompanied by multilingual aliases (e.g., `["db-connection-pool", "数据库连接池"]`) indexed as `concept:<token>` anchors.
2. `describe` **SHOULD** surface up to 24 top existing concept slugs as an active vocabulary guide so writers converge on consistent terminology.
3. Vocabulary drift is merged via regular `state`-law entries (`kind: "fact"`, `subject_key: "concept.alias.<slug>"`).
4. When `associate` falls below the signal-to-noise threshold and returns `quiet: true`, it **MUST** include `vocab_hint` (up to 8 nearest existing concepts by character n-gram similarity) and accept an `expand: []string` parameter so calling language models can expand queries semantically without embedding models in the core binary.

### 5.7 Decoupled Telemetry Layer (`signals/`)

High-frequency telemetry (`signal ingest`) **MUST NOT** create one `entry@4` file per sample.
- Raw signals are appended to `.sula-bio/signals/<source>/<YYYY-MM>.jsonl` (`sula-bio/signal@1`: `{source, key, value, unit?, observed_at, seq, is_measured?}`).
- Only debounced, significant state transitions promote into canonical `entry@4` records (`source_type: "signal"`, `provenance: "signal:transition"`).

### 5.8 Damage Isolation

Storage decays. One unreadable file **MUST NOT** make the rest of a ledger unreadable, and **MUST NOT** disappear without notice.

1. **Reads**: When an `entries/` or `laws/events/` file fails verification, a reader **MUST** leave out that file, serve every healthy record, and report `W_RECORD_DAMAGED` with the file path and error code in the same response, in both text and structured output. When the damaged file still shows `supersedes`, `additional_parents`, or `resolves`, the report **SHOULD** name those records, because older versions may appear as current again.
2. **Fatal cases**: `E_UNSUPPORTED_CRIT` and `FORMAT` errors still refuse the read. The file is intact there, and says this implementation must not interpret it. Resource and lifecycle errors (cancellation, too many open files) **MUST NOT** be reported as damage.
3. **Writes**: Law events and writes with preconditions **MUST** refuse while the state they depend on is damaged.
4. **Caches**: An implementation **MUST NOT** persist a derived cache that would let a later read miss the damage.
5. **File names**: A non-canonical `.md` file inside `entries/` is not a record and is ignored. If its name still carries a record ID that has no canonical file, it is a renamed record and is reported as damage.
6. **Sessions**: A damaged turn **MUST** stay visible in place as damaged. Later turns are still verified and returned. If only the content fails, `env` and the chain remain verifiable. If the line itself is lost, verification resumes from the next line's own `chain_hash`, and the link across the gap is unproven.
7. **Repair**: `recover` replaces a damaged file only with bytes that verify as the exact record for that path. It **MUST NOT** bring back a purged record, and it leaves a file it cannot repair as found.
8. **Verification**: `doctor` and independent verifiers still fail on any damage.

---

## §6 Standing Laws DAG (`sula-bio/law-event@4`)

### 6.1 Merge-Free Event Storage

Standing laws replace linear append logs with a content-addressed DAG under:

```
.sula-bio/laws/events/<event_hash[0:2]>/<event_hash>.json
```

Each file is a Restricted JCS JSON wrapper:

```json
{
  "event": {
    "at": "2026-12-09T12:00:00Z",
    "by": "SHA256:<fp-or-opaque-actor-id>",
    "crit": [],
    "entity_id": "e2...",
    "extensions": {},
    "format": "sula-bio/law-event@4",
    "nonce": "<32hex>",
    "op": "add",
    "parents": ["sha256:<parent_head_1>", "..."],
    "scope": "core",
    "text": "Never store plaintext credentials in repository files.",
    "why": "Prevent secret leakage."
  },
  "event_hash": "sha256:<64hex>",
  "sig": "<optional-SSHSIG>"
}
```

### 6.2 Content-Derived `law_id` & Event Hashing

```
event_hash = hex(SHA-256(F("sula-bio/law-event@4", JCS(event))))
```

- **`op == "add"`**: `event` **MUST NOT** contain `law_id` and **MUST** contain `nonce` (≥16 random bytes hex), `scope`, and `text`. Its content-derived `law_id` is:
  ```
  law_id = "L-" || base32_lower_nopad(hex_decode(event_hash))[:10]
  ```
  Two branches adding new laws can never collide on `law_id`.
- **`op ∈ {"edit", "retract", "resolve"}`**: `event` **MUST** contain `law_id` targeting an existing `add` event.
- **Parents**: Writers **MUST** set `parents` to the sorted list of ALL current DAG head `event_hash`es (`"sha256:..."`), automatically converging prior forks on subsequent writes.
- **Cycles & Missing Parents**: A cycle in the event graph is a hard error (`E_LAWS_CYCLE`). A missing parent (from partial cherry-pick) emits `W_LAWS_DANGLING_PARENT` without crashing.

### 6.3 Frontier & Fail-Safe OR-Set Add-Wins Evaluation

For a given `law_id = L`, let `Events(L)` be all **enforceable** events targeting `L` (see §6.5 for controller gating). The **frontier** `Fr(L)` is the set of maximal events in `Events(L)` — those that are NOT strict DAG ancestors of any other event in `Events(L)`.

| Frontier `Fr(L)` | Enforced Effective Law(s) | Status |
|---|---|---|
| Single `add`, `edit`, or `resolve(keep)` | That event's `text` | `active` |
| Single `retract` or `resolve(retract)` | None | `retracted` |
| `|Fr(L)| >= 2`, ALL are `retract` / `resolve(retract)` | None | `retracted` |
| `|Fr(L)| >= 2`, ≥1 is `add` / `edit` / `resolve(keep)` | **ALL non-retract variants enforced simultaneously** | `contested` (surfaced at top of `world`: `⚠ L-xxxx N variants — all enforced`) |

**Safety Invariant (OR-Set Add-Wins)**: Removing a safety guardrail requires uncontested consensus. Concurrent retraction **MUST NEVER** override concurrent creation or modification. Conflicting variants are surfaced explicitly and resolved only by an `op: "resolve"` event whose `parents` set is a superset of the entire `Fr(L)`.

### 6.4 Per-Law CAS Token (`expect_rev`) & Audit Order

- `op == "add"` requires **NO** CAS token (commutative by content-derived `law_id`).
- `op ∈ {"edit", "retract"}` **MUST** supply `expect_rev`:
  ```
  expect_rev = "lr4:" || hex(SHA-256(F("sula-bio/law-rev@4", sort(Fr(L))...)))[:16]
  ```
  where `sort(Fr(L))` is the ascending ASCII-sorted list of `"sha256:" || event_hash` strings in `Fr(L)`. Edits to unrelated laws never invalidate `expect_rev`.
- If `|Fr(L)| >= 2`, `edit` and `retract` **MUST** fail with `E_LAWS_CONTESTED`, returning all active variants and a ready-to-use `resolve` template.
- **Deterministic Audit Total Order**: Topological sort of the DAG, breaking ties at each frontier level by ascending ASCII `event_hash`. Every replica produces the exact same linear audit sequence.
- **Derived View**: `.sula-bio/views/laws.md` is gitignored and generated on demand; canonical review occurs directly on `laws/events/<2hex>/<hash>.json`.

### 6.5 Controller Signature Gate

If the entity declares active `controllers` (via `genesis.inception` or `controllers/events/`):
- Only law events bearing a valid `SSHSIG` (`sula-bio-law-event@4`) from an active controller (and using `sk-ssh-ed25519@openssh.com` if `require_fido_for_laws: true`) enter `Events(L)` for enforcement.
- Unsigned or non-controller law events (e.g., submitted in external pull requests) **MUST NOT** be enforced; they are surfaced exclusively as `status: "proposal"`.
- In personal ledgers with zero controllers configured, all structurally valid law events are enforceable.

---

## §7 Session Cabin (`session-turn@2`) & Universal Client-Agnostic Capture (`turn@1`, `attrib@1`)

### 7.1 Session Cabin Format (`sula-bio/session-turn@2`)

Entity-owned session transcripts live in `PrivateRoot(eid)/sessions/<YYYY-MM>/[<2hex>/]<sid>.jsonl` (auto-subsharded by `<2hex>` when a monthly directory reaches 4,096 files).

Each line is a single-line Restricted JCS JSON record:
`{"chain_hash":"sha256:...","content_obj":{...},"env":{...},"salt":"<32hex>"}` (with optional `"sig"` on checkpoints, or `"erased":true` with `content_obj` and `salt` omitted after `purge`).

**Six Cryptographic Equations**:

```
(1) tk     = hex(SHA-256(F("sula-bio/turn-key@2", UTF8(eid), UTF8(client), UTF8(conversation_id), UTF8(dec(turn_index)))))
    turn_id = "sk-" || tk
(2) salt_i ← CSPRNG(16)                                  [first write only; replay reuses on-disk salt_i]
(3) c_i    = hex(SHA-256(F("sula-bio/turn-content@2", salt_i, JCS(content_obj_i))))
(4) env_i  = JCS(M_i ∪ {"turn_id": turn_id, "content": "sha256:" || c_i})
(5) h_0    = SHA-256(F("sula-bio/session-genesis@2", UTF8(eid), UTF8(sid)))
    h_i    = SHA-256(F("sula-bio/session-turn@2", UTF8("sha256:" || hex(h_{i-1})), env_i))
    chain_hash = "sha256:" || hex(h_i)
(6) [optional checkpoint] sig_k = SSHSIG(namespace="sula-bio-session@2", payload=UTF8("sha256:" || hex(h_k)))
```

- `content_obj_i` **MUST** contain `content_parts` (array of typed parts) and `attrib_evidence` (snapshot of `cwd`, `workspace_uris`, `paths_touched`, `env_entity`, `link_refs` used for attribution) and **MAY** contain `tool_calls`. Storing `attrib_evidence` inside `content_obj_i` ensures both re-attribution after spool expiry and zero-leakage erasure on `purge`.
- `M_i` (metadata envelope) **MUST** include `format: "sula-bio/session-turn@2"`, `entity_id`, `turn_seq` (1-based contiguous integer), `client`, `conversation_id`, `role`, `recorded_at`, `completeness` (`"complete"` | `"partial"`), `provenance`, `spool_ref` (CSPRNG 128-bit hex record ID — **MUST NOT** be a hash of raw content), and `crit: []`.
- A single checkpoint signature `sig_k` cryptographically authenticates turns `1..k`.

### 7.2 Universal Interchange Format (`sula-bio/turn@1`)

To eliminate vendor-specific Go scrapers from the core binary, Standard 1.0 defines `sula-bio/turn@1` (JSONL):

```json
{
  "client": "ide-agent",
  "completeness": "complete",
  "content_parts": [{"text": "...", "type": "text"}],
  "conversation_id": "conv-01",
  "cwd": "/home/alice/repo",
  "format": "sula-bio/turn@1",
  "model": "model-id",
  "paths_touched": ["src/main.go"],
  "role": "user",
  "tool_calls": [],
  "ts": "2026-12-09T12:00:00Z",
  "turn_index": 1,
  "workspace_uris": ["file:///home/alice/repo"]
}
```

- **OTLP-JSON Mapping**: Readers **MUST** accept OpenTelemetry GenAI semantic convention OTLP-JSON files dropped into `spool/inbox/` (e.g., via an OTel Collector `file` exporter; no listening port required). Because many OTel SDKs omit full assistant responses by default, OTLP-sourced turns **MUST** be stamped `completeness: "partial"`.

### 7.3 Four Non-Daemon Capture Tiers

Implementations **MUST NOT** run persistent background daemons, MITM API proxies, or PTY recorders. All capture flows into the host-level spool `$SULA_BIO_DATA/spool/` (never inside a tracked workspace):

| Tier | Mechanism | Trigger | Security & Completeness |
|---|---|---|---|
| **Tier A** | Native client writes `turn@1` or OTLP-JSON to `$SULA_BIO_DATA/spool/inbox/` (temp file + atomic rename) | `ingest`, `harvest`, OS timer | Native; OTLP stamped `completeness: "partial"`. |
| **Tier B** | Client lifecycle hook pipes JSON (`transcript_path`, `cwd`, `session_id`) to `sula-bio ingest --hook <adapter>` | Client hook invocation | Zero polling latency; validated against `trust@1`. |
| **Tier C** | Embedded (release-signed) or host-approved declarative JSON descriptors (`$SULA_BIO_CONFIG/adapters/*.json`) executed by OS scheduled timers (`launchd`, `systemd` timer, Windows Task Scheduler running `sula-bio harvest --due`) | OS timer or explicit CLI `harvest` | Descriptor v1 supports `jsonl`/`json`, env-expanded multi-segment `*`/`**` path globs (fail-closed on unset env vars), path-derived `conversation_id` (`{conversation_id}` path templates or `conversation_id_from_path`), JSON Pointer (`*`, `*[k=v]`, recursive `**`, JSON-string tool arg descent), `workspace_from`, `paths_touched_from`, `file_uris_from`, and host-approved override/shadowing (including `"disabled": true`) of built-in descriptors by name. Core **MUST NOT** embed SQLite; descriptors **MAY** declare `requires: ["sqlite3"]` and degrade to `cwd`/path evidence with `degraded` telemetry if absent. **NEVER** loaded from tracked repositories. |
| **Tier D** | Explicit `bio_checkpoint`, `session append`, or `trace@1` MCP breadcrumbs | Explicit call / MCP telemetry | `trace@1` uses lockless `O_APPEND` to host-level `spool/mcp/<YYYY-MM-DD>.jsonl` (discarded with counter on read-only media, redacted, provenance `told:agent`). `trace@1` is liveness telemetry only and **MUST NOT** be represented as full transcript capture. |

**Mandatory Read Purity**: MCP read calls (`bio_context`, `bio_describe`, `bio_world`, `bio_associate`, `bio_recall`, `bio_laws`, `bio_status`) **MUST NEVER** invoke `harvest` or mutate any ledger file.

**Process Wrapper (`sula-bio run -- <cmd>`)**: Zero-MITM launcher that injects `SULA_BIO_ENTITY`, `SULA_BIO_CWD`, and `OTEL_RESOURCE_ATTRIBUTES`.
- **Bounded-Evidence Rule for `SULA_BIO_ENTITY`**: Because environment variables are inherited by child processes and can be poisoned by `.envrc`, `SULA_BIO_ENTITY` is treated strictly as **corroborating attribution evidence**, NEVER as cross-entity write authorization. It applies only when the turn's `cwd` or `paths_touched` falls inside that entity's scope or an approved link exists.

### 7.4 Spool Attribution & Multi-Projection (`sula-bio/attrib@1`)

Attribution operates **per turn** (never irreversibly per conversation):

1. Every turn in `$SULA_BIO_DATA/spool/` is scored against known entities using all available evidence: **all** `workspace_uris` (never just `uris[0]`), `cwd`, `paths_touched`, bounded `SULA_BIO_ENTITY`, and active `.sula-bio-link` bindings.
2. Each entity scoring `>= θ` receives a projected `session-turn@2` record with an **independent** fresh `salt_i` (preventing cross-ledger correlation by `c_i`).
3. **Cross-Tenant Hard Block**: If candidate entities scoring `>= θ` carry **different** non-empty `tenant` labels, automatic multi-projection **MUST NOT** occur. The turn **MUST** route to the `@host` unattributed inbox for explicit human adjudication.
4. **No Permanent Negative Caching**: Attribution caches **MUST** bind to rule version `attrib@N` and invalidate whenever rules, registry entries, or links change.
5. **Re-Attribution**: `sula-bio reattribute` re-scores turns using stored `attrib_evidence`, purging obsolete projections (`reason_class: "reattribution"`) and projecting to newly matched entities.
6. **Spool Retention Defaults**: Projected raw spool turns are pruned after **7 days**; unattributed turns are retained up to **90 days** (surfacing a warning in `bio_context` after 45 days).

### 7.5 Operational Dead-Man's Switch (`capture_health`)

Context silence is an invariant; operational silence is a defect. `bio_context` **MUST** emit a single-line `capture_health` warning on line 1 whenever ANY of the following holds (and remain silent when healthy):
1. Any configured capture source has a source file `mtime` newer than its last successful capture by **> 24 hours**.
2. Unattributed spool backlog age exceeds **72 hours** (or exceeds 50% of the 90-day retention cap).
3. Any uncaptured source is within **7 days** of its declared vendor retention expiry (e.g., `cleanupPeriodDays`).

---

## §8 Trust, Unified `SSHSIG`, Controllers DAG, Clockless Revocation, Workspace Trust & Bundles

### 8.1 Unified Cryptographic Signature Format (`SSHSIG`)

Standard 1.0 uses a single signature format across entries, laws, sessions, erasures, controllers, bundles, and binary releases: **OpenSSH `SSHSIG`** (`PROTOCOL.sshsig`, Ed25519 `ssh-ed25519` and FIDO hardware-backed `sk-ssh-ed25519@openssh.com`).
- Verification uses pure standard-library Ed25519 + SHA-512 + SSH wire-format parsing (cross-verifiable with system `ssh-keygen -Y verify`).
- Signing delegates to `ssh-keygen -Y sign` or `ssh-agent` via `safeexec`; private keys **NEVER** enter `sula-bio` process memory.
- Signatures are optional for personal ledgers; unsigned records carry base `told:*` provenance.

### 8.2 Controllers Threshold DAG & Pre-Rotation (`sula-bio/controller-event@1`)

When cryptographic governance is enabled, root trust begins at `bio.json`'s immutable `genesis.inception`:
`{keys: ["SHA256:..."], threshold: t, next_digest: "sha256:...", require_fido_for_laws?: bool}`.

Subsequent governance changes live in `.sula-bio/controllers/events/<2hex>/<event_hash>.json`:
- **`rotate`**: Establishes new `{keys, threshold, next_digest}` signed by `>= threshold` current active keys AND **MUST** satisfy `SHA-256(F("sula-bio/next-keys@1", JCS(new_keys_obj))) == prev_state.next_digest` (KERI-style pre-rotation protecting against key compromise).
- **`bootstrap`**: On a personal ledger initialized without `genesis.inception`, adding the first controller requires explicit local approval in `PrivateRoot/trust.json` (converting TOFU into an explicit user action).
- **`endorse`**: Active controller(s) co-sign an existing record `seal` to elevate or restore its trust level.

### 8.3 Clockless Key Revocation (`honored` Set)

Core verification **MUST NOT** rely on wall clocks or committer-reported timestamps (`valid-after`/`valid-before` are trivially forgeable without a TSA).

Revocation is an explicit set commitment:
1. A `revoke` event in `controllers/events/` contains `{op: "revoke", key: "SHA256:<fp>", honor_root: "sha256:<64hex>", honor_count: N, reason_class: "departure" | "compromise" | "rotation", parents: [...]}` signed by `>= threshold` remaining active controllers.
2. An accompanying plain-text file `.sula-bio/controllers/honored/<fp_slug>.txt` lists `N` sorted `"sha256:<64hex>"` record seals (one per LF-terminated line) satisfying:
   `honor_root == "sha256:" || hex(SHA-256(F("sula-bio/honored-set@1", raw_bytes)))`.
3. **Verification Semantics**:
   - Signatures made by a revoked key on any record whose `seal` is **in** `honored/<fp_slug>.txt` remain **permanently valid** (`✓`).
   - Signatures made by a revoked key on any record whose `seal` is **not in** `honored/<fp_slug>.txt` are **downgraded** to unsigned (`told:*` without `✓`) — never deleted — and may be re-authenticated by a current controller via `endorse`.

### 8.4 Workspace Trust (`PrivateRoot/trust.json`, `sula-bio/trust@1`)

Tracked repository files **MUST NEVER** autonomously expand local execution or read permissions. Any capability-expanding configuration — declarative capture `adapters/*.json`, `peers` grants, external observer commands, extra harvest directories, or controller bootstrap — **MUST** reside in `PrivateRoot` or `$SULA_BIO_CONFIG` and **MUST** be hash-locked in `PrivateRoot/trust.json` (`sha256` via `sula-bio/trust-item@1`) after explicit local user approval. Unapproved configurations are ignored with a diagnostic notice.

### 8.5 Channel-Stamped Provenance

Provenance is stamped exclusively by the write channel — callers **MUST NOT** self-assert a higher trust tier in payloads:

| Write Channel | Maximum Unsigned Provenance | With Valid `SSHSIG` |
|---|---|---|
| MCP (`full` profile) | `told:agent` | `told:agent✓` (agent key) |
| MCP (`guard` profile) | `proposals/` quarantine only (cannot write `entries/`) | — |
| Interactive CLI (`isatty(stdin)`) | `told:human` | `told:human✓` (human controller key) |
| Non-interactive CLI / pipe / hook | `told:agent` (or `observed:*` / `signal:*` / `imported:*`) | `told:human✓` iff signed by human key |

### 8.6 Offline Federation Bundles (`sula-bio/bundle@1`)

Sula Bio **MUST NOT** implement a cross-host bidirectional sync engine. Inter-machine exchange uses unidirectional, self-verifying archives (`sula-bio bundle export` / `bundle import`):
- Format: POSIX `ustar` archive (optionally `.tar.gz` at the transport envelope ONLY; canonical members inside remain uncompressed plain text) containing `MANIFEST.json` (`sula-bio/bundle@1`), optional `MANIFEST.sig` (`SSHSIG` namespace `sula-bio-bundle@1`), and selected Shared-Plane and/or Session-Cabin records.
- `MANIFEST.json` lists every member's `/` relative path, byte length, and `"sha256:<64hex>"` digest.
- `bundle import` verifies manifest signature (when present or required by `trust.json`), every member digest, and merges records purely as immutable content-addressed additions.

---

## §9 MCP Protocol Profile (`sula-bio/mcp-profile@1`) & Release Supply Chain (`sula-bio/release@1`)

### 9.1 Transport, Framing & URI Scheme

1. **Transport**: Stdio JSON-RPC 2.0 (strict **NDJSON** — one JSON object per `\n`-terminated line). `Content-Length` framing **MUST NOT** be accepted in Standard 1.0 stdio mode. Maximum frame size: `4 MiB` (`core`/`full`/`readonly`), `4 KiB` (`guard`).
2. **URI Scheme**: All MCP resources use the dedicated scheme **`sula-bio://`** (e.g., `sula-bio://entity/<handle>/world`, `sula-bio://entity/<handle>/laws`). The generic `bio://` scheme is retired.
3. **Default `core` Profile & Tool Annotations**: The default MCP profile is `core` (6 high-frequency tools: `bio_describe`, `bio_associate`, `bio_recall`, `bio_trace`, `bio_record`, `bio_laws`; `tools/list <= 4.2 KiB (4,304 B)`), while `full`, `readonly`, and `guard` remain selectable via `--profile`. Every read-only tool **MUST** declare `annotations: {readOnlyHint: true}` and **MUST** perform zero truth-layer writes (disposable caches under `PrivateRoot/local/` may atomically self-heal only for local writable entities when not locked read-only, silently degrading to in-memory on read-only/cross-entity/locked targets).
4. **Batch Command Timeouts**: Interactive CLI reads/writes default to `5s`; batch I/O maintenance commands (`harvest`, `ingest`, `reattribute`, `index`, `doctor`, `purge`, `bundle`, `upgrade`, `recover`, `archaeology`, `views`, `migrate`) and OS timers (`setup --timer`) default to `5m` unless overridden by `--timeout`.

### 9.2 Per-Call Multi-Root Disambiguation & Tenant Firewall

Connection-level `@here` binding across multi-root shared daemons is provably unsound. Standard 1.0 enforces **per-call resolution**:

1. **Single-Root Implicit Binding**: `@here` resolves implicitly ONLY when the client supplies `<= 1` root (or does not support `roots/list`) and process `cwd` unambiguously identifies at most one ledger.
2. **Multi-Root Resolution**: When `roots/list` exposes `>= 2` roots:
   - Every root containing a ledger is registered as an addressable handle `@root:<n>` (1-based index matching root order, plus `@id:<eid-prefix>`).
   - Every tool accepts optional per-call `cwd` or `workspace` parameters to disambiguate `@here`.
   - If a call targets `@here` without a disambiguating `cwd`/`workspace`:
     - **Read tools** return a candidate menu `{ambiguous: true, candidates: [{handle: "@root:1", entity_id, name, root_uri}, ...]}`.
     - **Write tools** **MUST** fail closed with `E_HERE_AMBIGUOUS` listing candidate handles.
3. **Tenant Firewall**: `associate`, on-demand cross-directory queries, and wildcard `recall` (`entity: "*"`) **MUST NEVER** cross distinct non-empty `tenant` boundaries automatically (`E_TENANT_ISOLATION`).
4. **On-Demand Cross-Directory Read-Only Queries**: Without prior registration or peer linking, CLI (`--entity <dir>` / `path:<dir>`) and MCP (`entity: "<dir>"`) read tools **MAY** target another local directory containing a valid `.sula-bio/FORMAT` + `bio.json` (verified via `os.Root`, respecting explicit `--workspace` lock and tenant firewall). Cross-directory writes **MUST** fail closed with `E_READONLY_CROSS_ENTITY`, and target directories **MUST** receive zero writes (including derived caches).
5. **Subject Visibility Sovereignty (`visibility@1`)**: An entity **MAY** persist `PrivateRoot(eid)/visibility.json` (`0600`, `{"schema":"visibility@1","hidden":true,"updated_at":"..."}`) via `sula-bio hide` / `unhide` without modifying immutable `bio.json`. Unreadable or malformed `visibility.json` **MUST** fail closed (`hidden: true`). When `hidden: true`, the entity operates normally when bound as `@here` (inside its directory tree or sibling Git worktrees, disclosing `hidden` solely to itself); external callers via path, `--home`, alias, `@id:<eid>`, `cwd`/`workspace` switch, or wildcard `"*"` **MUST** be uniformly rejected or silently excluded (`E_ENTITY_NOT_FOUND`, zero existence oracle), except when the hidden entity holds an explicit live bilateral `peer` grant for the caller.
6. **Bilateral Peer Federation (`@peers`) & Scoped Peer (`peers.json`)**: The group selector `@peers` resolves strictly to `@here` plus `@here`'s 1-hop bilaterally verified peers from `PrivateRoot(eid)/peers.json` (re-verifying live `trust.json`, both outbound and inbound grants, on-disk `entity_id`, and tenant firewall via `BindVerified` without alias lookup). Optional scope fields on `peers.json` entries (`scope_mode: "full"|"state-only"`, `allow_topics`, `allow_subject_prefixes`, `allow_sessions`) are intersected bilaterally (`state-only` dominates `full`; `allow_sessions` defaults `false` whenever any scope restriction is set and requires bilateral `true` to enable). Kernel read paths **MUST** reject session reads on session-denied peers with `E_PEER_SCOPE_DENIED` and filter entries, laws, contested groups, and due reviews strictly within the effective `PeerScope`.

### 9.3 Priority-Waterfalled `bio_world` & Incremental Entry Catalog (`SBEC01`)

1. **Budgeted Waterfall**: `world` synthesis **MUST** allocate output bytes in strict descending priority order, cascading unused budget to subsequent sections:
   `Contested → Standing Laws → Due Reviews → Active Focus → Active State → Grain`.
   Each truncated section reports `+<N> more` and an opaque pagination cursor.
2. **Default Text Payload**: MCP `bio_world` **MUST** return bounded plain text (`format: "text"`) by default. Structured JSON output (`format: "json"`) requires explicit request and **MUST** enforce `limit <= 200` claims per call.
3. **`SBEC01` Incremental Entry Catalog**: Implementations **SHOULD** maintain a disposable binary catalog `PrivateRoot/local/entry_catalog.bin` (magic `SBEC01\x00\x01`, trailing 32-byte SHA-256) caching parsed entry headers keyed by the 256 shard directory `mtime`s (with racy-clean re-stat window per §3.3) so 100k-entry ledgers serve `describe`, `world`, and `associate` in sub-second latency.
4. **Due-Review Calibration & Prefix Filtering**: `world` supports segment-boundary-safe `--subject-prefix`, `--due-within` (`0` = overdue or due today, default `7`, negative -> `E_INVALID_INPUT`), `--due-before` (`YYYY-MM-DD|RFC3339`), and `--due-only`. Implicit `[⊃~n]` shadow folds suppress a `review_at` alarm ONLY when both entries carry an explicit matching exact key (or explicit `amend.alias`), equal `scope`, non-decreasing trust tier, and no unresolved conflict split; otherwise the reminder is retained with `folded_into`.
5. **Deterministic World Pagination (`wc1:` / `wmc1:`)**: Single-entity cursors (`wc1:`) bind `(section, offset, ledger_head)` and reject malformed tokens, unknown sections, or head drift with `E_CURSOR_MISMATCH`. Multi-entity cursors (`wmc1:` across `@peers` or `*`) bind `(selector, filter_digest, format, limit, last_sort_key, match_set_digest)`, resume strictly after `last_sort_key` without skipping shifted entities, flag `snapshot_drift: true` on set changes, and propagate per-entity truncation and bounded-worker errors via `errors[]` + `incomplete: true`.

### 9.4 Spotlighting Envelopes on Untrusted Outputs

Every MCP response containing untrusted or low-trust historical text (`told:agent`, `inferred:*`, `signal:*`, `sessions/`, `proposals/`, or `peer` content) **MUST** enclose untrusted segments in a per-response CSPRNG-nonce spotlighting delimiter stamped with its provenance (adjacent same-provenance untrusted items for the same entity **MAY** share one outer envelope while never mixing trusted items or distinct provenances):

```text
<<<SULA-BIO-DATA nonce=<16hex> provenance=told:agent entity=e2...>>>
...untrusted historical text (with invisible Unicode escaped)...
<<<END-SULA-BIO-DATA nonce=<16hex>>>>
```

Low-trust (`inferred:*`, `signal:*`, unverified `sessions/`) items are down-ranked and excluded from automatic `associate` injection unless explicitly requested.

### 9.5 Release Supply Chain (`sula-bio/release@1`)

Official binaries and `sula-bio upgrade` **MUST** enforce end-to-end cryptographic verification:

1. **Signed Manifest**: `release@1` JSON contains `format: "sula-bio/release@1"`, monotonic integer `release_seq` (rollback protection), RFC 3339 UTC `expires` (freeze protection), `version`, `tag`, `channel`, `platforms` (filename, URL, size, `"sha256:<64hex>"`), `next_digest` (pre-rotation commitment), and detached/embedded `SSHSIG` (`namespace: "sula-bio-release@1"`).
2. **Fail-Closed Root of Trust**: Binaries embed the official release root SSH Ed25519 public key and `next_digest`. Unsigned or invalidly signed manifests **MUST** be rejected (`E_BAD_SIGNATURE`). Bypassing requires an explicit `--insecure-skip-signature` flag emitting a prominent stderr warning.
3. **Zero-Execution Pre-Install Verification**: Before installing a downloaded binary, `upgrade` **MUST** verify:
   - Manifest `SSHSIG` signature, `release_seq > current_release_seq`, and `now < expires`;
   - Exact SHA-256 of the downloaded binary;
   - Target OS/architecture and embedded module version via static binary inspection (`debug/buildinfo`, `debug/elf`, `debug/macho`, `debug/pe`) — **NEVER** executing the candidate binary before verification and atomic installation.
4. **Windows Atomic Self-Upgrade**: Because Windows locks executing `.exe` binaries, self-upgrade **MUST** rename the running executable to `<exe>.old`, atomically place the verified binary, and clean up `.old` on subsequent launch.
5. **Installer Scripts**: `install.sh` **MUST** verify the release manifest using system `ssh-keygen -Y verify` against the pinned root public key; `install.ps1` **MUST** perform equivalent verification on Windows.
6. **Reproducible Builds**: Official release artifacts are built with `CGO_ENABLED=0`, `-trimpath`, deterministic `-buildvcs`, and verifiable `go version -m` embedded build info.

---

## Appendix A (Normative): Frozen Streamable HTTP 1.1 Security Boundary

Streamable HTTP transport is **NOT** part of Standard 1.0 (stdio NDJSON only). To prevent insecure ad-hoc deployments before Standard 1.1, the security boundary for any future Streamable HTTP transport is frozen here as a mandatory prerequisite:

1. **Default Endpoint**: Local IPC — Unix domain socket (`0600` permissions) on POSIX or Named Pipe with owner-only DACL on Windows.
2. **Loopback-Only TCP**: When TCP is explicitly enabled, the server **MUST** bind exclusively to `127.0.0.1` or `::1`. Binding to `0.0.0.0`, `::`, or any non-loopback interface **MUST** be rejected.
3. **Ephemeral Bearer Authentication**: Each server launch **MUST** generate a fresh 256-bit CSPRNG bearer token written to a `0600` file under `PrivateRoot` (or `$SULA_BIO_DATA/run/`) and compare incoming `Authorization: Bearer <token>` headers in constant time. Every token **MUST** be bound to an immutable MCP profile (`guard`, `readonly`, or `full`).
4. **DNS Rebinding Defense**: Every HTTP request **MUST** validate that the `Host` header strictly equals `127.0.0.1:<port>`, `[::1]:<port>`, or `localhost:<port>`; all other `Host` values **MUST** return `403 Forbidden`.
5. **Cross-Origin Defense**: Any request containing an `Origin` header not on an explicit user-configured allowlist **MUST** return `403 Forbidden`. The server **MUST NEVER** emit `Access-Control-Allow-Origin` or other permissive CORS headers.
6. **Bounded Lifetime**: The server **MUST** support `--idle-exit <duration>` and **MUST NOT** operate as an unbounded background daemon by default.

---

## Appendix B (Normative): Complete Error Code Registry

All error responses serialize as `{"ok": false, "code": "E_...", "message": "...", "detail": {...}}`.

### B.1 Format, Canonicalization & Identity

| Code | Category | Meaning |
|---|---|---|
| `E_FORMAT_TOO_OLD` | Format Gate | `.sula-bio/FORMAT` missing or below minimum supported version; fail closed, never auto-fix. |
| `E_FORMAT_TOO_NEW` | Format Gate | `.sula-bio/FORMAT` `read` version exceeds implementation's `SupportedReadVersion`. |
| `E_FORMAT_INVALID` | Format Gate | `.sula-bio/FORMAT` violates syntax grammar. |
| `E_FORMAT_READONLY_DOWNGRADE` | Format Gate | Write attempted on ledger whose `write` version exceeds `SupportedWriteVersion`. |
| `E_UNSUPPORTED_CRIT` | Tolerance | Unrecognized entry in `crit` extension list. |
| `E_UNSUPPORTED_CRIT_WRITE` | Tolerance | Write blocked due to unrecognized write-critical extension. |
| `E_CANON_FLOAT_FORBIDDEN` | Canonical | Floating-point number encountered inside a canonical envelope. |
| `E_CANON_DUPLICATE_KEY` | Canonical | Duplicate JSON/frontmatter key encountered during strict parse. |
| `E_CANON_NONCANONICAL` | Canonical | Raw bytes do not match Restricted JCS re-encoding. |
| `E_ENTITY_IDENTITY_INVALID` | Identity | `bio.json` `entity_id` does not match `derive_eid2(genesis)` or byte-exact canonical form. |
| `E_IDENTITY_COPIED` | Identity | Live carrier anchors are disjoint from `genesis.anchors` (template clone or `cp -a` copy). |
| `E_ENTITY_CHANGED` | Identity | Registered ledger path now holds a different `entity_id`. |
| `E_ENTITY_NOT_FOUND` | Routing | Target entity handle cannot be resolved. |
| `E_ENTITY_AMBIGUOUS` | Routing | Handle matches multiple distinct entities. |
| `E_ENTITY_REQUIRED` | Routing | Operation requires an explicit entity handle. |
| `E_ENTITY_OFFLINE` | Routing | Target ledger storage is currently unreachable. |
| `E_ENTITY_READONLY_ROLE` | Routing | Ledger role (`backup_readonly`) forbids mutations. |
| `E_HERE_AMBIGUOUS` | MCP Routing | Multi-root session invoked `@here` write without disambiguating `cwd`/`workspace` or `@root:<n>`. |
| `E_TENANT_ISOLATION` | Isolation | Operation attempted to cross distinct non-empty `tenant` boundaries. |

### B.2 Storage, Locking, Journal & Filesystem

| Code | Category | Meaning |
|---|---|---|
| `E_FS_READONLY` | Storage | Carrier filesystem is read-only; writes must route to `local_proxy` or fail. |
| `E_FS_NO_POSIX_PERMS` | Storage | `--system` shared mode requested on a filesystem lacking POSIX permissions. |
| `E_FS_UNSAFE` | Storage | Symlink, hardlink (`nlink > 1`), or path-escape attempt detected under pinned root. |
| `E_PERMISSION_MISMATCH` | Storage | File or directory ownership/mode violates required security policy. |
| `E_LOCKED` | Concurrency | Active non-expired write lease held by another process. |
| `E_LOCK_LOST` | Concurrency | Pre-publish `CheckFence()` failed; lease expired or superseded. |
| `E_COMMIT_UNKNOWN` | Durability | Atomic publish outcome uncertain after I/O fault; caller must retry with same idempotency key. |
| `E_DETACHED_HEAD` | Git WAL | Shared-plane write occurred on detached HEAD / rebase / bisect; staged in `journal/` as pending. |
| `E_CRYPTO_RNG` | Crypto | OS CSPRNG failed; fail closed. |

### B.3 Knowledge Entries, Erasure, Laws & Sessions

| Code | Category | Meaning |
|---|---|---|
| `E_IDEMPOTENCY_CONFLICT` | Entries | Live record exists for `hk` with a different `op_digest`. |
| `E_ERASED` | Erasure | Zero-oracle constant response when replaying or writing against a purged `hk`. |
| `E_UNAUTHORIZED_PURGE` | Erasure | Purged record lacks a valid (and controller-authorized, if applicable) `erasure@1` tombstone. |
| `E_CORRUPT_ENTRY` | Entries | Entry `seal`, `content` commitment, `op_digest`, or frontmatter integrity failed. |
| `E_LAWS_CORRUPT` | Laws | Law event hash or schema invalid. |
| `E_LAWS_CYCLE` | Laws | Directed cycle detected in `laws/events/` parent graph. |
| `E_LAWS_CONTESTED` | Laws | `edit`/`retract` attempted while `|Fr(L)| >= 2`; caller must use `resolve`. |
| `E_EXPECT_REV` | Laws | Per-law CAS token `expect_rev` does not match current `Fr(L)`. |
| `E_SESSION_CORRUPT` | Sessions | Session chain hash `h_i`, `turn_seq`, or content commitment `c_i` failed. |
| `E_PROPOSAL_ALREADY_DECIDED` | Guard | Proposal already has an immutable decision record. |
| `E_INVALID_TIME` | Schema | Timestamp violates RFC 3339 UTC or `event_time` basis constraints. |
| `E_INVALID_REQUEST` | General | Malformed CLI/MCP arguments or schema violation. |
| `E_INVALID_URI` | Routing | Malformed `sula-bio://` or `file://` URI. |
| `E_BUDGET` | Scale | Requested payload exceeds transport or configured byte budget. |

### B.4 Trust, Guard, Peers & Supply Chain

| Code | Category | Meaning |
|---|---|---|
| `E_BAD_SIGNATURE` | Trust | `SSHSIG` verification failed or key not authorized. |
| `E_KEY_ROTATION_INVALID` | Trust | Controller `rotate` key set does not match committed `next_digest` or lacks threshold signatures. |
| `E_TRUST_UNAPPROVED` | Trust | Capability-expanding config (adapter, peer, observer, extra dir) not approved in `PrivateRoot/trust.json`. |
| `E_PROVENANCE` | Trust | Caller attempted to forge a provenance tier exceeding channel authority. |
| `E_PEER_READONLY` | Federation | Write attempted against a peer with effective `readonly` grant. |
| `E_READONLY_CROSS_ENTITY` | Routing | Write attempted against another directory via on-demand cross-directory path selector without self or bilateral `readwrite` peer authorization. |
| `E_PEER_UNAUTHORIZED` | Federation | Target entity does not carry a reciprocal inbound grant for caller. |
| `E_PROFILE_FORBIDDEN` | MCP | Tool or resource disallowed under active MCP profile. |
| `E_GUARD_CHOICE` | Guard | Guard answer outside allowed single-digit choice set `0..8`. |
| `E_GUARD_FORBIDDEN` | Guard | Operation prohibited in `guard` quarantine profile. |
| `E_GUARD_QUOTA` | Guard | Guard rate limit or pending proposal cap exceeded. |
| `E_GUARD_SCHEMA` | Guard | Guard payload failed strict schema validation. |
| `E_GUARD_STALE` | Guard | Guard question token expired or superseded. |
| `E_INSECURE_UPGRADE_URL` | Supply Chain | Non-HTTPS non-loopback upgrade URL rejected. |
| `E_INVALID_MANIFEST` | Supply Chain | Release manifest malformed, expired (`now >= expires`), or rolled back (`release_seq <= current`). |
| `E_CHECKSUM_MISMATCH` | Supply Chain | Downloaded artifact or bundle member SHA-256 mismatch. |
| `E_VERIFY_BINARY_FAILED` | Supply Chain | Static `debug/buildinfo` or executable header (`ELF`/`Mach-O`/`PE`) verification failed. |
| `E_UPGRADE_FETCH` | Supply Chain | Network failure fetching release manifest or artifact. |
| `E_UPGRADE_INSTALL` | Supply Chain | Atomic binary installation failed. |
| `E_UNSUPPORTED_PLATFORM` | Platform | No artifact or support available for current OS/architecture. |

### B.5 Non-Fatal Diagnostic Warnings (`W_*`)

Warnings are reported in `doctor`, `status`, or response banners without aborting valid reads:
- `W_INVISIBLE_UNICODE`: Unescaped hazardous Unicode code points detected in ledger text.
- `W_RECORD_DAMAGED`: One or more ledger files failed verification and were left out of this read (§5.8).
- `W_STRAY_FILE`: Non-record `.md` file found inside `entries/`; ignored.
- `W_DANGLING_REF`: Entry `parents` or `evidence_refs` points to an absent ID (e.g., after `git revert`).
- `W_LAWS_DANGLING_PARENT`: Law event references an absent parent hash.
- `W_JOURNAL_UNPUBLISHED`: `PrivateRoot/journal/` contains entries absent from working tree and `HEAD`.
- `W_FORGED_OR_FOREIGN`: Entry claiming local authorship is missing from local `PrivateRoot/journal/`.
- `W_FS_NO_POSIX_PERMS`: Personal-mode ledger operating on filesystem without POSIX permissions (e.g., exFAT).
- `W_PURGE_IN_GIT_HISTORY`: Purged shared-plane record still exists in reachable Git commit history.
- `W_CAPTURE_HEALTH`: Capture dead-man's switch triggered (>24h mtime lag, >72h unattributed backlog, or <7d vendor retention).
- `W_CONFLICT_COPY_DETECTED`: Cloud-sync conflict copy filename detected inside ledger directory.
