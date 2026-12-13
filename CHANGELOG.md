# Changelog

All notable changes to **Sula Bio** (`sula-bio`) are documented in this file.

## [v1.0.2] (Standard Edition 1.0) — 2026-12-13

- **Memory recall & association accuracy (`internal/bio/query_plan.go`, `intent_rank.go`, `associate.go`, `search.go`)**: Shared bilingual intent query planning with exact literal/version boundary protection, structured current-state & version-transition scoring, cross-lingual session pre-selection, dual-frozen `asOf` pagination cursors, and shared 512 unique-SID open budget + trust cache across all `Associate` branches.
- **Index freshness, lock fencing & erasure isolation (`internal/bio/index_refresh.go`, `erasure.go`, `session_index.go`, `internal/store/journal.go`, `private_root.go`)**: Zero-plaintext `SBID02` delta segments with bounded auto-compaction at 64 segments / 4 MiB, strict `GovDigest` cache binding, fail-closed `purge_in_progress.json` dual-plane recovery with exact target-set equality, semantic `JournalRecord` scrub/verification, pinned `LoadEntityConfig` + single-handle `placement.json` + strict Git `commondir` host inbox discovery, and lock-atomic write preconditions (`--expect-ledger-head`, `--expect-gov-digest`, `--require-active-entries`, `--require-active-sources`).
- **Windows native reliability, Go `1.27.5` & CI/release hardening (`internal/store/`, `internal/safeexec/`, `.github/workflows/`)**: Native Windows NTFS read-write capability detection, 8.3 short-path & handle-based volume identity verification (`sameDeviceRoot`), Win32 `GetSystemWindowsDirectoryW` + DACL-checked `safeexec` trust boundary, Go `1.27.5` (`govulncheck` 0 vulnerabilities), complete `bio_trace` MCP Spotlighting, and fail-closed `workflow_call` CI + monotonic `release_seq` release pipeline.
- **`harness`**: Sync Antigravity `plugin.json` manifest version to `1.0.2`.

## [v1.0.1] (Standard Edition 1.0) — 2026-12-11

- **`trace`**: Bidirectional `law:<id>` / `L-<id>` provenance tracing (causal `laws/events/` DAG history, related entries/laws, session evidence, and controller-aware MCP Spotlighting) plus `entry:<id>` target prefix support matching `associate` refs.
- **`mcp`**: Post-Spotlighting `16 KiB` wire-size budget accounting with automatic cursor pagination and compact wire projection on `bio_recall`, preserving 100% of `SPEC-1.0` §9.4 Spotlighting envelopes.
- **`harness`**: Sync Antigravity `plugin.json` manifest version to `1.0.1`.

## [v1.0.0] (Standard Edition 1.0) — 2026-12-10

- Initial Standard Edition 1.0 (`sula-bio/standard@1`) release: `FORMAT` gatekeeper, byte-immutable `entity@1` (`eid2`), `entry@4`, `laws@4` causal DAG, `erasure@1`, `controller-event@1`, two-plane Git-worktree-safe storage (`PrivateRoot`), client-agnostic host spool capture, 349 conformance vectors, independent zero-dependency Python verifier (`sbverify.py`), and OpenSSH `SSHSIG` signed reproducible 10-platform releases with KERI pre-rotation `next_digest`.

## [v1.2.1] — 2026-12-08

### Self-Explanatory Guardrails, Compact MCP Schemas & Fast Honest `status`
- **Field-level `E_PROVENANCE` & `E_INVALID_TIME` diagnostics (`internal/bio/entry_v3.go`, `internal/bio/entries.go`, `internal/bio/sessions.go`)**: Preserves zero-relaxation provenance and RFC 3339 timezone enforcement while replacing generic errors with explicit field-level guidance (missing `relayed_by` for `told:human` over MCP, missing `confidence`/`evidence_refs` for `inferred`, reserved internal fields, and bare `YYYY-MM-DD` timezone examples).
- **Compact parameter-level JSON Schemas across all 20 MCP tools (`internal/mcp/profiles.go`)**: Adds tight `enum` arrays and telegram-style contract hints for hidden validation rules (`entity`, `idempotency_key`, `source_type`, `relayed_by`, `confidence`, `temporal_law`, `voice`, `actor_role`, `role`, `layer`, `axis`, `since`/`until`, `expect_head`/`op_id`) while keeping `tools/list` compact (`13,784` bytes total, `+4,795` bytes over `v1.2.0`).
- **Fast read-only `status` path with epistemic honesty (`internal/doctor/doctor.go`, `internal/bio/entries_status.go`, `internal/bio/session_index.go`, `internal/bio/binary_cache.go`, `internal/store/store.go`)**: Separates `status` (top-level anchor permission check, header-only `world_index.bin` inspection, parallel frontmatter/catalog fast scans, and 2-call scoped Git status — ~45.9x faster on 6,391 sessions / 59,653 turns with zero disk writes) from `doctor` (unchanged full-tree permission walk and full per-turn SHA-256 hash-chain audit), with honest scope summaries disclosing fast-path bounds.
- **Dynamic CLI usage version banner (`cmd/sula-bio/main.go`, `internal/harness/adapter.go`)**: Binds `help` / `help --all` headers dynamically to the build `version` variable and bumps the Antigravity plugin manifest to `1.2.1`.

## [v1.2.0] — 2026-12-08

### Universal Filesystem Engine & Kernel Tri-State Capability Model
- **Zero-write capability inspection & reactive adaptation (`internal/store/fscaps_unix.go`, `internal/store/fscaps_darwin.go`, `internal/store/fscaps_linux.go`, `internal/store/publish.go`)**: Removes the hardcoded `Tier A / Tier B` filesystem magic whitelist (`E_FS_UNSAFE`) and 18-operation pre-write probe storm. All writable filesystems — APFS, HFS+, `ext4`, `btrfs`, `xfs`, `zfs`, `overlayfs`, `tmpfs`, FAT32, exFAT, SMB/CIFS, NFS, WSL2 9p/drvfs, `virtiofs`, and FUSE/rclone/sshfs — now operate natively read-write. Only truly read-only mounts (`E_FS_READONLY`) refuse writes, while shared `--system` mode enforces POSIX permissions (`E_FS_NO_POSIX_PERMS`).
- **Kernel tri-state permission enforcement (`internal/store/perms.go`)**: Separates mounts into `PermAuthoritativePOSIX` (never downgradeable by on-disk cache files), `PermAuthoritativeNonPOSIX` (FAT32, exFAT, macOS `MNT_IGNORE_OWNERSHIP`, Linux `fmask`/`dmask`/`umask`/`file_mode`/`noperm`), and `PermDynamicVFS` (safe read-only bounds until inline first-write convergence). Replaces bare `st.Sys().(*syscall.Stat_t)` assertions with safe `fileStatMeta` helpers and fixes Linux `overlayfs` lower/upper `st_dev` mismatches in `SyncExisting` and `observe`.
- **Hybrid Lock v2 with Pre-Publish Fencing (`internal/store/lock_unix.go`)**: Combines optional kernel `flock` (`write.lock`, created via `O_CREAT|O_EXCL` race-safe open with zero hardlinks) with an authoritative sequential `write.lease` (`O_WRONLY|O_CREAT|O_EXCL`, mandatory Close-to-Open read-back, `60s` TTL, `10s` atomic `.hb-*` rename heartbeat, `.reclaim.lock`-serialized 3-tier stale recovery including FAT32 cross-timezone future-mtime monotonic observation, and zero-syscall `<20s` / post-suspend `E_LOCK_LOST` pre-publish fencing). Real hardware/storage sync errors (`EIO`, `ENOSPC`, `EDQUOT`, `EROFS`, `ESTALE`, `ETIMEDOUT`) are never swallowed.

### Cross-OS Hygiene, Cryptographic CRLF Recovery & Resilience
- **OS parasite & sync-conflict hygiene (`internal/store/noise.go`, `internal/doctor/doctor.go`)**: Filters AppleDouble (`._*`, verified by `00 05 16 07` magic), `.DS_Store`, `Thumbs.db`, `.nfs*`, and sync-drive conflict files across all enumerators (`entries/`, `proposals/`, `sessions/`, `observe`, `safeexec` Git tag refs with `DT_UNKNOWN` fallback). `doctor --fix` removes verified OS parasites and dead orphan `write.lease` files while preserving user sync conflicts.
- **Cryptographically-verified CRLF tolerance & `.gitattributes` protection (`internal/bio/crlf.go`, `internal/bio/migration.go`, `internal/doctor/doctor.go`)**: Automatically generates `.gitattributes` (`* -text`) for new ledgers; reads CRLF-converted truth files in memory only when LF-normalized bytes pass 100% SHA-256 / hash-chain verification (tampered CRLF files still fail), and restores verified CRLF files to LF via `doctor --fix`.
- **Checksummed binary caches, session scaling & pure read-only containers (`internal/bio/binary_cache.go`, `internal/bio/sessions.go`, `internal/store/read.go`, `internal/store/pathnorm*.go`, `internal/harvest/`, `internal/redact/blocklist.go`)**: Upgrades `world_index.bin` (`SBWI04`) and `session_postings.bin` (`SBSP02`) with trailing SHA-256 checksums and OOM-safe posting bounds; enforces Windows-safe & case-collision-safe session IDs with automatic 2-hex overflow sub-sharding (`sessions/<YYYY-MM>/<2hex>/`); adds macOS `F_GETPATH` case/NFD-NFC path canonicalization across `route`, `harvest`, `mcp`, and `redact` blocklist containment; preserves harvest offsets across remounts via prefix `HeaderSHA`; guards `clock.json` against `+24h` future-clock poisoning; and supports pure `--read-only` containers (`local/` absent, read-only `TMPDIR`, unset `HOME`) via bounded in-memory `CopyOnRead` fallback.

## [v1.1.2] — 2026-12-06

### Antigravity (`agy`) Harvest Attribution, Full-Transcript Hydration & Workspace Link Ownership
- **Batched read-only `conversation_summaries.db` attribution with WAL dual-mode safety (`internal/safeexec/runner.go`, `internal/harvest/agy.go`)**: Adds fixed, parameter-validated `OpSQLiteAgySummaries` (hardcoded SQL, strict ID allowlist, `<= 500` IDs per batch, `-csv` output) with automatic `mode=ro` (active `-shm` WAL) / `immutable=1` (checkpointed zero-write fallback) switching, plus pure-Go `history.jsonl` and `annotations/<conv-id>.pbtxt` fallbacks when `sqlite3` is unavailable. Warm runs with zero dirty Antigravity transcripts invoke zero subprocesses.
- **Strict primary-workspace isolation (`workspace_uris[0]`) & `.sula-bio-link` ownership (`internal/harvest/agy.go`, `internal/harvest/harvest.go`)**: Decodes RFC 8089 percent-encoded UTF-8/space `file://` URIs and attributes each Antigravity conversation solely to `workspace_uris[0]` (discarding unrelated concurrent daemon workspaces in `workspace_uris[1..N-1]` to prevent cross-repository leaks). Extends workspace ownership universally across all harvest adapters to recognize controlled `0600` `.sula-bio-link` external workspaces while blocking nested foreign links.
- **Stable `SessionID`/`TurnKey`, dual-end `transcript_full.jsonl` hydration & `USER_INPUT` wrapper cleaning (`internal/harvest/agy.go`, `internal/harvest/adapters.go`, `internal/bio/sessions.go`)**: Extracts deterministic `<conv-id>` (`agy-<conv-id>`) and `step-<N>` turn keys, hydrates both `USER_INPUT` and `PLANNER_RESPONSE` steps marked `"truncated_fields": ["content"]` in a single streaming pass over sibling `transcript_full.jsonl` (with graceful compact fallback), peels trailing `<USER_SETTINGS_CHANGE>`/`<ADDITIONAL_METADATA>` blocks and outermost `<USER_REQUEST>` wrappers without damaging prose mentions, preserves top-level `model` lineage, injects conversation `title`, and tolerates harvest-channel empty-to-populated `Title` backfill on replay without `E_IDEMPOTENCY_CONFLICT`.
- **Targeted `agy` cursor re-probe & non-locking pending metadata (`internal/harvest/harvest.go`, `internal/harvest/adapters.go`)**: Adds per-file `CursorEntry.ParserVersion` (`agyParserVersion = 2`) to automatically re-evaluate stale v1 Antigravity cursors (both `matched_known: true/false` and `< 128 KiB` `offset == size` traps) without rescanning `claude`, `codex`, or `hermes` cursors; freshly created conversations not yet flushed to SQLite stay at `Offset = 0, MatchedKnown = false` so they are never locked out.

## [v1.1.1] — 2026-12-04

### MCP Workspace Roots Negotiation & Harness Setup Fixes
- **Antigravity (`agy`) global MCP mounting & migration (`internal/harness/adapter.go`, `internal/harness/mcp_config.go`, `internal/doctor/doctor.go`)**: Moves `sula-bio` MCP registration from plugin-level `~/.gemini/config/plugins/sula-bio/mcp_config.json` to global `~/.gemini/config/mcp_config.json` (preserving existing servers and top-level keys via atomic JSON read-modify-write) so Antigravity launches `sula-bio mcp` with the active workspace `cwd`. Keeps `plugin.json` (`1.1.1`) and `rules/AGENTS.md` in the plugin directory, automatically migrates or cleans legacy plugin `mcp_config.json` during `setup` / `doctor --fix`, and removes only the `sula-bio` entry on `setup --detach`.
- **Standard MCP `roots/list` & `notifications/roots/list_changed` (`internal/mcp/transport.go`, `internal/mcp/roots.go`, `internal/mcp/router.go`, `internal/route/session.go`)**: Adds deadlock-free bidirectional JSON-RPC handling in `sula-bio mcp` with workspace priority `--workspace` (locked) > MCP client `roots/list` > `os.Getwd()`, bounded timeout fallback (`2s`), RFC 8089 `file://` URI decoding (including `file://localhost/...` and percent-encoded UTF-8/space paths), multi-root ledger selection (preferring `.sula-bio` or `.sula-bio-link`), and concurrent-safe session refresh on `notifications/roots/list_changed` with strict peer isolation.
- **Codex `config.toml` MCP detection & managed mounting (`internal/harness/mcp_config.go`, `internal/harness/adapter.go`)**: Replaces substring matching with TOML table/key parsing so unrelated sections such as `[projects.".../sula-bio"]` or comments never falsely trigger `[mcp:ok]`; `setup` now writes a managed `# sula-bio:start` / `# sula-bio:end` `[mcp_servers.sula-bio]` block and `setup --detach` removes only that block while preserving existing TOML configuration and comments.
- **Universal client onboarding contract (`site/llms.txt.tmpl`, `site/SKILL.md.tmpl`, `site/index.html.tmpl`, `README.md`)**: Documents runtime workspace resolution (`--workspace` > MCP `roots/list` > `os.Getwd()`), self-onboarding instructions for any MCP client/IDE without waiting for a `setup` adapter, and positions `sula-bio setup` strictly as a convenience wrapper for Antigravity, Claude, Codex, and Hermes.

## [v1.1.0] — 2026-12-04

### Target-Verified Peer Federation (`peers` in `bio.json`)
- **Explicit bilateral & unilateral peer authorization (`internal/bio/peer.go`, `internal/bio/config.go`, `internal/route/session.go`)**: Activates the reserved `peers` array in `config@3` (`bio.json`) while remaining 100% backward compatible with existing empty `"peers": []` ledgers. Each peer declaration records `alias` (optional bare identifier excluding `@`, `here`, `host`, `all`, `*`), `entity_id`, normalized absolute `path`, `outbound_access` (`none|readonly|readwrite`), `inbound_grant` (`none|readonly|readwrite`), `updated_at`, and optional `why`/`note`.
- **Target-Verified Handshake & hard enforcement**: On session open and on every read/write bind, `route.Session` opens the peer ledger read-only (`O_NOFOLLOW` + permission checks), verifies `target.entity_id == peer.entity_id`, checks that the target grants `inbound_grant != "none"` to `caller.entity_id`, and computes `effective_access = min(outbound_access, target.inbound_grant)`. Unauthorized probes or revoked peers are hidden from `context` / `entity="*"` and immediately blocked with `E_PEER_UNAUTHORIZED`; any write targeting a read-only peer (`tell`/`record`, `correct`, `laws`, `session append`, `harvest`, `proposals`, `observe --apply`, `index rebuild`, `doctor --fix`, `rebind`) is hard-blocked at the route layer with `E_PEER_READONLY`.
- **Peer CLI (`cmd/sula-bio/v11_commands.go`)**: Adds `sula-bio peer link --from A --as aliasB --to B [--back-as aliasA] [--access readonly|readwrite] [--why "..."]` (deadlock-free lexicographical dual-ledger locking with rollback), `sula-bio peer list [--json]`, and unilateral immediate `sula-bio peer revoke --target <alias-or-entity-id>`.

### Controlled External Workspace Pointer (`.sula-bio-link`) & Doctor Checks
- **Strict `0600` workspace pointer (`internal/route/link.go`, `cmd/sula-bio/v11_commands.go`)**: Adds `sula-bio link-workspace --workspace DIR --home LEDGER [--unlink]` to bind external workspaces (e.g., separate agent directories) to private ledgers via `sula-bio/link@1` without touching global `registry.json` or host harness files. Embedded `.sula-bio/` directories retain precedence; symlinks, hardlinks, wrong owners, non-`0600` modes, and `entity_id` mismatches are rejected.
- **`doctor` verification (`internal/doctor/doctor.go`)**: Adds `peers` check (validating format, reachability, `entity_id`, and live handshake status) and `workspace_link` check (validating `0600` mode, non-symlink regular file, and `entity_id` match when run inside a linked workspace).
- **Harness `1.1.0` & Site**: Syncs `agy` `plugin.json` to `1.1.0` and updates `README.md`, `site/` (`bio.sula.page`, `llms.txt`, `SKILL.md`).

## [v1.0.0] — 2026-12-04

### Dual Temporal Law (`state × grain`) & Calibration Reviews
- **Coexisting `grain` layer on `entry@3` (`internal/bio/entry_v3.go`, `internal/bio/canon.go`, `internal/bio/views.go`, `internal/bio/world.go`)**: Adds backward-compatible `temporal_law` (`state` | `grain`), four grain kinds (`ethos`, `impression`, `reflection`, `question`), and `review_at` calibration ticks without altering `canon_version: 3` verification for existing entries. `world` folds `state` revision chains while keeping `grain` entries side by side (exempt from folding except explicit `kind: correction`); `describe` surfaces bounded `## Due reviews` (overdue and upcoming 7-day window) and `## Grain` sections cleanly.
- **Dual-frequency `associate` resonance (`internal/bio/associate.go`, `internal/bio/splat.go`)**: Automatically filters `grain` out of technical troubleshooting cues (paths, error codes, symbols) so standing laws and operational facts stay razor-sharp while ethos/impressions remain silent; surfaces `ethos` and related grain cleanly on philosophy/concept queries or explicit `--layer grain`.

### Model & Role Lineage, Scope Anti-Pollution & Hermes Harvest
- **End-to-end lineage metadata (`internal/bio/entries.go`, `internal/bio/sessions.go`, `internal/bio/trace.go`)**: Adds optional `actor_role` (`owner`/`coordinator`/`executor`/`reviewer`/`observer`/`guard`/`imported`), `model`, `harness`, `machine`, `voice`, `relayed_by`, and anti-pollution `scope` (`self`, `ops`, `project:<slug>`) across entries and session turns, with `--layer`, `--scope`, `--model`, and `--role` filtering in `world`, `associate`, `recall`, `session search`, and MCP tools plus compact lineage badges in `world`, `recall`, `session show/search`, and `trace`.
- **Native Hermes adapter & multi-client lineage extraction (`internal/harvest/adapters.go`, `internal/harvest/harvest.go`)**: Adds incremental `hermes` harvesting alongside `claude`, `codex`, and `agy`, extracting exact `model`, `actor_role`, `harness`, and `machine` metadata automatically during passive harvest.

### Minimalist Porcelain CLI & Vault Import
- **Deterministic Markdown vault import**: Strictly read-only, idempotent migration support converting structured personal notes and transcripts into Sula Bio ledgers with scope classification (`self` vs. `project:*` vs. `ops`) and verifiable SHA-256 integrity.
- **Porcelain CLI consolidation (`cmd/sula-bio/main.go`)**: Consolidates top-level `sula-bio --help` to 11 daily core commands (`init`, `setup`, `describe`, `world`, `associate`, `recall`, `trace`, `tell`, `laws`, `doctor`, `upgrade`) while moving full plumbing and migration commands under `sula-bio help --all` with 100% backward compatibility.
- **First live `v1.0.0` user (`sula-bio` self-inscription), Harness `1.0.0` & Site**: Inscribed two `ethos` imprints and the `v0.1.0`–`v1.0.0` multi-model lineage plaque into `.sula-bio/`, upgraded `agy` `plugin.json` to `1.0.0`, and updated `site/` (`bio.sula.page`) and [docs/evolution-story.md](docs/evolution-story.md) through all 8 generations.

### Verification
- Verified via real read-only Markdown vault preflight (`5,639` sessions, `57,328` turns, `1,356` entries, `0` skipped, `doctor` `0`, `100%` idempotent rerun, source SHA-256 unchanged), `sula-bio` dual-frequency resonance self-test, full `-race` & `-tags=faultinject` test suites, four-platform `make vet` & `make release`, `make site`, and native Linux `x86_64` (`ext4`) real-host verification.

## [v0.7.0] — 2026-12-04

### String-Interned Scale Graph (`world-index@3`) & Binary Sidecars
- **Compact integer-interned graph (`sula-bio/world-index@3`, `internal/bio/index.go`)**: Eliminates the $O(k^2)$ materialized `cooccurrence` matrix, interns all node and anchor strings into flat dictionaries with compact `[][]int32` adjacency lists, prunes degree-1 session-only `term:` noise, strips `[REDACTED:...]` placeholders and hex/UUID machine IDs before anchor extraction, and raises `maxWorldIndexBytes` safely to `128 MiB`. Shrinks a 57,284-turn real-world corpus index from `49.64 MiB` (`v0.6.0`, silently rejected by the old `16 MiB` cap) down to `13.59 MiB` (`-72.6%`) with `present: true, stale: false`.
- **Incremental session catalog & zero-JSON binary lookup (`sula-bio/session-catalog@1`, `internal/bio/session_index.go`, `internal/bio/binary_cache.go`)**: Incrementally tracks `sessions/<YYYY-MM>/*.jsonl` by `(rel_path, size, mtime_nano)` in `local/session_catalog.json` + lightweight `local/session_meta.json`, alongside pure-Go (`encoding/binary` delta-varint) sidecars `local/session_postings.bin` (direct $O(\log V)$ raw-byte binary search over sorted token offsets) and `local/world_index.bin`. Delivers **11x–80x** real-world speedups on 57,284 turns (`describe` `340.8 ms`, `world` `568.9 ms`, `recall` `250.4 ms`, `session search` `144.5–213.6 ms`, `associate` `386.3 ms`, unlinked `trace` `747.9–1,092.9 ms`, incremental `+1 entry` rebuild `1.04 s`).
- **Pre-redaction Top-K session search (`internal/bio/search.go`)**: Ranks candidate turns before applying `r3` redaction and `±context` window assembly so multi-word queries and `trace` candidate completion only redact winning `<= limit` hits.
- **Zero-compromise integrity & readonly invariants**: `sula-bio doctor` continues full uncached line-by-line SHA-256 chain verification over raw `sessions/*.jsonl`; `readonly` and `guard` MCP profiles remain byte-for-byte zero-write.

### Global Multilingual Script Analyzer (`sula-bio/lang@1`)
- **Pure-Go Unicode script-aware tokenizer (`internal/bio/textlang.go`)**: Preserves combining marks (`Mn`/`Mc`/`Me`) across diacritic Latin (French/German/Vietnamese), Cyrillic, Arabic, Hebrew, and Devanagari; generates overlapping cluster n-grams for unspaced continuous scripts (Han, Hiragana, Katakana, Thai, Lao, Khmer, Myanmar) and agglutinative particle stems + bigrams for Korean Hangul; exposes an extensible `LanguageAnalyzer` interface.
- **Multilingual concept anchors (`term:`)**: Extracts high-signal quoted spans and structural title/body concepts symmetrically at index and query time, enabling non-ASCII multi-hop splatting association while preserving `quiet: true` for unrelated queries.

### Precision Anti-Crowding, Hub Hygiene & Import Cleanup
- **Anti-crowding curated seat protection (`internal/bio/associate.go`)**: Reserves `>= 60%–65%` of the default `1,536 B` `associate` budget (top 2–3 seats) for qualified standing laws and active entries (including `hop >= 2` pulled decisions) so large raw session archives never crowd distilled knowledge out of context.
- **Unified case-variant hub attenuation & short-acronym noise guard (`internal/bio/associate.go`, `internal/bio/splat.go`)**: Combines effective degree across capitalization and `symbol:`/`term:` variants (`lexCombinedDeg`) so corpus-wide hubs remain `quiet: true`, applies a strictly decreasing `term:` IDF curve, and damps isolated ungrounded 3-letter uppercase acronyms in multi-term queries.
- **Clean frontmatter stripping on external Markdown imports**: Strips YAML `---` frontmatter blocks cleanly when importing external Markdown fragments, eliminating stray `---` lines in `world` summaries while preserving extra metadata as compact annotations.
- **Harness `0.7.0` sync**: Updated `agy` `plugin.json` manifest version to `0.7.0` and updated the `bio.sula.page` Version Chronicle.

### Verification
- Verified on a real 57,284-turn (5,631-session, 1,285-entry) read-only shadow corpus (`-72.6%` index size, `11x–80x` latency speedups, anti-crowding `hop=2` retention, CJK concept recall, black-hole hub & 3-letter acronym silence gates), 8-script global multilingual suite (`internal/bio/textlang_test.go`), 50k-turn scale suite (`internal/bio/scale_v07_test.go`), full `-race` & `-tags=faultinject` test suites, four-platform `make vet` & `make release`, and native Linux `x86_64` (`ext4`) real-host verification.

## [v0.6.0] — 2026-12-04

### Anisotropic Multi-Hop Splatting Field (`world-index@2`)
- **Damped 3-hop anisotropic graph diffusion (`internal/bio/splat.go`)**: Upgrades `sula-bio associate` and MCP `bio_associate` from single-hop cue matching to a 3-hop damped diffusion engine (`splatMaxHops=3`, `splatDamping=0.62`) over derived index `sula-bio/world-index@2`, applying kind-specific propagation kernels across laws, entries, sessions, and causal/anchor edges while prohibiting `observation` snapshots from relaying cross-hop noise (`canRelay=false`).
- **Anti-black-hole hub attenuation & coherent wavefront superposition**: Applies inverse-degree hub attenuation (`1 / (log2(2+d) * sqrt(1 + 0.5*d))`) to prevent high-degree generic topics or filenames from dominating ranking, boosts converging independent channels (`+0.20` per extra channel, capped at `1.60x`), outputs structured `hop`, `channels`, and `via_paths` reasoning traces, and strictly preserves the low-signal `quiet: true` gate.
- **Seamless index upgrade**: Legacy `sula-bio/world-index@1` caches are detected and deterministically rebuilt to `sula-bio/world-index@2` automatically without user intervention.

### Cryptographically Verified Atomic Self-Upgrade (`upgrade`)
- **Pure-Go Ed25519 + SHA-256 self-upgrade (`sula-bio upgrade`)**: Adds `internal/upgrade/` supporting `--check` read-only update checks, remote HTTPS enforcement (`E_INSECURE_UPGRADE_URL`, loopback HTTP allowed for local mirror tests), optional `--pubkey` Ed25519 manifest signature enforcement (`E_BAD_SIGNATURE`), streaming SHA-256 verification, pre-swap `OpVerifyBinary` (`version` probe via `internal/safeexec`), same-directory atomic rename swap, and idempotent `up_to_date` short-circuiting.
- **Release tooling (`release-keygen` / `release-manifest`)**: Generates `0600` Ed25519 release signing seeds and emits signed `sula-bio/release@1` manifests across all four release platforms (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`).

### Zero-State Static Distribution Hub (`bio.sula.page`)
- **Pure-Go static site generator (`site/` + `make site`)**: Generates the self-contained `dist/site/` tree with zero external CDN fonts or scripts: dark/light responsive `index.html` (dual agent/operator slabs, four-quadrant architecture, container-query release checksum table, 6-generation version chronicle), compact `< 3 KiB` `llms.txt`, `SKILL.md`, SHA-256-verifying POSIX `install.sh`, and signed/unsigned `releases/latest.json` + versioned artifacts.
- **Static brand & anti-hype gate (`site/site_test.go`)**: Enforces zero external CDN assets, full SHA-256 table coverage, compact `llms.txt`, and strict Tynvik brand hygiene across all generated site files.

### Dogfooding Fixes, Full Version Chronicle & Harness Upgrade
- **Worktree-safe `archaeology` replay (`internal/bio/entries.go`)**: Resolves false `E_IDEMPOTENCY_CONFLICT` when re-running `archaeology --apply` in fresh Git worktrees or clones where `file-mtime` shifted on identical manifest content hashes, while continuing to reject any content/hash mutation (covered by `TestRecordTraceReplayAcrossFileMtimeDrift`).
- **Complete Git chronicle (`v0.1.0` — `v0.6.0`)**: Backfilled annotated local Git tags `v0.1.0` (`60cd765`) and `v0.2.0` (`4287aae`) without rewriting history, ingested all six generations into `.sula-bio/` via self-archaeology, and published [docs/evolution-story.md](docs/evolution-story.md).
- **Harness `0.6.0` sync**: Updated `agy` `plugin.json` manifest version to `0.6.0` for smooth `sula-bio setup` upgrades.

### Verification
- Verified across desktop (`1440×900`) and mobile (`390×844`) visual rendering audit (`0` overflow, `0` console errors), local HTTP mirror `install.sh` + Ed25519-signed `0.5.9 -> 0.6.0` live self-upgrade + `up_to_date` idempotency, real-binary MCP `full` (20 tools, `world-index@1 -> @2` auto-rebuild, multi-hop `via_paths` & `quiet: true`) / `readonly` (13 tools, byte-for-byte zero writes) / `guard` (5 tools, 4 KiB cap), full `-race` & `-tags=faultinject` test suites, four-platform `make vet` & `make release`, and native Linux `x86_64` (`ext4`) real-host testing.

## [v0.5.0] — 2026-12-03

### Passive Zero-Burden Session Harvester (`harvest`)
- **Workspace-isolated passive harvesting (`sula-bio harvest`)**: Incrementally reads local client session logs (`claude`, `codex`, `agy`) and pipes them into `<ledger>/sessions/` with `r3+bl` pre-write redaction, `O_NOFOLLOW|O_NONBLOCK` regular-file guards, partial-line safety (never consumes unterminated trailing lines), deterministic idempotency keys (`harvest:<adapter>:<sid>:<turn_key>`), and `(dev, ino)` cursor tracking in `local/harvest_cursors.json`.
- **Strict cross-workspace privacy redline**: Enforces canonical `OwnsWorkspace` ownership checking (including closer nested `.sula-bio/` child-entity isolation); files without explicit `cwd`/`workspace` attribution (such as unattributed `agy` brain transcripts) are never admitted.
- **Fast cold/warm scanning & real-client fidelity**: Bounded 128 KiB header ownership probing rejects large foreign files without reading full transcripts; Codex injected `# AGENTS.md instructions for ...` / `<environment_context>` user boilerplate blocks are stripped cleanly; `agy` brain discovery directly probes `<conv>/.system_generated/logs/transcript.jsonl` (skipping `transcript_full.jsonl`, `chunks/`, `steps/`, `scratch/`); skipped/negative cursors persist even across `partial:timeout` budget slices.
- **Automatic MCP harvesting & optional Claude Stop hook**: MCP `full` profile silently triggers cooldown- and 120 ms-budgeted `MaybeHarvest` for online writable project ledgers (`@host` defaults to `auto_harvest: false`; `readonly` never harvests); `harvest --stdin --format claude-hook|jsonl` supports targeted sub-50 ms hook ingestion.

### World State Folding & Derived Index (`world` / `index rebuild`)
- **Current-world synthesis (`sula-bio world` / `bio_world`)**: Folds `supersedes` correction chains into currently active claims with revision counts, groups claims by topic (prioritizing boundaries/decisions/incidents), surfaces unresolved conflicts, active standing laws, hot anchors, and recent sessions under a byte budget.
- **Rebuildable derived index (`sula-bio/world-index@1`)**: Automatically maintains `<ledger>/local/world_index.json` (and rebuilds deterministically on schema mismatch or via `sula-bio index rebuild`) from plain-text truth (`entries/`, `laws.history.jsonl`) and `sessions/`, keeping `git status` 100% clean.

### Anchor-Triggered Precision Association (`associate` / `bio_associate`)
- **High-signal cue matching with quiet gate**: Accepts file paths, error codes (e.g. `E_FS_UNSAFE`), symbols, or topics (`--cue` / positional args) and combines exact anchor hits with lexical/rerank scoring across standing laws, active folded claims, and harvested `session:<id>#turn:<n>` turns.
- **Strict signal-to-noise suppression**: Returns `quiet: true` with an empty item list whenever candidates fall below `MinAssociationScore` (6.0), preventing low-signal prompt noise.

### MCP v0.5 Three-Profile Contract & Zero-Burden `setup`
- **`full`**: Expanded to **20** `bio_*` tools (adding `bio_world` and `bio_associate`) and exposes `bio://entity/<handle>/world` in `resources/list` and `resources/templates/list`.
- **`readonly`**: Expanded to **13** strictly read-only `bio_*` tools (adding `bio_world` and `bio_associate`), verified byte-for-byte zero disk writes (no auto-harvest, no index writes).
- **`guard`**: Unchanged at **5** `guard_*` tools and **4 KiB** frame cap; all new tools and `/world` resources remain rejected with `E_GUARD_FORBIDDEN`.
- **Zero-burden `setup` upgrade (`0.5.0`)**: Upgrades v0.4 managed fences smoothly to remove manual `bio_session_append` instructions, adds `bio_world` / `bio_associate` guidance, writes optional `0700` helper `~/.cache/sula-bio/hooks/claude-stop.sh` without touching `~/.claude/settings.json`, and removes the helper cleanly on `setup --detach`.

### Verification
- Verified across real-client log format audit & cold/warm benchmarking (`1,288` local files: `233.5 ms` cold / `40.0 ms` warm, 0 cross-project leakage), full `-race` & `-tags=faultinject` test suites, four-platform `make vet` & `make release`, real-binary MCP 3-profile E2E, `HOME=<mktemp>` `setup` sandbox, live `sula-bio` self-dogfooding, and native Linux `x86_64` (`ext4`) real-host verification.

## [v0.4.0] — 2026-12-03

### Sessions Log Cabin (`sessions/`)
- **Local-isolated hash-chained session logs**: Appends conversation turns to `<ledger>/sessions/<YYYY-MM>/<session_id>.jsonl` (`session append` / `bio_session_append`) with pre-write `r3+bl` redaction, SHA-256 chain integrity (`prev_hash` / `turn_hash`), deterministic idempotency replay (`replayed: true`), and conflict rejection (`E_IDEMPOTENCY_CONFLICT`).
- **Strict isolation & Git safety**: `sessions/` is enforced at `0700`/`0600` (personal/project) or `2770`/`0660` (`--system --group`) and is excluded by default in `.sula-bio/.gitignore` (smoothly repaired via `doctor --fix` for upgraded v0.3 ledgers).
- **Doctor integrity & torn-tail quarantine**: `status` and `doctor` verify session permissions, hash chains, and `.gitignore` coverage; `doctor --fix` quarantines corrupted trailing lines into `locks/*.corrupt-*` without altering valid turns.

### Bilingual Precision Search & Active Session Awareness
- **CJK + English precision ranking (`session search` / `bio_session_search`)**: Zero-dependency BM25 + exact-phrase + CJK bigram/sub-phrase scoring with bounded surrounding turn context windows (`--context N`), role/topic/time filters, and cross-entity `--entity '*'` fan-out.
- **Active awareness in `describe` & `recall`**: `describe` automatically renders a compact `## Sessions` summary (plus `sessions_summary` in JSON) whenever sessions exist; default `recall` returns lightweight `session_hits_count` / `session_hints` without bloating context, and `recall --include-sessions` returns dual-zone entry + session hits directly.

### Bidirectional Provenance Trace (`trace` / `bio_trace`)
- **Entry → Session / Laws / Supersedes**: `sula-bio trace <entry-id>` follows `evidence_refs` (`session:<id>#turn:<seq>[-<end>]`), supersedes chains, annotations, conflicts, and related standing laws, pulling verbatim redacted context windows; for older entries without explicit `session:` evidence, automatically surfaces clearly labeled `suggested_sessions` (unconfirmed candidates, never formal evidence).
- **Session → Derived Entries / Laws**: `sula-bio trace session:<id>#turn:<seq>` returns the turn with surrounding context plus every derived entry and related standing law grounded in that session turn.

### Historical Transcript Migration & One-Command Setup
- **Lossless historical transcript import**: Reads historical Markdown transcript files read-only, unquotes YAML scalar titles/summaries, applies `r3+bl` redaction, and imports them idempotently with deterministic reverse-DNS source keys.
- **Auto-detect harness setup (`sula-bio setup`)**: Detects installed local agent clients (`agy`, `claude`, `codex`, `hermes`) without creating directories for absent clients, idempotently installs or upgrades managed v2 rules fences (with v0.4 session/trace guidance) and `agy` plugin `v0.4.0`, and supports `--dry-run`, `--only`, `--detach`, and `--init-host`.

### MCP v0.4 Three-Profile Contract
- **`full`**: Expanded to **18** `bio_*` tools (adding `bio_session_show`, `bio_session_search`, `bio_session_append`, `bio_trace`) and exposes `bio://entity/<handle>/sessions` in both `resources/list` and `resources/templates/list`.
- **`readonly`**: Expanded to **11** strictly read-only `bio_*` tools (adding `bio_session_show`, `bio_session_search`, `bio_trace`, never `bio_session_append`), verified byte-for-byte zero disk writes across the entire ledger including `sessions/`.
- **`guard`**: Unchanged at **5** `guard_*` tools and **4 KiB** frame cap; all session/trace tools and resources are rejected with `E_GUARD_FORBIDDEN`.

### Verification
- Verified across full `-race` test suite, `-tags=faultinject` crash-recovery tests, four-platform `make vet` & `make release`, real-binary MCP 3-profile E2E, `HOME=<mktemp>` `setup` sandbox, live dogfooding of `sula-bio`'s own 5 historical transcripts, and native Linux `x86_64` (`ext4`) real-host testing.

## [v0.3.0] — 2026-12-03

### Architecture & Storage Core
- **Subject vs. Ledger separation (`config@3`)**: Independent entities (`machine`, `server`, `project`, `directory`, `volume`, `device`, `object`) attach either in-place on Tier A local filesystems (APFS / Linux `ext4`, e.g., project `.sula-bio/` or `~/.sula-bio`) or via Tier A `local_proxy` ledgers for strictly read-only Tier B subjects (FAT32, exFAT, SMB, NFS, FUSE, `tmpfs`, read-only volumes, physical hardware).
- **256-sharded immutable truth layer (`entry@3`)**: Plain-text entries stored under `entries/<00..ff>/` with deterministic keyed IDs (`k-<64hex>`) for constant-time idempotency replay and random IDs (`r-<32hex>`), dual timelines (`event_time` / `recorded_at`), explicit provenance (`observed`, `signal`, `told:human`, `told:agent`, `inferred`, `imported`), and immutable correction chains (`correct` / `supersedes`).
- **Atomic single-host persistence**: Pure Go (`CGO_ENABLED=0`) zero-dependency single static binary with permanent `locks/write.lock` (`flock`), crash-safe atomic publication, directory `fsync` (`F_FULLFSYNC` on Darwin / `fsync` on Linux), and rebuildable local projections (`local/`, `locks/`, `views/`).
- **Standing laws hash chain (`laws.history.jsonl` + `laws.md`)**: Strict `expect_head` compare-and-set (`laws add|edit|remove|verify`), idempotent `op_id` replay, deterministic Markdown rendering (`core` always first), torn-tail quarantine (`locks/*.corrupt-*`), and manual-edit drift protection.
- **Permission models**: Personal mode (`0700`/`0600`), embedded Git project mode (truth layer allows `<=0755`/`<=0644` while `locks/` and `local/` stay `0700`/`0600`), and server shared-group mode (`--system --group`, `2775` `S_ISGID` + `0660`).

### Routing, Observation & Migration
- **Multi-entity routing & safety**: Explicit `--entity <handle>` (`@here`, `@host`, alias, `@id:<hex>`) required for writes whenever multiple entities are in context (`E_ENTITY_REQUIRED`, exit `2`); `@here` never hides `@host`; relative `attached_to.path: ".."` for in-place project ledgers; `rebind` audit logging and `init --fork-from`.
- **Bounded observers & archaeology**: `host@1`, `tree@1`, `git@1`, and `volume@1` adapters with symlink/FIFO guards, safe Git worktree inspection, partial-group preservation, and bounded history cursors; in-place project ledgers default to `policy.read_refresh: false` so read commands never dirty a clean Git working tree.
- **Read-only legacy import & frozen v0.2 migration**: Supports idempotent out-of-place migration while keeping legacy source directories frozen and unmodified.
- **Redaction (`r3`)**: Pre-write rule redaction plus out-of-ledger `0600` salted-hash blocklist (`redact check`, `redact blocklist`).

### MCP Server, Guard Quarantine & Harnesses
- **Three-profile stdio JSON-RPC 2.0 MCP server (`sula-bio mcp`)**:
  - `full`: 14 `bio_*` tools + `bio://entity/<handle>/*` resources (4 MiB frame cap).
  - `readonly`: 8 strictly read-only `bio_*` tools (trimmed read-only `bio_proposals` schema) + resources, guaranteed byte-for-byte zero disk writes.
  - `guard`: 5 `guard_*` tools (`guard_brief`, `guard_recall`, `guard_next`, `guard_answer`, `guard_tell`), 4 KiB frame cap, 200 B answer cap, resources disabled, writes confined to `proposals/items/` with persistent `30/h` and `200` pending quotas.
- **Proposal adjudication (`proposals list|show|accept|reject`)**: Unreviewed `guard` proposals never pollute default `recall`, `describe`, or `laws`; `extract`/`law-hint` answers copy verbatim source spans server-side.
- **Multi-Harness v2 fences (`attach|detach <agy|claude|codex|hermes>`)**: Non-destructive, idempotent `<!-- sula-bio:start v2 -->` fenced rules (with `agy` `plugin.json` v0.3.0) and clean zero-residue detach.

### Verification & Known Environment Boundaries
- **Verified**: Full Go unit/race suite (`go test -count=1 -race ./...`), fault-injection `SIGKILL`/crash-recovery tests (`-tags=faultinject`), cross-platform `go vet` & four-platform static release builds (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`), real-binary MCP (`readonly`/`full`/`guard`) & Harness v2 E2E, and native Linux `x86_64` (`ext4`, `host@1`, `2775` `S_ISGID`, `tmpfs` Tier B rejection) real-host verification.
- **Known environment boundaries** (honestly documented, never skipped silently):
  - `ENV-LINUX-FS` (partially closed): Native Linux `ext4` `ProbeCaps`, `host@1`, `2775` `S_ISGID` supplementary-group writes, and `tmpfs` Tier B rejection are verified on real Linux `x86_64`; root-privileged Linux loop mounts (`vfat`/`exfat`), bind-mount traversal, and two-OS-account concurrent group writes remain root-level CI tasks.
  - `ENV-POWERLOSS`: Physical power-cut / block-device cache-drop testing is outside software `SIGKILL` barrier verification.
  - `ENV-SMB-DUAL`: Dual-client live SMB2/NFS concurrent write interleaving is unverified; network and FUSE filesystems remain hard-locked to Tier B read-only (`E_FS_UNSAFE`).
