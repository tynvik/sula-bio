# Contributing to Sula Bio

Thank you for your interest in contributing to **Sula Bio** (`sula-bio/standard@1`) or building an independent conforming implementation.

---

## 1. Conformance Profiles (`SPEC-1.0 §1.3`)

Implementations and contributions align with five cumulative conformance profiles defined in [`spec/SPEC-1.0.md`](spec/SPEC-1.0.md):

| Profile | Scope |
|---|---|
| `Reader-L1` | Verify `FORMAT`, `entity@1` (`eid2`), Restricted JCS, `FrameTuple`, `entry@4`, `erasure@1`, Reader Tolerance Law (`crit`, GREASE), `law-event@4` DAG frontier/add-wins, `session-turn@2` chains, and `state`/`grain` folding. |
| `Writer-L1` | `Reader-L1` plus `PrivateRoot(eid)` resolution, Hybrid Lock v2, `journal/` WAL, atomic publish, 4-state idempotent replay, `purge` cascade, Unicode normalization, and GREASE emission. |
| `Capture-L2` | `Writer-L1` plus `turn@1`/OTLP-JSON spool ingestion, `ingest --hook`, declarative `adapters/*.json`, `attrib@1` per-turn multi-projection with tenant isolation, `reattribute`, and `capture_health`. |
| `Trust-L2` | `Writer-L1` plus unified `SSHSIG`, `controller-event@1` threshold DAG with `next_digest` pre-rotation, clockless `honored` revocation, controller-gated laws, and `PrivateRoot/trust.json`. |
| `Federation-L3` | `Writer-L1` + `Trust-L2` plus `bundle@1` signed offline archives and `mcp-profile@1` multi-root server conformance. |

---

## 2. Hard Architectural Invariants

Every pull request is gated automatically by [`cmd/sula-bio/arch_test.go`](cmd/sula-bio/arch_test.go) and CI:

1. **Zero External Go Dependencies**: `go.mod` must remain 100% pure Go standard library (`require`, `replace`, and `exclude` directives are forbidden).
2. **Zero CGO**: All production builds must compile with `CGO_ENABLED=0` across all 10 release targets (`darwin/{arm64,amd64}`, `linux/{amd64,arm64,riscv64}`, `windows/{amd64,arm64}`, `{freebsd,openbsd,netbsd}/amd64`).
3. **Single Subprocess Boundary**: `os/exec` may be imported **only** inside `internal/safeexec/`. Every external binary invocation must be explicitly allowlisted and argument-validated in `internal/safeexec/runner.go`.
4. **POSIX `/` Internal Path Law**: All canonical shared-plane relative paths, anchors, and bundle/manifest paths use `/` regardless of host OS. Platform-specific OS calls must be isolated behind build tags (`*_unix.go`, `*_windows.go`, `*_darwin.go`, `*_linux.go`, `*_bsd.go`).
5. **No Private Leaks**: Public code, specs, scripts, and docs must never contain workstation hostnames, personal home paths, hardcoded non-UTC timezone offsets, or legacy internal project identifiers.
6. **Product Naming & Tone**: Always write the product name as **Sula Bio** and the CLI as `sula-bio`. Keep documentation and CLI messages factual, concise, and free of marketing hype or biotech metaphors.

---

## 3. Running Verification Locally

Before submitting a PR, run the full local verification pipeline:

```sh
# 1. Full race-detected test suite (includes TestArchitecture and 351 golden vectors)
go test -count=1 -race ./...

# 2. Cross-OS static analysis (including -tags=faultinject)
make vet

# 3. Dual-verifier golden vector suite (Go + independent <=650-line Python Reader-L1 verifier)
make vectors

# 4. 5-parser fuzzing smoke suite
make fuzz-smoke FUZZTIME=10s

# 5. Byte-identical reproducible build & zero-dependency SBOM check
make repro-check
make sbom
```

If you modify parser logic, cryptographic equations, or serialization rules, add targeted unit tests and corresponding positive/negative vectors under `spec/vectors/`.

---

## 4. Extension Namespace Rules (`x-<reverse-dns>-*`)

Standard 1.0 supports forward-compatible extensions without breaking existing readers (`SPEC-1.0 §4.3`):

- Custom envelope or `content_meta` fields **MUST** use a reverse-DNS prefix: `x-<reverse-dns>-<field>` (e.g., `x-example-com-ticket_id`).
- Readers preserve all unknown fields verbatim when recomputing `content`, `op_digest`, and `seal`.
- Extensions that may be safely ignored by older readers MUST NOT be listed in `crit`.
- Extensions that change security or folding semantics MUST be listed in `crit`, causing non-supporting readers to fail closed with `E_UNSUPPORTED_CRIT`.
- Any custom entry `kind` MUST still carry an explicit `temporal_law` (`"state"` or `"grain"`).

---

## 5. Independent Implementations

Building a Sula Bio implementation in Rust, Python, TypeScript, Zig, or another language?

- Start with [`spec/SPEC-1.0.md`](spec/SPEC-1.0.md) (`CC-BY-4.0`) and validate against all 11 vector categories in `spec/vectors/` (351 golden vectors).
- Use [`verifiers/python/sbverify.py`](verifiers/python/sbverify.py) (<= 650 lines, Python stdlib only) as a minimal reference for `Reader-L1` semantics.
- Every conforming ledger minted by your `Writer-L1` implementation should pass both `sula-bio doctor` and `python3 verifiers/python/sbverify.py --ledger <path>`.
