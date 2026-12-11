# Governance & Standard Evolution — Sula Bio Standard 1.0

This document defines the compatibility guarantees, format evolution rules, and change control process for **Sula Bio Standard 1.0** (`sula-bio/standard@1`) and its reference implementation (`sula-bio`).

---

## 1. Non-Negotiable Compatibility Contracts

### 1.1 Monotonic Format Gatekeeper (`.sula-bio/FORMAT`)

Every Standard 1.0 ledger begins with a single-line ASCII gatekeeper file `.sula-bio/FORMAT`:

```text
sula-bio/format read=<R> write=<W>
```

Normative gating rules (`SPEC-1.0 §4.1`):
- **Missing or below minimum supported version**: Implementations MUST fail closed with `E_FORMAT_TOO_OLD` and MUST NEVER mutate or auto-repair the ledger (including under `doctor --fix`).
- **`R > SupportedReadVersion`**: Implementations MUST fail closed with `E_FORMAT_TOO_NEW`.
- **`R <= SupportedReadVersion` and `W > SupportedWriteVersion`**: Implementations MUST open the ledger read-only and reject any mutation with `E_FORMAT_READONLY_DOWNGRADE`.
- Format version bumps (`read` or `write`) are strictly monotonic integers and require a published Standard specification revision.

### 1.2 Forever-Immutable Genesis (`bio.json`)

`.sula-bio/bio.json` (`sula-bio/entity@1`) is written once at entity creation and is **byte-immutable forever** (`SPEC-1.0 §4.2`):
- Its exact on-disk bytes MUST equal `RestrictedJCS(bio) + "\n"`.
- Its `entity_id` (`eid2`) is cryptographically derived from `genesis` via `FrameTuple("sula-bio/genesis@1", JCS(genesis))`.
- Mutable metadata (such as display name or tenant) is never edited in `bio.json`; it is recorded as `entity.*` `entry@4` state records.

### 1.3 Reader Tolerance Law & `crit` Extensions

Standard 1.0 separates **safe additive evolution** from **breaking semantics** (`SPEC-1.0 §4.3`):
- Unknown fields in `entity@1`, `entry@4`, `law-event@4`, `erasure@1`, and `session-turn@2` MUST be preserved verbatim across seal and digest verification.
- Unknown entry `kind` values MUST fold deterministically using their mandatory `temporal_law` (`"state"` or `"grain"`).
- Critical extensions declared in `crit: [...]` cause implementations that do not understand an extension identifier to fail closed (`E_UNSUPPORTED_CRIT` / `E_UNSUPPORTED_CRIT_WRITE`).
- New optional features SHOULD ship as `x-<reverse-dns>-*` extensions first before standardization.

---

## 2. Specification Change Process

Changes to `spec/SPEC-1.0.md` or `spec/registry/` follow a strict engineering review bar:

1. **Clarifications & Editorial Fixes**: Non-normative clarifications that do not alter wire bytes, hashes, folding outcomes, or error codes may land in patch releases (`1.0.x`).
2. **Additive Extensions**: New optional fields, registry kinds, or conformance profiles that preserve `read=1 write=1` compatibility require:
   - Updated normative text in `spec/SPEC-1.0.md`;
   - Positive and negative golden vectors in `spec/vectors/`;
   - Passing verification in **both** independent implementations: the Go reference implementation (`cmd/` + `internal/`) and the standalone Python `Reader-L1` verifier (`verifiers/python/sbverify.py`, keeping `sbverify.py <= 300` lines of pure Python stdlib).
3. **Breaking Format Changes (`read > 1` or `write > 1`)**: Require a major specification document (`SPEC-2.0.md`), explicit offline migration tooling outside the core runtime, and dual-implementation conformance vectors before adoption.

---

## 3. Release Versioning & Signing

- **Semantic Versioning**: The `sula-bio` CLI follows SemVer (`vMAJOR.MINOR.PATCH`). Standard 1.0 compatibility is anchored to `sula-bio/standard@1` (`FORMAT read=1 write=1`).
- **Monotonic Release Sequence**: Every signed `sula-bio/release@1` manifest carries a strictly increasing `release_seq` integer and a bounded UTC `expires` timestamp to prevent rollback and freeze attacks.
- **Reproducible Releases**: Official releases are built deterministically with `CGO_ENABLED=0 -trimpath -buildvcs=true`, verified byte-identical across clean builds, accompanied by `go version -m` embedded SBOMs, and signed via OpenSSH `SSHSIG` (`namespace: sula-bio-release@1`).

---

## 4. Maintainership & Decision Record

The Sula Bio specification and reference implementation are maintained by Tynvik Works. Architectural decisions, security boundaries, and trade-offs are recorded transparently in the repository specification, pull request reviews, and release verification artifacts.
