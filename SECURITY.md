# Security Policy — Sula Bio Standard 1.0

This document describes the threat model, cryptographic guarantees, isolation boundaries, known residual risks, and vulnerability reporting process for **Sula Bio** (`sula-bio/standard@1`).

---

## 1. Two-Plane Storage Separation & Sandbox Isolation

Sula Bio strictly separates portable shared state from machine-local state (`SPEC-1.0 §3`):

- **Shared Plane (`.sula-bio/`)**: Plain-text, content-addressed ledger artifacts (`FORMAT`, `bio.json`, `entries/`, `laws/events/`, `erasures/`, `controllers/events/`, `signals/`). Never contains absolute host paths, OS usernames, private keys, or session transcripts.
- **Private Plane (`PrivateRoot(eid)`)**: Host-local operational state (`sessions/`, `local/`, `locks/`, `cursors/`, `journal/`, `peers.json`, `trust.json`). Resolved deterministically by pure filesystem logic without spawning subprocesses:
  1. **Mode iii (Explicit Placement Override)**: `$SULA_BIO_CONFIG/placement.json` pins an entity's `PrivateRoot` to an explicit host-private directory, isolating sandboxes, read-only mounts, or restricted containers from the working tree.
  2. **Mode i (Git Repository)**: `<git-common-dir>/sula-bio/e/<eid2>/` — shared safely across `git worktree` siblings and immune to `git clean -fdx` or worktree deletion.
  3. **Mode ii (Non-Git Directory)**: `.sula-bio/private/` (excluded by `.sula-bio/.gitignore`).

All file accesses within a ledger are confined via Go `os.Root` traversal checks (`E_FS_UNSAFE`), rejecting symlinks, hardlinks (`nlink > 1`), NUL/control bytes, Windows drive prefixes inside relative paths, and `..` path traversal.

---

## 2. Cryptographic Erasure (`purge`), Salted Commitments & Residual Risks

Knowledge records (`entry@4`) and session turns (`session-turn@2`) bind plaintext payloads using a per-record 128-bit OS CSPRNG `salt` (`SPEC-1.0 §5.2`, `§5.6`, `§7.1`):

- `c = "sha256:" || hex(SHA-256(F("sula-bio/entry-content@4", salt16, JCS(C))))`
- `op_digest` commits to `c` (never raw plaintext).
- `seal` commits to the full envelope including `c` and `op_digest`.

Running `sula-bio purge`:
1. Strips `content_meta` and `salt` in place, replaces the Markdown body with `[ERASED]\n`, and writes an immutable `erasure@1` tombstone under `erasures/<2hex>/<hash>.json`.
2. Cascades cleanup across `PrivateRoot/local/` caches, matching spool records, cursor `HeaderSHA` fingerprints, and `PrivateRoot/journal/` payloads.
3. Enforces **Zero-Oracle Idempotency**: any subsequent replay or write targeting a purged `hk` returns constant `E_ERASED` without leaking whether the submitted payload matched the erased content.

### Honest Residual-Risk Disclosures

1. **Caller `idempotency_key` (`K`) Entropy**: The logical key hash `hk = hex(SHA-256(F("sula-bio/entry-key@4", eid2, ns, K)))` remains in the filename and `id` field after erasure to preserve DAG parent integrity and idempotency. If a caller embeds secret data directly inside `K` itself (or uses a guessable secret as `K`), an attacker with read access to the ledger could test guesses against `hk`. **Callers MUST NOT place secrets inside `idempotency_key` (`K`).**
2. **Git Commit History (`W_PURGE_IN_GIT_HISTORY`)**: `sula-bio purge` erases the working-tree record and emits diagnostic warning `W_PURGE_IN_GIT_HISTORY` if the file remains reachable in Git history. By design, `sula-bio` **never automatically rewrites Git history** (`git filter-repo` / force-push is an explicit operator responsibility).
3. **Filesystem Wear-Leveling & Snapshots**: Atomic file replacement cannot guarantee physical erasure on copy-on-write filesystems (APFS/ZFS/Btrfs), SSD wear-leveling blocks, or OS backups.

---

## 3. Unified OpenSSH `SSHSIG`, Key Pre-Rotation & Clockless Revocation

Sula Bio does not invent a custom signature format (`SPEC-1.0 §8`):

- **Unified `SSHSIG`**: All cryptographic signatures across the 7 normative namespaces (`sula-bio-entry@4`, `sula-bio-erasure@1`, `sula-bio-law-event@4`, `sula-bio-session@2`, `sula-bio-controller@1`, `sula-bio-bundle@1`, `sula-bio-release@1`) use OpenSSH `PROTOCOL.sshsig` supporting `ssh-ed25519` and hardware-backed FIDO2 `sk-ssh-ed25519@openssh.com` keys (enforcing the U2F user-presence flag `0x01`).
- **Private Keys Never Enter `sula-bio`**: Signing delegates to system `ssh-keygen -Y sign` / `ssh-agent` strictly through `internal/safeexec/`. Verification runs in pure Go standard library code with zero external dependencies and is cross-tested against `ssh-keygen -Y verify`.
- **KERI-Style Pre-Rotation (`next_digest`)**: Controller key rotations commit ahead of time to the next key set hash (`next_digest`), preventing a compromised current key from hijacking rotation without the pre-committed recovery key set.
- **Clockless Revocation (`honored` Set)**: Because Sula Bio never trusts local wall clocks or external TSAs for historical verification, revoking a controller key writes an explicit `controllers/honored/<fp>.txt` list of record seals that remain permanently valid (`✓`). Records signed by the revoked key outside the honored set are downgraded to unverified provenance without deleting history, and may be re-endorsed by an active controller (`endorse`).

---

## 4. Workspace Trust Gating (`PrivateRoot/trust.json`)

Repository-tracked files cannot silently expand host capabilities (`SPEC-1.0 §8.4`). Any capability-expanding configuration — external declarative capture adapters under `$SULA_BIO_CONFIG/adapters/*.json`, outbound/inbound peer grants, extra watch directories, or external observers — must be explicitly hash-approved in `PrivateRoot/trust.json`. Unapproved or modified configurations fail closed with `E_TRUST_UNAPPROVED`.

---

## 5. Prompt-Injection Defense, Provenance Ceilings & Redaction

- **Channel-Stamped Provenance**: MCP clients cannot self-assert human authority. MCP `full` writes are capped at `told:agent` (or `told:agent✓` with a valid agent `SSHSIG`); MCP `guard` writes are quarantined to `proposals/`; interactive TTY CLI allows `told:human`; controller `SSHSIG` upgrades to `told:human✓`.
- **Spotlighting Envelopes**: Untrusted or low-trust historical text returned over MCP (`told:agent`, `inferred:*`, `signal:*`, `sessions/`, `proposals/`, peer content) is enclosed in per-response CSPRNG-nonce delimiters (`<<<SULA-BIO-DATA nonce=<16hex> ...>>>`).
- **Invisible Unicode Escaping**: Bidirectional overrides (Trojan Source), Unicode Tags (`U+E0000..E007F`), zero-width characters, and variation selectors are normalized to visible `[U+XXXX]` tokens before cryptographic commitment; unescaped occurrences in shared files trigger `W_INVISIBLE_UNICODE`.
- **Write-Time Redaction**: Known secret patterns (cloud tokens, SSH/PGP private keys, API keys, Slack/Discord/Twilio/SendGrid/Stripe/GCP/Azure credentials), high-entropy token filtering (whitelisting 64-hex digests), and user blocklists redact secrets before ledger persistence.

---

## 6. Cloud-Sync & Multi-Writer Boundaries

Sula Bio is a **local-first, single-writer-per-lease** ledger protected by Hybrid Lock v2 (`lock-lease@1`) and `CheckFence()` pre-publish fencing. Sula Bio intentionally does **not** implement a cross-host bidirectional file sync daemon; cross-machine exchange uses signed unidirectional `sula-bio/bundle@1` archives or Git merges over content-addressed files.

If a third-party cloud sync tool (Dropbox, iCloud Drive, OneDrive, Syncthing) creates conflict-copy filenames inside `.sula-bio/`, `sula-bio doctor` flags `W_CONFLICT_COPY_DETECTED`.

---

## 7. Release Supply Chain (`sula-bio/release@1`)

- Official binaries embed the release root SSH Ed25519 public key and `next_digest` pre-rotation commitment and fail closed (`E_BAD_SIGNATURE`) on missing or invalid signatures unless `--insecure-skip-signature` is explicitly supplied.
- `sula-bio upgrade` enforces monotonic `release_seq > current_release_seq` (rollback protection), `now < expires` (freeze protection), exact SHA-256 verification, and **zero-execution** static verification via `debug/buildinfo` and `debug/elf|macho|pe` before atomic installation (using `.exe.old` rename on Windows).
- `scripts/install.sh` and `scripts/install.ps1` pin the same release root SSH public key and enforce `ssh-keygen -Y verify -n sula-bio-release@1`, expiry checks, and SHA-256 checks before atomic installation.

---

## 8. Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities (cryptographic bypasses, path traversal, MCP tenant/root isolation bugs, privilege escalation, or supply-chain defects).

Report vulnerabilities privately through GitHub Security Advisories on the repository ("Report a vulnerability") or via the maintainer security contact published in the repository metadata. Include:

1. Affected component, version (`sula-bio version --json`), and OS/architecture.
2. Minimal reproduction steps or failing test vector (never include live user secrets).
3. Impact assessment and suggested remediation if known.

We aim to acknowledge reports within 72 hours and coordinate disclosure once a verified fix and regression vector are ready.
