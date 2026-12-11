# GitHub Copilot Instructions

**[AGENTS.md](AGENTS.md) is the authoritative protocol for this repository** — read it first and follow it.

This repository uses its own **`.sula-bio/`** ledger (Sula Bio Standard 1.0) as primary project memory. At session start, run:

```bash
sula-bio --entity @here describe
sula-bio --entity @here laws show
sula-bio --entity @here status
```

Go packages must remain pure Go standard library (`CGO_ENABLED=0`) with process execution confined to `internal/safeexec` (enforced by `cmd/sula-bio/arch_test.go`).
