package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

func (c *cli) cmdRecover(args []string) (any, error) {
	fs := c.flags("recover")
	copiesOnly := fs.Bool("copies-only", false, "only add missing private copies; restore and change nothing else")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	if *copiesOnly {
		return c.protectRecords()
	}
	var b strings.Builder
	identity, err := bio.RecoverIdentity(c.recoverTarget())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, name := range identity {
		fmt.Fprintf(&b, "recover: restored %s\n", name)
	}
	h, _, err := c.bindWrite()
	if err != nil {
		return nil, err
	}
	defer h.Close()
	ctx, cancel := c.timeoutCtx()
	defer cancel()
	res, err := store.RecoverUnpublished(ctx, h)
	if err != nil {
		return nil, err
	}
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return nil, err
	}
	rep, err := c.svc.RepairDamage(ctx, h, cfg)
	if err != nil {
		return nil, err
	}
	if res.Count == 0 {
		b.WriteString("recover: 0 unpublished journal records to restore\n")
	} else {
		fmt.Fprintf(&b, "recover: restored %d unpublished journal record(s)\n", res.Count)
		for _, p := range res.Restored {
			fmt.Fprintf(&b, "  + %s\n", p)
		}
	}
	b.WriteString(bio.DescribeRepair(rep))
	out := humanText{b.String(), struct {
		store.RecoverResult
		Identity []string         `json:"identity,omitempty"`
		Repair   bio.RepairReport `json:"repair"`
	}{res, identity, rep}}
	if len(rep.Unrecoverable) > 0 {
		return exitResult{out, 5}, nil
	}
	return out, nil
}

func (c *cli) protectRecords() (any, error) {
	h, _, err := c.bindWrite()
	if err != nil {
		return nil, err
	}
	defer h.Close()
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return nil, err
	}
	ctx, cancel := c.timeoutCtx()
	defer cancel()
	n, err := c.svc.ProtectRecords(ctx, h, cfg)
	if err != nil {
		return nil, err
	}
	return humanText{fmt.Sprintf("recover: added a private copy of %d record(s)\n", n), map[string]int{"mirrored": n}}, nil
}

// recoverTarget locates the ledger without parsing it, because recover must
// work when FORMAT or bio.json is exactly what is missing.
func (c *cli) recoverTarget() store.PrivateRootOptions {
	userHome, _ := os.UserHomeDir()
	opts := store.PrivateRootOptions{
		UserHome:      userHome,
		HostConfigDir: strings.TrimSpace(os.Getenv("SULA_BIO_CONFIG")),
		HostDataDir:   strings.TrimSpace(os.Getenv("SULA_BIO_DATA")),
		LedgerDir:     c.g.home,
	}
	if opts.LedgerDir != "" || c.g.entity != "" && c.g.entity != "@here" {
		return opts
	}
	dir, err := os.Getwd()
	for err == nil {
		cand := filepath.Join(dir, ".sula-bio")
		if st, sErr := os.Lstat(cand); sErr == nil && st.IsDir() {
			opts.LedgerDir = cand
			break
		}
		if filepath.Dir(dir) == dir {
			break
		}
		dir = filepath.Dir(dir)
	}
	return opts
}

func (c *cli) cmdJournal(args []string) (any, error) {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		return humanText{
			text: "Usage: sula-bio journal <apply|status>\n",
			data: map[string]string{"usage": "sula-bio journal <apply|status>"},
		}, nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "apply":
		fs := c.flags("journal apply")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		h, _, err := c.bindWrite()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		res, err := store.ApplyPendingJournal(c.ctx, h)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		fmt.Fprintf(&b, "journal apply: materialized %d pending record(s)", res.Count)
		if len(res.AlreadyPresent) > 0 {
			fmt.Fprintf(&b, " (%d already present)", len(res.AlreadyPresent))
		}
		b.WriteString("\n")
		for _, p := range res.Applied {
			fmt.Fprintf(&b, "  + %s\n", p)
		}
		return humanText{b.String(), res}, nil
	case "status":
		fs := c.flags("journal status")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		h, _, _, err := c.bindRead()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		pending, err := store.FindPendingJournal(h.PrivateRoot(), h.EntityID())
		if err != nil {
			return nil, err
		}
		unpub, err := store.FindUnpublishedJournal(h.Root(), h.PrivateRoot(), h.EntityID(), store.ScopeForHome(h))
		if err != nil {
			return nil, err
		}
		gs := h.GitState()
		out := map[string]any{
			"private_root":      h.PrivatePath(),
			"private_mode":      h.PrivateMode(),
			"detached":          gs.Detached,
			"in_progress_op":    gs.InProgressOp,
			"pending_count":     len(pending),
			"unpublished_count": len(unpub),
		}
		var b strings.Builder
		fmt.Fprintf(&b, "journal: mode=%s pending=%d unpublished=%d", h.PrivateMode(), len(pending), len(unpub))
		if banner := gs.Banner(); banner != "" {
			fmt.Fprintf(&b, " (%s)", banner)
		}
		b.WriteString("\n")
		return humanText{b.String(), out}, nil
	default:
		return nil, usage("journal subcommand must be apply or status")
	}
}
