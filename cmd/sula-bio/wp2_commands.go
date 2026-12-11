package main

import (
	"fmt"
	"strings"

	"github.com/tynvik/sula-bio/internal/store"
)

func (c *cli) cmdRecover(args []string) (any, error) {
	fs := c.flags("recover")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	h, _, err := c.bindWrite()
	if err != nil {
		return nil, err
	}
	defer h.Close()
	res, err := store.RecoverUnpublished(c.ctx, h)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	if res.Count == 0 {
		b.WriteString("recover: 0 unpublished journal records to restore\n")
	} else {
		fmt.Fprintf(&b, "recover: restored %d unpublished journal record(s)\n", res.Count)
		for _, p := range res.Restored {
			fmt.Fprintf(&b, "  + %s\n", p)
		}
	}
	return humanText{b.String(), res}, nil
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
