package main

import (
	"fmt"
	"strings"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
)

// cmdMigrate handles read-only migration advisory subcommands:
//
//	sula-bio migrate keys --suggest [--json]
//
// Strictly read-only, entity-local (never permitted for peers, @peers, or *),
// and never writes to L1 or L3 caches.
func (c *cli) cmdMigrate(args []string) (any, error) {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		return humanText{
			text: "Usage: sula-bio migrate keys --suggest [--json]\n\nRead-only migration analysis for historical key_by=\"canon\" entries under fold_rev=2.\n",
			data: map[string]any{"usage": "sula-bio migrate keys --suggest [--json]"},
		}, nil
	}
	sub := args[0]
	if sub != "keys" {
		return nil, usage("migrate: unknown subcommand %q (expected \"keys\")", sub)
	}
	fs := c.flags("migrate keys")
	suggest := fs.Bool("suggest", false, "analyze historical key_by=\"canon\" entries and suggest amend actions (read-only)")
	if err := c.parse(fs, args[1:]); err != nil {
		return nil, err
	}
	if !*suggest {
		return nil, usage("migrate keys requires --suggest (read-only advisory mode)")
	}
	sel := strings.TrimSpace(c.g.entity)
	if sel == "@peers" || sel == "*" || strings.HasPrefix(sel, "peer:") {
		return nil, fmt.Errorf("%s: migrate keys is restricted to the local entity ledger (peers are not allowed)", bio.ErrPeerReadOnly)
	}

	s, err := c.sessionDeferred(route.Full)
	if err != nil {
		return nil, err
	}
	ctx, cancel := c.timeoutCtx()
	defer cancel()
	h, bound, led, err := s.BindReadLedger(ctx, sel)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	if bound.RoleKind == "peer" || bound.PeerScope != nil || bound.CrossEntity {
		return nil, fmt.Errorf("%s: migrate keys is restricted to the local entity ledger (cross-entity/peers are not allowed)", bio.ErrPeerReadOnly)
	}
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return nil, err
	}
	hasCtrl := len(cfg.ActiveControllers()) > 0
	rep := bio.SuggestKeyMigrations(cfg.EntityID, led.Entries(), hasCtrl)
	return humanText{text: rep.Text, data: rep}, nil
}
