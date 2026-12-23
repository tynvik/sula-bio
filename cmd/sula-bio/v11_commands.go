package main

import (
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
)

func (c *cli) cmdPeer(args []string) (any, error) {
	if len(args) == 0 {
		args = []string{"list"}
	}
	if isHelpArg(args[0]) {
		if args[0] == "help" && len(args) > 1 {
			return c.cmdPeer(append(slices.Clone(args[1:]), "--help"))
		}
		return c.printGroupHelp(`Usage: sula-bio peer <link|list|revoke|export-legacy> [flags]

Subcommands:
  link           establish target-verified peer access between two ledgers
                 (--from A --as aliasForB --to B [--back-as aliasForA] [--access readonly|readwrite]
                  [--scope full|state-only] [--allow-topic T]... [--allow-subject-prefix P]...
                  [--allow-sessions] [--allow-over-64-peers] [--why text])
  list           list outbound peer mounts and inbound grants with live verification (--json)
  revoke         unilaterally revoke peer authorization immediately
                 (--target <alias-or-entity-id> [--direction both|inbound|outbound])
  export-legacy  export the first 64 peers (v1.1.7 compatible subset) as JSON
`)
	}
	action, rest := args[0], args[1:]
	switch action {
	case "link":
		fs := c.flags("peer link")
		from := fs.String("from", "", "source ledger path (A)")
		asAlias := fs.String("as", "", "bare handle alias for B inside A")
		to := fs.String("to", "", "target ledger path (B)")
		backAs := fs.String("back-as", "", "optional bare handle alias for A inside B (enables bilateral link)")
		access := fs.String("access", bio.PeerAccessReadOnly, "readonly|readwrite")
		scopeMode := fs.String("scope", "", "optional peer read scope (full|state-only)")
		var allowTopics repeatFlag
		var allowPrefixes repeatFlag
		fs.Var(&allowTopics, "allow-topic", "optional allowed topic (repeatable)")
		fs.Var(&allowPrefixes, "allow-subject-prefix", "optional allowed subject_key prefix (repeatable)")
		allowSessions := fs.Bool("allow-sessions", false, "explicitly allow or forbid session reads (defaults false when scoped)")
		allowOver64 := fs.Bool("allow-over-64-peers", false, "explicitly allow exceeding the v1.1.7 64-peer limit (up to 128; breaks v1.1.7 rollback)")
		why := fs.String("why", "", "single-line authorization reason")
		note := fs.String("note", "", "optional single-line note")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		if strings.TrimSpace(*from) == "" || strings.TrimSpace(*asAlias) == "" || strings.TrimSpace(*to) == "" {
			return nil, usage("peer link requires --from, --as, and --to")
		}
		var allowSessionsPtr *bool
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "allow-sessions" {
				v := *allowSessions
				allowSessionsPtr = &v
			}
		})
		userHome, _ := os.UserHomeDir()
		ctx, cancel := c.timeoutCtx()
		defer cancel()
		res, err := c.svc.LinkPeers(ctx, bio.PeerLinkOptions{
			FromPath:             *from,
			AsAlias:              *asAlias,
			ToPath:               *to,
			BackAsAlias:          *backAs,
			Access:               *access,
			ScopeMode:            *scopeMode,
			AllowTopics:          []string(allowTopics),
			AllowSubjectPrefixes: []string(allowPrefixes),
			AllowSessions:        allowSessionsPtr,
			AllowOver64Peers:     *allowOver64,
			Why:                  *why,
			Note:                 *note,
			UserHome:             userHome,
		})
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		if res.Mode == "bilateral" {
			fmt.Fprintf(&b, "linked bilateral (%s): %s (%s) <-> %s (%s)\n",
				res.Access, res.From.DisplayName, res.From.AliasForPeer, res.To.DisplayName, res.To.AliasForPeer)
		} else {
			fmt.Fprintf(&b, "linked unilateral (%s): %s --(%s)--> %s\n",
				res.Access, res.From.DisplayName, res.From.AliasForPeer, res.To.DisplayName)
		}
		if res.EffectiveScope != nil && res.EffectiveScope.Restricted {
			fmt.Fprintf(&b, "  scope: %s\n", res.EffectiveScope.FormatScopeSummary())
		}
		fmt.Fprintf(&b, "  from: %s (%s) as=%s outbound=%s inbound=%s\n",
			res.From.Path, res.From.EntityID, res.From.AliasForPeer, res.From.OutboundAccess, res.From.InboundGrant)
		fmt.Fprintf(&b, "  to:   %s (%s) as=%s outbound=%s inbound=%s\n",
			res.To.Path, res.To.EntityID, res.To.AliasForPeer, res.To.OutboundAccess, res.To.InboundGrant)
		return humanText{b.String(), res}, nil

	case "list":
		fs := c.flags("peer list")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		h, bound, _, err := c.bindRead()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		cfg, err := bio.OpenConfig(h)
		if err != nil {
			return nil, err
		}
		userHome, _ := os.UserHomeDir()
		list := c.svc.ListPeers(cfg, userHome)
		var b strings.Builder
		if len(list) == 0 {
			fmt.Fprintf(&b, "no peers configured for %s (%s)\n", bound.Handle, cfg.EntityID)
		} else {
			for _, p := range list {
				alias := p.Alias
				if alias == "" {
					alias = "-"
				}
				extra := ""
				if p.EffectiveScope != nil && p.EffectiveScope.Restricted {
					extra += " scope=[" + p.EffectiveScope.FormatScopeSummary() + "]"
				}
				if p.Error != "" {
					extra += " (" + p.Error + ")"
				}
				fmt.Fprintf(&b, "%-12s %s out=%-9s in=%-9s status=%-16s %s%s\n",
					alias, p.EntityID, p.OutboundAccess, p.InboundGrant, p.Status, p.Path, extra)
			}
		}
		payload := map[string]any{
			"entity":    bound.Handle,
			"entity_id": cfg.EntityID,
			"peers":     list,
		}
		return humanText{b.String(), payload}, nil

	case "export-legacy":
		fs := c.flags("peer export-legacy")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		h, _, _, err := c.bindRead()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		cfg, err := bio.OpenConfig(h)
		if err != nil {
			return nil, err
		}
		legacy := bio.ExportLegacyPeers(cfg.Peers)
		return humanText{
			text: fmt.Sprintf("exported %d of %d peers (v1.1.7 legacy cap = %d)\n", len(legacy), len(cfg.Peers), bio.LegacyMaxPeers),
			data: map[string]any{
				"entity_id": cfg.EntityID,
				"total":     len(cfg.Peers),
				"exported":  len(legacy),
				"peers":     legacy,
			},
		}, nil

	case "revoke":
		fs := c.flags("peer revoke")
		target := fs.String("target", "", "peer alias or entity_id to revoke")
		direction := fs.String("direction", "both", "both|inbound|outbound")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		if strings.TrimSpace(*target) == "" {
			return nil, usage("peer revoke requires --target <alias-or-entity-id>")
		}
		h, b, err := c.bindWrite()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		ctx, cancel := c.timeoutCtx()
		defer cancel()
		res, err := c.svc.RevokePeer(ctx, h, b.EntityID, *target, *direction)
		if err != nil {
			return nil, err
		}
		label := res.TargetAlias
		if label == "" {
			label = res.TargetEntityID
		}
		text := fmt.Sprintf("revoked peer %s (%s) direction=%s removed=%t\n", label, res.TargetEntityID, res.Direction, res.Removed)
		return humanText{text, res}, nil
	}
	return nil, usage("peer link|list|revoke")
}

func (c *cli) cmdLinkWorkspace(args []string) (any, error) {
	fs := c.flags("link-workspace")
	workspace := fs.String("workspace", "", "external workspace directory")
	ledgerPath := fs.String("path", "", "ledger path (alternative to --home)")
	unlink := fs.Bool("unlink", false, "remove .sula-bio-link from workspace")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(*workspace) == "" {
		return nil, usage("usage: sula-bio link-workspace --workspace DIR [--home LEDGER | --unlink]")
	}
	if *unlink {
		linkPath, removed, err := route.RemoveWorkspaceLink(*workspace)
		if err != nil {
			return nil, err
		}
		payload := map[string]any{
			"workspace": *workspace,
			"link_path": linkPath,
			"removed":   removed,
		}
		if !removed {
			return humanText{fmt.Sprintf("no workspace link at %s\n", linkPath), payload}, nil
		}
		return humanText{fmt.Sprintf("unlinked %s\n", linkPath), payload}, nil
	}
	home := strings.TrimSpace(*ledgerPath)
	if home == "" {
		home = strings.TrimSpace(c.g.home)
	}
	if home == "" {
		return nil, usage("link-workspace requires --home <ledger-path> (or --unlink)")
	}
	userHome, _ := os.UserHomeDir()
	link, linkPath, err := route.WriteWorkspaceLink(*workspace, home, userHome)
	if err != nil {
		return nil, err
	}
	payload := map[string]any{
		"link_path": linkPath,
		"format":    link.Format,
		"home":      link.Home,
		"entity_id": link.EntityID,
	}
	return humanText{fmt.Sprintf("linked %s -> %s (%s, 0600)\n", linkPath, link.Home, link.EntityID), payload}, nil
}
