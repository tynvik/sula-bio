package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/capture"
)

func (c *cli) cmdPurge(args []string) (any, error) {
	fs := c.flags("purge")
	var entries repeatFlag
	var turns repeatFlag
	fs.Var(&entries, "entry", "entry@4 logical ID to cryptographically erase (k-<64hex>, repeatable)")
	fs.Var(&turns, "turn", "session-turn@2 ID to cryptographically erase (sk-<64hex>, repeatable)")
	reason := fs.String("reason", "", "reason class (secret_leak|pii_gdpr|reattribution|policy|user_request)")
	note := fs.String("note", "", "optional salted erasure note")
	by := fs.String("by", "", "actor or controller identifier")
	sig := fs.String("sig", "", "optional controller SSHSIG over tombstone seal")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	if len(entries) == 0 && len(turns) == 0 {
		return nil, usage("purge requires at least one --entry k-<64hex> or --turn sk-<64hex>")
	}
	if strings.TrimSpace(*reason) == "" {
		return nil, usage("purge requires --reason (secret_leak|pii_gdpr|reattribution|policy|user_request)")
	}
	h, bound, err := c.bindWrite()
	if err != nil {
		return nil, err
	}
	defer h.Close()
	userHome, _ := os.UserHomeDir()
	dataDir := strings.TrimSpace(os.Getenv("SULA_BIO_DATA"))
	spoolRoot := ""
	if sp, spErr := capture.ResolveSpoolPaths(dataDir, userHome); spErr == nil {
		spoolRoot = sp.Root
	}
	ctx, cancel := c.timeoutCtx()
	defer cancel()
	res, err := c.svc.Purge(ctx, h, bound.EntityID, bio.PurgeInput{
		EntryIDs:    []string(entries),
		TurnIDs:     []string(turns),
		ReasonClass: strings.TrimSpace(*reason),
		Note:        strings.TrimSpace(*note),
		By:          strings.TrimSpace(*by),
		Sig:         strings.TrimSpace(*sig),
		SpoolDir:    spoolRoot,
	})
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "purged %d entry(s), %d session turn(s)\n", len(res.PurgedEntries), len(res.PurgedTurns))
	if res.SharedTombstone != "" {
		fmt.Fprintf(&b, "shared_tombstone: %s\n", res.SharedTombstone)
	}
	if res.PrivateTombstone != "" {
		fmt.Fprintf(&b, "private_tombstone: %s\n", res.PrivateTombstone)
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", w)
	}
	return humanText{b.String(), res}, nil
}
