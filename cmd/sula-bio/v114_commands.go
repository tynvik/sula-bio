package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/capture"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

// parseInterspersed parses flags that may appear before OR after positional
// arguments (unlike Go's flag.FlagSet.Parse which stops at the first non-flag).
func (c *cli) parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	cur := args
	for len(cur) > 0 {
		if err := c.parseFlags(fs, cur, true); err != nil {
			return nil, err
		}
		rem := fs.Args()
		if len(rem) == 0 {
			break
		}
		if rem[0] == "--" {
			pos = append(pos, rem[1:]...)
			break
		}
		pos = append(pos, rem[0])
		cur = rem[1:]
	}
	return pos, nil
}

func expandUserPath(raw, userHome string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", usage("path must not be empty")
	}
	if s == "~" || strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		if userHome == "" {
			uh, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			userHome = uh
		}
		if s == "~" {
			s = userHome
		} else {
			s = filepath.Join(userHome, s[2:])
		}
	}
	abs, err := filepath.Abs(s)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

func (c *cli) resolveHostCaptureDirs(configDirFlag, dataDirFlag string) (userHome, userConfig, cfgDir, dataDir string) {
	userHome, _ = os.UserHomeDir()
	userConfig, _ = os.UserConfigDir()
	cfgDir = strings.TrimSpace(configDirFlag)
	if cfgDir == "" {
		cfgDir = strings.TrimSpace(os.Getenv("SULA_BIO_CONFIG"))
	}
	if cfgDir == "" {
		cfgDir = store.DefaultConfigDir(userHome)
	}
	dataDir = strings.TrimSpace(dataDirFlag)
	if dataDir == "" {
		dataDir = strings.TrimSpace(os.Getenv("SULA_BIO_DATA"))
	}
	if dataDir == "" {
		dataDir = store.DefaultDataDir(userHome)
	}
	return userHome, userConfig, cfgDir, dataDir
}

// resolveEntityTarget resolves <entity|@host|@here|alias|eid2|path> to (entityID, ledgerHome, displayName, isHost).
func (c *cli) resolveEntityTarget(rawTarget, userHome, userConfig, cfgDir, dataDir string) (eid, ledgerHome, name string, isHost bool, err error) {
	t := strings.TrimSpace(rawTarget)
	if t == "" {
		return "", "", "", false, usage("target entity is required")
	}
	cwd, _ := os.Getwd()

	// 1. Try session handle (@here, @host, alias, @id:<eid>, or raw 32-hex eid2).
	if s, sErr := c.session(route.Full); sErr == nil {
		sel := t
		if bio.IsEntityID(t) {
			sel = "@id:" + t
		}
		if h, bound, bErr := s.BindRead(sel); bErr == nil {
			lp := h.Path()
			h.Close()
			hostFlag := t == "@host" || bound.Handle == "@host" || slices.Contains(bound.Aliases, "@host")
			return bound.EntityID, lp, bound.Name, hostFlag, nil
		}
	}

	// 2. Try direct path to ledger or entity root.
	if lp, pErr := route.ResolvePathLedger(t, cwd, userHome); pErr == nil {
		h, oErr := store.OpenHomeWithOptions(lp, store.OpenHomeOptions{
			ForWrite:      false,
			UserHome:      userHome,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
		})
		if oErr != nil {
			return "", "", "", false, oErr
		}
		cfg, cErr := bio.OpenConfig(h)
		h.Close()
		if cErr != nil {
			return "", "", "", false, cErr
		}
		isActualHost := false
		if userHome != "" && store.SamePath(lp, filepath.Join(userHome, ".sula-bio")) {
			isActualHost = true
		}
		if envHost := strings.TrimSpace(os.Getenv("SULA_BIO_HOST_HOME")); envHost != "" && store.SamePath(lp, envHost) {
			isActualHost = true
		}
		if sysRoot := store.DefaultSystemRoot(); sysRoot != "" && store.SamePath(lp, sysRoot) {
			isActualHost = true
		}
		if !isActualHost {
			cat := capture.DiscoverEntities(capture.DiscoverOptions{
				UserHome:      userHome,
				UserConfig:    userConfig,
				HostConfigDir: cfgDir,
				HostDataDir:   dataDir,
			})
			if cat.HostEntity != nil && (cat.HostEntity.EntityID == cfg.EntityID || store.SamePath(cat.HostEntity.LedgerPath, lp)) {
				isActualHost = true
			}
		}
		return cfg.EntityID, lp, cfg.DisplayName, isActualHost, nil
	}

	// 3. Fallback: DiscoverEntities by exact eid2.
	cat := capture.DiscoverEntities(capture.DiscoverOptions{
		UserHome:      userHome,
		UserConfig:    userConfig,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if ent, ok := cat.ByID[t]; ok {
		return ent.EntityID, ent.LedgerPath, ent.DisplayName, ent.IsHost, nil
	}
	if t == "@host" && cat.HostEntity != nil {
		return cat.HostEntity.EntityID, cat.HostEntity.LedgerPath, cat.HostEntity.DisplayName, true, nil
	}
	return "", "", "", false, &bio.Error{Code: bio.ErrEntityNotFound, Message: fmt.Sprintf("entity %q not found", rawTarget)}
}

func (c *cli) cmdLink(args []string) (any, error) {
	fs := c.flags("link")
	useHost := fs.Bool("host", false, "store link in $SULA_BIO_CONFIG/links.json instead of in-tree .sula-bio-link")
	exact := fs.Bool("exact", false, "match only exact path (depth 0); implies --host")
	yes := fs.Bool("yes", false, "apply retroactive spool projection without dry-run confirmation")
	dataDirFlag := fs.String("data-dir", "", "override $SULA_BIO_DATA host spool root")
	configDirFlag := fs.String("config-dir", "", "override $SULA_BIO_CONFIG directory")
	pos, err := c.parseInterspersed(fs, args)
	if err != nil {
		return nil, err
	}
	if len(pos) != 2 {
		return nil, usage("usage: sula-bio link <path> <entity|@host|none> [--host] [--exact] [--yes]")
	}
	userHome, userConfig, cfgDir, dataDir := c.resolveHostCaptureDirs(*configDirFlag, *dataDirFlag)
	absPath, err := expandUserPath(pos[0], userHome)
	if err != nil {
		return nil, err
	}
	targetArg := strings.TrimSpace(pos[1])
	isNone := strings.EqualFold(targetArg, "none") || strings.EqualFold(targetArg, "null")

	scope := route.LinkScopeTree
	if *exact {
		scope = route.LinkScopeExact
	}

	pathExistsDir := false
	if st, sErr := os.Stat(absPath); sErr == nil && st.IsDir() {
		pathExistsDir = true
	}
	storeInHost := *useHost || *exact || isNone || !pathExistsDir

	var toPtr *string
	targetEID := ""
	ledgerHome := ""
	targetLabel := "none"
	if !isNone {
		eid, lh, name, isHost, rErr := c.resolveEntityTarget(targetArg, userHome, userConfig, cfgDir, dataDir)
		if rErr != nil {
			return nil, rErr
		}
		targetEID = eid
		ledgerHome = lh
		if isHost {
			s := "@host"
			toPtr = &s
			targetLabel = "@host (" + eid + ")"
		} else {
			s := eid
			toPtr = &s
			if name != "" {
				targetLabel = fmt.Sprintf("%s (%s)", name, eid)
			} else {
				targetLabel = eid
			}
		}
	}

	// Validate link before any preview or mutation.
	var proposed route.HostLink
	if storeInHost {
		validated, vErr := route.ValidateHostLink(absPath, scope, toPtr, ledgerHome, userHome)
		if vErr != nil {
			return nil, vErr
		}
		proposed = validated
	} else {
		// In-tree .sula-bio-link validation: also verify non-null path safety via ValidateHostLink.
		validated, vErr := route.ValidateHostLink(absPath, route.LinkScopeTree, toPtr, ledgerHome, userHome)
		if vErr != nil {
			return nil, vErr
		}
		proposed = validated
	}

	sp, err := capture.ResolveSpoolPaths(dataDir, userHome)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()

	// Retroactive safety preview: if > 0 turns would newly project and --yes is not passed, stop safely.
	if !isNone && !*yes {
		extraLedgers := []string{}
		if ledgerHome != "" {
			extraLedgers = append(extraLedgers, ledgerHome)
		}
		previewCat := capture.DiscoverEntities(capture.DiscoverOptions{
			UserHome:      userHome,
			UserConfig:    userConfig,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			ExtraLedgers:  extraLedgers,
		})
		// Inject proposed link in memory for accurate retroactive preview.
		injected := make([]route.HostLink, 0, len(previewCat.HostLinks)+1)
		for _, existing := range previewCat.HostLinks {
			if existing.Hash == proposed.Hash {
				continue
			}
			injected = append(injected, existing)
		}
		injected = append(injected, proposed)
		previewCat.HostLinks = injected

		turns, sessions, pErr := capture.PreviewLinkRetroactive(sp, previewCat, targetEID, now)
		if pErr != nil {
			return nil, pErr
		}
		if turns > 0 {
			payload := map[string]any{
				"dry_run":              true,
				"path":                 proposed.At,
				"scope":                proposed.Scope,
				"target":               targetLabel,
				"retroactive_turns":    turns,
				"retroactive_sessions": sessions,
			}
			msg := fmt.Sprintf("dry-run: %d spool turn(s) across %d session(s) would project into %s; re-run with --yes to apply\n",
				turns, sessions, targetLabel)
			return humanText{msg, payload}, nil
		}
	}

	// Write the link.
	var storedLocation string
	if storeInHost {
		if _, err := route.UpsertHostLink(cfgDir, userHome, absPath, scope, toPtr, ledgerHome); err != nil {
			return nil, err
		}
		storedLocation = route.HostLinksPath(cfgDir, userHome)
	} else {
		_, linkPath, err := route.WriteWorkspaceLink(absPath, ledgerHome, userHome)
		if err != nil {
			return nil, err
		}
		storedLocation = linkPath
	}

	// Record known git dir if applicable, bump epoch, and immediately drain matching spool records!
	if ledgerHome != "" {
		if h, oErr := store.OpenHomeWithOptions(ledgerHome, store.OpenHomeOptions{
			ForWrite:      false,
			UserHome:      userHome,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
		}); oErr == nil {
			if gs := h.GitState(); gs.IsGit && gs.GitCommonDir != "" {
				capture.RecordKnownGitDir(dataDir, userHome, gs.GitCommonDir)
			}
			h.Close()
		}
	}

	capture.BumpSpoolEpoch(sp)
	extraLedgers := []string{}
	if ledgerHome != "" {
		extraLedgers = append(extraLedgers, ledgerHome)
	}
	cat := capture.DiscoverEntities(capture.DiscoverOptions{
		UserHome:      userHome,
		UserConfig:    userConfig,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  extraLedgers,
	})
	ctx, cancel := c.timeoutCtx()
	defer cancel()
	aRep, aErr := capture.AttributeSpool(ctx, c.svc, sp, cat, now, false)
	if aErr != nil {
		return nil, aErr
	}

	payload := map[string]any{
		"at":          proposed.At,
		"hash":        proposed.Hash,
		"scope":       proposed.Scope,
		"target":      targetLabel,
		"stored_in":   storedLocation,
		"attribution": aRep,
	}
	msg := fmt.Sprintf("linked %s (%s) -> %s (stored in %s; projected=%d, replayed=%d)\n",
		proposed.At, proposed.Scope, targetLabel, storedLocation, aRep.ProjectedTurns, aRep.ReplayedTurns)
	return humanText{msg, payload}, nil
}

func (c *cli) cmdUnlink(args []string) (any, error) {
	fs := c.flags("unlink")
	useHost := fs.Bool("host", false, "remove only from $SULA_BIO_CONFIG/links.json")
	dataDirFlag := fs.String("data-dir", "", "override $SULA_BIO_DATA host spool root")
	configDirFlag := fs.String("config-dir", "", "override $SULA_BIO_CONFIG directory")
	pos, err := c.parseInterspersed(fs, args)
	if err != nil {
		return nil, err
	}
	if len(pos) != 1 {
		return nil, usage("usage: sula-bio unlink <path> [--host]")
	}
	userHome, _, cfgDir, dataDir := c.resolveHostCaptureDirs(*configDirFlag, *dataDirFlag)
	absPath, err := expandUserPath(pos[0], userHome)
	if err != nil {
		return nil, err
	}

	removedInTree := false
	removedHost := false
	if !*useHost {
		_, rem, rErr := route.RemoveWorkspaceLink(absPath)
		if rErr != nil {
			return nil, rErr
		}
		removedInTree = rem
	}
	remH, hErr := route.RemoveHostLink(cfgDir, userHome, absPath)
	if hErr != nil {
		return nil, hErr
	}
	removedHost = remH

	if removedInTree || removedHost {
		if sp, sErr := capture.ResolveSpoolPaths(dataDir, userHome); sErr == nil {
			capture.BumpSpoolEpoch(sp)
		}
	}
	payload := map[string]any{
		"path":            absPath,
		"removed_in_tree": removedInTree,
		"removed_host":    removedHost,
		"removed":         removedInTree || removedHost,
	}
	if !removedInTree && !removedHost {
		return humanText{fmt.Sprintf("no link found for %s\n", absPath), payload}, nil
	}
	return humanText{fmt.Sprintf("unlinked %s (in_tree=%t host=%t)\n", absPath, removedInTree, removedHost), payload}, nil
}

func (c *cli) cmdSpool(args []string) (any, error) {
	if len(args) == 0 || isHelpArg(args[0]) {
		if len(args) > 1 && args[0] == "help" {
			return c.cmdSpool(append(slices.Clone(args[1:]), "--help"))
		}
		return c.printGroupHelp(`Usage: sula-bio spool <status|triage|assign|dismiss> [flags]

Subcommands:
  status   show spool counts, byte sizes by class, and witness index stats (--json)
  triage   group undecided spool turns into actionable clusters (--entity <id>|@here, --json)
  assign   project matching cluster or spool_ref into one writable entity (<cluster_id|spool_ref> <entity> [--yes])
  dismiss  mark matching cluster(s) or spool_ref(s) as ownerless (7d retention) and clear Trigger 2' (<id>...)
`)
	}
	action, rest := args[0], args[1:]
	switch action {
	case "status":
		fs := c.flags("spool status")
		dataDirFlag := fs.String("data-dir", "", "override $SULA_BIO_DATA host spool root")
		configDirFlag := fs.String("config-dir", "", "override $SULA_BIO_CONFIG directory")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		userHome, _, _, dataDir := c.resolveHostCaptureDirs(*configDirFlag, *dataDirFlag)
		sp, err := capture.ResolveSpoolPaths(dataDir, userHome)
		if err != nil {
			return nil, err
		}
		rep, err := capture.ComputeSpoolStatus(sp, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		fmt.Fprintf(&b, "spool: %s (total=%d turns, %d bytes)\n", rep.SpoolRoot, rep.TotalCount, rep.TotalBytes)
		fmt.Fprintf(&b, "  projected:  %d (%d bytes)  [7d]\n", rep.Projected.Count, rep.Projected.Bytes)
		fmt.Fprintf(&b, "  ownerless:  %d (%d bytes)  [7d]\n", rep.Ownerless.Count, rep.Ownerless.Bytes)
		fmt.Fprintf(&b, "  unowned:    %d (%d bytes)  [90d]\n", rep.Unowned.Count, rep.Unowned.Bytes)
		fmt.Fprintf(&b, "  unresolved: %d (%d bytes)  [90d]\n", rep.Unresolved.Count, rep.Unresolved.Bytes)
		fmt.Fprintf(&b, "  conflict:   %d (%d bytes)  [90d]\n", rep.Conflict.Count, rep.Conflict.Bytes)
		if rep.Pending.Count > 0 {
			fmt.Fprintf(&b, "  pending:    %d (%d bytes)\n", rep.Pending.Count, rep.Pending.Bytes)
		}
		fmt.Fprintf(&b, "witness: intervals=%d known_git_dirs=%d retained_calls=%d log_bytes=%d\n",
			rep.Witness.Intervals, rep.Witness.KnownGitDirs, rep.Witness.RetainedCalls, rep.Witness.LogBytes)
		return humanText{b.String(), rep}, nil

	case "triage":
		fs := c.flags("spool triage")
		entityFilter := fs.String("entity", "", "filter to near-miss turns targeting this entity (@here or eid2)")
		dataDirFlag := fs.String("data-dir", "", "override $SULA_BIO_DATA host spool root")
		configDirFlag := fs.String("config-dir", "", "override $SULA_BIO_CONFIG directory")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		userHome, userConfig, cfgDir, dataDir := c.resolveHostCaptureDirs(*configDirFlag, *dataDirFlag)
		sp, err := capture.ResolveSpoolPaths(dataDir, userHome)
		if err != nil {
			return nil, err
		}
		filterArg := strings.TrimSpace(*entityFilter)
		if filterArg == "" {
			filterArg = strings.TrimSpace(c.g.entity)
		}
		filterEID := ""
		if filterArg != "" {
			eid, _, _, _, rErr := c.resolveEntityTarget(filterArg, userHome, userConfig, cfgDir, dataDir)
			if rErr != nil {
				return nil, rErr
			}
			filterEID = eid
		}
		cwd, _ := os.Getwd()
		cat := capture.DiscoverEntities(capture.DiscoverOptions{
			UserHome:       userHome,
			UserConfig:     userConfig,
			HostConfigDir:  cfgDir,
			HostDataDir:    dataDir,
			ExtraWorkspace: []string{cwd},
		})
		rep, err := capture.BuildSpoolTriage(sp, cat, filterEID, cwd, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		if len(rep.Clusters) == 0 {
			b.WriteString("spool triage: 0 undecided clusters\n")
			return humanText{b.String(), rep}, nil
		}
		fmt.Fprintf(&b, "spool triage: %d cluster(s), %d undecided turn(s)\n", len(rep.Clusters), rep.TotalTurns)
		for _, cl := range rep.Clusters {
			loc := cl.CWDDisplay
			if loc == "" && cl.UnownedGitHash != "" {
				loc = "git:" + cl.UnownedGitHash[:min(12, len(cl.UnownedGitHash))]
			}
			if loc == "" {
				loc = "(no-cwd)"
			}
			fmt.Fprintf(&b, "\n%s  [%s]  turns=%d sessions=%d  %s..%s\n",
				cl.ClusterID, cl.Status, cl.TurnCount, cl.SessionCount, cl.OldestAt, cl.NewestAt)
			fmt.Fprintf(&b, "  cwd: %s\n", loc)
			if len(cl.Candidates) > 0 {
				var parts []string
				for _, cand := range cl.Candidates {
					if cand.DisplayName != "" {
						parts = append(parts, fmt.Sprintf("%s (%s)", cand.DisplayName, cand.EntityID))
					} else {
						parts = append(parts, cand.EntityID)
					}
				}
				fmt.Fprintf(&b, "  candidates: %s\n", strings.Join(parts, ", "))
			}
			for _, cmd := range cl.Commands {
				fmt.Fprintf(&b, "  > %s\n", cmd)
			}
		}
		return humanText{b.String(), rep}, nil

	case "assign":
		fs := c.flags("spool assign")
		yes := fs.Bool("yes", false, "confirm multi-turn assignment")
		dataDirFlag := fs.String("data-dir", "", "override $SULA_BIO_DATA host spool root")
		configDirFlag := fs.String("config-dir", "", "override $SULA_BIO_CONFIG directory")
		pos, err := c.parseInterspersed(fs, rest)
		if err != nil {
			return nil, err
		}
		if len(pos) != 2 {
			return nil, usage("usage: sula-bio spool assign <cluster_id|spool_ref> <entity> [--yes]")
		}
		selector := pos[0]
		targetArg := pos[1]
		userHome, userConfig, cfgDir, dataDir := c.resolveHostCaptureDirs(*configDirFlag, *dataDirFlag)
		sp, err := capture.ResolveSpoolPaths(dataDir, userHome)
		if err != nil {
			return nil, err
		}
		eid, ledgerHome, _, _, err := c.resolveEntityTarget(targetArg, userHome, userConfig, cfgDir, dataDir)
		if err != nil {
			return nil, err
		}
		cat := capture.DiscoverEntities(capture.DiscoverOptions{
			UserHome:      userHome,
			UserConfig:    userConfig,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			ExtraLedgers:  []string{ledgerHome},
		})
		targetEnt, ok := cat.ByID[eid]
		if !ok {
			return nil, &bio.Error{Code: bio.ErrEntityNotFound, Message: fmt.Sprintf("target entity %s unavailable", eid)}
		}
		ctx, cancel := c.timeoutCtx()
		defer cancel()
		now := time.Now().UTC()
		if !*yes {
			preview, pErr := capture.AssignSpoolTarget(ctx, c.svc, sp, cat, selector, targetEnt, now, true)
			if pErr != nil {
				return nil, pErr
			}
			if preview.MatchedTurns > 1 {
				msg := fmt.Sprintf("dry-run: %d turn(s) across %d session(s) would be assigned to %s (%s); re-run with --yes to apply\n",
					preview.MatchedTurns, len(preview.Sessions), targetEnt.DisplayName, targetEnt.EntityID)
				return humanText{msg, preview}, nil
			}
		}
		res, err := capture.AssignSpoolTarget(ctx, c.svc, sp, cat, selector, targetEnt, now, false)
		if err != nil {
			return nil, err
		}
		msg := fmt.Sprintf("assigned %s -> %s (%s): projected=%d replayed=%d sessions=%d\n",
			res.Selector, targetEnt.DisplayName, targetEnt.EntityID, res.Projected, res.Replayed, len(res.Sessions))
		return humanText{msg, res}, nil

	case "dismiss":
		fs := c.flags("spool dismiss")
		dataDirFlag := fs.String("data-dir", "", "override $SULA_BIO_DATA host spool root")
		configDirFlag := fs.String("config-dir", "", "override $SULA_BIO_CONFIG directory")
		pos, err := c.parseInterspersed(fs, rest)
		if err != nil {
			return nil, err
		}
		if len(pos) == 0 {
			return nil, usage("usage: sula-bio spool dismiss <cluster_id|spool_ref>...")
		}
		userHome, userConfig, cfgDir, dataDir := c.resolveHostCaptureDirs(*configDirFlag, *dataDirFlag)
		sp, err := capture.ResolveSpoolPaths(dataDir, userHome)
		if err != nil {
			return nil, err
		}
		cat := capture.DiscoverEntities(capture.DiscoverOptions{
			UserHome:      userHome,
			UserConfig:    userConfig,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
		})
		res, err := capture.DismissSpoolTargets(sp, cat, pos, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		msg := fmt.Sprintf("dismissed %d turn(s) to ownerless (7d retention)\n", res.Dismissed)
		return humanText{msg, res}, nil
	}
	return nil, usage("spool status|triage|assign|dismiss")
}
