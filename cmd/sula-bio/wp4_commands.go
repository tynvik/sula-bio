package main

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/capture"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/safeexec"
)

func (c *cli) cmdIngest(args []string) (any, error) {
	fs := c.flags("ingest")
	hookAdapter := fs.String("hook", "", "declarative adapter name for Tier B lifecycle hook JSON on stdin")
	filePath := fs.String("file", "", "read turn@1/OTLP-JSON or hook payload from file instead of stdin")
	dryRun := fs.Bool("dry-run", false, "preview ingested and projected turns without writing")
	quiet := fs.Bool("quiet", false, "suppress stdout and exit 0 on hook errors (for non-blocking lifecycle hooks)")
	dataDir := fs.String("data-dir", "", "override $SULA_BIO_DATA host spool root")
	configDir := fs.String("config-dir", "", "override $SULA_BIO_CONFIG directory")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}

	var reader io.Reader = c.stdin
	if strings.TrimSpace(*filePath) != "" {
		f, err := os.Open(*filePath)
		if err != nil {
			if *quiet && strings.TrimSpace(*hookAdapter) != "" {
				return exitResult{code: 0}, nil
			}
			return nil, err
		}
		defer f.Close()
		reader = f
	}

	ledgers, workspaces, userHome, userConfig, scopeEntityID, err := c.collectCaptureLedgers()
	if err != nil {
		if *quiet && strings.TrimSpace(*hookAdapter) != "" {
			return exitResult{code: 0}, nil
		}
		return nil, err
	}
	ctx, cancel := c.timeoutCtx()
	defer cancel()

	cfgDir := strings.TrimSpace(*configDir)
	if cfgDir == "" {
		cfgDir = strings.TrimSpace(os.Getenv("SULA_BIO_CONFIG"))
	}
	dDir := strings.TrimSpace(*dataDir)
	if dDir == "" {
		dDir = strings.TrimSpace(os.Getenv("SULA_BIO_DATA"))
	}
	hOpts := capture.HarvestOptions{
		UserHome:       userHome,
		UserConfig:     userConfig,
		HostConfigDir:  cfgDir,
		HostDataDir:    dDir,
		DryRun:         *dryRun,
		ExtraLedgers:   ledgers,
		ExtraWorkspace: workspaces,
		ExtraTrust:     collectLedgerTrustPaths(ledgers, userHome, cfgDir, dDir),
		ScopeEntityID:  scopeEntityID,
	}

	var rep capture.HarvestReport
	if strings.TrimSpace(*hookAdapter) != "" {
		rep, err = capture.IngestHook(ctx, c.svc, *hookAdapter, reader, hOpts)
	} else {
		rep, err = capture.IngestStream(ctx, c.svc, reader, hOpts)
	}
	if err != nil {
		if *quiet && strings.TrimSpace(*hookAdapter) != "" {
			return exitResult{code: 0}, nil
		}
		return nil, err
	}
	if *quiet && !c.g.json {
		return exitResult{code: 0}, nil
	}
	return humanText{formatHarvestReport(rep), rep}, nil
}

func (c *cli) cmdReattribute(args []string) (any, error) {
	fs := c.flags("reattribute")
	dryRun := fs.Bool("dry-run", false, "preview re-attribution and reattribution purges without writing")
	resetManual := fs.Bool("reset-manual", false, "also re-evaluate turns previously assigned via spool assign")
	dataDir := fs.String("data-dir", "", "override $SULA_BIO_DATA host spool root")
	configDir := fs.String("config-dir", "", "override $SULA_BIO_CONFIG directory")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	ledgers, workspaces, userHome, userConfig, _, err := c.collectCaptureLedgers()
	if err != nil {
		return nil, err
	}
	cfgDir := strings.TrimSpace(*configDir)
	if cfgDir == "" {
		cfgDir = strings.TrimSpace(os.Getenv("SULA_BIO_CONFIG"))
	}
	dDir := strings.TrimSpace(*dataDir)
	if dDir == "" {
		dDir = strings.TrimSpace(os.Getenv("SULA_BIO_DATA"))
	}
	sp, err := capture.ResolveSpoolPaths(dDir, userHome)
	if err != nil {
		return nil, err
	}
	cat := capture.DiscoverEntities(capture.DiscoverOptions{
		UserHome:       userHome,
		UserConfig:     userConfig,
		HostConfigDir:  cfgDir,
		HostDataDir:    dDir,
		ExtraLedgers:   ledgers,
		ExtraWorkspace: workspaces,
	})
	ctx, cancel := c.timeoutCtx()
	defer cancel()

	rep, err := capture.ReattributeWithOptions(ctx, c.svc, sp, cat, time.Now().UTC(), capture.ReattributeOptions{
		DryRun:      *dryRun,
		ResetManual: *resetManual,
	})
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	mode := "reattributed"
	if *dryRun {
		mode = "dry-run reattribute"
	}
	fmt.Fprintf(&b, "%s: evaluated=%d projected=%d replayed=%d purged=%d tenant_conflicts=%d unattributed=%d\n",
		mode, rep.TurnsEvaluated, rep.ProjectedTurns, rep.ReplayedTurns, rep.PurgedProjections, rep.TenantConflicts, rep.Unattributed)
	return humanText{b.String(), rep}, nil
}

func (c *cli) cmdRun(args []string) (any, error) {
	sep := slices.Index(args, "--")
	if sep < 0 {
		// Support --help before giving usage error.
		fs := c.flags("run")
		if err := c.parse(fs, args); err != nil {
			return nil, err
		}
		return nil, usage("usage: sula-bio run [--entity H] -- <cmd> [args...]")
	}
	flagPart := args[:sep]
	cmdPart := args[sep+1:]
	fs := c.flags("run")
	if err := c.parse(fs, flagPart); err != nil {
		return nil, err
	}
	if len(cmdPart) == 0 {
		return nil, usage("usage: sula-bio run [--entity H] -- <cmd> [args...]")
	}

	// Resolve target entity strictly read-only to obtain its self-certifying eid2.
	entityID := ""
	if s, err := c.session(route.Readonly); err == nil {
		target := c.g.entity
		if target == "" {
			target = s.DefaultRead()
		}
		if target != "" {
			if h, bound, bErr := s.BindRead(target); bErr == nil {
				entityID = bound.EntityID
				h.Close()
			} else if c.g.entity != "" {
				return nil, bErr
			}
		}
	} else if c.g.entity != "" {
		return nil, err
	}

	wd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	code, err := safeexec.RunWrapped(c.ctx, safeexec.WrappedRequest{
		Command:  cmdPart[0],
		Args:     cmdPart[1:],
		WorkDir:  wd,
		EntityID: entityID,
		Stdin:    c.stdin,
		Stdout:   c.stdout,
		Stderr:   c.stderr,
	})
	if err != nil {
		return nil, err
	}
	return exitResult{code: code}, nil
}
