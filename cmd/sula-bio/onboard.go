package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/capture"
	"github.com/tynvik/sula-bio/internal/harness"
	"github.com/tynvik/sula-bio/internal/observe"
	"github.com/tynvik/sula-bio/internal/store"
)

type onboardOptions struct {
	TargetDir      string
	WorkspaceDir   string
	Name           string
	Kind           string
	NoSetup        bool
	NoGit          bool
	OwnGit         bool
	MaxCommits     int
	HarvestTimeout time.Duration
	DataDir        string
	ConfigDir      string
}

type onboardReport struct {
	Home              string                            `json:"home"`
	EntityID          string                            `json:"entity_id"`
	EntityKind        string                            `json:"entity_kind"`
	DisplayName       string                            `json:"display_name"`
	Created           bool                              `json:"created"`
	Reused            bool                              `json:"reused"`
	Setup             *harness.SetupReport              `json:"setup,omitempty"`
	Archaeology       observe.OnboardArchaeologyReport  `json:"archaeology"`
	Harvest           capture.HarvestReport             `json:"harvest"`
	HarvestTimedOut   bool                              `json:"harvest_timed_out,omitempty"`
	SessionsCount     int                               `json:"sessions_count"`
	TurnsCount        int                               `json:"turns_count"`
	OreVeins          int                               `json:"ore_veins"`
	OreDirectives     int                               `json:"ore_directives"`
	VisitorTraps      int                               `json:"visitor_traps"`
	UnmanagedSources  int                               `json:"unmanaged_sources,omitempty"`
	Portrait          string                            `json:"portrait"`
	PortraitTokensEst int                               `json:"portrait_tokens_est"`
}

func (c *cli) cmdOnboard(args []string) (any, error) {
	fs := c.flags("onboard")
	name := fs.String("name", "", "display name (defaults to workspace folder name)")
	kind := fs.String("kind", "project", "entity kind (default project)")
	noSetup := fs.Bool("no-setup", false, "skip local agent harness setup (useful for sandbox/CI)")
	noGit := fs.Bool("no-git", false, "skip git init of the ledger")
	ownGit := fs.Bool("own-git", false, "initialize a nested git repository even inside a parent git repo")
	maxCommits := fs.Int("max-commits", 20, "maximum Git commits scanned for high-signal milestones")
	harvestTimeout := fs.Duration("harvest-timeout", 20*time.Second, "bounded wall-clock budget for local transcript harvest")
	dataDir := fs.String("data-dir", "", "override $SULA_BIO_DATA host spool root")
	configDir := fs.String("config-dir", "", "override $SULA_BIO_CONFIG directory")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	if *noGit && *ownGit {
		return nil, usage("--no-git conflicts with --own-git")
	}
	if *maxCommits < 1 || *maxCommits > 200 {
		return nil, usage("--max-commits must be 1..200")
	}
	if *harvestTimeout <= 0 {
		return nil, usage("--harvest-timeout must be positive")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	target := strings.TrimSpace(c.g.home)
	if target == "" {
		target = filepath.Join(cwd, ".sula-bio")
	}
	return c.runOnboard(onboardOptions{
		TargetDir:      target,
		WorkspaceDir:   cwd,
		Name:           strings.TrimSpace(*name),
		Kind:           strings.TrimSpace(*kind),
		NoSetup:        *noSetup,
		NoGit:          *noGit,
		OwnGit:         *ownGit,
		MaxCommits:     *maxCommits,
		HarvestTimeout: *harvestTimeout,
		DataDir:        strings.TrimSpace(*dataDir),
		ConfigDir:      strings.TrimSpace(*configDir),
	})
}

func (c *cli) runOnboard(opts onboardOptions) (any, error) {
	if opts.Kind == "" {
		opts.Kind = "project"
	}
	if opts.MaxCommits <= 0 {
		opts.MaxCommits = 20
	}
	if opts.HarvestTimeout <= 0 {
		opts.HarvestTimeout = 20 * time.Second
	}
	absTarget, err := filepath.Abs(opts.TargetDir)
	if err != nil {
		return nil, err
	}
	wsDir := opts.WorkspaceDir
	if wsDir == "" {
		wsDir = filepath.Dir(absTarget)
	}
	wsDir, _ = filepath.Abs(wsDir)
	userHome, _ := os.UserHomeDir()
	userConfig, _ := os.UserConfigDir()

	cfgDir := opts.ConfigDir
	if cfgDir == "" {
		cfgDir = strings.TrimSpace(os.Getenv("SULA_BIO_CONFIG"))
	}
	if cfgDir == "" {
		cfgDir = store.DefaultConfigDir(userHome)
	}
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = strings.TrimSpace(os.Getenv("SULA_BIO_DATA"))
	}
	if dataDir == "" {
		dataDir = store.DefaultDataDir(userHome)
	}

	rep := onboardReport{Home: absTarget}

	// 1. Ledger Init (idempotent: open & reuse existing ledger if already present).
	var cfg bio.ConfigV3
	if existing, oErr := store.OpenHomeWithOptions(absTarget, store.OpenHomeOptions{
		ForWrite:      true,
		UserHome:      userHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	}); oErr == nil {
		if loadedCfg, cErr := bio.OpenConfig(existing); cErr == nil {
			cfg = loadedCfg
			rep.Reused = true
		}
		existing.Close()
	}

	if !rep.Reused {
		initCfg := bio.ConfigV3{
			EntityKind:      opts.Kind,
			DisplayName:     opts.Name,
			RoleKind:        "primary",
			LocalAttachment: true,
			Policy:          bio.DefaultPolicy(),
			Attributes:      map[string]string{},
		}
		initCfg.Policy.ReadRefresh = false
		if _, gErr := os.Lstat(filepath.Join(wsDir, ".git")); gErr == nil {
			initCfg.Policy.TrustedGit = true
		}
		if initCfg.DisplayName == "" {
			initCfg.DisplayName = filepath.Base(wsDir)
		}
		if filepath.Clean(filepath.Dir(absTarget)) == filepath.Clean(wsDir) {
			initCfg.AttachedTo = bio.Attachment{Type: "path", Path: ".."}
		} else {
			initCfg.AttachedTo = bio.Attachment{Type: "path", Path: wsDir}
		}
		created, iErr := c.svc.InitializeV3WithOptions(c.ctx, absTarget, initCfg, bio.InitV3Options{
			NoGit:  opts.NoGit,
			OwnGit: opts.OwnGit,
		})
		if iErr != nil {
			return nil, iErr
		}
		cfg = created
		rep.Created = true
	}

	rep.EntityID = cfg.EntityID
	rep.EntityKind = cfg.EntityKind
	rep.DisplayName = cfg.DisplayName

	// 2. Harness Setup (unless --no-setup).
	if !opts.NoSetup {
		if env, eErr := harness.DefaultEnv(); eErr == nil {
			if sRep, sErr := harness.RunSetup(env, harness.SetupOptions{}); sErr == nil {
				rep.Setup = &sRep
			}
		}
	}

	h, err := store.OpenHomeWithOptions(absTarget, store.OpenHomeOptions{
		ForWrite:      true,
		UserHome:      userHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
	})
	if err != nil {
		return nil, err
	}
	defer h.Close()
	if gs := h.GitState(); gs.IsGit && gs.GitCommonDir != "" {
		capture.RecordKnownGitDir(dataDir, userHome, gs.GitCommonDir)
	}

	// Refresh live carrier observation snapshot.
	_, _ = observe.ObserveSubject(c.ctx, c.svc, h, cfg, true, true, false)

	// 3. Bounded High-Signal Carrier Archaeology.
	archCtx, archCancel := context.WithTimeout(c.ctx, 5*time.Second)
	archRep, _ := observe.RunOnboardArchaeology(archCtx, c.svc, h, cfg, opts.MaxCommits)
	archCancel()
	rep.Archaeology = archRep

	// 4. Scoped Local Transcript Harvest + turn_index.bin + ore@2 Prospecting.
	harvCtx, harvCancel := context.WithTimeout(c.ctx, opts.HarvestTimeout)
	extraTrust := collectLedgerTrustPaths([]string{absTarget}, userHome, cfgDir, dataDir)
	harvRep, hErr := capture.Harvest(harvCtx, c.svc, capture.HarvestOptions{
		UserHome:        userHome,
		UserConfig:      userConfig,
		HostConfigDir:   cfgDir,
		HostDataDir:     dataDir,
		Source:          "all",
		DueOnly:         true,
		ExtraLedgers:    []string{absTarget},
		ExtraWorkspace:  []string{wsDir},
		ExtraTrust:      extraTrust,
		GracefulTimeout: true,
		ScopeEntityID:   cfg.EntityID,
		ScopeWorkspace:  wsDir,
	})
	harvCancel()
	if hErr == nil {
		rep.Harvest = harvRep
		rep.HarvestTimedOut = harvRep.TimedOut
	}

	// Ensure turn_index.bin, ore.json, and Portrait v2 are built fresh.
	_ = c.svc.CompactOrRefreshIndex(c.ctx, h, cfg)
	ents, _ := bio.LoadEntriesCataloged(h, cfg, true)
	lws, _ := bio.ReadLawsTolerant(h, cfg)
	oreState, _, _ := c.svc.UpdateOreIncrementalFromDisk(h, cfg, ents, lws, true, 0)
	rep.OreVeins = len(oreState.Veins)
	rep.OreDirectives = len(oreState.OrphanDirectives)
	rep.VisitorTraps = len(oreState.VisitorTraps)

	pol, _ := c.svc.PolicyFor(h)
	sessOv := bio.ListSessionsOverviewCached(h, cfg, ents, pol, 3, true)
	rep.SessionsCount = sessOv.TotalSessions
	rep.TurnsCount = sessOv.TotalTurns

	liveCompact := ""
	if sample, sErr := observe.SampleSubjectAt(c.ctx, cfg, h.Path()); sErr == nil {
		liveCompact = observe.SummarizeSampleCompact(sample)
	}
	bio.InvalidatePortraitCache(h)
	pv, pvErr := c.svc.BuildPortraitV2(h, cfg, liveCompact, "", bio.DefaultPortraitTokenBudget, true)
	if pvErr != nil {
		return nil, pvErr
	}
	rendered := pv.RenderPlain()
	rep.Portrait = rendered
	rep.PortraitTokensEst = pv.EstimatedToks

	// Bounded structural discovery hint for unmanaged active conversation streams.
	disc := capture.DiscoverUnmanagedConversationSources(capture.AutoDiscoverOptions{
		UserHome:      userHome,
		HostConfigDir: cfgDir,
		ExtraTrust:    extraTrust,
	})
	rep.UnmanagedSources = len(disc.Sources)

	// 5. Render compact Portrait v2 followed by 1-3 crisp English onboarding summary lines.
	var out strings.Builder
	out.WriteString(strings.TrimRight(rendered, "\n"))
	out.WriteString("\n\n")
	stateVerb := "initialized"
	if rep.Reused {
		stateVerb = "refreshed"
	}
	milestones := rep.Archaeology.Created + rep.Archaeology.Replayed
	fmt.Fprintf(&out, "onboard: %s %s (%s, %s) — %d milestone(s), %d session(s)/%d turn(s), %d ore vein(s) (%d directives, %d visitor traps)\n",
		stateVerb, rep.DisplayName, rep.EntityKind, rep.EntityID,
		milestones, rep.SessionsCount, rep.TurnsCount,
		rep.OreVeins, rep.OreDirectives, rep.VisitorTraps)
	var notes []string
	if rep.Setup != nil && rep.Setup.Detected > 0 {
		notes = append(notes, fmt.Sprintf("harnesses: %d detected (%d updated)", rep.Setup.Detected, rep.Setup.Changed))
	}
	if rep.HarvestTimedOut {
		notes = append(notes, fmt.Sprintf("harvest reached %s budget (partial); run `sula-bio harvest` to finish", opts.HarvestTimeout))
	}
	if rep.UnmanagedSources > 0 {
		notes = append(notes, fmt.Sprintf("discovered %d unmanaged transcript source(s); run `sula-bio harvest --adopt`", rep.UnmanagedSources))
	}
	if len(notes) > 0 {
		fmt.Fprintf(&out, "note: %s\n", strings.Join(notes, "; "))
	}
	out.WriteString("next: sula-bio recall --ore top\n")
	return humanText{out.String(), rep}, nil
}
