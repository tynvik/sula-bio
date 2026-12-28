package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/capture"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

type repeatFlag []string

func (r *repeatFlag) String() string { return strings.Join(*r, ",") }
func (r *repeatFlag) Set(v string) error {
	if strings.TrimSpace(v) != "" {
		*r = append(*r, v)
	}
	return nil
}

func (c *cli) collectCaptureLedgers() ([]string, []string, string, string, string, error) {
	s, err := c.session(route.Full)
	if err != nil {
		return nil, nil, "", "", "", err
	}
	scopeEntityID := ""
	// If the caller explicitly targeted an entity (e.g. a readonly peer or scoped ledger), verify write access and bind scope.
	if c.g.entity != "" || c.g.here || c.g.home != "" {
		target, err := s.CliWriteTarget(c.g.entity)
		if err != nil {
			return nil, nil, "", "", "", err
		}
		h, cfg, err := s.BindWrite(target)
		if err != nil {
			return nil, nil, "", "", "", err
		}
		scopeEntityID = cfg.EntityID
		h.Close()
	}
	var ledgers []string
	for _, e := range s.ListEntities() {
		if e.Online && e.RootPath != "" && e.Writable {
			ledgers = append(ledgers, e.RootPath)
		}
	}
	var workspaces []string
	if wd, wdErr := os.Getwd(); wdErr == nil && wd != "" {
		workspaces = append(workspaces, wd)
	}
	opts := s.Options()
	return ledgers, workspaces, opts.UserHome, opts.UserConfig, scopeEntityID, nil
}

func collectLedgerTrustPaths(ledgers []string, userHome, cfgDir, dataDir string) []string {
	var trustPaths []string
	seen := make(map[string]bool)
	for _, lp := range ledgers {
		h, err := store.OpenHomeWithOptions(lp, store.OpenHomeOptions{
			ForWrite:      false,
			UserHome:      userHome,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
		})
		if err != nil {
			continue
		}
		priv := h.PrivatePath()
		h.Close()
		if priv == "" {
			continue
		}
		tp := filepath.Join(priv, "trust.json")
		if seen[tp] {
			continue
		}
		if st, err := os.Lstat(tp); err == nil && st.Mode().IsRegular() && st.Mode()&os.ModeSymlink == 0 {
			seen[tp] = true
			trustPaths = append(trustPaths, tp)
		}
	}
	return trustPaths
}

func (c *cli) cmdHarvest(args []string) (any, error) {
	fs := c.flags("harvest")
	dryRun := fs.Bool("dry-run", false, "preview captured and projected turns without writing")
	dueOnly := fs.Bool("due", false, "skip adapter files unchanged since last cursor (for OS timers)")
	backfill := fs.Bool("backfill", false, "re-scan adapter files from byte 0 (idempotent)")
	discover := fs.Bool("discover", false, "read-only structural scan for active unmanaged local transcript streams")
	adopt := fs.Bool("adopt", false, "generate & trust declarative adapters for discovered streams and harvest immediately")
	source := fs.String("source", "all", "all or declarative adapter/client name")
	useStdin := fs.Bool("stdin", false, "read turn@1 JSON/JSONL or OTLP-JSON stream from stdin")
	dataDir := fs.String("data-dir", "", "override $SULA_BIO_DATA host spool root")
	configDir := fs.String("config-dir", "", "override $SULA_BIO_CONFIG directory")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	if *discover && *adopt {
		return nil, usage("--discover conflicts with --adopt")
	}
	ledgers, workspaces, userHome, userConfig, scopeEntityID, err := c.collectCaptureLedgers()
	if err != nil {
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
	extraTrust := collectLedgerTrustPaths(ledgers, userHome, cfgDir, dDir)
	if *discover {
		disc := capture.DiscoverUnmanagedConversationSources(capture.AutoDiscoverOptions{
			UserHome:      userHome,
			HostConfigDir: cfgDir,
			ExtraTrust:    extraTrust,
		})
		return humanText{formatDiscoverReport(disc), disc}, nil
	}
	hOpts := capture.HarvestOptions{
		UserHome:       userHome,
		UserConfig:     userConfig,
		HostConfigDir:  cfgDir,
		HostDataDir:    dDir,
		Source:         *source,
		DueOnly:        *dueOnly,
		Backfill:       *backfill,
		DryRun:         *dryRun,
		ExtraLedgers:   ledgers,
		ExtraWorkspace: workspaces,
		ExtraTrust:     extraTrust,
		ScopeEntityID:  scopeEntityID,
	}
	if *adopt {
		aRep, aErr := capture.AdoptDiscoveredSources(ctx, c.svc, hOpts)
		if aErr != nil {
			return nil, aErr
		}
		return humanText{formatAdoptReport(aRep), aRep}, nil
	}

	var rep capture.HarvestReport
	if *useStdin {
		rep, err = capture.IngestStream(ctx, c.svc, c.stdin, hOpts)
	} else {
		rep, err = capture.Harvest(ctx, c.svc, hOpts)
	}
	if err != nil {
		return nil, err
	}
	return humanText{formatHarvestReport(rep), rep}, nil
}

func formatHarvestReport(rep capture.HarvestReport) string {
	var b strings.Builder
	mode := "harvested"
	if rep.DryRun {
		mode = "dry-run"
	}
	fmt.Fprintf(&b, "%s (%s, status=%s): %d appended, %d replayed, %d redactions (files: %d scanned, %d matched, %d skipped, unattributed=%d [ownerless=%d unowned=%d unresolved=%d], tenant_conflicts=%d)\n",
		mode, rep.Source, rep.Status, rep.TurnsAppended, rep.TurnsReplayed, rep.Redactions,
		rep.FilesScanned, rep.FilesMatched, rep.FilesSkipped,
		rep.Attribution.Unattributed, rep.Attribution.Ownerless, rep.Attribution.Unowned, rep.Attribution.Unresolved,
		rep.Attribution.TenantConflicts)
	if len(rep.Sessions) > 0 {
		fmt.Fprintf(&b, "sessions: %s\n", strings.Join(rep.Sessions, ", "))
	}
	for _, n := range rep.TrustNotices {
		fmt.Fprintf(&b, "notice: %s: %s\n", n.Code, n.Message)
	}
	return b.String()
}

func formatDiscoverReport(rep capture.AutoDiscoverReport) string {
	var b strings.Builder
	if len(rep.Sources) == 0 {
		fmt.Fprintf(&b, "discover: 0 unmanaged active transcript sources found (sampled %d files in %dms)\n", rep.FilesSampled, rep.DurationMs)
		return b.String()
	}
	fmt.Fprintf(&b, "discover: %d unmanaged active transcript source(s) (sampled %d files in %dms):\n", len(rep.Sources), rep.FilesSampled, rep.DurationMs)
	for _, s := range rep.Sources {
		fmt.Fprintf(&b, "  - %s  [%s, files=%d, latest=%s]\n", s.Pattern, s.StructureType, s.ActiveFiles, s.LatestMtime)
	}
	b.WriteString("next: run `sula-bio harvest --adopt` to trust and ingest these sources\n")
	return b.String()
}

func formatAdoptReport(rep capture.AdoptReport) string {
	var b strings.Builder
	if len(rep.Adopted) == 0 {
		b.WriteString("adopt: 0 unmanaged active transcript sources found\n")
		return b.String()
	}
	fmt.Fprintf(&b, "adopt: registered %d adapter(s) (%s) in %s\n", len(rep.Adopted), strings.Join(rep.Adopted, ", "), rep.TrustFile)
	if rep.Harvest != nil {
		b.WriteString(formatHarvestReport(*rep.Harvest))
	}
	return b.String()
}

func (c *cli) cmdWorld(args []string) (any, error) {
	fs := c.flags("world")
	topic := fs.String("topic", "", "filter active claims and laws by topic")
	subject := fs.String("subject", "", "filter active claims by subject_key or anchor")
	subjectPrefix := fs.String("subject-prefix", "", "strict subject_key prefix filter (applies to state, contested, and due_reviews)")
	layer := fs.String("layer", "", "all|state|grain")
	scope := fs.String("scope", "", "scope filter (self|ops|project:<slug>)")
	model := fs.String("model", "", "model substring filter")
	role := fs.String("role", "", "actor role filter")
	dueWithin := fs.Int("due-within", 7, "include due reviews within N days (0 = overdue or due today)")
	dueBefore := fs.String("due-before", "", "include due reviews on or before YYYY-MM-DD or RFC 3339")
	dueOnly := fs.Bool("due-only", false, "focus output on due reviews and contested items only")
	allFlag := fs.Bool("all", false, "aggregate across all authorized entities (equivalent to --entity '*')")
	var viewFlags repeatFlag
	fs.Var(&viewFlags, "view", "named multi-view projection: NAME:PART[+PART...][,KEY=VALUE...] (repeatable, max 8)")
	asOf := fs.String("as-of", "", "fixed reference timestamp (YYYY-MM-DD or RFC3339 with offset)")
	deadlineMS := fs.Int("deadline-ms", 0, "optional wall-clock deadline in milliseconds")
	budget := fs.Int("budget", 0, "byte budget for rendered output (default 4096 single / 524288 multi)")
	cursor := fs.String("cursor", "", "opaque pagination cursor from truncated world output")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	dueWithinSet := false
	budgetSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "due-within" {
			dueWithinSet = true
		}
		if f.Name == "budget" {
			budgetSet = true
		}
	})
	if budgetSet && *budget <= 0 {
		return nil, usage("--budget must be > 0")
	}
	if *allFlag {
		if c.g.entity != "" && c.g.entity != "*" {
			return nil, usage("--all cannot be combined with --entity %q", c.g.entity)
		}
		c.g.entity = "*"
	}

	a := map[string]any{}
	if len(viewFlags) > 0 {
		// Reject mixing --view with legacy single-view filter flags or --due-only (§2.2).
		if *topic != "" || *subject != "" || *subjectPrefix != "" || *layer != "" ||
			*scope != "" || *model != "" || *role != "" || dueWithinSet || *dueBefore != "" || *dueOnly {
			return nil, fmt.Errorf("%s: --view cannot be combined with legacy filter flags or --due-only", bio.ErrInvalidRequest)
		}
		if len(viewFlags) > bio.MaxWorldViews {
			return nil, fmt.Errorf("%s: too many --view flags (%d > %d)", bio.ErrInvalidRequest, len(viewFlags), bio.MaxWorldViews)
		}
		views := make([]bio.WorldViewSpec, 0, len(viewFlags))
		for _, rawV := range viewFlags {
			spec, err := bio.ParseWorldViewArg(rawV)
			if err != nil {
				return nil, err
			}
			views = append(views, spec)
		}
		a["views"] = views
		if *asOf != "" {
			a["as_of"] = *asOf
		}
		if *deadlineMS > 0 {
			a["deadline_ms"] = *deadlineMS
		} else {
			a["deadline_ms"] = 30_000 // defaultWorldWallCLI
		}
	} else {
		if *asOf != "" || *deadlineMS != 0 {
			return nil, fmt.Errorf("%s: --as-of and --deadline-ms require at least one --view flag", bio.ErrInvalidRequest)
		}
		if *topic != "" {
			a["topic"] = *topic
		}
		if *subject != "" {
			a["subject"] = *subject
		}
		if *subjectPrefix != "" {
			a["subject_prefix"] = *subjectPrefix
		}
		if *layer != "" {
			a["layer"] = *layer
		}
		if *scope != "" {
			a["scope"] = *scope
		}
		if *model != "" {
			a["model"] = *model
		}
		if *role != "" {
			a["role"] = *role
		}
		if dueWithinSet {
			a["due_within"] = *dueWithin
		}
		if *dueBefore != "" {
			a["due_before"] = *dueBefore
		}
		if *dueOnly {
			a["due_only"] = true
		}
	}
	if *budget > 0 {
		a["budget_bytes"] = *budget
	} else if c.g.entity == "*" || c.g.entity == "@peers" {
		// Generous CLI default budget for multi-entity world aggregation so large
		// multi-root scans fit in one call unless --budget explicitly bounds them.
		a["budget_bytes"] = 512 * 1024
	}
	if *cursor != "" {
		a["cursor"] = *cursor
	}
	a["format"] = "json"
	out, err := c.callDeferred(route.Full, "bio_world", a)
	if err != nil {
		return nil, err
	}
	switch snap := out.(type) {
	case bio.WorldSnapshot:
		return humanText{snap.Text, snap}, nil
	case bio.WorldMultiSnapshot:
		return humanText{snap.Text, snap}, nil
	case bio.WorldMultiViewSnapshot:
		return humanText{snap.Text, snap}, nil
	default:
		return out, nil
	}
}

func (c *cli) cmdAssociate(args []string) (any, error) {
	fs := c.flags("associate")
	var cueFlags repeatFlag
	var expandFlags repeatFlag
	var shapeFlags repeatFlag
	fs.Var(&cueFlags, "cue", "file path, error code, symbol, or topic cue (repeatable)")
	fs.Var(&expandFlags, "expand", "additional bilingual/synonym query expansion term (repeatable)")
	fs.Var(&shapeFlags, "shape", "Shape@1 structural query primitive (repeatable)")
	layer := fs.String("layer", "", "all|state|grain")
	scope := fs.String("scope", "", "scope filter (self|ops|project:<slug>)")
	model := fs.String("model", "", "model substring filter")
	role := fs.String("role", "", "actor role filter")
	limit := fs.Int("limit", bio.DefaultAssocLimit, "maximum associations (1..20)")
	budget := fs.Int("budget", bio.DefaultAssocBudget, "byte budget (256..16384)")
	if err := c.parseFlags(fs, args, true); err != nil {
		return nil, err
	}
	cues := append(slices.Clone([]string(cueFlags)), fs.Args()...)
	if len(cues) == 0 && len(shapeFlags) == 0 {
		return nil, usage("usage: sula-bio associate <cue...> [--cue C]... [--expand E]... [--shape S]... [--layer L] [--scope S] [--limit N] [--budget B]")
	}
	a := map[string]any{
		"cues":              cues,
		"limit":             *limit,
		"budget_bytes":      *budget,
		"include_low_trust": true,
	}
	if len(shapeFlags) > 0 {
		a["shape"] = []string(shapeFlags)
	}
	if len(expandFlags) > 0 {
		a["expand"] = []string(expandFlags)
	}
	if *layer != "" {
		a["layer"] = *layer
	}
	if *scope != "" {
		a["scope"] = *scope
	}
	if *model != "" {
		a["model"] = *model
	}
	if *role != "" {
		a["role"] = *role
	}
	out, err := c.call(route.Full, "bio_associate", a)
	if err != nil {
		return nil, err
	}
	if res, ok := out.(bio.AssociateResult); ok {
		return humanText{res.Text, res}, nil
	}
	if m, ok := out.(map[string]any); ok {
		var txt strings.Builder
		if ents, ok := m["entities"].([]map[string]any); ok {
			for _, ent := range ents {
				if r, ok := ent["result"].(bio.AssociateResult); ok {
					if h, _ := ent["handle"].(string); h != "" && len(ents) > 1 {
						fmt.Fprintf(&txt, "=== %s ===\n", h)
					}
					txt.WriteString(r.Text)
				}
			}
		}
		if ns, ok := m["not_searched"].(string); ok && ns != "" {
			txt.WriteString(ns)
			txt.WriteByte('\n')
		}
		return humanText{txt.String(), m}, nil
	}
	return out, nil
}

func (c *cli) cmdIndex(args []string) (any, error) {
	if len(args) > 0 && isHelpArg(args[0]) {
		if args[0] == "help" && len(args) > 1 {
			return c.cmdIndex(append(slices.Clone(args[1:]), "--help"))
		}
		return c.printGroupHelp("Usage: sula-bio index rebuild [--entity H]\n\nSubcommands:\n  rebuild  deterministically rebuild <local>/world_index.json from plain-text truth\n")
	}
	if len(args) == 0 || args[0] != "rebuild" {
		return nil, usage("usage: sula-bio index rebuild [--entity H]")
	}
	fs := c.flags("index rebuild")
	if err := c.parse(fs, args[1:]); err != nil {
		return nil, err
	}
	h, bound, err := c.bindWrite()
	if err != nil {
		return nil, err
	}
	defer h.Close()
	if bound.RoleKind == "peer" && !bound.Writable {
		return nil, &bio.Error{Code: "E_PEER_READONLY", Message: "peer is mounted read-only; index rebuild forbidden"}
	}
	if bound.RoleKind == "backup_readonly" {
		return nil, &bio.Error{Code: "E_BACKUP_READONLY", Message: "backup_readonly ledger forbids index rebuild"}
	}
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return nil, err
	}
	if err := bio.CheckFormatWrite(cfg.FormatAccess); err != nil {
		return nil, err
	}
	idx, err := c.svc.RebuildWorldIndexFromTruth(h, cfg)
	if err != nil {
		return nil, err
	}
	st := idx.Stats
	text := fmt.Sprintf("rebuilt index %s: %d anchors (paths=%d errors=%d symbols=%d terms=%d subjects=%d topics=%d tags=%d) from %d entries, %d laws, %d sessions (%d turns)\n",
		idx.IndexVersion, st.TotalAnchors, st.PathAnchors, st.ErrorAnchors, st.SymbolAnchors, st.TermAnchors, st.SubjectAnchors, st.TopicAnchors, st.TagAnchors,
		st.IndexedEntries, st.IndexedLaws, st.IndexedSessions, st.IndexedTurns)
	return humanText{text, idx}, nil
}
