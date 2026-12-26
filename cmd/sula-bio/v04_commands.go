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
	"github.com/tynvik/sula-bio/internal/harness"
	"github.com/tynvik/sula-bio/internal/observe"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

func (c *cli) cmdSession(args []string) (any, error) {
	if len(args) == 0 {
		args = []string{"list"}
	}
	if isHelpArg(args[0]) {
		if args[0] == "help" && len(args) > 1 {
			return c.cmdSession(append(slices.Clone(args[1:]), "--help"))
		}
		return c.printGroupHelp(`Usage: sula-bio session <list|show|search|append> [flags]

Subcommands:
  list    list sessions sorted by latest activity (--limit)
  show    show turns of a session (<session_id> | --session-id, --from-turn, --to-turn, --limit)
  search  bilingual precision search over sessions (--query, --session-id, --role, --topic, --since, --until, --limit, --context)
  append  append one redacted, hash-chained turn (--session-id, --role, --text|--text-file|-, --idempotency-key, --title, --topic, --tags, --summary, --evidence)
`)
	}
	action, rest := args[0], args[1:]
	switch action {
	case "list":
		fs := c.flags("session list")
		limit := fs.Int("limit", 20, "1..100")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		out, err := c.call(route.Full, "bio_session_show", map[string]any{"limit": *limit})
		if err != nil {
			return nil, err
		}
		res := out.(bio.SessionShowResult)
		var b strings.Builder
		if len(res.Sessions) == 0 {
			b.WriteString("no sessions recorded\n")
		} else {
			fmt.Fprintf(&b, "%d session(s), %d turn(s)\n", res.TotalCount, res.TotalTurns)
			for _, s := range res.Sessions {
				label := s.Title
				if label == "" {
					label = s.Topic
				}
				if label == "" {
					label = "(untitled)"
				}
				fmt.Fprintf(&b, "%-28s %s  turns=%-4d entries=%-3d %s\n", s.SessionID, s.LastAt, s.TurnCount, s.LinkedEntries, label)
			}
		}
		return humanText{b.String(), res}, nil

	case "show":
		fs := c.flags("session show")
		sessionID := fs.String("session-id", "", "session ID")
		fromTurn := fs.Int("from-turn", 0, "first turn sequence (1-based)")
		toTurn := fs.Int("to-turn", 0, "last turn sequence (inclusive)")
		limit := fs.Int("limit", 50, "1..200")
		if err := c.parseFlags(fs, rest, true); err != nil {
			return nil, err
		}
		if *sessionID == "" && fs.NArg() > 0 {
			*sessionID = fs.Arg(0)
			if fs.NArg() > 1 {
				return nil, usage("unexpected argument %q", fs.Arg(1))
			}
		} else if fs.NArg() > 0 {
			return nil, usage("unexpected argument %q", fs.Arg(0))
		}
		if *sessionID == "" {
			return nil, usage("session show requires <session_id> or --session-id")
		}
		a := map[string]any{"session_id": *sessionID, "limit": *limit}
		if *fromTurn > 0 {
			a["from_turn"] = *fromTurn
		}
		if *toTurn > 0 {
			a["to_turn"] = *toTurn
		}
		out, err := c.call(route.Full, "bio_session_show", a)
		if err != nil {
			return nil, err
		}
		res := out.(bio.SessionShowResult)
		var b strings.Builder
		if res.Session != nil {
			fmt.Fprintf(&b, "session: %s (%d turns, %d linked entries)\n", res.Session.SessionID, res.Session.TurnCount, res.Session.LinkedEntries)
			if res.Session.Title != "" {
				fmt.Fprintf(&b, "title:   %s\n", res.Session.Title)
			}
			if res.Session.Topic != "" {
				fmt.Fprintf(&b, "topic:   %s\n", res.Session.Topic)
			}
			if res.Session.Scope != "" {
				fmt.Fprintf(&b, "scope:   %s\n", res.Session.Scope)
			}
			if len(res.Session.Models) > 0 || res.Session.Harness != "" || res.Session.Machine != "" {
				lin := bio.FormatLineage("", strings.Join(res.Session.Models, ","), res.Session.Harness, res.Session.Machine)
				if lin != "" {
					fmt.Fprintf(&b, "lineage: %s\n", lin)
				}
			}
		}
		for _, t := range res.Turns {
			agent := ""
			if t.Agent != "" {
				agent = "/" + t.Agent
			}
			lin := t.LineageTag()
			if lin != "" {
				lin = " " + lin
			}
			fmt.Fprintf(&b, "\n#%d [%s] %s (%s%s)%s\n", t.TurnSeq, t.Timestamp, t.Role, t.Actor, agent, lin)
			if t.Summary != "" {
				fmt.Fprintf(&b, "summary: %s\n", t.Summary)
			}
			if len(t.EvidenceRefs) > 0 {
				fmt.Fprintf(&b, "refs:    %s\n", strings.Join(t.EvidenceRefs, ", "))
			}
			b.WriteString(t.Content)
			if !strings.HasSuffix(t.Content, "\n") {
				b.WriteByte('\n')
			}
		}
		return humanText{b.String(), res}, nil

	case "search":
		fs := c.flags("session search")
		query := fs.String("query", "", "search query")
		sessionID := fs.String("session-id", "", "restrict to one session ID")
		role := fs.String("role", "", "user|assistant|tool|system|note")
		actorRole := fs.String("actor-role", "", "owner|coordinator|executor|reviewer|observer|guard|imported")
		model := fs.String("model", "", "model substring filter")
		scope := fs.String("scope", "", "scope filter (self|ops|project:<slug>)")
		topic := fs.String("topic", "", "topic filter")
		since := fs.String("since", "", "RFC 3339 lower bound")
		until := fs.String("until", "", "RFC 3339 upper bound")
		limit := fs.Int("limit", 10, "1..50")
		ctxTurns := fs.Int("context", 1, "context turns before/after each hit (0..5)")
		if err := c.parseFlags(fs, rest, true); err != nil {
			return nil, err
		}
		if *query == "" && fs.NArg() > 0 {
			*query = strings.Join(fs.Args(), " ")
		} else if fs.NArg() > 0 {
			return nil, usage("unexpected argument %q", fs.Arg(0))
		}
		if strings.TrimSpace(*query) == "" {
			return nil, usage("session search requires --query or a positional query")
		}
		a := map[string]any{"query": *query, "limit": *limit, "context_turns": *ctxTurns}
		if *sessionID != "" {
			a["session_id"] = *sessionID
		}
		if *role != "" {
			a["role"] = *role
		}
		if *actorRole != "" {
			a["actor_role"] = *actorRole
		}
		if *model != "" {
			a["model"] = *model
		}
		if *scope != "" {
			a["scope"] = *scope
		}
		if *topic != "" {
			a["topic"] = *topic
		}
		if *since != "" {
			a["since"] = *since
		}
		if *until != "" {
			a["until"] = *until
		}
		out, err := c.call(route.Full, "bio_session_search", a)
		if err != nil {
			return nil, err
		}
		page := out.(bio.SessionSearchPage)
		var b strings.Builder
		if len(page.Hits) == 0 {
			fmt.Fprintf(&b, "no session hits for %q\n", page.Query)
		} else {
			fmt.Fprintf(&b, "%d hit(s) (showing %d) for %q\n", page.TotalHits, len(page.Hits), page.Query)
			renderSessionHits(&b, page.Hits)
		}
		return humanText{b.String(), page}, nil

	case "append":
		rest, dash := dashArg(rest)
		fs := c.flags("session append")
		sessionID := fs.String("session-id", "", "session ID (4..96 chars)")
		role := fs.String("role", "", "user|assistant|tool|system|note")
		text := fs.String("text", "", "turn content")
		textFile := fs.String("text-file", "", "turn content file or - for stdin")
		key := fs.String("idempotency-key", "", "idempotency key")
		ts := fs.String("timestamp", "", "RFC 3339 timestamp (defaults to now UTC)")
		actor := fs.String("actor", "", "actor name")
		agent := fs.String("agent", "", "agent identifier (e.g. antigravity, codex, claude)")
		actorRole := fs.String("actor-role", "", "owner|coordinator|executor|reviewer|observer|guard|imported")
		model := fs.String("model", "", "exact model identifier")
		harnessName := fs.String("harness", "", "client harness identifier")
		machine := fs.String("machine", "", "origin machine name")
		voice := fs.String("voice", "", "owner-direct|likely-owner|written|voice-confirmed|dispatched")
		scope := fs.String("scope", "", "scope (self|ops|project:<slug>)")
		title := fs.String("title", "", "session title")
		topic := fs.String("topic", "", "kebab-case topic")
		tags := fs.String("tags", "", "comma separated tags")
		summary := fs.String("summary", "", "single-line compact summary")
		evidence := fs.String("evidence", "", "comma separated evidence refs")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		if *sessionID == "" || *role == "" {
			return nil, usage("session append requires --session-id and --role")
		}
		content, err := c.readText(*text, *textFile, dash)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(content) == "" {
			return nil, usage("session append requires --text, --text-file, or stdin (-)")
		}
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
		sessProv := "told:human"
		if !c.isStdinTTY() {
			sessProv = "told:agent"
		}
		receipt, err := c.svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
			SessionID:      *sessionID,
			Role:           *role,
			Content:        content,
			IdempotencyKey: *key,
			Timestamp:      *ts,
			Provenance:     sessProv,
			Actor:          *actor,
			Agent:          *agent,
			ActorRole:      *actorRole,
			Model:          *model,
			Harness:        *harnessName,
			Machine:        *machine,
			Voice:          *voice,
			Scope:          *scope,
			Title:          *title,
			Topic:          *topic,
			Tags:           splitList(*tags),
			Summary:        *summary,
			EvidenceRefs:   splitList(*evidence),
			Channel:        "cli",
		})
		if err != nil {
			return nil, err
		}
		state := "appended"
		if receipt.Replayed {
			state = "replayed"
		}
		return humanText{fmt.Sprintf("%s %s (%s, redactions: %d)\n", state, receipt.Ref, receipt.TurnID, receipt.RedactionCount), receipt}, nil
	}
	return nil, usage("session list|show|search|append")
}

func renderSessionHits(b *strings.Builder, hits []bio.SessionSearchHit) {
	for _, h := range hits {
		prefix := h.Ref
		if h.EntityHandle != "" {
			prefix = h.EntityHandle + " " + prefix
		}
		title := ""
		if h.Title != "" {
			title = fmt.Sprintf(" %q", h.Title)
		}
		lin := bio.FormatLineage(h.ActorRole, h.Model, h.Harness, h.Machine)
		if lin != "" {
			lin = " " + lin
		}
		fmt.Fprintf(b, "- %s [%s %s score=%.2f]%s%s\n", prefix, h.Timestamp, h.Role, h.Score, lin, title)
		if len(h.MatchedTerms) > 0 {
			fmt.Fprintf(b, "  terms: %s\n", strings.Join(h.MatchedTerms, ", "))
		}
		fmt.Fprintf(b, "  snippet: %s\n", h.Snippet)
		for _, ct := range h.Context {
			mark := " "
			if ct.IsTarget {
				mark = ">"
			}
			line := strings.ReplaceAll(ct.Content, "\n", " ")
			if len(line) > 200 {
				line = bio.LimitUTF8(line, 197) + "…"
			}
			fmt.Fprintf(b, "  %s #%d [%s] %s\n", mark, ct.TurnSeq, ct.Role, line)
		}
	}
}

func (c *cli) cmdTrace(args []string) (any, error) {
	fs := c.flags("trace")
	target := fs.String("target", "", "entry:<id>, k-<id>, law:<id>, L-<id>, or session:<id>[#turn:<seq>[-<end>]]")
	ctxTurns := fs.Int("context", 1, "context turns around cited session turns (0..5)")
	suggest := fs.Bool("suggest-sessions", false, "suggest related sessions (auto-enabled when entry or law has no session: evidence)")
	if err := c.parseFlags(fs, args, true); err != nil {
		return nil, err
	}
	suggestSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "suggest-sessions" {
			suggestSet = true
		}
	})
	if *target == "" && fs.NArg() > 0 {
		*target = fs.Arg(0)
		if fs.NArg() > 1 {
			return nil, usage("unexpected argument %q", fs.Arg(1))
		}
	} else if fs.NArg() > 0 {
		return nil, usage("unexpected argument %q", fs.Arg(0))
	}
	if strings.TrimSpace(*target) == "" {
		return nil, usage("usage: sula-bio trace <entry:id|k-id|law:id|L-id|session:id[#turn:n]> [--context N] [--suggest-sessions]")
	}
	a := map[string]any{"target": *target, "context_turns": *ctxTurns}
	if suggestSet {
		a["suggest_sessions"] = *suggest
	}
	out, err := c.call(route.Full, "bio_trace", a)
	if err != nil {
		return nil, err
	}
	res := out.(bio.TraceResult)
	return humanText{renderTrace(res), res}, nil
}

func renderTrace(res bio.TraceResult) string {
	var b strings.Builder
	writeEntries := func(heading string, list []bio.TraceEntrySummary) {
		if len(list) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n## %s\n", heading)
		for _, e := range list {
			sup := ""
			if e.Superseded {
				sup = " [superseded]"
			}
			lin := bio.FormatLineage(e.ActorRole, e.Model, e.Harness, e.Machine)
			if lin != "" {
				lin = " " + lin
			}
			fmt.Fprintf(&b, "- %s [%s/%s] %s (%s)%s%s\n", e.ID, e.Kind, e.Topic, e.Title, e.RecordedAt, lin, sup)
		}
	}
	writeLaws := func(laws []bio.StandingLaw) {
		if len(laws) == 0 {
			return
		}
		b.WriteString("\n## Related Laws\n")
		for _, r := range laws {
			fmt.Fprintf(&b, "- [%s] %s [law:%s]\n", r.Scope, r.Text, r.ID)
		}
	}
	writeTurns := func(turns []bio.SessionContextTurn) {
		for _, t := range turns {
			mark := " "
			if t.IsTarget {
				mark = ">"
			}
			lin := bio.FormatLineage(t.ActorRole, t.Model, t.Harness, t.Machine)
			if lin != "" {
				lin = " " + lin
			}
			fmt.Fprintf(&b, "%s #%d [%s] %s (%s)%s:\n", mark, t.TurnSeq, t.Timestamp, t.Role, t.Actor, lin)
			for _, line := range strings.Split(t.Content, "\n") {
				fmt.Fprintf(&b, "    %s\n", line)
			}
		}
	}

	writeSessionEvidence := func() {
		if len(res.SessionEvidence) > 0 {
			b.WriteString("\n## Session Evidence\n")
			for _, ev := range res.SessionEvidence {
				title := ""
				if ev.Title != "" {
					title = fmt.Sprintf(" %q", ev.Title)
				}
				fmt.Fprintf(&b, "### %s%s\n", ev.Ref, title)
				if ev.Missing {
					fmt.Fprintf(&b, "  (unavailable: %s)\n", ev.Error)
					continue
				}
				writeTurns(ev.Turns)
			}
		}
		if len(res.SuggestedSessions) > 0 {
			b.WriteString("\n## Suggested Sessions (unconfirmed candidates, not formal evidence)\n")
			renderSessionHits(&b, res.SuggestedSessions)
		}
	}

	if res.Direction == "entry" && res.Entry != nil {
		b.WriteString("## Entry\n")
		renderRecallEntryFull(&b, *res.Entry)
		writeEntries("Supersedes Chain (Predecessors)", res.Predecessors)
		writeEntries("Superseded By (Successors)", res.Successors)
		writeEntries("Additional Parents", res.AdditionalParents)
		writeEntries("Conflicts With", res.ConflictsWith)
		writeEntries("Resolves", res.Resolves)
		writeEntries("Resolved By", res.ResolvedBy)
		if res.Annotates != nil {
			writeEntries("Annotates", []bio.TraceEntrySummary{*res.Annotates})
		}
		writeEntries("Annotations", res.Annotations)
		writeEntries("Evidence Entries", res.EvidenceEntries)
		writeEntries("Referenced By", res.ReferencedBy)
		writeLaws(res.RelatedLaws)
		writeSessionEvidence()
		return b.String()
	}

	if res.Direction == "law" && res.Law != nil {
		fmt.Fprintf(&b, "## Law Trace: %s\n", res.Law.LawID)
		fmt.Fprintf(&b, "status:   %s (scope=%s, enforced=%t)\n", res.Law.Status, res.Law.Scope, res.Law.Enforced)
		if res.Law.ExpectRev != "" {
			fmt.Fprintf(&b, "rev:      %s\n", res.Law.ExpectRev)
		}
		if len(res.Law.Heads) > 0 {
			fmt.Fprintf(&b, "heads:    %s\n", strings.Join(res.Law.Heads, ", "))
		}
		for _, txt := range res.Law.Texts {
			fmt.Fprintf(&b, "text:     %s\n", txt)
		}
		if len(res.LawEvents) > 0 {
			fmt.Fprintf(&b, "\n## Law History (%d)\n", len(res.LawEvents))
			for _, ev := range res.LawEvents {
				state := "enforced"
				if !ev.Enforced {
					state = "proposal"
				}
				shortHash := ev.EventHash
				if len(shortHash) > 19 {
					shortHash = shortHash[:19]
				}
				fmt.Fprintf(&b, "- [%s] %s (%s) at=%s by=%s\n", ev.Op, shortHash, state, ev.At, ev.By)
				if ev.Text != "" {
					fmt.Fprintf(&b, "  text: %s\n", ev.Text)
				}
				if ev.Why != "" {
					fmt.Fprintf(&b, "  why:  %s\n", ev.Why)
				}
				if len(ev.Parents) > 0 {
					fmt.Fprintf(&b, "  parents: %s\n", strings.Join(ev.Parents, ", "))
				}
				if len(ev.SourceRefs) > 0 {
					fmt.Fprintf(&b, "  source_refs: %s\n", strings.Join(ev.SourceRefs, ", "))
				}
			}
		}
		writeEntries("Related Entries", res.RelatedEntries)
		writeSessionEvidence()
		return b.String()
	}

	// Direction B: session -> turns + derived entries + related laws.
	fmt.Fprintf(&b, "## Session Trace: %s\n", res.Target)
	if res.Session != nil {
		fmt.Fprintf(&b, "session: %s (%d turns, %d linked entries)\n", res.Session.SessionID, res.Session.TurnCount, res.Session.LinkedEntries)
		if res.Session.Title != "" {
			fmt.Fprintf(&b, "title:   %s\n", res.Session.Title)
		}
		if res.Session.Topic != "" {
			fmt.Fprintf(&b, "topic:   %s\n", res.Session.Topic)
		}
	}
	if len(res.SessionTurns) > 0 {
		b.WriteString("\n## Turns\n")
		writeTurns(res.SessionTurns)
	}
	writeEntries("Derived Entries", res.DerivedEntries)
	writeLaws(res.RelatedLaws)
	return b.String()
}

var harnessLookPathOverride func(string) (string, error)

func (c *cli) cmdSetup(args []string) (any, error) {
	fs := c.flags("setup")
	dry := fs.Bool("dry-run", false, "preview detected clients and actions without writing")
	only := fs.String("only", "", "comma separated harnesses (agy,claude,codex,hermes)")
	detach := fs.Bool("detach", false, "remove managed Sula Bio hooks from detected harnesses")
	initHost := fs.Bool("init-host", false, "initialize the local @host ledger (~/.sula-bio) if missing")
	timer := fs.Bool("timer", false, "generate non-daemon hourly OS scheduled timer running `sula-bio harvest --due`")
	printOnly := fs.Bool("print", false, "print generated timer definition without writing files")
	targetOS := fs.String("os", "", "target OS for --timer (darwin|linux|windows; defaults to current OS)")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	env, err := harness.DefaultEnv()
	if err != nil {
		return nil, err
	}
	if harnessLookPathOverride != nil {
		env.LookPath = harnessLookPathOverride
	}
	if *timer {
		plan, err := capture.BuildTimerPlan(*targetOS, "", env.HomeDir)
		if err != nil {
			return nil, err
		}
		if !*dry && !*printOnly {
			if err := capture.WriteTimerPlan(&plan); err != nil {
				return nil, err
			}
		}
		var b strings.Builder
		mode := "written"
		if *dry || *printOnly {
			mode = "preview"
		}
		fmt.Fprintf(&b, "sula-bio setup --timer (%s, %s, %s)\ncommand: %s\n", plan.OS, plan.Mechanism, mode, plan.Command)
		for _, art := range plan.Artifacts {
			fmt.Fprintf(&b, "--- %s ---\n%s", art.Path, art.Content)
			if !strings.HasSuffix(art.Content, "\n") {
				b.WriteByte('\n')
			}
		}
		fmt.Fprintf(&b, "activate: %s\n", plan.InstallHint)
		return humanText{b.String(), plan}, nil
	}
	rep, err := harness.RunSetup(env, harness.SetupOptions{
		Only:   splitList(*only),
		DryRun: *dry,
		Detach: *detach,
	})
	if err != nil {
		return nil, err
	}
	if !*dry && !*detach {
		cfgDir := strings.TrimSpace(os.Getenv("SULA_BIO_CONFIG"))
		_ = route.EnsureDefaultHostLinks(cfgDir, env.HomeDir)
	}
	if *initHost && !*detach {
		hostPath := filepath.Join(env.HomeDir, ".sula-bio")
		hi := &harness.HostInitStatus{Path: hostPath, DryRun: *dry}
		if h, openErr := store.OpenHome(hostPath, false, env.HomeDir); openErr == nil {
			if cfg, cfgErr := bio.LoadConfigV3(h.Root()); cfgErr == nil {
				hi.Existed = true
				hi.EntityID = cfg.EntityID
			}
			h.Close()
		}
		if !hi.Existed {
			if *dry {
				hi.Note = "would initialize @host ledger at " + hostPath
			} else {
				noGit := false
				if _, gErr := safeexec.LookPath("git"); gErr != nil {
					noGit = true
				}
				cfg := bio.ConfigV3{
					EntityKind: "machine",
					AttachedTo: bio.Attachment{Type: "proxy"},
					Policy:     bio.DefaultPolicy(),
				}
				created, initErr := c.svc.InitializeV3(c.ctx, hostPath, cfg, noGit)
				if initErr != nil {
					return nil, initErr
				}
				hi.Created = true
				hi.EntityID = created.EntityID
				if h, openErr := store.OpenHome(hostPath, true, env.HomeDir); openErr == nil {
					_, _ = observe.ObserveSubject(c.ctx, c.svc, h, created, true, true, false)
					h.Close()
				}
			}
		}
		rep.HostInit = hi
	}

	var b strings.Builder
	modeLabel := rep.Action
	if rep.DryRun {
		modeLabel += " (dry-run)"
	}
	fmt.Fprintf(&b, "sula-bio setup: %s · detected=%d changed=%d\n", modeLabel, rep.Detected, rep.Changed)
	if rep.HostInit != nil {
		switch {
		case rep.HostInit.Created:
			fmt.Fprintf(&b, "host @host: initialized %s (%s)\n", rep.HostInit.Path, rep.HostInit.EntityID)
		case rep.HostInit.Existed:
			fmt.Fprintf(&b, "host @host: already initialized at %s (%s)\n", rep.HostInit.Path, rep.HostInit.EntityID)
		default:
			fmt.Fprintf(&b, "host @host: %s\n", rep.HostInit.Note)
		}
	}
	for _, item := range rep.Items {
		if !item.Detected {
			fmt.Fprintf(&b, "  %-8s not_detected (skipped)\n", item.Harness)
			continue
		}
		if item.Error != "" {
			fmt.Fprintf(&b, "  %-8s error: %s\n", item.Harness, item.Error)
			continue
		}
		status := fmt.Sprintf("%s -> %s", item.StateBefore, item.StateAfter)
		if !item.Changed {
			status += " (unchanged)"
		}
		mcpTag := ""
		if !rep.DryRun || !*detach {
			if !*detach {
				if item.MCPConfigured {
					mcpTag = " [mcp:ok]"
				} else if item.MCPHint != "" {
					if rep.DryRun && (item.Harness == "agy" || item.Harness == "codex") {
						mcpTag = " [mcp:pending]"
					} else {
						mcpTag = " [mcp:manual]"
					}
				}
			}
		}
		fmt.Fprintf(&b, "  %-8s %s%s\n", item.Harness, status, mcpTag)
		for _, f := range item.Files {
			fmt.Fprintf(&b, "    file: %s\n", f)
		}
		for _, n := range item.Notes {
			if strings.HasPrefix(n, "MCP guidance") && item.MCPHint != "" {
				continue
			}
			fmt.Fprintf(&b, "    note: %s\n", n)
		}
		if item.MCPHint != "" && !*detach {
			fmt.Fprintf(&b, "    mcp:  %s\n", item.MCPHint)
		}
	}
	if rep.Detected == 0 {
		b.WriteString("  no supported agent harnesses detected in HOME or PATH\n")
	}
	if rep.HookScript != "" && !*detach {
		fmt.Fprintf(&b, "hook script: %s\n", rep.HookScript)
		if rep.HookHint != "" {
			fmt.Fprintf(&b, "hook hint:   %s\n", rep.HookHint)
		}
	}
	return humanText{b.String(), rep}, nil
}

// Keep os referenced if needed for future platform checks.
var _ = os.ErrNotExist
