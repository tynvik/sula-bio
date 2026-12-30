// Command sula-bio is the Sula Bio CLI: entity ledgers, standing laws,
// observation, guard proposals and the stdio MCP server.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/capture"
	"github.com/tynvik/sula-bio/internal/doctor"
	"github.com/tynvik/sula-bio/internal/guard"
	"github.com/tynvik/sula-bio/internal/harness"
	"github.com/tynvik/sula-bio/internal/mcp"
	"github.com/tynvik/sula-bio/internal/observe"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
	"github.com/tynvik/sula-bio/internal/trust"
	"github.com/tynvik/sula-bio/internal/upgrade"
)

var (
	version    = "1.0.0-dev"
	releaseSeq = "0"
)

func main() {
	upgrade.CleanupOldBinary("")
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// globals are accepted anywhere on the command line.
type globals struct {
	home, entity string
	entitySet    bool
	here         bool
	roots        []string
	noRefresh    bool
	json         bool
	timeout      time.Duration
	timeoutSet   bool
}

type cli struct {
	g          globals
	subcmd     string
	stdin      io.Reader
	stdout     io.Writer
	stderr     io.Writer
	svc        *bio.Service
	ctx        context.Context
	stdinIsTTY func() bool
	damage     map[string][]bio.DamagedRecord
}

func (c *cli) isStdinTTY() bool {
	if c.stdinIsTTY != nil {
		return c.stdinIsTTY()
	}
	if f, ok := c.stdin.(*os.File); ok && f != nil {
		return fileIsTTY(f)
	}
	return false
}

func (c *cli) cliChannel() string {
	if c.isStdinTTY() {
		return "cli"
	}
	return "cli-noninteractive"
}

type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

func usage(format string, args ...any) error { return usageError{fmt.Sprintf(format, args...)} }

const (
	defaultInteractiveTimeout = 5 * time.Second
	defaultBatchTimeout       = 5 * time.Minute
)

func defaultTimeoutForCommand(sub string) time.Duration {
	switch sub {
	case "onboard", "harvest", "ingest", "reattribute", "index", "doctor", "purge", "bundle", "upgrade", "recover", "archaeology", "views", "migrate", "link", "spool":
		return defaultBatchTimeout
	case "world":
		return 30 * time.Second
	default:
		return defaultInteractiveTimeout
	}
}

func extractGlobals(args []string) (globals, []string, error) {
	g := globals{timeout: defaultInteractiveTimeout}
	var rest []string
	value := func(i *int, name string) (string, error) {
		a := args[*i]
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v, nil
		}
		if *i+1 >= len(args) {
			return "", usage("%s requires a value", name)
		}
		*i++
		return args[*i], nil
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		name, _, _ := strings.Cut(a, "=")
		var err error
		switch name {
		case "--home":
			g.home, err = value(&i, name)
		case "--entity":
			g.entity, err = value(&i, name)
			g.entitySet = true
		case "--root":
			var v string
			v, err = value(&i, name)
			g.roots = append(g.roots, v)
		case "--timeout":
			var v string
			if v, err = value(&i, name); err == nil {
				g.timeout, err = time.ParseDuration(v)
				g.timeoutSet = true
			}
		case "--here":
			g.here = true
		case "--no-refresh":
			g.noRefresh = true
		case "--json":
			g.json = true
		default:
			rest = append(rest, a)
		}
		if err != nil {
			return g, nil, err
		}
	}
	return g, rest, nil
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runWithTTY(args, stdin, stdout, stderr, nil)
}

func runWithTTY(args []string, stdin io.Reader, stdout, stderr io.Writer, isTTY func() bool) int {
	g, rest, err := extractGlobals(args)
	if err != nil {
		fmt.Fprintf(stderr, "sula-bio: %v\n", err)
		return 2
	}
	if len(rest) == 0 {
		printUsage(stdout)
		return 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), shutdownSignals()...)
	defer stop()
	sigWatchDone := make(chan struct{})
	defer close(sigWatchDone)
	go func() {
		select {
		case <-ctx.Done():
			stop()
		case <-sigWatchDone:
		}
	}()
	c := &cli{g: g, stdin: stdin, stdout: stdout, stderr: stderr, svc: &bio.Service{}, ctx: ctx, stdinIsTTY: isTTY}
	sub, subArgs := rest[0], rest[1:]
	c.subcmd = sub
	if !g.timeoutSet {
		g.timeout = defaultTimeoutForCommand(sub)
		c.g.timeout = g.timeout
	}
	commands := map[string]func([]string) (any, error){
		"onboard": c.cmdOnboard,
		"init":    c.cmdInit, "context": c.cmdContext, "register": c.cmdRegister, "unregister": c.cmdUnregister,
		"hide": c.cmdHide, "unhide": c.cmdUnhide,
		"rebind": c.cmdRebind, "peer": c.cmdPeer, "link": c.cmdLink, "unlink": c.cmdUnlink, "link-workspace": c.cmdLinkWorkspace,
		"describe": c.cmdDescribe, "live": c.cmdLive, "probe": c.cmdLive,
		"observe": c.cmdObserve, "archaeology": c.cmdArchaeology, "tell": c.cmdTell, "note": c.cmdNote,
		"infer": c.cmdInfer, "correct": c.cmdCorrect, "resolve": c.cmdResolve, "annotate": c.cmdAnnotate,
		"amend": c.cmdAmend, "distill": c.cmdDistill, "bench": c.cmdBench, "migrate": c.cmdMigrate,
		"signal": c.cmdSignal, "recall": c.cmdRecall, "world": c.cmdWorld, "associate": c.cmdAssociate,
		"harvest": c.cmdHarvest, "ingest": c.cmdIngest, "reattribute": c.cmdReattribute, "spool": c.cmdSpool, "run": c.cmdRun,
		"index": c.cmdIndex, "session": c.cmdSession, "trace": c.cmdTrace,
		"laws": c.cmdLaws, "proposals": c.cmdProposals, "guard": c.cmdGuard, "purge": c.cmdPurge,
		"views": c.cmdViews, "redact": c.cmdRedact, "topics": c.cmdTopics, "status": c.cmdStatus,
		"doctor": c.cmdDoctor, "recover": c.cmdRecover, "journal": c.cmdJournal,
		"setup": c.cmdSetup, "attach": c.cmdAttach, "detach": c.cmdDetach,
		"trust": c.cmdTrust, "controllers": c.cmdControllers, "bundle": c.cmdBundle,
		"upgrade": c.cmdUpgrade, "release-manifest": c.cmdReleaseManifest, "release-keygen": c.cmdReleaseKeygen,
	}
	switch sub {
	case "-h", "--help":
		if slices.Contains(subArgs, "--all") || slices.Contains(subArgs, "all") {
			printUsageAll(stdout)
		} else {
			printUsage(stdout)
		}
		return 0
	case "help":
		if len(subArgs) == 0 {
			printUsage(stdout)
			return 0
		}
		target := subArgs[0]
		if target == "--all" || target == "all" || target == "-a" {
			printUsageAll(stdout)
			return 0
		}
		helpArgs := append(slices.Clone(subArgs[1:]), "--help")
		switch target {
		case "version":
			fmt.Fprintln(stdout, "Usage: sula-bio version [--json]")
			return 0
		case "mcp":
			return c.exit(c.cmdMCP(helpArgs))
		}
		if fn, ok := commands[target]; ok {
			_, err := fn(helpArgs)
			return c.exit(err)
		}
		fmt.Fprintf(stderr, "sula-bio: unknown command %q\n", target)
		printUsage(stderr)
		return 2
	case "version", "--version", "-v":
		seq, _ := strconv.ParseInt(strings.TrimSpace(releaseSeq), 10, 64)
		if g.json {
			c.emit(map[string]any{
				"version":     version,
				"release_seq": seq,
				"standard":    "sula-bio/standard@1",
			})
		} else if seq > 0 {
			fmt.Fprintf(stdout, "sula-bio %s (release_seq=%d)\n", version, seq)
		} else {
			fmt.Fprintf(stdout, "sula-bio %s\n", version)
		}
		return 0
	case "mcp":
		return c.exit(c.cmdMCP(subArgs))
	}
	fn, ok := commands[sub]
	if !ok {
		fmt.Fprintf(stderr, "sula-bio: unknown command %q\n", sub)
		printUsage(stderr)
		return 2
	}
	result, err := fn(subArgs)
	if err != nil {
		return c.exit(err)
	}
	if sub != "doctor" && sub != "recover" {
		c.damage = bio.AllSeriousDamage()
		for ledger, list := range c.damage {
			fmt.Fprintf(stderr, "%s\n%s", ledger, bio.FormatDamage(list))
		}
	}
	if code, ok := result.(exitResult); ok {
		c.emit(code.value)
		return code.code
	}
	c.emit(result)
	return 0
}

type exitResult struct {
	value any
	code  int
}

func (c *cli) emit(v any) {
	if v == nil {
		return
	}
	if c.g.json {
		enc := json.NewEncoder(c.stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(c.withDamage(v))
		return
	}
	switch t := v.(type) {
	case string:
		fmt.Fprint(c.stdout, t)
		if !strings.HasSuffix(t, "\n") {
			fmt.Fprintln(c.stdout)
		}
	case humanText:
		fmt.Fprint(c.stdout, t.text)
	default:
		raw, _ := json.MarshalIndent(v, "", "  ")
		fmt.Fprintln(c.stdout, string(raw))
	}
}

// withDamage adds a "damaged" list to JSON object output, so a script that only
// reads stdout still learns that records were left out.
func (c *cli) withDamage(v any) any {
	if len(c.damage) == 0 {
		return v
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil || obj["damaged"] != nil {
		return v
	}
	var all []bio.DamagedRecord
	for _, list := range c.damage {
		all = append(all, list...)
	}
	if obj["damaged"], err = json.Marshal(all); err != nil {
		return v
	}
	return obj
}

// humanText carries a pre-rendered human form while --json emits data.
type humanText struct {
	text string
	data any
}

func (h humanText) MarshalJSON() ([]byte, error) { return json.Marshal(h.data) }

func exitCode(code string) int {
	switch code {
	case "E_ENTITY_REQUIRED", "E_INVALID_REQUEST", "E_INVALID_INPUT", "E_INVALID_URI", "E_PROVENANCE", "E_INVALID_TIME", "E_BUDGET",
		"E_GUARD_SCHEMA", "E_GUARD_CHOICE", "E_ENTITY_NOT_FOUND", "E_ENTITY_AMBIGUOUS", "E_HERE_AMBIGUOUS", "E_TENANT_ISOLATION",
		"E_PROFILE_FORBIDDEN", "E_GUARD_FORBIDDEN",
		"E_PEER_UNAUTHORIZED", "E_PEER_READONLY", "E_READONLY_CROSS_ENTITY",
		"E_INSECURE_UPGRADE_URL", "E_UNSUPPORTED_PLATFORM", "E_INVALID_MANIFEST":
		return 2
	case "E_IDEMPOTENCY_CONFLICT", "E_IDEMPOTENCY_VERSION", "E_EXPECT_HEAD", "E_EXPECT_REV", "E_LAWS_FORK", "E_LAWS_CYCLE", "E_LAWS_CONTESTED", "E_SUPERSEDE_FORK", "E_CURSOR_STALE",
		"E_CURSOR_MISMATCH", "E_PROPOSAL_ALREADY_DECIDED", "E_SCHEMA_MIGRATION_REQUIRED", "E_FORMAT_TOO_OLD", "E_FORMAT_TOO_NEW", "E_FORMAT_INVALID", "E_FORMAT_READONLY_DOWNGRADE",
		"E_UNSUPPORTED_CRIT", "E_UNSUPPORTED_CRIT_WRITE", "E_ENTITY_IDENTITY_INVALID", "E_IDENTITY_COPIED", "E_ERASED", "E_UNAUTHORIZED_PURGE", "E_DETACHED_HEAD", "E_ENTITY_READONLY_ROLE",
		"E_ENTITY_DUPLICATE_PRIMARY", "E_GUARD_QUOTA", "E_GUARD_STALE", "E_FS_READONLY", "E_FS_NO_POSIX_PERMS", "E_FS_UNSAFE", "E_ENTITY_CHANGED", "E_ENTITY_OFFLINE",
		"E_LAWS_CORRUPT", "E_LAWS_DRIFT", "E_CORRUPT_ENTRY", "E_SESSION_CORRUPT", "E_REDACT_BLOCKLIST_UNSAFE", "E_SETGID_STRIPPED", "E_PERMISSION_MISMATCH",
		"E_BAD_SIGNATURE", "E_KEY_ROTATION_INVALID", "E_TRUST_UNAPPROVED", "E_CHECKSUM_MISMATCH", "E_VERIFY_BINARY_FAILED":
		return 3
	case "E_LOCKED", "E_LOCK_LOST":
		return 4
	}
	return 1
}

type cliErrorEnvelope struct {
	OK       bool           `json:"ok"`
	Code     string         `json:"code"`
	Message  string         `json:"message"`
	Detail   map[string]any `json:"detail,omitempty"`
	NextStep string         `json:"next_step,omitempty"`
}

// cliNextStepHint returns a deterministic static recovery command template ONLY
// for an explicit whitelist of recoverable error codes. Existence, cross-tenant,
// scope, and erasure errors (E_ERASED, E_ENTITY_NOT_FOUND, E_TENANT_ISOLATION,
// E_PEER_SCOPE_DENIED, etc.) ALWAYS return "" to preserve zero-oracle
// indistinguishability. Unsanitized detail or user paths are NEVER interpolated.
func cliNextStepHint(code, subcmd string) string {
	_ = subcmd
	switch code {
	case bio.ErrEntityRequired:
		return "sula-bio context"
	case bio.ErrHereAmbiguous:
		return "sula-bio --entity <id-or-dir> status"
	case bio.ErrExpectRev:
		return "sula-bio status --json"
	case bio.ErrLawsContested:
		return "sula-bio laws show"
	case bio.ErrDetachedHead:
		return "sula-bio journal status"
	case bio.ErrTrustUnapproved:
		return "sula-bio trust list"
	case bio.ErrFormatTooOld:
		return "sula-bio migrate --dry-run"
	case bio.ErrFSReadOnly:
		return "sula-bio doctor"
	default:
		return ""
	}
}

func (c *cli) exit(err error) int {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	var u usageError
	if errors.As(err, &u) {
		if c.g.json {
			c.emit(map[string]any{"ok": false, "code": "E_INVALID_REQUEST", "message": u.msg})
		} else {
			fmt.Fprintf(c.stderr, "sula-bio: %s\n", u.msg)
		}
		return 2
	}
	payload := bio.ErrorPayload(err)
	payload.Message = redact.Redact(payload.Message).Text
	hint := cliNextStepHint(payload.Code, c.subcmd)
	if c.g.json {
		c.emit(cliErrorEnvelope{
			OK:       false,
			Code:     payload.Code,
			Message:  payload.Message,
			Detail:   payload.Detail,
			NextStep: hint,
		})
	} else {
		fmt.Fprintf(c.stderr, "sula-bio: %s: %s\n", payload.Code, payload.Message)
		if len(payload.Detail) > 0 {
			raw, _ := json.Marshal(payload.Detail)
			fmt.Fprintf(c.stderr, "  detail: %s\n", raw)
		}
		if hint != "" {
			fmt.Fprintf(c.stderr, "  Next step: %s\n", hint)
		}
	}
	return exitCode(payload.Code)
}

func (c *cli) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("sula-bio "+name, flag.ContinueOnError)
	fs.SetOutput(c.stderr)
	return fs
}

func (c *cli) parseFlags(fs *flag.FlagSet, args []string, allowPositional bool) error {
	var buf bytes.Buffer
	fs.SetOutput(&buf)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = c.stdout.Write(buf.Bytes())
			return flag.ErrHelp
		}
		return usage("%v", err)
	}
	if !allowPositional && fs.NArg() != 0 {
		return usage("unexpected argument %q", fs.Arg(0))
	}
	return nil
}

func (c *cli) parse(fs *flag.FlagSet, args []string) error {
	return c.parseFlags(fs, args, false)
}

func isHelpArg(s string) bool {
	return s == "-h" || s == "--help" || s == "help"
}

func (c *cli) printGroupHelp(text string) (any, error) {
	fmt.Fprint(c.stdout, text)
	if !strings.HasSuffix(text, "\n") {
		fmt.Fprintln(c.stdout)
	}
	return nil, flag.ErrHelp
}

func (c *cli) session(profile route.Profile) (*route.Session, error) {
	return route.OpenSession(route.SessionOptions{Profile: profile, FlagHome: c.g.home, FlagHere: c.g.here, ExtraRoots: c.g.roots,
		SystemRoot: os.Getenv("SULA_BIO_SYSTEM_ROOT")})
}

func (c *cli) sessionDeferred(profile route.Profile) (*route.Session, error) {
	return route.OpenSession(route.SessionOptions{Profile: profile, FlagHome: c.g.home, FlagHere: c.g.here, ExtraRoots: c.g.roots,
		SystemRoot: os.Getenv("SULA_BIO_SYSTEM_ROOT"), DeferHydrate: true})
}

func (c *cli) engine(s *route.Session) *mcp.Engine {
	return &mcp.Engine{Session: s, Bio: c.svc, NoRefresh: c.g.noRefresh, Version: version}
}

func (c *cli) bindWrite() (*store.Home, route.BoundEntity, error) {
	s, err := c.session(route.Full)
	if err != nil {
		return nil, route.BoundEntity{}, err
	}
	target, err := s.CliWriteTarget(c.g.entity)
	if err != nil {
		return nil, route.BoundEntity{}, err
	}
	return s.BindWrite(target)
}

func (c *cli) bindRead() (*store.Home, route.BoundEntity, *route.Session, error) {
	s, err := c.session(route.Full)
	if err != nil {
		return nil, route.BoundEntity{}, nil, err
	}
	h, b, err := s.BindRead(c.g.entity)
	return h, b, s, err
}

func (c *cli) timeoutCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(c.ctx, c.g.timeout)
}

// readText resolves --text / --text-file / "-" (stdin).
func (c *cli) readText(text, file string, dash bool) (string, error) {
	switch {
	case file == "-" || dash && text == "" && file == "":
		raw, err := io.ReadAll(io.LimitReader(c.stdin, 4<<20+1))
		if len(raw) > 4<<20 {
			return "", usage("input exceeds 4 MiB")
		}
		return string(raw), err
	case file != "":
		raw, err := os.ReadFile(file)
		return string(raw), err
	}
	return text, nil
}

func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func dashArg(args []string) ([]string, bool) {
	if i := slices.Index(args, "-"); i >= 0 {
		return slices.Delete(slices.Clone(args), i, i+1), true
	}
	return args, false
}

// resolveInitEntityTarget translates an explicit --entity <path> passed to
// `sula-bio init` into its target ledger directory (<path>/.sula-bio, or <path>
// when already ending with .sula-bio) and workspace directory. Aliases (e.g. @host,
// @here, bare names) and conflicts with --home/--here/--system fail cleanly so
// init never silently falls back to $HOME/.sula-bio.
func resolveInitEntityTarget(rawEntity, cwd, userHome string) (targetLedger, workspaceDir string, err error) {
	s := strings.TrimSpace(rawEntity)
	if s == "" {
		return "", "", usage("--entity cannot be empty for init; use --home <dir> or sula-bio onboard")
	}
	if s == "*" || strings.HasPrefix(s, "@") || bio.IsEID2(s) {
		return "", "", usage("init does not accept entity alias %q; use --home <dir> or sula-bio onboard", s)
	}
	p := s
	if rest, ok := strings.CutPrefix(s, "path:"); ok {
		p = strings.TrimSpace(rest)
		if p == "" {
			return "", "", usage("init requires a non-empty path after path:; use --home <dir> or sula-bio onboard")
		}
	} else if !route.IsPathSelector(s) && !strings.ContainsAny(s, `/\`) && s != ".sula-bio" {
		return "", "", usage("init does not accept entity alias %q; pass a filesystem path, --home <dir>, or run sula-bio onboard", s)
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if userHome == "" {
			return "", "", usage("cannot expand ~ in --entity %q (user home unavailable); use --home <dir>", s)
		}
		if p == "~" {
			p = userHome
		} else {
			p = filepath.Join(userHome, p[2:])
		}
	}
	if !filepath.IsAbs(p) && !store.HasWindowsDrivePrefix(p) {
		p = filepath.Join(cwd, p)
	}
	abs, absErr := filepath.Abs(p)
	if absErr != nil {
		return "", "", absErr
	}
	abs = filepath.Clean(abs)
	if filepath.Base(abs) == ".sula-bio" {
		return abs, filepath.Dir(abs), nil
	}
	return filepath.Join(abs, ".sula-bio"), abs, nil
}

func (c *cli) cmdInit(args []string) (any, error) {
	fs := c.flags("init")
	kind := fs.String("kind", "", "entity kind")
	subject := fs.String("subject", "", "attached subject path")
	name := fs.String("name", "", "display name")
	role := fs.String("role", "", "free-form role attribute")
	roleKind := fs.String("role-kind", "primary", "primary|local_proxy|backup_readonly")
	system := fs.Bool("system", false, "system shared mode")
	group := fs.String("group", "", "shared group for --system")
	trusted := fs.Bool("trusted-git", false, "allow Git subprocesses for this subject")
	forkFrom := fs.String("fork-from", "", "create a new entity forked from a handle")
	why := fs.String("why", "", "reason for --fork-from")
	noArch := fs.Bool("no-archaeology", false, "skip bounded archaeology")
	noGit := fs.Bool("no-git", false, "skip git init of the ledger")
	ownGit := fs.Bool("own-git", false, "initialize a nested git repository even inside a parent git repo")
	bootstrap := fs.Bool("bootstrap", false, "run full onboarding pipeline (setup, bounded milestones, scoped transcript harvest, ore, Portrait v2)")
	noSetup := fs.Bool("no-setup", false, "with --bootstrap: skip local agent harness setup")
	maxCommits := fs.Int("max-commits", 20, "with --bootstrap: max Git commits scanned for milestones")
	harvestTimeout := fs.Duration("harvest-timeout", 20*time.Second, "with --bootstrap: bounded transcript harvest budget")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	if *noGit && *ownGit {
		return nil, usage("--no-git conflicts with --own-git")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	home, _ := os.UserHomeDir()
	var entityTarget, entityWorkspace string
	if c.g.entitySet || strings.TrimSpace(c.g.entity) != "" {
		if strings.TrimSpace(c.g.home) != "" {
			return nil, usage("--entity conflicts with --home; use --home <dir> or sula-bio onboard")
		}
		if c.g.here {
			return nil, usage("--entity conflicts with --here; use --home <dir> or sula-bio onboard")
		}
		if *system {
			return nil, usage("--entity conflicts with --system; use --home <dir> for --system init")
		}
		entityTarget, entityWorkspace, err = resolveInitEntityTarget(c.g.entity, cwd, home)
		if err != nil {
			return nil, err
		}
	}
	if *bootstrap {
		target := strings.TrimSpace(c.g.home)
		wsDir := cwd
		if entityTarget != "" {
			target = entityTarget
			wsDir = entityWorkspace
		} else if target == "" {
			target = filepath.Join(cwd, ".sula-bio")
		}
		k := strings.TrimSpace(*kind)
		if k == "" {
			k = "project"
		}
		return c.runOnboard(onboardOptions{
			TargetDir:      target,
			WorkspaceDir:   wsDir,
			Name:           strings.TrimSpace(*name),
			Kind:           k,
			NoSetup:        *noSetup,
			NoGit:          *noGit,
			OwnGit:         *ownGit,
			MaxCommits:     *maxCommits,
			HarvestTimeout: *harvestTimeout,
		})
	}
	deadline := time.Now().Add(5 * time.Second)
	target := c.g.home
	cfg := bio.ConfigV3{EntityKind: *kind, DisplayName: *name, RoleKind: *roleKind, Attributes: map[string]string{}}
	cfg.Policy = bio.DefaultPolicy()
	cfg.Policy.TrustedGit = *trusted
	switch {
	case c.g.here && (c.g.home != "" || *system):
		return nil, usage("--here conflicts with --home and --system")
	case entityTarget != "":
		target = entityTarget
		isHostEntity := false
		if home != "" && store.SamePath(target, filepath.Join(home, ".sula-bio")) {
			isHostEntity = true
		}
		if envHost := strings.TrimSpace(os.Getenv("SULA_BIO_HOST_HOME")); envHost != "" && store.SamePath(target, envHost) {
			isHostEntity = true
		}
		if sysRoot := store.DefaultSystemRoot(); sysRoot != "" && store.SamePath(target, sysRoot) {
			isHostEntity = true
		}
		if !isHostEntity && cfg.EntityKind != "machine" && cfg.EntityKind != "server" {
			cfg.LocalAttachment = true
			cfg.Policy.ReadRefresh = false
		}
	case c.g.here:
		target = filepath.Join(cwd, ".sula-bio")
		cfg.LocalAttachment = true
		cfg.Policy.ReadRefresh = false
		if cfg.EntityKind == "" {
			cfg.EntityKind = "directory"
			if _, err := os.Lstat(filepath.Join(cwd, ".git")); err == nil {
				cfg.EntityKind = "project"
			}
		}
	case *system:
		if target == "" {
			target = store.DefaultSystemRoot()
			if target == "" {
				return nil, usage("--system requires --home or SULA_BIO_SYSTEM_ROOT")
			}
		}
		cfg.Mode, cfg.Group = store.ModeSystem, *group
		if cfg.Group == "" {
			cfg.Group = store.DefaultSystemGroup()
		}
	case target == "":
		target = filepath.Join(home, ".sula-bio")
	}
	if cfg.EntityKind == "" {
		isHostTarget := *system || (c.g.home == "" && !c.g.here && entityTarget == "")
		if !isHostTarget && target != "" {
			if home != "" && store.SamePath(target, filepath.Join(home, ".sula-bio")) {
				isHostTarget = true
			}
			if envHost := strings.TrimSpace(os.Getenv("SULA_BIO_HOST_HOME")); envHost != "" && store.SamePath(target, envHost) {
				isHostTarget = true
			}
			if sysRoot := store.DefaultSystemRoot(); sysRoot != "" && store.SamePath(target, sysRoot) {
				isHostTarget = true
			}
		}
		if isHostTarget {
			cfg.EntityKind = "machine"
		} else {
			parentDir := filepath.Dir(target)
			if !*noGit {
				if _, err := os.Lstat(filepath.Join(parentDir, ".git")); err == nil {
					cfg.EntityKind = "project"
				}
			}
			if cfg.EntityKind == "" {
				cfg.EntityKind = "directory"
			}
		}
	}
	if cfg.DisplayName == "" && cfg.EntityKind != "machine" && cfg.EntityKind != "server" {
		base := *subject
		if base == "" {
			if c.g.here {
				base = cwd
			} else {
				base = filepath.Dir(target)
			}
		}
		cfg.DisplayName = filepath.Base(base)
	}
	if *role != "" {
		cfg.Attributes["role"] = *role
	}
	switch {
	case cfg.EntityKind == "machine" || cfg.EntityKind == "server":
		cfg.AttachedTo = bio.Attachment{Type: "proxy"}
	case *subject != "":
		abs, err := filepath.Abs(*subject)
		if err != nil {
			return nil, err
		}
		attPath := abs
		if cfg.LocalAttachment && cfg.EntityKind != "volume" && filepath.Clean(abs) == filepath.Clean(filepath.Dir(target)) {
			attPath = ".."
		}
		cfg.AttachedTo = bio.Attachment{Type: "path", Path: attPath}
		if cfg.EntityKind == "volume" {
			cfg.AttachedTo.Type = "volume"
		}
	case c.g.here || (entityTarget != "" && cfg.LocalAttachment):
		cfg.AttachedTo = bio.Attachment{Type: "path", Path: ".."}
	default:
		cfg.AttachedTo = bio.Attachment{Type: "proxy"}
	}
	if *forkFrom != "" {
		if strings.TrimSpace(*why) == "" {
			return nil, usage("--fork-from requires --why")
		}
		nowStr := time.Now().UTC().Format(time.RFC3339)
		if bio.IsEID2(*forkFrom) {
			cfg.ForkedFrom = &bio.ForkedFromV1{EntityID: *forkFrom, ForkedAt: nowStr, Why: strings.TrimSpace(*why)}
		} else {
			// Resolve handle/path via session to extract parent eid2.
			s, err := route.OpenSession(route.SessionOptions{Profile: route.Full, ExtraRoots: c.g.roots, SystemRoot: os.Getenv("SULA_BIO_SYSTEM_ROOT")})
			if err != nil {
				return nil, err
			}
			src, bound, err := s.BindRead(*forkFrom)
			if err != nil {
				return nil, err
			}
			srcCfg, cfgErr := bio.OpenConfig(src)
			src.Close()
			if cfgErr != nil {
				return nil, cfgErr
			}
			cfg.ForkedFrom = &bio.ForkedFromV1{EntityID: bound.EntityID, ForkedAt: nowStr, Why: strings.TrimSpace(*why)}
			if cfg.DisplayName == "" {
				cfg.DisplayName = srcCfg.DisplayName + " fork"
			}
			if *kind == "" {
				cfg.EntityKind = srcCfg.EntityKind
			}
		}
	}
	created, err := c.svc.InitializeV3WithOptions(c.ctx, target, cfg, bio.InitV3Options{NoGit: *noGit, OwnGit: *ownGit})
	if err != nil {
		return nil, err
	}
	abs, _ := filepath.Abs(target)
	result := map[string]any{"home": abs, "entity_id": created.EntityID, "entity_kind": created.EntityKind, "schema_version": created.SchemaVersion}
	h, err := store.OpenHome(abs, true, "")
	if err != nil {
		return result, nil
	}
	defer h.Close()
	if userHome, uhErr := os.UserHomeDir(); uhErr == nil {
		dataDir := strings.TrimSpace(os.Getenv("SULA_BIO_DATA"))
		if gs := h.GitState(); gs.IsGit && gs.GitCommonDir != "" {
			capture.RecordKnownGitDir(dataDir, userHome, gs.GitCommonDir)
		}
		if sp, spErr := capture.ResolveSpoolPaths(dataDir, userHome); spErr == nil {
			capture.BumpSpoolEpoch(sp)
		}
	}
	if obs, err := observe.ObserveSubject(c.ctx, c.svc, h, created, true, true, false); err == nil {
		result["observation"] = obs.EntryID
	} else {
		result["observation_error"] = bio.ErrorPayload(err).Message
	}
	var skipped []string
	if !*noArch {
		actx, cancel := context.WithDeadline(c.ctx, deadline)
		batches, err := observe.RunArchaeology(actx, c.svc, h, created, true, false, 200)
		cancel()
		n := 0
		for _, b := range batches {
			n += len(b.Items)
			if b.SkippedReason != "" {
				adapter := b.Next.Adapter
				if adapter == "" {
					adapter = "adapter"
				}
				skipped = append(skipped, adapter+": "+b.SkippedReason)
			}
		}
		result["archaeology_traces"] = n
		if len(skipped) > 0 {
			result["archaeology_skipped"] = skipped
		}
		if err != nil {
			result["archaeology_stopped"] = bio.ErrorPayload(err).Message
		}
	}
	var out strings.Builder
	fmt.Fprintf(&out, "initialized %s (%s %s)\n", abs, created.EntityKind, created.EntityID)
	for _, s := range skipped {
		fmt.Fprintf(&out, "note: archaeology skipped %s\n", s)
	}
	if stopped, ok := result["archaeology_stopped"].(string); ok && stopped != "" {
		fmt.Fprintf(&out, "note: archaeology stopped: %s\n", stopped)
	}
	return humanText{out.String(), result}, nil
}

func (c *cli) cmdContext(args []string) (any, error) {
	if err := c.parse(c.flags("context"), args); err != nil {
		return nil, err
	}
	s, err := c.session(route.Full)
	if err != nil {
		return nil, err
	}
	list := s.ListEntities()
	userHome := s.Options().UserHome
	cfgDir := strings.TrimSpace(os.Getenv("SULA_BIO_CONFIG"))
	if cfgDir == "" {
		cfgDir = store.DefaultConfigDir(userHome)
	}
	dataDir := strings.TrimSpace(os.Getenv("SULA_BIO_DATA"))
	if dataDir == "" {
		dataDir = store.DefaultDataDir(userHome)
	}
	health := capture.EvaluateCaptureHealth(cfgDir, dataDir, userHome, time.Now().UTC())
	var b strings.Builder
	if !health.Healthy && health.Line != "" {
		b.WriteString(health.Line)
		b.WriteByte('\n')
	}
	if len(list) == 0 {
		b.WriteString("No Sula Bio entities found in this session.\n")
		b.WriteString("Initialize a project ledger here:  sula-bio --here init\n")
		b.WriteString("Initialize a host ledger:          sula-bio init --kind machine\n")
	} else {
		for _, e := range list {
			state := "offline"
			if e.Online {
				state = "online"
			}
			fmt.Fprintf(&b, "%-12s %s %-10s fs=%-8s role=%s writable=%t %s %s\n", e.Handle, e.EntityID, e.EntityKind, e.FSType, e.RoleKind, e.Writable, state, e.Conflict)
		}
	}
	data := map[string]any{"entities": list, "default_read": s.DefaultRead()}
	if !health.Healthy {
		data["capture_health"] = health
	}
	return humanText{b.String(), data}, nil
}

func (c *cli) cmdRegister(args []string) (any, error) {
	fs := c.flags("register")
	alias := fs.String("alias", "", "alias")
	path := fs.String("path", "", "ledger path (alternative to --home)")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	if *path == "" {
		*path = c.g.home
	}
	if *alias == "" || *path == "" {
		return nil, usage("register requires --alias and --home")
	}
	abs, err := filepath.Abs(*path)
	if err != nil {
		return nil, err
	}
	h, err := store.OpenHome(abs, false, "")
	if err != nil {
		return nil, err
	}
	cfg, err := bio.OpenConfig(h)
	h.Close()
	if err != nil {
		return nil, err
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	if err := route.UpdateRegistration(dir, *alias, &route.Registration{Path: abs, EntityID: cfg.EntityID}); err != nil {
		return nil, err
	}
	return humanText{fmt.Sprintf("registered %s -> %s (%s)\n", *alias, abs, cfg.EntityID), map[string]any{"alias": *alias, "home": abs, "entity_id": cfg.EntityID}}, nil
}

func (c *cli) cmdUnregister(args []string) (any, error) {
	fs := c.flags("unregister")
	alias := fs.String("alias", "", "alias")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	if err := route.UpdateRegistration(dir, *alias, nil); err != nil {
		return nil, err
	}
	return humanText{fmt.Sprintf("unregistered %s\n", *alias), map[string]any{"alias": *alias, "removed": true}}, nil
}

func (c *cli) cmdRebind(args []string) (any, error) {
	fs := c.flags("rebind")
	alias := fs.String("alias", "", "alias to (re)register")
	newHome := fs.String("new-home", "", "new ledger path")
	subject := fs.String("subject", "", "new subject path (use '..' for local attachment parent)")
	trusted := fs.String("trusted-git", "", "true|false")
	readRefresh := fs.String("read-refresh", "", "true|false")
	primary := fs.Bool("mark-primary", false, "mark as primary")
	backup := fs.Bool("mark-backup", false, "mark as backup_readonly")
	why := fs.String("why", "", "reason")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	if *primary && *backup {
		return nil, usage("--mark-primary and --mark-backup are exclusive")
	}
	s, err := c.session(route.Full)
	if err != nil {
		return nil, err
	}
	entity := c.g.entity
	if entity == "" {
		if entity, err = s.CliWriteTarget(""); err != nil {
			return nil, err
		}
	}
	opts := route.RebindOptions{Entity: entity, Alias: *alias, NewHome: *newHome, Subject: *subject, Why: *why, Service: c.svc}
	if *primary {
		opts.Role = "primary"
	}
	if *backup {
		opts.Role = "backup_readonly"
	}
	if *trusted != "" {
		v := *trusted == "true"
		if !v && *trusted != "false" {
			return nil, usage("--trusted-git must be true or false")
		}
		opts.TrustGit = &v
	}
	if *readRefresh != "" {
		v := *readRefresh == "true"
		if !v && *readRefresh != "false" {
			return nil, usage("--read-refresh must be true or false")
		}
		opts.ReadRefresh = &v
	}
	bound, err := s.Rebind(c.ctx, opts)
	if err != nil {
		return nil, err
	}
	return humanText{fmt.Sprintf("rebound %s (%s) role=%s home=%s\n", bound.Handle, bound.EntityID, bound.RoleKind, bound.RootPath), bound}, nil
}

func (c *cli) call(profile route.Profile, tool string, args map[string]any) (any, error) {
	s, err := c.session(profile)
	if err != nil {
		return nil, err
	}
	if c.g.entity != "" && args["entity"] == nil {
		args["entity"] = c.g.entity
	}
	raw, _ := json.Marshal(args)
	ctx, cancel := c.timeoutCtx()
	defer cancel()
	return c.engine(s).Call(ctx, tool, raw)
}

func (c *cli) callDeferred(profile route.Profile, tool string, args map[string]any) (any, error) {
	s, err := c.sessionDeferred(profile)
	if err != nil {
		return nil, err
	}
	if c.g.entity != "" && args["entity"] == nil {
		args["entity"] = c.g.entity
	}
	raw, _ := json.Marshal(args)
	ctx, cancel := c.timeoutCtx()
	defer cancel()
	return c.engine(s).Call(ctx, tool, raw)
}

func (c *cli) cmdDescribe(args []string) (any, error) {
	fs := c.flags("describe")
	mode := fs.String("mode", "compact", "compact|full")
	budget := fs.Int("budget", 0, "byte budget")
	compact := fs.Bool("compact", false, "alias for --mode compact")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	if *compact {
		*mode = "compact"
	}
	if *mode != "compact" && *mode != "full" {
		return nil, usage("--mode must be compact or full")
	}
	a := map[string]any{"mode": *mode}
	if *budget != 0 {
		a["budget_bytes"] = *budget
	}
	out, err := c.call(route.Full, "bio_describe", a)
	if err != nil {
		return nil, err
	}
	m := out.(map[string]any)
	return humanText{m["text"].(string), m}, nil
}

func (c *cli) cmdLive(args []string) (any, error) {
	if err := c.parse(c.flags("live"), args); err != nil {
		return nil, err
	}
	return c.call(route.Full, "bio_live", map[string]any{})
}

func (c *cli) cmdObserve(args []string) (any, error) {
	fs := c.flags("observe")
	apply := fs.Bool("apply", false, "commit changes")
	precheck := fs.Bool("precheck", false, "exit 10 when changes are pending")
	flush := fs.Bool("flush-volatile", false, "commit volatile fields immediately")
	_ = fs.String("idempotency-key", "", "accepted for symmetry; observations are keyed by their base")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	var h *store.Home
	var err error
	var cfg bio.ConfigV3
	if *apply {
		h, _, err = c.bindWrite()
	} else {
		h, _, _, err = c.bindRead()
	}
	if err != nil {
		return nil, err
	}
	defer h.Close()
	if cfg, err = bio.OpenConfig(h); err != nil {
		return nil, err
	}
	r, err := observe.ObserveSubject(c.ctx, c.svc, h, cfg, *apply, *flush, false)
	if err != nil {
		return nil, err
	}
	if *precheck && len(r.Changes) > 0 && !*apply {
		return exitResult{r, 10}, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d changes\n", len(r.Changes))
	for _, ch := range r.Changes {
		before, after := "-", "-"
		if ch.Before != nil {
			before = *ch.Before
		}
		if ch.After != nil {
			after = *ch.After
		}
		fmt.Fprintf(&b, "%s  %s -> %s\n", ch.Field, before, after)
	}
	return humanText{b.String(), r}, nil
}

func (c *cli) cmdArchaeology(args []string) (any, error) {
	fs := c.flags("archaeology")
	apply := fs.Bool("apply", false, "commit traces")
	maxItems := fs.Int("max", 200, "maximum traces 1..1000")
	reset := fs.Bool("reset-cursor", false, "restart from the beginning")
	limit := fs.Duration("budget", 0, "wall-clock budget")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	budget := 60 * time.Second
	if *limit > 0 {
		budget = *limit
	} else if c.g.timeoutSet {
		budget = c.g.timeout
	}
	var h *store.Home
	var err error
	if *apply {
		h, _, err = c.bindWrite()
	} else {
		h, _, _, err = c.bindRead()
	}
	if err != nil {
		return nil, err
	}
	defer h.Close()
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(c.ctx, budget)
	defer cancel()
	batches, err := observe.RunArchaeology(ctx, c.svc, h, cfg, *apply, *reset, *maxItems)
	traces, created := 0, 0
	for _, b := range batches {
		traces += len(b.Items)
		created += b.Created
	}
	result := map[string]any{"traces": traces, "created": created, "batches": batches}
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	fmt.Fprintf(&out, "%d traces, %d new entries\n", traces, created)
	for _, b := range batches {
		if b.SkippedReason != "" {
			adapter := b.Next.Adapter
			if adapter == "" {
				adapter = "adapter"
			}
			fmt.Fprintf(&out, "skipped %s: %s\n", adapter, b.SkippedReason)
		}
	}
	return humanText{out.String(), result}, nil
}

type recordFlags struct {
	fs                                                                                                       *flag.FlagSet
	kind, topic, title, text, textFile, tags, actor                                                          *string
	concepts                                                                                                 *repeatFlag
	shapes                                                                                                   *repeatFlag
	validFrom, quote                                                                                         *string
	key, expectLedgerHead, expectGovDigest, requireActiveEntries, evidence, subjectKey, eventTime, precision *string
	eventEnd, basis, relayed, conflicts, source, super                                                       *string
	temporalLaw, reviewAt, role, model, harness, machine                                                     *string
	voice, scope                                                                                             *string
	signKey, signer, sig, signerPubKey                                                                       *string
	now                                                                                                      *bool
}

func (c *cli) recordFlags(name string) recordFlags {
	fs := c.flags(name)
	var concepts repeatFlag
	var shapes repeatFlag
	fs.Var(&concepts, "concept", "bilingual concept anchor slug (repeatable)")
	fs.Var(&shapes, "shape", "Shape@1 primitive slug (repeatable, prefix '!' for Avoid)")
	return recordFlags{fs: fs,
		kind:  fs.String("kind", "fact", "entry kind (fact|event|decision|boundary|incident|ethos|impression|reflection|question|amend|...)"),
		topic: fs.String("topic", "", "kebab-case topic"),
		title: fs.String("title", "", "single-line title"), text: fs.String("text", "", "body text"),
		textFile: fs.String("text-file", "", "body file or - for stdin"), tags: fs.String("tags", "", "comma separated"),
		concepts: &concepts, shapes: &shapes,
		validFrom: fs.String("valid-from", "", "effective valid_from date or RFC 3339 timestamp"),
		quote:     fs.String("quote", "", "verbatim substring quote verified against cited session turn"),
		actor:     fs.String("actor", "", "actor"), key: fs.String("idempotency-key", "", "client idempotency key"),
		expectLedgerHead:     fs.String("expect-ledger-head", "", "optional atomic CAS precondition on current ledger_head for first write"),
		expectGovDigest:      fs.String("expect-gov-digest", "", "optional atomic precondition on current governance/erasure digest"),
		requireActiveEntries: fs.String("require-active-entries", "", "comma-separated entry IDs (optional id@sha256:seal) required active and unique in lock"),
		evidence:             fs.String("evidence", "", "comma separated evidence refs"), subjectKey: fs.String("subject-key", "", "subject key"),
		eventTime: fs.String("event-time", "", "RFC 3339 event time"), precision: fs.String("precision", "", "event time precision"),
		eventEnd: fs.String("event-end", "", "range end"), basis: fs.String("event-basis", "", "event time basis"),
		relayed: fs.String("relayed-by", "", "relaying agent"), conflicts: fs.String("conflicts-with", "", "comma separated entry IDs"),
		source: fs.String("source", "", "human|agent"), super: fs.String("supersedes", "", "superseded entry ID"),
		temporalLaw:  fs.String("temporal-law", "", "state|grain (defaults by kind)"),
		reviewAt:     fs.String("review-at", "", "calibration review date (YYYY-MM-DD or RFC 3339)"),
		role:         fs.String("role", "", "actor role (owner|coordinator|executor|reviewer|observer|guard|imported)"),
		model:        fs.String("model", "", "exact model identifier (e.g. gemini-4-neon-high)"),
		harness:      fs.String("harness", "", "client harness (e.g. claude, codex, cursor, cli)"),
		machine:      fs.String("machine", "", "origin machine name (defaults to local short hostname)"),
		voice:        fs.String("voice", "", "voice confidence (owner-direct|likely-owner|written|voice-confirmed|dispatched)"),
		scope:        fs.String("scope", "", "anti-pollution scope (self|ops|project:<slug>)"),
		signKey:      fs.String("sign-key", "", "optional SSH private key file to sign entry with ssh-keygen (enables told:human✓ on non-TTY)"),
		signer:       fs.String("signer", "", "optional SSH key fingerprint (SHA256:...) matching --sig"),
		sig:          fs.String("sig", "", "optional OpenSSH SSHSIG armor for signed provenance"),
		signerPubKey: fs.String("signer-pubkey", "", "optional OpenSSH .pub key file matching --signer"),
		now:          fs.Bool("now", false, "event happened now"),
	}
}

func (r recordFlags) input(c *cli, dash bool) (bio.RecordInput, error) {
	body, err := c.readText(*r.text, *r.textFile, dash)
	if err != nil {
		return bio.RecordInput{}, err
	}
	machine := strings.TrimSpace(*r.machine)
	if machine == "" {
		machine = bio.DefaultMachineName()
	}
	var conceptList []string
	if r.concepts != nil {
		conceptList = []string(*r.concepts)
	}
	var shapeList []string
	if r.shapes != nil {
		shapeList = []string(*r.shapes)
	}
	validFromVal, quoteVal := "", ""
	if r.validFrom != nil {
		validFromVal = strings.TrimSpace(*r.validFrom)
	}
	if r.quote != nil {
		quoteVal = strings.TrimSpace(*r.quote)
	}
	pubKeyText := ""
	if r.signerPubKey != nil && strings.TrimSpace(*r.signerPubKey) != "" {
		rawPub, pErr := os.ReadFile(strings.TrimSpace(*r.signerPubKey))
		if pErr != nil {
			return bio.RecordInput{}, fmt.Errorf("read --signer-pubkey: %w", pErr)
		}
		pubKeyText = strings.TrimSpace(string(rawPub))
	}
	signerVal := ""
	if r.signer != nil {
		signerVal = strings.TrimSpace(*r.signer)
	}
	sigVal := ""
	if r.sig != nil {
		sigVal = strings.TrimSpace(*r.sig)
	}
	in := bio.RecordInput{Kind: *r.kind, Topic: *r.topic, Title: *r.title, Body: body, Tags: splitList(*r.tags), Concepts: conceptList, Actor: *r.actor,
		IdempotencyKey: *r.key, ExpectLedgerHead: strings.TrimSpace(*r.expectLedgerHead), ExpectGovDigest: strings.TrimSpace(*r.expectGovDigest), RequireActiveEntries: splitList(*r.requireActiveEntries), EvidenceRefs: splitList(*r.evidence), SubjectKey: *r.subjectKey, RelayedBy: *r.relayed,
		ConflictsWith: splitList(*r.conflicts), TemporalLaw: *r.temporalLaw, ReviewAt: *r.reviewAt,
		ActorRole: *r.role, Model: *r.model, Harness: *r.harness, Machine: machine, Voice: *r.voice, Scope: *r.scope,
		Shape: shapeList, ValidFrom: validFromVal, Quote: quoteVal,
		Signer: signerVal, SignerPubKey: pubKeyText, Sig: sigVal,
		Now: *r.now, Channel: c.cliChannel(),
		EventTime: bio.EventTime{Time: *r.eventTime, Precision: *r.precision, End: *r.eventEnd, Basis: *r.basis}}
	switch *r.source {
	case "human":
		in.SourceType = "told:human"
	case "agent":
		in.SourceType = "told:agent"
	case "":
	default:
		return in, usage("--source must be human or agent")
	}
	if strings.TrimSpace(in.Title) == "" {
		return in, usage("--title is required")
	}
	return in, nil
}

func (c *cli) record(in bio.RecordInput) (any, error) {
	return c.recordWithSignKey(in, "")
}

func (c *cli) recordWithSignKey(in bio.RecordInput, signKeyPath string) (any, error) {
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
	signKeyPath = strings.TrimSpace(signKeyPath)
	if signKeyPath != "" {
		return c.recordSignedWithSSHKey(ctx, h, cfg, in, signKeyPath)
	}
	receipt, err := c.svc.Record(ctx, h, cfg.EntityID, in)
	if err != nil {
		return nil, err
	}
	state := "recorded"
	if receipt.Replayed {
		state = "replayed"
	}
	var msg strings.Builder
	fmt.Fprintf(&msg, "%s %s (redactions: %d)\n", state, receipt.ID, receipt.RedactionCount)
	if receipt.Echo != "" {
		fmt.Fprintf(&msg, "%s\n", receipt.Echo)
	}
	for _, g := range receipt.Guidance {
		fmt.Fprintf(&msg, "hint: %s\n", g)
	}
	return humanText{msg.String(), receipt}, nil
}

func (c *cli) recordSignedWithSSHKey(ctx context.Context, h *store.Home, cfg bio.ConfigV3, in bio.RecordInput, keyPath string) (any, error) {
	if err := bio.CheckFormatWrite(cfg.FormatAccess); err != nil {
		return nil, err
	}
	pubPath := keyPath + ".pub"
	pubLine := strings.TrimSpace(in.SignerPubKey)
	if pubLine == "" {
		rawPub, err := os.ReadFile(pubPath)
		if err != nil {
			return nil, fmt.Errorf("read %s for signer fingerprint: %w", pubPath, err)
		}
		pubLine = strings.TrimSpace(string(rawPub))
	}
	fp, _, _, err := trust.SSHKeyFingerprint(pubLine)
	if err != nil {
		return nil, &bio.Error{Code: bio.ErrBadSignature, Message: "invalid signer public key: " + err.Error()}
	}
	if ctrls := cfg.ActiveControllers(); len(ctrls) > 0 && !ctrls[fp] {
		return nil, &bio.Error{Code: bio.ErrBadSignature, Message: fmt.Sprintf("signer %s is not an active controller of %s", fp, cfg.EntityID)}
	}
	in.Signer = fp
	in.SignerPubKey = pubLine
	in.SignFunc = func(seal string) (string, error) {
		return trust.SignWithSSHKeygen(ctx, safeexec.SystemRunner{}, keyPath, []byte(seal), trust.NamespaceEntry)
	}
	receipt, err := c.svc.Record(ctx, h, cfg.EntityID, in)
	if err != nil {
		return nil, err
	}
	state := "recorded"
	if receipt.Replayed {
		state = "replayed"
	}
	var msg strings.Builder
	fmt.Fprintf(&msg, "%s %s (redactions: %d, signed: %s)\n", state, receipt.ID, receipt.RedactionCount, fp)
	for _, g := range receipt.Guidance {
		fmt.Fprintf(&msg, "hint: %s\n", g)
	}
	return humanText{msg.String(), receipt}, nil
}

func (c *cli) cmdTell(args []string) (any, error) {
	args, dash := dashArg(args)
	r := c.recordFlags("tell")
	if err := c.parse(r.fs, args); err != nil {
		return nil, err
	}
	if *r.source == "" {
		if !c.isStdinTTY() {
			if strings.TrimSpace(*r.signKey) != "" || (strings.TrimSpace(*r.signer) != "" && strings.TrimSpace(*r.sig) != "") {
				*r.source = "human"
			} else {
				*r.source = "agent"
			}
		} else {
			return nil, usage("tell requires --source human|agent")
		}
	}
	if *r.super != "" {
		return nil, usage("use sula-bio correct to supersede entries")
	}
	in, err := r.input(c, dash)
	if err != nil {
		return nil, err
	}
	return c.recordWithSignKey(in, *r.signKey)
}

func (c *cli) cmdNote(args []string) (any, error) {
	args, dash := dashArg(args)
	r := c.recordFlags("note")
	body := r.fs.String("body", "", "body (v0.2 compatible)")
	bodyFile := r.fs.String("body-file", "", "body file (v0.2 compatible)")
	if err := c.parse(r.fs, args); err != nil {
		return nil, err
	}
	if *body != "" {
		*r.text = *body
	}
	if *bodyFile != "" {
		*r.textFile = *bodyFile
	}
	in, err := r.input(c, dash)
	if err != nil {
		return nil, err
	}
	if *r.super != "" {
		if in.Kind == "correction" {
			in.Supersedes = *r.super
		} else {
			in.AdditionalParents = []string{*r.super}
		}
	}
	if in.SourceType == "" {
		in.SourceType = "unspecified"
	}
	return c.recordWithSignKey(in, *r.signKey)
}

func (c *cli) cmdInfer(args []string) (any, error) {
	args, dash := dashArg(args)
	r := c.recordFlags("infer")
	confidence := r.fs.String("confidence", "", "likely|speculative")
	if err := c.parse(r.fs, args); err != nil {
		return nil, err
	}
	in, err := r.input(c, dash)
	if err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"likely", "speculative"}, *confidence) || len(in.EvidenceRefs) == 0 {
		return nil, usage("infer requires --confidence likely|speculative and --evidence")
	}
	in.SourceType, in.Confidence = "inferred", *confidence
	return c.record(in)
}

func (c *cli) cmdCorrect(args []string) (any, error) {
	args, dash := dashArg(args)
	r := c.recordFlags("correct")
	if err := c.parse(r.fs, args); err != nil {
		return nil, err
	}
	if *r.super == "" {
		return nil, usage("correct requires --supersedes and --source human|agent")
	}
	if *r.source == "" {
		if !c.isStdinTTY() {
			if strings.TrimSpace(*r.signKey) != "" || (strings.TrimSpace(*r.signer) != "" && strings.TrimSpace(*r.sig) != "") {
				*r.source = "human"
			} else {
				*r.source = "agent"
			}
		} else {
			return nil, usage("correct requires --supersedes and --source human|agent")
		}
	}
	in, err := r.input(c, dash)
	if err != nil {
		return nil, err
	}
	in.Kind, in.Supersedes = "correction", *r.super
	return c.recordWithSignKey(in, *r.signKey)
}

func (c *cli) cmdResolve(args []string) (any, error) {
	args, dash := dashArg(args)
	r := c.recordFlags("resolve")
	resolves := r.fs.String("resolves", "", "comma separated entry IDs")
	if err := c.parse(r.fs, args); err != nil {
		return nil, err
	}
	in, err := r.input(c, dash)
	if err != nil {
		return nil, err
	}
	in.Kind, in.Resolves = "resolution", splitList(*resolves)
	if len(in.Resolves) < 2 {
		return nil, usage("resolve requires at least two --resolves IDs")
	}
	if in.SourceType == "" {
		if c.isStdinTTY() {
			in.SourceType = "told:human"
		} else {
			in.SourceType = "told:agent"
		}
	}
	return c.recordWithSignKey(in, *r.signKey)
}

func (c *cli) cmdAnnotate(args []string) (any, error) {
	args, dash := dashArg(args)
	r := c.recordFlags("annotate")
	target := r.fs.String("target", "", "annotated entry ID")
	if err := c.parse(r.fs, args); err != nil {
		return nil, err
	}
	if *target == "" || *r.topic == "" {
		return nil, usage("annotate requires --target and --topic")
	}
	if *r.title == "" {
		*r.title = "Annotation: " + *r.topic
	}
	in, err := r.input(c, dash)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Body) == "" {
		in.Body = "Topic " + in.Topic + " for entry " + *target
	}
	in.Kind, in.Annotates = "annotation", *target
	if in.SourceType == "" {
		if c.isStdinTTY() {
			in.SourceType = "told:human"
		} else {
			in.SourceType = "told:agent"
		}
	}
	return c.recordWithSignKey(in, *r.signKey)
}

func (c *cli) cmdSignal(args []string) (any, error) {
	if len(args) > 0 && isHelpArg(args[0]) {
		if args[0] == "help" && len(args) > 1 {
			return c.cmdSignal(append(slices.Clone(args[1:]), "--help"))
		}
		return c.printGroupHelp("Usage: sula-bio signal ingest --entity H [--file F | -]\n\nSubcommands:\n  ingest  ingest 1..100 JSON-line or JSON-array external signals idempotently\n")
	}
	if len(args) == 0 || args[0] != "ingest" {
		return nil, usage("usage: sula-bio signal ingest --entity H [--file F | -]")
	}
	args, _ = dashArg(args[1:])
	fs := c.flags("signal ingest")
	file := fs.String("file", "", "JSON lines or array file")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	raw, err := c.readText("", *file, true)
	if err != nil {
		return nil, err
	}
	var batch []bio.SignalInput
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "[") {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&batch); err != nil {
			return nil, usage("invalid signal array: %v", err)
		}
	} else {
		sc := bufio.NewScanner(strings.NewReader(raw))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var s bio.SignalInput
			dec := json.NewDecoder(bytes.NewReader(line))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&s); err != nil {
				return nil, usage("invalid signal line: %v", err)
			}
			batch = append(batch, s)
		}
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
	return c.svc.IngestSignals(ctx, h, cfg.EntityID, batch)
}

func (c *cli) cmdRecall(args []string) (any, error) {
	fs := c.flags("recall")
	id := fs.String("id", "", "entry ID prefix")
	query := fs.String("query", "", "search terms")
	ore := fs.String("ore", "", "distill ore packet: top | <ore-id>")
	topic := fs.String("topic", "", "topic")
	kinds := fs.String("kind", "", "comma separated kinds")
	sources := fs.String("source-type", "", "comma separated source types")
	layer := fs.String("layer", "", "all|state|grain")
	scope := fs.String("scope", "", "scope filter (e.g. self, ops, project:tynvik)")
	model := fs.String("model", "", "model substring filter")
	role := fs.String("role", "", "actor role filter (owner|coordinator|executor|reviewer|observer|guard|imported)")
	since := fs.String("since", "", "RFC 3339 lower bound")
	until := fs.String("until", "", "RFC 3339 upper bound")
	axis := fs.String("axis", "event", "event|recorded")
	superseded := fs.Bool("include-superseded", false, "include superseded entries")
	observations := fs.Bool("include-observations", false, "include observation snapshots")
	sessions := fs.Bool("include-sessions", false, "also return matching session turns with context")
	noVia := fs.Bool("no-via-laws", false, "disable law-reference expansion")
	limit := fs.Int("limit", 20, "1..100")
	cursor := fs.String("cursor", "", "page cursor")
	verbose := fs.Bool("verbose", false, "show full entry metadata and body")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	a := map[string]any{"id": *id, "query": *query, "ore": *ore, "topic": *topic, "kinds": splitList(*kinds), "source_types": splitList(*sources),
		"layer": *layer, "scope": *scope, "model": *model, "role": *role,
		"since": *since, "until": *until, "axis": *axis, "include_superseded": *superseded, "include_observations": *observations,
		"include_sessions": *sessions, "limit": *limit, "cursor": *cursor}
	if *noVia {
		a["via_laws"] = false
	}
	for k, v := range a {
		if s, ok := v.(string); ok && s == "" {
			delete(a, k)
		}
		if l, ok := v.([]string); ok && len(l) == 0 {
			delete(a, k)
		}
	}
	out, err := c.call(route.Full, "bio_recall", a)
	if err != nil {
		return nil, err
	}
	var page bio.RecallPage
	switch v := out.(type) {
	case bio.RecallPage:
		page = v
	case map[string]any:
		if dt, ok := v["text"].(string); ok && v["distill"] != nil {
			return humanText{dt, v}, nil
		}
		page = v["page"].(bio.RecallPage)
	}
	if page.Distill != nil {
		return humanText{page.Distill.Text, page}, nil
	}
	var b strings.Builder
	fullMode := *verbose || (*id != "" && len(page.Entries) == 1)
	for i, e := range page.Entries {
		if fullMode {
			if i > 0 {
				b.WriteString("\n---\n\n")
			}
			renderRecallEntryFull(&b, e)
			continue
		}
		when := e.EventTime.Time
		if when == "" {
			when = "time=unknown"
		}
		via := ""
		if e.MatchedVia != "" {
			via = " via " + e.MatchedVia
		}
		lin := e.LineageTag()
		if lin != "" {
			lin = " " + lin
		}
		fmt.Fprintf(&b, "%s %s %s %s [%s]%s%s\n", e.EntityHandle, e.ID, when, bio.SourcePrefix(e.EntryV3), e.Title, lin, via)
	}
	if page.Cursor != "" {
		fmt.Fprintf(&b, "next: --cursor %s\n", page.Cursor)
	}
	if len(page.SessionHits) > 0 {
		fmt.Fprintf(&b, "\n## Session hits (%d total)\n", page.SessionHitsCount)
		renderSessionHits(&b, page.SessionHits)
	} else if page.SessionHitsCount > 0 {
		fmt.Fprintf(&b, "\nnote: %d matching session turn(s) found (rerun with --include-sessions or `sula-bio session show <id>`):\n", page.SessionHitsCount)
		for _, h := range page.SessionHints {
			prefix := h.Ref
			if h.EntityHandle != "" {
				prefix = h.EntityHandle + " " + prefix
			}
			title := ""
			if h.Title != "" {
				title = fmt.Sprintf(" %q", h.Title)
			}
			fmt.Fprintf(&b, "  - %s [score %.2f]%s — %s\n", prefix, h.Score, title, h.Snippet)
		}
	}
	return humanText{b.String(), out}, nil
}

func renderRecallEntryFull(b *strings.Builder, e bio.RecallHit) {
	fmt.Fprintf(b, "id:          %s\n", e.ID)
	if e.EntityHandle != "" {
		fmt.Fprintf(b, "entity:      %s\n", e.EntityHandle)
	}
	fmt.Fprintf(b, "kind:        %s (%s)\n", e.Kind, e.EffectiveTemporalLaw())
	fmt.Fprintf(b, "topic:       %s\n", e.Topic)
	if e.Scope != "" {
		fmt.Fprintf(b, "scope:       %s\n", e.Scope)
	}
	fmt.Fprintf(b, "title:       %s\n", e.Title)
	fmt.Fprintf(b, "source:      %s  actor=%s  provenance=%s\n", bio.SourcePrefix(e.EntryV3), e.Actor, e.Provenance)
	if lin := e.LineageTag(); lin != "" {
		fmt.Fprintf(b, "lineage:     %s\n", lin)
	}
	if e.ReviewAt != "" {
		fmt.Fprintf(b, "review_at:   %s\n", e.ReviewAt)
	}
	when := e.EventTime.Time
	if when == "" {
		when = "unknown"
	}
	if e.EventTime.End != "" {
		when += " .. " + e.EventTime.End
	}
	fmt.Fprintf(b, "event_time:  %s (%s, %s)\n", when, e.EventTime.Precision, e.EventTime.Basis)
	fmt.Fprintf(b, "recorded_at: %s\n", e.RecordedAt)
	if len(e.Tags) > 0 {
		fmt.Fprintf(b, "tags:        %s\n", strings.Join(e.Tags, ", "))
	}
	if len(e.Concepts) > 0 {
		fmt.Fprintf(b, "concepts:    %s\n", strings.Join(e.Concepts, ", "))
	}
	if e.SubjectKey != "" {
		fmt.Fprintf(b, "subject_key: %s\n", e.SubjectKey)
	}
	if e.Supersedes != "" {
		fmt.Fprintf(b, "supersedes:  %s\n", e.Supersedes)
	}
	if len(e.AdditionalParents) > 0 {
		fmt.Fprintf(b, "parents:     %s\n", strings.Join(e.AdditionalParents, ", "))
	}
	if len(e.ConflictsWith) > 0 {
		fmt.Fprintf(b, "conflicts:   %s\n", strings.Join(e.ConflictsWith, ", "))
	}
	if e.Annotates != "" {
		fmt.Fprintf(b, "annotates:   %s\n", e.Annotates)
	}
	if len(e.Resolves) > 0 {
		fmt.Fprintf(b, "resolves:    %s\n", strings.Join(e.Resolves, ", "))
	}
	if len(e.EvidenceRefs) > 0 {
		fmt.Fprintf(b, "evidence:    %s\n", strings.Join(e.EvidenceRefs, ", "))
	}
	if e.PromotedFrom != "" {
		fmt.Fprintf(b, "promoted:    %s\n", e.PromotedFrom)
	}
	if e.MatchedVia != "" {
		fmt.Fprintf(b, "matched_via: %s\n", e.MatchedVia)
	}
	b.WriteString("\n")
	b.WriteString(e.Body)
	if !strings.HasSuffix(e.Body, "\n") {
		b.WriteString("\n")
	}
}

func (c *cli) cmdLaws(args []string) (any, error) {
	if len(args) == 0 {
		args = []string{"show"}
	}
	if isHelpArg(args[0]) {
		if args[0] == "help" && len(args) > 1 {
			return c.cmdLaws(append(slices.Clone(args[1:]), "--help"))
		}
		return c.printGroupHelp(`Usage: sula-bio laws <subcommand> [flags]

Subcommands:
  show     display standing laws and laws_head (--scope, --budget)
  log      display law history events (--limit)
  add      add a law (--expect-head, --op-id, --scope, --text, --why)
  edit     edit a law (--expect-head, --op-id, --law-id|--match, --text, --why)
  remove   remove a law (--expect-head, --op-id, --law-id|--match, --why)
  verify   verify a law (--expect-head, --op-id, --law-id|--match, --why)
  render   re-render laws.md from history (--force)
`)
	}
	action, rest := args[0], args[1:]
	switch action {
	case "show":
		fs := c.flags("laws show")
		scope := fs.String("scope", "", "comma separated scopes")
		budget := fs.Int("budget", 0, "byte budget")
		section := fs.String("section", "", "v0.2 alias for --scope")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		if *scope == "" {
			*scope = *section
		}
		a := map[string]any{"budget_bytes": *budget}
		if s := splitList(*scope); len(s) > 0 {
			a["scopes"] = s
		}
		out, err := c.call(route.Full, "bio_laws", a)
		if err != nil {
			return nil, err
		}
		m := out.(map[string]any)
		return humanText{m["text"].(string), m}, nil
	case "log":
		fs := c.flags("laws log")
		limit := fs.Int("limit", 20, "events")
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
		ledger, err := bio.ReadLawsTolerant(h, cfg)
		if err != nil {
			return nil, err
		}
		events := ledger.Events
		if *limit > 0 && len(events) > *limit {
			events = events[len(events)-*limit:]
		}
		var b strings.Builder
		for _, w := range events {
			ev := w.Event
			op, _ := ev["op"].(string)
			lid, _ := ev["law_id"].(string)
			scope, _ := ev["scope"].(string)
			txt, _ := ev["text"].(string)
			at, _ := ev["at"].(string)
			if at == "" {
				at, _ = ev["recorded_at"].(string)
			}
			fmt.Fprintf(&b, "%s %s %s %s %s: %s\n", w.EventHash[:min(19, len(w.EventHash))], at, op, lid, scope, txt)
		}
		return humanText{b.String(), map[string]any{"head": ledger.Head, "audit_order": ledger.AuditOrder, "events": events}}, nil
	case "render":
		fs := c.flags("laws render")
		_ = fs.Bool("force", false, "regenerate gitignored views/laws.md from DAG")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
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
		ledger, err := bio.ReadLawLedger(h, cfg)
		if err != nil {
			return nil, err
		}
		text, _ := bio.RenderLawsV4(ledger, nil, 0)
		if err := h.WriteDerivedFile("views/laws.md", []byte(text)); err != nil {
			return nil, err
		}
		return map[string]any{"rendered": true, "path": "views/laws.md"}, nil
	case "add", "edit", "retract", "remove", "resolve", "verify":
		rest, dash := dashArg(rest)
		fs := c.flags("laws " + action)
		expectRev := fs.String("expect-rev", "", "per-law CAS token (lr4:...)")
		expectHead := fs.String("expect-head", "", "deprecated alias for --expect-rev")
		expectGovDigest := fs.String("expect-gov-digest", "", "optional atomic precondition on current governance/erasure digest")
		requireActiveSources := fs.Bool("require-active-sources", false, "atomically verify all entry:<id> source refs are active, non-erased, non-contested, and unique in lock")
		requireActiveEntries := fs.String("require-active-entries", "", "comma-separated entry IDs (optional id@sha256:seal) required active and unique in lock")
		op := fs.String("op-id", "", "optional operation ID")
		scope := fs.String("scope", "", "scope (default core)")
		lawID := fs.String("law-id", "", "law ID (L-...)")
		outcome := fs.String("outcome", "", "resolve outcome: active|retract")
		var parentFlags repeatFlag
		fs.Var(&parentFlags, "parent", "explicit DAG parent event hash (repeatable)")
		text := fs.String("text", "", "law text")
		textFile := fs.String("text-file", "", "law text file")
		source := fs.String("source", "", "comma separated source refs")
		why := fs.String("why", "", "reason")
		whyFile := fs.String("why-file", "", "reason file")
		actor := fs.String("actor", "", "actor")
		section := fs.String("section", "", "v0.2 alias for --scope")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		if *scope == "" && *section != "" {
			*scope = *section
		}
		body, err := c.readText(*text, *textFile, dash && action != "remove" && action != "retract" && action != "verify")
		if err != nil {
			return nil, err
		}
		reason, err := c.readText(*why, *whyFile, false)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(reason) == "" {
			return nil, usage("laws %s requires --why", action)
		}
		h, b, err := c.bindWrite()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		ctx, cancel := c.timeoutCtx()
		defer cancel()
		receipt, err := c.svc.ApplyLaw(ctx, h, b.EntityID, bio.LawOp{
			Action:               action,
			ExpectRev:            *expectRev,
			ExpectHead:           *expectHead,
			ExpectGovDigest:      strings.TrimSpace(*expectGovDigest),
			RequireActiveSources: *requireActiveSources,
			RequireActiveEntries: splitList(*requireActiveEntries),
			OpID:                 *op,
			Scope:                *scope,
			LawID:                *lawID,
			Outcome:              *outcome,
			Parents:              []string(parentFlags),
			Text:                 strings.TrimSpace(body),
			Why:                  strings.TrimSpace(reason),
			Actor:                *actor,
			SourceRefs:           splitList(*source),
		})
		if err != nil {
			return nil, err
		}
		return humanText{fmt.Sprintf("%s %s head=%s expect_rev=%s replayed=%t\n", action, receipt.ID, receipt.Head, receipt.ExpectRev, receipt.Replayed), receipt}, nil
	}
	return nil, usage("laws show|log|add|edit|retract|resolve|render")
}

func (c *cli) cmdProposals(args []string) (any, error) {
	if len(args) == 0 {
		args = []string{"list"}
	}
	if isHelpArg(args[0]) {
		if args[0] == "help" && len(args) > 1 {
			return c.cmdProposals(append(slices.Clone(args[1:]), "--help"))
		}
		return c.printGroupHelp(`Usage: sula-bio proposals <list|show|accept|reject> [flags]

Subcommands:
  list     list proposals (--status, --limit)
  show     show one proposal (--id)
  accept   accept a proposal (--id, --why, --actor)
  reject   reject a proposal (--id, --why, --actor)
`)
	}
	action, rest := args[0], args[1:]
	if !slices.Contains([]string{"list", "show", "accept", "reject"}, action) {
		return nil, usage("proposals list|show|accept|reject")
	}
	fs := c.flags("proposals " + action)
	id := fs.String("id", "", "proposal ID")
	status := fs.String("status", "", "pending|accepted|rejected|stale")
	limit := fs.Int("limit", 50, "limit")
	why := fs.String("why", "", "reason")
	whyFile := fs.String("why-file", "", "reason file")
	actor := fs.String("actor", "", "reviewer")
	if err := c.parse(fs, rest); err != nil {
		return nil, err
	}
	switch action {
	case "list", "show":
		h, _, _, err := c.bindRead()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		cfg, err := bio.OpenConfig(h)
		if err != nil {
			return nil, err
		}
		if action == "show" {
			return bio.ShowProposal(h.Root(), cfg, *id)
		}
		list, err := bio.ListProposals(h.Root(), cfg, *status, *limit)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		for _, p := range list {
			fmt.Fprintf(&b, "%s %-8s %-14s %s\n", p.ID, p.Status, p.ProposalKind, p.ProposedTitle)
		}
		return humanText{b.String(), list}, nil
	case "accept", "reject":
		reason, err := c.readText(*why, *whyFile, false)
		if err != nil {
			return nil, err
		}
		if *id == "" || strings.TrimSpace(reason) == "" {
			return nil, usage("proposals %s requires --id and --why", action)
		}
		h, b, err := c.bindWrite()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		ctx, cancel := c.timeoutCtx()
		defer cancel()
		return c.svc.AdjudicateProposal(ctx, h, b.EntityID, bio.AdjudicateInput{ID: *id, Action: action, Why: strings.TrimSpace(reason), Reviewer: *actor})
	}
	return nil, usage("proposals list|show|accept|reject")
}

func (c *cli) cmdGuard(args []string) (any, error) {
	if len(args) > 0 && isHelpArg(args[0]) {
		if args[0] == "help" && len(args) > 1 {
			return c.cmdGuard(append(slices.Clone(args[1:]), "--help"))
		}
		return c.printGroupHelp(`Usage: sula-bio guard <brief|next|answer|tell> --entity H [flags]

Subcommands:
  brief   compact entity brief (<= 1024 bytes)
  next    issue one bounded work item (--task classify|extract|flag|law-hint)
  answer  submit numbered choice answer (--answer-json | --file | -)
  tell    submit a tell candidate proposal (--idempotency-key, --text | --text-file | -)
`)
	}
	if len(args) == 0 {
		return nil, usage("guard brief|next|answer|tell")
	}
	action, rest := args[0], args[1:]
	if !slices.Contains([]string{"brief", "next", "answer", "tell"}, action) {
		return nil, usage("guard brief|next|answer|tell")
	}
	rest, dash := dashArg(rest)
	fs := c.flags("guard " + action)
	task := fs.String("task", "classify", "classify|extract|flag|law-hint")
	answer := fs.String("answer-json", "", "answer JSON")
	file := fs.String("file", "", "answer file")
	key := fs.String("idempotency-key", "", "key")
	claims := fs.Bool("claims-human-origin", false, "candidate claims human origin")
	text := fs.String("text", "", "text")
	textFile := fs.String("text-file", "", "text file")
	if err := c.parse(fs, rest); err != nil {
		return nil, err
	}
	if c.g.entity == "" {
		return nil, &bio.Error{Code: "E_ENTITY_REQUIRED", Message: "guard commands require --entity"}
	}
	s, err := c.session(route.Guard)
	if err != nil {
		return nil, err
	}
	g := &guard.Engine{Bio: c.svc}
	var out []byte
	switch action {
	case "brief", "next":
		h, _, err := s.BindRead(c.g.entity)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		if action == "brief" {
			out, err = g.Brief(h)
		} else {
			out, err = g.Next(h, *task)
		}
		if err != nil {
			return nil, err
		}
	case "answer":
		raw, err := c.readText(*answer, *file, dash)
		if err != nil {
			return nil, err
		}
		a, err := guard.DecodeAnswer([]byte(strings.TrimSpace(raw)))
		if err != nil {
			return nil, err
		}
		h, b, err := s.BindWrite(a.Entity)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		if out, err = g.Answer(c.ctx, h, b.EntityID, a); err != nil {
			return nil, err
		}
	case "tell":
		body, err := c.readText(*text, *textFile, dash)
		if err != nil {
			return nil, err
		}
		h, b, err := s.BindWrite(c.g.entity)
		if err != nil {
			return nil, err
		}
		defer h.Close()
		t := guard.TellArgs{Entity: c.g.entity, IdempotencyKey: *key, Text: body, ClaimsHumanOrigin: *claims}
		raw, _ := json.Marshal(t)
		if t, err = guard.DecodeTell(raw); err != nil {
			return nil, err
		}
		if out, err = g.Tell(c.ctx, h, b.EntityID, t); err != nil {
			return nil, err
		}
	default:
		return nil, usage("guard brief|next|answer|tell")
	}
	return json.RawMessage(out), nil
}

func (c *cli) cmdViews(args []string) (any, error) {
	if len(args) > 0 && isHelpArg(args[0]) {
		if args[0] == "help" && len(args) > 1 {
			return c.cmdViews(append(slices.Clone(args[1:]), "--help"))
		}
		return c.printGroupHelp("Usage: sula-bio views rebuild --entity H [--check]\n\nSubcommands:\n  rebuild  rebuild or verify views/brief.md and views/topics.md\n")
	}
	if len(args) == 0 || args[0] != "rebuild" {
		return nil, usage("usage: sula-bio views rebuild --entity H [--check]")
	}
	fs := c.flags("views rebuild")
	check := fs.Bool("check", false, "verify instead of writing")
	if err := c.parse(fs, args[1:]); err != nil {
		return nil, err
	}
	var h *store.Home
	var err error
	if *check {
		h, _, _, err = c.bindRead()
	} else {
		h, _, err = c.bindWrite()
	}
	if err != nil {
		return nil, err
	}
	defer h.Close()
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return nil, err
	}
	if err := bio.RebuildViews(h, cfg, *check); err != nil {
		return nil, err
	}
	data := map[string]any{"views": []string{"views/brief.md", "views/topics.md"}, "checked": *check}
	if *check {
		return humanText{"views ok: views/brief.md, views/topics.md\n", data}, nil
	}
	return humanText{"rebuilt views: views/brief.md, views/topics.md\n", data}, nil
}

func (c *cli) cmdTopics(args []string) (any, error) {
	if len(args) == 0 {
		args = []string{"list"}
	}
	if isHelpArg(args[0]) {
		if args[0] == "help" && len(args) > 1 {
			return c.cmdTopics(append(slices.Clone(args[1:]), "--help"))
		}
		return c.printGroupHelp(`Usage: sula-bio topics <list|add> [args]

Subcommands:
  list                list catalogued topics and entry counts
  add <topic...>      add one or more kebab-case topics to bio.json
`)
	}
	action, rest := args[0], args[1:]
	switch action {
	case "list":
		fs := c.flags("topics list")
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
		entries, err := bio.EnumerateHealthyEntries(h, cfg)
		if err != nil {
			return nil, err
		}
		superseded := bio.SupersededEntries(entries)
		counts := map[string]int{}
		uncatSet := map[string]bool{}
		for _, e := range entries {
			if superseded[e.ID] || e.Kind == "observation" {
				continue
			}
			counts[e.Topic]++
			if e.Topic != "unsorted" && !slices.Contains(cfg.Topics, e.Topic) && !slices.Contains([]string{"observations", "signal"}, e.Topic) {
				uncatSet[e.Topic] = true
			}
		}
		uncat := make([]string, 0, len(uncatSet))
		for t := range uncatSet {
			uncat = append(uncat, t)
		}
		slices.Sort(uncat)
		var b strings.Builder
		for _, t := range cfg.Topics {
			fmt.Fprintf(&b, "%s (%d)\n", t, counts[t])
		}
		if len(uncat) > 0 {
			fmt.Fprintf(&b, "uncatalogued: %s\n", strings.Join(uncat, ", "))
		}
		return humanText{b.String(), map[string]any{"topics": cfg.Topics, "uncatalogued": uncat, "counts": counts}}, nil
	case "add":
		return nil, usage("topics are derived dynamically from active entry@4 records in Standard 1.0 (bio.json is immutable)")
	}
	return nil, usage("topics list")
}

func (c *cli) cmdRedact(args []string) (any, error) {
	if len(args) > 0 && isHelpArg(args[0]) {
		if args[0] == "help" && len(args) > 1 {
			return c.cmdRedact(append(slices.Clone(args[1:]), "--help"))
		}
		return c.printGroupHelp(`Usage: sula-bio redact <check | blocklist init|add|status>

Subcommands:
  check                     redact stdin using the active redaction policy
  blocklist init|add|status manage the personal redaction blocklist
`)
	}
	if len(args) == 0 {
		return nil, usage("redact check | blocklist init|add|status")
	}
	switch args[0] {
	case "check":
		if err := c.parse(c.flags("redact check"), args[1:]); err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(io.LimitReader(c.stdin, 4<<20))
		if err != nil {
			return nil, err
		}
		p, err := redact.LoadPolicy("")
		if err != nil {
			return nil, err
		}
		r := p.Redact(string(raw))
		return humanText{r.Text, map[string]any{"text": r.Text, "count": r.Count, "policy": p.ID()}}, nil
	case "blocklist":
		if len(args) >= 2 && isHelpArg(args[1]) {
			return c.printGroupHelp("Usage: sula-bio redact blocklist <init|add|status>\n")
		}
		if len(args) < 2 {
			return nil, usage("redact blocklist init|add|status")
		}
		if err := c.parse(c.flags("redact blocklist "+args[1]), args[2:]); err != nil {
			return nil, err
		}
		path, err := redact.DefaultBlocklistPath()
		if err != nil {
			return nil, err
		}
		switch args[1] {
		case "status":
			p, err := redact.LoadPolicy(path)
			if err != nil {
				return nil, err
			}
			return map[string]any{"path": path, "policy": p.ID()}, nil
		case "init", "add":
			if args[1] == "init" {
				if err := redact.InitBlocklist(path); err != nil {
					return nil, err
				}
				p, err := redact.LoadPolicy(path)
				return map[string]any{"path": path, "policy": p.ID()}, err
			}
			line, err := bufio.NewReader(io.LimitReader(c.stdin, 256)).ReadString('\n')
			if err != nil && err != io.EOF {
				return nil, err
			}
			if err := redact.AddBlockedToken(path, strings.TrimSpace(line)); err != nil {
				return nil, err
			}
			p, err := redact.LoadPolicy(path)
			return map[string]any{"path": path, "policy": p.ID()}, err
		}
	}
	return nil, usage("redact check | blocklist init|add|status")
}

func (c *cli) target() (string, error) {
	h, _, _, err := c.bindRead()
	if err != nil {
		return "", err
	}
	defer h.Close()
	return h.Path(), nil
}

func (c *cli) cmdHide(args []string) (any, error) {
	return c.setVisibility(args, true)
}

func (c *cli) cmdUnhide(args []string) (any, error) {
	return c.setVisibility(args, false)
}

func (c *cli) setVisibility(args []string, hidden bool) (any, error) {
	cmdName := "unhide"
	if hidden {
		cmdName = "hide"
	}
	if err := c.parse(c.flags(cmdName), args); err != nil {
		return nil, err
	}
	if route.IsPathSelector(c.g.entity) {
		return nil, &bio.Error{Code: bio.ErrReadOnlyCrossEntity, Message: fmt.Sprintf("%s must be executed inside the target entity directory itself", cmdName)}
	}
	s, err := c.session(route.Full)
	if err != nil {
		return nil, err
	}
	target := c.g.entity
	if target == "" {
		target = s.DefaultRead()
	}
	h, bound, err := s.BindRead(target)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	if bound.RoleKind == "peer" || bound.CrossEntity {
		return nil, &bio.Error{Code: bio.ErrReadOnlyCrossEntity, Message: fmt.Sprintf("%s operates only on the current workspace entity; cd into the target directory first", cmdName)}
	}
	isSelf := bound.Handle == "@here" || slices.Contains(bound.Aliases, "@here") ||
		bound.Handle == "@host" || slices.Contains(bound.Aliases, "@host")
	if !isSelf {
		cwd, _ := os.Getwd()
		entRoot := h.Path()
		if filepath.Base(filepath.Clean(entRoot)) == ".sula-bio" {
			entRoot = filepath.Dir(filepath.Clean(entRoot))
		}
		if !store.IsSameOrDescendant(store.CanonicalPath(entRoot), store.CanonicalPath(cwd)) &&
			!store.SameGitCommonDir(filepath.Join(cwd, ".sula-bio"), h.Path()) {
			return nil, &bio.Error{Code: bio.ErrReadOnlyCrossEntity, Message: fmt.Sprintf("%s must be executed inside the target entity directory itself", cmdName)}
		}
	}
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return nil, err
	}
	st, changed, err := bio.SetVisibility(h, hidden, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	action := "unhidden"
	if hidden {
		action = "hidden"
	}
	payload := map[string]any{
		"ok":              true,
		"entity_id":       cfg.EntityID,
		"display_name":    cfg.DisplayName,
		"hidden":          st.Hidden,
		"changed":         changed,
		"updated_at":      st.UpdatedAt,
		"visibility_path": bio.VisibilityPath(h),
	}
	note := ""
	if !changed {
		note = " (unchanged)"
	}
	return humanText{fmt.Sprintf("%s %s (%s)%s\n", action, cfg.DisplayName, cfg.EntityID, note), payload}, nil
}

func (c *cli) cmdStatus(args []string) (any, error) {
	if err := c.parse(c.flags("status"), args); err != nil {
		return nil, err
	}
	h, bound, _, err := c.bindRead()
	if err != nil {
		return nil, err
	}
	path := h.Path()
	h.Close()
	cwd, _ := os.Getwd()
	st, err := doctor.BuildStatus(c.ctx, doctor.Options{
		Path:         path,
		WorkspaceDir: cwd,
		Service:      c.svc,
	})
	if err != nil {
		return nil, err
	}
	if bound.RoleKind == "peer" || bound.CrossEntity {
		st.Hidden = false
	}
	var b strings.Builder
	hiddenTag := ""
	if st.Hidden {
		hiddenTag = " (hidden)"
	}
	fmt.Fprintf(&b, "entity %s%s\nstructure: %s\n", st.EntityID, hiddenTag, st.Structure.Status)
	for _, ch := range st.Structure.Checks {
		fmt.Fprintf(&b, "  %-15s %-6s %s\n", ch.Name, ch.Status, ch.Summary)
	}
	m := st.Maintenance
	fmt.Fprintf(&b, "maintenance: %d entries (%d grounded), %d sessions (%d turns), %d pending proposals, %d unsorted (%d active), %d uncatalogued topics, unspecified %.0f%%\n",
		m.EntryCount, m.GroundedEntriesCount, m.SessionCount, m.SessionTurnCount, m.PendingProposals, m.UnsortedEntries, m.ActiveUnsortedEntries, len(m.UncataloguedTopics), 100*m.UnspecifiedRatio)
	if m.Index != nil {
		if m.Index.Present {
			state := "fresh"
			if m.Index.Stale {
				state = "stale"
			} else if m.Index.DeltaSegments > 0 {
				state = fmt.Sprintf("fresh+%d delta", m.Index.DeltaSegments)
			}
			fmt.Fprintf(&b, "index: %s (%s, %d anchors: paths=%d errors=%d symbols=%d)\n",
				m.Index.IndexVersion, state, m.Index.Stats.TotalAnchors, m.Index.Stats.PathAnchors, m.Index.Stats.ErrorAnchors, m.Index.Stats.SymbolAnchors)
		} else {
			fmt.Fprintf(&b, "index: not built (current %s; auto-builds on world/associate or `sula-bio index rebuild`)\n", m.Index.CurrentVersion)
		}
	}
	p := st.Persistence
	gitState := fmt.Sprintf("%t", p.GitInitialized)
	if p.GitInitialized && p.GitManagedBy == "parent" {
		gitState = "true(parent)"
	}
	fmt.Fprintf(&b, "persistence: git=%s uncommitted=%d untracked=%d unpushed=%d ledger_head=%s laws_head=%s\n",
		gitState, p.Uncommitted, p.Untracked, p.Unpushed, short(p.LedgerHead), short(p.LawsHead))
	code := 0
	if st.Structure.Status != "ok" {
		code = 5
	}
	return exitResult{humanText{b.String(), st}, code}, nil
}

func short(s string) string { return s[:min(len(s), 17)] }

func (c *cli) cmdDoctor(args []string) (any, error) {
	fs := c.flags("doctor")
	fix := fs.Bool("fix", false, "repair provably safe structure issues")
	provenance := fs.Bool("provenance", false, "audit shared-plane records against PrivateRoot/journal/ (W_FORGED_OR_FOREIGN)")
	checkHarnesses := fs.Bool("check-harnesses", false, "also check host harness fences outside the ledger")
	fixHarness := fs.Bool("fix-harnesses", false, "also repair harness fences outside the ledger")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	cwd, _ := os.Getwd()
	s, err := c.session(route.Full)
	if err != nil {
		return nil, err
	}
	h, bound, err := s.BindRead(c.g.entity)
	if err != nil {
		if s.WorkspaceLinkError() != nil && c.g.entity == "" {
			rep := doctor.Report{
				Healthy: false,
				Checks: []doctor.Check{{
					Name:    "workspace_link",
					Status:  "error",
					Summary: fmt.Sprintf("%s invalid: %v", s.WorkspaceLinkPath(), s.WorkspaceLinkError()),
				}},
			}
			var b strings.Builder
			for _, ch := range rep.Checks {
				fmt.Fprintf(&b, "%-15s %-6s %s\n", ch.Name, ch.Status, ch.Summary)
			}
			return exitResult{humanText{b.String(), rep}, 5}, nil
		}
		return nil, err
	}
	if *fix && bound.RoleKind == "peer" && !bound.Writable {
		h.Close()
		return nil, &bio.Error{Code: "E_PEER_READONLY", Message: "peer is mounted read-only; doctor --fix forbidden"}
	}
	if *fix {
		if cfg, cErr := bio.OpenConfig(h); cErr == nil {
			if fErr := bio.CheckFormatWrite(cfg.FormatAccess); fErr != nil {
				h.Close()
				return nil, fErr
			}
		} else if strings.HasPrefix(bio.ErrorPayload(cErr).Code, "E_FORMAT_") {
			h.Close()
			return nil, cErr
		}
	}
	path := h.Path()
	h.Close()
	opts := doctor.Options{Path: path, WorkspaceDir: cwd, Service: c.svc, Fix: *fix, FixHarnesses: *fixHarness, Provenance: *provenance}
	isHost := bound.Handle == "@host" || slices.Contains(bound.Aliases, "@host")
	if isHost || *checkHarnesses || *fixHarness {
		if env, err := harness.DefaultEnv(); err == nil {
			opts.Env = env
		}
	}
	ctx, cancel := c.timeoutCtx()
	defer cancel()
	rep := doctor.Run(ctx, opts)
	if userHome, hErr := os.UserHomeDir(); hErr == nil && userHome != "" {
		cfgDir := strings.TrimSpace(os.Getenv("SULA_BIO_CONFIG"))
		if cfgDir == "" {
			cfgDir = store.DefaultConfigDir(userHome)
		}
		if disc := capture.DiscoverUnmanagedConversationSources(capture.AutoDiscoverOptions{
			UserHome:      userHome,
			HostConfigDir: cfgDir,
		}); len(disc.Sources) > 0 {
			rep.Advisory = append(rep.Advisory, fmt.Sprintf("discovered %d unmanaged active transcript source(s); run `sula-bio harvest --adopt`", len(disc.Sources)))
		}
	}
	var b strings.Builder
	for _, ch := range rep.Checks {
		fmt.Fprintf(&b, "%-15s %-6s %s\n", ch.Name, ch.Status, ch.Summary)
		for _, d := range ch.Details {
			fmt.Fprintf(&b, "    %s\n", d)
		}
	}
	for _, a := range rep.Advisory {
		fmt.Fprintf(&b, "advisory: %s\n", a)
	}
	code := 0
	if !rep.Healthy {
		code = 5
	}
	return exitResult{humanText{b.String(), rep}, code}, nil
}

func (c *cli) attachDetach(args []string, attach bool) (any, error) {
	name := "detach"
	if attach {
		name = "attach"
	}
	fs := c.flags(name)
	dry := fs.Bool("dry-run", false, "preview only")
	if err := c.parseFlags(fs, args, true); err != nil {
		return nil, err
	}
	if fs.NArg() != 1 {
		return nil, usage("usage: sula-bio attach|detach <agy|claude|codex|hermes>")
	}
	env, err := harness.DefaultEnv()
	if err != nil {
		return nil, err
	}
	a, ok := harness.FindAdapter(fs.Arg(0))
	if !ok {
		return nil, usage("unknown harness %q", fs.Arg(0))
	}
	if attach {
		return a.Attach(env, *dry)
	}
	return a.Detach(env, *dry)
}

func (c *cli) cmdAttach(args []string) (any, error) { return c.attachDetach(args, true) }
func (c *cli) cmdDetach(args []string) (any, error) { return c.attachDetach(args, false) }

const defaultMCPMemoryLimitBytes int64 = 512 << 20 // 512 MiB soft ceiling for long-lived MCP servers

func applyDefaultMCPMemoryLimit() int64 {
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) != "" {
		return -1
	}
	debug.SetMemoryLimit(defaultMCPMemoryLimitBytes)
	return defaultMCPMemoryLimitBytes
}

func (c *cli) cmdMCP(args []string) error {
	applyDefaultMCPMemoryLimit()
	fs := c.flags("mcp")
	profile := fs.String("profile", "core", "core|full|readonly|guard")
	workspace := fs.String("workspace", "", "workspace directory bound at startup")
	if err := c.parse(fs, args); err != nil {
		return err
	}
	p := route.Profile(*profile)
	if !slices.Contains([]route.Profile{route.Core, route.Full, route.Readonly, route.Guard}, p) {
		return usage("--profile must be core, full, readonly or guard")
	}
	s, err := route.OpenSession(route.SessionOptions{Profile: p, WorkspaceCWD: *workspace, FlagHome: c.g.home, FlagHere: c.g.here,
		ExtraRoots: c.g.roots, SystemRoot: os.Getenv("SULA_BIO_SYSTEM_ROOT")})
	if err != nil {
		return err
	}
	e := c.engine(s)
	e.Guard = &guard.Engine{Bio: c.svc}
	e.WorkspaceLocked = strings.TrimSpace(*workspace) != ""
	return e.Serve(c.ctx, c.stdin, c.stdout)
}

func usageVersionLabel() string {
	if strings.HasPrefix(version, "v") {
		return version
	}
	return "v" + version
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, "sula-bio — Sula Bio %s entity memory (Tynvik Works)\n\n", usageVersionLabel())
	fmt.Fprint(w, `Usage: sula-bio [--entity H | --home P | --here] [--json] <command>
       sula-bio help <command> [subcommand]

Core commands
  onboard     one-click 60-second project bootstrap (init, setup, milestones, transcript harvest, ore & Portrait v2)
  init        initialize an entity ledger (--kind, --name, --subject, --trusted-git, --bootstrap)
  setup       detect and attach local agent harnesses (--dry-run, --only, --init-host)
  describe    compact entity portrait with due reviews & grain (--mode compact|full, --budget)
  world       folded world state + grain (--entity @peers|*, --topic, --subject-prefix, --due-within, --due-before, --due-only, --cursor)
  associate   dual-frequency precision association (<cue...>, --layer, --scope, --model, --role, --limit)
  recall      search entries and sessions (--query, --id, --verbose, --topic, --layer, --scope, --model, --role)
  trace       bidirectional provenance trace (entry ID <-> session:<id>#turn:<seq> <-> laws)
  tell        record knowledge with temporal law & lineage (--kind, --topic, --title, --text, --source, --role, --model, --scope, --review-at)
  laws        view or CAS-update standing laws (show, log, add, edit, remove, verify)
  doctor      verify ledger integrity, permissions, peers, workspace link, and harness wiring (--fix)
  upgrade     signed atomic self-upgrade (--check, --url, --force)

Run 'sula-bio help --all' for full plumbing, peer federation & migration commands.
`)
}

func printUsageAll(w io.Writer) {
	fmt.Fprintf(w, "sula-bio — Sula Bio %s full command reference (Tynvik Works)\n\n", usageVersionLabel())
	fmt.Fprint(w, `Usage: sula-bio [--entity H | --home P | --here] [--root P]... [--json] [--no-refresh] [--timeout D] <command>
       sula-bio help <command> [subcommand]

Entities and routing
  onboard         one-click bootstrap: init/reuse ledger, harness setup, bounded milestones, scoped transcript harvest & Portrait v2 (--name, --kind, --no-setup, --max-commits, --harvest-timeout)
  init            create a ledger (--kind, --name, --role-kind, --subject, --trusted-git, --no-git, --own-git, --bootstrap, --fork-from H --why W)
  context         list authorized entities and handles (@host, @here, verified peers, aliases, @id:<hex>)
  peer            target-verified peer authorization (link --from A --as B --to P [--back-as A] [--access readonly|readwrite] [--scope full|state-only] [--allow-topic T] [--allow-subject-prefix P] [--allow-sessions], list, revoke --target T)
  link | unlink   bind or remove workspace/host links (link <path> <entity|@host|none> [--host] [--exact] [--yes]; unlink <path> [--host])
  link-workspace  manage 0600 .sula-bio-link pointer (--workspace DIR --home LEDGER | --unlink)
  register        register --alias A --home P;  unregister --alias A
  hide | unhide   toggle local private visibility (blocks external discovery & cross-directory queries)
  rebind          same entity, new path, subject, policy or role (--new-home, --subject, --trusted-git, --read-refresh, --mark-primary|--mark-backup, --why)

Read & retrieval
  describe    entity portrait (--mode compact|full, --budget);  live (probe)  live observer sample
  world       folded world state & grain (--entity @peers|*, --topic, --subject, --subject-prefix, --due-within, --due-before, --due-only, --layer all|state|grain, --scope, --model, --role, --budget, --cursor)
  associate   dual-frequency precision association (<cue...> | --cue, --layer, --scope, --model, --role, --limit, --budget)
  recall      search entries (--id, --verbose, --query, --topic, --layer, --scope, --model, --role, --include-sessions, --axis, --cursor; --entity @peers|*)
  session     session log cabin (list, show, search, append)
  trace       bidirectional provenance trace (entry ID <-> session:<id>#turn:<seq> <-> laws)
  laws show   standing laws;  laws log
  topics list catalogued topics and entry counts
  status      structure, maintenance, index, persistence;  doctor [--fix] [--check-harnesses] [--fix-harnesses]

Write & capture (always names its target when several entities are in context)
  tell | note | infer | correct | resolve | annotate     record knowledge with provenance, temporal law & lineage
  harvest [--due] [--backfill] [--discover|--adopt] [--dry-run] [--source all|<adapter>] [--stdin]  four-tier capture, structural auto-discovery, spool & attrib@1 projection
  ingest [--hook auto|<adapter>] [--file P] [--dry-run] [--quiet]  Tier B hook (vendor-agnostic auto or named) or direct turn@1 / OTLP-JSON ingestion
  spool status|triage|assign|dismiss                               inspect, triage, assign, or dismiss host spool backlog
  reattribute [--dry-run] [--reset-manual]                         re-score turns with attrib@1 & idempotently purge obsolete projections
  run [--entity H] -- <cmd> [args...]                    zero-MITM process wrapper injecting SULA_BIO_ENTITY & OTEL attrs
  index rebuild                                          rebuild derived world index in local/
  session append                                         append redacted, hash-chained turn to sessions/
  signal ingest                                          typed external signals (JSON lines)
  observe [--apply|--precheck]   archaeology [--apply]   carrier changes and history traces
  laws add|edit|remove|verify --expect-head H --op-id O --why W;  laws render --force
  proposals list|show|accept|reject                      review guard proposals
  guard brief|next|answer|tell                           small-model surface (proposals only)

Maintenance
  views rebuild [--check]   redact check|blocklist

Integration & release
  setup [--dry-run] [--only CSV] [--detach] [--init-host] [--timer [--print]]  auto-detect harnesses or generate non-daemon OS timer
  attach|detach <agy|claude|codex|hermes>   mcp [--profile core|full|readonly|guard] [--workspace DIR]   version
  upgrade [--check] [--url URL] [--target PATH] [--pubkey HEX] [--force]   verified atomic self-upgrade
  release-manifest --dist DIR --version V --base-url URL --out FILE [--sign-key K]   release-keygen
`)
}
