package harness

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/tynvik/sula-bio/internal/safeexec"
)

// Env abstracts host paths and PATH lookups so tests never touch real user configs.
type Env struct {
	HomeDir  string
	BinPath  string
	LookPath func(string) (string, error)
}

// DefaultEnv constructs an Env using the current user's home and PATH.
func DefaultEnv() (Env, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Env{}, err
	}
	bin := "sula-bio"
	if exe, err := os.Executable(); err == nil && exe != "" {
		bin = exe
	}
	return Env{
		HomeDir:  home,
		BinPath:  bin,
		LookPath: safeexec.LookPath,
	}, nil
}

func (e Env) hasBin(name string) bool {
	if e.LookPath == nil {
		return false
	}
	_, err := e.LookPath(name)
	return err == nil
}

func (e Env) pathExists(rel string) bool {
	if e.HomeDir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(e.HomeDir, rel))
	return err == nil
}

func (e Env) effectiveBin() string {
	if e.BinPath != "" {
		return e.BinPath
	}
	return "sula-bio"
}

// AdapterStatus describes one harness integration state.
type AdapterStatus struct {
	Name     string   `json:"name"`
	Detected bool     `json:"detected"`
	State    string   `json:"state"` // attached, missing, drifted, malformed, not_detected, permission_blocked
	Targets  []string `json:"targets,omitempty"`
	Issues   []string `json:"issues,omitempty"`
	Guidance string   `json:"guidance,omitempty"`
}

// ActionResult reports what Attach or Detach did (or would do under dry-run).
type ActionResult struct {
	Harness string   `json:"harness"`
	Action  string   `json:"action"` // attach, detach
	Changed bool     `json:"changed"`
	DryRun  bool     `json:"dry_run"`
	Files   []string `json:"files,omitempty"`
	Notes   []string `json:"notes,omitempty"`
}

// Adapter is the extensible Multi-Harness Bridge interface.
type Adapter interface {
	Name() string
	Detect(env Env) bool
	Status(env Env) AdapterStatus
	Attach(env Env, dryRun bool) (ActionResult, error)
	Detach(env Env, dryRun bool) (ActionResult, error)
}

// BuiltinAdapters returns the v1 harness adapters in canonical order.
func BuiltinAdapters() []Adapter {
	return []Adapter{
		agyAdapter{},
		claudeAdapter{},
		codexAdapter{},
		hermesAdapter{},
	}
}

// FindAdapter looks up a harness adapter by name.
func FindAdapter(name string) (Adapter, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, a := range BuiltinAdapters() {
		if a.Name() == name {
			return a, true
		}
	}
	return nil, false
}

// --- Antigravity (agy) native plugin adapter ---

type agyAdapter struct{}

func (agyAdapter) Name() string { return "agy" }

func (agyAdapter) Detect(env Env) bool {
	return env.pathExists(".gemini/config") || env.hasBin("agy")
}

func (a agyAdapter) pluginDir(env Env) string {
	return filepath.Join(env.HomeDir, ".gemini", "config", "plugins", "sula-bio")
}

func (a agyAdapter) globalMCPPath(env Env) string {
	return filepath.Join(env.HomeDir, ".gemini", "config", "mcp_config.json")
}

func (a agyAdapter) legacyMCPPath(env Env) string {
	return filepath.Join(a.pluginDir(env), "mcp_config.json")
}

func (a agyAdapter) expectedFiles(env Env) map[string]string {
	pluginJSON := "{\n  \"name\": \"sula-bio\",\n  \"version\": \"1.1.7\",\n  \"description\": \"Plain-text entity biography: universal filesystem engine, state and grain dual time, Slot Gravity, Shape@1 structural resonance, append-only amend, Portrait v2, O(k) turn_index.bin, deterministic tension detection, federated multi-entity world, scoped peer federation, MCP workspace roots, real-time event-driven attribution, trace, live observer, and standing laws.\"\n}\n"
	rulesMD := "# Sula Bio\n\n" + RenderFencedBlock(DefaultPointerBody()) + "\n"
	return map[string]string{
		"plugin.json":     pluginJSON,
		"rules/AGENTS.md": rulesMD,
	}
}

func isManagedAgyFile(rel string, data []byte) bool {
	if rel == "plugin.json" {
		var m map[string]any
		if json.Unmarshal(data, &m) == nil && m["name"] == "sula-bio" {
			return true
		}
	}
	return false
}

func (a agyAdapter) Status(env Env) AdapterStatus {
	st := AdapterStatus{Name: a.Name(), Detected: a.Detect(env)}
	if !st.Detected {
		st.State = "not_detected"
		return st
	}
	dir := a.pluginDir(env)
	expected := a.expectedFiles(env)
	missing := 0
	drifted := 0
	malformed := false
	for _, rel := range []string{"plugin.json", "rules/AGENTS.md"} {
		want := expected[rel]
		p := filepath.Join(dir, rel)
		st.Targets = append(st.Targets, p)
		got, err := os.ReadFile(p)
		if err != nil {
			missing++
			st.Issues = append(st.Issues, "missing "+rel)
			continue
		}
		if rel == "rules/AGENTS.md" {
			state, fErr := CheckFence(string(got), DefaultPointerBody())
			switch state {
			case "ok":
				continue
			case "malformed":
				malformed = true
				st.Issues = append(st.Issues, fmt.Sprintf("malformed %s: %v", rel, fErr))
				continue
			}
		}
		if string(got) != want {
			drifted++
			st.Issues = append(st.Issues, "drifted "+rel)
		}
	}

	globalMCP := a.globalMCPPath(env)
	st.Targets = append(st.Targets, globalMCP)
	globalMCPOK := false
	globalDoc, err := readMCPJSON(globalMCP)
	if err != nil {
		malformed = true
		st.Issues = append(st.Issues, err.Error())
	} else if rawEntry, ok := globalDoc.servers["sula-bio"]; !ok {
		missing++
		st.Issues = append(st.Issues, "missing sula-bio in ~/.gemini/config/mcp_config.json")
	} else if !agyMCPEntryMatches(rawEntry, env.effectiveBin()) {
		drifted++
		st.Issues = append(st.Issues, "drifted sula-bio in ~/.gemini/config/mcp_config.json")
	} else {
		globalMCPOK = true
	}

	legacyMCP := a.legacyMCPPath(env)
	if _, statErr := os.Lstat(legacyMCP); statErr == nil {
		legacyDoc, lErr := readMCPJSON(legacyMCP)
		if lErr != nil {
			malformed = true
			st.Issues = append(st.Issues, "legacy plugin "+lErr.Error())
		} else if _, hasLegacy := legacyDoc.servers["sula-bio"]; hasLegacy {
			drifted++
			st.Issues = append(st.Issues, "legacy ~/.gemini/config/plugins/sula-bio/mcp_config.json contains sula-bio; migrate to ~/.gemini/config/mcp_config.json via sula-bio setup or doctor --fix")
		}
	}

	if !globalMCPOK {
		st.Guidance = "Run sula-bio setup to register sula-bio in ~/.gemini/config/mcp_config.json"
	}

	totalTargets := len(expected) + 1
	switch {
	case malformed:
		st.State = "malformed"
	case missing == totalTargets && drifted == 0:
		st.State = "missing"
	case missing > 0 || drifted > 0:
		st.State = "drifted"
	default:
		st.State = "attached"
	}
	return st
}

func checkTarget(home, path string) error {
	if home == "" {
		return errors.New("home is required")
	}
	rel, err := filepath.Rel(home, path)
	if err != nil || !filepath.IsLocal(rel) {
		return errors.New("target outside home")
	}
	p := home
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		p = filepath.Join(p, part)
		st, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return errors.New("linked target " + p)
		}
	}
	return nil
}

func (a agyAdapter) Attach(env Env, dryRun bool) (ActionResult, error) {
	dir := a.pluginDir(env)
	expected := a.expectedFiles(env)
	globalMCP := a.globalMCPPath(env)
	legacyMCP := a.legacyMCPPath(env)
	res := ActionResult{Harness: a.Name(), Action: "attach", DryRun: dryRun}

	// Validate global and legacy MCP configs before mutating anything on disk.
	if err := checkTarget(env.HomeDir, globalMCP); err != nil {
		return res, err
	}
	globalDoc, err := readMCPJSON(globalMCP)
	if err != nil {
		return res, err
	}

	var legacyDoc mcpJSONDoc
	legacyPresent := false
	if _, statErr := os.Lstat(legacyMCP); statErr == nil {
		if err := checkTarget(env.HomeDir, legacyMCP); err != nil {
			return res, err
		}
		legacyDoc, err = readMCPJSON(legacyMCP)
		if err != nil {
			return res, err
		}
		legacyPresent = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return res, statErr
	}

	for _, rel := range []string{"plugin.json", "rules/AGENTS.md"} {
		want := expected[rel]
		p := filepath.Join(dir, rel)
		if err := checkTarget(env.HomeDir, p); err != nil {
			return res, err
		}
		got, err := os.ReadFile(p)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return res, err
		}
		if err == nil && rel == "rules/AGENTS.md" {
			want, _, err = UpsertFencedBlock(string(got), DefaultPointerBody())
			if err != nil {
				return res, err
			}
		}
		if err == nil && rel != "rules/AGENTS.md" && string(got) != want && !isManagedAgyFile(rel, got) {
			return res, fmt.Errorf("existing plugin configuration differs: %s", p)
		}
		if err == nil && string(got) == want {
			continue
		}
		res.Changed = true
		res.Files = append(res.Files, p)
		if !dryRun {
			if err := writeFileAtomicPreservingMode(p, want); err != nil {
				return res, err
			}
		}
	}

	// Upsert sula-bio into global ~/.gemini/config/mcp_config.json.
	if rawEntry, ok := globalDoc.servers["sula-bio"]; !ok || !agyMCPEntryMatches(rawEntry, env.effectiveBin()) {
		desired, err := desiredAgyMCPEntryRaw(env.effectiveBin())
		if err != nil {
			return res, err
		}
		globalDoc.servers["sula-bio"] = desired
		updated, err := marshalMCPJSON(globalDoc.doc, globalDoc.servers)
		if err != nil {
			return res, err
		}
		res.Changed = true
		res.Files = append(res.Files, globalMCP)
		if !dryRun {
			if err := writeFileAtomicPreservingMode(globalMCP, updated); err != nil {
				return res, err
			}
		}
	}

	// Migrate legacy ~/.gemini/config/plugins/sula-bio/mcp_config.json if it still defines sula-bio.
	if legacyPresent {
		removedFile, changed, err := cleanLegacyAgyMCP(legacyMCP, legacyDoc, dryRun)
		if err != nil {
			return res, err
		}
		if changed {
			res.Changed = true
			res.Files = append(res.Files, legacyMCP)
			if removedFile {
				res.Notes = append(res.Notes, "migrate legacy plugin mcp_config.json: remove file (sula-bio moved to ~/.gemini/config/mcp_config.json)")
			} else {
				res.Notes = append(res.Notes, "migrate legacy plugin mcp_config.json: remove sula-bio entry and preserve other entries")
			}
		}
	}

	return res, nil
}

func (a agyAdapter) Detach(env Env, dryRun bool) (ActionResult, error) {
	dir := a.pluginDir(env)
	globalMCP := a.globalMCPPath(env)
	legacyMCP := a.legacyMCPPath(env)
	res := ActionResult{Harness: a.Name(), Action: "detach", DryRun: dryRun}

	// 1. Remove only the sula-bio entry from global ~/.gemini/config/mcp_config.json (never delete the file).
	if _, statErr := os.Lstat(globalMCP); statErr == nil {
		if err := checkTarget(env.HomeDir, globalMCP); err != nil {
			return res, err
		}
		globalDoc, err := readMCPJSON(globalMCP)
		if err != nil {
			return res, err
		}
		if _, hasSula := globalDoc.servers["sula-bio"]; hasSula {
			delete(globalDoc.servers, "sula-bio")
			updated, err := marshalMCPJSON(globalDoc.doc, globalDoc.servers)
			if err != nil {
				return res, err
			}
			res.Changed = true
			res.Files = append(res.Files, globalMCP)
			if !dryRun {
				if err := writeFileAtomicPreservingMode(globalMCP, updated); err != nil {
					return res, err
				}
			}
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return res, statErr
	}

	// 2. Clean legacy plugin mcp_config.json if present.
	if _, statErr := os.Lstat(legacyMCP); statErr == nil {
		if err := checkTarget(env.HomeDir, legacyMCP); err != nil {
			return res, err
		}
		legacyDoc, err := readMCPJSON(legacyMCP)
		if err != nil {
			return res, err
		}
		if _, changed, err := cleanLegacyAgyMCP(legacyMCP, legacyDoc, dryRun); err != nil {
			return res, err
		} else if changed {
			res.Changed = true
			res.Files = append(res.Files, legacyMCP)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return res, statErr
	}

	// 3. Clean managed plugin files and empty plugin directory.
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return res, nil
	}
	for _, rel := range []string{"plugin.json", "rules/AGENTS.md"} {
		want := a.expectedFiles(env)[rel]
		p := filepath.Join(dir, rel)
		if err := checkTarget(env.HomeDir, p); err != nil {
			return res, err
		}
		data, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return res, err
		}
		if rel == "rules/AGENTS.md" && string(data) != want {
			updated, changed, err := RemoveFencedBlock(string(data))
			if err != nil {
				return res, err
			}
			if changed {
				res.Changed = true
				res.Files = append(res.Files, p)
				if !dryRun {
					if err := writeFileAtomicPreservingMode(p, updated); err != nil {
						return res, err
					}
				}
			}
			continue
		}
		if string(data) == want || (rel != "rules/AGENTS.md" && isManagedAgyFile(rel, data)) {
			res.Changed = true
			res.Files = append(res.Files, p)
			if !dryRun {
				if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
					return res, err
				}
			}
		}
	}
	if !dryRun {
		_ = os.Remove(filepath.Join(dir, "rules"))
		_ = os.Remove(dir)
	}
	return res, nil
}

// --- Markdown fenced-block helper for claude / codex / hermes ---

func markdownStatus(env Env, targets []string) (state string, issues []string) {
	body := DefaultPointerBody()
	okCount := 0
	missingCount := 0
	for _, p := range targets {
		data, err := os.ReadFile(p)
		if err != nil {
			if os.IsPermission(err) {
				return "permission_blocked", []string{"permission denied reading " + p}
			}
			missingCount++
			issues = append(issues, "missing fence in "+filepath.Base(p))
			continue
		}
		fState, fErr := CheckFence(string(data), body)
		switch fState {
		case "ok":
			okCount++
		case "missing":
			missingCount++
			issues = append(issues, "missing fence in "+filepath.Base(p))
		case "drifted":
			issues = append(issues, "drifted fence in "+filepath.Base(p))
		case "malformed":
			issues = append(issues, fmt.Sprintf("malformed fence in %s: %v", filepath.Base(p), fErr))
			return "malformed", issues
		}
	}
	switch {
	case okCount == len(targets):
		return "attached", nil
	case missingCount == len(targets):
		return "missing", issues
	default:
		return "drifted", issues
	}
}

func attachMarkdownTargets(home, harnessName string, targets []string, dryRun bool) (ActionResult, error) {
	res := ActionResult{Harness: harnessName, Action: "attach", DryRun: dryRun}
	body := DefaultPointerBody()
	for _, p := range targets {
		if err := checkTarget(home, p); err != nil {
			return res, err
		}
		raw, err := os.ReadFile(p)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			if os.IsPermission(err) {
				res.Notes = append(res.Notes, fmt.Sprintf("skipped %s: permission denied (respecting local isolation)", p))
				continue
			}
			return res, err
		}
		updated, changed, err := UpsertFencedBlock(string(raw), body)
		if err != nil {
			return res, fmt.Errorf("%s: %w", p, err)
		}
		if !changed {
			continue
		}
		res.Changed = true
		res.Files = append(res.Files, p)
		if !dryRun {
			if err := writeFileAtomicPreservingMode(p, updated); err != nil {
				if os.IsPermission(err) {
					res.Notes = append(res.Notes, fmt.Sprintf("cannot write %s: permission denied (respecting local isolation)", p))
					res.Changed = false
					continue
				}
				return res, err
			}
		}
	}
	return res, nil
}

func detachMarkdownTargets(home, harnessName string, targets []string, dryRun bool) (ActionResult, error) {
	res := ActionResult{Harness: harnessName, Action: "detach", DryRun: dryRun}
	for _, p := range targets {
		if err := checkTarget(home, p); err != nil {
			return res, err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if os.IsPermission(err) {
				res.Notes = append(res.Notes, fmt.Sprintf("skipped %s: permission denied", p))
				continue
			}
			return res, err
		}
		updated, changed, err := RemoveFencedBlock(string(raw))
		if err != nil {
			return res, fmt.Errorf("%s: %w", p, err)
		}
		if !changed {
			continue
		}
		res.Changed = true
		res.Files = append(res.Files, p)
		if !dryRun {
			if err := writeFileAtomicPreservingMode(p, updated); err != nil {
				return res, err
			}
		}
	}
	return res, nil
}

// --- Claude Code adapter ---

type claudeAdapter struct{}

func (claudeAdapter) Name() string { return "claude" }

func (claudeAdapter) Detect(env Env) bool {
	return env.pathExists(".claude") || env.hasBin("claude")
}

func (a claudeAdapter) targets(env Env) []string {
	return []string{filepath.Join(env.HomeDir, ".claude", "CLAUDE.md")}
}

func (a claudeAdapter) Status(env Env) AdapterStatus {
	st := AdapterStatus{Name: a.Name(), Detected: a.Detect(env)}
	if !st.Detected {
		st.State = "not_detected"
		return st
	}
	targets := a.targets(env)
	settingsPath := claudeSettingsPath(env)
	st.Targets = append(targets, settingsPath)
	mdState, mdIssues := markdownStatus(env, targets)
	st.Issues = append(st.Issues, mdIssues...)

	hookState, hookErr := checkClaudeHooksState(env)
	switch hookState {
	case "missing":
		st.Issues = append(st.Issues, "missing sula-bio lifecycle hooks in ~/.claude/settings.json")
	case "drifted":
		st.Issues = append(st.Issues, "drifted sula-bio lifecycle hooks in ~/.claude/settings.json")
	case "malformed":
		st.Issues = append(st.Issues, fmt.Sprintf("malformed ~/.claude/settings.json: %v", hookErr))
	case "permission_blocked":
		st.Issues = append(st.Issues, fmt.Sprintf("permission denied reading %s", settingsPath))
	}

	switch {
	case mdState == "permission_blocked" || hookState == "permission_blocked":
		st.State = "permission_blocked"
	case mdState == "malformed" || hookState == "malformed":
		st.State = "malformed"
	case mdState == "attached" && hookState == "ok":
		st.State = "attached"
	case mdState == "missing" && hookState == "missing":
		st.State = "missing"
	default:
		st.State = "drifted"
	}

	// Read-only check for MCP registration in ~/.claude.json or ~/.claude/settings.json.
	if !fileContainsAny(env.HomeDir, []string{".claude.json", ".claude/settings.json"}, `"mcpServers"`) ||
		!fileContainsAny(env.HomeDir, []string{".claude.json", ".claude/settings.json"}, "sula-bio") {
		st.Guidance = fmt.Sprintf("MCP not detected in Claude config; register with: claude mcp add sula-bio -- %s mcp", env.effectiveBin())
	}
	return st
}

func (a claudeAdapter) Attach(env Env, dryRun bool) (ActionResult, error) {
	res, err := attachMarkdownTargets(env.HomeDir, a.Name(), a.targets(env), dryRun)
	if err != nil {
		return res, err
	}
	hChanged, hPath, hNote, hErr := upsertClaudeHooks(env, dryRun)
	if hErr != nil {
		return res, hErr
	}
	if hNote != "" {
		res.Notes = append(res.Notes, hNote)
	}
	if hChanged {
		res.Changed = true
		res.Files = append(res.Files, hPath)
	}
	if !fileContainsAny(env.HomeDir, []string{".claude.json", ".claude/settings.json"}, `"mcpServers"`) ||
		!fileContainsAny(env.HomeDir, []string{".claude.json", ".claude/settings.json"}, "sula-bio") {
		res.Notes = append(res.Notes, fmt.Sprintf("MCP guidance: claude mcp add sula-bio -- %s mcp", env.effectiveBin()))
	}
	return res, nil
}

func (a claudeAdapter) Detach(env Env, dryRun bool) (ActionResult, error) {
	res, err := detachMarkdownTargets(env.HomeDir, a.Name(), a.targets(env), dryRun)
	if err != nil {
		return res, err
	}
	hChanged, hPath, hNote, hErr := removeClaudeHooks(env, dryRun)
	if hErr != nil {
		return res, hErr
	}
	if hNote != "" {
		res.Notes = append(res.Notes, hNote)
	}
	if hChanged {
		res.Changed = true
		res.Files = append(res.Files, hPath)
	}
	return res, nil
}

// --- Codex adapter ---

type codexAdapter struct{}

func (codexAdapter) Name() string { return "codex" }

func (codexAdapter) Detect(env Env) bool {
	return env.pathExists(".codex") || env.hasBin("codex")
}

func (a codexAdapter) targets(env Env) []string {
	return []string{filepath.Join(env.HomeDir, ".codex", "AGENTS.md")}
}

func (a codexAdapter) configPath(env Env) string {
	return filepath.Join(env.HomeDir, ".codex", "config.toml")
}

func (a codexAdapter) Status(env Env) AdapterStatus {
	st := AdapterStatus{Name: a.Name(), Detected: a.Detect(env)}
	if !st.Detected {
		st.State = "not_detected"
		return st
	}
	targets := a.targets(env)
	cfgPath := a.configPath(env)
	st.Targets = append(targets, cfgPath)
	mdState, mdIssues := markdownStatus(env, targets)
	st.Issues = append(st.Issues, mdIssues...)

	tomlState := "missing"
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsPermission(err) {
			tomlState = "permission_blocked"
			st.Issues = append(st.Issues, "permission denied reading "+cfgPath)
		} else if !errors.Is(err, os.ErrNotExist) {
			tomlState = "malformed"
			st.Issues = append(st.Issues, fmt.Sprintf("reading %s: %v", cfgPath, err))
		} else {
			st.Issues = append(st.Issues, "missing [mcp_servers.sula-bio] in ~/.codex/config.toml")
		}
	} else {
		var cErr error
		tomlState, cErr = checkCodexMCPConfig(string(raw), env.effectiveBin())
		switch tomlState {
		case "missing":
			st.Issues = append(st.Issues, "missing [mcp_servers.sula-bio] in ~/.codex/config.toml")
		case "drifted":
			st.Issues = append(st.Issues, "drifted [mcp_servers.sula-bio] in ~/.codex/config.toml")
		case "malformed":
			st.Issues = append(st.Issues, fmt.Sprintf("malformed ~/.codex/config.toml: %v", cErr))
		}
	}

	if tomlState != "ok" {
		st.Guidance = fmt.Sprintf("Configure ~/.codex/config.toml: [mcp_servers.sula-bio] command = %q args = [\"mcp\"]", env.effectiveBin())
	}

	switch {
	case mdState == "permission_blocked" || tomlState == "permission_blocked":
		st.State = "permission_blocked"
	case mdState == "malformed" || tomlState == "malformed":
		st.State = "malformed"
	case mdState == "attached" && tomlState == "ok":
		st.State = "attached"
	case mdState == "missing" && tomlState == "missing":
		st.State = "missing"
	default:
		st.State = "drifted"
	}
	return st
}

func (a codexAdapter) Attach(env Env, dryRun bool) (ActionResult, error) {
	res, err := attachMarkdownTargets(env.HomeDir, a.Name(), a.targets(env), dryRun)
	if err != nil {
		return res, err
	}
	cfgPath := a.configPath(env)
	if err := checkTarget(env.HomeDir, cfgPath); err != nil {
		return res, err
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		if os.IsPermission(err) {
			res.Notes = append(res.Notes, fmt.Sprintf("skipped %s: permission denied (respecting local isolation)", cfgPath))
			return res, nil
		}
		return res, err
	}
	updated, changed, err := upsertCodexMCPBlock(string(raw), env.effectiveBin())
	if err != nil {
		return res, fmt.Errorf("%s: %w", cfgPath, err)
	}
	if !changed {
		return res, nil
	}
	res.Changed = true
	res.Files = append(res.Files, cfgPath)
	if !dryRun {
		if err := writeFileAtomicPreservingMode(cfgPath, updated); err != nil {
			if os.IsPermission(err) {
				res.Notes = append(res.Notes, fmt.Sprintf("cannot write %s: permission denied (respecting local isolation)", cfgPath))
				return res, nil
			}
			return res, err
		}
	}
	return res, nil
}

func (a codexAdapter) Detach(env Env, dryRun bool) (ActionResult, error) {
	res, err := detachMarkdownTargets(env.HomeDir, a.Name(), a.targets(env), dryRun)
	if err != nil {
		return res, err
	}
	cfgPath := a.configPath(env)
	if err := checkTarget(env.HomeDir, cfgPath); err != nil {
		return res, err
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return res, nil
		}
		if os.IsPermission(err) {
			res.Notes = append(res.Notes, fmt.Sprintf("skipped %s: permission denied", cfgPath))
			return res, nil
		}
		return res, err
	}
	updated, changed, err := removeCodexMCPBlock(string(raw))
	if err != nil {
		return res, fmt.Errorf("%s: %w", cfgPath, err)
	}
	if !changed {
		return res, nil
	}
	res.Changed = true
	res.Files = append(res.Files, cfgPath)
	if !dryRun {
		if err := writeFileAtomicPreservingMode(cfgPath, updated); err != nil {
			return res, err
		}
	}
	return res, nil
}

// --- Hermes adapter ---

type hermesAdapter struct{}

func (hermesAdapter) Name() string { return "hermes" }

func (hermesAdapter) Detect(env Env) bool {
	return env.pathExists(".hermes") || env.hasBin("hermes")
}

func (a hermesAdapter) targets(env Env) []string {
	return []string{
		filepath.Join(env.HomeDir, ".hermes", "SOUL.md"),
		filepath.Join(env.HomeDir, ".hermes", "AGENTS.md"),
	}
}

func (a hermesAdapter) Status(env Env) AdapterStatus {
	st := AdapterStatus{Name: a.Name(), Detected: a.Detect(env)}
	if !st.Detected {
		st.State = "not_detected"
		return st
	}
	targets := a.targets(env)
	st.Targets = targets
	st.State, st.Issues = markdownStatus(env, targets)
	return st
}

func (a hermesAdapter) Attach(env Env, dryRun bool) (ActionResult, error) {
	return attachMarkdownTargets(env.HomeDir, a.Name(), a.targets(env), dryRun)
}

func (a hermesAdapter) Detach(env Env, dryRun bool) (ActionResult, error) {
	return detachMarkdownTargets(env.HomeDir, a.Name(), a.targets(env), dryRun)
}

func fileContainsAny(home string, relPaths []string, needle string) bool {
	for _, rel := range relPaths {
		data, err := os.ReadFile(filepath.Join(home, rel))
		if err == nil && strings.Contains(string(data), needle) {
			return true
		}
	}
	return false
}
