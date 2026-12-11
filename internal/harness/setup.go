package harness

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// SetupOptions configures a one-click `sula-bio setup` run.
type SetupOptions struct {
	Only   []string
	DryRun bool
	Detach bool
}

// HostInitStatus reports optional @host ledger initialization during setup.
type HostInitStatus struct {
	Path      string `json:"path"`
	EntityID  string `json:"entity_id,omitempty"`
	Created   bool   `json:"created"`
	Existed   bool   `json:"existed"`
	DryRun    bool   `json:"dry_run,omitempty"`
	Skipped   bool   `json:"skipped,omitempty"`
	Note      string `json:"note,omitempty"`
}

// SetupItem reports detection and attach/detach status for one harness client.
type SetupItem struct {
	Harness       string   `json:"harness"`
	Detected      bool     `json:"detected"`
	Action        string   `json:"action"` // attach | detach | skipped
	StateBefore   string   `json:"state_before"`
	StateAfter    string   `json:"state_after"`
	Changed       bool     `json:"changed"`
	DryRun        bool     `json:"dry_run,omitempty"`
	Files         []string `json:"files,omitempty"`
	MCPConfigured bool     `json:"mcp_configured"`
	MCPHint       string   `json:"mcp_hint,omitempty"`
	Notes         []string `json:"notes,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// SetupReport summarizes a `sula-bio setup` invocation.
type SetupReport struct {
	Action     string          `json:"action"` // attach | detach
	DryRun     bool            `json:"dry_run"`
	HomeDir    string          `json:"home_dir"`
	BinPath    string          `json:"bin_path"`
	HostInit   *HostInitStatus `json:"host_init,omitempty"`
	HookScript string          `json:"hook_script,omitempty"`
	HookHint   string          `json:"hook_hint,omitempty"`
	Items      []SetupItem     `json:"items"`
	Detected   int             `json:"detected"`
	Changed    int             `json:"changed"`
}

// RunSetup detects installed agent harnesses and idempotently attaches (or
// detaches) Sula Bio rules and managed MCP configurations.
func RunSetup(env Env, opts SetupOptions) (SetupReport, error) {
	action := "attach"
	if opts.Detach {
		action = "detach"
	}
	rep := SetupReport{
		Action:  action,
		DryRun:  opts.DryRun,
		HomeDir: env.HomeDir,
		BinPath: env.effectiveBin(),
		Items:   []SetupItem{},
	}

	var adapters []Adapter
	if len(opts.Only) == 0 {
		adapters = BuiltinAdapters()
	} else {
		seen := map[string]bool{}
		for _, raw := range opts.Only {
			name := strings.ToLower(strings.TrimSpace(raw))
			if name == "" || seen[name] {
				continue
			}
			a, ok := FindAdapter(name)
			if !ok {
				return rep, fmt.Errorf("unknown harness %q (supported: agy, claude, codex, hermes)", raw)
			}
			seen[name] = true
			adapters = append(adapters, a)
		}
	}

	for _, a := range adapters {
		before := a.Status(env)
		item := SetupItem{
			Harness:     a.Name(),
			Detected:    before.Detected,
			Action:      "skipped",
			StateBefore: before.State,
			StateAfter:  before.State,
			DryRun:      opts.DryRun,
		}
		if !before.Detected {
			rep.Items = append(rep.Items, item)
			continue
		}
		rep.Detected++
		item.Action = action

		var actRes ActionResult
		var err error
		if opts.Detach {
			actRes, err = a.Detach(env, opts.DryRun)
		} else {
			actRes, err = a.Attach(env, opts.DryRun)
		}
		if err != nil {
			item.Error = err.Error()
			rep.Items = append(rep.Items, item)
			continue
		}
		slices.Sort(actRes.Files)
		item.Changed = actRes.Changed
		item.Files = actRes.Files
		item.Notes = actRes.Notes
		if actRes.Changed {
			rep.Changed++
		}

		if opts.DryRun {
			if opts.Detach {
				item.StateAfter = "missing"
			} else {
				item.StateAfter = "attached"
			}
			if !opts.Detach {
				item.MCPHint = before.Guidance
				item.MCPConfigured = before.Guidance == "" && a.Name() != "hermes"
			}
		} else {
			after := a.Status(env)
			item.StateAfter = after.State
			if !opts.Detach {
				item.MCPHint = after.Guidance
				item.MCPConfigured = after.Guidance == "" && a.Name() != "hermes"
			}
		}
		rep.Items = append(rep.Items, item)
	}
	if env.HomeDir != "" {
		touchesClaude := len(opts.Only) == 0
		for _, a := range adapters {
			if a.Name() == "claude" {
				touchesClaude = true
				break
			}
		}
		if opts.Detach {
			if touchesClaude {
				if scriptPath, removed, err := removeClaudeStopHook(env, opts.DryRun); err == nil && removed {
					rep.HookScript = scriptPath
				}
			}
		} else if touchesClaude {
			if scriptPath, hint, err := ensureClaudeStopHook(env, opts.DryRun); err == nil && scriptPath != "" {
				rep.HookScript = scriptPath
				rep.HookHint = hint
			}
		}
	}
	return rep, nil
}

func removeClaudeStopHook(env Env, dryRun bool) (string, bool, error) {
	scriptPath := filepath.Join(env.HomeDir, ".cache", "sula-bio", "hooks", "claude-stop.sh")
	if err := checkTarget(env.HomeDir, scriptPath); err != nil {
		return "", false, err
	}
	if _, err := os.Lstat(scriptPath); errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	} else if err != nil {
		return "", false, err
	}
	if dryRun {
		return scriptPath, true, nil
	}
	if err := os.Remove(scriptPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", false, err
	}
	return scriptPath, true, nil
}

// ensureClaudeStopHook idempotently writes the optional Claude Code Stop hook
// helper script into ~/.cache/sula-bio/hooks/claude-stop.sh (0700) without ever
// modifying ~/.claude/settings.json.
func ensureClaudeStopHook(env Env, dryRun bool) (string, string, error) {
	scriptPath := filepath.Join(env.HomeDir, ".cache", "sula-bio", "hooks", "claude-stop.sh")
	if err := checkTarget(env.HomeDir, scriptPath); err != nil {
		return "", "", err
	}
	bin := strings.ReplaceAll(env.effectiveBin(), `"`, `\"`)
	content := "#!/bin/sh\n" +
		"# Sula Bio optional Claude Code Stop hook (targeted incremental harvest, <10ms).\n" +
		"# Safe & non-blocking: exits 0 if no entity ledger is attached.\n" +
		fmt.Sprintf("\"%s\" harvest --stdin --format claude-hook >/dev/null 2>&1 || true\n", bin)
	hint := fmt.Sprintf(`Optional Claude Stop hook (~/.claude/settings.json -> hooks.Stop): %s`, scriptPath)
	if dryRun {
		return scriptPath, hint, nil
	}
	if existing, err := os.ReadFile(scriptPath); err == nil && string(existing) == content {
		_ = os.Chmod(scriptPath, 0o700)
		return scriptPath, hint, nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", "", err
	}
	dir := filepath.Dir(scriptPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	tmp, err := os.CreateTemp(dir, ".claude-stop-*")
	if err != nil {
		return "", "", err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return "", "", err
	}
	if err := tmp.Chmod(0o700); err != nil {
		_ = tmp.Close()
		return "", "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", "", err
	}
	if err := tmp.Close(); err != nil {
		return "", "", err
	}
	if err := os.Rename(tmpPath, scriptPath); err != nil {
		return "", "", err
	}
	cleanup = false
	return scriptPath, hint, nil
}
