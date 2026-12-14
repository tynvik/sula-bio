package harness

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var claudeHookEvents = []string{"SessionStart", "Stop", "SubagentStop", "SessionEnd"}

func claudeManagedHookCommand(binPath string) string {
	bin := strings.ReplaceAll(strings.TrimSpace(binPath), `"`, `\"`)
	if bin == "" {
		bin = "sula-bio"
	}
	return fmt.Sprintf(`"%s" ingest --hook auto --quiet`, bin)
}

func isSulaBioManagedHookCommand(cmd string) bool {
	c := strings.TrimSpace(cmd)
	return strings.Contains(c, "sula-bio") &&
		(strings.Contains(c, "ingest --hook auto") || strings.Contains(c, "claude-stop.sh"))
}

func claudeSettingsPath(env Env) string {
	return filepath.Join(env.HomeDir, ".claude", "settings.json")
}

// checkClaudeHooksState inspects ~/.claude/settings.json strictly read-only.
// Returns "ok", "missing", "drifted", "malformed", or "permission_blocked".
func checkClaudeHooksState(env Env) (string, error) {
	p := claudeSettingsPath(env)
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "missing", nil
		}
		if os.IsPermission(err) {
			return "permission_blocked", err
		}
		return "malformed", err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return "missing", nil
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil || root == nil {
		return "malformed", fmt.Errorf("invalid JSON in %s", p)
	}
	hooksAny, ok := root["hooks"]
	if !ok || hooksAny == nil {
		return "missing", nil
	}
	hooksMap, ok := hooksAny.(map[string]any)
	if !ok {
		return "malformed", fmt.Errorf("hooks field in %s must be an object", p)
	}
	wantCmd := claudeManagedHookCommand(env.effectiveBin())
	exactCount := 0
	anyManaged := false
	for _, ev := range claudeHookEvents {
		listAny, exists := hooksMap[ev]
		if !exists {
			continue
		}
		list, ok := listAny.([]any)
		if !ok {
			return "malformed", fmt.Errorf("hooks.%s in %s must be an array", ev, p)
		}
		evExact := false
		for _, item := range list {
			if matcherHasExactCommand(item, wantCmd) {
				evExact = true
				anyManaged = true
			} else if matcherHasManagedCommand(item) {
				anyManaged = true
			}
		}
		if evExact {
			exactCount++
		}
	}
	if exactCount == len(claudeHookEvents) {
		return "ok", nil
	}
	if anyManaged {
		return "drifted", nil
	}
	return "missing", nil
}

func matcherHasExactCommand(item any, wantCmd string) bool {
	m, ok := item.(map[string]any)
	if !ok {
		return false
	}
	hooks, ok := m["hooks"].([]any)
	if !ok {
		return false
	}
	for _, h := range hooks {
		hm, ok := h.(map[string]any)
		if !ok {
			continue
		}
		if typ, _ := hm["type"].(string); typ == "command" {
			if cmd, _ := hm["command"].(string); strings.TrimSpace(cmd) == wantCmd {
				return true
			}
		}
	}
	return false
}

func matcherHasManagedCommand(item any) bool {
	m, ok := item.(map[string]any)
	if !ok {
		return false
	}
	hooks, ok := m["hooks"].([]any)
	if !ok {
		return false
	}
	for _, h := range hooks {
		hm, ok := h.(map[string]any)
		if !ok {
			continue
		}
		if cmd, _ := hm["command"].(string); isSulaBioManagedHookCommand(cmd) {
			return true
		}
	}
	return false
}

func managedClaudeHookMatcher(cmd string) map[string]any {
	return map[string]any{
		"hooks": []any{
			map[string]any{
				"type":    "command",
				"command": cmd,
			},
		},
	}
}

// upsertClaudeHooks merges Sula Bio's non-blocking real-time lifecycle hooks
// into ~/.claude/settings.json while preserving ALL existing user keys and hooks.
func upsertClaudeHooks(env Env, dryRun bool) (changed bool, path string, note string, err error) {
	p := claudeSettingsPath(env)
	if err := checkTarget(env.HomeDir, p); err != nil {
		return false, p, "", err
	}
	root := map[string]any{}
	raw, rErr := os.ReadFile(p)
	if rErr != nil {
		if os.IsPermission(rErr) {
			return false, p, fmt.Sprintf("skipped %s: permission denied", p), nil
		}
		if !errors.Is(rErr, os.ErrNotExist) {
			return false, p, "", rErr
		}
	} else if len(bytes.TrimSpace(raw)) > 0 {
		if uErr := json.Unmarshal(raw, &root); uErr != nil || root == nil {
			return false, p, "", fmt.Errorf("%s: invalid JSON: %v", p, uErr)
		}
	}

	var hooksMap map[string]any
	if existingHooks, ok := root["hooks"]; ok && existingHooks != nil {
		hm, ok := existingHooks.(map[string]any)
		if !ok {
			return false, p, "", fmt.Errorf("%s: hooks field must be a JSON object", p)
		}
		hooksMap = hm
	} else {
		hooksMap = map[string]any{}
	}

	wantCmd := claudeManagedHookCommand(env.effectiveBin())
	for _, ev := range claudeHookEvents {
		var list []any
		if rawList, ok := hooksMap[ev]; ok && rawList != nil {
			sl, ok := rawList.([]any)
			if !ok {
				return false, p, "", fmt.Errorf("%s: hooks.%s must be an array", p, ev)
			}
			list = sl
		}
		hasExact := false
		filtered := make([]any, 0, len(list)+1)
		for _, item := range list {
			if matcherHasExactCommand(item, wantCmd) {
				if !hasExact {
					hasExact = true
					filtered = append(filtered, item)
				} else {
					changed = true
				}
				continue
			}
			if matcherHasManagedCommand(item) {
				// Strip stale sula-bio managed entry (e.g. old binary path) while preserving non-sula hooks.
				if cleaned, kept := stripManagedFromMatcher(item); kept {
					filtered = append(filtered, cleaned)
				}
				changed = true
				continue
			}
			filtered = append(filtered, item)
		}
		if !hasExact {
			filtered = append(filtered, managedClaudeHookMatcher(wantCmd))
			changed = true
		}
		hooksMap[ev] = filtered
	}
	if !changed {
		return false, p, "", nil
	}
	root["hooks"] = hooksMap
	out, mErr := json.MarshalIndent(root, "", "  ")
	if mErr != nil {
		return false, p, "", mErr
	}
	out = append(out, '\n')
	if !dryRun {
		if wErr := writeFileAtomicPreservingMode(p, string(out)); wErr != nil {
			if os.IsPermission(wErr) {
				return false, p, fmt.Sprintf("cannot write %s: permission denied", p), nil
			}
			return false, p, "", wErr
		}
	}
	return true, p, "", nil
}

func stripManagedFromMatcher(item any) (any, bool) {
	m, ok := item.(map[string]any)
	if !ok {
		return item, true
	}
	hooks, ok := m["hooks"].([]any)
	if !ok {
		return item, true
	}
	var kept []any
	for _, h := range hooks {
		hm, ok := h.(map[string]any)
		if ok {
			if cmd, _ := hm["command"].(string); isSulaBioManagedHookCommand(cmd) {
				continue
			}
		}
		kept = append(kept, h)
	}
	if len(kept) == 0 {
		return nil, false
	}
	cp := make(map[string]any, len(m))
	for k, v := range m {
		cp[k] = v
	}
	cp["hooks"] = kept
	return cp, true
}

// removeClaudeHooks removes ONLY Sula Bio's managed hook entries from
// ~/.claude/settings.json, preserving all user keys and hooks verbatim.
func removeClaudeHooks(env Env, dryRun bool) (changed bool, path string, note string, err error) {
	p := claudeSettingsPath(env)
	if err := checkTarget(env.HomeDir, p); err != nil {
		return false, p, "", err
	}
	raw, rErr := os.ReadFile(p)
	if rErr != nil {
		if errors.Is(rErr, os.ErrNotExist) {
			return false, p, "", nil
		}
		if os.IsPermission(rErr) {
			return false, p, fmt.Sprintf("skipped %s: permission denied", p), nil
		}
		return false, p, "", rErr
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return false, p, "", nil
	}
	var root map[string]any
	if uErr := json.Unmarshal(raw, &root); uErr != nil || root == nil {
		return false, p, "", fmt.Errorf("%s: invalid JSON: %v", p, uErr)
	}
	hooksAny, ok := root["hooks"]
	if !ok || hooksAny == nil {
		return false, p, "", nil
	}
	hooksMap, ok := hooksAny.(map[string]any)
	if !ok {
		return false, p, "", nil
	}
	for _, ev := range claudeHookEvents {
		rawList, exists := hooksMap[ev]
		if !exists {
			continue
		}
		list, ok := rawList.([]any)
		if !ok {
			continue
		}
		var kept []any
		for _, item := range list {
			if matcherHasManagedCommand(item) {
				changed = true
				if cleaned, keep := stripManagedFromMatcher(item); keep {
					kept = append(kept, cleaned)
				}
				continue
			}
			kept = append(kept, item)
		}
		if len(kept) == 0 {
			delete(hooksMap, ev)
		} else {
			hooksMap[ev] = kept
		}
	}
	if !changed {
		return false, p, "", nil
	}
	if len(hooksMap) == 0 {
		delete(root, "hooks")
	} else {
		root["hooks"] = hooksMap
	}
	if !dryRun {
		if len(root) == 0 {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return false, p, "", err
			}
			return true, p, "", nil
		}
		out, mErr := json.MarshalIndent(root, "", "  ")
		if mErr != nil {
			return false, p, "", mErr
		}
		out = append(out, '\n')
		if wErr := writeFileAtomicPreservingMode(p, string(out)); wErr != nil {
			return false, p, "", wErr
		}
	}
	return true, p, "", nil
}
