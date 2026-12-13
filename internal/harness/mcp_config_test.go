package harness

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAgyGlobalMCPMigrationPreserveAndDetach(t *testing.T) {
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".gemini", "config")
	pluginDir := filepath.Join(cfgDir, "plugins", "sula-bio")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}

	globalMCP := filepath.Join(cfgDir, "mcp_config.json")
	legacyMCP := filepath.Join(pluginDir, "mcp_config.json")

	// Seed global mcp_config.json with existing servers and extra top-level keys.
	initialGlobal := `{
  "theme": "dark",
  "mcpServers": {
    "preview": {
      "command": "/usr/local/bin/preview-mcp",
      "args": []
    }
  }
}
`
	if err := os.WriteFile(globalMCP, []byte(initialGlobal), 0o600); err != nil {
		t.Fatal(err)
	}
	// Seed v1.1.0 legacy plugin mcp_config.json containing only sula-bio.
	legacyOnlySula := `{
  "mcpServers": {
    "sula-bio": {
      "command": "/old/sula-bio",
      "args": ["mcp"]
    }
  }
}
`
	if err := os.WriteFile(legacyMCP, []byte(legacyOnlySula), 0o644); err != nil {
		t.Fatal(err)
	}

	env := Env{
		HomeDir:  home,
		BinPath:  "/opt/bin/sula-bio",
		LookPath: func(string) (string, error) { return "", errors.New("absent") },
	}

	agy, ok := FindAdapter("agy")
	if !ok {
		t.Fatal("agy adapter missing")
	}

	// Status must detect both missing global entry and legacy plugin mcp_config.json residue.
	stBefore := agy.Status(env)
	if stBefore.State != "drifted" {
		t.Fatalf("expected drifted before migration, got %+v", stBefore)
	}
	issuesJoined := strings.Join(stBefore.Issues, " | ")
	if !strings.Contains(issuesJoined, "legacy") || !strings.Contains(issuesJoined, "mcp_config.json") {
		t.Fatalf("expected legacy migration issue, got %v", stBefore.Issues)
	}

	// Dry-run reports changes and migration note without touching disk.
	dryRep, err := RunSetup(env, SetupOptions{Only: []string{"agy"}, DryRun: true})
	if err != nil {
		t.Fatalf("dry-run setup: %v", err)
	}
	if len(dryRep.Items) != 1 || !dryRep.Items[0].Changed || dryRep.Items[0].MCPConfigured {
		t.Fatalf("unexpected dry-run report: %+v", dryRep.Items)
	}
	if raw, _ := os.ReadFile(globalMCP); string(raw) != initialGlobal {
		t.Fatal("dry-run modified global mcp_config.json")
	}
	if _, err := os.Stat(legacyMCP); err != nil {
		t.Fatal("dry-run removed legacy mcp_config.json")
	}

	// Real setup writes global mcp_config.json (preserving preview & theme) and deletes legacy plugin mcp_config.json.
	rep, err := RunSetup(env, SetupOptions{Only: []string{"agy"}})
	if err != nil {
		t.Fatalf("setup agy: %v", err)
	}
	if len(rep.Items) != 1 || !rep.Items[0].Changed || !rep.Items[0].MCPConfigured || rep.Items[0].StateAfter != "attached" {
		t.Fatalf("unexpected setup result: %+v", rep.Items)
	}
	if _, err := os.Stat(legacyMCP); !os.IsNotExist(err) {
		t.Fatalf("expected legacy plugin mcp_config.json deleted after migration, err=%v", err)
	}

	// Verify global mcp_config.json preserves theme, preview, and file mode 0600, and adds sula-bio.
	info, err := os.Stat(globalMCP)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("expected preserved mode 0600, got %o", info.Mode().Perm())
	}
	var parsed map[string]any
	rawGlobal, _ := os.ReadFile(globalMCP)
	if err := json.Unmarshal(rawGlobal, &parsed); err != nil {
		t.Fatalf("invalid global mcp_config.json: %v\n%s", err, rawGlobal)
	}
	if parsed["theme"] != "dark" {
		t.Fatalf("top-level field theme lost: %v", parsed)
	}
	servers := parsed["mcpServers"].(map[string]any)
	if _, ok := servers["preview"]; !ok {
		t.Fatalf("existing server preview lost: %v", servers)
	}
	sulaEntry := servers["sula-bio"].(map[string]any)
	if sulaEntry["command"] != "/opt/bin/sula-bio" {
		t.Fatalf("unexpected sula-bio entry: %v", sulaEntry)
	}

	// Idempotent rerun reports changed=0.
	again, err := RunSetup(env, SetupOptions{Only: []string{"agy"}})
	if err != nil || again.Changed != 0 || !again.Items[0].MCPConfigured {
		t.Fatalf("expected idempotent setup, got %+v err=%v", again, err)
	}

	// Detach removes only sula-bio from global mcp_config.json (preserving preview & theme, never deleting file)
	// and removes plugin directory.
	det, err := RunSetup(env, SetupOptions{Only: []string{"agy"}, Detach: true})
	if err != nil || det.Changed != 1 {
		t.Fatalf("detach agy: %+v err=%v", det, err)
	}
	rawAfterDetach, err := os.ReadFile(globalMCP)
	if err != nil {
		t.Fatalf("detach must not delete global mcp_config.json: %v", err)
	}
	var afterParsed map[string]any
	if err := json.Unmarshal(rawAfterDetach, &afterParsed); err != nil {
		t.Fatalf("invalid json after detach: %v", err)
	}
	if afterParsed["theme"] != "dark" {
		t.Fatalf("detach dropped top-level field: %v", afterParsed)
	}
	afterServers := afterParsed["mcpServers"].(map[string]any)
	if _, ok := afterServers["sula-bio"]; ok {
		t.Fatalf("detach left sula-bio in global mcp_config.json: %v", afterServers)
	}
	if _, ok := afterServers["preview"]; !ok {
		t.Fatalf("detach dropped other server preview: %v", afterServers)
	}
	if _, err := os.Stat(pluginDir); !os.IsNotExist(err) {
		t.Fatalf("expected plugin dir removed on detach")
	}

	// Second detach is idempotent (changed=0).
	detAgain, err := RunSetup(env, SetupOptions{Only: []string{"agy"}, Detach: true})
	if err != nil || detAgain.Changed != 0 {
		t.Fatalf("expected idempotent detach, got %+v err=%v", detAgain, err)
	}
}

func TestAgyLegacyPluginMCPPreservesCustomEntries(t *testing.T) {
	home := t.TempDir()
	pluginDir := filepath.Join(home, ".gemini", "config", "plugins", "sula-bio")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	legacyMCP := filepath.Join(pluginDir, "mcp_config.json")
	mixed := `{
  "mcpServers": {
    "sula-bio": {"command": "/old/sula-bio", "args": ["mcp"]},
    "user-custom": {"command": "/usr/bin/custom-mcp", "args": ["--serve"]}
  }
}
`
	if err := os.WriteFile(legacyMCP, []byte(mixed), 0o644); err != nil {
		t.Fatal(err)
	}

	env := Env{
		HomeDir:  home,
		BinPath:  "/opt/bin/sula-bio",
		LookPath: func(string) (string, error) { return "", errors.New("absent") },
	}

	rep, err := RunSetup(env, SetupOptions{Only: []string{"agy"}})
	if err != nil || len(rep.Items) != 1 || rep.Items[0].Error != "" {
		t.Fatalf("setup failed: %+v err=%v", rep, err)
	}
	rawLegacy, err := os.ReadFile(legacyMCP)
	if err != nil {
		t.Fatalf("expected legacy mcp_config.json to remain for custom server: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawLegacy, &parsed); err != nil {
		t.Fatal(err)
	}
	servers := parsed["mcpServers"].(map[string]any)
	if _, hasSula := servers["sula-bio"]; hasSula {
		t.Fatalf("expected sula-bio removed from legacy mcp_config.json: %s", rawLegacy)
	}
	if _, hasCustom := servers["user-custom"]; !hasCustom {
		t.Fatalf("expected user-custom preserved in legacy mcp_config.json: %s", rawLegacy)
	}
	agy, _ := FindAdapter("agy")
	if st := agy.Status(env); st.State != "attached" {
		t.Fatalf("expected attached after partial legacy migration, got %+v", st)
	}
}

func TestAgyGlobalMCPEdgeCases(t *testing.T) {
	t.Run("empty_file", func(t *testing.T) {
		home := t.TempDir()
		cfgDir := filepath.Join(home, ".gemini", "config")
		os.MkdirAll(cfgDir, 0o755)
		globalMCP := filepath.Join(cfgDir, "mcp_config.json")
		os.WriteFile(globalMCP, []byte("   \n"), 0o644)

		env := Env{HomeDir: home, BinPath: "/opt/bin/sula-bio", LookPath: func(string) (string, error) { return "", errors.New("x") }}
		rep, err := RunSetup(env, SetupOptions{Only: []string{"agy"}})
		if err != nil || rep.Items[0].Error != "" || !rep.Items[0].MCPConfigured {
			t.Fatalf("empty mcp_config.json should attach cleanly: %+v err=%v", rep, err)
		}
	})

	t.Run("missing_mcpServers_key", func(t *testing.T) {
		home := t.TempDir()
		cfgDir := filepath.Join(home, ".gemini", "config")
		os.MkdirAll(cfgDir, 0o755)
		globalMCP := filepath.Join(cfgDir, "mcp_config.json")
		os.WriteFile(globalMCP, []byte(`{"otherFlag": true}`+"\n"), 0o644)

		env := Env{HomeDir: home, BinPath: "/opt/bin/sula-bio", LookPath: func(string) (string, error) { return "", errors.New("x") }}
		rep, err := RunSetup(env, SetupOptions{Only: []string{"agy"}})
		if err != nil || rep.Items[0].Error != "" || !rep.Items[0].MCPConfigured {
			t.Fatalf("valid JSON without mcpServers failed: %+v err=%v", rep, err)
		}
		raw, _ := os.ReadFile(globalMCP)
		if !strings.Contains(string(raw), `"otherFlag": true`) || !strings.Contains(string(raw), `"sula-bio"`) {
			t.Fatalf("unexpected merged json: %s", raw)
		}
	})

	t.Run("malformed_json_does_not_corrupt", func(t *testing.T) {
		home := t.TempDir()
		cfgDir := filepath.Join(home, ".gemini", "config")
		os.MkdirAll(cfgDir, 0o755)
		globalMCP := filepath.Join(cfgDir, "mcp_config.json")
		broken := "{not valid json"
		os.WriteFile(globalMCP, []byte(broken), 0o644)

		env := Env{HomeDir: home, BinPath: "/opt/bin/sula-bio", LookPath: func(string) (string, error) { return "", errors.New("x") }}
		agy, _ := FindAdapter("agy")
		if st := agy.Status(env); st.State != "malformed" {
			t.Fatalf("expected malformed state, got %+v", st)
		}
		rep, err := RunSetup(env, SetupOptions{Only: []string{"agy"}})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Items[0].Error == "" {
			t.Fatalf("expected clear error for malformed mcp_config.json, got %+v", rep.Items[0])
		}
		if raw, _ := os.ReadFile(globalMCP); string(raw) != broken {
			t.Fatalf("malformed file was overwritten: %q", string(raw))
		}
	})
}

func TestCodexTOMLDetectionAndLifecycle(t *testing.T) {
	// Unit checks for hasCodexMCPSulaBio false-positive & true-positive cases.
	falseCases := []struct {
		name string
		toml string
	}{
		{"empty", ""},
		{"projects_path_contains_sula_bio", "[projects.\"/tmp/Projects/sula-bio\"]\ntrust_level = \"trusted\"\n"},
		{"commented_out_header", "# [mcp_servers.sula-bio]\n# command = \"sula-bio\"\n"},
		{"similar_server_name", "[mcp_servers.sula-bio-dev]\ncommand = \"sula-bio\"\n"},
		{"string_value_in_other_table", "[notes]\ntext = \"[mcp_servers.sula-bio]\"\n"},
		{"multiline_string", "[notes]\ntext = \"\"\"\n[mcp_servers.sula-bio]\ncommand = \"sula-bio\"\n\"\"\"\n"},
	}
	for _, tc := range falseCases {
		if hasCodexMCPSulaBio(tc.toml) {
			t.Errorf("hasCodexMCPSulaBio(%s) = true, want false", tc.name)
		}
	}

	trueCases := []struct {
		name string
		toml string
	}{
		{"bare_header", "[mcp_servers.sula-bio]\ncommand = \"sula-bio\"\nargs = [\"mcp\"]\n"},
		{"double_quoted_header", "[mcp_servers.\"sula-bio\"]\ncommand = \"sula-bio\"\n"},
		{"single_quoted_header", "[mcp_servers.'sula-bio']\ncommand = \"sula-bio\"\n"},
		{"inline_under_mcp_servers", "[mcp_servers]\nsula-bio = { command = \"sula-bio\", args = [\"mcp\"] }\n"},
		{"quoted_inline_under_mcp_servers", "[mcp_servers]\n\"sula-bio\" = { command = \"sula-bio\" }\n"},
		{"top_level_dotted", "mcp_servers.sula-bio.command = \"sula-bio\"\n"},
	}
	for _, tc := range trueCases {
		if !hasCodexMCPSulaBio(tc.toml) {
			t.Errorf("hasCodexMCPSulaBio(%s) = false, want true", tc.name)
		}
	}

	// End-to-end Codex setup / dry-run / idempotency / detach with [projects.".../sula-bio"] and another MCP server.
	home := t.TempDir()
	codexDir := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	agentsPath := filepath.Join(codexDir, "AGENTS.md")
	userAgents := "# Codex User Rules\n\nKeep existing instructions.\n"
	if err := os.WriteFile(agentsPath, []byte(userAgents), 0o644); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(codexDir, "config.toml")
	initialTOML := `# User Codex config
model = "gpt-5"

[projects."/tmp/Projects/sula-bio"]
trust_level = "trusted"

# [mcp_servers.sula-bio]

[mcp_servers.other]
command = "/usr/local/bin/other-mcp"
args = ["--stdio"]
`
	if err := os.WriteFile(configPath, []byte(initialTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	env := Env{
		HomeDir:  home,
		BinPath:  "/opt/bin/sula-bio",
		LookPath: func(string) (string, error) { return "", errors.New("absent") },
	}

	// 1. Dry-run MUST detect MCP as NOT configured despite [projects."/tmp/Projects/sula-bio"].
	dryRep, err := RunSetup(env, SetupOptions{Only: []string{"codex"}, DryRun: true})
	if err != nil {
		t.Fatalf("codex dry-run: %v", err)
	}
	if len(dryRep.Items) != 1 || dryRep.Items[0].MCPConfigured || !dryRep.Items[0].Changed {
		t.Fatalf("expected codex dry-run unconfigured & changed=true, got %+v", dryRep.Items)
	}
	if raw, _ := os.ReadFile(configPath); string(raw) != initialTOML {
		t.Fatal("dry-run modified config.toml")
	}

	// 2. Real setup writes managed [mcp_servers.sula-bio] block and reports MCPConfigured=true.
	rep, err := RunSetup(env, SetupOptions{Only: []string{"codex"}})
	if err != nil {
		t.Fatalf("codex setup: %v", err)
	}
	if len(rep.Items) != 1 || !rep.Items[0].Changed || !rep.Items[0].MCPConfigured || rep.Items[0].StateAfter != "attached" {
		t.Fatalf("unexpected codex setup report: %+v", rep.Items)
	}
	afterRaw, _ := os.ReadFile(configPath)
	afterStr := string(afterRaw)
	if !strings.Contains(afterStr, `[projects."/tmp/Projects/sula-bio"]`) ||
		!strings.Contains(afterStr, `[mcp_servers.other]`) ||
		!strings.Contains(afterStr, "# User Codex config") ||
		!strings.Contains(afterStr, "[mcp_servers.sula-bio]\ncommand = \"/opt/bin/sula-bio\"\nargs = [\"mcp\"]") {
		t.Fatalf("unexpected config.toml after setup:\n%s", afterStr)
	}
	if st, err := os.Stat(configPath); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
		t.Fatalf("expected config.toml mode 0600 preserved, got %v err=%v", st.Mode().Perm(), err)
	}

	// 3. Idempotent rerun reports changed=0 and MCPConfigured=true.
	again, err := RunSetup(env, SetupOptions{Only: []string{"codex"}})
	if err != nil || again.Changed != 0 || !again.Items[0].MCPConfigured {
		t.Fatalf("expected idempotent codex setup, got %+v err=%v", again, err)
	}

	// 4. Detach cleanly removes managed block while preserving [projects."..."], comments, and [mcp_servers.other].
	det, err := RunSetup(env, SetupOptions{Only: []string{"codex"}, Detach: true})
	if err != nil || det.Changed != 1 {
		t.Fatalf("codex detach: %+v err=%v", det, err)
	}
	detachedTOML, _ := os.ReadFile(configPath)
	if string(detachedTOML) != initialTOML {
		t.Fatalf("config.toml not cleanly restored on detach:\ngot:\n%s\nwant:\n%s", string(detachedTOML), initialTOML)
	}
	if hasCodexMCPSulaBio(string(detachedTOML)) {
		t.Fatal("detached config.toml still detected as having sula-bio MCP")
	}
	detachedAgents, _ := os.ReadFile(agentsPath)
	if strings.TrimSpace(string(detachedAgents)) != strings.TrimSpace(userAgents) {
		t.Fatalf("AGENTS.md not restored on detach:\n%s", string(detachedAgents))
	}
}
