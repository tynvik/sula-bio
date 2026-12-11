package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIV111AgyMigrationDoctorFixAndCodexTOML(t *testing.T) {
	base := isolate(t)
	home := os.Getenv("HOME")
	proj := filepath.Join(base, "proj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(proj)

	// Initialize @host ledger.
	if _, e, c := cliRun(t, "", "init", "--kind", "machine", "--name", "test-host", "--no-archaeology", "--no-git"); c != 0 {
		t.Fatalf("host init failed: %s", e)
	}

	// Set up legacy v1.1.0 Antigravity plugin (with plugin-level mcp_config.json) + Codex config.toml with [projects.".../sula-bio"].
	agyCfgDir := filepath.Join(home, ".gemini", "config")
	agyPluginDir := filepath.Join(agyCfgDir, "plugins", "sula-bio")
	if err := os.MkdirAll(filepath.Join(agyPluginDir, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	legacyMCP := filepath.Join(agyPluginDir, "mcp_config.json")
	if err := os.WriteFile(legacyMCP, []byte(`{"mcpServers":{"sula-bio":{"command":"/old/sula-bio","args":["mcp"]}}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	globalMCP := filepath.Join(agyCfgDir, "mcp_config.json")
	if err := os.WriteFile(globalMCP, []byte(`{"mcpServers":{"existing":{"command":"/bin/existing","args":[]}}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	codexDir := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	codexTOML := filepath.Join(codexDir, "config.toml")
	initialCodex := "[projects.\"/tmp/Projects/sula-bio\"]\ntrust_level = \"trusted\"\n\n[mcp_servers.other]\ncommand = \"/bin/other\"\n"
	if err := os.WriteFile(codexTOML, []byte(initialCodex), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. `sula-bio setup --dry-run` must NOT claim [mcp:ok] for codex and MUST announce agy legacy migration without mutating disk.
	dryOut, dryErr, c := cliRun(t, "", "setup", "--dry-run")
	if c != 0 {
		t.Fatalf("setup --dry-run failed: code=%d out=%q err=%q", c, dryOut, dryErr)
	}
	if strings.Contains(dryOut, "codex") && strings.Contains(dryOut, "[mcp:ok]") {
		t.Fatalf("setup --dry-run falsely reported [mcp:ok]:\n%s", dryOut)
	}
	if !strings.Contains(dryOut, "migrate legacy plugin mcp_config.json") {
		t.Fatalf("setup --dry-run missing agy legacy migration notice:\n%s", dryOut)
	}

	// 2. `@host doctor` must warn about legacy plugin mcp_config.json.
	docOut, docErr, c := cliRun(t, "", "--entity", "@host", "doctor")
	if c != 0 {
		t.Fatalf("doctor failed: code=%d out=%q err=%q", c, docOut, docErr)
	}
	if !strings.Contains(docOut, "advisory: harness agy is drifted") || !strings.Contains(docOut, "legacy") {
		t.Fatalf("doctor did not report legacy agy mcp_config.json migration advisory:\n%s", docOut)
	}

	// 3. `@host doctor --fix` repairs agy (migrates global mcp_config.json & removes legacy file) and codex.
	fixOut, fixErr, c := cliRun(t, "", "--entity", "@host", "doctor", "--fix")
	if c != 0 {
		t.Fatalf("doctor --fix failed: code=%d out=%q err=%q", c, fixOut, fixErr)
	}
	if strings.Contains(fixOut, "advisory: harness agy") || strings.Contains(fixOut, "advisory: harness codex") {
		t.Fatalf("doctor --fix left harness advisories:\n%s", fixOut)
	}
	if _, err := os.Stat(legacyMCP); !os.IsNotExist(err) {
		t.Fatalf("doctor --fix did not remove legacy plugin mcp_config.json")
	}
	globalRaw, _ := os.ReadFile(globalMCP)
	if !strings.Contains(string(globalRaw), `"sula-bio"`) || !strings.Contains(string(globalRaw), `"existing"`) {
		t.Fatalf("global mcp_config.json missing sula-bio or existing server:\n%s", string(globalRaw))
	}
	codexRaw, _ := os.ReadFile(codexTOML)
	if !strings.Contains(string(codexRaw), "[mcp_servers.sula-bio]") || !strings.Contains(string(codexRaw), `[projects."/tmp/Projects/sula-bio"]`) {
		t.Fatalf("codex config.toml missing sula-bio or projects entry:\n%s", string(codexRaw))
	}

	// 4. `sula-bio setup` is now idempotent with [mcp:ok] for both agy and codex.
	setupOut, setupErr, c := cliRun(t, "", "setup")
	if c != 0 {
		t.Fatalf("setup failed: code=%d out=%q err=%q", c, setupOut, setupErr)
	}
	if !strings.Contains(setupOut, "changed=0") || !strings.Contains(setupOut, "[mcp:ok]") {
		t.Fatalf("expected idempotent setup with [mcp:ok]:\n%s", setupOut)
	}

	// 5. `sula-bio setup --detach` removes sula-bio cleanly while preserving existing entries in both files.
	detOut, detErr, c := cliRun(t, "", "setup", "--detach")
	if c != 0 {
		t.Fatalf("setup --detach failed: code=%d out=%q err=%q", c, detOut, detErr)
	}
	globalAfter, err := os.ReadFile(globalMCP)
	if err != nil || strings.Contains(string(globalAfter), `"sula-bio"`) || !strings.Contains(string(globalAfter), `"existing"`) {
		t.Fatalf("global mcp_config.json after detach invalid: err=%v\n%s", err, string(globalAfter))
	}
	codexAfter, err := os.ReadFile(codexTOML)
	if err != nil || string(codexAfter) != initialCodex {
		t.Fatalf("codex config.toml after detach not restored: err=%v\ngot:\n%s\nwant:\n%s", err, string(codexAfter), initialCodex)
	}
}
