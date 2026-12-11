package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestV10PorcelainPlumbingHelpAndLineageCLI(t *testing.T) {
	_ = isolate(t)
	// 1. Minimalist --help vs full help --all both exit 0 with empty stderr.
	for _, args := range [][]string{
		{"--help"},
		{"help"},
		{"help", "--all"},
		{"--help", "--all"},
		{"harvest", "--help"},
		{"help", "harvest"},
	} {
		out, errText, code := cliRun(t, "", args...)
		if code != 0 || errText != "" || strings.TrimSpace(out) == "" {
			t.Fatalf("help %v: code=%d out=%q err=%q", args, code, out, errText)
		}
	}

	shortHelp, _, _ := cliRun(t, "", "--help")
	if !strings.Contains(shortHelp, "sula-bio help --all") {
		t.Fatalf("default --help should point to 'sula-bio help --all':\n%s", shortHelp)
	}
	for _, core := range []string{"init", "setup", "describe", "world", "associate", "recall", "trace", "tell", "laws", "doctor", "upgrade"} {
		if !strings.Contains(shortHelp, core) {
			t.Fatalf("default --help missing core command %q:\n%s", core, shortHelp)
		}
	}
	if strings.Contains(shortHelp, "release-keygen") || strings.Contains(shortHelp, "release-manifest") {
		t.Fatalf("default --help should hide plumbing commands:\n%s", shortHelp)
	}

	fullHelp, _, _ := cliRun(t, "", "help", "--all")
	for _, plumbing := range []string{"harvest", "guard", "release-manifest", "session", "observe", "archaeology"} {
		if !strings.Contains(fullHelp, plumbing) {
			t.Fatalf("help --all missing plumbing command %q:\n%s", plumbing, fullHelp)
		}
	}

	// 2. End-to-end CLI lineage + grain + review_at test.
	home := filepath.Join(t.TempDir(), "bio")
	out, errText, code := cliRun(t, "", "--home", home, "init", "--kind", "project", "--name", "cli-v10", "--no-git")
	if code != 0 {
		t.Fatalf("init failed: code=%d out=%s err=%s", code, out, errText)
	}

	// Append a session turn with exact model & actor_role lineage.
	out, errText, code = cliRun(t, "", "--home", home, "session", "append",
		"--session-id", "sess-v10-cli",
		"--role", "assistant",
		"--actor-role", "executor",
		"--model", "gemini-4-neon-high",
		"--harness", "cli-harness",
		"--machine", "devbox",
		"--scope", "self",
		"--idempotency-key", "v10-cli-turn-1",
		"--text", "Verified dual temporal law implementation.",
	)
	if code != 0 {
		t.Fatalf("session append failed: code=%d out=%s err=%s", code, out, errText)
	}

	// Record an ethos entry citing that session turn, with lineage & review_at.
	out, errText, code = cliRun(t, "", "--home", home, "--json", "tell",
		"--source", "human",
		"--kind", "ethos",
		"--topic", "architecture",
		"--title", "Single-crystal blade CLI restraint",
		"--text", "Keep daily surface razor-thin while keeping full plumbing under help --all.",
		"--role", "coordinator",
		"--model", "gemini-4-carbon-high",
		"--harness", "cli-harness",
		"--machine", "devbox",
		"--scope", "self",
		"--review-at", "2026-12-06",
		"--evidence", "session:sess-v10-cli#turn:1",
		"--idempotency-key", "v10-cli-ethos-0001",
	)
	if code != 0 {
		t.Fatalf("tell failed: code=%d out=%s err=%s", code, out, errText)
	}
	var rc struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(out), &rc); err != nil || rc.ID == "" {
		t.Fatalf("parse tell receipt: %v (%s)", err, out)
	}

	// Recall --verbose shows lineage badge & grain temporal law.
	recOut, errText, code := cliRun(t, "", "--home", home, "recall", "--id", rc.ID, "--verbose")
	if code != 0 {
		t.Fatalf("recall verbose failed: code=%d err=%s", code, errText)
	}
	if !strings.Contains(recOut, "[coordinator:gemini-4-carbon-high @ cli-harness]") || !strings.Contains(recOut, "ethos (grain)") {
		t.Fatalf("expected lineage badge and grain temporal law in recall --verbose:\n%s", recOut)
	}

	// Trace shows both entry lineage and cited session turn lineage!
	trOut, errText, code := cliRun(t, "", "--home", home, "trace", rc.ID)
	if code != 0 {
		t.Fatalf("trace failed: code=%d err=%s", code, errText)
	}
	if !strings.Contains(trOut, "[executor:gemini-4-neon-high @ cli-harness]") {
		t.Fatalf("expected session turn lineage badge in trace:\n%s", trOut)
	}

	// Session show displays lineage badge!
	shOut, errText, code := cliRun(t, "", "--home", home, "session", "show", "sess-v10-cli")
	if code != 0 {
		t.Fatalf("session show failed: code=%d err=%s", code, errText)
	}
	if !strings.Contains(shOut, "[executor:gemini-4-neon-high @ cli-harness]") {
		t.Fatalf("expected lineage badge in session show:\n%s", shOut)
	}

	// World --layer grain --scope self shows the ethos entry!
	wOut, errText, code := cliRun(t, "", "--home", home, "world", "--layer", "grain", "--scope", "self")
	if code != 0 {
		t.Fatalf("world grain failed: code=%d err=%s", code, errText)
	}
	if !strings.Contains(wOut, "Single-crystal blade CLI restraint") {
		t.Fatalf("expected grain ethos in world --layer grain:\n%s", wOut)
	}
}
