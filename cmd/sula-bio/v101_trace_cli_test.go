package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
)

func TestV101TraceAllFiveTargetFormsCLI(t *testing.T) {
	base := isolate(t)
	proj := filepath.Join(base, "proj")
	os.MkdirAll(proj, 0o700)
	t.Chdir(proj)

	if _, e, c := cliRun(t, "", "--here", "init", "--no-git", "--no-archaeology"); c != 0 {
		t.Fatalf("init: %d %s", c, e)
	}
	if _, e, c := cliRun(t, "", "--entity", "@here", "session", "append", "--session-id", "cli-trace-s1", "--role", "user",
		"--text", "We decided to lock TLS 1.3 minimum on all endpoints.", "--idempotency-key", "cli-tr-s1-1", "--title", "TLS Policy"); c != 0 {
		t.Fatalf("session append: %d %s", c, e)
	}
	recJSON, e, c := cliRun(t, "", "--json", "--entity", "@here", "tell", "--source", "human", "--kind", "decision", "--topic", "security",
		"--title", "Require TLS 1.3 minimum", "--text", "Enforce TLS 1.3 on all ingress endpoints.",
		"--evidence", "session:cli-trace-s1#turn:1", "--idempotency-key", "cli-tr-e1")
	if c != 0 {
		t.Fatalf("tell: %d %s", c, e)
	}
	var rec bio.Receipt
	if err := json.Unmarshal([]byte(recJSON), &rec); err != nil {
		t.Fatal(err)
	}
	lawJSON, e, c := cliRun(t, "", "--json", "--entity", "@here", "laws", "add",
		"--scope", "security", "--text", "Never enable TLS 1.2 on public endpoints", "--why", "hardening",
		"--source", "entry:"+rec.ID)
	if c != 0 {
		t.Fatalf("laws add: %d %s", c, e)
	}
	var lawRec struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(lawJSON), &lawRec); err != nil || !strings.HasPrefix(lawRec.ID, "L-") {
		t.Fatalf("parse law add receipt: err=%v raw=%s", err, lawJSON)
	}

	// Verify help output advertises entry:<id>, k-<id>, law:<id>, L-<id>, and session:<id>.
	helpOut, helpErr, hc := cliRun(t, "", "help", "trace")
	if hc != 0 || !strings.Contains(helpOut+helpErr, "law:<id>") || !strings.Contains(helpOut+helpErr, "entry:<id>") {
		t.Fatalf("help trace missing law:<id>/entry:<id>: code=%d out=%s err=%s", hc, helpOut, helpErr)
	}

	// Exercise all 5 target forms in CLI human output & JSON!
	cases := []struct {
		target string
		dir    string
		expect string
	}{
		{"entry:" + rec.ID, "entry", "Require TLS 1.3 minimum"},
		{rec.ID[:14], "entry", "Require TLS 1.3 minimum"},
		{"law:" + lawRec.ID, "law", "## Law Trace: " + lawRec.ID},
		{lawRec.ID[:7], "law", "## Law History (1)"},
		{"session:cli-trace-s1#turn:1", "session", "## Session Trace: session:cli-trace-s1#turn:1"},
	}
	for _, tc := range cases {
		out, errOut, code := cliRun(t, "", "--entity", "@here", "trace", tc.target)
		if code != 0 || !strings.Contains(out, tc.expect) {
			t.Fatalf("trace %q failed: code=%d expect=%q out=%s err=%s", tc.target, code, tc.expect, out, errOut)
		}
		jOut, jErr, jCode := cliRun(t, "", "--json", "--entity", "@here", "trace", tc.target)
		if jCode != 0 {
			t.Fatalf("trace --json %q failed: code=%d err=%s", tc.target, jCode, jErr)
		}
		var tr bio.TraceResult
		if err := json.Unmarshal([]byte(jOut), &tr); err != nil || tr.Direction != tc.dir {
			t.Fatalf("trace --json %q unexpected direction: err=%v dir=%q raw=%s", tc.target, err, tr.Direction, jOut)
		}
	}
}
