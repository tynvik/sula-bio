package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/mcp"
	"github.com/tynvik/sula-bio/internal/route"
)

func TestFormatRead1Write2WritabilityAndWriteGate(t *testing.T) {
	base := t.TempDir()
	userHome := filepath.Join(base, "home")
	userCfg := filepath.Join(base, "config")
	hostData := filepath.Join(base, "data")
	projDir := filepath.Join(base, "proj")
	for _, d := range []string{userHome, userCfg, hostData, projDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", userHome)
	t.Setenv("USERPROFILE", userHome)
	t.Setenv("APPDATA", userCfg)
	t.Setenv("LOCALAPPDATA", hostData)
	t.Setenv("SULA_BIO_CONFIG", userCfg)
	t.Setenv("SULA_BIO_DATA", hostData)
	t.Setenv("SULA_BIO_SYSTEM_ROOT", filepath.Join(base, "no-sys"))

	ledger := filepath.Join(projDir, ".sula-bio")
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent-bl")}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledger, bio.ConfigV3{
		EntityKind:      "project",
		DisplayName:     "format-ro-test",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatalf("InitializeV3: %v", err)
	}

	// Upgrade FORMAT to read=1 write=2 (read-only downgrade for Standard 1.0 writers).
	if err := os.WriteFile(filepath.Join(ledger, "FORMAT"), []byte("sula-bio/format read=1 write=2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Remove views/ if any so we can prove zero bytes are created.
	_ = os.RemoveAll(filepath.Join(ledger, "views"))

	// 1. CLI `context --json` MUST report writable=false.
	var ctxOut, ctxErr strings.Builder
	if code := run([]string{"--home", ledger, "--json", "context"}, strings.NewReader(""), &ctxOut, &ctxErr); code != 0 {
		t.Fatalf("context failed: code=%d out=%s err=%s", code, ctxOut.String(), ctxErr.String())
	}
	var ctxData struct {
		Entities []route.BoundEntity `json:"entities"`
	}
	if err := json.Unmarshal([]byte(ctxOut.String()), &ctxData); err != nil {
		t.Fatalf("parse context json: %v (%s)", err, ctxOut.String())
	}
	foundEnt := false
	for _, e := range ctxData.Entities {
		if e.EntityID == cfg.EntityID {
			foundEnt = true
			if e.Writable {
				t.Fatalf("context reported writable=true for FORMAT read=1 write=2: %+v", e)
			}
		}
	}
	if !foundEnt {
		t.Fatalf("entity %s missing from context: %+v", cfg.EntityID, ctxData.Entities)
	}

	// 2. MCP `bio_context` MUST report writable=false.
	sess, err := route.OpenSession(route.SessionOptions{
		Profile:    route.Full,
		FlagHome:   ledger,
		UserHome:   userHome,
		UserConfig: userCfg,
		SystemRoot: filepath.Join(base, "no-sys"),
	})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	eng := &mcp.Engine{Session: sess, Bio: svc, Version: "test"}
	res, err := eng.Call(context.Background(), "bio_context", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("bio_context failed: %v", err)
	}
	resBytes, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal bio_context result: %v", err)
	}
	if !strings.Contains(string(resBytes), `"writable":false`) {
		t.Fatalf("MCP bio_context missing writable:false:\n%s", string(resBytes))
	}

	// 3. CLI `status --json` MUST report writable=false.
	var stOut, stErr strings.Builder
	if code := run([]string{"--home", ledger, "--json", "status"}, strings.NewReader(""), &stOut, &stErr); code != 0 {
		t.Fatalf("status failed: code=%d out=%s err=%s", code, stOut.String(), stErr.String())
	}
	var stData struct {
		Writable bool `json:"writable"`
	}
	if err := json.Unmarshal([]byte(stOut.String()), &stData); err != nil {
		t.Fatalf("parse status json: %v (%s)", err, stOut.String())
	}
	if stData.Writable {
		t.Fatalf("status reported writable=true for FORMAT read=1 write=2")
	}

	// 4. Every mutating CLI command MUST fail closed with E_FORMAT_READONLY_DOWNGRADE before writing a byte.
	writeCmds := [][]string{
		{"--home", ledger, "--json", "tell", "--kind", "fact", "--topic", "general", "--source", "human", "--title", "blocked", "--text", "blocked", "--idempotency-key", "ro-tell-1"},
		{"--home", ledger, "--json", "laws", "render"},
		{"--home", ledger, "--json", "views", "rebuild"},
		{"--home", ledger, "--json", "doctor", "--fix"},
		{"--home", ledger, "--json", "recover"},
		{"--home", ledger, "--json", "journal", "apply"},
		{"--home", ledger, "--json", "session", "append", "--session-id", "s-ro-01", "--role", "user", "--text", "blocked", "--idempotency-key", "ro-sess-1"},
		{"--home", ledger, "--json", "index", "rebuild"},
		{"--home", ledger, "--json", "trust", "approve", "--kind", "adapter", "--name", "demo", "--value", "abc"},
	}
	for _, args := range writeCmds {
		var out, errBuf strings.Builder
		code := run(args, strings.NewReader(""), &out, &errBuf)
		if code == 0 {
			t.Fatalf("command %v unexpectedly succeeded on FORMAT read=1 write=2: out=%s", args, out.String())
		}
		if !strings.Contains(out.String(), bio.ErrFormatReadOnly) && !strings.Contains(errBuf.String(), bio.ErrFormatReadOnly) {
			t.Fatalf("command %v expected %s, got code=%d out=%s err=%s", args, bio.ErrFormatReadOnly, code, out.String(), errBuf.String())
		}
	}

	// Verify zero view/session/trust files were created.
	for _, mustBeAbsent := range []string{
		filepath.Join(ledger, "views", "laws.md"),
		filepath.Join(ledger, "views", "brief.md"),
		filepath.Join(ledger, "private", "sessions"),
		filepath.Join(ledger, "private", "trust.json"),
	} {
		if _, err := os.Stat(mustBeAbsent); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("read=1 write=2 write-gate leaked file %s (err=%v)", mustBeAbsent, err)
		}
	}
}
