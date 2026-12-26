package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

func hashDirTreeV13(t *testing.T, dir string) string {
	t.Helper()
	h := sha256.New()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		h.Write([]byte(filepath.ToSlash(rel) + "\n"))
		if !d.IsDir() {
			b, rErr := os.ReadFile(p)
			if rErr != nil {
				return rErr
			}
			h.Write(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestV13ReadTimeSpoolMergeZeroDiskMutation(t *testing.T) {
	e := setup(t)
	cfgDir := filepath.Join(e.config, "sula-bio")
	dataDir := filepath.Join(e.base, "sula-data")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	e.svc.Clock = func() time.Time { return now }

	// Simulate 2 unharvested turns written 4 minutes ago into Window A's transcript
	// watched by built-in claude-jsonl adapter (0 harvest runs!).
	transcriptDir := filepath.Join(e.home, ".claude", "projects", "p1")
	if err := os.MkdirAll(transcriptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t1TS := now.Add(-5 * time.Minute).Format(time.RFC3339)
	t2TS := now.Add(-4 * time.Minute).Format(time.RFC3339)
	convFile := filepath.Join(transcriptDir, "win-a.jsonl")
	lines := []map[string]any{
		{
			"type":      "user",
			"sessionId": "win-a",
			"timestamp": t1TS,
			"cwd":       e.project,
			"message":   map[string]any{"role": "user", "content": "Testing manual white balance 3700K in indoor light"},
		},
		{
			"type":      "user",
			"sessionId": "win-a",
			"timestamp": t2TS,
			"cwd":       e.project,
			"message":   map[string]any{"role": "user", "content": "Switching wide lens to single autofocus AFS mode"},
		},
	}
	var rawBuf strings.Builder
	for _, l := range lines {
		b, _ := json.Marshal(l)
		rawBuf.Write(b)
		rawBuf.WriteByte('\n')
	}
	if err := os.WriteFile(convFile, []byte(rawBuf.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	past := now.Add(-4 * time.Minute)
	_ = os.Chtimes(convFile, past, past)

	ledgerDir := filepath.Join(e.project, ".sula-bio")
	eng := e.engine(t, route.Core)
	eng.NoRefresh = true
	eng.HostConfigDir = cfgDir
	eng.HostDataDir = dataDir

	// Snapshot exact byte tree hash & store.WriteCount BEFORE calling bio_describe!
	ledgerBefore := hashDirTreeV13(t, ledgerDir)
	dataBefore := hashDirTreeV13(t, dataDir)
	writesBefore := store.WriteCount()

	outAny, err := eng.Call(context.Background(), "bio_describe", []byte(`{"entity":"@here"}`))
	if err != nil {
		t.Fatalf("bio_describe failed: %v", err)
	}
	outStr, ok := outAny.(string)
	if !ok {
		if m, mOK := outAny.(map[string]any); mOK {
			outStr, _ = m["text"].(string)
		}
	}
	if !strings.Contains(outStr, "◉ Near") {
		t.Fatalf("expected ◉ Near section in bio_describe output, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "single autofocus AFS") {
		t.Fatalf("expected unharvested Window A utterance in bio_describe output, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "lag claude-jsonl 4m") {
		t.Fatalf("expected honest 4m lag watermark in bio_describe output, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "<<<SULA-BIO-DATA") {
		t.Fatalf("expected untrusted near-field session quote to be wrapped in Spotlighting envelope:\n%s", outStr)
	}

	// Verify strict read-path purity: ZERO bytes mutated in ledgerDir or dataDir!
	if store.WriteCount() != writesBefore {
		t.Fatalf("READ-PURITY VIOLATION: store.WriteCount increased from %d to %d", writesBefore, store.WriteCount())
	}
	if after := hashDirTreeV13(t, ledgerDir); after != ledgerBefore {
		t.Fatal("READ-PURITY VIOLATION: bio_describe mutated ledger directory on disk!")
	}
	if afterData := hashDirTreeV13(t, dataDir); afterData != dataBefore {
		t.Fatal("READ-PURITY VIOLATION: bio_describe mutated spool data directory on disk!")
	}
}
