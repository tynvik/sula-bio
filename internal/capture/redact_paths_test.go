package capture

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestS02SingleSentinelPathRedactionAcrossSpoolCursorTurn verifies S0-2 tail:
// the same synthetic high-entropy secret embedded inside Windows drive paths,
// file:// URIs, CWD, WorkspaceURIs, PathsTouched, spool SourceFile, and cursor
// metadata is redacted across ALL persisted files with zero plaintext residue.
func TestS02SingleSentinelPathRedactionAcrossSpoolCursorTurn(t *testing.T) {
	// High-entropy synthetic token without a known vendor prefix.
	sentinel := "Xk9qZ7mP3vL8nR2wT5yB4cF6hJ1dG0sA"
	pol, err := redact.LoadPolicy("")
	if err != nil {
		t.Fatal(err)
	}

	winPath := `C:\Users\alice\` + sentinel + `\workspace\repo`
	fileURI := `file:///C:/Users/alice/` + sentinel + `/workspace/repo`
	posixPath := `/Users/alice/` + sentinel + `/workspace/app.go`

	rawTurn := TurnV1{
		Client:         "claude-code",
		ConversationID: "conv-s02-path",
		Role:           "user",
		CWD:            winPath,
		WorkspaceURIs:  []string{fileURI, winPath},
		PathsTouched:   []string{posixPath, winPath + `\main.go`},
		ContentParts:   []ContentPart{{Type: "text", Text: "Inspecting path " + winPath}},
	}
	sanitized, count := SanitizeTurn(rawTurn, pol, time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC))
	if count == 0 {
		t.Fatalf("expected SanitizeTurn to redact sentinel in persisted path fields")
	}
	for label, val := range map[string]string{
		"CWD":            sanitized.CWD,
		"WorkspaceURI0":  sanitized.WorkspaceURIs[0],
		"WorkspaceURI1":  sanitized.WorkspaceURIs[1],
		"PathsTouched0":  sanitized.PathsTouched[0],
		"PathsTouched1":  sanitized.PathsTouched[1],
		"ContentPart0":   sanitized.ContentParts[0].Text,
	} {
		if strings.Contains(val, sentinel) {
			t.Fatalf("S0-2 VIOLATION: %s leaked raw high-entropy sentinel: %q", label, val)
		}
	}

	// Verify cursor + spool persistence also leak zero sentinel bytes.
	tmp := t.TempDir()
	sp, err := ResolveSpoolPaths(tmp, tmp)
	if err != nil {
		t.Fatal(err)
	}
	cs := AdapterCursorStore{Adapter: "claude-code"}
	storeAdapterCursor(&cs, winPath+`\transcript.jsonl`, AdapterFileCursor{
		ContextConvID:     "conv-s02-path",
		ContextCWD:        winPath,
		ContextWorkspaces: []string{fileURI},
	}, pol)
	if err := saveAdapterCursors(sp, cs); err != nil {
		t.Fatalf("saveAdapterCursors: %v", err)
	}
	if _, _, _, err := EnqueueTurns(sp, []TurnV1{rawTurn}, "A", "claude-code", winPath+`\transcript.jsonl`, pol, time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC), false); err != nil {
		t.Fatalf("EnqueueTurns: %v", err)
	}
	err = filepath.WalkDir(tmp, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			return rErr
		}
		if strings.Contains(string(raw), sentinel) {
			t.Fatalf("S0-2 VIOLATION: persisted file %s leaked sentinel", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// End-to-end proof: a real entity inside a directory whose path contains the
	// high-entropy sentinel STILL attributes & projects via non-reversible path_proof
	// hashes while leaking ZERO plaintext sentinel bytes into spool OR sessions!
	e2eRoot := t.TempDir()
	fakeHome := filepath.Join(e2eRoot, "home")
	cfgDir := filepath.Join(e2eRoot, "cfg")
	dataDir := filepath.Join(e2eRoot, "data")
	projDir := filepath.Join(e2eRoot, sentinel, "repo")
	for _, d := range []string{fakeHome, cfgDir, dataDir, projDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	svc := &bio.Service{}
	ctx := context.Background()
	now := time.Date(2026, 12, 11, 18, 5, 0, 0, time.UTC)
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	if _, err := svc.InitializeV3WithOptions(ctx, ledgerDir, bio.ConfigV3{
		EntityKind:  "project",
		DisplayName: "secret-dir-repo",
		AttachedTo:  bio.Attachment{Type: "directory", Path: ".."},
		Policy:      bio.DefaultPolicy(),
	}, bio.InitV3Options{NoGit: true}); err != nil {
		t.Fatalf("init entity: %v", err)
	}
	e2eTurn := TurnV1{
		Format:         TurnV1Format,
		Client:         "claude-code",
		ConversationID: "conv-s02-e2e",
		TurnIndex:      1,
		Role:           "user",
		TS:             now.Format(time.RFC3339),
		Completeness:   "complete",
		CWD:            projDir,
		WorkspaceURIs:  []string{store.PathToFileURI(projDir)},
		PathsTouched:   []string{filepath.Join(projDir, "main.go")},
		ContentParts:   []ContentPart{{Type: "text", Text: "Checking file in " + projDir}},
	}
	rawJSON, _ := json.Marshal(e2eTurn)
	rep, err := IngestStream(ctx, svc, strings.NewReader(string(rawJSON)+"\n"), HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{ledgerDir},
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("IngestStream: %v", err)
	}
	if rep.TurnsAppended != 1 {
		t.Fatalf("expected 1 projected turn despite redacted secret dir, got %+v", rep)
	}
	for _, scanDir := range []string{dataDir, ledgerDir} {
		if err := filepath.WalkDir(scanDir, func(p string, d os.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() {
				return nil
			}
			raw, rErr := os.ReadFile(p)
			if rErr != nil {
				return rErr
			}
			if strings.Contains(string(raw), sentinel) {
				t.Fatalf("S0-2 VIOLATION: persisted file %s leaked sentinel", p)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}
