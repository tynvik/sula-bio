package capture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

type mockSQLiteRunner struct {
	failRO     bool
	calls      []string
	csvPayload string
}

func (m *mockSQLiteRunner) Run(_ context.Context, req safeexec.Request) (safeexec.Output, error) {
	if req.Op != safeexec.OpSQLiteAgySummaries {
		return safeexec.Output{}, errors.New("unexpected op")
	}
	mode := ""
	if len(req.Args) >= 2 {
		mode = req.Args[1]
	}
	m.calls = append(m.calls, mode)
	if mode == "ro" && m.failRO {
		return safeexec.Output{ExitCode: 14, Stderr: "unable to open database file"}, errors.New("ro failed")
	}
	return safeexec.Output{Stdout: []byte(m.csvPayload)}, nil
}

func runToolForTest(t *testing.T, bin string, dir string, args ...string) {
	t.Helper()
	devnull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if devnull != nil {
		defer devnull.Close()
	}
	p, err := os.StartProcess(bin, append([]string{filepath.Base(bin)}, args...), &os.ProcAttr{
		Dir:   dir,
		Env:   os.Environ(),
		Files: []*os.File{devnull, devnull, os.Stderr},
	})
	if err != nil {
		t.Fatalf("start %s %v: %v", bin, args, err)
	}
	st, err := p.Wait()
	if err != nil || !st.Success() {
		t.Fatalf("%s %v failed: st=%v err=%v", bin, args, st, err)
	}
}

func TestV112AgyCLIFullTranscriptAndSQLiteSidecar(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return now }}

	tmp := t.TempDir()
	userHome := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "config")
	dataDir := filepath.Join(tmp, "data")
	projDir := filepath.Join(tmp, "repo-alpha")
	os.MkdirAll(userHome, 0o700)
	os.MkdirAll(cfgDir, 0o700)
	os.MkdirAll(dataDir, 0o700)
	os.MkdirAll(projDir, 0o700)

	ledgerDir := filepath.Join(projDir, ".sula-bio")
	cfg, err := svc.InitializeV3(context.Background(), ledgerDir, bio.ConfigV3{
		EntityKind:      "project",
		DisplayName:     "repo-alpha",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
		Policy:          bio.DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	appDir := filepath.Join(userHome, ".gemini", "antigravity-cli")
	convID := "11111111-2222-3333-4444-555555555555"
	logsDir := filepath.Join(appDir, "brain", convID, ".system_generated", "logs")
	os.MkdirAll(logsDir, 0o700)

	// Write BOTH transcript_full.jsonl and transcript.jsonl in the same directory.
	fullLines := strings.Join([]string{
		`{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-12-14T09:50:00Z","content":"<USER_REQUEST>\nExplain how WAL fencing works in this repo.\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nThe current local time is: 2026-12-14T09:50:00Z\n</ADDITIONAL_METADATA>"}`,
		`{"step_index":1,"source":"MODEL","type":"GENERIC","status":"DONE","created_at":"2026-12-14T09:50:05Z","content":"RAW_TOOL_ECHO_MUST_BE_FILTERED"}`,
		`{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-14T09:50:10Z","model":"gemini-4-neon","thinking":"internal scratchpad","content":"WAL fencing verifies lease tokens before atomic publish."}`,
		`{"step_index":3,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-12-14T09:51:00Z","content":"Please keep normal prose mentioning <USER_REQUEST> intact."}`,
	}, "\n") + "\n"
	os.WriteFile(filepath.Join(logsDir, "transcript_full.jsonl"), []byte(fullLines), 0o600)
	os.WriteFile(filepath.Join(logsDir, "transcript.jsonl"), []byte(`{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","created_at":"2026-12-14T09:50:00Z","content":"TRUNCATED_DUPLICATE_MUST_BE_SKIPPED"}`+"\n"), 0o600)

	dbPath := filepath.Join(appDir, "conversation_summaries.db")
	projSlash := filepath.ToSlash(projDir)
	if !strings.HasPrefix(projSlash, "/") {
		projSlash = "/" + projSlash
	}
	projURI := "file://" + projSlash

	// Case A: Real sqlite3 if installed on host (ro mode).
	if sqliteBin, lErr := safeexec.LookPath("sqlite3"); lErr == nil {
		createSQL := fmt.Sprintf(`CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, workspace_uris TEXT); INSERT INTO conversation_summaries VALUES ('%s', 'WAL Fencing Q&A', '["%s"]');`, convID, projURI)
		runToolForTest(t, sqliteBin, appDir, dbPath, createSQL)
		rep, err := Harvest(context.Background(), svc, HarvestOptions{
			UserHome:       userHome,
			HostConfigDir:  cfgDir,
			HostDataDir:    dataDir,
			Source:         "agy-jsonl",
			ExtraLedgers:   []string{ledgerDir},
			ExtraWorkspace: []string{projDir},
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("harvest with real sqlite3: %v", err)
		}
		if rep.FilesScanned != 1 {
			t.Fatalf("expected sibling dedup to scan ONLY transcript_full.jsonl (1 file), got %d", rep.FilesScanned)
		}
		if rep.TurnsAppended != 3 {
			t.Fatalf("expected exactly 3 turns (GENERIC filtered, transcript.jsonl skipped), got %d (rep=%+v)", rep.TurnsAppended, rep)
		}
		h, err := store.OpenHome(ledgerDir, false, "")
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		rawSess, err := svc.SessionShow(h, cfg, bio.SessionShowOptions{SessionID: rep.Sessions[0], FromTurn: 1, Limit: 20})
		if err != nil || len(rawSess.Turns) != 3 {
			t.Fatalf("expected 3 stored turns in session %q, err=%v turns=%d", rep.Sessions[0], err, len(rawSess.Turns))
		}
		joined := ""
		for _, turn := range rawSess.Turns {
			joined += turn.Content + "\n"
		}
		if strings.Contains(joined, "RAW_TOOL_ECHO_MUST_BE_FILTERED") || strings.Contains(joined, "TRUNCATED_DUPLICATE_MUST_BE_SKIPPED") {
			t.Fatalf("GENERIC or duplicate sibling leaked into sessions:\n%s", joined)
		}
		if strings.Contains(joined, "<ADDITIONAL_METADATA>") {
			t.Fatalf("injected <ADDITIONAL_METADATA> wrapper leaked:\n%s", joined)
		}
		if !strings.Contains(joined, "Explain how WAL fencing works in this repo.") {
			t.Fatalf("inner user request text missing:\n%s", joined)
		}
		if !strings.Contains(joined, "Please keep normal prose mentioning <USER_REQUEST> intact.") {
			t.Fatalf("ordinary prose mentioning <USER_REQUEST> was harmed:\n%s", joined)
		}
	} else {
		os.WriteFile(dbPath, []byte("mock-sqlite"), 0o600)
	}

	// Case B: Verify automatic "ro" -> "immutable" fallback via mockSQLiteRunner!
	mock := &mockSQLiteRunner{
		failRO:     true,
		csvPayload: fmt.Sprintf("%s,\"Immutable Fallback Title\",\"[%q]\"\n", convID, projURI),
	}
	hydrated := hydrateAgyMetadataBatch(context.Background(), []string{filepath.Join(logsDir, "transcript_full.jsonl")}, true, mock)
	if len(mock.calls) != 2 || mock.calls[0] != "ro" || mock.calls[1] != "immutable" {
		t.Fatalf("expected ro -> immutable fallback sequence, got calls=%v", mock.calls)
	}
	ec := hydrated[filepath.Clean(filepath.Join(logsDir, "transcript_full.jsonl"))]
	if ec.Title != "Immutable Fallback Title" || len(ec.WorkspaceURIs) != 1 || ec.WorkspaceURIs[0] != projURI {
		t.Fatalf("unexpected hydrated metadata from immutable fallback: %+v", ec)
	}

	// Case C: Verify degradation when sqlite3 is unavailable -> annotations/<conv_id>.pbtxt + history.jsonl!
	convID2 := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	logsDir2 := filepath.Join(appDir, "brain", convID2, ".system_generated", "logs")
	os.MkdirAll(logsDir2, 0o700)
	os.WriteFile(filepath.Join(logsDir2, "transcript.jsonl"), []byte(`{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","created_at":"2026-12-14T09:55:00Z","content":"Degraded fallback check"}`+"\n"), 0o600)
	os.MkdirAll(filepath.Join(appDir, "annotations"), 0o700)
	os.WriteFile(filepath.Join(appDir, "annotations", convID2+".pbtxt"), []byte(`title: "Pbtxt Fallback Title"`+"\n"), 0o600)
	os.WriteFile(filepath.Join(appDir, "history.jsonl"), []byte(fmt.Sprintf(`{"conversationId":%q,"workspaceUris":[%q]}`+"\n", convID2, projURI)), 0o600)

	hydratedDegraded := hydrateAgyMetadataBatch(context.Background(), []string{filepath.Join(logsDir2, "transcript.jsonl")}, false, nil)
	ec2 := hydratedDegraded[filepath.Clean(filepath.Join(logsDir2, "transcript.jsonl"))]
	if ec2.Title != "Pbtxt Fallback Title" || len(ec2.WorkspaceURIs) != 1 || ec2.WorkspaceURIs[0] != projURI {
		t.Fatalf("expected pbtxt + history.jsonl degradation metadata, got %+v", ec2)
	}
}

func TestV112UniversalHookAutoAndStructuralAutoDiscover(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return now }}

	tmp := t.TempDir()
	userHome := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "config")
	dataDir := filepath.Join(tmp, "data")
	projDir := filepath.Join(tmp, "proj-novel")
	os.MkdirAll(userHome, 0o700)
	os.MkdirAll(cfgDir, 0o700)
	os.MkdirAll(dataDir, 0o700)
	os.MkdirAll(projDir, 0o700)

	ledgerDir := filepath.Join(projDir, ".sula-bio")
	if _, err := svc.InitializeV3(context.Background(), ledgerDir, bio.ConfigV3{
		EntityKind:      "project",
		DisplayName:     "proj-novel",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
		Policy:          bio.DefaultPolicy(),
	}, true); err != nil {
		t.Fatal(err)
	}

	novelDir := filepath.Join(userHome, ".novel-agent-cli", "chats")
	os.MkdirAll(novelDir, 0o700)
	novelFile := filepath.Join(novelDir, "s1.jsonl")
	novelJSONL := fmt.Sprintf(`{"role":"user","cwd":%q,"timestamp":"2026-12-14T11:30:00Z","content":"Never enable auto-migration on startup in novel-agent."}`+"\n"+
		`{"role":"assistant","cwd":%q,"timestamp":"2026-12-14T11:30:05Z","content":"Understood, auto-migration remains disabled."}`+"\n", projDir, projDir)
	os.WriteFile(novelFile, []byte(novelJSONL), 0o600)

	disc := DiscoverUnmanagedConversationSources(AutoDiscoverOptions{
		UserHome:      userHome,
		HostConfigDir: cfgDir,
		Now:           func() time.Time { return now },
	})
	if len(disc.Sources) != 1 || !strings.Contains(disc.Sources[0].Pattern, ".novel-agent-cli") {
		t.Fatalf("expected 1 discovered novel-agent-cli source, got %+v", disc)
	}

	adoptRep, err := AdoptDiscoveredSources(context.Background(), svc, HarvestOptions{
		UserHome:       userHome,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{ledgerDir},
		ExtraWorkspace: []string{projDir},
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("AdoptDiscoveredSources: %v", err)
	}
	if len(adoptRep.Adopted) != 1 || adoptRep.Harvest == nil || adoptRep.Harvest.TurnsAppended != 2 {
		t.Fatalf("expected 1 adopted adapter and 2 ingested turns, got %+v", adoptRep)
	}
	trustRaw, err := os.ReadFile(filepath.Join(cfgDir, "trust.json"))
	if err != nil || !strings.Contains(string(trustRaw), adoptRep.Adopted[0]) {
		t.Fatalf("trust.json missing adopted adapter approval: err=%v raw=%s", err, string(trustRaw))
	}
	discAfter := DiscoverUnmanagedConversationSources(AutoDiscoverOptions{
		UserHome:      userHome,
		HostConfigDir: cfgDir,
		Now:           func() time.Time { return now },
	})
	if len(discAfter.Sources) != 0 {
		t.Fatalf("expected 0 unmanaged sources after adopt, got %+v", discAfter)
	}

	otherDir := filepath.Join(userHome, ".other-future-bot", "logs")
	os.MkdirAll(otherDir, 0o700)
	otherFile := filepath.Join(otherDir, "chat2.jsonl")
	os.WriteFile(otherFile, []byte(fmt.Sprintf(`{"role":"user","cwd":%q,"timestamp":"2026-12-14T11:45:00Z","content":"Hook auto direct transcript ingestion check."}`+"\n", projDir)), 0o600)

	hookPayload, _ := json.Marshal(HookPayload{
		TranscriptPath: otherFile,
		CWD:            projDir,
		SessionID:      "auto-hook-sess-1",
	})
	hookRep, err := IngestHook(context.Background(), svc, "auto", strings.NewReader(string(hookPayload)), HarvestOptions{
		UserHome:       userHome,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{ledgerDir},
		ExtraWorkspace: []string{projDir},
		Now:            func() time.Time { return now },
	})
	if err != nil || hookRep.TurnsAppended != 1 {
		t.Fatalf("expected ingest --hook auto to append 1 turn, err=%v rep=%+v", err, hookRep)
	}

	sshDir := filepath.Join(userHome, ".ssh")
	os.MkdirAll(sshDir, 0o700)
	sshSecret := filepath.Join(sshDir, "keys.json")
	os.WriteFile(sshSecret, []byte(`{"role":"user","content":"secret"}`+"\n"), 0o600)
	badPayload, _ := json.Marshal(HookPayload{TranscriptPath: sshSecret, CWD: projDir})
	_, badErr := IngestHook(context.Background(), svc, "auto", strings.NewReader(string(badPayload)), HarvestOptions{
		UserHome:       userHome,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{ledgerDir},
		ExtraWorkspace: []string{projDir},
		Now:            func() time.Time { return now },
	})
	if badErr == nil || bio.ErrorPayload(badErr).Code != bio.ErrFSUnsafe {
		t.Fatalf("expected E_FS_UNSAFE rejecting ~/.ssh in ingest --hook auto, got err=%v", badErr)
	}
}
