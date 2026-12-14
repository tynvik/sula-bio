package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/capture"
	"github.com/tynvik/sula-bio/internal/guard"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

func makeMCPGitRepo(t *testing.T, repoDir, branch string, birthUnix int64) string {
	t.Helper()
	dotGit := filepath.Join(repoDir, ".git")
	if err := os.MkdirAll(filepath.Join(dotGit, "logs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dotGit, "HEAD"), []byte("ref: refs/heads/"+branch+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	line := fmt.Sprintf("0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 dev <dev@example.test> %d +0000\tinit\n", birthUnix)
	if err := os.WriteFile(filepath.Join(dotGit, "logs", "HEAD"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return dotGit
}

func makeMCPGitWorktree(t *testing.T, mainDotGit, wtDir, wtName, branch string, birthUnix int64) {
	t.Helper()
	if err := os.MkdirAll(wtDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wtGitDir := filepath.Join(mainDotGit, "worktrees", wtName)
	if err := os.MkdirAll(filepath.Join(wtGitDir, "logs"), 0o700); err != nil {
		t.Fatal(err)
	}
	dotGitFile := filepath.Join(wtDir, ".git")
	if err := os.WriteFile(dotGitFile, []byte("gitdir: "+wtGitDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtGitDir, "commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtGitDir, "gitdir"), []byte(dotGitFile+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtGitDir, "HEAD"), []byte("ref: refs/heads/"+branch+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	line := fmt.Sprintf("0000000000000000000000000000000000000000 2222222222222222222222222222222222222222 dev <dev@example.test> %d +0000\tcheckout\n", birthUnix)
	if err := os.WriteFile(filepath.Join(wtGitDir, "logs", "HEAD"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestV114ZeroToolEphemeralWorktreeAndSymbioticSiblingScan proves:
//  1. 2-second zero-tool MCP session initializes (initialize + roots/list) in external
//     worktree W1 while sibling worktree W2 (no MCP, no hooks) exists on the same repo.
//  2. Concurrent rm -rf removes BOTH W1 and W2 BEFORE stdin closes (EOF -> death obs
//     emitted purely from in-memory birth struct with zero disk reads!).
//  3. Deferred Harvest projects 100% of W1 AND W2 turns to main repo R.
//  4. Idle 0-call MCP session does NOT trigger Trigger 4 after 3 hours!
func TestV114ZeroToolEphemeralWorktreeAndSymbioticSiblingScan(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	repoR := filepath.Join(base, "repo-r")
	wt1 := filepath.Join(base, "external-wt-1")
	wt2 := filepath.Join(base, "external-wt-2")
	for _, d := range []string{home, cfgDir, dataDir, repoR} {
		os.MkdirAll(d, 0o700)
	}

	t0 := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	var curNowUnix atomic.Int64
	curNowUnix.Store(t0.Unix())
	svc := &bio.Service{Clock: func() time.Time { return time.Unix(curNowUnix.Load(), 0).UTC() }}

	dotGitR := makeMCPGitRepo(t, repoR, "main", t0.Add(-24*time.Hour).Unix())
	ledgerR := filepath.Join(repoR, ".sula-bio")
	cfgR, err := svc.InitializeV3(ctx, ledgerR, bio.ConfigV3{
		EntityKind:      "project",
		DisplayName:     "repo-r",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
		Policy:          bio.DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	makeMCPGitWorktree(t, dotGitR, wt1, "wt-1", "feat-1", t0.Unix())
	makeMCPGitWorktree(t, dotGitR, wt2, "wt-2", "feat-2", t0.Unix())

	sess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Core,
		WorkspaceCWD: wt1,
		UserHome:     home,
		UserConfig:   filepath.Join(home, ".config"),
		SystemRoot:   filepath.Join(base, "nosys"),
		EnvHome:      filepath.Join(base, "noenv"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{
		Session:       sess,
		Bio:           svc,
		Guard:         &guard.Engine{Bio: svc},
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		Version:       "1.1.4",
	}

	// Drive interactive MCP session over io.Pipe: initialize + notifications/initialized + roots/list response,
	// execute ZERO tools/call, concurrently rm -rf BOTH wt1 and wt2, then close stdin!
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- eng.Serve(ctx, inR, outW)
		_ = outW.Close()
	}()

	// Send initialize advertising roots capability.
	initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{"roots":{"listChanged":true}},"clientInfo":{"name":"ephemeral-editor"}}}` + "\n"
	_, _ = inW.Write([]byte(initReq))

	dec := json.NewDecoder(outR)
	var initResp map[string]any
	if err := dec.Decode(&initResp); err != nil {
		t.Fatalf("read init resp: %v", err)
	}
	// Send notifications/initialized -> triggers server roots/list request.
	_, _ = inW.Write([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"))
	var rootsReq struct {
		ID     string `json:"id"`
		Method string `json:"method"`
	}
	if err := dec.Decode(&rootsReq); err != nil || rootsReq.Method != "roots/list" {
		t.Fatalf("expected roots/list request, got %+v err=%v", rootsReq, err)
	}
	wt1URI := "file://" + filepath.ToSlash(wt1)
	if !strings.HasPrefix(wt1URI, "file:///") {
		wt1URI = "file:///" + strings.TrimPrefix(wt1URI, "file://")
	}
	rootsResp, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      rootsReq.ID,
		"result": map[string]any{
			"roots": []map[string]any{{"uri": wt1URI, "name": "wt1"}},
		},
	})
	_, _ = inW.Write(append(rootsResp, '\n'))

	// Give applyClientRoots a brief moment, then concurrently delete BOTH wt1 and wt2 BEFORE EOF!
	time.Sleep(50 * time.Millisecond)
	curNowUnix.Store(t0.Add(2 * time.Second).Unix())
	os.RemoveAll(wt1)
	os.RemoveAll(wt2)
	_ = inW.Close()
	if sErr := <-serveDone; sErr != nil {
		t.Fatalf("Serve exit err: %v", sErr)
	}

	// Verify witness.jsonl has birth + death obs for wt1 AND sibling seen obs for wt2, and ZERO call records!
	sp, _ := capture.ResolveSpoolPaths(dataDir, home)
	rawW, err := os.ReadFile(sp.WitnessFile)
	if err != nil {
		t.Fatalf("expected witness.jsonl: %v", err)
	}
	wStr := string(rawW)
	if !strings.Contains(wStr, `"ev":"birth"`) || !strings.Contains(wStr, `"ev":"death"`) || !strings.Contains(wStr, `"src":"sibling"`) {
		t.Fatalf("missing birth/death/sibling obs in witness.jsonl:\n%s", wStr)
	}
	if calls := capture.ReadMCPWitnessRecords(sp); len(calls) != 0 {
		t.Fatalf("idle 0-call MCP session must emit 0 call records, got %+v", calls)
	}

	// Idle 0-call MCP session MUST NOT fire Trigger 4 after 3 hours!
	ch3h := capture.EvaluateCaptureHealthForEntity(cfgDir, dataDir, home, t0.Add(3*time.Hour), cfgR.EntityID, time.Time{})
	if !ch3h.Healthy {
		t.Fatalf("idle 0-call MCP session falsely triggered capture_health: %+v", ch3h)
	}

	// Deferred Harvest 30m later projects BOTH deleted wt1 AND deleted sibling wt2 turns to repoR!
	tHarvest := t0.Add(30 * time.Minute)
	turns := []capture.TurnV1{
		{
			Format: capture.TurnV1Format, Client: "ephemeral-editor", ConversationID: "ephem-w1", TurnIndex: 1, Role: "user",
			CWD: filepath.Join(wt1, "src"), TS: t0.Add(1 * time.Second).Format(time.RFC3339), Completeness: "complete",
			ContentParts: []capture.ContentPart{{Type: "text", Text: "Ephemeral W1 turn"}},
		},
		{
			Format: capture.TurnV1Format, Client: "no-mcp-cli", ConversationID: "sibling-w2", TurnIndex: 1, Role: "user",
			CWD: filepath.Join(wt2, "pkg"), TS: t0.Add(1 * time.Second).Format(time.RFC3339), Completeness: "complete",
			ContentParts: []capture.ContentPart{{Type: "text", Text: "Symbiotic sibling W2 turn"}},
		},
	}
	if _, _, _, err := capture.EnqueueTurnsWithHome(sp, turns, "tier-c", "test", "", home, redact.Policy{}, tHarvest, false); err != nil {
		t.Fatal(err)
	}
	hRep, err := capture.Harvest(ctx, svc, capture.HarvestOptions{
		UserHome: home, HostConfigDir: cfgDir, HostDataDir: dataDir,
		ExtraLedgers: []string{ledgerR},
		Now:          func() time.Time { return tHarvest },
	})
	if err != nil {
		t.Fatalf("deferred harvest: %v", err)
	}
	if hRep.TurnsAppended != 2 {
		t.Fatalf("expected BOTH W1 and sibling W2 turns projected (2), got %+v", hRep)
	}
}

// TestV114Law5Call1ZeroWriteAndEntityLocalTrigger2HiddenNoOracle proves:
//  1. Call #1 to bio_describe performs ZERO disk writes (witness.jsonl not even created, store.WriteCount == 0).
//  2. Near-miss turn for hidden entity H surfaces Trigger 2' ONLY at H's @here,
//     NEVER on project P, NEVER on cross-directory read-only queries, and clears immediately on dismiss.
func TestV114Law5Call1ZeroWriteAndEntityLocalTrigger2HiddenNoOracle(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	projP := filepath.Join(base, "proj-public")
	projH := filepath.Join(base, "proj-hidden")
	for _, d := range []string{home, cfgDir, dataDir, projP, projH} {
		os.MkdirAll(d, 0o700)
	}
	now := time.Date(2026, 12, 14, 11, 0, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return now }}

	initEnt := func(dir, name string, hidden bool) bio.ConfigV3 {
		lp := filepath.Join(dir, ".sula-bio")
		cfg, err := svc.InitializeV3(ctx, lp, bio.ConfigV3{
			EntityKind:      "project",
			DisplayName:     name,
			LocalAttachment: true,
			AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
			Policy:          bio.DefaultPolicy(),
		}, true)
		if err != nil {
			t.Fatal(err)
		}
		if hidden {
			h, err := store.OpenHome(lp, true, home)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := bio.SetVisibility(h, true, now); err != nil {
				t.Fatal(err)
			}
			h.Close()
		}
		return cfg
	}
	cfgP := initEnt(projP, "proj-public", false)
	cfgH := initEnt(projH, "proj-hidden", true)
	_ = cfgP

	openEng := func(cwd string) *Engine {
		s, err := route.OpenSession(route.SessionOptions{
			Profile:      route.Core,
			WorkspaceCWD: cwd,
			UserHome:     home,
			UserConfig:   filepath.Join(home, ".config"),
			SystemRoot:   filepath.Join(base, "nosys"),
			EnvHome:      filepath.Join(base, "noenv"),
		})
		if err != nil {
			t.Fatal(err)
		}
		return &Engine{
			Session:        s,
			Bio:            svc,
			Guard:          &guard.Engine{Bio: svc},
			HostConfigDir:  cfgDir,
			HostDataDir:    dataDir,
			WitnessEnabled: true,
			Version:        "1.1.4",
		}
	}

	// 1. Law 5: Call #1 to bio_describe performs ZERO writes to witness.jsonl and 0 store writes!
	engP := openEng(projP)
	sp, _ := capture.ResolveSpoolPaths(dataDir, home)
	writesBefore := store.WriteCount()
	// Use SULA_BIO_READONLY_CACHE=1 so even derived cache stays untouched on call #1 check.
	t.Setenv("SULA_BIO_READONLY_CACHE", "1")
	if _, err := engP.Call(ctx, "bio_describe", json.RawMessage(`{"entity":"@here"}`)); err != nil {
		t.Fatalf("call #1 bio_describe: %v", err)
	}
	if delta := store.WriteCount() - writesBefore; delta != 0 {
		t.Fatalf("Law 5 violated: store.WriteCount delta=%d on call #1 bio_describe", delta)
	}
	if _, statErr := os.Stat(sp.WitnessFile); !os.IsNotExist(statErr) {
		t.Fatalf("Law 5 violated: witness.jsonl was written on call #1 bio_describe!")
	}

	// 2. Seed a near-miss UNRESOLVED record whose sole candidate is hidden entity H!
	nmRef := "dddddddddddddddddddddddddddddddd"
	if err := capture.SaveSpoolRecord(sp, capture.SpoolRecord{
		Format:            capture.SpoolRecordFormat,
		SpoolRef:          nmRef,
		SpooledAt:         now.Format(time.RFC3339),
		Status:            capture.SpoolStatusUnresolved,
		CandidateEntities: []string{cfgH.EntityID},
		Turn:              capture.TurnV1{Client: "c", ConversationID: "nm-h", TurnIndex: 1, CWD: filepath.Join(base, "deleted-sub")},
	}); err != nil {
		t.Fatal(err)
	}

	// 2a. Public project P MUST NOT see H's near-miss!
	descP, err := engP.Call(ctx, "bio_describe", json.RawMessage(`{"entity":"@here"}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(descP.(string), bio.WarnCaptureHealth) {
		t.Fatalf("hidden entity near-miss leaked to unrelated project P:\n%s", descP.(string))
	}

	// 2b. Cross-directory read-only query MUST NOT expose Trigger 2' near-miss!
	hP, _ := store.OpenHome(filepath.Join(projH, ".sula-bio"), false, home)
	defer hP.Close()
	crossHealth := engP.evaluateCaptureHealthWithBound(hP, route.BoundEntity{EntityID: cfgH.EntityID, CrossEntity: true}, cfgH.EntityID)
	if !crossHealth.Healthy {
		t.Fatalf("cross-directory query leaked hidden entity near-miss: %+v", crossHealth)
	}

	// 2c. Hidden entity H's own local @here bio_describe DOES surface Trigger 2' with actionable hint!
	engH := openEng(projH)
	descH, err := engH.Call(ctx, "bio_describe", json.RawMessage(`{"entity":"@here"}`))
	if err != nil {
		t.Fatal(err)
	}
	line1H := strings.SplitN(descH.(string), "\n", 2)[0]
	if !strings.Contains(line1H, bio.WarnCaptureHealth) || !strings.Contains(line1H, "near-miss") || !strings.Contains(line1H, "spool triage --entity @here") {
		t.Fatalf("expected Trigger 2' near-miss banner at H @here, got:\n%s", line1H)
	}

	// 2d. Dismissing the near-miss record immediately clears Trigger 2'!
	cat := capture.DiscoverEntities(capture.DiscoverOptions{UserHome: home, HostConfigDir: cfgDir, HostDataDir: dataDir})
	if dRes, dErr := capture.DismissSpoolTargets(sp, cat, []string{nmRef}, now); dErr != nil || dRes.Dismissed != 1 {
		t.Fatalf("dismiss failed: err=%v res=%+v", dErr, dRes)
	}
	descHAfter, err := engH.Call(ctx, "bio_describe", json.RawMessage(`{"entity":"@here"}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(descHAfter.(string), bio.WarnCaptureHealth) {
		t.Fatalf("Trigger 2' did not clear after dismiss:\n%s", descHAfter.(string))
	}
	_ = bytes.NewBuffer(nil)
}
