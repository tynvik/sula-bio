package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/capture"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestV114LinkUnlinkSpoolTriageQuietHookSetupAndPurgeCascade(t *testing.T) {
	base := isolate(t)
	home := os.Getenv("HOME")
	cfgDir := os.Getenv("SULA_BIO_CONFIG")
	dataDir := os.Getenv("SULA_BIO_DATA")

	projA := filepath.Join(base, "proj-a")
	projHidden := filepath.Join(base, "proj-hidden")
	extWS := filepath.Join(base, "ext-workspace")
	for _, d := range []string{projA, projHidden, extWS} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Create pure-file .git for projA so we can verify git_common_dir witness purge cascade too!
	dotGitA := filepath.Join(projA, ".git")
	os.MkdirAll(filepath.Join(dotGitA, "logs"), 0o700)
	os.WriteFile(filepath.Join(dotGitA, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
	os.WriteFile(filepath.Join(dotGitA, "logs", "HEAD"), []byte("0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 dev <dev@example.test> 1765670400 +0000\tinit\n"), 0o600)

	t.Chdir(projA)
	outA, errA, codeA := cliRun(t, "", "--here", "--json", "init", "--name", "proj-a", "--no-git")
	if codeA != 0 {
		t.Fatalf("init proj-a: code=%d err=%s", codeA, errA)
	}
	var cfgA struct {
		EntityID string `json:"entity_id"`
	}
	if err := json.Unmarshal([]byte(outA), &cfgA); err != nil || !bio.IsEID2(cfgA.EntityID) {
		t.Fatalf("parse proj-a eid: err=%v out=%s", err, outA)
	}

	// Init hidden entity.
	t.Chdir(projHidden)
	outH, errH, codeH := cliRun(t, "", "--here", "--json", "init", "--name", "secret-vault", "--no-git")
	if codeH != 0 {
		t.Fatalf("init proj-hidden: code=%d err=%s", codeH, errH)
	}
	var cfgH struct {
		EntityID string `json:"entity_id"`
	}
	_ = json.Unmarshal([]byte(outH), &cfgH)
	if _, e, c := cliRun(t, "", "hide"); c != 0 {
		t.Fatalf("hide proj-hidden: code=%d err=%s", c, e)
	}
	t.Chdir(projA)

	// 1. Seed undecided spool records for extWS (outside presumed ∅ by removing os.TempDir default or using explicit spool record).
	sp, err := capture.ResolveSpoolPaths(dataDir, home)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := 1; i <= 2; i++ {
		rec := capture.SpoolRecord{
			Format:            capture.SpoolRecordFormat,
			SpoolRef:          fmt.Sprintf("e000000000000000000000000000000%d", i),
			SpooledAt:         now.Format(time.RFC3339),
			Status:            capture.SpoolStatusUnresolved,
			CandidateEntities: []string{cfgA.EntityID, cfgH.EntityID},
			Turn: capture.TurnV1{
				Format:         capture.TurnV1Format,
				Client:         "cli-test",
				ConversationID: "ext-conv",
				TurnIndex:      i,
				Role:           "user",
				CWD:            extWS,
				TS:             now.Format(time.RFC3339),
				Completeness:   "complete",
				ContentParts:   []capture.ContentPart{{Type: "text", Text: fmt.Sprintf("External turn %d", i)}},
			},
		}
		if err := capture.SaveSpoolRecord(sp, rec); err != nil {
			t.Fatal(err)
		}
	}

	// 2. `sula-bio spool status --json`
	stOut, stErr, stCode := cliRun(t, "", "--json", "spool", "status")
	if stCode != 0 {
		t.Fatalf("spool status failed: code=%d err=%s", stCode, stErr)
	}
	var stRep capture.SpoolStatusReport
	if err := json.Unmarshal([]byte(stOut), &stRep); err != nil || stRep.Unresolved.Count != 2 {
		t.Fatalf("expected 2 unresolved in spool status, got %+v err=%v", stRep, err)
	}

	// 3. `sula-bio spool triage` respects visibility@1 (hidden entity secret-vault MUST NOT appear globally!).
	trOut, trErr, trCode := cliRun(t, "", "spool", "triage")
	if trCode != 0 {
		t.Fatalf("spool triage failed: code=%d err=%s", trCode, trErr)
	}
	if !strings.Contains(trOut, "cl-") || !strings.Contains(trOut, "proj-a") {
		t.Fatalf("spool triage missing cluster or visible candidate proj-a:\n%s", trOut)
	}
	if strings.Contains(trOut, "secret-vault") || strings.Contains(trOut, cfgH.EntityID) {
		t.Fatalf("VISIBILITY LEAK: hidden entity appeared in global spool triage:\n%s", trOut)
	}

	// 4. `sula-bio link <extWS> @here --host` WITHOUT --yes -> dry-run preview (0 mutations)!
	lnkDry, lnkDryErr, lnkDryCode := cliRun(t, "", "link", extWS, "@here", "--host")
	if lnkDryCode != 0 || !strings.Contains(lnkDry, "dry-run: 2 spool turn(s)") || !strings.Contains(lnkDry, "--yes") {
		t.Fatalf("expected retroactive dry-run preview, got code=%d out=%q err=%q", lnkDryCode, lnkDry, lnkDryErr)
	}
	if _, statErr := os.Stat(route.HostLinksPath(cfgDir, home)); !os.IsNotExist(statErr) {
		t.Fatalf("dry-run link unexpectedly wrote links.json")
	}

	// 5. `sula-bio link <extWS> @here --host --yes` -> writes links.json AND immediately projects both turns!
	lnkOut, lnkErr, lnkCode := cliRun(t, "", "link", extWS, "@here", "--host", "--yes")
	if lnkCode != 0 || !strings.Contains(lnkOut, "projected=2") {
		t.Fatalf("expected link --yes to project 2 turns, got code=%d out=%q err=%q", lnkCode, lnkOut, lnkErr)
	}

	// 6. `sula-bio spool assign` & `sula-bio spool dismiss` CLI flow.
	assignRef := "f0000000000000000000000000000001"
	dismissRef := "f0000000000000000000000000000002"
	for _, item := range []struct {
		ref, conv string
	}{{assignRef, "assign-c"}, {dismissRef, "dismiss-c"}} {
		if err := capture.SaveSpoolRecord(sp, capture.SpoolRecord{
			Format:            capture.SpoolRecordFormat,
			SpoolRef:          item.ref,
			SpooledAt:         now.Format(time.RFC3339),
			Status:            capture.SpoolStatusUnresolved,
			CandidateEntities: []string{cfgA.EntityID},
			Turn: capture.TurnV1{
				Format: capture.TurnV1Format, Client: "cli-test", ConversationID: item.conv, TurnIndex: 1, Role: "user",
				TS: now.Format(time.RFC3339), Completeness: "complete",
				ContentParts: []capture.ContentPart{{Type: "text", Text: "Triage action test " + item.conv}},
			},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if out, errOut, code := cliRun(t, "", "spool", "assign", assignRef, "@here", "--yes"); code != 0 || !strings.Contains(out, "projected=1") {
		t.Fatalf("spool assign failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if out, errOut, code := cliRun(t, "", "spool", "dismiss", dismissRef); code != 0 || !strings.Contains(out, "dismissed 1 turn(s)") {
		t.Fatalf("spool dismiss failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// 7. Tier B hook CLI `--quiet`: 0 stdout bytes and exit 0 on BOTH valid Stop hook AND invalid payload!
	qTr := filepath.Join(home, ".claude", "projects", "q", "quiet.jsonl")
	os.MkdirAll(filepath.Dir(qTr), 0o700)
	os.WriteFile(qTr, []byte(fmt.Sprintf(`{"type":"user","sessionId":"quiet-s1","uuid":"q1","timestamp":%q,"cwd":%q,"message":{"role":"user","content":"Quiet hook turn"}}`+"\n", now.Format(time.RFC3339), projA)), 0o600)
	qPayload := fmt.Sprintf(`{"hook_event_name":"Stop","transcript_path":%q,"cwd":%q,"session_id":"quiet-s1"}`, qTr, projA)
	qOut, qErr, qCode := cliRun(t, qPayload, "ingest", "--hook", "auto", "--quiet")
	if qCode != 0 || qOut != "" {
		t.Fatalf("ingest --hook auto --quiet (valid): code=%d out=%q err=%q", qCode, qOut, qErr)
	}
	badOut, _, badCode := cliRun(t, `{invalid json`, "ingest", "--hook", "auto", "--quiet")
	if badCode != 0 || badOut != "" {
		t.Fatalf("ingest --hook auto --quiet (error) must exit 0 with 0 stdout, got code=%d out=%q", badCode, badOut)
	}

	// 8. `sula-bio setup --only claude` preserves existing user keys/hooks, and `--detach` cleanly removes only Sula Bio hooks!
	claudeDir := filepath.Join(home, ".claude")
	os.MkdirAll(claudeDir, 0o700)
	settingsPath := filepath.Join(claudeDir, "settings.json")
	userSettings := `{"theme":"dark","hooks":{"Stop":[{"hooks":[{"type":"command","command":"echo user-hook"}]}]}}` + "\n"
	os.WriteFile(settingsPath, []byte(userSettings), 0o600)
	if _, e, c := cliRun(t, "", "setup", "--only", "claude"); c != 0 {
		t.Fatalf("setup --only claude failed: code=%d err=%s", c, e)
	}
	afterSetup, _ := os.ReadFile(settingsPath)
	if !strings.Contains(string(afterSetup), `"theme": "dark"`) || !strings.Contains(string(afterSetup), "echo user-hook") || !strings.Contains(string(afterSetup), "ingest --hook auto --quiet") {
		t.Fatalf("setup did not merge Claude hooks cleanly:\n%s", string(afterSetup))
	}
	if _, e, c := cliRun(t, "", "setup", "--only", "claude", "--detach"); c != 0 {
		t.Fatalf("setup --only claude --detach failed: code=%d err=%s", c, e)
	}
	afterDetach, _ := os.ReadFile(settingsPath)
	if !strings.Contains(string(afterDetach), `"theme": "dark"`) || !strings.Contains(string(afterDetach), "echo user-hook") || strings.Contains(string(afterDetach), "ingest --hook auto --quiet") {
		t.Fatalf("setup --detach did not cleanly remove only Sula Bio hooks:\n%s", string(afterDetach))
	}

	// 9. Full `sula-bio purge` cascade: zero residual eid2 or git_common_dir oracle across
	//    links.json, witness.jsonl, rotated witness.*.jsonl, witness.idx.json, spool/records, and health.json!
	// Seed witness call + obs + rotated file + witness.idx.json + undecided spool record referencing cfgA.EntityID + entry to purge.
	capture.AppendMCPWitness(dataDir, home, capture.MCPWitnessRecord{
		MCPSID: "purge-sid-1", TS: now.Format(time.RFC3339), Client: "test", EntityID: cfgA.EntityID, Calls: 3,
	})
	capture.ObserveGitPath(dataDir, home, projA, "birth", "mcp.cwd", "", 1234, now.Unix(), now)
	capture.RecordKnownGitDir(dataDir, home, dotGitA)
	rotFile := filepath.Join(sp.MCPTraces, "witness.1700000000000000000.jsonl")
	rawCurW, _ := os.ReadFile(sp.WitnessFile)
	os.WriteFile(rotFile, rawCurW, 0o600)
	if _, _, err := capture.FoldAndRotateWitness(sp, []string{dotGitA}, now, false); err != nil {
		t.Fatal(err)
	}
	orphanForPurge := "90000000000000000000000000000001"
	if err := capture.SaveSpoolRecord(sp, capture.SpoolRecord{
		Format:            capture.SpoolRecordFormat,
		SpoolRef:          orphanForPurge,
		SpooledAt:         now.Format(time.RFC3339),
		Status:            capture.SpoolStatusUnresolved,
		CandidateEntities: []string{cfgA.EntityID},
		Turn:              capture.TurnV1{Client: "c", ConversationID: "p-cand", TurnIndex: 1},
	}); err != nil {
		t.Fatal(err)
	}
	capture.RefreshHealthResidueFromIndex(sp, nil)

	// Record one entry in projA so we have a valid --entry target for `sula-bio purge`.
	tellOut, tellErr, tellCode := cliRun(t, "", "--json", "tell", "--kind", "fact", "--topic", "ops", "--source", "human", "--title", "Purge cascade target", "--text", "To be erased.", "--idempotency-key", "purge-cascade-1")
	if tellCode != 0 {
		t.Fatalf("tell failed: code=%d err=%s", tellCode, tellErr)
	}
	var tellRec struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(tellOut), &tellRec)

	if pOut, pErr, pCode := cliRun(t, "", "purge", "--entry", tellRec.ID, "--reason", "user_request", "--by", "tester"); pCode != 0 {
		t.Fatalf("purge failed: code=%d out=%q err=%q", pCode, pOut, pErr)
	}

	// v1.1.6 (P1-10): single-entry `purge --entry` MUST preserve entity-level links.json routing.
	if b, err := os.ReadFile(route.HostLinksPath(cfgDir, home)); err != nil || !strings.Contains(string(b), cfgA.EntityID) {
		t.Fatalf("P1-10 regression: single-entry purge wiped links.json for entity %s: err=%v", cfgA.EntityID, err)
	}

	// Entity-level cascade wipe (PurgeSpoolAndStateForEntity) MUST still leave ZERO residual oracles.
	if err := capture.PurgeSpoolAndStateForEntity(cfgDir, dataDir, home, cfgA.EntityID, filepath.Join(projA, ".sula-bio"), dotGitA); err != nil {
		t.Fatalf("PurgeSpoolAndStateForEntity: %v", err)
	}

	// Assert ZERO residual cfgA.EntityID or dotGitA hash across ALL host spool/config state!
	gitHashA := store.PathMatchHash(dotGitA)
	canonGitA := store.CanonicalPath(dotGitA)
	checkNoOracle := func(label, p string) {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil {
			return
		}
		s := string(b)
		if strings.Contains(s, cfgA.EntityID) {
			t.Fatalf("PURGE CASCADE LEAK (%s): residual entity_id %s found in %s:\n%s", label, cfgA.EntityID, p, s)
		}
		if strings.Contains(s, gitHashA) || strings.Contains(s, canonGitA) {
			t.Fatalf("PURGE CASCADE LEAK (%s): residual git_common_dir oracle found in %s:\n%s", label, p, s)
		}
	}
	checkNoOracle("links.json", route.HostLinksPath(cfgDir, home))
	checkNoOracle("witness.jsonl", sp.WitnessFile)
	checkNoOracle("rotated-witness", rotFile)
	checkNoOracle("witness.idx.json", filepath.Join(sp.Root, "witness.idx.json"))
	checkNoOracle("health.json", sp.HealthFile)
	checkNoOracle("orphan-spool-rec", filepath.Join(sp.Records, orphanForPurge+".json"))

	// Verify `sula-bio unlink` works cleanly too.
	if _, err := route.UpsertHostLink(cfgDir, home, extWS, route.LinkScopeTree, nil, ""); err != nil {
		t.Fatal(err)
	}
	if uOut, uErr, uCode := cliRun(t, "", "unlink", extWS, "--host"); uCode != 0 || !strings.Contains(uOut, "unlinked") {
		t.Fatalf("unlink failed: code=%d out=%q err=%q", uCode, uOut, uErr)
	}
	_ = redact.Policy{}
}
