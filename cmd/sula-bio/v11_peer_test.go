package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/doctor"
	"github.com/tynvik/sula-bio/internal/mcp"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

func dirTreeHash(t *testing.T, root string) string {
	t.Helper()
	h := sha256.New()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		h.Write([]byte(rel + "|" + info.Mode().String() + "\n"))
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			h.Write(raw)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func initTestLedger(t *testing.T, svc *bio.Service, ledgerDir, name string, local bool) bio.ConfigV3 {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(ledgerDir), 0o700); err != nil {
		t.Fatal(err)
	}
	att := bio.Attachment{Type: "proxy"}
	if local {
		att = bio.Attachment{Type: "path", Path: ".."}
	}
	cfg, err := svc.InitializeV3(context.Background(), ledgerDir, bio.ConfigV3{
		DisplayName:     name,
		EntityKind:      "project",
		LocalAttachment: local,
		AttachedTo:      att,
		Policy:          bio.DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatalf("init %s: %v", name, err)
	}
	return cfg
}

func seedLedgerEntry(t *testing.T, svc *bio.Service, ledgerDir, entityID, title, body, key string) string {
	t.Helper()
	h, err := store.OpenHome(ledgerDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	rec, err := svc.Record(context.Background(), h, entityID, bio.RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		Title:          title,
		Body:           body,
		SourceType:     "told:human",
		IdempotencyKey: key,
		Channel:        "cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	return rec.ID
}

func runCLIInDir(t *testing.T, dir, home, config string, args ...string) (int, string, string) {
	t.Helper()
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(oldWD) }()

	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", config)
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	t.Setenv("XDG_CONFIG_HOME", config)
	t.Setenv("SULA_BIO_HOME", "")
	t.Setenv("SULA_BIO_SYSTEM_ROOT", filepath.Join(home, "no-system-root"))

	var outBuf, errBuf bytes.Buffer
	code := run(args, strings.NewReader(""), &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

func TestV11PeerFederationRedTeamAndWorkspaceLink(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	config := filepath.Join(home, "Library", "Application Support")
	if err := os.MkdirAll(config, 0o700); err != nil {
		t.Fatal(err)
	}
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}

	// Create private ledgers A (finance), B (legal), malicious C, and unrelated workspace D.
	dirA := filepath.Join(base, "projects", "team-finance")
	dirB := filepath.Join(base, "projects", "team-legal")
	dirC := filepath.Join(base, "projects", "malicious-c")
	dirD := filepath.Join(base, "projects", "unrelated-d")
	extBotA := filepath.Join(base, "bots", "bot-finance")
	for _, d := range []string{dirA, dirB, dirC, dirD, extBotA} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	homeA := filepath.Join(dirA, ".sula-bio")
	homeB := filepath.Join(dirB, ".sula-bio")
	homeC := filepath.Join(dirC, ".sula-bio")

	cfgA := initTestLedger(t, svc, homeA, "team-finance", true)
	cfgB := initTestLedger(t, svc, homeB, "team-legal", true)
	_ = initTestLedger(t, svc, homeC, "malicious-c", true)

	entryA := seedLedgerEntry(t, svc, homeA, cfgA.EntityID, "Finance A-008 invoice ledger", "Confidential finance marker FIN-A008-MARKER settled amount.", "test-fin-a008-key")
	entryB := seedLedgerEntry(t, svc, homeB, cfgB.EntityID, "Legal AcmeSettlement settlement", "Confidential legal marker LEG-ACME-SETTLED contract closure.", "test-leg-acme-key")

	// Also append one session turn to B so session search/list can be verified across peer boundary.
	{
		hB, err := store.OpenHome(homeB, true, home)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.SessionAppend(context.Background(), hB, cfgB.EntityID, bio.SessionAppendInput{
			SessionID:      "legal-sess-01",
			Role:           "user",
			Content:        "Reviewing LEG-ACME-SETTLED settlement evidence for closure.",
			IdempotencyKey: "leg-sess-turn-1",
			Channel:        "cli",
		}); err != nil {
			hB.Close()
			t.Fatal(err)
		}
		hB.Close()
	}

	// 1. Establish bilateral readonly link between A (as legal) and B (as finance) via CLI.
	code, out, errOut := runCLIInDir(t, dirA, home, config,
		"peer", "link",
		"--from", homeA, "--as", "legal",
		"--to", homeB, "--back-as", "finance",
		"--access", "readonly",
		"--why", "Owner authorized bilateral readonly interop",
	)
	if code != 0 {
		t.Fatalf("peer link failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Verify A reads B across describe, world, associate, recall, trace, laws, session, and entity="*",
	// and verify B is strictly byte-identical after all reads and blocked writes.
	hashBBefore := dirTreeHash(t, homeB)

	sessA, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Full,
		WorkspaceCWD: dirA,
		UserHome:     home,
		UserConfig:   config,
		SystemRoot:   filepath.Join(base, "no-sys"),
		EnvHome:      "",
	})
	if err != nil {
		t.Fatalf("OpenSession A: %v", err)
	}
	engA := &mcp.Engine{Session: sessA, Bio: svc, Version: "1.1.0"}

	// Check bio_context lists @here (writable=true) and legal (role_kind=peer, writable=false).
	ctxRes, err := engA.Call(context.Background(), "bio_context", nil)
	if err != nil {
		t.Fatalf("bio_context A: %v", err)
	}
	ctxMap := ctxRes.(map[string]any)
	entities := ctxMap["entities"].([]route.BoundEntity)
	var foundHere, foundLegal bool
	for _, e := range entities {
		if e.Handle == "@here" && e.EntityID == cfgA.EntityID && e.Writable {
			foundHere = true
		}
		if e.Handle == "legal" && e.EntityID == cfgB.EntityID && e.RoleKind == "peer" && !e.Writable && e.Online {
			foundLegal = true
		}
	}
	if !foundHere || !foundLegal {
		t.Fatalf("expected @here (writable) and legal (peer, readonly), got %+v", entities)
	}

	// Read operations on readonly peer "legal" must all succeed.
	for _, tc := range []struct {
		tool string
		args string
		want string
	}{
		{"bio_describe", `{"entity":"legal"}`, "team-legal"},
		{"bio_world", `{"entity":"legal"}`, "AcmeSettlement"},
		{"bio_associate", `{"entity":"legal","cues":["LEG-ACME-SETTLED","AcmeSettlement"]}`, "AcmeSettlement"},
		{"bio_recall", `{"entity":"legal","query":"LEG-ACME-SETTLED"}`, entryB},
		{"bio_trace", `{"entity":"legal","target":"` + entryB + `"}`, "AcmeSettlement"},
		{"bio_laws", `{"entity":"legal"}`, "Standing Laws"},
		{"bio_session_search", `{"entity":"legal","query":"LEG-ACME-SETTLED"}`, "legal-sess-01"},
		{"bio_recall", `{"entity":"*","query":"LEG-ACME-SETTLED"}`, entryB},
		{"bio_recall", `{"entity":"*","query":"FIN-A008-MARKER"}`, entryA},
	} {
		res, err := engA.Call(context.Background(), tc.tool, json.RawMessage(tc.args))
		if err != nil {
			t.Fatalf("MCP %s(%s) failed: %v", tc.tool, tc.args, err)
		}
		raw, _ := json.Marshal(res)
		if !strings.Contains(string(raw), tc.want) {
			t.Fatalf("MCP %s(%s) missing %q in %s", tc.tool, tc.args, tc.want, string(raw))
		}
	}

	// Write operations targeting readonly peer "legal" MUST be hard-blocked with E_PEER_READONLY.
	for _, tc := range []struct {
		tool string
		args string
	}{
		{"bio_record", `{"entity":"legal","kind":"fact","topic":"architecture","title":"illegal write","body":"nope","source_type":"told:agent","idempotency_key":"ro-block-1"}`},
		{"bio_law_update", `{"entity":"legal","action":"add","expect_head":"` + bio.EmptyLawsHead + `","op_id":"op-1","scope":"core","text":"nope","why":"test"}`},
		{"bio_session_append", `{"entity":"legal","session_id":"bad-sess","role":"user","content":"nope","idempotency_key":"ro-sess-1"}`},
		{"bio_observe", `{"entity":"legal","apply":true}`},
	} {
		_, err := engA.Call(context.Background(), tc.tool, json.RawMessage(tc.args))
		if got := bio.ErrorPayload(err).Code; got != "E_PEER_READONLY" {
			t.Fatalf("MCP write %s on readonly peer got %q (%v), want E_PEER_READONLY", tc.tool, got, err)
		}
	}

	// CLI write paths against readonly peer "legal" must also return E_PEER_READONLY.
	for _, cliArgs := range [][]string{
		{"--json", "--entity", "legal", "tell", "--topic", "architecture", "--source", "agent", "--title", "bad", "--text", "bad", "--idempotency-key", "cli-ro-1"},
		{"--json", "--entity", "legal", "harvest"},
		{"--json", "--entity", "legal", "index", "rebuild"},
		{"--json", "--entity", "legal", "doctor", "--fix"},
		{"--json", "--entity", "legal", "rebind", "--why", "nope"},
		{"--json", "--entity", "legal", "peer", "revoke", "--target", "finance"},
	} {
		code, out, errOut := runCLIInDir(t, dirA, home, config, cliArgs...)
		if code == 0 || !strings.Contains(out+errOut, "E_PEER_READONLY") {
			t.Fatalf("CLI %v on readonly peer expected E_PEER_READONLY, got code=%d out=%s err=%s", cliArgs, code, out, errOut)
		}
	}

	// Readonly peer B must remain 100% byte-identical on disk (zero cache/truth mutation).
	if after := dirTreeHash(t, homeB); after != hashBBefore {
		t.Fatalf("readonly peer B was modified on disk! before=%s after=%s", hashBBefore, after)
	}

	// 2. RED TEAM: Malicious ledger C unilaterally adds A to its own bio.json peers.
	{
		hC, err := store.OpenHome(homeC, true, home)
		if err != nil {
			t.Fatal(err)
		}
		err = hC.Update(context.Background(), func(tx *store.Tx) error {
			cCfg, err := bio.OpenConfig(hC)
			if err != nil {
				return err
			}
			cCfg.Peers = []bio.Peer{{
				Alias:          "stolen-fin",
				EntityID:       cfgA.EntityID,
				Path:           homeA,
				OutboundAccess: bio.PeerAccessReadWrite,
				InboundGrant:   bio.PeerAccessNone,
				UpdatedAt:      time.Now().UTC().Format(time.RFC3339),
			}}
			raw, err := json.MarshalIndent(map[string]any{"format": "sula-bio/peers@1", "peers": cCfg.Peers}, "", "  ")
			if err != nil {
				return err
			}
			return tx.Replace("peers.json", append(raw, '\n'), "tamper-c")
		})
		hC.Close()
		if err != nil {
			t.Fatal(err)
		}
	}

	sessC, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Full,
		WorkspaceCWD: dirC,
		UserHome:     home,
		UserConfig:   config,
		SystemRoot:   filepath.Join(base, "no-sys"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range sessC.ListEntities() {
		if e.EntityID == cfgA.EntityID || e.Handle == "stolen-fin" {
			t.Fatalf("malicious C context leaked unauthorized peer A: %+v", e)
		}
	}
	if _, _, err := sessC.BindRead("stolen-fin"); bio.ErrorPayload(err).Code != "E_PEER_UNAUTHORIZED" {
		t.Fatalf("malicious C explicit alias read got %v, want E_PEER_UNAUTHORIZED", err)
	}
	if _, _, err := sessC.BindRead("@id:" + cfgA.EntityID[:12]); bio.ErrorPayload(err).Code != "E_PEER_UNAUTHORIZED" {
		t.Fatalf("malicious C @id read got %v, want E_PEER_UNAUTHORIZED", err)
	}
	engC := &mcp.Engine{Session: sessC, Bio: svc, Version: "1.1.0"}
	cWildcard, err := engC.Call(context.Background(), "bio_recall", json.RawMessage(`{"entity":"*","query":"FIN-A008-MARKER"}`))
	if err != nil {
		t.Fatal(err)
	}
	cRaw, _ := json.Marshal(cWildcard)
	if strings.Contains(string(cRaw), "FIN-A008-MARKER") || strings.Contains(string(cRaw), entryA) {
		t.Fatalf("malicious C wildcard recall leaked A content: %s", string(cRaw))
	}
	// Doctor on C must report unauthorized peer error.
	docC := doctor.Run(context.Background(), doctor.Options{Path: homeC, UserHome: home, Service: svc})
	if docC.Healthy {
		t.Fatalf("expected doctor on malicious C to flag unauthorized peer, got healthy: %+v", docC)
	}

	// 3. Unrelated workspace D must see NEITHER A nor B.
	code, out, errOut = runCLIInDir(t, dirD, home, config, "--json", "context")
	if code != 0 {
		t.Fatalf("context D failed: code=%d err=%s", code, errOut)
	}
	if strings.Contains(out, cfgA.EntityID) || strings.Contains(out, cfgB.EntityID) || strings.Contains(out, "finance") || strings.Contains(out, "legal") {
		t.Fatalf("unrelated workspace D leaked private ledgers: %s", out)
	}
	code, out, _ = runCLIInDir(t, dirD, home, config, "--json", "--entity", "*", "recall", "--query", "FIN-A008-MARKER")
	if code == 0 && (strings.Contains(out, "FIN-A008-MARKER") || strings.Contains(out, "LEG-ACME-SETTLED")) {
		t.Fatalf("unrelated workspace D wildcard recall leaked private entries: %s", out)
	}

	// 4. External workspace .sula-bio-link mounts A as @here AND auto-mounts verified peer B ("legal").
	code, out, errOut = runCLIInDir(t, extBotA, home, config,
		"link-workspace", "--workspace", extBotA, "--home", homeA,
	)
	if code != 0 {
		t.Fatalf("link-workspace failed: code=%d out=%s err=%s", code, out, errOut)
	}
	linkPath := filepath.Join(extBotA, route.WorkspaceLinkFile)
	stLink, err := os.Lstat(linkPath)
	if err != nil || (runtime.GOOS != "windows" && stLink.Mode().Perm() != 0o600) {
		t.Fatalf("expected 0600 .sula-bio-link, got st=%v err=%v", stLink, err)
	}

	sessExt, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Full,
		WorkspaceCWD: extBotA,
		UserHome:     home,
		UserConfig:   config,
		SystemRoot:   filepath.Join(base, "no-sys"),
	})
	if err != nil {
		t.Fatalf("OpenSession extBotA: %v", err)
	}
	engExt := &mcp.Engine{Session: sessExt, Bio: svc, Version: "1.1.0"}
	extRecall, err := engExt.Call(context.Background(), "bio_recall", json.RawMessage(`{"entity":"legal","query":"LEG-ACME-SETTLED"}`))
	if err != nil {
		t.Fatalf("linked workspace peer recall failed: %v", err)
	}
	if raw, _ := json.Marshal(extRecall); !strings.Contains(string(raw), entryB) {
		t.Fatalf("linked workspace peer recall missing B entry: %s", string(raw))
	}
	if _, err := engExt.Call(context.Background(), "bio_record", json.RawMessage(`{"entity":"legal","kind":"fact","topic":"architecture","title":"x","body":"y","source_type":"told:agent","idempotency_key":"ext-ro-1"}`)); bio.ErrorPayload(err).Code != "E_PEER_READONLY" {
		t.Fatalf("linked workspace peer write expected E_PEER_READONLY, got %v", err)
	}
	docExt := doctor.Run(context.Background(), doctor.Options{Path: homeA, WorkspaceDir: extBotA, UserHome: home, Service: svc})
	if !docExt.Healthy {
		t.Fatalf("expected doctor healthy in linked workspace, got %+v", docExt)
	}

	// Tampering test A: on POSIX, chmod 0644 on .sula-bio-link MUST reject loading and fail doctor.
	// On Windows NTFS (non-POSIX DACL), os.Chmod(0644) is equivalent to 0600, so test malformed JSON rejection instead
	// while keeping Tampering test B (symlink/reparse rejection) active on all platforms.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(linkPath, 0o644); err != nil {
			t.Fatal(err)
		}
		sessBadPerm, err := route.OpenSession(route.SessionOptions{
			Profile:      route.Full,
			WorkspaceCWD: extBotA,
			UserHome:     home,
			UserConfig:   config,
			SystemRoot:   filepath.Join(base, "no-sys"),
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(sessBadPerm.ListEntities()) != 0 {
			t.Fatalf("0644 .sula-bio-link must be refused, got entities: %+v", sessBadPerm.ListEntities())
		}
		if sessBadPerm.WorkspaceLinkError() == nil {
			t.Fatal("expected WorkspaceLinkError for 0644 .sula-bio-link")
		}
		code, out, _ = runCLIInDir(t, extBotA, home, config, "--json", "doctor")
		if code != 5 || !strings.Contains(out, "workspace_link") {
			t.Fatalf("doctor expected exit 5 on 0644 .sula-bio-link, got code=%d out=%s", code, out)
		}
	} else {
		origRaw, rErr := os.ReadFile(linkPath)
		if rErr != nil {
			t.Fatal(rErr)
		}
		if err := os.WriteFile(linkPath, []byte(`{"format":"bad"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		sessBad, err := route.OpenSession(route.SessionOptions{
			Profile:      route.Full,
			WorkspaceCWD: extBotA,
			UserHome:     home,
			UserConfig:   config,
			SystemRoot:   filepath.Join(base, "no-sys"),
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(sessBad.ListEntities()) != 0 || sessBad.WorkspaceLinkError() == nil {
			t.Fatalf("tampered .sula-bio-link on Windows must be refused: entities=%+v err=%v", sessBad.ListEntities(), sessBad.WorkspaceLinkError())
		}
		if err := os.WriteFile(linkPath, origRaw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Tampering test B: symlink .sula-bio-link MUST be rejected and fail doctor.
	targetLinkCopy := filepath.Join(base, "real-link.json")
	rawLink, _ := os.ReadFile(linkPath)
	if err := os.WriteFile(targetLinkCopy, rawLink, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(linkPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetLinkCopy, linkPath); err != nil {
		t.Fatal(err)
	}
	sessSymlink, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Full,
		WorkspaceCWD: extBotA,
		UserHome:     home,
		UserConfig:   config,
		SystemRoot:   filepath.Join(base, "no-sys"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sessSymlink.ListEntities()) != 0 || sessSymlink.WorkspaceLinkError() == nil {
		t.Fatalf("symlink .sula-bio-link must be refused: entities=%+v err=%v", sessSymlink.ListEntities(), sessSymlink.WorkspaceLinkError())
	}
	code, out, _ = runCLIInDir(t, extBotA, home, config, "--json", "doctor")
	if code != 5 || !strings.Contains(out, "workspace_link") {
		t.Fatalf("doctor expected exit 5 on symlink .sula-bio-link, got code=%d out=%s", code, out)
	}
	_ = os.Remove(linkPath)

	// 5. Unilateral peer revoke by B immediately blocks A (both fresh session AND live open MCP session!).
	code, out, errOut = runCLIInDir(t, dirB, home, config,
		"--entity", "@here", "peer", "revoke", "--target", "finance",
	)
	if code != 0 {
		t.Fatalf("B peer revoke failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Already-open session engA MUST immediately fail with E_PEER_UNAUTHORIZED on next read!
	if _, err := engA.Call(context.Background(), "bio_recall", json.RawMessage(`{"entity":"legal","query":"LEG-ACME-SETTLED"}`)); bio.ErrorPayload(err).Code != "E_PEER_UNAUTHORIZED" {
		t.Fatalf("live MCP session after B revoke expected E_PEER_UNAUTHORIZED, got %v", err)
	}
	// And live wildcard recall on engA must leak ZERO entries from B!
	liveWild, err := engA.Call(context.Background(), "bio_recall", json.RawMessage(`{"entity":"*","query":"LEG-ACME-SETTLED"}`))
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(liveWild); strings.Contains(string(raw), "LEG-ACME-SETTLED") || strings.Contains(string(raw), entryB) {
		t.Fatalf("live wildcard recall leaked revoked peer B: %s", string(raw))
	}

	// Fresh session on A also hides B and returns E_PEER_UNAUTHORIZED on explicit access.
	code, out, errOut = runCLIInDir(t, dirA, home, config, "--json", "--entity", "legal", "describe")
	if code == 0 || !strings.Contains(out+errOut, "E_PEER_UNAUTHORIZED") {
		t.Fatalf("fresh CLI read after B revoke expected E_PEER_UNAUTHORIZED, got code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, _ = runCLIInDir(t, dirA, home, config, "--json", "peer", "list")
	if code != 0 || !strings.Contains(out, `"unauthorized"`) {
		t.Fatalf("A peer list expected unauthorized status, got code=%d out=%s", code, out)
	}
}

func TestV11PeerUnilateralAndReadWriteNegotiation(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	config := filepath.Join(home, "Library", "Application Support")
	if err := os.MkdirAll(config, 0o700); err != nil {
		t.Fatal(err)
	}
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	dirA := filepath.Join(base, "a")
	dirB := filepath.Join(base, "b")
	homeA := filepath.Join(dirA, ".sula-bio")
	homeB := filepath.Join(dirB, ".sula-bio")
	cfgA := initTestLedger(t, svc, homeA, "entity-a", true)
	cfgB := initTestLedger(t, svc, homeB, "entity-b", true)
	seedLedgerEntry(t, svc, homeB, cfgB.EntityID, "B-only fact", "MARKER-B-ONLY", "test-peer-b-only-1")

	// Unilateral link: A -> B (no --back-as), access=readwrite.
	code, out, errOut := runCLIInDir(t, dirA, home, config,
		"peer", "link", "--from", homeA, "--as", "target-b", "--to", homeB, "--access", "readwrite",
	)
	if code != 0 {
		t.Fatalf("unilateral link failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// B's peer list shows A as grant-only, and B cannot access A.
	code, out, _ = runCLIInDir(t, dirB, home, config, "--json", "peer", "list")
	if code != 0 || !strings.Contains(out, `"grant-only"`) {
		t.Fatalf("B peer list expected grant-only, got code=%d out=%s", code, out)
	}
	sessB, err := route.OpenSession(route.SessionOptions{Profile: route.Full, WorkspaceCWD: dirB, UserHome: home, UserConfig: config, SystemRoot: filepath.Join(base, "no-sys")})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sessB.BindRead("@id:" + cfgA.EntityID); bio.ErrorPayload(err).Code != "E_ENTITY_NOT_FOUND" {
		t.Fatalf("B should not see A in unilateral link, got %v", err)
	}

	// A can read AND write B under readwrite grant.
	code, out, errOut = runCLIInDir(t, dirA, home, config,
		"--entity", "target-b", "tell", "--topic", "architecture", "--source", "agent",
		"--title", "Written by peer A", "--text", "peer-rw-ok", "--idempotency-key", "test-peer-rw-ok-1",
	)
	if code != 0 {
		t.Fatalf("readwrite peer write failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Downgrade B's inbound_grant to readonly -> effective_access = min(readwrite, readonly) = readonly.
	hB, err := store.OpenHome(homeB, true, home)
	if err != nil {
		t.Fatal(err)
	}
	err = hB.Update(context.Background(), func(tx *store.Tx) error {
		c, err := bio.OpenConfig(hB)
		if err != nil {
			return err
		}
		c.Peers[0].InboundGrant = bio.PeerAccessReadOnly
		raw, _ := json.MarshalIndent(map[string]any{"format": "sula-bio/peers@1", "peers": c.Peers}, "", "  ")
		return tx.Replace("peers.json", append(raw, '\n'), "downgrade")
	})
	hB.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Now A can still read B, but writing B fails with E_PEER_READONLY!
	code, out, errOut = runCLIInDir(t, dirA, home, config, "--json", "--entity", "target-b", "recall", "--query", "peer-rw-ok")
	if code != 0 || !strings.Contains(out, "peer-rw-ok") {
		t.Fatalf("downgraded peer read failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = runCLIInDir(t, dirA, home, config,
		"--json", "--entity", "target-b", "tell", "--topic", "architecture", "--source", "agent",
		"--title", "Blocked write", "--text", "nope", "--idempotency-key", "test-peer-rw-blk-2",
	)
	if code == 0 || !strings.Contains(out+errOut, "E_PEER_READONLY") {
		t.Fatalf("downgraded peer write expected E_PEER_READONLY, got code=%d out=%s err=%s", code, out, errOut)
	}

	// Verify link-workspace --unlink cleans up .sula-bio-link.
	ext := filepath.Join(base, "ext-ws")
	os.MkdirAll(ext, 0o700)
	code, _, errOut = runCLIInDir(t, ext, home, config, "link-workspace", "--workspace", ext, "--home", homeA)
	if code != 0 {
		t.Fatalf("link-workspace failed: %s", errOut)
	}
	code, out, errOut = runCLIInDir(t, ext, home, config, "link-workspace", "--workspace", ext, "--unlink")
	if code != 0 || !strings.Contains(out, "unlinked") {
		t.Fatalf("unlink failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if _, err := os.Lstat(filepath.Join(ext, route.WorkspaceLinkFile)); !os.IsNotExist(err) {
		t.Fatalf("expected .sula-bio-link removed, err=%v", err)
	}
}
