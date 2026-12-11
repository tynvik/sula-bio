package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/guard"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

func dirToFileURI(dir string) string {
	slash := filepath.ToSlash(dir)
	parts := strings.Split(slash, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return "file://" + strings.Join(parts, "/")
}

func initProjectLedger(t *testing.T, svc *bio.Service, ledgerDir, name string, local bool) bio.ConfigV3 {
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

func linkBidirectionalPeer(t *testing.T, svc *bio.Service, callerDir, targetDir, alias, access, userHome string) {
	t.Helper()
	if _, err := svc.LinkPeers(context.Background(), bio.PeerLinkOptions{
		FromPath: callerDir,
		AsAlias:  alias,
		ToPath:   targetDir,
		Access:   access,
		UserHome: userHome,
	}); err != nil {
		t.Fatalf("LinkPeers: %v", err)
	}
}

// pipeClient drives an Engine.Serve goroutine over real io.Pipes, supporting
// bidirectional server->client roots/list requests and notifications.
type pipeClient struct {
	t         *testing.T
	inW       *io.PipeWriter
	outR      *bufio.Reader
	serveDone chan error

	mu             sync.Mutex
	rootsHandler   func(id any) ([]mcpRoot, bool) // bool=false simulates black-hole (never reply)
	rootsCallCount int
	responses      map[string]map[string]any
	respCond       *sync.Cond
	closed         bool
}

func startPipeClient(t *testing.T, eng *Engine, handler func(id any) ([]mcpRoot, bool)) *pipeClient {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	pc := &pipeClient{
		t:            t,
		inW:          inW,
		outR:         bufio.NewReader(outR),
		serveDone:    make(chan error, 1),
		rootsHandler: handler,
		responses:    map[string]map[string]any{},
	}
	pc.respCond = sync.NewCond(&pc.mu)

	go func() {
		err := eng.Serve(context.Background(), inR, outW)
		_ = outW.Close()
		pc.serveDone <- err
	}()

	go func() {
		defer func() {
			pc.mu.Lock()
			pc.closed = true
			pc.respCond.Broadcast()
			pc.mu.Unlock()
		}()
		for {
			line, err := pc.outR.ReadBytes('\n')
			if err != nil {
				return
			}
			var msg map[string]any
			if err := json.Unmarshal(line, &msg); err != nil {
				continue
			}
			if method, _ := msg["method"].(string); method == "roots/list" {
				pc.mu.Lock()
				pc.rootsCallCount++
				h := pc.rootsHandler
				pc.mu.Unlock()
				if h != nil {
					roots, reply := h(msg["id"])
					if reply {
						resp, _ := json.Marshal(map[string]any{
							"jsonrpc": "2.0",
							"id":      msg["id"],
							"result":  map[string]any{"roots": roots},
						})
						_, _ = pc.inW.Write(append(resp, '\n'))
					}
				}
				continue
			}
			idBytes, _ := json.Marshal(msg["id"])
			pc.mu.Lock()
			pc.responses[string(idBytes)] = msg
			pc.respCond.Broadcast()
			pc.mu.Unlock()
		}
	}()

	return pc
}

func (pc *pipeClient) setRootsHandler(h func(id any) ([]mcpRoot, bool)) {
	pc.mu.Lock()
	pc.rootsHandler = h
	pc.mu.Unlock()
}

func (pc *pipeClient) rootsCalls() int {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.rootsCallCount
}

func (pc *pipeClient) send(msg map[string]any) {
	pc.t.Helper()
	raw, err := json.Marshal(msg)
	if err != nil {
		pc.t.Fatal(err)
	}
	if _, err := pc.inW.Write(append(raw, '\n')); err != nil {
		pc.t.Fatalf("write message: %v", err)
	}
}

func (pc *pipeClient) waitResp(id any, timeout time.Duration) map[string]any {
	pc.t.Helper()
	idBytes, _ := json.Marshal(id)
	key := string(idBytes)

	done := make(chan map[string]any, 1)
	go func() {
		pc.mu.Lock()
		defer pc.mu.Unlock()
		for {
			if m, ok := pc.responses[key]; ok {
				delete(pc.responses, key)
				done <- m
				return
			}
			if pc.closed {
				done <- nil
				return
			}
			pc.respCond.Wait()
		}
	}()

	select {
	case m := <-done:
		if m == nil {
			pc.t.Fatalf("stream closed while waiting for response id=%v", id)
		}
		return m
	case <-time.After(timeout):
		pc.t.Fatalf("timed out after %v waiting for response id=%v", timeout, id)
		return nil
	}
}

func (pc *pipeClient) callTool(id int, name string, args map[string]any) map[string]any {
	pc.t.Helper()
	pc.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "tools/call",
		"params":  map[string]any{"name": name, "arguments": args},
	})
	return pc.waitResp(id, 5*time.Second)
}

func (pc *pipeClient) close() {
	pc.t.Helper()
	_ = pc.inW.Close()
	select {
	case err := <-pc.serveDone:
		if err != nil {
			pc.t.Fatalf("Serve returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		pc.t.Fatal("Serve did not exit after stdin close")
	}
}

func TestParseFileURIAndMultiRootSelection(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	os.MkdirAll(home, 0o700)

	plainDir := filepath.Join(base, "plain-no-ledger")
	cjkDir := filepath.Join(base, "My Projects", "示例 空间")
	ledgerDir := filepath.Join(base, "with-ledger")
	linkWS := filepath.Join(base, "with-link")
	linkedHome := filepath.Join(base, "private-ledger")
	filePath := filepath.Join(base, "regular.txt")

	for _, d := range []string{plainDir, cjkDir, ledgerDir, linkWS} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filePath, []byte("x"), 0o600)

	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	initProjectLedger(t, svc, filepath.Join(ledgerDir, ".sula-bio"), "ledger-proj", true)
	initProjectLedger(t, svc, linkedHome, "linked-proj", false)
	if _, _, err := route.WriteWorkspaceLink(linkWS, linkedHome, home); err != nil {
		t.Fatal(err)
	}

	// parseFileURI checks
	if got, ok := parseFileURI(dirToFileURI(cjkDir)); !ok || got != cjkDir {
		t.Fatalf("percent-encoded CJK/space URI failed: got=%q ok=%v want=%q", got, ok, cjkDir)
	}
	if got, ok := parseFileURI("file://localhost" + filepath.ToSlash(plainDir)); !ok || got != plainDir {
		t.Fatalf("file://localhost URI failed: got=%q ok=%v want=%q", got, ok, plainDir)
	}
	if got, ok := parseFileURI("file://" + filepath.ToSlash(cjkDir)); !ok || got != cjkDir {
		t.Fatalf("raw UTF-8 file URI failed: got=%q ok=%v want=%q", got, ok, cjkDir)
	}
	for _, bad := range []string{
		"",
		"https://example.com/repo",
		"file://remote-host" + filepath.ToSlash(plainDir),
		"file:///nonexistent/path/for/sula-bio-test",
		dirToFileURI(filePath),
		"file:///bad/%ZZ/path",
	} {
		if got, ok := parseFileURI(bad); ok {
			t.Errorf("parseFileURI(%q) unexpectedly accepted -> %q", bad, got)
		}
	}

	// Standard 1.0 §9.2 (Anomaly A fix): >= 2 distinct ledgers MUST NOT silently pick roots[0]!
	gotAmbig := selectWorkspaceFromRoots([]mcpRoot{
		{URI: "https://ignored.example/x"},
		{URI: dirToFileURI(plainDir)},
		{URI: dirToFileURI(ledgerDir)},
		{URI: dirToFileURI(linkWS)},
	}, home)
	if gotAmbig != "" {
		t.Fatalf("expected empty workspace (ambiguous) when >=2 distinct ledgers exist, got %q", gotAmbig)
	}

	// Single ledger root is preferred over plain dirs without ledgers.
	got := selectWorkspaceFromRoots([]mcpRoot{
		{URI: "https://ignored.example/x"},
		{URI: dirToFileURI(plainDir)},
		{URI: dirToFileURI(ledgerDir)},
	}, home)
	if got != ledgerDir {
		t.Fatalf("expected ledgerDir %q preferred over plainDir, got %q", ledgerDir, got)
	}

	gotLink := selectWorkspaceFromRoots([]mcpRoot{
		{URI: dirToFileURI(plainDir)},
		{URI: dirToFileURI(linkWS)},
	}, home)
	if gotLink != linkWS {
		t.Fatalf("expected linkWS %q preferred over plainDir, got %q", linkWS, gotLink)
	}

	gotFallback := selectWorkspaceFromRoots([]mcpRoot{
		{URI: "file:///does/not/exist"},
		{URI: dirToFileURI(plainDir)},
		{URI: dirToFileURI(cjkDir)},
	}, home)
	if gotFallback != plainDir {
		t.Fatalf("expected first valid dir %q when no root has ledger, got %q", plainDir, gotFallback)
	}
}

func TestMCPRootsListLinkPeerAndPercentEncodedCJK(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	config := filepath.Join(home, "cfg")
	unrelatedCWD := filepath.Join(base, "unrelated-plugin-dir")
	wsLinkDir := filepath.Join(base, "工作 区", "示例 workspace")
	privateLedger := filepath.Join(base, "ledgers", "main-private")
	peerLedger := filepath.Join(base, "ledgers", "shared-peer")

	for _, d := range []string{config, unrelatedCWD, wsLinkDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	initProjectLedger(t, svc, filepath.Join(home, ".sula-bio"), "test-host", false)
	mainCfg := initProjectLedger(t, svc, privateLedger, "main-linked", false)
	peerCfg := initProjectLedger(t, svc, peerLedger, "shared-kb", false)

	// Record distinctive fact in peer ledger.
	ph, _ := store.OpenHome(peerLedger, true, home)
	if _, err := svc.Record(context.Background(), ph, peerCfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "architecture", Title: "Peer shared invariant", Body: "Visible via target-verified readonly peer.",
		SourceType: "told:human", IdempotencyKey: "peer-fact-0001", Channel: "cli",
	}); err != nil {
		t.Fatal(err)
	}
	ph.Close()

	linkBidirectionalPeer(t, svc, privateLedger, peerLedger, "kb", bio.PeerAccessReadOnly, home)
	if _, _, err := route.WriteWorkspaceLink(wsLinkDir, privateLedger, home); err != nil {
		t.Fatal(err)
	}

	// Start MCP server with CWD in unrelated empty directory (no @here!).
	sess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Full,
		WorkspaceCWD: unrelatedCWD,
		UserHome:     home,
		UserConfig:   config,
		SystemRoot:   filepath.Join(base, "nosys"),
		EnvHome:      filepath.Join(base, "nothing"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc, Guard: &guard.Engine{Bio: svc}, Version: "1.1.1-test", NoRefresh: true}

	pc := startPipeClient(t, eng, func(id any) ([]mcpRoot, bool) {
		return []mcpRoot{{URI: dirToFileURI(wsLinkDir), Name: "示例 workspace"}}, true
	})
	defer pc.close()

	pc.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{"roots": map[string]any{"listChanged": true}},
		},
	})
	_ = pc.waitResp(1, 5*time.Second)
	pc.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})

	ctxResp := pc.callTool(2, "bio_context", map[string]any{})
	ctxText, isErr := text(t, ctxResp)
	if isErr || !strings.Contains(ctxText, `"@here"`) || !strings.Contains(ctxText, mainCfg.EntityID) || !strings.Contains(ctxText, `"kb"`) {
		t.Fatalf("bio_context did not bind linked @here and peer via percent-encoded roots/list: %s err=%v", ctxText, isErr)
	}

	hereResp := pc.callTool(3, "bio_describe", map[string]any{"entity": "@here"})
	hereText, isErr := text(t, hereResp)
	if isErr || !strings.Contains(hereText, "main-linked") {
		t.Fatalf("bio_describe(@here) failed: %s err=%v", hereText, isErr)
	}

	peerResp := pc.callTool(4, "bio_describe", map[string]any{"entity": "kb"})
	peerText, isErr := text(t, peerResp)
	if isErr || !strings.Contains(peerText, "Peer shared invariant") {
		t.Fatalf("bio_describe(kb) peer read failed: %s err=%v", peerText, isErr)
	}

	// Readonly peer must reject writes.
	peerWriteResp := pc.callTool(5, "bio_record", map[string]any{
		"entity": "kb", "source_type": "told:human", "title": "nope", "body": "blocked", "idempotency_key": "peer-ro-deny-1",
	})
	if c := code(t, peerWriteResp); c != "E_PEER_READONLY" {
		t.Fatalf("expected E_PEER_READONLY on readonly peer write, got %q (%v)", c, peerWriteResp)
	}
}

func TestMCPRootsListChangedDynamicSwitchAndPeerIsolation(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	config := filepath.Join(home, "cfg")
	unrelatedCWD := filepath.Join(base, "unrelated")
	wsA := filepath.Join(base, "ws-alpha")
	wsB := filepath.Join(base, "ws-beta")
	peerADir := filepath.Join(base, "peers", "peer-alpha")
	peerBDir := filepath.Join(base, "peers", "peer-beta")

	for _, d := range []string{config, unrelatedCWD, wsA, wsB} {
		os.MkdirAll(d, 0o700)
	}
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	initProjectLedger(t, svc, filepath.Join(home, ".sula-bio"), "host", false)
	initProjectLedger(t, svc, filepath.Join(wsA, ".sula-bio"), "alpha-proj", true)
	initProjectLedger(t, svc, filepath.Join(wsB, ".sula-bio"), "beta-proj", true)
	initProjectLedger(t, svc, peerADir, "peer-alpha-kb", false)
	initProjectLedger(t, svc, peerBDir, "peer-beta-kb", false)

	linkBidirectionalPeer(t, svc, filepath.Join(wsA, ".sula-bio"), peerADir, "peer-a", bio.PeerAccessReadOnly, home)
	linkBidirectionalPeer(t, svc, filepath.Join(wsB, ".sula-bio"), peerBDir, "peer-b", bio.PeerAccessReadOnly, home)

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: unrelatedCWD, UserHome: home, UserConfig: config,
		SystemRoot: filepath.Join(base, "nosys"), EnvHome: filepath.Join(base, "nothing"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc, Guard: &guard.Engine{Bio: svc}, Version: "1.1.1-test", NoRefresh: true}

	pc := startPipeClient(t, eng, func(id any) ([]mcpRoot, bool) {
		return []mcpRoot{{URI: dirToFileURI(wsA)}}, true
	})
	defer pc.close()

	pc.send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"capabilities": map[string]any{"roots": map[string]any{"listChanged": true}}},
	})
	_ = pc.waitResp(1, 5*time.Second)
	pc.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})

	// Phase 1: Workspace A active -> sees alpha-proj & peer-a, NOT peer-b.
	dA, isErr := text(t, pc.callTool(2, "bio_describe", map[string]any{"entity": "@here"}))
	if isErr || !strings.Contains(dA, "alpha-proj") {
		t.Fatalf("phase 1 @here: %s err=%v", dA, isErr)
	}
	if pA, isErr := text(t, pc.callTool(3, "bio_describe", map[string]any{"entity": "peer-a"})); isErr || !strings.Contains(pA, "peer-alpha-kb") {
		t.Fatalf("phase 1 peer-a: %s err=%v", pA, isErr)
	}
	if c := code(t, pc.callTool(4, "bio_describe", map[string]any{"entity": "peer-b"})); c != "E_ENTITY_NOT_FOUND" {
		t.Fatalf("phase 1 leaked peer-b: %s", c)
	}

	// Phase 2: Switch roots to Workspace B via notifications/roots/list_changed.
	pc.setRootsHandler(func(id any) ([]mcpRoot, bool) {
		return []mcpRoot{{URI: dirToFileURI(wsB)}}, true
	})
	pc.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/roots/list_changed"})

	dB, isErr := text(t, pc.callTool(5, "bio_describe", map[string]any{"entity": "@here"}))
	if isErr || !strings.Contains(dB, "beta-proj") {
		t.Fatalf("phase 2 @here did not switch to beta-proj: %s err=%v", dB, isErr)
	}
	if pB, isErr := text(t, pc.callTool(6, "bio_describe", map[string]any{"entity": "peer-b"})); isErr || !strings.Contains(pB, "peer-beta-kb") {
		t.Fatalf("phase 2 peer-b unavailable: %s err=%v", pB, isErr)
	}
	// Old workspace's private peer MUST be immediately invisible.
	if c := code(t, pc.callTool(7, "bio_describe", map[string]any{"entity": "peer-a"})); c != "E_ENTITY_NOT_FOUND" {
		t.Fatalf("phase 2 leaked stale peer-a after roots switch: %s", c)
	}
}

func TestMCPRootsListTimeoutFallbackNoDeadlock(t *testing.T) {
	e := setup(t)
	eng := e.engine(t, route.Full)
	eng.RootsTimeout = 200 * time.Millisecond

	// Client advertises roots but deliberately NEVER answers roots/list (black-hole).
	pc := startPipeClient(t, eng, func(id any) ([]mcpRoot, bool) {
		return nil, false
	})
	defer pc.close()

	pc.send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"capabilities": map[string]any{"roots": map[string]any{}}},
	})
	_ = pc.waitResp(1, 2*time.Second)

	// Send tools/call directly without notifications/initialized AND without answering roots/list.
	start := time.Now()
	resp := pc.callTool(2, "bio_describe", map[string]any{"entity": "@here"})
	elapsed := time.Since(start)
	desc, isErr := text(t, resp)
	if isErr || !strings.Contains(desc, "proj") {
		t.Fatalf("fallback describe failed: %s err=%v", desc, isErr)
	}
	if elapsed < 150*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("expected bounded fallback around 200ms, got %v", elapsed)
	}
	if pc.rootsCalls() != 1 {
		t.Fatalf("expected exactly 1 roots/list request, got %d", pc.rootsCalls())
	}

	// Second call must NOT wait again.
	start2 := time.Now()
	resp2 := pc.callTool(3, "bio_context", map[string]any{})
	if _, isErr := text(t, resp2); isErr {
		t.Fatalf("second call failed: %v", resp2)
	}
	if time.Since(start2) > 500*time.Millisecond {
		t.Fatalf("subsequent call unexpectedly waited on timed-out roots: %v", time.Since(start2))
	}
}

func TestMCPRootsListSkippedWhenUnsupportedOrWorkspaceLocked(t *testing.T) {
	t.Run("no_roots_capability", func(t *testing.T) {
		e := setup(t)
		eng := e.engine(t, route.Full)
		pc := startPipeClient(t, eng, func(id any) ([]mcpRoot, bool) {
			return nil, true
		})
		defer pc.close()

		pc.send(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "initialize",
			"params": map[string]any{"capabilities": map[string]any{}},
		})
		_ = pc.waitResp(1, 2*time.Second)
		pc.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})

		desc, isErr := text(t, pc.callTool(2, "bio_describe", map[string]any{"entity": "@here"}))
		if isErr || !strings.Contains(desc, "proj") {
			t.Fatalf("describe failed: %s err=%v", desc, isErr)
		}
		if pc.rootsCalls() != 0 {
			t.Fatalf("server sent %d roots/list requests despite missing client capability", pc.rootsCalls())
		}
	})

	t.Run("explicit_workspace_locked", func(t *testing.T) {
		e := setup(t)
		otherProj := filepath.Join(e.base, "other-proj")
		initProjectLedger(t, e.svc, filepath.Join(otherProj, ".sula-bio"), "other-proj", true)

		eng := e.engine(t, route.Full)
		eng.WorkspaceLocked = true

		pc := startPipeClient(t, eng, func(id any) ([]mcpRoot, bool) {
			return []mcpRoot{{URI: dirToFileURI(otherProj)}}, true
		})
		defer pc.close()

		pc.send(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "initialize",
			"params": map[string]any{"capabilities": map[string]any{"roots": map[string]any{"listChanged": true}}},
		})
		_ = pc.waitResp(1, 2*time.Second)
		pc.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
		pc.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/roots/list_changed"})

		desc, isErr := text(t, pc.callTool(2, "bio_describe", map[string]any{"entity": "@here"}))
		if isErr || !strings.Contains(desc, "proj") || strings.Contains(desc, "other-proj") {
			t.Fatalf("locked workspace was overridden by roots: %s err=%v", desc, isErr)
		}
		if pc.rootsCalls() != 0 {
			t.Fatalf("server sent %d roots/list requests despite WorkspaceLocked=true", pc.rootsCalls())
		}
	})
}
