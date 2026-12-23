package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/capture"
	"github.com/tynvik/sula-bio/internal/guard"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestV116BindVerifiedAliasHijackLiveAuthVisibilityAndExtraRoots(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(home, "cfg")
	os.MkdirAll(cfgDir, 0o700)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}

	hubDir := filepath.Join(base, "hub")
	hubCfg := initSyntheticProject(t, svc, hubDir, "hub", "", false)
	hubLedger := filepath.Join(hubDir, ".sula-bio")

	regYDir := filepath.Join(base, "reg-y")
	regYCfg := initSyntheticProject(t, svc, regYDir, "unlinked-y", "", false)
	regYLedger := filepath.Join(regYDir, ".sula-bio")
	{
		hY, err := store.OpenHome(regYLedger, true, home)
		if err != nil {
			t.Fatal(err)
		}
		_, err = svc.Record(ctx, hY, regYCfg.EntityID, bio.RecordInput{
			Kind: "fact", Topic: "ops", SubjectKey: "state.canary",
			Title: "UNLINKED_Y_SHOULD_NEVER_APPEAR", Body: "unlinked body",
			SourceType: "told:human", IdempotencyKey: "v116-y-001",
		})
		hY.Close()
		if err != nil {
			t.Fatal(err)
		}
	}

	// Register alias "foo" -> unlinked ledger Y BEFORE opening MCP session.
	regFile := filepath.Join(cfgDir, "sula-bio", "registry.json")
	os.MkdirAll(filepath.Dir(regFile), 0o700)
	regBytes, _ := json.Marshal(map[string]route.Registration{
		"foo":     {Path: regYLedger, EntityID: regYCfg.EntityID},
		"offline": {Path: filepath.Join(base, "does-not-exist", ".sula-bio"), EntityID: "e2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	})
	os.WriteFile(regFile, regBytes, 0o600)

	// Extra visible root (for P1-06 check: downgraded to peer in world, recall, and session_search).
	extDir := filepath.Join(base, "ext-root")
	extCfg := initSyntheticProject(t, svc, extDir, "ext-root", "", false)
	extLedger := filepath.Join(extDir, ".sula-bio")
	{
		hExt, err := store.OpenHome(extLedger, true, home)
		if err != nil {
			t.Fatal(err)
		}
		_, err = svc.Record(ctx, hExt, extCfg.EntityID, bio.RecordInput{
			Kind: "fact", Topic: "ops", SubjectKey: "state.ext",
			Title: "EXT_ROOT_HUMAN_CLAIM", Body: "foreign root claim",
			SourceType: "told:human", IdempotencyKey: "v116-ext-001",
		})
		if err != nil {
			hExt.Close()
			t.Fatal(err)
		}
		_, err = svc.SessionAppend(ctx, hExt, extCfg.EntityID, bio.SessionAppendInput{
			SessionID: "sess-ext", Role: "user", Content: "EXT_ROOT_SESSION_CANARY",
			IdempotencyKey: "v116-ext-s01", Timestamp: "2026-12-20T10:00:00Z",
		})
		hExt.Close()
		if err != nil {
			t.Fatal(err)
		}
	}

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: hubDir, ExtraRoots: []string{extDir},
		UserHome: home, UserConfig: cfgDir,
		SystemRoot: filepath.Join(base, "no-sys"), EnvHome: filepath.Join(base, "no-env"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc, Guard: &guard.Engine{Bio: svc}, Version: "1.1.6"}

	// P1-01: Link peer X under alias "foo" AFTER session opened (alias collides with registry "foo" -> Y).
	peerXDir := filepath.Join(base, "peer-x")
	peerXCfg := initSyntheticProject(t, svc, peerXDir, "peer-x", "", false)
	peerXLedger := filepath.Join(peerXDir, ".sula-bio")
	{
		hX, err := store.OpenHome(peerXLedger, true, home)
		if err != nil {
			t.Fatal(err)
		}
		_, err = svc.Record(ctx, hX, peerXCfg.EntityID, bio.RecordInput{
			Kind: "fact", Topic: "ops", SubjectKey: "state.canary",
			Title: "VERIFIED_PEER_X_CANARY", Body: "verified peer body",
			SourceType: "told:human", IdempotencyKey: "v116-x-001",
		})
		hX.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	linkBilateralReadonlyPeer(t, svc, home, hubLedger, peerXLedger, "foo")

	wPeersRaw, err := eng.Call(ctx, "bio_world", json.RawMessage(`{"entity":"@peers","format":"json"}`))
	if err != nil {
		t.Fatalf("@peers world: %v", err)
	}
	wPeers := wPeersRaw.(bio.WorldMultiSnapshot)
	rawPeersJSON, _ := json.Marshal(wPeers)
	if !strings.Contains(string(rawPeersJSON), "VERIFIED_PEER_X_CANARY") {
		t.Fatalf("P1-01: @peers missed verified peer X: %s", string(rawPeersJSON))
	}
	if strings.Contains(string(rawPeersJSON), "UNLINKED_Y_SHOULD_NEVER_APPEAR") {
		t.Fatalf("P1-01: @peers alias hijack folded unlinked registry ledger Y!")
	}

	// P1-06: External --root told:human MUST be wrapped as peer in recallAll AND sessionSearchAll!
	recAllRaw, err := eng.Call(ctx, "bio_recall", json.RawMessage(`{"entity":"*","query":"EXT_ROOT_HUMAN_CLAIM"}`))
	if err != nil {
		t.Fatalf("recallAll *: %v", err)
	}
	recAll := recAllRaw.(bio.RecallPage)
	if len(recAll.Entries) == 0 || !strings.Contains(recAll.Entries[0].Title, "provenance=peer:") {
		t.Fatalf("P1-06: external --root told:human was not Spotlighted as peer in recallAll: %+v", recAll.Entries)
	}
	// Offline registry entry must surface in recallAll Errors + Incomplete (P2-02/P2-03).
	if !recAll.Incomplete || len(recAll.Errors) == 0 {
		t.Fatalf("P2-02/P2-03: expected incomplete=true for offline registry entry in recallAll, got %+v", recAll)
	}

	// P1-02: Out-of-band hide on extDir MUST immediately take effect in the SAME live session!
	{
		hExt, err := store.OpenHome(extLedger, true, home)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := bio.SetVisibility(hExt, true, now); err != nil {
			hExt.Close()
			t.Fatal(err)
		}
		hExt.Close()
	}
	wAfterHideRaw, err := eng.Call(ctx, "bio_world", json.RawMessage(`{"entity":"*","format":"json"}`))
	if err != nil {
		t.Fatalf("* world after hide: %v", err)
	}
	rawAfterHide, _ := json.Marshal(wAfterHideRaw)
	if strings.Contains(string(rawAfterHide), "EXT_ROOT_HUMAN_CLAIM") {
		t.Fatalf("P1-02: newly hidden ledger remained visible in live session * world!")
	}

	// P1-02: Out-of-band caller-side `peer revoke --direction outbound` MUST immediately block live session!
	sess2, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: hubDir, UserHome: home, UserConfig: cfgDir,
		SystemRoot: filepath.Join(base, "no-sys"), EnvHome: filepath.Join(base, "no-env"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng2 := &Engine{Session: sess2, Bio: svc, Guard: &guard.Engine{Bio: svc}, Version: "1.1.6"}
	{
		hHub, err := store.OpenHome(hubLedger, true, home)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.RevokePeer(ctx, hHub, hubCfg.EntityID, peerXCfg.EntityID, "outbound"); err != nil {
			hHub.Close()
			t.Fatalf("RevokePeer outbound: %v", err)
		}
		hHub.Close()
	}
	if _, err := eng2.Call(ctx, "bio_world", json.RawMessage(`{"entity":"@id:`+peerXCfg.EntityID+`"}`)); bio.ErrorPayload(err).Code != bio.ErrPeerUnauthorized {
		t.Fatalf("P1-02: expected E_PEER_UNAUTHORIZED after live outbound revoke, got %v", err)
	}

	// P2-10: Corrupt visibility.json MUST fail closed (Hidden=true).
	{
		hY, err := store.OpenHome(regYLedger, true, home)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hY.EnsurePrivateRoot(); err != nil {
			hY.Close()
			t.Fatal(err)
		}
		if err := os.WriteFile(bio.VisibilityPath(hY), []byte("{corrupt json"), 0o600); err != nil {
			hY.Close()
			t.Fatal(err)
		}
		if !bio.IsHidden(hY) {
			hY.Close()
			t.Fatalf("P2-10: corrupt visibility.json failed open instead of closed!")
		}
		hY.Close()
	}

	// P1-03: Non-sibling duplicate EntityID copy passed as --root MUST flag conflict + lock writes!
	dupDir := filepath.Join(base, "hub-clone")
	dupLedger := filepath.Join(dupDir, ".sula-bio")
	os.MkdirAll(dupLedger, 0o700)
	for _, fn := range []string{"FORMAT", "bio.json"} {
		data, err := os.ReadFile(filepath.Join(hubLedger, fn))
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dupLedger, fn), data, 0o600)
	}
	sessDup, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: hubDir, ExtraRoots: []string{dupDir},
		UserHome: home, UserConfig: cfgDir,
		SystemRoot: filepath.Join(base, "no-sys"), EnvHome: filepath.Join(base, "no-env"),
	})
	if err != nil {
		t.Fatal(err)
	}
	foundConflict := false
	for _, ent := range sessDup.ListEntities() {
		if ent.Handle == "@here" && ent.Conflict == "duplicate-primary" && !ent.Writable {
			foundConflict = true
		}
	}
	if !foundConflict {
		t.Fatalf("P1-03: duplicate-primary copy was not flagged read-only on @here: %+v", sessDup.ListEntities())
	}
	foundErrCopied := false
	for _, re := range sessDup.ExtraRootErrors() {
		if re.Code == bio.ErrIdentityCopied {
			foundErrCopied = true
		}
	}
	if !foundErrCopied {
		t.Fatalf("P1-03/MED-07: expected E_IDENTITY_COPIED in ExtraRootErrors, got %+v", sessDup.ExtraRootErrors())
	}

	// HIGH-04 / P2-02: Declared unreachable peer surfaces in @peers errors[] + incomplete=true.
	deadPeerDir := filepath.Join(base, "dead-peer")
	deadPeerCfg := initSyntheticProject(t, svc, deadPeerDir, "dead-peer", "", false)
	deadPeerLedger := filepath.Join(deadPeerDir, ".sula-bio")
	linkBilateralReadonlyPeer(t, svc, home, hubLedger, deadPeerLedger, "deadp")
	os.RemoveAll(deadPeerDir) // simulate unmounted volume
	wDeadRaw, err := eng.Call(ctx, "bio_world", json.RawMessage(`{"entity":"@peers","format":"json"}`))
	if err != nil {
		t.Fatalf("@peers with unreachable peer: %v", err)
	}
	wDead := wDeadRaw.(bio.WorldMultiSnapshot)
	if !wDead.Incomplete || len(wDead.Errors) == 0 || wDead.Errors[0].EntityID != deadPeerCfg.EntityID {
		t.Fatalf("HIGH-04: expected unreachable declared peer in errors[] + incomplete=true, got %+v", wDead)
	}
	// HIGH-06 / P2-11: errors[].Handle and errors[].Message must be Spotlighted!
	if !strings.HasPrefix(wDead.Errors[0].Handle, "<<<SULA-BIO-DATA nonce=") || !strings.HasPrefix(wDead.Errors[0].Message, "<<<SULA-BIO-DATA nonce=") {
		t.Fatalf("HIGH-06: worldAll errors[] not Spotlighted: %+v", wDead.Errors[0])
	}
}

func TestV116ScopedPeerBilateralIntersectionAndKernelEnforcement(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(home, "cfg")
	os.MkdirAll(cfgDir, 0o700)
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}

	dirA := filepath.Join(base, "hub-a")
	dirB := filepath.Join(base, "peer-b")
	initSyntheticProject(t, svc, dirA, "hub-a", "", false)
	cfgB := initSyntheticProject(t, svc, dirB, "peer-b", "", true)
	ledgerA := filepath.Join(dirA, ".sula-bio")
	ledgerB := filepath.Join(dirB, ".sula-bio")

	// Seed peer B with: allowed state (ops/ops.cert.edge), forbidden prefix (ops/ops.secret),
	// forbidden topic (finance/ops.cert.edge), grain entry (ops/ops.cert.log), and a session transcript!
	hB, err := store.OpenHome(ledgerB, true, home)
	if err != nil {
		t.Fatal(err)
	}
	rAllowed, err := svc.Record(ctx, hB, cfgB.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "ops", SubjectKey: "ops.cert.edge", TemporalLaw: "state",
		Title: "ALLOWED_CERT_EDGE", Body: "edge tls rotation", ReviewAt: "2026-12-22",
		SourceType: "told:human", IdempotencyKey: "b-allowed",
	})
	if err != nil {
		t.Fatal(err)
	}
	rForbiddenPrefix, err := svc.Record(ctx, hB, cfgB.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "ops", SubjectKey: "ops.secret.token", TemporalLaw: "state",
		Title: "FORBIDDEN_SECRET_PREFIX", Body: "must not leak", ReviewAt: "2026-12-22",
		SourceType: "told:human", IdempotencyKey: "b-forbid-pref",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, hB, cfgB.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "finance", SubjectKey: "ops.cert.budget", TemporalLaw: "state",
		Title: "FORBIDDEN_FINANCE_TOPIC", Body: "must not leak", ReviewAt: "2026-12-22",
		SourceType: "told:human", IdempotencyKey: "b-forbid-topic",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, hB, cfgB.EntityID, bio.RecordInput{
		Kind: "event", Topic: "ops", SubjectKey: "ops.cert.edge", TemporalLaw: "grain",
		Title: "FORBIDDEN_GRAIN_HISTORY", Body: "grain must be hidden in state-only",
		SourceType: "told:human", IdempotencyKey: "b-forbid-grain",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, hB, cfgB.EntityID, bio.SessionAppendInput{
		SessionID: "sess-b", Role: "user", Content: "FORBIDDEN_SESSION_TRANSCRIPT_CANARY",
		IdempotencyKey: "b-sess-1", Timestamp: "2026-12-20T10:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	hB.Close()

	// Link A -> B with Scoped Peer: state-only, allow_topics=["ops"], allow_subject_prefixes=["ops.cert"], default allow_sessions=false!
	linkRes, err := svc.LinkPeers(ctx, bio.PeerLinkOptions{
		FromPath:             ledgerA,
		AsAlias:              "scopedb",
		ToPath:               ledgerB,
		Access:               bio.PeerAccessReadOnly,
		ScopeMode:            bio.PeerScopeStateOnly,
		AllowTopics:          []string{"ops"},
		AllowSubjectPrefixes: []string{"ops.cert"},
		Why:                  "scoped cert pulse only",
		UserHome:             home,
	})
	if err != nil {
		t.Fatalf("LinkPeers scoped: %v", err)
	}
	if linkRes.EffectiveScope == nil || !linkRes.EffectiveScope.StateOnly() || linkRes.EffectiveScope.SessionsAllowed() {
		t.Fatalf("unexpected effective scope: %+v", linkRes.EffectiveScope)
	}

	// Verify bilateral intersection directly: side 1 wider (full, ops+finance, ops., sessions=true)
	// intersected with side 2 stricter (state-only, ops, ops.cert, sessions=false).
	tTrue, tFalse := true, false
	s1 := (bio.Peer{ScopeMode: bio.PeerScopeFull, AllowTopics: []string{"ops", "finance"}, AllowSubjectPrefixes: []string{"ops."}, AllowSessions: &tTrue}).NormalizedScope()
	s2 := (bio.Peer{ScopeMode: bio.PeerScopeStateOnly, AllowTopics: []string{"ops"}, AllowSubjectPrefixes: []string{"ops.cert"}, AllowSessions: &tFalse}).NormalizedScope()
	inter := bio.IntersectPeerScopes(s1, s2)
	if !inter.StateOnly() || inter.SessionsAllowed() || len(inter.AllowTopics) != 1 || inter.AllowTopics[0] != "ops" || len(inter.AllowSubjectPrefixes) != 1 || inter.AllowSubjectPrefixes[0] != "ops.cert" {
		t.Fatalf("bilateral intersection mismatch: %+v", inter)
	}

	sess, err := route.OpenSession(route.SessionOptions{
		Profile: route.Full, WorkspaceCWD: dirA, UserHome: home, UserConfig: cfgDir,
		SystemRoot: filepath.Join(base, "no-sys"), EnvHome: filepath.Join(base, "no-env"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Session: sess, Bio: svc, Guard: &guard.Engine{Bio: svc}, Version: "1.1.6"}

	// 1. Direct session search / show MUST hard-deny with E_PEER_SCOPE_DENIED (including via path:!).
	if _, err := eng.Call(ctx, "bio_session_search", json.RawMessage(`{"entity":"scopedb","query":"FORBIDDEN"}`)); bio.ErrorPayload(err).Code != bio.ErrPeerScopeDenied {
		t.Fatalf("expected E_PEER_SCOPE_DENIED on bio_session_search(scopedb), got %v", err)
	}
	if _, err := eng.Call(ctx, "bio_session_show", json.RawMessage(`{"entity":"scopedb"}`)); bio.ErrorPayload(err).Code != bio.ErrPeerScopeDenied {
		t.Fatalf("expected E_PEER_SCOPE_DENIED on bio_session_show(scopedb), got %v", err)
	}
	pathBypassReq, _ := json.Marshal(map[string]any{"entity": "path:" + dirB, "query": "FORBIDDEN"})
	if _, err := eng.Call(ctx, "bio_session_search", json.RawMessage(pathBypassReq)); bio.ErrorPayload(err).Code != bio.ErrPeerScopeDenied {
		t.Fatalf("expected E_PEER_SCOPE_DENIED on path:<dirB> bypass attempt, got %v", err)
	}
	// 2. Group @peers / * session search MUST silently skip scoped peer with zero transcript leak.
	ssPeersRaw, err := eng.Call(ctx, "bio_session_search", json.RawMessage(`{"entity":"@peers","query":"FORBIDDEN_SESSION_TRANSCRIPT_CANARY"}`))
	if err != nil {
		t.Fatalf("@peers session_search: %v", err)
	}
	ssPeers := ssPeersRaw.(bio.SessionSearchPage)
	if len(ssPeers.Hits) != 0 {
		t.Fatalf("scoped peer leaked sessions into @peers session_search: %+v", ssPeers.Hits)
	}
	// 3. World & Recall MUST expose ALLOWED_CERT_EDGE ONLY (zero forbidden prefix/topic/grain/session leaks).
	for _, toolCall := range []struct {
		name string
		raw  string
	}{
		{"bio_world", `{"entity":"scopedb","format":"json"}`},
		{"bio_world", `{"entity":"@peers","format":"json"}`},
		{"bio_recall", `{"entity":"scopedb","query":"FORBIDDEN","include_sessions":true}`},
		{"bio_recall", `{"entity":"scopedb"}`},
		{"bio_describe", `{"entity":"scopedb","mode":"full"}`},
	} {
		out, err := eng.Call(ctx, toolCall.name, json.RawMessage(toolCall.raw))
		if err != nil {
			t.Fatalf("%s(%s): %v", toolCall.name, toolCall.raw, err)
		}
		blob, _ := json.Marshal(out)
		s := string(blob)
		for _, bad := range []string{"FORBIDDEN_SECRET_PREFIX", "FORBIDDEN_FINANCE_TOPIC", "FORBIDDEN_GRAIN_HISTORY", "FORBIDDEN_SESSION_TRANSCRIPT_CANARY"} {
			if strings.Contains(s, bad) {
				t.Fatalf("%s(%s) leaked %s outside PeerScope:\n%s", toolCall.name, toolCall.raw, bad, s)
			}
		}
		if toolCall.name == "bio_world" && !strings.Contains(s, "ALLOWED_CERT_EDGE") {
			t.Fatalf("%s(%s) missing ALLOWED_CERT_EDGE:\n%s", toolCall.name, toolCall.raw, s)
		}
	}
	// 4. Trace MUST allow authorized entry and hard-deny forbidden entry & session targets.
	if _, err := eng.Call(ctx, "bio_trace", json.RawMessage(`{"entity":"scopedb","target":"entry:`+rAllowed.ID+`"}`)); err != nil {
		t.Fatalf("bio_trace allowed entry failed: %v", err)
	}
	if _, err := eng.Call(ctx, "bio_trace", json.RawMessage(`{"entity":"scopedb","target":"entry:`+rForbiddenPrefix.ID+`"}`)); bio.ErrorPayload(err).Code != bio.ErrPeerScopeDenied {
		t.Fatalf("expected E_PEER_SCOPE_DENIED tracing forbidden entry, got %v", err)
	}
	if _, err := eng.Call(ctx, "bio_trace", json.RawMessage(`{"entity":"scopedb","target":"session:sess-b"}`)); bio.ErrorPayload(err).Code != bio.ErrPeerScopeDenied {
		t.Fatalf("expected E_PEER_SCOPE_DENIED tracing session on scoped peer, got %v", err)
	}
	if _, err := eng.Call(ctx, "bio_recall", json.RawMessage(`{"entity":"scopedb","ore":"top"}`)); bio.ErrorPayload(err).Code != bio.ErrPeerScopeDenied {
		t.Fatalf("expected E_PEER_SCOPE_DENIED on ore distill for scoped peer, got %v", err)
	}
}

func TestV116DueReviewStrictFoldingPagingAndSpotlightingGovernance(t *testing.T) {
	e := setup(t)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	e.svc.Clock = func() time.Time { return now }

	// 1. Core MCP schema gate: 6 tools, 0-CJK, <= 4,300 B, includes review_at description & @peers.
	defs := registryDefinitions(route.Core)
	if len(defs) != 6 {
		t.Fatalf("core tools = %d, want 6", len(defs))
	}
	rawSchema, _ := json.Marshal(map[string]any{"tools": defs})
	if len(rawSchema) > 4300 {
		t.Fatalf("core tools/list = %d B > 4300 B", len(rawSchema))
	}
	if bad, r := containsCJKOrFullwidth(string(rawSchema)); bad {
		t.Fatalf("core tools/list contains CJK rune %q", r)
	}
	if !strings.Contains(string(rawSchema), "@peers") || !strings.Contains(string(rawSchema), "YYYY-MM-DD or RFC3339") {
		t.Fatalf("P3-01: core schema missing @peers or review_at hint: %s", string(rawSchema))
	}
	t.Logf("v1.1.6 core tools/list = %d bytes (limit <= 4300)", len(rawSchema))

	h, err := store.OpenHome(filepath.Join(e.project, ".sula-bio"), true, e.home)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	cfg, _ := bio.OpenConfig(h)

	// P1-04 #1: Unkeyed masked-number titles (#1041 vs #2077) MUST NOT auto-dismiss #1041 reminder!
	r1041, err := e.svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "ops", Title: "Renew vendor contract #1041 by 2026-12-23",
		Body: "Contract 1041 renewal.", ReviewAt: "2026-12-23",
		EventTime:  bio.EventTime{Time: "2026-12-01T00:00:00Z", Basis: "exact"},
		SourceType: "told:human", IdempotencyKey: "c-1041",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "ops", Title: "Renew vendor contract #2077 by 2026-12-24",
		Body: "Contract 2077 renewal.", ReviewAt: "2026-12-24",
		EventTime:  bio.EventTime{Time: "2026-12-10T00:00:00Z", Basis: "exact"},
		SourceType: "told:human", IdempotencyKey: "c-2077",
	}); err != nil {
		t.Fatal(err)
	}

	// P1-04 #2 & #3: Synonym key (cert.expiry vs tls.timeout) AND lower-trust agent MUST NOT dismiss human reminder!
	rCert, err := e.svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "ops", SubjectKey: "cert.expiry",
		Title: "Root cert expires soon", Body: "Rotate root cert.", ReviewAt: "2026-12-23",
		EventTime:  bio.EventTime{Time: "2026-12-02T00:00:00Z", Basis: "exact"},
		SourceType: "told:human", IdempotencyKey: "cert-exp",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "ops", SubjectKey: "tls.timeout",
		Title: "TLS handshake timeout is 15s", Body: "Timeout updated.",
		EventTime:  bio.EventTime{Time: "2026-12-12T00:00:00Z", Basis: "exact"},
		SourceType: "told:agent", Channel: "mcp", IdempotencyKey: "tls-to",
	}); err != nil {
		t.Fatal(err)
	}

	// P3-05: Boundary-safe subject_prefix (state.alpha MUST NOT match state.alphabet).
	if _, err := e.svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "ops", SubjectKey: "state.alphabet",
		Title: "Alphabet trap", Body: "Not state.alpha.", ReviewAt: "2026-12-22",
		SourceType: "told:human", IdempotencyKey: "alpha-trap",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "ops", SubjectKey: "state.alpha.sub",
		Title: "Alpha sub due", Body: "Valid child.", ReviewAt: "2026-12-22",
		SourceType: "told:human", IdempotencyKey: "alpha-sub",
	}); err != nil {
		t.Fatal(err)
	}

	fullEng := e.engine(t, route.Full)
	wRaw, err := fullEng.Call(context.Background(), "bio_world", json.RawMessage(`{"entity":"@here","format":"json"}`))
	if err != nil {
		t.Fatal(err)
	}
	w := wRaw.(bio.WorldSnapshot)
	seenDue := map[string]bio.DueReview{}
	for _, dr := range w.DueReviews {
		seenDue[dr.ID] = dr
	}
	if _, ok := seenDue[r1041.ID]; !ok {
		t.Fatalf("P1-04: unkeyed contract #1041 reminder was suppressed! due=%+v", w.DueReviews)
	}
	if _, ok := seenDue[rCert.ID]; !ok {
		t.Fatalf("P1-04: cert.expiry reminder was suppressed by tls.timeout/told:agent! due=%+v", w.DueReviews)
	}
	if seenDue[rCert.ID].FoldedInto == "" {
		t.Fatalf("MED-02: expected folded_into hint on retained shadow-folded cert.expiry reminder: %+v", seenDue[rCert.ID])
	}

	// P3-05 check:
	wPrefRaw, err := fullEng.Call(context.Background(), "bio_world", json.RawMessage(`{"entity":"@here","format":"json","subject_prefix":"state.alpha"}`))
	if err != nil {
		t.Fatal(err)
	}
	wPref := wPrefRaw.(bio.WorldSnapshot)
	for _, dr := range wPref.DueReviews {
		if strings.Contains(dr.Title, "Alphabet trap") {
			t.Fatalf("P3-05: subject_prefix=state.alpha leaked state.alphabet: %+v", dr)
		}
	}

	// P3-02: Pure amend with review_at rejected with E_INVALID_INPUT.
	if _, err := fullEng.Call(context.Background(), "bio_record", json.RawMessage(`{
		"entity":"@here","idempotency_key":"amend-review-bad","review_at":"2026-12-25",
		"amend":{"target":"`+rCert.ID+`","key":"ops.cert.root"}
	}`)); bio.ErrorPayload(err).Code != bio.ErrInvalidInput {
		t.Fatalf("P3-02: expected E_INVALID_INPUT for pure amend + review_at, got %v", err)
	}

	// P3-04: limit with format=text rejected.
	if _, err := fullEng.Call(context.Background(), "bio_world", json.RawMessage(`{"entity":"@here","format":"text","limit":10}`)); bio.ErrorPayload(err).Code != bio.ErrInvalidRequest {
		t.Fatalf("P3-04: expected E_INVALID_REQUEST for format=text + limit, got %v", err)
	}

	// P2-09: Malformed wc1 cursor rejected with E_CURSOR_MISMATCH.
	if _, err := fullEng.Call(context.Background(), "bio_world", json.RawMessage(`{"entity":"@here","cursor":"wc1:not-valid-base64"}`)); bio.ErrorPayload(err).Code != bio.ErrCursorMismatch {
		t.Fatalf("P2-09: expected E_CURSOR_MISMATCH for malformed wc1 cursor, got %v", err)
	}

	// P1-05: Single-entity bio_world JSON & text paging reach every row!
	for i := 0; i < 12; i++ {
		if _, err := e.svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
			Kind: "fact", Topic: "paging", SubjectKey: fmt.Sprintf("page.item.%02d", i),
			Title: fmt.Sprintf("Paging state item %02d with extra padding text for budget testing", i),
			Body:  "body", SourceType: "told:human", IdempotencyKey: fmt.Sprintf("pg-%02d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	seenIDs := map[string]bool{}
	cur := ""
	for pageNum := 0; pageNum < 20; pageNum++ {
		args := map[string]any{"entity": "@here", "format": "json", "topic": "paging", "limit": 5}
		if cur != "" {
			args["cursor"] = cur
		}
		raw, _ := json.Marshal(args)
		pRaw, err := fullEng.Call(context.Background(), "bio_world", raw)
		if err != nil {
			t.Fatalf("P1-05 JSON page %d: %v", pageNum, err)
		}
		snap := pRaw.(bio.WorldSnapshot)
		for _, ts := range snap.Topics {
			for _, cl := range ts.Claims {
				seenIDs[cl.ID] = true
			}
		}
		if snap.Cursors == nil || snap.Cursors["state"] == "" {
			break
		}
		cur = snap.Cursors["state"]
	}
	if len(seenIDs) != 12 {
		t.Fatalf("P1-05: JSON wc1 paging reached %d/12 state items", len(seenIDs))
	}

	// P1-08: SlotCard for told:agent entry MUST NOT be emitted bare outside Spotlighting envelope!
	if _, err := e.svc.Record(context.Background(), h, cfg.EntityID, bio.RecordInput{
		Kind: "fact", Topic: "ops", SubjectKey: "deploy.port",
		Title: "Deploy port is 9443", Body: "Deploy port is 9443.",
		SourceType: "told:agent", Channel: "mcp", IdempotencyKey: "slot-card-agent",
	}); err != nil {
		t.Fatal(err)
	}
	coreEng := e.engine(t, route.Core)
	coreRecRaw, err := coreEng.Call(context.Background(), "bio_recall", json.RawMessage(`{"entity":"@here","query":"current deploy port"}`))
	if err != nil {
		t.Fatal(err)
	}
	coreRecTxt := coreRecRaw.(string)
	if idx := strings.Index(coreRecTxt, "9443"); idx >= 0 {
		envIdx := strings.Index(coreRecTxt, "<<<SULA-BIO-DATA nonce=")
		if envIdx < 0 || idx < envIdx {
			t.Fatalf("P1-08: untrusted agent SlotCard emitted bare before Spotlighting envelope:\n%s", coreRecTxt)
		}
	}
}

func TestV116Trigger4BioContextAndHostLinkedDir(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
	curNow := t0
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(home, "cfg", "sula-bio")
	dataDir := filepath.Join(base, "data")
	opsDir := filepath.Join(home, "ops-linked")
	os.MkdirAll(cfgDir, 0o700)
	os.MkdirAll(dataDir, 0o700)
	os.MkdirAll(opsDir, 0o700)

	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return curNow }}
	hostLedger := filepath.Join(home, ".sula-bio")
	hostCfg, err := svc.InitializeV3(ctx, hostLedger, bio.ConfigV3{
		DisplayName: "test-host", EntityKind: "machine", AttachedTo: bio.Attachment{Type: "host"}, Policy: bio.DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Seed a legacy @host witness record when $HOME is presumed:null; bio_context (entityID=="") MUST stay healthy (P2-04).
	capture.AppendMCPWitness(dataDir, home, capture.MCPWitnessRecord{
		MCPSID: "legacy-host-sid", TS: t0.Format(time.RFC3339), Client: "test-client", EntityID: hostCfg.EntityID, Calls: 4,
	})
	curNow = t0.Add(4 * time.Hour)
	repContext := capture.EvaluateCaptureHealthWithOptions(cfgDir, dataDir, home, curNow, capture.HealthEvalOptions{
		EntityID: "",
		IsHost:   true,
	})
	if !repContext.Healthy {
		t.Fatalf("P2-04: bio_context (entityID='') false-alarmed on @host: %+v", repContext)
	}

	// 2. Link /ops-linked -> @host; MCP calls from $HOME remain attributable=false while calls from /ops-linked are attributable=true!
	hostStr := "@host"
	if _, err := route.UpsertHostLink(cfgDir, home, opsDir, route.LinkScopeTree, &hostStr, hostLedger); err != nil {
		t.Fatal(err)
	}
	// Reset witness log to test fresh v1.1.6 per-record attributable flag.
	if sp, err := capture.ResolveSpoolPaths(dataDir, home); err == nil {
		_ = os.Remove(sp.WitnessFile)
	}
	curNow = t0
	sessHome, err := route.OpenSession(route.SessionOptions{
		Profile: route.Core, WorkspaceCWD: home, UserHome: home, UserConfig: filepath.Dir(cfgDir),
		SystemRoot: filepath.Join(base, "no-sys"), EnvHome: filepath.Join(base, "no-env"),
	})
	if err != nil {
		t.Fatal(err)
	}
	engHome := &Engine{Session: sessHome, Bio: svc, HostConfigDir: cfgDir, HostDataDir: dataDir, WitnessEnabled: true}
	engHome.SetWitnessClient("home-client")
	for i := 0; i < 4; i++ {
		if _, err := engHome.Call(ctx, "bio_laws", json.RawMessage(`{"entity":"@host"}`)); err != nil {
			t.Fatal(err)
		}
	}
	curNow = t0.Add(4 * time.Hour)
	repAfterHome := capture.EvaluateCaptureHealthWithOptions(cfgDir, dataDir, home, curNow, capture.HealthEvalOptions{EntityID: hostCfg.EntityID, IsHost: true})
	if !repAfterHome.Healthy {
		t.Fatalf("P2-04: $HOME presumed:null calls false-alarmed even after linking /ops-linked -> @host: %+v", repAfterHome)
	}

	// Now call @host from linked /ops-linked -> MUST emit attributable=true and trigger real outage detection!
	curNow = t0
	sessOps, err := route.OpenSession(route.SessionOptions{
		Profile: route.Core, WorkspaceCWD: opsDir, UserHome: home, UserConfig: filepath.Dir(cfgDir),
		SystemRoot: filepath.Join(base, "no-sys"), EnvHome: filepath.Join(base, "no-env"),
	})
	if err != nil {
		t.Fatal(err)
	}
	engOps := &Engine{Session: sessOps, Bio: svc, HostConfigDir: cfgDir, HostDataDir: dataDir, WitnessEnabled: true}
	engOps.SetWitnessClient("ops-client")
	for i := 0; i < 4; i++ {
		if _, err := engOps.Call(ctx, "bio_laws", json.RawMessage(`{"entity":"@host"}`)); err != nil {
			t.Fatal(err)
		}
	}
	curNow = t0.Add(4 * time.Hour)
	repAfterOps := capture.EvaluateCaptureHealthWithOptions(cfgDir, dataDir, home, curNow, capture.HealthEvalOptions{EntityID: hostCfg.EntityID, IsHost: true})
	if repAfterOps.Healthy || len(repAfterOps.SilentWitnessClients) == 0 || repAfterOps.SilentWitnessClients[0] != "ops-client" {
		t.Fatalf("P2-04/MED-06: expected real outage detection for linked /ops-linked -> @host, got %+v", repAfterOps)
	}

	// Suppress unused redact import check if needed.
	_ = redact.Policy{}
}
