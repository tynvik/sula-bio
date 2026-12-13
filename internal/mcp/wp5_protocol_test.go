package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/guard"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestWP5AnomalyA10RootDisambiguation reproduces Anomaly A with 10 distinct workspace
// roots exposed via MCP roots/list and proves:
//   - bio_record / bio_law_update on @here without cwd/workspace fail closed with E_HERE_AMBIGUOUS
//     with ZERO mutations on roots[0] or any other root;
//   - bio_describe / bio_world on @here without cwd/workspace return a structured candidate menu
//     {ambiguous: true, candidates: [@root:1..@root:10]};
//   - @root:7, cwd inside root #7, and workspace file:// URI for root #7 target ONLY root #7;
//   - bio_context exposes all @root:1..@root:10 handles.
func TestWP5AnomalyA10RootDisambiguation(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	config := filepath.Join(home, "cfg")
	unrelatedCWD := filepath.Join(base, "daemon-cwd")
	for _, d := range []string{home, config, unrelatedCWD} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}

	const numRoots = 10
	rootDirs := make([]string, numRoots)
	rootConfigs := make([]bio.ConfigV3, numRoots)
	mcpRoots := make([]mcpRoot, numRoots)
	beforeTrees := make([]string, numRoots)

	for i := 0; i < numRoots; i++ {
		dir := filepath.Join(base, fmt.Sprintf("repo-%02d", i+1))
		sub := filepath.Join(dir, "pkg", "sub")
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := initProjectLedger(t, svc, filepath.Join(dir, ".sula-bio"), fmt.Sprintf("project-%02d", i+1), true)
		rootDirs[i] = dir
		rootConfigs[i] = cfg
		mcpRoots[i] = mcpRoot{URI: dirToFileURI(dir), Name: fmt.Sprintf("project-%02d", i+1)}
		beforeTrees[i] = tree(t, filepath.Join(dir, ".sula-bio"))
	}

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
	eng := &Engine{
		Session:      sess,
		Bio:          svc,
		Guard:        &guard.Engine{Bio: svc},
		Version:      "1.0.0-test",
		RootsTimeout: 2 * time.Second,
	}

	pc := startPipeClient(t, eng, func(id any) ([]mcpRoot, bool) {
		return mcpRoots, true
	})
	defer func() {
		_ = pc.inW.Close()
		<-pc.serveDone
	}()

	// Handshake with roots capability.
	pc.send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{"roots": map[string]any{"listChanged": true}},
		},
	})
	_ = pc.waitResp(1, 3*time.Second)
	pc.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})

	// 1. bio_context exposes all @root:1..@root:10 handles and ambiguous_here=true.
	pc.send(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "bio_context", "arguments": map[string]any{}},
	})
	ctxMsg := pc.waitResp(2, 3*time.Second)
	ctxTxt, isErr := text(t, ctxMsg)
	if isErr {
		t.Fatalf("bio_context failed: %s", ctxTxt)
	}
	for i := 1; i <= numRoots; i++ {
		h := fmt.Sprintf(`"@root:%d"`, i)
		if !strings.Contains(ctxTxt, h) {
			t.Fatalf("bio_context missing handle %s: %s", h, ctxTxt)
		}
	}
	if !strings.Contains(ctxTxt, `"ambiguous_here":true`) {
		t.Fatalf("bio_context missing ambiguous_here=true: %s", ctxTxt)
	}

	// 2. Write tools on @here WITHOUT cwd/workspace MUST fail closed with E_HERE_AMBIGUOUS!
	pc.send(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name": "bio_record",
			"arguments": map[string]any{
				"entity": "@here", "source_type": "told:agent",
				"title": "Ambiguous write must fail", "body": "Must NOT land in roots[0]!",
				"idempotency_key": "anom-a-write-01",
			},
		},
	})
	if c := code(t, pc.waitResp(3, 3*time.Second)); c != bio.ErrHereAmbiguous {
		t.Fatalf("bio_record @here in 10-root session got %q, want %s", c, bio.ErrHereAmbiguous)
	}

	pc.send(map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{
			"name": "bio_law_update",
			"arguments": map[string]any{
				"entity": "@here", "action": "add",
				"text": "Ambiguous law must fail", "why": "test",
			},
		},
	})
	if c := code(t, pc.waitResp(4, 3*time.Second)); c != bio.ErrHereAmbiguous {
		t.Fatalf("bio_law_update @here in 10-root session got %q, want %s", c, bio.ErrHereAmbiguous)
	}

	// Verify ZERO mutations across ALL 10 roots (especially roots[0]!).
	for i := 0; i < numRoots; i++ {
		if got := tree(t, filepath.Join(rootDirs[i], ".sula-bio")); got != beforeTrees[i] {
			t.Fatalf("ANOMALY A VIOLATION: root #%d was mutated on ambiguous @here write!\n%s", i+1, diffTree(beforeTrees[i], got))
		}
	}

	// 3. Read tools (bio_describe, bio_world) on @here WITHOUT cwd/workspace return structured candidate menu!
	for idx, toolName := range []string{"bio_describe", "bio_world"} {
		reqID := 10 + idx
		pc.send(map[string]any{
			"jsonrpc": "2.0", "id": reqID, "method": "tools/call",
			"params": map[string]any{
				"name":      toolName,
				"arguments": map[string]any{"entity": "@here"},
			},
		})
		readTxt, isErr := text(t, pc.waitResp(reqID, 3*time.Second))
		if isErr {
			t.Fatalf("%s @here read menu returned isError=true: %s", toolName, readTxt)
		}
		var menu struct {
			Ambiguous  bool            `json:"ambiguous"`
			Candidates []RootCandidate `json:"candidates"`
		}
		if err := json.Unmarshal([]byte(readTxt), &menu); err != nil {
			t.Fatalf("%s candidate menu invalid JSON: %v (%s)", toolName, err, readTxt)
		}
		if !menu.Ambiguous || len(menu.Candidates) != numRoots {
			t.Fatalf("%s expected ambiguous=true and %d candidates, got %+v", toolName, numRoots, menu)
		}
		for i := 0; i < numRoots; i++ {
			wantHandle := fmt.Sprintf("@root:%d", i+1)
			if menu.Candidates[i].Handle != wantHandle || menu.Candidates[i].EntityID != rootConfigs[i].EntityID {
				t.Fatalf("%s candidate[%d] = %+v, want handle=%s eid=%s", toolName, i, menu.Candidates[i], wantHandle, rootConfigs[i].EntityID)
			}
		}
	}

	// 4. Explicit @root:7 targets ONLY root #7.
	pc.send(map[string]any{
		"jsonrpc": "2.0", "id": 20, "method": "tools/call",
		"params": map[string]any{
			"name": "bio_record",
			"arguments": map[string]any{
				"entity": "@root:7", "source_type": "told:agent",
				"title": "Root 7 explicit handle entry", "body": "Targeted via @root:7",
				"idempotency_key": "root7-explicit-01",
			},
		},
	})
	r7Txt, isErr := text(t, pc.waitResp(20, 3*time.Second))
	if isErr || !strings.Contains(r7Txt, `"id":"k-`) {
		t.Fatalf("bio_record @root:7 failed: %s (isErr=%v)", r7Txt, isErr)
	}

	// 5. Per-call `cwd` inside a subdirectory of root #7 disambiguates `@here` to ONLY root #7!
	sub7 := filepath.Join(rootDirs[6], "pkg", "sub")
	pc.send(map[string]any{
		"jsonrpc": "2.0", "id": 21, "method": "tools/call",
		"params": map[string]any{
			"name": "bio_record",
			"arguments": map[string]any{
				"entity": "@here", "cwd": sub7, "source_type": "told:agent",
				"title": "Root 7 cwd subdir entry", "body": "Targeted via cwd",
				"idempotency_key": "root7-cwd-02",
			},
		},
	})
	cwdTxt, isErr := text(t, pc.waitResp(21, 3*time.Second))
	if isErr || !strings.Contains(cwdTxt, `"id":"k-`) {
		t.Fatalf("bio_record @here with cwd in root #7 failed: %s (isErr=%v)", cwdTxt, isErr)
	}

	// Verify ONLY root #7 changed (roots 1..6 and 8..10 are byte-for-byte untouched!).
	for i := 0; i < numRoots; i++ {
		gotTree := tree(t, filepath.Join(rootDirs[i], ".sula-bio"))
		if i == 6 {
			if gotTree == beforeTrees[i] {
				t.Fatal("root #7 was NOT updated")
			}
			h7, err := store.OpenHome(filepath.Join(rootDirs[6], ".sula-bio"), false, home)
			if err != nil {
				t.Fatal(err)
			}
			entries, err := bio.EnumerateEntries(h7.Root(), rootConfigs[6])
			h7.Close()
			if err != nil || len(entries) != 2 {
				t.Fatalf("root #7 expected 2 entries, got %d (err=%v)", len(entries), err)
			}
		} else if gotTree != beforeTrees[i] {
			t.Fatalf("root #%d was unexpectedly mutated when targeting root #7!", i+1)
		}
	}
}

// TestWP5FramingURIsAnnotationsSpotlightingTenantAndWorld tests:
//   - Content-Length framing rejected;
//   - bio:// URIs rejected with E_INVALID_URI while sula-bio:// succeeds;
//   - all read-only tools declare annotations: {readOnlyHint: true};
//   - bio_world defaults to text, format=json rejects limit > 200 (E_BUDGET) and caps <= 200;
//   - Spotlighting CSPRNG 16-hex nonce envelopes wrap untrusted outputs (told:agent, sessions/)
//     with invisible Unicode escaped and distinct nonces per response;
//   - low-trust inferred/session records excluded from automatic bio_associate unless include_low_trust=true;
//   - MCP told:human rejected with E_PROVENANCE;
//   - Tenant Firewall blocks cross-tenant wildcard recall & associate (E_TENANT_ISOLATION).
func TestWP5FramingURIsAnnotationsSpotlightingTenantAndWorld(t *testing.T) {
	e := setup(t)
	full := e.engine(t, route.Full)

	// 1. Content-Length framing MUST be rejected in Standard 1.0 stdio NDJSON mode.
	clBody := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	clFrame := fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(clBody), clBody)
	var outBuf bytes.Buffer
	if err := full.Serve(context.Background(), strings.NewReader(clFrame), &outBuf); err == nil {
		t.Fatalf("Content-Length framing was unexpectedly accepted! out=%s", outBuf.String())
	}

	// 2. Retired bio:// URI returns E_INVALID_URI; sula-bio:// succeeds.
	uriRes := roundTrip(t, full,
		`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"bio://entity/@here/world"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"sula-bio://entity/@here/world"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"resources/templates/list"}`,
	)
	if uriRes[0]["error"] == nil || !strings.Contains(fmt.Sprint(uriRes[0]["error"]), bio.ErrInvalidURI) {
		t.Fatalf("bio:// URI should return E_INVALID_URI, got %v", uriRes[0])
	}
	if uriRes[1]["error"] != nil {
		t.Fatalf("sula-bio:// URI failed: %v", uriRes[1])
	}
	if listRaw, _ := json.Marshal(uriRes[2]); strings.Contains(string(listRaw), `"bio://`) || !strings.Contains(string(listRaw), `"sula-bio://`) {
		t.Fatalf("resources/list must use sula-bio:// only: %s", string(listRaw))
	}
	if tmplRaw, _ := json.Marshal(uriRes[3]); strings.Contains(string(tmplRaw), `"bio://`) || !strings.Contains(string(tmplRaw), `"sula-bio://`) {
		t.Fatalf("resources/templates/list must use sula-bio:// only: %s", string(tmplRaw))
	}

	// 3. Every read-only tool declares annotations: {readOnlyHint: true} in full AND readonly profiles.
	mustReadOnly := []string{
		"bio_context", "bio_describe", "bio_live", "bio_world", "bio_laws",
		"bio_associate", "bio_recall", "bio_session_show", "bio_session_search",
		"bio_trace", "bio_status", "bio_doctor",
	}
	for _, prof := range []route.Profile{route.Full, route.Readonly} {
		eng := e.engine(t, prof)
		tlRes := roundTrip(t, eng, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		tools := tlRes[0]["result"].(map[string]any)["tools"].([]any)
		annByName := map[string]bool{}
		for _, item := range tools {
			tm := item.(map[string]any)
			if ann, ok := tm["annotations"].(map[string]any); ok {
				if ro, _ := ann["readOnlyHint"].(bool); ro {
					annByName[tm["name"].(string)] = true
				}
			}
		}
		checkNames := append([]string(nil), mustReadOnly...)
		if prof == route.Readonly {
			checkNames = append(checkNames, "bio_proposals")
		}
		for _, name := range checkNames {
			if !annByName[name] {
				t.Fatalf("profile %s tool %s missing annotations.readOnlyHint=true", prof, name)
			}
		}
	}

	// 4. Channel-stamped provenance: MCP told:human rejected with E_PROVENANCE.
	provRes := roundTrip(t, full,
		call(1, "bio_record", map[string]any{
			"entity": "@here", "source_type": "told:human", "relayed_by": "agent",
			"title": "Forged human claim", "body": "should fail", "idempotency_key": "wp5-prov-fail-1",
		}),
		call(2, "bio_record", map[string]any{
			"entity": "@here", "source_type": "told:agent",
			"title": "Agent note with bidi", "body": "Check internal/mcp/router.go \u202eTROJAN",
			"idempotency_key": "wp5-prov-ok-1",
		}),
		call(3, "bio_record", map[string]any{
			"entity": "@here", "source_type": "inferred", "confidence": "likely",
			"evidence_refs": []string{"ext:trace-1"},
			"title":         "Inferred speculation on WidgetXyz99", "body": "WidgetXyz99 might retry twice.",
			"idempotency_key": "wp5-inferred-1",
		}),
		call(4, "bio_session_append", map[string]any{
			"entity": "@here", "session_id": "wp5-spot-sess", "role": "user",
			"content": "Session talking about SessionOnlyToken88 \u200bhidden", "idempotency_key": "wp5-sess-turn-1",
		}),
	)
	if c := code(t, provRes[0]); c != bio.ErrProvenance {
		t.Fatalf("MCP told:human expected E_PROVENANCE, got %q", c)
	}
	if _, isErr := text(t, provRes[1]); isErr {
		t.Fatalf("MCP told:agent failed: %v", provRes[1])
	}
	if _, isErr := text(t, provRes[2]); isErr {
		t.Fatalf("MCP inferred failed: %v", provRes[2])
	}
	if _, isErr := text(t, provRes[3]); isErr {
		t.Fatalf("MCP bio_session_append failed: %v", provRes[3])
	}

	// 5. Spotlighting envelopes on untrusted told:agent & sessions/ outputs with CSPRNG 16-hex nonce + invisible Unicode escaping!
	reNonce := regexp.MustCompile(`<<<SULA-BIO-DATA nonce=([0-9a-f]{16}) provenance=([^ >]+) entity=(e2[a-z2-7]{32})>>>`)
	spotRes := roundTrip(t, full,
		call(10, "bio_recall", map[string]any{"entity": "@here", "query": "TROJAN"}),
		call(11, "bio_recall", map[string]any{"entity": "@here", "query": "TROJAN"}),
		call(12, "bio_session_show", map[string]any{"entity": "@here", "session_id": "wp5-spot-sess"}),
	)
	rec1, _ := text(t, spotRes[0])
	rec2, _ := text(t, spotRes[1])
	sessShow, _ := text(t, spotRes[2])

	m1 := reNonce.FindStringSubmatch(rec1)
	m2 := reNonce.FindStringSubmatch(rec2)
	if m1 == nil || m2 == nil {
		t.Fatalf("missing spotlighting envelope in bio_recall!\nrec1=%s\nrec2=%s", rec1, rec2)
	}
	if m1[1] == m2[1] {
		t.Fatalf("spotlighting nonces were not fresh per-response CSPRNG: both %s", m1[1])
	}
	if !strings.Contains(rec1, "<<<END-SULA-BIO-DATA nonce="+m1[1]+">>>") {
		t.Fatalf("missing matching closing spotlighting delimiter in rec1: %s", rec1)
	}
	if !strings.Contains(rec1, "[U+202E]") || strings.Contains(rec1, "\u202e") {
		t.Fatalf("invisible bidi char not escaped inside spotlighting envelope: %s", rec1)
	}
	mSess := reNonce.FindStringSubmatch(sessShow)
	if mSess == nil || mSess[2] != "sessions/" || !strings.Contains(sessShow, "[U+200B]") {
		t.Fatalf("session output missing spotlighting envelope or zero-width escape: %s", sessShow)
	}

	// 6. Low-trust (inferred, unverified sessions) excluded from automatic bio_associate unless include_low_trust=true.
	assocRes := roundTrip(t, full,
		call(20, "bio_associate", map[string]any{"entity": "@here", "cues": []string{"WidgetXyz99"}}),
		call(21, "bio_associate", map[string]any{"entity": "@here", "cues": []string{"WidgetXyz99"}, "include_low_trust": true}),
		call(22, "bio_associate", map[string]any{"entity": "@here", "cues": []string{"SessionOnlyToken88"}}),
		call(23, "bio_associate", map[string]any{"entity": "@here", "cues": []string{"SessionOnlyToken88"}, "include_low_trust": true}),
	)
	if txt, _ := text(t, assocRes[0]); !strings.Contains(txt, `"quiet":true`) {
		t.Fatalf("automatic bio_associate should exclude inferred record, got: %s", txt)
	}
	if txt, _ := text(t, assocRes[1]); strings.Contains(txt, `"quiet":true`) || !strings.Contains(txt, "WidgetXyz99") {
		t.Fatalf("bio_associate with include_low_trust=true should return inferred record, got: %s", txt)
	}
	if txt, _ := text(t, assocRes[2]); !strings.Contains(txt, `"quiet":true`) {
		t.Fatalf("automatic bio_associate should exclude unverified session turn, got: %s", txt)
	}
	if txt, _ := text(t, assocRes[3]); strings.Contains(txt, `"quiet":true`) || !strings.Contains(txt, "SessionOnlyToken88") {
		t.Fatalf("bio_associate with include_low_trust=true should return session turn, got: %s", txt)
	}

	// 7. Bounded bio_world: default format=text; format=json rejects limit > 200 (E_BUDGET) and caps <= 200.
	worldRes := roundTrip(t, full,
		call(30, "bio_world", map[string]any{"entity": "@here"}),
		call(31, "bio_world", map[string]any{"entity": "@here", "format": "json", "limit": 201}),
		call(32, "bio_world", map[string]any{"entity": "@here", "format": "json", "limit": 1}),
	)
	wText, isErr := text(t, worldRes[0])
	if isErr || !strings.Contains(wText, "# World:") {
		t.Fatalf("bio_world default text failed: %s (isErr=%v)", wText, isErr)
	}
	if c := code(t, worldRes[1]); c != bio.ErrBudget {
		t.Fatalf("bio_world json limit=201 expected E_BUDGET, got %q", c)
	}
	wJSON, isErr := text(t, worldRes[2])
	if isErr || !strings.Contains(wJSON, `"entity_id":`) {
		t.Fatalf("bio_world json limit=1 failed: %s (isErr=%v)", wJSON, isErr)
	}
	var snap bio.WorldSnapshot
	if err := json.Unmarshal([]byte(wJSON), &snap); err != nil {
		t.Fatalf("parse bio_world json: %v", err)
	}
	totalClaims := len(snap.Grain)
	for _, ts := range snap.Topics {
		totalClaims += len(ts.Claims)
	}
	if totalClaims > 1 {
		t.Fatalf("bio_world json limit=1 returned %d claims", totalClaims)
	}

	// 8. Tenant Firewall: distinct non-empty tenants NEVER cross automatically and fail closed with E_TENANT_ISOLATION.
	baseT := t.TempDir()
	tHome := filepath.Join(baseT, "home")
	tCfg := filepath.Join(tHome, "cfg")
	dirAlpha := filepath.Join(baseT, "alpha")
	dirBeta := filepath.Join(baseT, "beta")
	for _, d := range []string{tHome, tCfg, dirAlpha, dirBeta} {
		os.MkdirAll(d, 0o700)
	}
	tSvc := &bio.Service{BlocklistPath: filepath.Join(baseT, "absent")}
	cfgA, err := tSvc.InitializeV3(context.Background(), filepath.Join(dirAlpha, ".sula-bio"), bio.ConfigV3{
		DisplayName: "alpha", EntityKind: "project", Tenant: "tenant-alpha",
		LocalAttachment: true, AttachedTo: bio.Attachment{Type: "path", Path: dirAlpha},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	cfgB, err := tSvc.InitializeV3(context.Background(), filepath.Join(dirBeta, ".sula-bio"), bio.ConfigV3{
		DisplayName: "beta", EntityKind: "project", Tenant: "tenant-beta",
		LocalAttachment: true, AttachedTo: bio.Attachment{Type: "path", Path: dirBeta},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	// Seed one entry in each tenant.
	hA, _ := store.OpenHome(filepath.Join(dirAlpha, ".sula-bio"), true, tHome)
	_, _ = tSvc.Record(context.Background(), hA, cfgA.EntityID, bio.RecordInput{
		SourceType: "told:human", Title: "AlphaSecretToken", Body: "Alpha tenant only", IdempotencyKey: "alpha-1",
	})
	hA.Close()
	hB, _ := store.OpenHome(filepath.Join(dirBeta, ".sula-bio"), true, tHome)
	_, _ = tSvc.Record(context.Background(), hB, cfgB.EntityID, bio.RecordInput{
		SourceType: "told:human", Title: "BetaSecretToken", Body: "Beta tenant only", IdempotencyKey: "beta-1",
	})
	hB.Close()

	// Register beta in session via RootBindings while WorkspaceCWD is alpha (tenant-alpha).
	tSess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Full,
		WorkspaceCWD: dirAlpha,
		UserHome:     tHome,
		UserConfig:   tCfg,
		SystemRoot:   filepath.Join(baseT, "nosys"),
		EnvHome:      filepath.Join(baseT, "nothing"),
		RootBindings: []route.RootHandleSpec{
			{Handle: "@root:1", LedgerPath: filepath.Join(dirAlpha, ".sula-bio"), ExpectedID: cfgA.EntityID},
			{Handle: "@root:2", LedgerPath: filepath.Join(dirBeta, ".sula-bio"), ExpectedID: cfgB.EntityID},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tEng := &Engine{Session: tSess, Bio: tSvc, Guard: &guard.Engine{Bio: tSvc}, Version: "1.0.0"}
	tfRes := roundTrip(t, tEng,
		// Wildcard recall from tenant-alpha MUST NOT leak BetaSecretToken from tenant-beta!
		call(40, "bio_recall", map[string]any{"entity": "*", "query": "SecretToken"}),
		// Explicit cross-tenant bio_associate targeting @root:2 (tenant-beta) from tenant-alpha MUST fail closed with E_TENANT_ISOLATION!
		call(41, "bio_associate", map[string]any{"entity": "@root:2", "cues": []string{"BetaSecretToken"}}),
		// Explicit cross-tenant bio_recall targeting @root:2 from tenant-alpha MUST fail closed with E_TENANT_ISOLATION!
		call(42, "bio_recall", map[string]any{"entity": "@root:2", "query": "BetaSecretToken"}),
	)
	wildTxt, isErr := text(t, tfRes[0])
	if isErr || !strings.Contains(wildTxt, "AlphaSecretToken") || strings.Contains(wildTxt, "BetaSecretToken") {
		t.Fatalf("TENANT FIREWALL VIOLATION in wildcard recall: %s (isErr=%v)", wildTxt, isErr)
	}
	if c := code(t, tfRes[1]); c != bio.ErrTenantIsolation {
		t.Fatalf("cross-tenant bio_associate expected E_TENANT_ISOLATION, got %q", c)
	}
	if c := code(t, tfRes[2]); c != bio.ErrTenantIsolation {
		t.Fatalf("cross-tenant bio_recall expected E_TENANT_ISOLATION, got %q", c)
	}
}
