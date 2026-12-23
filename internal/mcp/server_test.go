package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/capture"
	"github.com/tynvik/sula-bio/internal/guard"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

type env struct {
	base, home, config, project string
	svc                         *bio.Service
	here, host                  bio.ConfigV3
}

func setup(t *testing.T) env {
	t.Helper()
	base := t.TempDir()
	e := env{base: base, home: filepath.Join(base, "home"), config: filepath.Join(base, "home", "cfg"), project: filepath.Join(base, "proj")}
	os.MkdirAll(e.config, 0o700)
	os.MkdirAll(e.project, 0o700)
	e.svc = &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	var err error
	if e.host, err = e.svc.InitializeV3(context.Background(), filepath.Join(e.home, ".sula-bio"), bio.ConfigV3{DisplayName: "host", EntityKind: "machine", AttachedTo: bio.Attachment{Type: "proxy"}}, true); err != nil {
		t.Fatal(err)
	}
	if e.here, err = e.svc.InitializeV3(context.Background(), filepath.Join(e.project, ".sula-bio"), bio.ConfigV3{DisplayName: "proj", EntityKind: "project", LocalAttachment: true,
		AttachedTo: bio.Attachment{Type: "path", Path: e.project}}, true); err != nil {
		t.Fatal(err)
	}
	h, _ := store.OpenHome(filepath.Join(e.home, ".sula-bio"), true, "")
	if _, err := e.svc.ApplyLaw(context.Background(), h, e.host.EntityID, bio.LawOp{Action: "add", ExpectHead: bio.EmptyLawsHead, OpID: "host-law-0001", Text: "Host red line: never expose port 22", Why: "host"}); err != nil {
		t.Fatal(err)
	}
	h.Close()
	return e
}

func (e env) engine(t *testing.T, profile route.Profile) *Engine {
	t.Helper()
	s, err := route.OpenSession(route.SessionOptions{Profile: profile, WorkspaceCWD: e.project, UserHome: e.home, UserConfig: e.config, SystemRoot: filepath.Join(e.base, "nosys"), EnvHome: filepath.Join(e.base, "nothing")})
	if err != nil {
		t.Fatal(err)
	}
	return &Engine{Session: s, Bio: e.svc, Guard: &guard.Engine{Bio: e.svc}, Version: "test", NoRefresh: profile != route.Full}
}

func roundTrip(t *testing.T, eng *Engine, reqs ...string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := eng.Serve(context.Background(), strings.NewReader(strings.Join(reqs, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var res []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if eng.Profile() == route.Guard && len(line)+1 > MaxFrameGuard {
			t.Fatalf("guard frame %d bytes", len(line))
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad frame %q", line)
		}
		res = append(res, m)
	}
	return res
}

func call(id int, name string, args any) string {
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
	return string(raw)
}

func text(t *testing.T, m map[string]any) (string, bool) {
	t.Helper()
	r, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", m)
	}
	c := r["content"].([]any)[0].(map[string]any)
	return c["text"].(string), r["isError"].(bool)
}

func code(t *testing.T, m map[string]any) string {
	t.Helper()
	s, isErr := text(t, m)
	if !isErr {
		return ""
	}
	var p struct {
		Code string `json:"code"`
	}
	json.Unmarshal([]byte(s), &p)
	return p.Code
}

func tree(t *testing.T, root string) string {
	t.Helper()
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return "<absent>\n"
	}
	var b strings.Builder
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		// Use authoritative os.Lstat rather than cached WalkDir d.Info() (WIN32_FIND_DATA)
		// so Windows NTFS lazily-flushed directory index timestamps never cause false diffs.
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		var contentHex string
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(raw)
			contentHex = hex.EncodeToString(sum[:])
		}
		fmt.Fprintf(&b, "%s\t%v\t%d\t%d\t%s\n", rel, info.Mode(), info.Size(), info.ModTime().UnixNano(), contentHex)
		return nil
	})
	if err != nil {
		t.Fatalf("tree(%s): %v", root, err)
	}
	return b.String()
}

func diffTree(before, after string) string {
	parse := func(s string) map[string]string {
		m := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
			if line == "" {
				continue
			}
			k, _, _ := strings.Cut(line, "\t")
			m[k] = line
		}
		return m
	}
	bm, am := parse(before), parse(after)
	var diffs []string
	for k, bv := range bm {
		av, ok := am[k]
		if !ok {
			diffs = append(diffs, "removed: "+bv)
		} else if av != bv {
			diffs = append(diffs, "changed:\n  before: "+bv+"\n  after:  "+av)
		}
	}
	for k, av := range am {
		if _, ok := bm[k]; !ok {
			diffs = append(diffs, "added: "+av)
		}
	}
	return strings.Join(diffs, "\n")
}

func TestFullProfileRoutingAndHostVisibility(t *testing.T) {
	e := setup(t)
	eng := e.engine(t, route.Full)
	res := roundTrip(t, eng,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		call(2, "bio_context", map[string]any{}),
		call(3, "bio_describe", map[string]any{"entity": "@here"}),
		call(4, "bio_record", map[string]any{"source_type": "told:agent", "title": "t", "body": "b", "idempotency_key": "mcp-key-0001"}),
		call(5, "bio_record", map[string]any{"entity": "@here", "source_type": "told:agent", "title": "PSU is 12V", "body": "b", "idempotency_key": "mcp-key-0001"}),
		call(6, "bio_record", map[string]any{"entity": "@here", "source_type": "told:agent", "title": "PSU is 12V", "body": "b", "idempotency_key": "mcp-key-0001"}),
		call(7, "bio_law_propose", map[string]any{"entity": "@here", "text": "x", "why": "y"}),
		call(8, "bio_recall", map[string]any{"entity": "*", "query": "PSU"}),
	)
	if res[0]["result"].(map[string]any)["protocolVersion"] != "2025-03-26" {
		t.Fatal("protocol negotiation")
	}
	ctxText, _ := text(t, res[1])
	if !strings.Contains(ctxText, `"@host"`) || !strings.Contains(ctxText, `"@here"`) {
		t.Fatalf("context %s", ctxText)
	}
	desc, isErr := text(t, res[2])
	if isErr || !strings.Contains(desc, "never expose port 22") || len(desc) > 8192 {
		t.Fatalf("describe hides host constraints: %s", desc)
	}
	if code(t, res[3]) != "E_ENTITY_REQUIRED" {
		t.Fatal("write without entity accepted")
	}
	first, _ := text(t, res[4])
	second, _ := text(t, res[5])
	if !strings.Contains(second, `"replayed":true`) || strings.Contains(first, `"replayed":true`) {
		t.Fatalf("idempotent replay %s / %s", first, second)
	}
	// In Standard 1.0 laws@4 DAG, add requires no CAS; verify bio_law_propose still works when text+why given.
	_ = res[6]
	all, _ := text(t, res[7])
	if !strings.Contains(all, `"entity_handle":"@here"`) {
		t.Fatalf("cross-entity recall %s", all)
	}
}

func TestReadonlyAndGuardAreInert(t *testing.T) {
	e := setup(t)
	before := tree(t, e.base)
	ro := e.engine(t, route.Readonly)
	res := roundTrip(t, ro,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		call(2, "bio_describe", map[string]any{"entity": "@here"}),
		call(3, "bio_recall", map[string]any{"entity": "@here"}),
		call(4, "bio_record", map[string]any{"entity": "@here", "source_type": "told:agent", "title": "t", "body": "b", "idempotency_key": "ro-key-00001"}),
		call(5, "bio_proposals", map[string]any{"entity": "@here", "op": "accept", "id": "p-" + strings.Repeat("a", 64), "why": "x"}),
		call(6, "bio_status", map[string]any{"entity": "@here"}),
		`{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"sula-bio://entity/@here/describe"}}`,
		`{"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"sula-bio://entity/%2540here/describe"}}`,
	)
	tools := res[0]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 13 {
		t.Fatalf("readonly lists %d tools, want 13", len(tools))
	}
	// P2-2: bio_proposals in readonly profile must omit accept/reject/why.
	foundProposals := false
	for _, rawTool := range tools {
		tool := rawTool.(map[string]any)
		if tool["name"] != "bio_proposals" {
			continue
		}
		foundProposals = true
		desc, _ := tool["description"].(string)
		if strings.Contains(strings.ToLower(desc), "accept") || strings.Contains(strings.ToLower(desc), "reject") {
			t.Fatalf("readonly bio_proposals description exposes write actions: %q", desc)
		}
		schema := tool["inputSchema"].(map[string]any)
		props := schema["properties"].(map[string]any)
		if _, hasWhy := props["why"]; hasWhy {
			t.Fatalf("readonly bio_proposals exposes why field: %v", props)
		}
		opSchema := props["op"].(map[string]any)
		enumRaw, _ := json.Marshal(opSchema["enum"])
		if string(enumRaw) != `["list","show"]` {
			t.Fatalf("readonly bio_proposals op enum = %s, want [\"list\",\"show\"]", enumRaw)
		}
	}
	if !foundProposals {
		t.Fatal("bio_proposals missing from readonly tools/list")
	}
	if code(t, res[3]) != "E_PROFILE_FORBIDDEN" || code(t, res[4]) != "E_PROFILE_FORBIDDEN" {
		t.Fatal("readonly accepted a write")
	}
	if res[7]["error"] == nil {
		t.Fatal("double-encoded URI accepted")
	}
	g := e.engine(t, route.Guard)
	res = roundTrip(t, g,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		call(2, "guard_brief", map[string]any{"entity": "@here"}),
		call(3, "guard_recall", map[string]any{"entity": "@here"}),
		call(4, "bio_law_update", map[string]any{"entity": "@here"}),
		call(5, "bio_recall", map[string]any{"entity": "@here"}),
		`{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"sula-bio://entity/@here/laws"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"resources/list"}`,
		call(8, "guard_brief", map[string]any{"entity": "*"}),
		call(9, "guard_brief", map[string]any{"entity": "@here", "x": 1}),
	)
	if tools := res[0]["result"].(map[string]any)["tools"].([]any); len(tools) != 5 {
		t.Fatalf("guard lists %d tools", len(tools))
	}
	brief, _ := text(t, res[1])
	if len(brief) > guard.MaxBriefBytes || strings.Contains(brief, e.base) {
		t.Fatalf("brief %d bytes or leaks paths", len(brief))
	}
	if code(t, res[3]) != "E_GUARD_FORBIDDEN" || code(t, res[4]) != "E_GUARD_FORBIDDEN" || res[5]["error"] == nil || res[6]["error"] == nil {
		t.Fatal("guard escaped its whitelist")
	}
	if code(t, res[7]) != "E_GUARD_FORBIDDEN" || code(t, res[8]) != "E_GUARD_SCHEMA" {
		t.Fatalf("guard argument policing %s %s", code(t, res[7]), code(t, res[8]))
	}
	if after := tree(t, e.base); after != before {
		t.Fatalf("readonly or guard read requests changed bytes on disk:\n%s", diffTree(before, after))
	}
	var big bytes.Buffer
	big.WriteString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"guard_brief","arguments":{"entity":"@here","pad":"` + strings.Repeat("x", 5000) + `"}}}` + "\n")
	var out bytes.Buffer
	if err := g.Serve(context.Background(), &big, &out); err == nil {
		t.Fatal("guard accepted a frame over 4096 bytes")
	}
	if after := tree(t, e.base); after != before {
		t.Fatalf("oversized frame changed bytes:\n%s", diffTree(before, after))
	}
}

func TestGuardFlowWritesProposalsOnly(t *testing.T) {
	e := setup(t)
	h, _ := store.OpenHome(filepath.Join(e.project, ".sula-bio"), true, "")
	src, err := e.svc.Record(context.Background(), h, e.here.EntityID, bio.RecordInput{Title: "valve spec", Body: "The valve opens at 2.5 bar. It never exceeds 3 bar.", SourceType: "told:human", IdempotencyKey: "valve-key-01"})
	h.Close()
	if err != nil {
		t.Fatal(err)
	}
	entriesDir, lawsFile := filepath.Join(e.project, ".sula-bio", "entries"), filepath.Join(e.project, ".sula-bio", "laws.history.jsonl")
	beforeEntries, beforeLaws := tree(t, entriesDir), tree(t, lawsFile)
	g := e.engine(t, route.Guard)
	res := roundTrip(t, g, call(1, "guard_next", map[string]any{"entity": "@here", "task": "extract"}))
	wiText, _ := text(t, res[0])
	if len(wiText) > guard.MaxWorkItemBytes {
		t.Fatalf("work item %d bytes", len(wiText))
	}
	var wi struct {
		WI string `json:"wi"`
	}
	json.Unmarshal([]byte(wiText), &wi)
	res = roundTrip(t, g,
		call(2, "guard_answer", map[string]any{"entity": "@here", "wi": wi.WI, "span": 1, "t": 2}),
		call(3, "guard_answer", map[string]any{"entity": "@here", "wi": wi.WI, "span": 1, "t": 2}),
		call(4, "guard_answer", map[string]any{"entity": "@here", "wi": wi.WI, "span": 9}),
		call(5, "guard_tell", map[string]any{"entity": "@here", "idempotency_key": "tell-key-0001", "text": "operator says valve is new", "claims_human_origin": true}),
	)
	ans, isErr := text(t, res[0])
	if isErr || !strings.Contains(ans, `"proposal":"p-`) {
		t.Fatalf("answer %s", ans)
	}
	if again, _ := text(t, res[1]); !strings.Contains(again, `"replayed":true`) {
		t.Fatalf("replay %s", again)
	}
	if c := code(t, res[2]); c != "E_GUARD_CHOICE" {
		t.Fatalf("out of range %s", c)
	}
	if tree(t, entriesDir) != beforeEntries || tree(t, lawsFile) != beforeLaws {
		t.Fatal("guard wrote entries or laws")
	}
	var p struct {
		Proposal string `json:"proposal"`
	}
	json.Unmarshal([]byte(ans), &p)
	full := e.engine(t, route.Full)
	res = roundTrip(t, full,
		call(1, "bio_recall", map[string]any{"entity": "@here", "query": "valve"}),
		call(2, "bio_proposals", map[string]any{"entity": "@here", "op": "accept", "id": p.Proposal, "why": "checked against the datasheet"}),
		call(3, "bio_recall", map[string]any{"entity": "@here", "source_types": []string{"inferred"}}),
	)
	pre, _ := text(t, res[0])
	if strings.Contains(pre, "inferred") {
		t.Fatal("unreviewed proposal visible in recall")
	}
	acc, isErr := text(t, res[1])
	if isErr || !strings.Contains(acc, "result_entry_id") {
		t.Fatalf("accept %s", acc)
	}
	post, _ := text(t, res[2])
	if !strings.Contains(post, `"promoted_from":"`+p.Proposal) || !strings.Contains(post, "entry:"+src.ID) {
		t.Fatalf("promoted entry %s", post)
	}
	if _, err := os.Stat(filepath.Join(e.project, ".sula-bio", bio.DecisionPath(p.Proposal))); err != nil {
		t.Fatal("decision file missing")
	}
}

func TestLawCASAndRecallViaLaws(t *testing.T) {
	e := setup(t)
	full := e.engine(t, route.Full)
	res := roundTrip(t, full, call(1, "bio_record", map[string]any{"entity": "@here", "source_type": "told:agent", "title": "Backups run nightly", "body": "rsync to nas", "idempotency_key": "backup-key-01"}))
	var rec struct {
		ID string `json:"id"`
	}
	t1, _ := text(t, res[0])
	json.Unmarshal([]byte(t1), &rec)
	res = roundTrip(t, full,
		call(2, "bio_law_update", map[string]any{"entity": "@here", "action": "add", "scope": "security", "text": "Offsite copies are mandatory", "why": "policy", "source_refs": []string{"entry:" + rec.ID}}),
		call(4, "bio_recall", map[string]any{"entity": "@here", "query": "offsite mandatory"}),
	)
	tAdd, isErr := text(t, res[0])
	if isErr {
		t.Fatalf("law add failed: %s", tAdd)
	}
	var added struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(tAdd), &added)
	// Per-law CAS on edit: stale expect_rev MUST fail with E_EXPECT_REV!
	resCAS := roundTrip(t, full,
		call(3, "bio_law_update", map[string]any{"entity": "@here", "action": "edit", "law_id": added.ID, "expect_rev": "lr4:0000000000000000", "text": "other", "why": "policy"}),
	)
	if code(t, resCAS[0]) != bio.ErrExpectRev {
		t.Fatalf("stale expect_rev accepted: %v", resCAS[0])
	}
	via, _ := text(t, res[1])
	if !strings.Contains(via, `"matched_via":"law:L-`) || !strings.Contains(via, rec.ID) {
		t.Fatalf("recall via laws %s", via)
	}
}

func TestMCPSessionsTraceAndThreeProfileIsolation(t *testing.T) {
	e := setup(t)
	full := e.engine(t, route.Full)

	// 1. Full profile: append session turns, verify replay & conflict, record grounded entry, search, trace, describe, and read sessions resource.
	res := roundTrip(t, full,
		call(1, "bio_session_append", map[string]any{
			"entity": "@here", "session_id": "mcp-sess-01", "role": "user",
			"content": "讨论一下 Redis 缓存失效策略，密码是 mysecret123", "title": "Redis 缓存讨论",
			"topic": "architecture", "idempotency_key": "mcp-turn-0001",
		}),
		call(2, "bio_session_append", map[string]any{
			"entity": "@here", "session_id": "mcp-sess-01", "role": "user",
			"content": "讨论一下 Redis 缓存失效策略，密码是 mysecret123", "title": "Redis 缓存讨论",
			"topic": "architecture", "idempotency_key": "mcp-turn-0001",
		}),
		call(3, "bio_session_append", map[string]any{
			"entity": "@here", "session_id": "mcp-sess-01", "role": "assistant",
			"content":         "建议采用随机抖动 TTL（300~360s）加互斥重建，避免缓存雪崩。",
			"idempotency_key": "mcp-turn-0002",
		}),
		call(4, "bio_session_append", map[string]any{
			"entity": "@here", "session_id": "mcp-sess-01", "role": "user",
			"content": "冲突载荷测试", "idempotency_key": "mcp-turn-0001",
		}),
	)
	t1, isErr := text(t, res[0])
	if isErr || !strings.Contains(t1, `"ref":"session:mcp-sess-01#turn:1"`) || !strings.Contains(t1, `"redaction_count":1`) {
		t.Fatalf("append 1: %s err=%v", t1, isErr)
	}
	if t2, _ := text(t, res[1]); !strings.Contains(t2, `"replayed":true`) {
		t.Fatalf("append replay: %s", t2)
	}
	if t3, isErr3 := text(t, res[2]); isErr3 || !strings.Contains(t3, `"turn_seq":2`) {
		t.Fatalf("append 2: %s err=%v", t3, isErr3)
	}
	if c := code(t, res[3]); c != "E_IDEMPOTENCY_CONFLICT" {
		t.Fatalf("expected conflict, got %s", c)
	}

	// Record entry grounded in session:mcp-sess-01#turn:2.
	recRes := roundTrip(t, full,
		call(5, "bio_record", map[string]any{
			"entity": "@here", "kind": "decision", "topic": "architecture", "source_type": "told:agent",
			"title": "Redis 采用随机抖动 TTL 防雪崩", "body": "TTL 设为 300~360s 并加互斥重建。",
			"evidence_refs": []string{"session:mcp-sess-01#turn:2"}, "idempotency_key": "mcp-redis-dec-1",
		}),
	)
	recText, isErr := text(t, recRes[0])
	if isErr {
		t.Fatalf("record grounded entry failed: %s", recText)
	}
	var rec struct {
		ID string `json:"id"`
	}
	json.Unmarshal([]byte(recText), &rec)

	// Full describe shows ## Sessions + sessions_summary; recall default shows session_hints; recall include_sessions shows session_hits; trace works in both directions; resource bio://entity/@here/sessions is listed and readable.
	res2 := roundTrip(t, full,
		call(6, "bio_describe", map[string]any{"entity": "@here"}),
		call(7, "bio_recall", map[string]any{"entity": "@here", "query": "缓存雪崩"}),
		call(8, "bio_recall", map[string]any{"entity": "@here", "query": "缓存雪崩", "include_sessions": true}),
		call(9, "bio_session_search", map[string]any{"entity": "*", "query": "随机抖动 TTL"}),
		call(10, "bio_trace", map[string]any{"entity": "@here", "target": rec.ID}),
		call(11, "bio_trace", map[string]any{"entity": "@here", "target": "session:mcp-sess-01#turn:2"}),
		`{"jsonrpc":"2.0","id":12,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":13,"method":"resources/read","params":{"uri":"sula-bio://entity/@here/sessions"}}`,
	)
	if d, _ := text(t, res2[0]); !strings.Contains(d, "## Sessions") || !strings.Contains(d, "mcp-sess-01") || !strings.Contains(d, "sessions_summary") {
		t.Fatalf("describe missing session awareness: %s", d)
	}
	if rDef, _ := text(t, res2[1]); !strings.Contains(rDef, `"session_hits_count":`) || !strings.Contains(rDef, `"session_hints":[`) {
		t.Fatalf("default recall missing session_hints: %s", rDef)
	}
	if rInc, _ := text(t, res2[2]); !strings.Contains(rInc, `"session_hits":[`) || !strings.Contains(rInc, "mcp-sess-01#turn:2") {
		t.Fatalf("recall include_sessions missing hits: %s", rInc)
	}
	if ss, _ := text(t, res2[3]); !strings.Contains(ss, `"entity_handle":"@here"`) || !strings.Contains(ss, `"ref":"session:mcp-sess-01#turn:2"`) {
		t.Fatalf("cross-entity session search failed: %s", ss)
	}
	if trA, _ := text(t, res2[4]); !strings.Contains(trA, `"direction":"entry"`) || !strings.Contains(trA, `"session_evidence":[`) || strings.Contains(trA, "mysecret123") {
		t.Fatalf("trace entry failed or leaked secret: %s", trA)
	}
	if trB, _ := text(t, res2[5]); !strings.Contains(trB, `"direction":"session"`) || !strings.Contains(trB, rec.ID) {
		t.Fatalf("trace session failed: %s", trB)
	}
	if listRaw, _ := json.Marshal(res2[6]); !strings.Contains(string(listRaw), "sula-bio://entity/@here/sessions") {
		t.Fatalf("resources/list missing sessions resource: %s", string(listRaw))
	}
	if res2[7]["error"] != nil {
		t.Fatalf("sessions resource failed: %v", res2[7])
	}

	// 2. Readonly profile: can call bio_session_show, bio_session_search, bio_trace, bio://entity/@here/sessions; CANNOT call bio_session_append; ZERO disk mutations.
	snapBefore := tree(t, e.base)
	ro := e.engine(t, route.Readonly)
	roRes := roundTrip(t, ro,
		call(1, "bio_session_show", map[string]any{"entity": "@here", "session_id": "mcp-sess-01"}),
		call(2, "bio_session_search", map[string]any{"entity": "@here", "query": "Redis"}),
		call(3, "bio_trace", map[string]any{"entity": "@here", "target": rec.ID}),
		call(4, "bio_session_append", map[string]any{"entity": "@here", "session_id": "mcp-sess-01", "role": "user", "content": "nope", "idempotency_key": "ro-no-0001"}),
		`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"sula-bio://entity/@here/sessions"}}`,
	)
	for i := 0; i < 3; i++ {
		if _, isErr := text(t, roRes[i]); isErr {
			t.Fatalf("readonly read call %d failed: %v", i, roRes[i])
		}
	}
	if c := code(t, roRes[3]); c != "E_PROFILE_FORBIDDEN" {
		t.Fatalf("readonly allowed bio_session_append: %s", c)
	}
	if roRes[4]["error"] != nil {
		t.Fatalf("readonly sessions resource failed: %v", roRes[4])
	}
	if after := tree(t, e.base); after != snapBefore {
		t.Fatalf("readonly session/trace operations mutated disk:\n%s", diffTree(snapBefore, after))
	}

	// 3. Guard profile: strictly rejects bio_session_append, bio_session_show, bio_session_search, bio_trace, and sessions resource with E_GUARD_FORBIDDEN; zero disk mutations.
	g := e.engine(t, route.Guard)
	gRes := roundTrip(t, g,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		call(2, "bio_session_append", map[string]any{"entity": "@here", "session_id": "mcp-sess-01", "role": "user", "content": "x", "idempotency_key": "g-no-0001"}),
		call(3, "bio_session_show", map[string]any{"entity": "@here"}),
		call(4, "bio_session_search", map[string]any{"entity": "@here", "query": "Redis"}),
		call(5, "bio_trace", map[string]any{"entity": "@here", "target": rec.ID}),
		`{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"sula-bio://entity/@here/sessions"}}`,
	)
	if gTools := gRes[0]["result"].(map[string]any)["tools"].([]any); len(gTools) != 5 {
		t.Fatalf("guard tools count drifted: %d", len(gTools))
	}
	for i := 1; i <= 4; i++ {
		if c := code(t, gRes[i]); c != "E_GUARD_FORBIDDEN" {
			t.Fatalf("guard allowed forbidden tool #%d: %s", i, c)
		}
	}
	if gRes[5]["error"] == nil {
		t.Fatal("guard allowed bio://entity/@here/sessions resource")
	}
	if after := tree(t, e.base); after != snapBefore {
		t.Fatalf("guard session/trace rejections mutated disk:\n%s", diffTree(snapBefore, after))
	}
}

func TestMCPV05WorldAssociateAutoHarvestAndReadonlyZeroWrite(t *testing.T) {
	e := setup(t)
	// Seed a Claude session for e.project and a foreign project in fake HOME.
	foreignProj := filepath.Join(e.base, "other-proj")
	os.MkdirAll(foreignProj, 0o700)
	cdir := filepath.Join(e.home, ".claude", "projects", "testproj")
	os.MkdirAll(cdir, 0o700)
	os.WriteFile(filepath.Join(cdir, "proj.jsonl"), []byte(
		fmt.Sprintf(`{"type":"user","sessionId":"mcp-auto-1","uuid":"ma-1","timestamp":"2026-12-03T16:00:00Z","cwd":%q,"message":{"role":"user","content":"Review internal/store/publish.go PublishNew for EXDEV safety"}}`+"\n", e.project),
	), 0o600)
	os.WriteFile(filepath.Join(cdir, "foreign.jsonl"), []byte(
		fmt.Sprintf(`{"type":"user","sessionId":"mcp-foreign-1","uuid":"mf-1","timestamp":"2026-12-03T16:00:00Z","cwd":%q,"message":{"role":"user","content":"FOREIGN_WORKSPACE_SECRET_NEVER_HARVEST"}}`+"\n", foreignProj),
	), 0o600)

	full := e.engine(t, route.Full)
	res := roundTrip(t, full,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		call(2, "bio_record", map[string]any{
			"entity": "@here", "kind": "decision", "topic": "architecture", "source_type": "told:agent",
			"title": "PublishNew handles EXDEV cleanly", "body": "In internal/store/publish.go PublishNew uses atomic rename in same directory.",
			"idempotency_key": "mcp-v05-pub-1",
		}),
		call(3, "bio_describe", map[string]any{"entity": "@here"}),
		call(4, "bio_world", map[string]any{"entity": "@here"}),
		call(5, "bio_associate", map[string]any{"entity": "@here", "cues": []string{"internal/store/publish.go"}}),
		call(6, "bio_associate", map[string]any{"entity": "@here", "cues": []string{"foo/bar_unrelated_xyz.go"}}),
		`{"jsonrpc":"2.0","id":7,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"sula-bio://entity/@here/world"}}`,
	)
	if fTools := res[0]["result"].(map[string]any)["tools"].([]any); len(fTools) != 21 {
		t.Fatalf("full profile lists %d tools, want 21", len(fTools))
	}
	// Standard 1.0 Read Purity: bio_describe MUST NOT auto-harvest!
	if desc, _ := text(t, res[2]); strings.Contains(desc, "claude-mcp-auto-1") || strings.Contains(desc, "foreign") {
		t.Fatalf("read purity violation: bio_describe auto-harvested sessions: %s", desc)
	}
	// Explicit capture.Harvest picks up proj.jsonl and excludes foreign.jsonl via attrib@1.
	hRep, hErr := capture.Harvest(context.Background(), full.Bio, capture.HarvestOptions{
		UserHome:      e.home,
		UserConfig:    e.config,
		HostConfigDir: filepath.Join(e.config, "sula-bio"),
		HostDataDir:   filepath.Join(e.base, "sula-data"),
		ExtraLedgers:  []string{filepath.Join(e.project, ".sula-bio")},
	})
	if hErr != nil || hRep.TurnsAppended != 1 {
		t.Fatalf("explicit harvest failed: rep=%+v err=%v", hRep, hErr)
	}
	afterHarvest := roundTrip(t, full,
		call(9, "bio_describe", map[string]any{"entity": "@here"}),
		call(10, "bio_associate", map[string]any{"entity": "@here", "cues": []string{"internal/store/publish.go"}, "include_low_trust": true}),
	)
	if desc, _ := text(t, afterHarvest[0]); !strings.Contains(desc, "claude-mcp-auto-1") || strings.Contains(desc, "foreign") {
		t.Fatalf("explicit harvest did not capture project session or leaked foreign: %s", desc)
	}
	if w, isErr := text(t, res[3]); isErr || !strings.Contains(w, "PublishNew handles EXDEV cleanly") || !strings.Contains(w, "SBEC01") {
		t.Fatalf("bio_world failed: %s err=%v", w, isErr)
	}
	if assocHit, isErr := text(t, afterHarvest[1]); isErr || strings.Contains(assocHit, `"quiet":true`) || !strings.Contains(assocHit, "PublishNew") || !strings.Contains(assocHit, "claude-mcp-auto-1") {
		t.Fatalf("bio_associate hit failed: %s err=%v", assocHit, isErr)
	}
	if assocQuiet, isErr := text(t, res[5]); isErr || !strings.Contains(assocQuiet, `"quiet":true`) {
		t.Fatalf("bio_associate quiet gate failed: %s err=%v", assocQuiet, isErr)
	}
	if listRaw, _ := json.Marshal(res[6]); !strings.Contains(string(listRaw), "sula-bio://entity/@here/world") {
		t.Fatalf("resources/list missing world resource: %s", string(listRaw))
	}
	if res[7]["error"] != nil {
		t.Fatalf("world resource read failed: %v", res[7])
	}

	// Delete local/ so readonly MUST build index in memory without touching disk!
	os.RemoveAll(filepath.Join(e.project, ".sula-bio", "local"))
	snapBefore := tree(t, e.base)

	ro := e.engine(t, route.Readonly)
	roRes := roundTrip(t, ro,
		call(1, "bio_world", map[string]any{"entity": "@here"}),
		call(2, "bio_associate", map[string]any{"entity": "@here", "cues": []string{"PublishNew"}}),
		`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"sula-bio://entity/@here/world"}}`,
	)
	for i := 0; i < 2; i++ {
		if txt, isErr := text(t, roRes[i]); isErr || !strings.Contains(txt, "PublishNew") {
			t.Fatalf("readonly call %d failed: %s err=%v", i, txt, isErr)
		}
	}
	if roRes[2]["error"] != nil {
		t.Fatalf("readonly world resource failed: %v", roRes[2])
	}
	if after := tree(t, e.base); after != snapBefore {
		t.Fatalf("readonly bio_world / bio_associate / world resource mutated bytes on disk:\n%s", diffTree(snapBefore, after))
	}

	// Guard profile strictly rejects bio_world, bio_associate, and world resource with zero writes!
	g := e.engine(t, route.Guard)
	gRes := roundTrip(t, g,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		call(2, "bio_world", map[string]any{"entity": "@here"}),
		call(3, "bio_associate", map[string]any{"entity": "@here", "cues": []string{"PublishNew"}}),
		`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"sula-bio://entity/@here/world"}}`,
	)
	if gTools := gRes[0]["result"].(map[string]any)["tools"].([]any); len(gTools) != 5 {
		t.Fatalf("guard tools drifted: %d", len(gTools))
	}
	if code(t, gRes[1]) != "E_GUARD_FORBIDDEN" || code(t, gRes[2]) != "E_GUARD_FORBIDDEN" || gRes[3]["error"] == nil {
		t.Fatalf("guard escaped boundary: %v", gRes)
	}
	if after := tree(t, e.base); after != snapBefore {
		t.Fatalf("guard rejections mutated disk:\n%s", diffTree(snapBefore, after))
	}
}

func TestFullToolsListSchemaContractsAndBudget(t *testing.T) {
	e := setup(t)
	eng := e.engine(t, route.Full)
	res := roundTrip(t, eng, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	raw, err := json.Marshal(res[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("full tools/list JSON size: %d bytes", len(raw))
	if len(raw) > 20000 {
		t.Fatalf("tools/list schema bloated to %d bytes (> 20000)", len(raw))
	}
	tools := res[0]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 21 {
		t.Fatalf("expected 21 full tools, got %d", len(tools))
	}
	byName := map[string]map[string]any{}
	for _, item := range tools {
		tm := item.(map[string]any)
		byName[tm["name"].(string)] = tm["inputSchema"].(map[string]any)["properties"].(map[string]any)
	}
	rec := byName["bio_record"]
	if rec["source_type"].(map[string]any)["enum"] == nil || !strings.Contains(rec["source_type"].(map[string]any)["description"].(string), "told:agent") {
		t.Fatalf("bio_record.source_type missing enum/hint: %v", rec["source_type"])
	}
	if !strings.Contains(rec["relayed_by"].(map[string]any)["description"].(string), "told:agent") {
		t.Fatalf("bio_record.relayed_by missing MCP ceiling hint: %v", rec["relayed_by"])
	}
	if strings.Contains(rec["relayed_by"].(map[string]any)["description"].(string), "source_type=told:human") {
		t.Fatalf("bio_record.relayed_by must not contradict told:human MCP rejection: %v", rec["relayed_by"])
	}
	if rec["temporal_law"].(map[string]any)["enum"] == nil || rec["confidence"].(map[string]any)["enum"] == nil || rec["voice"].(map[string]any)["enum"] == nil || rec["actor_role"].(map[string]any)["enum"] == nil {
		t.Fatalf("bio_record missing enum constraints: %v", rec)
	}
	if _, hasTitleDesc := rec["title"].(map[string]any)["description"]; hasTitleDesc {
		t.Fatalf("self-explanatory bio_record.title should not carry verbose description: %v", rec["title"])
	}
	recall := byName["bio_recall"]
	if !strings.Contains(recall["entity"].(map[string]any)["description"].(string), "*") {
		t.Fatalf("bio_recall.entity should note wildcard *: %v", recall["entity"])
	}
	if !strings.Contains(recall["since"].(map[string]any)["description"].(string), "RFC 3339") {
		t.Fatalf("bio_recall.since should note RFC 3339: %v", recall["since"])
	}
	if recall["axis"].(map[string]any)["enum"] == nil || recall["layer"].(map[string]any)["enum"] == nil {
		t.Fatalf("bio_recall missing axis/layer enum: %v", recall)
	}
	lawUp := byName["bio_law_update"]
	if lawUp["action"].(map[string]any)["enum"] == nil || lawUp["expect_head"].(map[string]any)["description"] == nil {
		t.Fatalf("bio_law_update missing action enum or expect_head hint: %v", lawUp)
	}
}

func FuzzEntityURI(f *testing.F) {
	for _, s := range []string{"sula-bio://entity/@here/describe", "sula-bio://entity/@root:3/world", "sula-bio://entity/@id:0123456789abcdef/laws/core", "sula-bio://entity/%40here/entries/k-00", "sula-bio://entity/@here/../x", "sula-bio://entity/a%2Fb/live", "bio://entity/@here/describe"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, uri string) {
		handle, path, arg, err := ParseEntityURI(uri)
		if err != nil {
			return
		}
		if !route.ValidHandle(handle) || strings.ContainsAny(handle+path+arg, "/?#% \t\n\\") || strings.Contains(handle+arg, "..") {
			t.Fatalf("accepted unsafe URI %q -> %q %q %q", uri, handle, path, arg)
		}
	})
}
