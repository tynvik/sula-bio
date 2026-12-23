package bio

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

func runPyVerifyLedger(t *testing.T, ledgerDir string) map[string]any {
	t.Helper()
	root := repoRootDir(t)
	scriptPath := filepath.Join(root, "verifiers", "python", "sbverify.py")
	runner := safeexec.SystemRunner{}
	out, err := runner.Run(context.Background(), safeexec.Request{
		Op:      safeexec.OpPythonVerifier,
		Args:    []string{scriptPath, "--ledger", ledgerDir},
		Timeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatalf("sbverify.py --ledger %s failed: %v\nstdout:\n%s\nstderr:\n%s", ledgerDir, err, string(out.Stdout), out.Stderr)
	}
	var res map[string]any
	if err := json.Unmarshal(out.Stdout, &res); err != nil {
		t.Fatalf("parse sbverify --ledger json: %v (%s)", err, string(out.Stdout))
	}
	return res
}

// TestWP3ComprehensiveCrossImplementationLedger mints a full-featured Standard 1.0
// ledger via Go APIs (FORMAT, entity@1, entry@4 state+grain+contested+GREASE+concepts+alias,
// laws@4 forked & resolved DAG, session-turn@2 multi-turn chain, and purged entry +
// purged session turn with erasure@1 tombstones) and verifies the independent Python
// Reader-L1 verifier (sbverify.py --ledger) passes with 0 errors.
func TestWP3ComprehensiveCrossImplementationLedger(t *testing.T) {
	base := t.TempDir()
	ledgerDir := filepath.Join(base, "proj", ".sula-bio")
	_ = os.MkdirAll(filepath.Dir(ledgerDir), 0o700)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	ctx := context.Background()

	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, Config{
		EntityKind:  "project",
		DisplayName: "wp3-cross-check",
	}, InitV3Options{NoGit: true, Tenant: "acme-labs"})
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	h, err := store.OpenHome(ledgerDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// 1. State entry with bilingual concepts, GREASE unknown envelope/content_meta fields, and invisible Unicode sanitization.
	eState, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		TemporalLaw:    "state",
		Topic:          "architecture",
		SubjectKey:     "storage.engine",
		Title:          "Adopt WAL journal\u200B for atomic writes",
		Body:           "All shared-plane writes stage through PrivateRoot/journal/.",
		SourceType:     "told:human",
		Concepts:       []string{"wal-journal", "原子写入"},
		IdempotencyKey: "wp3-state-1",
		ExtraEnvelope: map[string]any{
			"x-grease-wp3": "opaque-envelope-val",
		},
		ExtraContentMeta: map[string]any{
			"x-grease-meta": int64(42),
		},
	})
	if err != nil {
		t.Fatalf("record state: %v", err)
	}
	recState, err := ReadEntry(h.Root(), cfg, eState.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(recState.Normalized, "zero-width") {
		t.Fatalf("expected invisible Unicode normalization tag zero-width, got %v", recState.Normalized)
	}
	if recState.Envelope["x-grease-wp3"] != "opaque-envelope-val" {
		t.Fatalf("GREASE envelope field not preserved: %+v", recState.Envelope)
	}

	// 2. Concurrent unlinked state entry with same subject_key -> automatic Contested detection!
	_, err = svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		TemporalLaw:    "state",
		Topic:          "architecture",
		SubjectKey:     "storage.engine",
		Title:          "Direct rename without WAL",
		Body:           "Alternative proposal conflicting on storage.engine.",
		SourceType:     "told:agent",
		Concepts:       []string{"storage-engine"},
		IdempotencyKey: "wp3-state-2",
	})
	if err != nil {
		t.Fatalf("record competing state: %v", err)
	}

	// 3. Grain entry (ethos) + concept alias entry.
	_, err = svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "ethos",
		TemporalLaw:    "grain",
		Topic:          "design",
		Title:          "Single-crystal zero-dependency craft",
		Body:           "Pure Go standard library, zero external deps.",
		SourceType:     "told:human",
		Concepts:       []string{"single-crystal", "单晶体"},
		IdempotencyKey: "wp3-grain-1",
	})
	if err != nil {
		t.Fatalf("record grain: %v", err)
	}
	_, err = svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "fact",
		TemporalLaw:    "state",
		Topic:          "taxonomy",
		SubjectKey:     "concept.alias.wal-journal",
		Title:          "Alias wal-journal -> write-ahead-log",
		Body:           "alias: write-ahead-log\n",
		SourceType:     "told:human",
		IdempotencyKey: "wp3-alias-1",
	})
	if err != nil {
		t.Fatalf("record concept alias: %v", err)
	}

	// 4. Entry to be cryptographically purged with salted erasure-note@1.
	ePurge, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "fact",
		TemporalLaw:    "state",
		Topic:          "security",
		Title:          "Accidental secret entry",
		Body:           "Contains temporary value to be purged.",
		SourceType:     "told:agent",
		IdempotencyKey: "wp3-purge-entry-1",
	})
	if err != nil {
		t.Fatalf("record purgeable entry: %v", err)
	}

	// 5. Laws@4 DAG: add -> concurrent branch A & B (fork -> contested) -> resolve.
	lawAdd, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action: "add",
		Scope:  "core",
		Text:   "Never store raw keys in shared plane.",
		Why:    "baseline security law",
	})
	if err != nil {
		t.Fatalf("law add: %v", err)
	}
	ll0, err := ReadLawLedger(h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	rootEvHash := ll0.Laws[lawAdd.ID].Frontier[0]
	// Write two concurrent edit events sharing rootEvHash (simulating git merge of two branches).
	writeConcurrentLawEvent(t, h, cfg.EntityID, map[string]any{
		"at":          "2026-12-09T11:00:00Z",
		"by":          "actor:branch-a",
		"crit":        []any{},
		"entity_id":   cfg.EntityID,
		"format":      LawEventV4Format,
		"law_id":      lawAdd.ID,
		"op":          "edit",
		"parents":     []any{rootEvHash},
		"recorded_at": "2026-12-09T11:00:00Z",
		"scope":       "core",
		"text":        "Never store raw keys or salts in shared plane (branch A).",
		"why":         "branch A tightening",
	})
	writeConcurrentLawEvent(t, h, cfg.EntityID, map[string]any{
		"at":          "2026-12-09T11:05:00Z",
		"by":          "actor:branch-b",
		"crit":        []any{},
		"entity_id":   cfg.EntityID,
		"format":      LawEventV4Format,
		"law_id":      lawAdd.ID,
		"op":          "edit",
		"parents":     []any{rootEvHash},
		"recorded_at": "2026-12-09T11:05:00Z",
		"scope":       "core",
		"text":        "Never store plaintext secrets or tokens in shared plane (branch B).",
		"why":         "branch B tightening",
	})
	llFork, err := ReadLawLedger(h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if llFork.Laws[lawAdd.ID].Status != "contested" || len(llFork.Laws[lawAdd.ID].Frontier) != 2 {
		t.Fatalf("expected contested law frontier of 2, got %+v", llFork.Laws[lawAdd.ID])
	}
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action:  "resolve",
		LawID:   lawAdd.ID,
		Scope:   "core",
		Outcome: "active",
		Text:    "Never store plaintext secrets, raw keys, or unsalted hashes in shared plane.",
		Why:     "merged branch A and B",
		Parents: llFork.Laws[lawAdd.ID].Frontier,
	}); err != nil {
		t.Fatalf("law resolve: %v", err)
	}

	// 6. Session-turn@2 multi-turn chain (3 turns, purge turn #2).
	t1, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-wp3-cross", Role: "user", Content: "Start audit.", IdempotencyKey: "wp3-t1", Channel: "cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	t2, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-wp3-cross", Role: "assistant", Content: "Sensitive intermediate reply.", IdempotencyKey: "wp3-t2", Channel: "cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	t3, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-wp3-cross", Role: "user", Content: "Audit complete.", IdempotencyKey: "wp3-t3", Channel: "cli",
	})
	if err != nil || t1.TurnSeq != 1 || t2.TurnSeq != 2 || t3.TurnSeq != 3 {
		t.Fatalf("session turns: %+v %+v %+v %v", t1, t2, t3, err)
	}

	// 7. Cryptographically purge both ePurge (shared plane) and t2 (private plane).
	pRes, err := svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
		EntryIDs:    []string{ePurge.ID},
		TurnIDs:     []string{t2.TurnID},
		ReasonClass: "secret_leak",
		By:          "actor:owner",
		Note:        "Purged temporary test fixture secret.",
	})
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if len(pRes.PurgedEntries) != 1 || len(pRes.PurgedTurns) != 1 || pRes.SharedTombstone == "" || pRes.PrivateTombstone == "" {
		t.Fatalf("unexpected purge result: %+v", pRes)
	}

	// 8. Cross-verify with independent Python Reader-L1 verifier (sbverify.py --ledger)!
	pyRes := runPyVerifyLedger(t, ledgerDir)
	if pyRes["entity_id"] != cfg.EntityID {
		t.Fatalf("sbverify entity_id=%v want %s", pyRes["entity_id"], cfg.EntityID)
	}
	if int(pyRes["entries"].(float64)) != 6 { // tenant + 2 state + grain + alias + purged
		t.Fatalf("sbverify entries=%v want 6 (%+v)", pyRes["entries"], pyRes)
	}
	if int(pyRes["contested"].(float64)) != 2 {
		t.Fatalf("sbverify contested=%v want 2 (%+v)", pyRes["contested"], pyRes)
	}
	if int(pyRes["laws"].(float64)) != 1 {
		t.Fatalf("sbverify laws=%v want 1 (%+v)", pyRes["laws"], pyRes)
	}
	if int(pyRes["session_turns"].(float64)) != 3 {
		t.Fatalf("sbverify session_turns=%v want 3 (%+v)", pyRes["session_turns"], pyRes)
	}
	t.Logf("sbverify.py --ledger PASS: %+v", pyRes)
}

func writeConcurrentLawEvent(t *testing.T, h *store.Home, entityID string, ev map[string]any) string {
	t.Helper()
	canon, err := MarshalJCS(ev, true)
	if err != nil {
		t.Fatal(err)
	}
	eh := "sha256:" + DomainSHA256Hex(DomainLawEvent, canon)
	wrapper := map[string]any{
		"event":      ev,
		"event_hash": eh,
	}
	raw, err := MarshalJCS(wrapper, true)
	if err != nil {
		t.Fatal(err)
	}
	rel := LawEventRelPath(eh)
	full := filepath.Join(h.Path(), filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return eh
}

// TestWP3SevenThousandGrainSBEC01WaterfallBudget populates 7,000 grain entries
// alongside active Contested entries and Standing Laws, warms SBEC01, and proves:
//   - Warm world completes in < 200ms (non-race)
//   - Output strictly obeys the byte budget
//   - 100% of Contested items and Standing Laws survive intact ahead of Grain
//   - Truncated Grain section emits "+<N> more" and a working pagination cursor.
func TestWP3SevenThousandGrainSBEC01WaterfallBudget(t *testing.T) {
	base := t.TempDir()
	ledgerDir := filepath.Join(base, "scale7k", ".sula-bio")
	_ = os.MkdirAll(filepath.Dir(ledgerDir), 0o700)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	ctx := context.Background()

	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, Config{
		EntityKind:  "project",
		DisplayName: "grain-7k-bench",
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Seed 2 standing laws (must be 100% preserved).
	law1, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action: "add", Scope: "core", Text: "LAW-ALPHA: Never skip salted commitments.", Why: "security",
	})
	if err != nil {
		t.Fatal(err)
	}
	law2, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action: "add", Scope: "security", Text: "LAW-BETA: Always enforce priority waterfall.", Why: "reliability",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Seed 2 contested state entries on shared subject_key (must be 100% preserved).
	c1, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "decision", TemporalLaw: "state", Topic: "architecture", SubjectKey: "deploy.region",
		Title: "CONTESTED-A: Deploy primary in eu-central-1", Body: "Region A.", SourceType: "told:human", IdempotencyKey: "c7k-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "decision", TemporalLaw: "state", Topic: "architecture", SubjectKey: "deploy.region",
		Title: "CONTESTED-B: Deploy primary in ap-northeast-1", Body: "Region B.", SourceType: "told:agent", IdempotencyKey: "c7k-b",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Seed 7,000 grain entries directly (fast parallel fixture write).
	const grainCount = 7000
	baseTS := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 256; i++ {
		if err := os.MkdirAll(filepath.Join(ledgerDir, "entries", fmt.Sprintf("%02x", i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < grainCount; i++ {
		ts := baseTS.Add(time.Duration(i) * time.Minute).Format(time.RFC3339)
		rec, raw, err := BuildEntryV4(BuildEntryV4Input{
			EntityID:       cfg.EntityID,
			Namespace:      "client",
			IdempotencyKey: fmt.Sprintf("grain-7k-%05d", i),
			Kind:           "impression",
			TemporalLaw:    "grain",
			Topic:          "journal",
			Title:          fmt.Sprintf("Grain note #%05d observing steady state", i),
			Body:           fmt.Sprintf("Detailed reflection #%05d across long-horizon memory.", i),
			EventTime:      EventTime{Time: ts, Basis: "exact"},
			RecordedAt:     ts,
			SourceType:     "told",
			Provenance:     "told:human",
			Confidence:     "reported",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ledgerDir, filepath.FromSlash(rec.RelPath)), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Cold build warms SBEC01 (PrivateRoot/local/entry_catalog.bin).
	const budget = 4096
	coldStart := time.Now()
	coldSnap, err := svc.World(h, cfg, WorldOptions{BudgetBytes: budget}, true)
	coldDur := time.Since(coldStart)
	if err != nil {
		t.Fatalf("cold world: %v", err)
	}
	if coldSnap.IndexVersion != "SBEC01" {
		t.Fatalf("expected SBEC01 index, got %q", coldSnap.IndexVersion)
	}
	if _, err := os.Stat(filepath.Join(h.CachePath(), EntryCatalogFileName)); err != nil {
		t.Fatalf("expected SBEC01 cache file %s: %v", EntryCatalogFileName, err)
	}

	// Warm world timing (must be < 200ms on non-race!).
	warmStart := time.Now()
	warmSnap, err := svc.World(h, cfg, WorldOptions{BudgetBytes: budget}, true)
	warmDur := time.Since(warmStart)
	if err != nil {
		t.Fatalf("warm world: %v", err)
	}
	t.Logf("7,000-grain SBEC01 world: cold=%v warm=%v text=%d/%dB active=%d grain=%d (race=%v)",
		coldDur, warmDur, len(warmSnap.Text), budget, warmSnap.TotalActive, len(warmSnap.Grain), raceDetectorEnabled)

	if !raceDetectorEnabled && warmDur >= 200*time.Millisecond {
		t.Fatalf("warm 7,000-grain SBEC01 world took %v, exceeding 200ms gate", warmDur)
	}
	if len(warmSnap.Text) > budget {
		t.Fatalf("world text exceeded byte budget: %d > %d", len(warmSnap.Text), budget)
	}
	// 100% of Contested & Standing Laws MUST be preserved ahead of the 7,000 grains!
	for _, must := range []string{
		"## Contested",
		c1.ID[:12], c2.ID[:12],
		"## Standing Laws",
		law1.ID, "LAW-ALPHA",
		law2.ID, "LAW-BETA",
		"more (cursor: wc1:",
	} {
		if !strings.Contains(warmSnap.Text, must) {
			t.Fatalf("world output missing required %q:\n%s", must, warmSnap.Text)
		}
	}
	grainCursor := warmSnap.Cursors["grain"]
	if grainCursor == "" || warmSnap.Truncated["grain"] == 0 {
		t.Fatalf("expected non-empty grain cursor & truncated count, got cursors=%v truncated=%v", warmSnap.Cursors, warmSnap.Truncated)
	}
	// Verify pagination cursor advances cleanly.
	page2, err := svc.World(h, cfg, WorldOptions{BudgetBytes: budget, Cursor: grainCursor}, true)
	if err != nil {
		t.Fatalf("paginated world cursor failed: %v", err)
	}
	if len(page2.Text) > budget {
		t.Fatalf("page 2 exceeded budget: %d > %d", len(page2.Text), budget)
	}
}

// TestWP3LawsV4DualBranchMergeMatrix exercises all concurrent dual-branch merge
// combinations (add+add, edit+edit, edit+retract OR-Set Add-Wins, retract+retract,
// resolve active, resolve retract) and verifies both Go and Python sbverify.py pass.
func TestWP3LawsV4DualBranchMergeMatrix(t *testing.T) {
	base := t.TempDir()
	ledgerDir := filepath.Join(base, "laws-matrix", ".sula-bio")
	_ = os.MkdirAll(filepath.Dir(ledgerDir), 0o700)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	ctx := context.Background()

	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, Config{
		EntityKind:  "project",
		DisplayName: "laws-merge-matrix",
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Case 1: Concurrent add + add (zero conflict, distinct content-derived law_ids).
	lA, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{Action: "add", Scope: "core", Text: "Concurrent add A", Why: "branch A"})
	if err != nil {
		t.Fatal(err)
	}
	lB, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{Action: "add", Scope: "core", Text: "Concurrent add B", Why: "branch B"})
	if err != nil {
		t.Fatal(err)
	}
	if lA.ID == lB.ID {
		t.Fatalf("distinct adds collided on law_id %s", lA.ID)
	}

	// Case 2: Concurrent edit + edit on lA -> contested, both variants enforced, edit blocked with E_LAWS_CONTESTED, resolve clears.
	ll, err := ReadLawLedger(h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	rootA := ll.Laws[lA.ID].Frontier[0]
	writeConcurrentLawEvent(t, h, cfg.EntityID, map[string]any{
		"at": "2026-12-09T12:00:00Z", "by": "actor:a", "crit": []any{}, "entity_id": cfg.EntityID,
		"format": LawEventV4Format, "law_id": lA.ID, "op": "edit", "parents": []any{rootA},
		"recorded_at": "2026-12-09T12:00:00Z", "scope": "core", "text": "Edit A1", "why": "branch A",
	})
	writeConcurrentLawEvent(t, h, cfg.EntityID, map[string]any{
		"at": "2026-12-09T12:01:00Z", "by": "actor:b", "crit": []any{}, "entity_id": cfg.EntityID,
		"format": LawEventV4Format, "law_id": lA.ID, "op": "edit", "parents": []any{rootA},
		"recorded_at": "2026-12-09T12:01:00Z", "scope": "core", "text": "Edit A2", "why": "branch B",
	})
	ll2, err := ReadLawLedger(h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	stA := ll2.Laws[lA.ID]
	if stA.Status != "contested" || len(stA.Texts) != 2 {
		t.Fatalf("edit+edit expected contested with 2 active texts, got %+v", stA)
	}
	// Editing a contested law MUST fail with E_LAWS_CONTESTED and include resolve_template!
	_, editErr := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action: "edit", LawID: lA.ID, ExpectRev: stA.ExpectRev, Text: "nope", Why: "must resolve first",
	})
	ep := ErrorPayload(editErr)
	if ep.Code != ErrLawsContested || ep.Detail["resolve_template"] == nil {
		t.Fatalf("expected E_LAWS_CONTESTED with resolve_template, got %+v", ep)
	}
	// Resolving covering all frontier parents clears contested!
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action: "resolve", LawID: lA.ID, Scope: "core", Outcome: "active", Text: "Resolved A1+A2", Why: "consensus", Parents: stA.Frontier,
	}); err != nil {
		t.Fatalf("resolve lA: %v", err)
	}

	// Case 3: Concurrent edit + retract on lB -> Fail-Safe OR-Set Add-Wins (non-retracted edit MUST remain enforced!).
	rootB := ll.Laws[lB.ID].Frontier[0]
	writeConcurrentLawEvent(t, h, cfg.EntityID, map[string]any{
		"at": "2026-12-09T12:10:00Z", "by": "actor:a", "crit": []any{}, "entity_id": cfg.EntityID,
		"format": LawEventV4Format, "law_id": lB.ID, "op": "edit", "parents": []any{rootB},
		"recorded_at": "2026-12-09T12:10:00Z", "scope": "core", "text": "Add-Wins Surviving Edit B", "why": "keep B",
	})
	writeConcurrentLawEvent(t, h, cfg.EntityID, map[string]any{
		"at": "2026-12-09T12:11:00Z", "by": "actor:b", "crit": []any{}, "entity_id": cfg.EntityID,
		"format": LawEventV4Format, "law_id": lB.ID, "op": "retract", "parents": []any{rootB},
		"recorded_at": "2026-12-09T12:11:00Z", "why": "attempt retract B",
	})
	ll3, err := ReadLawLedger(h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	stB := ll3.Laws[lB.ID]
	if stB.Status != "contested" || len(stB.Texts) != 1 || stB.Texts[0] != "Add-Wins Surviving Edit B" {
		t.Fatalf("edit+retract violated OR-Set Add-Wins: %+v", stB)
	}
	// Resolve lB with outcome=retract -> cleanly retracted.
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action: "resolve", LawID: lB.ID, Outcome: "retract", Why: "agreed to retract B", Parents: stB.Frontier,
	}); err != nil {
		t.Fatalf("resolve retract lB: %v", err)
	}

	// Case 4: Concurrent retract + retract on lC -> cleanly retracted!
	lC, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{Action: "add", Scope: "ops", Text: "Temporary law C", Why: "temp"})
	if err != nil {
		t.Fatal(err)
	}
	ll4, _ := ReadLawLedger(h, cfg)
	rootC := ll4.Laws[lC.ID].Frontier[0]
	writeConcurrentLawEvent(t, h, cfg.EntityID, map[string]any{
		"at": "2026-12-09T12:20:00Z", "by": "actor:a", "crit": []any{}, "entity_id": cfg.EntityID,
		"format": LawEventV4Format, "law_id": lC.ID, "op": "retract", "parents": []any{rootC},
		"recorded_at": "2026-12-09T12:20:00Z", "why": "retract C from A",
	})
	writeConcurrentLawEvent(t, h, cfg.EntityID, map[string]any{
		"at": "2026-12-09T12:21:00Z", "by": "actor:b", "crit": []any{}, "entity_id": cfg.EntityID,
		"format": LawEventV4Format, "law_id": lC.ID, "op": "retract", "parents": []any{rootC},
		"recorded_at": "2026-12-09T12:21:00Z", "why": "retract C from B",
	})
	llFinal, err := ReadLawLedger(h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if llFinal.Laws[lA.ID].Status != "active" || llFinal.Laws[lB.ID].Status != "retracted" || llFinal.Laws[lC.ID].Status != "retracted" {
		t.Fatalf("final matrix states wrong: A=%s B=%s C=%s", llFinal.Laws[lA.ID].Status, llFinal.Laws[lB.ID].Status, llFinal.Laws[lC.ID].Status)
	}

	// Cross-verify with Python sbverify.py --ledger (0 errors)!
	pyRes := runPyVerifyLedger(t, ledgerDir)
	if int(pyRes["laws"].(float64)) != 3 {
		t.Fatalf("sbverify laws=%v want 3 (%+v)", pyRes["laws"], pyRes)
	}
}

// TestWP3ZeroOracleFourDigitPINBruteForceProof writes an entry@4 and a session-turn@2
// containing a 4-digit PIN "0429", warms all caches/journal/cursors/spool, runs Purge,
// and exhaustively tests ALL 10,000 candidate PINs ("0000"-"9999") against:
//  1. Every remaining byte/file on disk (entries/, erasures/, private/, spool/)
//  2. Unsalted SHA-256 and domain-tagged hash oracle probes against every remaining hex token
//  3. Live 4-state idempotent replay (EvaluateReplayV4 + svc.Record + svc.SessionAppend)
//
// proving ZERO distinguishing signal between the true PIN "0429" and all 9,999 decoys.
func TestWP3ZeroOracleFourDigitPINBruteForceProof(t *testing.T) {
	base := t.TempDir()
	ledgerDir := filepath.Join(base, "vault", ".sula-bio")
	_ = os.MkdirAll(filepath.Dir(ledgerDir), 0o700)
	spoolDir := filepath.Join(base, "data", "spool")
	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	ctx := context.Background()

	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, Config{
		EntityKind:  "project",
		DisplayName: "pin-zero-oracle",
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	const realPIN = "0429"
	const entryKey = "pin-secret-entry-key"
	const sessID = "sess-pin-proof"

	entryBody := "Safe PIN is " + realPIN + "\n"
	entryReq := RecordInput{
		Kind:           "fact",
		TemporalLaw:    "state",
		Topic:          "security",
		Title:          "Vault PIN",
		Body:           entryBody,
		SourceType:     "told:human",
		IdempotencyKey: entryKey,
		EventTime:      EventTime{Time: "2026-12-09T10:00:00Z", Basis: "exact"},
	}
	eRec, err := svc.Record(ctx, h, cfg.EntityID, entryReq)
	if err != nil {
		t.Fatalf("record PIN entry: %v", err)
	}
	tRec, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      sessID,
		Role:           "user",
		Content:        "My PIN is " + realPIN,
		IdempotencyKey: "pin-turn-1",
		Channel:        "cli",
	})
	if err != nil {
		t.Fatalf("append PIN session turn: %v", err)
	}

	// Warm all caches + plant cursor with HeaderSHA + plant spool file containing SpoolRef.
	if _, err := svc.World(h, cfg, WorldOptions{}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RebuildWorldIndex(h, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionSearchCached(h, cfg, SessionSearchOptions{Query: "PIN"}, true); err != nil {
		t.Fatal(err)
	}
	psBefore, err := ReadSession(h.SessionsRoot(), cfg, sessID)
	if err != nil || len(psBefore.Turns) != 1 {
		t.Fatalf("ReadSession before purge: %v", err)
	}
	spoolRef := psBefore.Turns[0].SpoolRef
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		t.Fatal(err)
	}
	spoolFile := filepath.Join(spoolDir, spoolRef+".jsonl")
	if err := os.WriteFile(spoolFile, []byte(`{"spool_ref":"`+spoolRef+`","text":"My PIN is 0429"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cursorsDir := filepath.Join(h.PrivatePath(), "cursors")
	if err := os.MkdirAll(cursorsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cursorFile := filepath.Join(cursorsDir, "harvest.json")
	if err := os.WriteFile(cursorFile, []byte(`{"header_sha":"deadbeef","offset":123}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Execute cryptographic erasure (Purge) on both entry and session turn!
	pRes, err := svc.Purge(ctx, h, cfg.EntityID, PurgeInput{
		EntryIDs:    []string{eRec.ID},
		TurnIDs:     []string{tRec.TurnID},
		ReasonClass: "secret_leak",
		By:          "actor:owner",
		SpoolDir:    spoolDir,
	})
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if pRes.CachesCleared == 0 || pRes.SpoolCleared == 0 || pRes.CursorsCleared == 0 {
		t.Fatalf("cascading cleanup incomplete: %+v", pRes)
	}
	if _, err := os.Stat(spoolFile); !os.IsNotExist(err) {
		t.Fatalf("spool file was not purged: %v", err)
	}
	if curRaw, err := os.ReadFile(cursorFile); err == nil && bytes.Contains(curRaw, []byte("deadbeef")) {
		t.Fatalf("cursor header_sha was not scrubbed: %s", string(curRaw))
	}

	// Collect EVERY remaining byte across the entire ledger directory & spool directory.
	var allDiskBytes bytes.Buffer
	for _, rootDir := range []string{ledgerDir, spoolDir} {
		_ = filepath.WalkDir(rootDir, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			b, rErr := os.ReadFile(p)
			if rErr == nil {
				allDiskBytes.Write(b)
				allDiskBytes.WriteByte('\n')
			}
			return nil
		})
	}
	corpus := allDiskBytes.String()

	// Verify realPIN plaintext does not appear anywhere on disk!
	if strings.Contains(corpus, realPIN) {
		t.Fatalf("plaintext PIN %q still present on disk after purge!", realPIN)
	}

	// Load on-disk erased entry record for exhaustive 10,000-PIN replay & hash oracle testing.
	erasedEntry, err := ReadEntry(h.Root(), cfg, eRec.ID)
	if err != nil || !erasedEntry.Erased {
		t.Fatalf("ReadEntry erased: erased=%v err=%v", erasedEntry.Erased, err)
	}
	if erasedEntry.Salt != "" || len(erasedEntry.SaltBytes) != 0 || erasedEntry.ContentMeta != nil {
		t.Fatalf("erased entry retained salt or content_meta: salt=%q cm=%v", erasedEntry.Salt, erasedEntry.ContentMeta)
	}
	eOp := extractEOp(erasedEntry.Envelope)

	// Exhaustive 10,000-PIN brute-force oracle attack ("0000" .. "9999"):
	// Every candidate PIN must produce IDENTICAL results across disk scan & replay!
	var baselineReplayCode, baselineReplayMsg string
	for pinNum := 0; pinNum < 10000; pinNum++ {
		candPIN := fmt.Sprintf("%04d", pinNum)
		candEntryBody := "Safe PIN is " + candPIN + "\n"
		candSessText := "My PIN is " + candPIN

		// Probe 1: Unsalted SHA-256 of candidate entry body or session text must NOT appear on disk.
		hEntry := sha256.Sum256([]byte(candEntryBody))
		hSess := sha256.Sum256([]byte(candSessText))
		if strings.Contains(corpus, hex.EncodeToString(hEntry[:])) || strings.Contains(corpus, hex.EncodeToString(hSess[:])) {
			t.Fatalf("unsalted SHA-256 oracle hit for PIN %s!", candPIN)
		}

		// Probe 2: Domain-tagged zero-salt content commitment probe must NOT match stored content digest.
		cObj := map[string]any{"body": candEntryBody, "title": "Vault PIN"}
		zeroSalt := make([]byte, 16)
		if _, cDig, _, err := EntryContentDigestV4(zeroSalt, cObj); err == nil && cDig == erasedEntry.ContentDigest {
			t.Fatalf("zero-salt commitment oracle hit for PIN %s!", candPIN)
		}

		// Probe 3: 4-state idempotent replay MUST return constant E_ERASED for ALL 10,000 PINs (zero oracle!).
		_, rErr := EvaluateReplayV4(cfg.EntityID, "client", entryKey, cObj, eOp, []EntryV4{erasedEntry})
		ep := ErrorPayload(rErr)
		if ep.Code != ErrErased {
			t.Fatalf("PIN %s: expected constant %s, got %+v", candPIN, ErrErased, ep)
		}
		if pinNum == 0 {
			baselineReplayCode, baselineReplayMsg = ep.Code, ep.Message
		} else if ep.Code != baselineReplayCode || ep.Message != baselineReplayMsg {
			t.Fatalf("DISTINGUISHING ORACLE DETECTED at PIN %s: got (%s, %q), baseline (%s, %q)",
				candPIN, ep.Code, ep.Message, baselineReplayCode, baselineReplayMsg)
		}
	}

	// Also verify live Service.Record & Service.SessionAppend replay return identical E_ERASED
	// for both the real PIN ("0429") and decoy PINs ("0000", "9999").
	for _, probePIN := range []string{"0000", realPIN, "9999"} {
		req := entryReq
		req.Body = "Safe PIN is " + probePIN + "\n"
		_, rErr := svc.Record(ctx, h, cfg.EntityID, req)
		if ep := ErrorPayload(rErr); ep.Code != ErrErased {
			t.Fatalf("live Record replay for PIN %s: want %s, got %+v", probePIN, ErrErased, ep)
		}
		_, sErr := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
			SessionID:      sessID,
			Role:           "user",
			Content:        "My PIN is " + probePIN,
			IdempotencyKey: "pin-turn-1",
			TurnIndex:      1,
			Channel:        "cli",
		})
		if ep := ErrorPayload(sErr); ep.Code != ErrErased {
			t.Fatalf("live SessionAppend replay for PIN %s: want %s, got %+v", probePIN, ErrErased, ep)
		}
	}

	// Independent Python verifier must also verify the purged ledger with 0 errors!
	runPyVerifyLedger(t, ledgerDir)
}

// TestWP3CopyInheritanceConceptsVocabHintAndSignals verifies:
//   - Copy-inheritance detection (E_IDENTITY_COPIED warning on read, fail-closed on write, fork recovery)
//   - Bilingual concepts + concept.alias.<slug> drift merge + describe top-24 + quiet vocab_hint + expand
//   - Decoupled signals/ telemetry (unchanged samples never spam entries/; transition promotes 1 entry@4).
func TestWP3CopyInheritanceConceptsVocabHintAndSignals(t *testing.T) {
	base := t.TempDir()
	ledgerDir := filepath.Join(base, "proj", ".sula-bio")
	_ = os.MkdirAll(filepath.Dir(ledgerDir), 0o700)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	ctx := context.Background()

	// 1. Copy-inheritance detection (E_IDENTITY_COPIED).
	origAnchors := &AnchorsV1{
		GitRootCommits: []string{"1111111111111111111111111111111111111111"},
		VolumeUUID:     "VOL-ORIG-0001",
	}
	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, Config{
		EntityKind:  "project",
		DisplayName: "anchored-proj",
	}, InitV3Options{NoGit: true, Anchors: origAnchors})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Simulate copied carrier with disjoint live anchors.
	prevHook := liveCarrierAnchorsHook
	liveCarrierAnchorsHook = func(string) AnchorsV1 {
		return AnchorsV1{
			GitRootCommits: []string{"2222222222222222222222222222222222222222"},
			VolumeUUID:     "VOL-COPIED-9999",
		}
	}
	t.Cleanup(func() { liveCarrierAnchorsHook = prevHook })

	// Read emits E_IDENTITY_COPIED warning.
	opened, err := OpenConfig(h)
	if err != nil {
		t.Fatalf("OpenConfig on copied carrier should succeed with warning, got %v", err)
	}
	if !opened.IdentityCopied {
		t.Fatalf("expected IdentityCopied=true warning on disjoint carrier anchors")
	}
	// Write fails closed with E_IDENTITY_COPIED!
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Title: "Blocked write", Body: "must fail", SourceType: "told:human", IdempotencyKey: "copy-block-1",
	}); ErrorPayload(err).Code != ErrIdentityCopied {
		t.Fatalf("expected %s on write to copied ledger, got %v", ErrIdentityCopied, err)
	}
	// Restore matching anchor for subsequent tests & verify fork mints clean distinct eid2.
	liveCarrierAnchorsHook = func(string) AnchorsV1 { return *origAnchors }

	forkDir := filepath.Join(base, "forked", ".sula-bio")
	_ = os.MkdirAll(filepath.Dir(forkDir), 0o700)
	forked, err := svc.InitializeV3WithOptions(ctx, forkDir, Config{
		EntityKind:  "project",
		DisplayName: "anchored-proj-fork",
	}, InitV3Options{
		NoGit:      true,
		ForkedFrom: &ForkedFromV1{EntityID: cfg.EntityID, ForkedAt: "2026-12-09T12:00:00Z", Why: "new repo fork"},
	})
	if err != nil || forked.EntityID == cfg.EntityID || forked.ForkedFrom == nil || forked.ForkedFrom.EntityID != cfg.EntityID {
		t.Fatalf("forked entity invalid: %+v err=%v", forked, err)
	}

	// 2. Bilingual concepts + alias + describe + associate vocab_hint + expand.
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "decision", TemporalLaw: "state", Topic: "networking",
		Title:          "Proxy failover uses Tailnet direct link",
		Body:           "Avoid public CDN hops on internal previews.",
		SourceType:     "told:human",
		Concepts:       []string{"tailnet-preview", "内网直连"},
		IdempotencyKey: "wp3-concept-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "fact", TemporalLaw: "state", Topic: "taxonomy",
		SubjectKey:     "concept.alias.tailnet-direct",
		Title:          "Alias tailnet-direct -> tailnet-preview",
		Body:           "alias: tailnet-preview\n",
		SourceType:     "told:human",
		IdempotencyKey: "wp3-concept-alias",
	}); err != nil {
		t.Fatal(err)
	}
	entries, err := EnumerateEntries(h.Root(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	ll, _ := ReadLawsTolerant(h, cfg)
	desc := DescribeWithSessions(cfg, entries, ll, "", "", 0, 4096, nil)
	// concept.alias.tailnet-direct merges drift from tailnet-preview -> canonical tailnet-direct!
	if !strings.Contains(desc, "## Concepts") || !strings.Contains(desc, "tailnet-direct") {
		t.Fatalf("describe missing canonical aliased concept tailnet-direct:\n%s", desc)
	}
	// Quiet associate with near-miss typo (no exact token match) should surface vocab_hint!
	qAssoc, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues: []string{"tailnetdrect"},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !qAssoc.Quiet || len(qAssoc.VocabHint) == 0 || !slices.Contains(qAssoc.VocabHint, "tailnet-direct") {
		t.Fatalf("expected quiet associate to emit vocab_hint containing tailnet-direct, got quiet=%v hints=%v", qAssoc.Quiet, qAssoc.VocabHint)
	}
	// Expand with the concept finds the entry!
	expAssoc, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:   []string{"tailnetdrect"},
		Expand: []string{"tailnet-preview"},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if expAssoc.Quiet || len(expAssoc.Items) == 0 {
		t.Fatalf("expected associate with expand=[tailnet-preview] to hit, got quiet=%v items=%+v", expAssoc.Quiet, expAssoc.Items)
	}

	// 3. Decoupled signals/ telemetry: 4 unchanged samples -> 0 extra entries; 1 transition -> 1 promoted entry@4.
	beforeEntries, _ := EnumerateEntries(h.Root(), cfg)
	sigBatch := []SignalInput{
		{Source: "thermostat", Key: "mode", Value: json.RawMessage(`"cooling"`), ObservedAt: "2026-12-09T10:00:00Z", Seq: 1, IsMeasured: true},
		{Source: "thermostat", Key: "mode", Value: json.RawMessage(`"cooling"`), ObservedAt: "2026-12-09T10:01:00Z", Seq: 2, IsMeasured: true},
		{Source: "thermostat", Key: "mode", Value: json.RawMessage(`"cooling"`), ObservedAt: "2026-12-09T10:02:00Z", Seq: 3, IsMeasured: true},
		{Source: "thermostat", Key: "mode", Value: json.RawMessage(`"idle"`), ObservedAt: "2026-12-09T10:03:00Z", Seq: 4, IsMeasured: true},
	}
	sigRecs, err := svc.IngestSignals(ctx, h, cfg.EntityID, sigBatch)
	if err != nil || len(sigRecs) != 4 {
		t.Fatalf("IngestSignals: %+v %v", sigRecs, err)
	}
	afterEntries, _ := EnumerateEntries(h.Root(), cfg)
	if len(afterEntries)-len(beforeEntries) != 2 { // seq 1 initial transition + seq 4 cooling->idle transition; seq 2 & 3 stay in signals/ only!
		t.Fatalf("expected exactly 2 promoted signal transition entries (seq 1 & 4), got delta=%d", len(afterEntries)-len(beforeEntries))
	}
	sigLogPath := filepath.Join(ledgerDir, "signals", "thermostat", "2026-12.jsonl")
	sigRaw, err := os.ReadFile(sigLogPath)
	if err != nil {
		t.Fatalf("expected decoupled signal log at %s: %v", sigLogPath, err)
	}
	if lines := strings.Split(strings.TrimSpace(string(sigRaw)), "\n"); len(lines) != 4 {
		t.Fatalf("expected 4 signal@1 JSONL lines, got %d", len(lines))
	}
}
