package bio

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

func setupWorldTestLedger(t *testing.T) (*Service, *store.Home, ConfigV3) {
	t.Helper()
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "proj"), 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerDir := filepath.Join(base, "proj", ".sula-bio")
	svc := &Service{
		BlocklistPath: filepath.Join(base, "absent-bl"),
		Clock: func() time.Time {
			return time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)
		},
	}
	cfg, err := svc.InitializeV3(context.Background(), ledgerDir, ConfigV3{
		DisplayName:     "world-demo",
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      Attachment{Type: "path", Path: ".."},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return svc, h, cfg
}

func TestWorldFoldingRevisionsAndAutoUpgradeIndex(t *testing.T) {
	svc, h, cfg := setupWorldTestLedger(t)
	ctx := context.Background()

	// Seed a session turn.
	s1, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "arch-sess-01",
		Role:           "user",
		Title:          "Tier B FS protection",
		Topic:          "architecture",
		Content:        "Discuss internal/store/fscaps_linux.go ProbeCaps and E_FS_UNSAFE error handling.",
		IdempotencyKey: "turn-arch-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create entry v1, then correct -> v2, then correct -> v3 (revisions = 3).
	r1, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		Title:          "Storage v1: allow FAT32 writes",
		Body:           "Initial draft allowed FAT32 in internal/store/fscaps_linux.go.",
		SourceType:     "told:human",
		SubjectKey:     "storage:tier-policy",
		IdempotencyKey: "dec-storage-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "correction",
		Topic:          "architecture",
		Title:          "Storage v2: block FAT32 with E_FS_UNSAFE",
		Body:           "Updated ProbeCaps in internal/store/fscaps_linux.go to return E_FS_UNSAFE.",
		SourceType:     "told:human",
		SubjectKey:     "storage:tier-policy",
		Supersedes:     r1.ID,
		IdempotencyKey: "dec-storage-v2",
	})
	if err != nil {
		t.Fatal(err)
	}
	r3, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "correction",
		Topic:          "architecture",
		Title:          "Storage v3: Tier B strictly read-only via ProbeCaps",
		Body:           "Final rule: internal/store/fscaps_linux.go ProbeCaps rejects Tier B writes with E_FS_UNSAFE; attach via local_proxy.",
		SourceType:     "told:human",
		SubjectKey:     "storage:tier-policy",
		Supersedes:     r2.ID,
		EvidenceRefs:   []string{s1.Ref},
		IdempotencyKey: "dec-storage-v3",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Add a standing law citing v3.
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action:     "add",
		ExpectHead: EmptyLawsHead,
		OpID:       "law-tierb-01",
		Scope:      "core",
		Text:       "Tier B filesystems must return E_FS_UNSAFE in ProbeCaps and never be written directly.",
		Why:        "protect non-POSIX mounts",
		SourceRefs: []string{"entry:" + r3.ID},
	}); err != nil {
		t.Fatal(err)
	}

	// Plant a stale older index_version in local/world_index.json and verify automatic upgrade!
	if err := os.MkdirAll(h.CachePath(), 0o700); err != nil {
		t.Fatal(err)
	}
	staleIdx := filepath.Join(h.CachePath(), worldIndexFileName)
	if err := os.WriteFile(staleIdx, []byte(`{"index_version":"sula-bio/world-index@0","entity_id":"`+cfg.EntityID+`","anchors":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	snap, err := svc.World(h, cfg, WorldOptions{}, true)
	if err != nil {
		t.Fatalf("World failed: %v", err)
	}
	if snap.IndexVersion != "SBEC01" {
		t.Fatalf("expected World to use SBEC01, got ver=%s", snap.IndexVersion)
	}
	// Verify WorldIndex auto-upgrades from v0 to WorldIndexVersion via RebuildWorldIndex.
	rebuiltIdx, err := svc.RebuildWorldIndex(h, cfg)
	if err != nil || rebuiltIdx.IndexVersion != WorldIndexVersion {
		t.Fatalf("RebuildWorldIndex upgrade failed: %+v %v", rebuiltIdx.IndexVersion, err)
	}
	// Verify disk cache was atomically upgraded.
	rawIdx, err := os.ReadFile(staleIdx)
	if err != nil {
		t.Fatal(err)
	}
	var persisted WorldIndex
	if err := json.Unmarshal(rawIdx, &persisted); err != nil || persisted.IndexVersion != WorldIndexVersion {
		t.Fatalf("persisted index not upgraded: %s", string(rawIdx))
	}

	// Verify World folded v1 & v2, showing only v3 with revisions == 3!
	if snap.TotalActive != 1 || snap.TotalFolded != 2 {
		t.Fatalf("expected TotalActive=1 TotalFolded=2, got active=%d folded=%d", snap.TotalActive, snap.TotalFolded)
	}
	if len(snap.Topics) != 1 || len(snap.Topics[0].Claims) != 1 {
		t.Fatalf("unexpected folded topics: %+v", snap.Topics)
	}
	claim := snap.Topics[0].Claims[0]
	if claim.ID != r3.ID || claim.Revisions != 3 {
		t.Fatalf("expected latest claim %s with revisions=3, got %s revisions=%d", r3.ID, claim.ID, claim.Revisions)
	}
	if (!strings.Contains(snap.Text, "(rev:3)") && !strings.Contains(snap.Text, "(revisions: 3)")) || strings.Contains(snap.Text, "Storage v1") {
		t.Fatalf("world text did not fold superseded revisions:\n%s", snap.Text)
	}

	// Delete local/ entirely and verify World still succeeds with allowWriteCache=false (zero writes).
	if err := os.RemoveAll(h.CachePath()); err != nil {
		t.Fatal(err)
	}
	snapRO, err := svc.World(h, cfg, WorldOptions{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if snapRO.TotalActive != 1 || snapRO.TotalFolded != 2 {
		t.Fatalf("readonly in-memory world mismatch: %+v", snapRO)
	}
	if _, err := os.Stat(h.CachePath()); !os.IsNotExist(err) {
		t.Fatalf("allowWriteCache=false created local cache directory")
	}
}

type mockBoostReranker struct {
	called bool
}

func (m *mockBoostReranker) Rerank(_ context.Context, _ []string, candidates []AssociationCandidate) ([]AssociationCandidate, error) {
	m.called = true
	return candidates, nil
}

func TestAssociatePrecisionCausalExpansionRerankerAndQuietGate(t *testing.T) {
	svc, h, cfg := setupWorldTestLedger(t)
	ctx := context.Background()

	turn, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "fs-debug-01",
		Role:           "user",
		Title:          "Debugging EXDEV and E_FS_UNSAFE",
		Topic:          "architecture",
		Content:        "We hit E_FS_UNSAFE when probing SMB mounts in internal/store/fscaps_linux.go.",
		IdempotencyKey: "fs-turn-01",
	})
	if err != nil {
		t.Fatal(err)
	}

	dec, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		Title:          "Route Tier B mounts to local_proxy",
		Body:           "ProbeCaps in internal/store/fscaps_linux.go rejects SMB/FAT32 with E_FS_UNSAFE.",
		SourceType:     "told:human",
		SubjectKey:     "storage:fscaps",
		EvidenceRefs:   []string{turn.Ref},
		IdempotencyKey: "dec-fscaps-01",
	})
	if err != nil {
		t.Fatal(err)
	}

	lawRec, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action:     "add",
		ExpectHead: EmptyLawsHead,
		OpID:       "law-fscaps-01",
		Scope:      "core",
		Text:       "Never bypass E_FS_UNSAFE checks on Tier B mounts; use local_proxy instead.",
		Why:        "data integrity",
		SourceRefs: []string{"entry:" + dec.ID},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Cue by exact file path -> recalls law + decision + verbatim session#turn!
	resPath, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues: []string{"internal/store/fscaps_linux.go"},
	}, true)
	if err != nil {
		t.Fatalf("Associate path failed: %v", err)
	}
	if resPath.Quiet || len(resPath.Items) < 3 {
		t.Fatalf("expected law + entry + session hits for path cue, got quiet=%v items=%+v", resPath.Quiet, resPath.Items)
	}
	foundLaw, foundDec, foundSess := false, false, false
	for _, it := range resPath.Items {
		if it.Kind == "law" && it.ID == lawRec.ID {
			foundLaw = true
		}
		if it.Kind == "entry" && it.ID == dec.ID {
			foundDec = true
		}
		if it.Kind == "session" && it.Ref == turn.Ref {
			foundSess = true
		}
	}
	if !foundLaw || !foundDec || !foundSess {
		t.Fatalf("missing causal triad (law=%v dec=%v sess=%v): %+v", foundLaw, foundDec, foundSess, resPath.Items)
	}

	// 2. Cue by exact error code E_FS_UNSAFE -> high-signal hit.
	resErr, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues: []string{"E_FS_UNSAFE"},
	}, true)
	if err != nil || resErr.Quiet || len(resErr.Items) == 0 {
		t.Fatalf("expected hits for E_FS_UNSAFE, got %+v err=%v", resErr, err)
	}

	// 3. Cue by exported symbol ProbeCaps -> high-signal hit.
	resSym, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues: []string{"ProbeCaps"},
	}, true)
	if err != nil || resSym.Quiet || len(resSym.Items) == 0 {
		t.Fatalf("expected hits for ProbeCaps, got %+v err=%v", resSym, err)
	}

	// 4. STRICT SNR QUIET GATE: completely unrelated path, stopwords, or random tokens MUST return quiet: true & 0 items!
	for _, noise := range [][]string{
		{"foo/bar_unrelated_xyz.go"},
		{"the", "and", "for", "with"},
		{"xyzzy_nonexistent_token_999"},
		{"E_TOTALLY_UNRELATED_CODE"},
		{"cmd/other/unrelated_module.go"},
	} {
		qRes, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: noise}, true)
		if err != nil {
			t.Fatalf("Associate noise %v error: %v", noise, err)
		}
		if !qRes.Quiet || len(qRes.Items) != 0 {
			t.Fatalf("SNR quiet gate breached for noise %v: quiet=%v items=%+v", noise, qRes.Quiet, qRes.Items)
		}
		if strings.TrimSpace(qRes.Text) != "no strong associations (quiet)" {
			t.Fatalf("unexpected quiet text: %q", qRes.Text)
		}
	}

	// 5. Verify pluggable Reranker slot is invoked.
	mock := &mockBoostReranker{}
	svc.Reranker = mock
	if _, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: []string{"E_FS_UNSAFE"}}, true); err != nil {
		t.Fatal(err)
	}
	if !mock.called {
		t.Fatal("custom Reranker was not invoked")
	}
}
