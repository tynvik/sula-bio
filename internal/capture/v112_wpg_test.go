package capture

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestV112WitnessLastTurnTimestampFromSessionTurnV2(t *testing.T) {
	recordedAt := time.Date(2026, 12, 13, 18, 45, 12, 0, time.UTC)
	oldMtime := recordedAt.Add(-5 * 24 * time.Hour)

	tmp := t.TempDir()
	projDir := filepath.Join(tmp, "proj")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	svc := &bio.Service{Clock: func() time.Time { return recordedAt }}
	cfg, err := svc.InitializeV3(context.Background(), ledgerDir, bio.ConfigV3{
		EntityKind:      "project",
		DisplayName:     "witness-ts-test",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
		Policy:          bio.DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	h, err := store.OpenHome(ledgerDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	if _, err := svc.SessionAppend(context.Background(), h, cfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-v2-ts",
		Role:      "user",
		Content:   "Verify env.recorded_at extraction even when mtime is backdated.",
		Agent:     "test-agent",
	}); err != nil {
		t.Fatal(err)
	}

	// Artificially backdate every session JSONL file mtime by 5 days (e.g. backup restore).
	sessFile := ""
	err = filepath.Walk(filepath.Join(h.SessionsRoot().Name(), "sessions"), func(p string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !info.IsDir() && strings.HasSuffix(info.Name(), ".jsonl") {
			sessFile = p
			return os.Chtimes(p, oldMtime, oldMtime)
		}
		return nil
	})
	if err != nil || sessFile == "" {
		t.Fatalf("failed to locate and backdate session file: err=%v path=%q", err, sessFile)
	}

	// Direct check on lastTurnTimestampFromFile.
	f, err := os.Open(sessFile)
	if err != nil {
		t.Fatal(err)
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		t.Fatal(err)
	}
	gotDirect := lastTurnTimestampFromFile(f, st.Size())
	f.Close()
	if !gotDirect.Equal(recordedAt) {
		t.Fatalf("lastTurnTimestampFromFile: got %s, want exact env.recorded_at %s (mtime=%s)", gotDirect.Format(time.RFC3339), recordedAt.Format(time.RFC3339), st.ModTime().UTC().Format(time.RFC3339))
	}

	// End-to-end check on LatestEntitySessionCapturedAt.
	gotLatest := LatestEntitySessionCapturedAt(h)
	if !gotLatest.Equal(recordedAt) {
		t.Fatalf("LatestEntitySessionCapturedAt: got %s, want %s", gotLatest.Format(time.RFC3339), recordedAt.Format(time.RFC3339))
	}

	// Also check content_obj.timestamp fallback when env.recorded_at is absent.
	contentTS := time.Date(2026, 12, 13, 19, 10, 5, 0, time.UTC)
	fallbackFile := filepath.Join(tmp, "fallback.jsonl")
	line, _ := json.Marshal(map[string]any{
		"content_obj": map[string]any{
			"timestamp": contentTS.Format(time.RFC3339),
			"text":      "fallback timestamp check",
		},
	})
	if err := os.WriteFile(fallbackFile, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(fallbackFile, oldMtime, oldMtime)
	ff, err := os.Open(fallbackFile)
	if err != nil {
		t.Fatal(err)
	}
	fst, _ := ff.Stat()
	gotFallback := lastTurnTimestampFromFile(ff, fst.Size())
	ff.Close()
	if !gotFallback.Equal(contentTS) {
		t.Fatalf("content_obj.timestamp fallback: got %s, want %s", gotFallback.Format(time.RFC3339), contentTS.Format(time.RFC3339))
	}
}

func TestV112UnprojectedSpoolEnrichmentOnDedupHit(t *testing.T) {
	now := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return now }}

	tmp := t.TempDir()
	userHome := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "config")
	dataDir := filepath.Join(tmp, "data")
	projDir := filepath.Join(tmp, "repo-enrich")
	os.MkdirAll(userHome, 0o700)
	os.MkdirAll(cfgDir, 0o700)
	os.MkdirAll(dataDir, 0o700)
	os.MkdirAll(projDir, 0o700)

	ledgerDir := filepath.Join(projDir, ".sula-bio")
	cfg, err := svc.InitializeV3(context.Background(), ledgerDir, bio.ConfigV3{
		EntityKind:      "project",
		DisplayName:     "repo-enrich",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
		Policy:          bio.DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	sp, err := ResolveSpoolPaths(dataDir, userHome)
	if err != nil {
		t.Fatal(err)
	}
	pol := redact.Policy{}
	cat := DiscoverEntities(DiscoverOptions{
		UserHome:       userHome,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{ledgerDir},
		ExtraWorkspace: []string{projDir},
	})

	// Pass 1: Turn spooled from truncated transcript.jsonl WITHOUT workspace_uris.
	turnV1Trunc := TurnV1{
		Format:         TurnV1Format,
		Client:         "agy",
		ConversationID: "conv-enrich-001",
		TurnIndex:      0,
		Role:           "user",
		TS:             now.Format(time.RFC3339),
		Completeness:   "partial",
		ContentParts:   []ContentPart{{Type: "text", Text: "Short truncated Q"}},
	}
	added1, skipped1, _, err := EnqueueTurns(sp, []TurnV1{turnV1Trunc}, "tier-c", "agy-jsonl", "/logs/transcript.jsonl", pol, now, false)
	if err != nil {
		t.Fatalf("pass 1 EnqueueTurns: %v", err)
	}
	if len(added1) != 1 || skipped1 != 0 {
		t.Fatalf("pass 1 expected added=1 skipped=0, got added=%d skipped=%d", len(added1), skipped1)
	}
	origRef := added1[0].SpoolRef

	aRep1, err := AttributeSpool(context.Background(), svc, sp, cat, now, false)
	if err != nil {
		t.Fatalf("pass 1 AttributeSpool: %v", err)
	}
	if aRep1.ProjectedTurns != 0 || aRep1.Unattributed != 1 {
		t.Fatalf("pass 1 expected ProjectedTurns=0 Unattributed=1, got %+v", aRep1)
	}
	if _, statErr := os.Stat(filepath.Join(sp.Unattributed, origRef+".json")); statErr != nil {
		t.Fatalf("expected unattributed mirror file for %s, got err=%v", origRef, statErr)
	}

	// Pass 2: Same (client, conversation_id, turn_index) re-spooled from transcript_full.jsonl WITH workspace_uris & full text.
	projSlash := filepath.ToSlash(projDir)
	if !strings.HasPrefix(projSlash, "/") {
		projSlash = "/" + projSlash
	}
	projURI := "file://" + projSlash
	turnV1Full := TurnV1{
		Format:         TurnV1Format,
		Client:         "agy",
		ConversationID: "conv-enrich-001",
		TurnIndex:      0,
		Role:           "user",
		TS:             now.Format(time.RFC3339),
		Completeness:   "complete",
		Title:          "Enriched Full Conversation",
		WorkspaceURIs:  []string{projURI},
		ContentParts:   []ContentPart{{Type: "text", Text: "Full untruncated question hydrated with workspace URI from transcript_full.jsonl"}},
	}
	added2, skipped2, _, err := EnqueueTurns(sp, []TurnV1{turnV1Full}, "tier-c", "agy-jsonl", "/logs/transcript_full.jsonl", pol, now.Add(time.Minute), false)
	if err != nil {
		t.Fatalf("pass 2 EnqueueTurns: %v", err)
	}
	if len(added2) != 1 || skipped2 != 0 {
		t.Fatalf("pass 2 expected enrichment added=1 skipped=0, got added=%d skipped=%d", len(added2), skipped2)
	}
	if added2[0].SpoolRef != origRef {
		t.Fatalf("pass 2 expected in-place enrichment of SpoolRef %s, got %s", origRef, added2[0].SpoolRef)
	}
	if _, statErr := os.Stat(filepath.Join(sp.Unattributed, origRef+".json")); !os.IsNotExist(statErr) {
		t.Fatalf("expected stale unattributed mirror removed after enrichment, statErr=%v", statErr)
	}

	aRep2, err := AttributeSpool(context.Background(), svc, sp, cat, now.Add(time.Minute), false)
	if err != nil {
		t.Fatalf("pass 2 AttributeSpool: %v", err)
	}
	if aRep2.ProjectedTurns != 1 {
		t.Fatalf("pass 2 expected ProjectedTurns=1, got %+v", aRep2)
	}

	// Verify the entity ledger received the enriched full content.
	h, err := store.OpenHome(ledgerDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	sessView, err := svc.SessionShow(h, cfg, bio.SessionShowOptions{
		SessionID: DeriveSessionID("agy", "conv-enrich-001"),
		FromTurn:  1,
		Limit:     10,
	})
	if err != nil || len(sessView.Turns) != 1 {
		t.Fatalf("expected 1 projected turn in entity ledger, err=%v turns=%d", err, len(sessView.Turns))
	}
	if !strings.Contains(sessView.Turns[0].Content, "Full untruncated question hydrated with workspace URI") {
		t.Fatalf("projected turn missing enriched content: %q", sessView.Turns[0].Content)
	}

	// Pass 3: Re-spooling the now-projected turn must be a pure O(1) skipped no-op.
	added3, skipped3, _, err := EnqueueTurns(sp, []TurnV1{turnV1Full}, "tier-c", "agy-jsonl", "/logs/transcript_full.jsonl", pol, now.Add(2*time.Minute), false)
	if err != nil {
		t.Fatalf("pass 3 EnqueueTurns: %v", err)
	}
	if len(added3) != 0 || skipped3 != 1 {
		t.Fatalf("pass 3 expected added=0 skipped=1, got added=%d skipped=%d", len(added3), skipped3)
	}
	aRep3, err := AttributeSpool(context.Background(), svc, sp, cat, now.Add(2*time.Minute), false)
	if err != nil {
		t.Fatalf("pass 3 AttributeSpool: %v", err)
	}
	if aRep3.ProjectedTurns != 0 {
		t.Fatalf("pass 3 expected ProjectedTurns=0, got %+v", aRep3)
	}
}
