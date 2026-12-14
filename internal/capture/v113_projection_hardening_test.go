package capture

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

func v113TestFileURI(p string) string {
	slash := filepath.ToSlash(p)
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	return "file://" + slash
}

func TestV113NormalizeDynamicForJCSAndToolCallsProjection(t *testing.T) {
	// Guardrail: L1 bio.MarshalJCS MUST remain strictly rejecting raw float64.
	if _, err := bio.MarshalJCS(map[string]any{"x": float64(1)}, false); err == nil || bio.ErrorPayload(err).Code != bio.ErrCanonFloatForbidden {
		t.Fatalf("expected L1 bio.MarshalJCS to stay strictly E_CANON_FLOAT_FORBIDDEN on float64, got err=%v", err)
	}

	// Build a deeply nested (>24 levels) dynamic payload with float64 ints, fractional floats,
	// NaN/Inf, out-of-range floats, json.Number, and invalid UTF-8 keys/values.
	deep := any(map[string]any{"leaf": float64(42)})
	for i := 0; i < 30; i++ {
		deep = map[string]any{"n": deep}
	}
	norm := normalizeDynamicForJCS(map[string]any{
		"int_f64":     float64(60),
		"neg_f64":     float64(-10000),
		"frac_f64":    float64(0.75),
		"frac_f32":    float32(1.5),
		"nan_val":     math.NaN(),
		"inf_val":     math.Inf(1),
		"huge_f64":    float64(1e20),
		"jnum_int":    json.Number("42"),
		"jnum_frac":   json.Number("3.14"),
		"bad\xffkey":  "bad\xfeval",
		"deep_nested": deep,
	}, 0).(map[string]any)

	if v, ok := norm["int_f64"].(int64); !ok || v != 60 {
		t.Fatalf("expected int_f64 -> int64(60), got %T %v", norm["int_f64"], norm["int_f64"])
	}
	if v, ok := norm["frac_f64"].(string); !ok || v != "0.75" {
		t.Fatalf("expected frac_f64 -> string \"0.75\", got %T %v", norm["frac_f64"], norm["frac_f64"])
	}
	if v, ok := norm["jnum_int"].(int64); !ok || v != 42 {
		t.Fatalf("expected jnum_int -> int64(42), got %T %v", norm["jnum_int"], norm["jnum_int"])
	}
	if v, ok := norm["jnum_frac"].(string); !ok || v != "3.14" {
		t.Fatalf("expected jnum_frac -> string \"3.14\", got %T %v", norm["jnum_frac"], norm["jnum_frac"])
	}
	if _, err := bio.MarshalJCS(norm, false); err != nil {
		t.Fatalf("normalized dynamic map must pass strict L1 bio.MarshalJCS, got err=%v", err)
	}

	// End-to-end spool -> AttributeSpool -> SessionAppend projection with real float64 tool_calls
	// (simulating Go json.Unmarshal decoding JSON integers in SpoolRecord.Turn.ToolCalls as float64).
	now := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return now }}
	tmp := t.TempDir()
	userHome := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "config")
	dataDir := filepath.Join(tmp, "data")
	projDir := filepath.Join(tmp, "repo-jcs")
	for _, d := range []string{userHome, cfgDir, dataDir, projDir} {
		os.MkdirAll(d, 0o700)
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	cfg, err := svc.InitializeV3(context.Background(), ledgerDir, bio.ConfigV3{
		EntityKind:      "project",
		DisplayName:     "repo-jcs",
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
	cat := DiscoverEntities(DiscoverOptions{
		UserHome:       userHome,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{ledgerDir},
		ExtraWorkspace: []string{projDir},
	})

	turn := TurnV1{
		Format:         TurnV1Format,
		Client:         "agy",
		ConversationID: "conv-jcs-float-1",
		TurnIndex:      0,
		Role:           "assistant",
		TS:             now.Format(time.RFC3339),
		Completeness:   "complete",
		WorkspaceURIs:  []string{v113TestFileURI(projDir)},
		ContentParts: []ContentPart{
			{Type: "text", Text: "Checked lines 60-170.", Extra: map[string]any{"score": float64(0.95), "lines": float64(110)}},
		},
		ToolCalls: []map[string]any{
			{
				"name": "read_file",
				"args": map[string]any{
					"StartLine":         float64(60),
					"EndLine":           float64(170),
					"WaitMsBeforeAsync": float64(10000),
					"temperature":       float64(0.7),
					"bad\xffkey":        "raw\xfeval",
				},
			},
		},
	}
	if _, _, _, err := EnqueueTurns(sp, []TurnV1{turn}, "tier-c", "agy-jsonl", "/logs/transcript_full.jsonl", redact.Policy{}, now, false); err != nil {
		t.Fatalf("EnqueueTurns: %v", err)
	}
	rep, err := AttributeSpool(context.Background(), svc, sp, cat, now, false)
	if err != nil {
		t.Fatalf("AttributeSpool failed on float64 tool_calls: %v", err)
	}
	if rep.ProjectedTurns != 1 || rep.ProjectionErrors != 0 {
		t.Fatalf("expected ProjectedTurns=1 ProjectionErrors=0, got %+v", rep)
	}

	h, err := store.OpenHome(ledgerDir, false, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	sv, err := svc.SessionShow(h, cfg, bio.SessionShowOptions{SessionID: DeriveSessionID("agy", "conv-jcs-float-1"), FromTurn: 1, Limit: 5})
	if err != nil || len(sv.Turns) != 1 {
		t.Fatalf("expected 1 verified turn stored cleanly, err=%v turns=%d", err, len(sv.Turns))
	}
}

func TestV113OversizedTurnBudgetGuard(t *testing.T) {
	now := time.Date(2026, 12, 14, 16, 10, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return now }}
	tmp := t.TempDir()
	userHome := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "config")
	dataDir := filepath.Join(tmp, "data")
	projDir := filepath.Join(tmp, "repo-big")
	for _, d := range []string{userHome, cfgDir, dataDir, projDir} {
		os.MkdirAll(d, 0o700)
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	cfg, err := svc.InitializeV3(context.Background(), ledgerDir, bio.ConfigV3{
		EntityKind:      "project",
		DisplayName:     "repo-big",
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
	cat := DiscoverEntities(DiscoverOptions{
		UserHome:       userHome,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{ledgerDir},
		ExtraWorkspace: []string{projDir},
	})

	// 1.1 MiB CJK text + 350 KiB write_file tool_calls payload (> 1.4 MiB total, > MaxSessionLineBytes).
	hugeCJK := strings.Repeat("单晶体记忆账本测试", 42000) // ~1.13 MiB UTF-8
	hugeTool := strings.Repeat("package main\n// line\n", 18000)
	oversizedRec := SpoolRecord{
		Format:     SpoolRecordFormat,
		SpoolRef:   "0000000000000000000000000000b160",
		SpooledAt:  now.Format(time.RFC3339),
		SourceTier: "tier-c",
		Adapter:    "agy-jsonl",
		Status:     SpoolStatusPending,
		PathProof:  buildSpoolPathProof(TurnV1{WorkspaceURIs: []string{v113TestFileURI(projDir)}}),
		Turn: TurnV1{
			Format:         TurnV1Format,
			Client:         "agy",
			ConversationID: "conv-oversized-1",
			TurnIndex:      0,
			Role:           "assistant",
			TS:             now.Format(time.RFC3339),
			Completeness:   "complete",
			WorkspaceURIs:  []string{v113TestFileURI(projDir)},
			ContentParts:   []ContentPart{{Type: "text", Text: hugeCJK}},
			ToolCalls: []map[string]any{
				{"name": "write_file", "args": map[string]any{"Path": "/repo/big.go", "Content": hugeTool}},
			},
		},
	}
	if err := SaveSpoolRecord(sp, oversizedRec); err != nil {
		t.Fatalf("SaveSpoolRecord: %v", err)
	}
	rep, err := AttributeSpool(context.Background(), svc, sp, cat, now, false)
	if err != nil {
		t.Fatalf("AttributeSpool failed on >1 MiB turn: %v", err)
	}
	if rep.ProjectedTurns != 1 || rep.ProjectionErrors != 0 {
		t.Fatalf("expected ProjectedTurns=1 ProjectionErrors=0, got %+v", rep)
	}
	h, err := store.OpenHome(ledgerDir, false, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	sv, err := svc.SessionShow(h, cfg, bio.SessionShowOptions{SessionID: DeriveSessionID("agy", "conv-oversized-1"), FromTurn: 1, Limit: 5})
	if err != nil || len(sv.Turns) != 1 {
		t.Fatalf("expected 1 stored capped turn, err=%v turns=%d", err, len(sv.Turns))
	}
	if !utf8.ValidString(sv.Turns[0].Content) {
		t.Fatalf("truncated turn content broke UTF-8 boundary")
	}
	if sv.Turns[0].Completeness != "partial" {
		t.Fatalf("expected truncated turn completeness=partial, got %q", sv.Turns[0].Completeness)
	}
}

func TestV113HistoricalPrunedSpoolReplayTolerance(t *testing.T) {
	now := time.Date(2026, 12, 14, 16, 20, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return now }}
	tmp := t.TempDir()
	userHome := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "config")
	dataDir := filepath.Join(tmp, "data")
	projDir := filepath.Join(tmp, "repo-replay")
	for _, d := range []string{userHome, cfgDir, dataDir, projDir} {
		os.MkdirAll(d, 0o700)
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	cfg, err := svc.InitializeV3(context.Background(), ledgerDir, bio.ConfigV3{
		EntityKind:      "project",
		DisplayName:     "repo-replay",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
		Policy:          bio.DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an older (>7d) already-committed turn from truncated transcript.jsonl whose spool record was pruned.
	sid := DeriveSessionID("agy", "conv-old-pruned")
	idemKey := "attrib1:agy:" + sanitizeKeySegment(sid) + ":0"
	h, err := store.OpenHome(ledgerDir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	origReceipt, err := svc.SessionAppend(context.Background(), h, cfg.EntityID, bio.SessionAppendInput{
		SessionID:      sid,
		Role:           "user",
		Content:        "Old truncated pre-v1.1.2 prompt text",
		IdempotencyKey: idemKey,
		Timestamp:      now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
		Channel:        "harvest",
	})
	h.Close()
	if err != nil {
		t.Fatalf("seed historical turn: %v", err)
	}

	sp, err := ResolveSpoolPaths(dataDir, userHome)
	if err != nil {
		t.Fatal(err)
	}
	cat := DiscoverEntities(DiscoverOptions{
		UserHome:       userHome,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{ledgerDir},
		ExtraWorkspace: []string{projDir},
	})

	// Re-harvest upgraded transcript_full.jsonl with richer content under same deterministic IdempotencyKey.
	turn := TurnV1{
		Format:         TurnV1Format,
		Client:         "agy",
		ConversationID: "conv-old-pruned",
		TurnIndex:      0,
		Role:           "user",
		TS:             now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
		Completeness:   "complete",
		WorkspaceURIs:  []string{v113TestFileURI(projDir)},
		ContentParts:   []ContentPart{{Type: "text", Text: "Upgraded untruncated prompt text from transcript_full.jsonl"}},
	}
	added, _, _, err := EnqueueTurns(sp, []TurnV1{turn}, "tier-c", "agy-jsonl", "/logs/transcript_full.jsonl", redact.Policy{}, now, false)
	if err != nil || len(added) != 1 {
		t.Fatalf("EnqueueTurns: err=%v added=%d", err, len(added))
	}

	rep, err := AttributeSpool(context.Background(), svc, sp, cat, now, false)
	if err != nil {
		t.Fatalf("AttributeSpool should tolerate historical ErrIdempotencyConflict, got err=%v", err)
	}
	if rep.ReplayedTurns != 1 || rep.ProjectionErrors != 0 {
		t.Fatalf("expected ReplayedTurns=1 ProjectionErrors=0, got %+v", rep)
	}

	// Verify spool record transitioned to projected and recorded the original turn_id.
	recs, err := ListSpoolRecords(sp)
	if err != nil || len(recs) != 1 {
		t.Fatalf("ListSpoolRecords: err=%v len=%d", err, len(recs))
	}
	if recs[0].Status != SpoolStatusProjected || recs[0].ProjectedEntities[cfg.EntityID] != origReceipt.TurnID {
		t.Fatalf("expected projected spool record linked to %s, got status=%s projected=%+v", origReceipt.TurnID, recs[0].Status, recs[0].ProjectedEntities)
	}
}

func TestV113PoisonPillIsolationAndLastHarvestErrorHealth(t *testing.T) {
	now := time.Date(2026, 12, 14, 16, 30, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return now }}
	tmp := t.TempDir()
	userHome := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "config")
	dataDir := filepath.Join(tmp, "data")
	projDir := filepath.Join(tmp, "repo-poison")
	for _, d := range []string{userHome, cfgDir, dataDir, projDir} {
		os.MkdirAll(d, 0o700)
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	if _, err := svc.InitializeV3(context.Background(), ledgerDir, bio.ConfigV3{
		EntityKind:      "project",
		DisplayName:     "repo-poison",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: ".."},
		Policy:          bio.DefaultPolicy(),
	}, true); err != nil {
		t.Fatal(err)
	}

	sp, err := ResolveSpoolPaths(dataDir, userHome)
	if err != nil {
		t.Fatal(err)
	}

	// Craft a poison-pill spool record directly (invalid topic & empty content trigger E_INVALID_REQUEST in SessionAppend)
	// plus a healthy turn in the same batch.
	poisonRec := SpoolRecord{
		Format:     SpoolRecordFormat,
		SpoolRef:   "0000000000000000000000000000dead",
		SpooledAt:  now.Format(time.RFC3339),
		SourceTier: "tier-c",
		Adapter:    "test-poison",
		Status:     SpoolStatusPending,
		PathProof:  buildSpoolPathProof(TurnV1{WorkspaceURIs: []string{v113TestFileURI(projDir)}}),
		Turn: TurnV1{
			Format:         TurnV1Format,
			Client:         "agy",
			ConversationID: "conv-poison-1",
			TurnIndex:      0,
			Role:           "user",
			Topic:          "INVALID TOPIC!!!",
			TS:             now.Format(time.RFC3339),
			Completeness:   "complete",
			WorkspaceURIs:  []string{v113TestFileURI(projDir)},
			ContentParts:   []ContentPart{{Type: "text", Text: "Poison pill turn with invalid topic"}},
		},
	}
	if err := SaveSpoolRecord(sp, poisonRec); err != nil {
		t.Fatal(err)
	}

	healthyTurn := TurnV1{
		Format:         TurnV1Format,
		Client:         "agy",
		ConversationID: "conv-healthy-1",
		TurnIndex:      0,
		Role:           "user",
		TS:             now.Add(time.Second).Format(time.RFC3339),
		Completeness:   "complete",
		WorkspaceURIs:  []string{v113TestFileURI(projDir)},
		ContentParts:   []ContentPart{{Type: "text", Text: "Healthy turn that MUST still project despite poison pill"}},
	}
	if _, _, _, err := EnqueueTurns(sp, []TurnV1{healthyTurn}, "tier-c", "test-healthy", "/logs/h.jsonl", redact.Policy{}, now.Add(time.Second), false); err != nil {
		t.Fatal(err)
	}

	// Run Harvest: poison pill MUST be isolated while healthy turn projects, and LastHarvestError MUST persist!
	hRep, err := Harvest(context.Background(), svc, HarvestOptions{
		UserHome:       userHome,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{ledgerDir},
		ExtraWorkspace: []string{projDir},
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Harvest should isolate poison pill and finish healthy turns, got err=%v", err)
	}
	if hRep.Attribution.ProjectedTurns != 1 || hRep.Attribution.ProjectionErrors != 1 || hRep.Attribution.LastProjectionError == "" {
		t.Fatalf("expected ProjectedTurns=1 ProjectionErrors=1, got %+v", hRep.Attribution)
	}

	// EvaluateCaptureHealth MUST immediately surface W_CAPTURE_HEALTH for non-empty LastHarvestError!
	ch := EvaluateCaptureHealth(cfgDir, dataDir, userHome, now.Add(time.Minute))
	if ch.Healthy || ch.WarningCode != bio.WarnCaptureHealth || !strings.Contains(ch.Line, "last harvest error") {
		t.Fatalf("expected W_CAPTURE_HEALTH surfacing LastHarvestError, got %+v", ch)
	}

	// Remove poison-pill record and run a clean Harvest -> LastHarvestError must clear and health return to Healthy!
	_ = os.Remove(filepath.Join(sp.Records, poisonRec.SpoolRef+".json"))
	invalidateSpoolIndex(sp)
	if _, err := Harvest(context.Background(), svc, HarvestOptions{
		UserHome:       userHome,
		HostConfigDir:  cfgDir,
		HostDataDir:    dataDir,
		ExtraLedgers:   []string{ledgerDir},
		ExtraWorkspace: []string{projDir},
		Now:            func() time.Time { return now.Add(2 * time.Minute) },
	}); err != nil {
		t.Fatalf("clean Harvest: %v", err)
	}
	hsAfter := LoadHealthState(sp)
	if hsAfter.LastHarvestError != "" {
		t.Fatalf("expected clean harvest to clear LastHarvestError, got %q", hsAfter.LastHarvestError)
	}
	chAfter := EvaluateCaptureHealth(cfgDir, dataDir, userHome, now.Add(3*time.Minute))
	if !chAfter.Healthy {
		t.Fatalf("expected capture health restored after clean harvest, got %+v", chAfter)
	}
}
