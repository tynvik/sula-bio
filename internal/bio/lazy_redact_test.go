package bio

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestLazyRedactionAllBioOutputsAndCache(t *testing.T) {
	base := t.TempDir()
	projDir := filepath.Join(base, "proj")
	privDir := filepath.Join(base, "priv")
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	blocklistPath := filepath.Join(privDir, "private-blocklist.txt")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatal(err)
	}

	const (
		secretGH = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"
		secretBL = "SulaVaultSecretXYZ987654"
	)

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	svc := &Service{
		BlocklistPath: blocklistPath,
		Clock:         func() time.Time { return now },
	}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, Config{
		DisplayName: "lazy-redact-check",
		EntityKind:  "project",
		AttachedTo:  Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}

	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Initialize blocklist AFTER writing raw legacy entries on disk (simulating secrets
	// added to blocklist retroactively or present in raw historical files).
	if err := redact.InitBlocklist(blocklistPath, ledgerDir); err != nil {
		t.Fatal(err)
	}
	if err := redact.AddBlockedToken(blocklistPath, secretBL, ledgerDir); err != nil {
		t.Fatal(err)
	}

	writeRaw := func(in BuildEntryV4Input) EntryV4 {
		t.Helper()
		rec, raw, err := BuildEntryV4(in)
		if err != nil {
			t.Fatalf("BuildEntryV4(%s): %v", in.IdempotencyKey, err)
		}
		p := filepath.Join(ledgerDir, filepath.FromSlash(rec.RelPath))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return rec
	}

	dueDate := now.AddDate(0, 0, 2).Format("2006-01-02")
	recentTS := now.Add(-2 * time.Hour).Format(time.RFC3339)
	olderTS := now.Add(-24 * time.Hour).Format(time.RFC3339)

	// 1. Hot state slot with secret in title, body, subject_key, concepts, tags, anchors, actor.
	writeRaw(BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "sec-state-1",
		Kind: "decision", TemporalLaw: "state", Topic: "security",
		SubjectKey: "auth.token." + secretBL,
		Title:      "Primary gateway credential " + secretGH + " and " + secretBL,
		Body:       "Gateway uses token=" + secretGH + " alongside backup " + secretBL + " for QuantumBridgeAuth.",
		Tags:       []string{"gateway", secretBL},
		Concepts:   []string{"quantum-bridge", secretBL},
		Anchors:    []string{"symbol:QuantumBridgeAuth", "symbol:" + secretBL},
		EventTime:  EventTime{Time: recentTS, Basis: "exact"}, RecordedAt: recentTS,
		ReviewAt:   dueDate,
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	// 2. Contested conflict pair containing secrets.
	writeRaw(BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "sec-conflict-a",
		Kind: "decision", TemporalLaw: "state", Topic: "operations",
		SubjectKey: "ops.vault.key",
		Title:      "Vault primary uses " + secretBL,
		Body:       "Primary vault secret " + secretGH,
		EventTime:  EventTime{Time: recentTS, Basis: "exact"}, RecordedAt: recentTS,
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	writeRaw(BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "sec-conflict-b",
		Kind: "decision", TemporalLaw: "state", Topic: "operations",
		SubjectKey: "ops.vault.key",
		Title:      "Vault secondary uses " + secretGH,
		Body:       "Secondary vault secret " + secretBL,
		EventTime:  EventTime{Time: recentTS, Basis: "exact"}, RecordedAt: recentTS,
		SourceType: "told", Provenance: "told:agent", Confidence: "reported",
	})

	// 3. Grain & ethos entries containing secrets + near-cross target with clean shared anchors
	// and secret token as an unmentioned anchor.
	writeRaw(BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "sec-ethos-1",
		Kind: "ethos", TemporalLaw: "grain", Topic: "security",
		Title:      "Never log " + secretBL + " or " + secretGH,
		Body:       "Hard redline around " + secretBL + " in NebulaDeployKernel and PhotonAuditRing.",
		EventTime:  EventTime{Time: recentTS, Basis: "exact"}, RecordedAt: recentTS,
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})
	writeRaw(BuildEntryV4Input{
		EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: "sec-pulse-1",
		Kind: "reflection", TemporalLaw: "grain", Topic: "architecture",
		Title:      "Reflection on NebulaDeployKernel with " + secretBL,
		Body:       "Discussed NebulaDeployKernel and PhotonAuditRing; keep " + secretBL + " and " + secretGH + " strictly sealed.",
		EventTime:  EventTime{Time: recentTS, Basis: "exact"}, RecordedAt: recentTS,
		SourceType: "told", Provenance: "told:human", Confidence: "reported",
	})

	// 4. Bulk clean background state entries (>250) to exercise lazy shortlist/window paths.
	for i := 0; i < 260; i++ {
		ts := olderTS
		writeRaw(BuildEntryV4Input{
			EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("bg-%04d", i),
			Kind: "fact", TemporalLaw: "state", Topic: "runtime",
			SubjectKey: fmt.Sprintf("runtime.worker.%04d", i),
			Title:      fmt.Sprintf("Runtime worker %04d steady status", i),
			Body:       fmt.Sprintf("Routine telemetry check for worker %04d.", i),
			EventTime:  EventTime{Time: ts, Basis: "exact"}, RecordedAt: ts,
			SourceType: "told", Provenance: "told:agent", Confidence: "reported",
		})
	}

	// Backdate entries past racy-clean window so local/portrait.cache is actually written!
	past := now.Add(-20 * time.Second)
	_ = filepath.Walk(ledgerDir, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chtimes(p, past, past)
		}
		return nil
	})

	cfg, err = OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := svc.PolicyFor(h)
	if err != nil {
		t.Fatal(err)
	}

	assertNoSecrets := func(label, payload string) {
		t.Helper()
		if strings.Contains(payload, secretGH) {
			t.Fatalf("%s leaked GitHub token secret!\npayload:\n%s", label, payload)
		}
		if strings.Contains(payload, secretBL) {
			t.Fatalf("%s leaked blocklist secret!\npayload:\n%s", label, payload)
		}
	}

	// A. Portrait v2 + near-cross + on-disk local/portrait.cache
	nearSnap := NearFieldSnapshot{
		Sessions: []NearSessionCandidate{{
			SessionID:      "sess-near-1",
			Title:          "Working on NebulaDeployKernel " + secretBL,
			LastHumanQuote: "Checking NebulaDeployKernel " + secretGH,
			HumanTurns:     2,
			LastTurnAt:     now.Add(-10 * time.Minute),
			Anchors: map[string]float64{
				"symbol:NebulaDeployKernel": 1.0,
				"symbol:PhotonAuditRing":    1.0,
			},
		}},
	}
	pv, err := svc.BuildPortraitV2WithNear(h, cfg, "git.branch=main", "host note "+secretBL, nearSnap, "", DefaultPortraitTokenBudget, true)
	if err != nil {
		t.Fatalf("BuildPortraitV2WithNear: %v", err)
	}
	pvJSON, _ := json.Marshal(pv)
	assertNoSecrets("PortraitV2.RenderPlain", pv.RenderPlain())
	assertNoSecrets("PortraitV2 JSON", string(pvJSON))

	cachePath := portraitCachePath(h)
	rawCache, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("expected local/portrait.cache to be written: %v", err)
	}
	assertNoSecrets("local/portrait.cache", string(rawCache))

	// B. WorldFromLedger
	led, err := LoadLedger(context.Background(), h, cfg)
	if err != nil {
		t.Fatalf("LoadLedger: %v", err)
	}
	snap, _, laws, err := svc.WorldFromLedger(context.Background(), h, cfg, led, WorldOptions{})
	if err != nil {
		t.Fatalf("WorldFromLedger: %v", err)
	}
	snapJSON, _ := json.Marshal(snap)
	assertNoSecrets("WorldSnapshot.Text", snap.Text)
	assertNoSecrets("WorldSnapshot JSON", string(snapJSON))

	// C. WorldMultiView
	views := []WorldViewSpec{{
		Name:       "all",
		Partitions: []WorldPartition{PartActive, PartGrain, PartContested, PartDue, PartFocus},
		Limit:      200,
	}}
	wb, err := svc.BuildWorldBase(context.Background(), h, cfg, led, nil, views)
	if err != nil {
		t.Fatalf("BuildWorldBase: %v", err)
	}
	mvRes, err := wb.Project(context.Background(), views[0], WorldAsOf{Instant: now, Zone: time.UTC, Label: now.Format(time.RFC3339)})
	if err != nil {
		t.Fatalf("WorldBase.Project: %v", err)
	}
	mvJSON, _ := json.Marshal(mvRes)
	assertNoSecrets("WorldMultiView JSON", string(mvJSON))

	// D. Recall (search results + all fields)
	recPage, err := svc.RecallV3Cached(h, cfg, RecallOptions{
		Query: "QuantumBridgeAuth",
		Limit: 10,
	}, false)
	if err != nil {
		t.Fatalf("RecallV3Cached: %v", err)
	}
	if len(recPage.Entries) == 0 {
		t.Fatalf("expected Recall hit for QuantumBridgeAuth")
	}
	recJSON, _ := json.Marshal(recPage)
	assertNoSecrets("RecallPage JSON", string(recJSON))

	// E. Associate (including near-cross + matched anchors/cues/via)
	assocRes, err := svc.Associate(context.Background(), h, cfg, AssociateOptions{
		Cues:        []string{"QuantumBridgeAuth", "NebulaDeployKernel"},
		Limit:       10,
		BudgetBytes: 4096,
	}, false)
	if err != nil {
		t.Fatalf("Associate: %v", err)
	}
	assocJSON, _ := json.Marshal(assocRes)
	assertNoSecrets("Associate.Text", assocRes.Text)
	assertNoSecrets("Associate JSON", string(assocJSON))

	// F. Direct ComputeNearCrossCollisions (verify unmentioned: & struct fields)
	fold := led.Fold()
	ncCands := ComputeNearCrossCollisions(
		fold.ActiveEntries, laws, nil,
		nearSnap.Sessions, nil, nil, nil, false,
		func(v string) string { return pol.Redact(v).Text }, now,
	)
	ncJSON, _ := json.Marshal(ncCands)
	assertNoSecrets("ComputeNearCrossCollisions JSON", string(ncJSON))

	// G. ErrorPayload (both Message and Detail)
	errWithSecret := detail(ErrInvalidRequest, "bad token "+secretGH, "hint", "value="+secretGH)
	ep := ErrorPayload(errWithSecret)
	epJSON, _ := json.Marshal(ep)
	assertNoSecrets("ErrorPayload(detail)", string(epJSON))

	errPlain := errors.New("E_INVALID_INPUT: leaked " + secretGH)
	ep2 := ErrorPayload(errPlain)
	assertNoSecrets("ErrorPayload(plain)", ep2.Message)
}

func TestLazyWorldStatePaginationEquivalence(t *testing.T) {
	base := t.TempDir()
	projDir := filepath.Join(base, "proj")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	svc := &Service{
		BlocklistPath: filepath.Join(base, "absent-blocklist"),
		Clock:         func() time.Time { return now },
	}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, Config{
		DisplayName: "lazy-state-page",
		EntityKind:  "project",
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	topics := []string{"alpha", "beta", "gamma", "delta"}
	const total = 450
	for i := 0; i < total; i++ {
		ts := now.Add(-time.Duration(total-i) * time.Minute).Format(time.RFC3339)
		rec, raw, err := BuildEntryV4(BuildEntryV4Input{
			EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("p-%04d", i),
			Kind: "fact", TemporalLaw: "state", Topic: topics[i%len(topics)],
			SubjectKey: fmt.Sprintf("slot.%04d", i),
			Title:      fmt.Sprintf("State claim #%04d", i),
			Body:       fmt.Sprintf("Claim body #%04d", i),
			EventTime:  EventTime{Time: ts, Basis: "exact"}, RecordedAt: ts,
			SourceType: "told", Provenance: "told:agent", Confidence: "reported",
		})
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(ledgerDir, filepath.FromSlash(rec.RelPath))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	led, err := LoadLedger(context.Background(), h, cfg)
	if err != nil {
		t.Fatal(err)
	}

	seen := map[string]bool{}
	cursor := ""
	pages := 0
	for {
		pages++
		if pages > 20 {
			t.Fatalf("pagination loop exceeded 20 pages; seen=%d", len(seen))
		}
		snap, _, _, err := svc.WorldFromLedger(context.Background(), h, cfg, led, WorldOptions{
			Cursor:      cursor,
			BudgetBytes: 4096,
			StateLimit:  150,
		})
		if err != nil {
			t.Fatalf("page %d WorldFromLedger: %v", pages, err)
		}
		if snap.TotalActive != total || snap.TotalState != total {
			t.Fatalf("page %d counts mismatch: TotalActive=%d TotalState=%d want %d", pages, snap.TotalActive, snap.TotalState, total)
		}
		pageCount := 0
		for _, ts := range snap.Topics {
			for _, c := range ts.Claims {
				if seen[c.ID] {
					t.Fatalf("duplicate claim %s on page %d", c.ID, pages)
				}
				seen[c.ID] = true
				pageCount++
			}
		}
		if pageCount == 0 {
			t.Fatalf("page %d returned 0 claims before reaching total=%d (seen=%d)", pages, total, len(seen))
		}
		if len(seen) == total {
			break
		}
		// Advance cursor to next state offset.
		nextOff := snap.StateOffset + pageCount
		cursor = EncodeWorldCursor("state", nextOff, snap.LedgerHead)
	}
	if len(seen) != total {
		t.Fatalf("expected %d unique claims across pages, got %d", total, len(seen))
	}
}

func TestLazyLoadLedgerNeverSkipsCorruptEntries(t *testing.T) {
	base := t.TempDir()
	projDir := filepath.Join(base, "proj")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	svc := &Service{
		BlocklistPath: filepath.Join(base, "absent-blocklist"),
		Clock:         func() time.Time { return now },
	}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, Config{
		DisplayName: "corrupt-check",
		EntityKind:  "project",
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	if _, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "runtime", Title: "Healthy entry", Body: "Valid content.",
		SourceType: "told:human", IdempotencyKey: "healthy-1",
	}); err != nil {
		t.Fatal(err)
	}
	// Drop a corrupt entry file into entries/00/.
	corruptDir := filepath.Join(ledgerDir, "entries", "00")
	if err := os.MkdirAll(corruptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	corruptPath := filepath.Join(corruptDir, "k-00deadbeef0000000000000000.md")
	if err := os.WriteFile(corruptPath, []byte("not-valid-frontmatter-corrupt-payload"), 0o600); err != nil {
		t.Fatal(err)
	}

	led, err := LoadLedger(context.Background(), h, cfg)
	if err != nil {
		t.Fatalf("LoadLedger: %v", err)
	}
	if accErr := led.AccessError(); accErr == nil || ErrorPayload(accErr).Code != ErrCorruptEntry {
		t.Fatalf("corrupt entry was silently skipped! AccessError=%v", accErr)
	}
	if dmg := currentDamage(h, "entries"); len(dmg) == 0 {
		t.Fatalf("corrupt entry was not recorded in currentDamage!")
	}
}
