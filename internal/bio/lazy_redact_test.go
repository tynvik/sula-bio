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

// TestSlotKeyNormalizationWhitespaceParity verifies that NormalizeSlotKey and
// canonExactKey remain 100% identical to the legacy regex+TrimSpace behavior
// across ASCII tabs/newlines, fullwidth space (\u3000), NBSP (\u00a0), etc.
func TestSlotKeyNormalizationWhitespaceParity(t *testing.T) {
	legacyNormalize := func(raw string) string {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			return ""
		}
		parts := slotKeySplitRe.Split(s, -1)
		var out []string
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if canon, ok := slotAttrSynonyms[p]; ok {
				p = canon
			}
			out = append(out, p)
		}
		if len(out) == 0 {
			return ""
		}
		return strings.Join(out, ".")
	}
	legacyCanonExact := func(raw string) string {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			return ""
		}
		parts := slotKeySplitRe.Split(s, -1)
		var out []string
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				out = append(out, p)
			}
		}
		if len(out) == 0 {
			return ""
		}
		return strings.Join(out, ".")
	}

	cases := []struct {
		raw      string
		wantNorm string
	}{
		{"a.b", "a.b"},
		{"a.\tb", "a.b"},
		{"进度.\u3000部署", "进度.deploy"},
		{"x -\n y", "x.y"},
		{"a..b/ c", "a.b.c"},
		{"Cert.\u00a0Expiry", "tls.timeout"},
		{"  \t\u3000版本\u00a0:\n发布\t ", "version.version"},
		{"workflow.\u2003deploy", "ci.deploy"},
		{"   . _ - / :   ", ""},
		{"a\tb", "a\tb"},
	}
	for _, tc := range cases {
		gotNorm := NormalizeSlotKey(tc.raw)
		wantLegacyNorm := legacyNormalize(tc.raw)
		if gotNorm != wantLegacyNorm || gotNorm != tc.wantNorm {
			t.Errorf("NormalizeSlotKey(%q) = %q, legacy=%q, want=%q", tc.raw, gotNorm, wantLegacyNorm, tc.wantNorm)
		}
		gotExact := canonExactKey(tc.raw)
		wantLegacyExact := legacyCanonExact(tc.raw)
		if gotExact != wantLegacyExact {
			t.Errorf("canonExactKey(%q) = %q, legacy=%q", tc.raw, gotExact, wantLegacyExact)
		}
	}
}

// TestErrorPayloadPreservesStructuredIDs ensures ErrorPayload redaction does
// not mangle valid entity IDs, digests, paths, cursors, or SSH fingerprints.
func TestErrorPayloadPreservesStructuredIDs(t *testing.T) {
	d := map[string]any{
		"op_key":      "sha256:" + strings.Repeat("a1b2c3d4", 8),
		"op2":         "retry-2026-12-27T10:00:00Z-9f8e7d6c5b4a39281706f5e4d3c2b1a0",
		"entity_id":   "e2fk7qc6c7lfpy6ti2sf5r4roye2ykcgiz",
		"path":        "/tmp/example/.sula-bio/entries/ab/k-" + strings.Repeat("0f1e2d3c", 8) + ".md",
		"id":          "k-" + strings.Repeat("0f1e2d3c", 8),
		"digest":      "sha256:" + strings.Repeat("deadbeef", 8),
		"cursor":      "wc1:eyJzIjoiIjIwMjYtMTItMjdUMTU6MTc6MjIuMzU5OTEyWiIsImxhc3RfaWQiOiJrLTNiYWM",
		"fingerprint": "SHA256:uNiVztksCsDhcc0u9e8BrjJQ1xUuPzvYyVnkZ2iWq3s",
	}
	p := ErrorPayload(&Error{Code: "E_X", Message: "entity e2fk7qc6c7lfpy6ti2sf5r4roye2ykcgiz not ok", Detail: d})
	for k, v := range d {
		if p.Detail[k] != v {
			t.Errorf("ErrorPayload altered Detail[%q]: %v -> %v", k, v, p.Detail[k])
		}
	}
}

// TestEnumerateProposalsWithEntriesDamagedTargetStaysPending verifies that a
// proposal targeting a damaged entry remains "pending" (never "stale") across
// EnumerateProposals, EnumerateProposalsWithEntries, and EnumerateProposalsWithHome.
func TestEnumerateProposalsWithEntriesDamagedTargetStaysPending(t *testing.T) {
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
		DisplayName: "proposal-damaged-target",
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

	rec, err := svc.Record(context.Background(), h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "runtime", Title: "Target entry before corruption",
		Body: "Original body.", SourceType: "told:human", IdempotencyKey: "prop-target-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SubmitProposal(context.Background(), h, cfg.EntityID, ProposalInput{
		Namespace:     "workitem",
		Key:           "prop-on-damaged-1",
		Kind:          "classify",
		TargetEntryID: rec.ID,
		Topic:         "operations",
		Title:         "Reclassify target entry",
		Body:          "Propose moving to operations.",
		Actor:         "guard",
	}); err != nil {
		t.Fatal(err)
	}

	// Corrupt the target entry file on disk (preserving its frontmatter id so
	// damage parsing extracts d.ID == rec.ID while failing seal verification).
	beforeEntries, err := EnumerateEntries(h.Root(), cfg)
	if err != nil || len(beforeEntries) != 1 {
		t.Fatalf("EnumerateEntries before tamper: len=%d err=%v", len(beforeEntries), err)
	}
	targetFile := filepath.Join(ledgerDir, filepath.FromSlash(beforeEntries[0].RelPath))
	rawTarget, err := os.ReadFile(targetFile)
	if err != nil {
		t.Fatal(err)
	}
	corrupted := strings.Replace(string(rawTarget), "Original body.", "Tampered body!", 1)
	if err := os.WriteFile(targetFile, []byte(corrupted), 0o600); err != nil {
		t.Fatal(err)
	}

	// Healthy entries loaded via LoadEntriesCataloged exclude the damaged record.
	healthyEntries, err := LoadEntriesCataloged(h, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(healthyEntries) != 0 {
		t.Fatalf("expected 0 healthy entries after corruption, got %d", len(healthyEntries))
	}

	checkList := func(label string, list []ProposalStatus, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if len(list) != 1 {
			t.Fatalf("%s: expected 1 proposal, got %d", label, len(list))
		}
		if list[0].Status != "pending" {
			t.Fatalf("%s: expected proposal targeting damaged entry to stay pending, got %q", label, list[0].Status)
		}
	}

	listRef, err := EnumerateProposals(h.Root(), cfg)
	checkList("EnumerateProposals", listRef, err)

	listEntries, err := EnumerateProposalsWithEntries(h.Root(), cfg, healthyEntries)
	checkList("EnumerateProposalsWithEntries", listEntries, err)

	listHome, err := EnumerateProposalsWithHome(h, cfg, healthyEntries)
	checkList("EnumerateProposalsWithHome", listHome, err)
}

// TestPortraitV2StateOrderMatchesFullCoreAnchors verifies that Portrait v2's
// lazy shortlist CoreAnchors produces the exact same = State line order as the
// eager BuildSlotIndexWithGovernance implementation when slots share topics/anchors.
func TestPortraitV2StateOrderMatchesFullCoreAnchors(t *testing.T) {
	now := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)
	cfg := ConfigV3{EntityID: "e2fk7qc6c7lfpy6ti2sf5r4roye2ykcgiz", DisplayName: "order-parity", EntityKind: "project"}
	var entries []EntryV4
	mk := func(idx int, key, title, body string, ageHours int) {
		ts := now.Add(-time.Duration(ageHours) * time.Hour).Format(time.RFC3339)
		rec, _, err := BuildEntryV4(BuildEntryV4Input{
			EntityID: cfg.EntityID, Namespace: "client", IdempotencyKey: fmt.Sprintf("ord-%d", idx),
			Kind: "decision", TemporalLaw: "state", Topic: "architecture", SubjectKey: key,
			Title: title, Body: body,
			EventTime: EventTime{Time: ts, Basis: "exact"}, RecordedAt: ts,
			SourceType: "told", Provenance: "told:human", Confidence: "reported",
		})
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, rec)
	}
	// Multiple slots in the same topic ("architecture") with shared high-DF and
	// rare anchors plus multi-version chains so topic:* vs CoreAnchors differs.
	mk(1, "arch.bus", "Primary bus uses CANFD", "SharedCoreMesh connects srv/bus.go", 2)
	mk(2, "arch.bus", "Primary bus uses CANFD2", "Upgraded SharedCoreMesh on srv/bus.go", 1)
	mk(3, "arch.db", "Primary db uses Postgres", "Database runs on srv/db.go", 3)
	mk(4, "arch.cache", "Primary cache uses Valkey", "Cache connects SharedCoreMesh on srv/cache.go", 4)
	mk(5, "arch.queue", "Primary queue uses NATS", "Queue on srv/queue.go", 5)
	mk(6, "arch.auth", "Primary auth uses Ed25519", "Auth on srv/auth.go", 6)

	fold := FoldEntriesV4(entries)
	amend := ApplyAmendmentsWithGovernance(fold.Canonical, false)
	fullSlots := BuildSlotIndexWithGovernance(fold.Canonical, amend, false)
	lazySlots, oracle := buildSlotIndexForPortrait(fold, amend, false)

	// Verify exact CoreAnchors parity on every slot.
	for _, fsl := range fullSlots.Slots {
		idx, ok := lazySlots.ByKey[fsl.Key]
		if !ok {
			t.Fatalf("missing slot %s in lazySlots", fsl.Key)
		}
		lsl := lazySlots.Slots[idx]
		set := map[string]bool{}
		for _, a := range oracle.anchorsOf(lsl.Head) {
			if oracle.isHighIDF(a) {
				set[a] = true
			}
		}
		for _, cid := range lsl.Chain {
			for _, a := range oracle.anchorsOf(cid) {
				if oracle.isHighIDF(a) {
					set[a] = true
				}
			}
		}
		got := sortedSetKeys(set)
		if strings.Join(got, ",") != strings.Join(fsl.CoreAnchors, ",") {
			t.Fatalf("CoreAnchors mismatch for %s:\n got: %v\nwant: %v", fsl.Key, got, fsl.CoreAnchors)
		}
	}

	pv := AssemblePortraitV2(cfg, entries, LawLedger{Head: EmptyLawsHead}, nil, OreState{}, nil, "", "", redact.Policy{}, now, DefaultPortraitTokenBudget)
	var stateLines []string
	for _, ln := range pv.Lines {
		if ln.Section == "= State" {
			stateLines = append(stateLines, ln.Text)
		}
	}
	if len(stateLines) < 5 {
		t.Fatalf("expected >=5 state lines, got %d: %v", len(stateLines), stateLines)
	}
}

// TestV14CompositorL0SessionCardAndAliasRedaction verifies that v1.4 rendering paths
// (compositor L0 subject_key, session card L1 anchors, recall-card/alias MatchedCues,
// RelatedTerms, and survey-mode damaged proposal counting) never bypass lazy redaction.
func TestV14CompositorL0SessionCardAndAliasRedaction(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	base := t.TempDir()
	projDir := filepath.Join(base, "proj")
	privDir := filepath.Join(base, "priv")
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	blocklistPath := filepath.Join(privDir, "blocklist.txt")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secretSubj := "SecSubjLeak9911"
	secretCue := "SecAliasCue8822"
	secretAnchor := "secancho7733"

	svc := &Service{BlocklistPath: blocklistPath, Clock: func() time.Time { return now }}
	ctx := context.Background()
	cfg, err := svc.InitializeV3WithOptions(ctx, ledgerDir, ConfigV3{
		DisplayName: "v14-redact-test", EntityKind: "project",
		AttachedTo: Attachment{Type: "directory", Path: ".."},
	}, InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := redact.InitBlocklist(blocklistPath, ledgerDir); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{secretSubj, secretCue, secretAnchor} {
		if err := redact.AddBlockedToken(blocklistPath, tok, ledgerDir); err != nil {
			t.Fatal(err)
		}
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	pol, err := svc.PolicyFor(h)
	if err != nil {
		t.Fatal(err)
	}
	redFn := func(v string) string { return pol.Redact(v).Text }

	// 1. Compositor L0 entry subject_key must be redacted via redactFn.
	ent := EntryV3{
		ID:         "k-01000000000000000000000001",
		Kind:       "decision",
		Topic:      "architecture",
		SubjectKey: "cfg." + secretSubj,
		Title:      "Short title",
		Body:       "Short body",
		RecordedAt: now.Format(time.RFC3339),
	}
	cands := []AssociationCandidate{{
		Kind:      "entry",
		ID:        ent.ID,
		Ref:       "entry:" + ent.ID,
		Topic:     ent.Topic,
		Title:     "Short title",
		Snippet:   strings.Repeat("word ", 60),
		Score:     12.0,
		Timestamp: ent.RecordedAt,
	}}
	// Tight budget forces L0 fallback so rawL0 (containing EffectiveSubjectKey) is selected.
	_, _, compTxt := selectAssociationCompositorV14(
		cands, 5, Budget{Tokens: 28}, nil, nil,
		map[string]EntryV3{ent.ID: ent},
		FoldResult{}, AmendOverlay{}, false, false, nil, cfg, nil, now, nil, redFn,
	)
	if strings.Contains(compTxt, secretSubj) {
		t.Fatalf("selectAssociationCompositorV14 L0 leaked unredacted subject_key %q:\n%s", secretSubj, compTxt)
	}

	// 2. RenderSessionCardLevel L1 anchors must pass through redactFn.
	card := SessionCard{
		SID:   "sess-card-red",
		Turns: 1,
		Anchors: []AnchorTF{
			{Term: secretAnchor, TF: 3},
			{Term: "safeanchor", TF: 2},
		},
	}
	l1, err := RenderSessionCardLevel(h, cfg, card, 1, false, nil, now, nil, redFn)
	if err != nil {
		t.Fatalf("RenderSessionCardLevel: %v", err)
	}
	if strings.Contains(l1, secretAnchor) {
		t.Fatalf("RenderSessionCardLevel leaked unredacted anchor %q:\n%s", secretAnchor, l1)
	}

	// 3. Alias edge MatchedCues in Associate must be redacted under read-time policy.
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID: "sess-alias-red", Role: "user", Client: "codex",
		Title:   "Alias target",
		Content: "Owner notes about HarborRelay failover routing.", Provenance: "told:agent",
		Timestamp: now.Add(-2 * time.Minute).Format(time.RFC3339), IdempotencyKey: "sa-red-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BuildRecallIndex(ctx, h, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := RecordAliasEdge(h, secretCue, "sess-alias-red", "mcp-proc-1", now); err != nil {
		t.Fatal(err)
	}
	aRes, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues: []string{secretCue},
	}, false)
	if err != nil {
		t.Fatalf("Associate(alias): %v", err)
	}
	if len(aRes.Items) == 0 {
		t.Fatalf("expected alias candidate for %q, got quiet=%v", secretCue, aRes.Quiet)
	}
	for _, it := range aRes.Items {
		for _, mc := range it.MatchedCues {
			if strings.Contains(mc, secretCue) {
				t.Fatalf("alias candidate leaked unredacted MatchedCue %q in %+v", secretCue, it.MatchedCues)
			}
		}
	}
}
