package capture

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
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

func writeClaudeTranscript(t *testing.T, path string, mtime time.Time, records []map[string]any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for _, r := range records {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func TestV13NearProbeTenantIsolationAndWholeSessionExclusion(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return now }}

	t.Run("cross_tenant_conflict_blocked_and_matches_harvest", func(t *testing.T) {
		base := t.TempDir()
		fakeHome := filepath.Join(base, "home")
		cfgDir := filepath.Join(base, "config")
		dataDir := filepath.Join(base, "data")
		for _, d := range []string{fakeHome, cfgDir, dataDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}

		acmeRoot := filepath.Join(base, "acme")
		globexRoot := filepath.Join(base, "globex")
		acmeEID, acmeLedger := initTestEntity(t, svc, acmeRoot, "acme-app", "acme", true)
		globexEID, globexLedger := initTestEntity(t, svc, globexRoot, "globex-app", "globex", true)

		conflictFile := filepath.Join(fakeHome, ".claude", "projects", "cross", "conflict-1.jsonl")
		writeClaudeTranscript(t, conflictFile, now.Add(-3*time.Minute), []map[string]any{
			{
				"type":       "user",
				"sessionId":  "conflict-1",
				"uuid":       "u-conflict-1",
				"timestamp":  now.Add(-3 * time.Minute).Format(time.RFC3339),
				"title":      "Cross-Tenant Merger Secret",
				"workspaces": []string{acmeRoot, globexRoot},
				"message":    map[string]any{"role": "user", "content": "Compare ACME_VAULT_KEY and GLOBEX_PRICING_MATRIX"},
			},
		})

		acmeSnap := ProbeNearFieldReadOnly(ctx, NearProbeOptions{
			EntityID:      acmeEID,
			EntityRoot:    acmeRoot,
			LedgerDir:     acmeLedger,
			UserHome:      fakeHome,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			Now:           now,
		})
		if len(acmeSnap.Sessions) != 0 {
			t.Fatalf("TENANT LEAK to acme: expected 0 near sessions on cross-tenant conflict, got %+v", acmeSnap.Sessions)
		}

		globexSnap := ProbeNearFieldReadOnly(ctx, NearProbeOptions{
			EntityID:      globexEID,
			EntityRoot:    globexRoot,
			LedgerDir:     globexLedger,
			UserHome:      fakeHome,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			Now:           now,
		})
		if len(globexSnap.Sessions) != 0 {
			t.Fatalf("TENANT LEAK to globex: expected 0 near sessions on cross-tenant conflict, got %+v", globexSnap.Sessions)
		}

		// Confirm normal Harvest also blocks projection with E_TENANT_ISOLATION (appended=0, conflicts=1).
		rep, err := Harvest(ctx, svc, HarvestOptions{
			UserHome:      fakeHome,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			Source:        "claude-jsonl",
			ExtraLedgers:  []string{acmeLedger, globexLedger},
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("Harvest failed: %v", err)
		}
		if rep.TurnsAppended != 0 || rep.Attribution.TenantConflicts != 1 {
			t.Fatalf("expected Harvest appended=0 conflicts=1, got appended=%d conflicts=%d",
				rep.TurnsAppended, rep.Attribution.TenantConflicts)
		}
	})

	t.Run("non_conflicting_session_still_visible_only_to_owner", func(t *testing.T) {
		base := t.TempDir()
		fakeHome := filepath.Join(base, "home")
		cfgDir := filepath.Join(base, "config")
		dataDir := filepath.Join(base, "data")
		for _, d := range []string{fakeHome, cfgDir, dataDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}

		acmeRoot := filepath.Join(base, "acme")
		globexRoot := filepath.Join(base, "globex")
		acmeEID, acmeLedger := initTestEntity(t, svc, acmeRoot, "acme-app", "acme", true)
		globexEID, globexLedger := initTestEntity(t, svc, globexRoot, "globex-app", "globex", true)

		cleanFile := filepath.Join(fakeHome, ".claude", "projects", "acme", "clean-acme.jsonl")
		writeClaudeTranscript(t, cleanFile, now.Add(-2*time.Minute), []map[string]any{
			{
				"type":      "user",
				"sessionId": "clean-acme",
				"uuid":      "u-clean-1",
				"timestamp": now.Add(-2 * time.Minute).Format(time.RFC3339),
				"title":     "Acme Sprint Plan",
				"cwd":       acmeRoot,
				"message":   map[string]any{"role": "user", "content": "Ship AcmeAuthToken rotation service"},
			},
		})

		acmeSnap := ProbeNearFieldReadOnly(ctx, NearProbeOptions{
			EntityID:      acmeEID,
			EntityRoot:    acmeRoot,
			LedgerDir:     acmeLedger,
			UserHome:      fakeHome,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			Now:           now,
		})
		if len(acmeSnap.Sessions) != 1 {
			t.Fatalf("expected 1 near session for acme, got %+v", acmeSnap.Sessions)
		}
		got := acmeSnap.Sessions[0]
		if !strings.Contains(got.LastHumanQuote, "AcmeAuthToken") || got.Title != "Acme Sprint Plan" || len(got.Anchors) == 0 {
			t.Fatalf("unexpected clean session payload: %+v", got)
		}

		globexSnap := ProbeNearFieldReadOnly(ctx, NearProbeOptions{
			EntityID:      globexEID,
			EntityRoot:    globexRoot,
			LedgerDir:     globexLedger,
			UserHome:      fakeHome,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			Now:           now,
		})
		if len(globexSnap.Sessions) != 0 {
			t.Fatalf("expected 0 near sessions for globex, got %+v", globexSnap.Sessions)
		}
	})

	t.Run("whole_session_excluded_when_any_turn_has_tenant_conflict", func(t *testing.T) {
		base := t.TempDir()
		fakeHome := filepath.Join(base, "home")
		cfgDir := filepath.Join(base, "config")
		dataDir := filepath.Join(base, "data")
		for _, d := range []string{fakeHome, cfgDir, dataDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}

		acmeRoot := filepath.Join(base, "acme")
		globexRoot := filepath.Join(base, "globex")
		acmeEID, acmeLedger := initTestEntity(t, svc, acmeRoot, "acme-app", "acme", true)
		globexEID, globexLedger := initTestEntity(t, svc, globexRoot, "globex-app", "globex", true)

		// Mixed session 1: Turn 1 conflicts (acme+globex), Turn 2 only mentions acme.
		mixed1 := filepath.Join(fakeHome, ".claude", "projects", "mix", "mixed-1.jsonl")
		writeClaudeTranscript(t, mixed1, now.Add(-5*time.Minute), []map[string]any{
			{
				"type":       "user",
				"sessionId":  "mixed-1",
				"uuid":       "m1-u1",
				"timestamp":  now.Add(-6 * time.Minute).Format(time.RFC3339),
				"title":      "Merger Thread With Globex Numbers",
				"workspaces": []string{acmeRoot, globexRoot},
				"message":    map[string]any{"role": "user", "content": "Cross-check Globex Q4 margin"},
			},
			{
				"type":      "user",
				"sessionId": "mixed-1",
				"uuid":      "m1-u2",
				"timestamp": now.Add(-5 * time.Minute).Format(time.RFC3339),
				"title":     "Merger Thread With Globex Numbers",
				"cwd":       acmeRoot,
				"message":   map[string]any{"role": "user", "content": "Follow up on Acme side only"},
			},
		})

		// Mixed session 2: Turn 1 is clean acme, Turn 2 conflicts (acme+globex).
		mixed2 := filepath.Join(fakeHome, ".claude", "projects", "mix", "mixed-2.jsonl")
		writeClaudeTranscript(t, mixed2, now.Add(-4*time.Minute), []map[string]any{
			{
				"type":      "user",
				"sessionId": "mixed-2",
				"uuid":      "m2-u1",
				"timestamp": now.Add(-4 * time.Minute).Format(time.RFC3339),
				"title":     "Started Clean Then Crossed Tenant",
				"cwd":       acmeRoot,
				"message":   map[string]any{"role": "user", "content": "Draft Acme release checklist"},
			},
			{
				"type":          "assistant",
				"sessionId":     "mixed-2",
				"uuid":          "m2-a2",
				"timestamp":     now.Add(-3 * time.Minute).Format(time.RFC3339),
				"cwd":           acmeRoot,
				"paths_touched": []string{filepath.Join(globexRoot, "secret.txt")},
				"message":       map[string]any{"role": "assistant", "content": "Inspecting globex file"},
			},
		})

		// Separate clean session for acme MUST still appear.
		cleanFile := filepath.Join(fakeHome, ".claude", "projects", "mix", "clean-only.jsonl")
		writeClaudeTranscript(t, cleanFile, now.Add(-2*time.Minute), []map[string]any{
			{
				"type":      "user",
				"sessionId": "clean-only",
				"uuid":      "c-u1",
				"timestamp": now.Add(-2 * time.Minute).Format(time.RFC3339),
				"title":     "Pure Acme Work",
				"cwd":       acmeRoot,
				"message":   map[string]any{"role": "user", "content": "Pure Acme refactor task"},
			},
		})

		acmeSnap := ProbeNearFieldReadOnly(ctx, NearProbeOptions{
			EntityID:      acmeEID,
			EntityRoot:    acmeRoot,
			LedgerDir:     acmeLedger,
			UserHome:      fakeHome,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			Now:           now,
		})
		if len(acmeSnap.Sessions) != 1 || acmeSnap.Sessions[0].SessionID != "claude-clean-only" {
			t.Fatalf("expected only clean-only session for acme (mixed-1 and mixed-2 excluded), got %+v", acmeSnap.Sessions)
		}

		globexSnap := ProbeNearFieldReadOnly(ctx, NearProbeOptions{
			EntityID:      globexEID,
			EntityRoot:    globexRoot,
			LedgerDir:     globexLedger,
			UserHome:      fakeHome,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			Now:           now,
		})
		if len(globexSnap.Sessions) != 0 {
			t.Fatalf("expected 0 sessions for globex, got %+v", globexSnap.Sessions)
		}
	})

	t.Run("non_writable_ledger_excluded_from_near_field", func(t *testing.T) {
		base := t.TempDir()
		fakeHome := filepath.Join(base, "home")
		cfgDir := filepath.Join(base, "config")
		dataDir := filepath.Join(base, "data")
		for _, d := range []string{fakeHome, cfgDir, dataDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}

		roRoot := filepath.Join(base, "ro-acme")
		roEID, roLedger := initTestEntity(t, svc, roRoot, "ro-acme", "acme", true)
		// Mark FORMAT read=1 write=2 (readable on this v1 binary, FormatAccess.CanWrite() == false)
		// so normal Harvest skips projection (!Writable).
		if err := os.WriteFile(filepath.Join(roLedger, "FORMAT"), []byte("sula-bio/format read=1 write=2\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		cleanFile := filepath.Join(fakeHome, ".claude", "projects", "ro", "ro-sess.jsonl")
		writeClaudeTranscript(t, cleanFile, now.Add(-2*time.Minute), []map[string]any{
			{
				"type":      "user",
				"sessionId": "ro-sess",
				"uuid":      "ro-u1",
				"timestamp": now.Add(-2 * time.Minute).Format(time.RFC3339),
				"title":     "Readonly Target Attempt",
				"cwd":       roRoot,
				"message":   map[string]any{"role": "user", "content": "Should not appear in non-writable ledger near-field"},
			},
		})

		roSnap := ProbeNearFieldReadOnly(ctx, NearProbeOptions{
			EntityID:      roEID,
			EntityRoot:    roRoot,
			LedgerDir:     roLedger,
			UserHome:      fakeHome,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			Now:           now,
		})
		if len(roSnap.Sessions) != 0 {
			t.Fatalf("expected 0 near sessions for non-writable ledger, got %+v", roSnap.Sessions)
		}
	})

	t.Run("post_harvest_follow_up_in_previously_conflicted_session_still_excluded", func(t *testing.T) {
		base := t.TempDir()
		fakeHome := filepath.Join(base, "home")
		cfgDir := filepath.Join(base, "config")
		dataDir := filepath.Join(base, "data")
		for _, d := range []string{fakeHome, cfgDir, dataDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}

		acmeRoot := filepath.Join(base, "acme")
		globexRoot := filepath.Join(base, "globex")
		acmeEID, acmeLedger := initTestEntity(t, svc, acmeRoot, "acme-app", "acme", true)
		_, globexLedger := initTestEntity(t, svc, globexRoot, "globex-app", "globex", true)

		convFile := filepath.Join(fakeHome, ".claude", "projects", "cross", "post-harvest-mix.jsonl")
		t1 := map[string]any{
			"type":       "user",
			"sessionId":  "post-harvest-mix",
			"uuid":       "ph-u1",
			"timestamp":  now.Add(-6 * time.Minute).Format(time.RFC3339),
			"title":      "Cross-Tenant Deal Room",
			"workspaces": []string{acmeRoot, globexRoot},
			"message":    map[string]any{"role": "user", "content": "Shared Globex and Acme valuation"},
		}
		writeClaudeTranscript(t, convFile, now.Add(-6*time.Minute), []map[string]any{t1})

		// Harvest advances adapter cursor past Turn 1 and records conflict residue in spool + health.json.
		rep, err := Harvest(ctx, svc, HarvestOptions{
			UserHome:      fakeHome,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			Source:        "claude-jsonl",
			ExtraLedgers:  []string{acmeLedger, globexLedger},
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("Harvest failed: %v", err)
		}
		if rep.TurnsAppended != 0 || rep.Attribution.TenantConflicts != 1 {
			t.Fatalf("expected Harvest appended=0 conflicts=1, got appended=%d conflicts=%d",
				rep.TurnsAppended, rep.Attribution.TenantConflicts)
		}

		// Now append Turn 2 mentioning only acmeRoot to the SAME conversation file.
		t2 := map[string]any{
			"type":      "user",
			"sessionId": "post-harvest-mix",
			"uuid":      "ph-u2",
			"timestamp": now.Add(-2 * time.Minute).Format(time.RFC3339),
			"title":     "Cross-Tenant Deal Room",
			"cwd":       acmeRoot,
			"message":   map[string]any{"role": "user", "content": "Follow up note in conflicted thread"},
		}
		writeClaudeTranscript(t, convFile, now.Add(-2*time.Minute), []map[string]any{t1, t2})

		acmeSnap := ProbeNearFieldReadOnly(ctx, NearProbeOptions{
			EntityID:      acmeEID,
			EntityRoot:    acmeRoot,
			LedgerDir:     acmeLedger,
			UserHome:      fakeHome,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			Now:           now,
		})
		if len(acmeSnap.Sessions) != 0 {
			t.Fatalf("expected post-harvest continuation of conflicted session to stay excluded, got %+v", acmeSnap.Sessions)
		}
	})
}

func TestV13NearProbePrunesNoisySubtreesWithoutMissingTranscripts(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 15, 0, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return now }}

	base := t.TempDir()
	fakeHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "config", "sula-bio")
	dataDir := filepath.Join(base, "data")
	for _, d := range []string{fakeHome, cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	targetRoot := filepath.Join(base, "acme-main")
	targetEID, targetLedger := initTestEntity(t, svc, targetRoot, "acme-main", "acme", true)

	// Register 20 unrelated ledgers + 1 cross-tenant ledger ("globex") in registry.json
	// to verify LazyRegistry avoids opening unrelated ledgers while preserving tenant isolation.
	regs := map[string]route.Registration{
		"acme-main": {EntityID: targetEID, Path: targetLedger},
	}
	globexRoot := filepath.Join(base, "globex-other")
	globexEID, globexLedger := initTestEntity(t, svc, globexRoot, "globex-other", "globex", true)
	regs["globex-other"] = route.Registration{EntityID: globexEID, Path: globexLedger}
	for i := 0; i < 20; i++ {
		name := fmt.Sprintf("unrelated-%02d", i)
		rRoot := filepath.Join(base, name)
		rEID, rLedger := initTestEntity(t, svc, rRoot, name, "", true)
		regs[name] = route.Registration{EntityID: rEID, Path: rLedger}
	}
	regRaw, err := json.MarshalIndent(regs, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "registry.json"), append(regRaw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	// Build a noisy host wrapper directory mimicking >4,000 distractor files in
	// .system_generated/steps/, .system_generated/tasks/, scratch/, builtin/,
	// browser_recordings/, and custom artifact subdirs, alongside 2 real transcripts.
	wrapperRoot := filepath.Join(fakeHome, "Library", "Application Support", "TestWrapper", "agy-sessions")
	sessHash := filepath.Join(wrapperRoot, "hash001")
	noisyFiles := 0
	writeNoisy := func(p string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("noise\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		noisyFiles++
	}

	// Non-transcript sibling dirs under sessHash (builtin, browser_recordings, mcp, cache).
	for _, sub := range []string{"builtin", "browser_recordings", "mcp", "annotations", "cache"} {
		for i := 0; i < 120; i++ {
			writeNoisy(filepath.Join(sessHash, sub, fmt.Sprintf("bucket-%02d", i%10), fmt.Sprintf("item-%03d.json", i)))
		}
	}

	// 12 conversations under brain/ with massive steps/, tasks/, scratch/, and custom artifact subtrees.
	convCount := 12
	stepsPerConv := 250
	if testing.Short() {
		stepsPerConv = 40
	}
	for c := 0; c < convCount; c++ {
		convDir := filepath.Join(sessHash, "brain", fmt.Sprintf("conv-%02d", c))
		for s := 0; s < stepsPerConv; s++ {
			writeNoisy(filepath.Join(convDir, ".system_generated", "steps", fmt.Sprintf("%d", s), "output.txt"))
		}
		for k := 0; k < 20; k++ {
			writeNoisy(filepath.Join(convDir, ".system_generated", "tasks", fmt.Sprintf("task-%d.log", k)))
			writeNoisy(filepath.Join(convDir, "scratch", fmt.Sprintf("tmp-%d.txt", k)))
			writeNoisy(filepath.Join(convDir, "custom-exports", fmt.Sprintf("art-%d.json", k)))
		}
		// Decoy transcript.jsonl files inside pruned subtrees MUST NEVER be picked up.
		writeNoisy(filepath.Join(convDir, ".system_generated", "steps", "1", "transcript.jsonl"))
		writeNoisy(filepath.Join(convDir, "scratch", "transcript.jsonl"))
	}

	// Real transcript #1 (both transcript_full.jsonl and transcript.jsonl -> prefer_siblings keeps full).
	realLogs1 := filepath.Join(sessHash, "brain", "conv-01", ".system_generated", "logs")
	if err := os.MkdirAll(realLogs1, 0o700); err != nil {
		t.Fatal(err)
	}
	realFull1 := filepath.Join(realLogs1, "transcript_full.jsonl")
	realShort1 := filepath.Join(realLogs1, "transcript.jsonl")
	line1, _ := json.Marshal(map[string]any{
		"step_index":      1,
		"source":          "USER_EXPLICIT",
		"type":            "USER_INPUT",
		"conversation_id": "conv-01",
		"created_at":      now.Add(-3 * time.Minute).Format(time.RFC3339),
		"cwd":             targetRoot,
		"title":           "Noisy Tree Live Session One",
		"content":         "Valid live utterance from conv-01 full transcript",
	})
	if err := os.WriteFile(realFull1, append(line1, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(realShort1, []byte(`{"step_index":1,"source":"USER_EXPLICIT","type":"USER_INPUT","content":"SHOULD_BE_DEDUPED"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(realFull1, now.Add(-3*time.Minute), now.Add(-3*time.Minute))
	_ = os.Chtimes(realShort1, now.Add(-3*time.Minute), now.Add(-3*time.Minute))

	// Real transcript #2: cross-tenant conflict (acme + globex from lazy registry) -> MUST be blocked!
	realLogs2 := filepath.Join(sessHash, "brain", "conv-02", ".system_generated", "logs")
	if err := os.MkdirAll(realLogs2, 0o700); err != nil {
		t.Fatal(err)
	}
	realConflict2 := filepath.Join(realLogs2, "transcript.jsonl")
	line2, _ := json.Marshal(map[string]any{
		"step_index":      1,
		"source":          "USER_EXPLICIT",
		"type":            "USER_INPUT",
		"conversation_id": "conv-02",
		"created_at":      now.Add(-2 * time.Minute).Format(time.RFC3339),
		"workspace_uris":  []string{targetRoot, globexRoot},
		"title":           "Conflicted Cross-Tenant Session",
		"content":         "LAZY_REGISTRY_CONFLICT_MUST_NOT_LEAK",
	})
	if err := os.WriteFile(realConflict2, append(line2, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(realConflict2, now.Add(-2*time.Minute), now.Add(-2*time.Minute))

	// Also add a flat CLI layout (<cli_root>/<conv>/.system_generated/logs/transcript.jsonl) + noisy steps.
	cliRoot := filepath.Join(fakeHome, ".gemini", "antigravity-cli-flat")
	for s := 0; s < stepsPerConv; s++ {
		writeNoisy(filepath.Join(cliRoot, "cli-conv-01", ".system_generated", "steps", fmt.Sprintf("%d", s), "output.txt"))
	}
	writeNoisy(filepath.Join(cliRoot, "cli-conv-01", "scratch", "notes.txt"))
	cliLogs := filepath.Join(cliRoot, "cli-conv-01", ".system_generated", "logs")
	if err := os.MkdirAll(cliLogs, 0o700); err != nil {
		t.Fatal(err)
	}
	cliTranscript := filepath.Join(cliLogs, "transcript.jsonl")
	cliLine, _ := json.Marshal(map[string]any{
		"step_index":      1,
		"source":          "USER_EXPLICIT",
		"type":            "USER_INPUT",
		"conversation_id": "cli-conv-01",
		"created_at":      now.Add(-1 * time.Minute).Format(time.RFC3339),
		"cwd":             targetRoot,
		"title":           "Flat CLI Transcript",
		"content":         "Valid live utterance from flat CLI transcript",
	})
	if err := os.WriteFile(cliTranscript, append(cliLine, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(cliTranscript, now.Add(-1*time.Minute), now.Add(-1*time.Minute))

	// Also add a built-in claude-jsonl transcript + noisy tool-results/.
	claudeProj := filepath.Join(fakeHome, ".claude", "projects", "acme-proj")
	for i := 0; i < 150; i++ {
		writeNoisy(filepath.Join(claudeProj, "tool-results", fmt.Sprintf("res-%03d.txt", i)))
	}
	claudeFile := filepath.Join(claudeProj, "claude-live.jsonl")
	writeClaudeTranscript(t, claudeFile, now.Add(-4*time.Minute), []map[string]any{
		{
			"type":      "user",
			"sessionId": "claude-live",
			"uuid":      "cl-live-1",
			"timestamp": now.Add(-4 * time.Minute).Format(time.RFC3339),
			"cwd":       targetRoot,
			"title":     "Claude Live Session",
			"message":   map[string]any{"role": "user", "content": "Valid live utterance from claude-jsonl"},
		},
	})

	// Install a trust-approved host adapter using "**" glob patterns over both wrapperRoot and cliRoot.
	extAdapterPath := filepath.Join(cfgDir, "adapters", "wrapper-agy-jsonl.json")
	if err := os.MkdirAll(filepath.Dir(extAdapterPath), 0o700); err != nil {
		t.Fatal(err)
	}
	extAdapterJSON := fmt.Sprintf(`{
  "format": "sula-bio/adapter@1",
  "name": "wrapper-agy-jsonl",
  "client": "agy",
  "file_format": "jsonl",
  "paths": [
    "%s/**/transcript_full.jsonl",
    "%s/**/transcript.jsonl",
    "%s/**/.system_generated/logs/transcript.jsonl"
  ],
  "prefer_siblings": {
    "transcript.jsonl": "transcript_full.jsonl"
  },
  "turn_selector": {
    "role_map": {
      "USER_EXPLICIT": "user",
      "USER_INPUT": "user"
    }
  },
  "fields": {
    "conversation_id": ["/conversation_id"],
    "turn_index": ["/step_index"],
    "role": ["/source", "/type"],
    "content": ["/content"],
    "ts": ["/created_at"],
    "cwd": ["/cwd"],
    "workspace_from": ["/workspace_uris/*"],
    "title": ["/title"]
  }
}
`, filepath.ToSlash(wrapperRoot), filepath.ToSlash(wrapperRoot), filepath.ToSlash(cliRoot))
	if err := os.WriteFile(extAdapterPath, []byte(extAdapterJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	desc, err := ParseAdapterDescriptor([]byte(extAdapterJSON))
	if err != nil {
		t.Fatalf("ParseAdapterDescriptor: %v", err)
	}
	if _, err := ApproveTrustItem(filepath.Join(cfgDir, "trust.json"), "adapter", "wrapper-agy-jsonl", []byte(extAdapterJSON), now); err != nil {
		t.Fatalf("ApproveTrustItem: %v", err)
	}

	// 1. Direct DiscoverAdapterFiles check: must find ONLY the 3 real transcripts and 0 decoys.
	tDisc0 := time.Now()
	discovered := DiscoverAdapterFiles(desc, fakeHome)
	discDur := time.Since(tDisc0)
	if len(discovered) != 3 {
		t.Fatalf("expected exactly 3 real transcripts (0 decoys, sibling dedup active), got %d: %v", len(discovered), discovered)
	}
	for _, fp := range discovered {
		if strings.Contains(fp, string(os.PathSeparator)+"steps"+string(os.PathSeparator)) ||
			strings.Contains(fp, string(os.PathSeparator)+"scratch"+string(os.PathSeparator)) {
			t.Fatalf("PRUNE FAILURE: discovered decoy file inside pruned subtree: %s", fp)
		}
	}

	// 2. BuildAdapterScanCache + ProbeNearFieldReadOnly: strictly zero disk writes,
	// finds all 3 valid non-conflicting transcripts (conv-01, cli-conv-01, claude-live),
	// blocks cross-tenant conv-02 via LazyRegistry!
	writesBefore := store.WriteCount()
	tScan0 := time.Now()
	scanCache := BuildAdapterScanCache(cfgDir, dataDir, fakeHome)
	scanDur := time.Since(tScan0)

	tProbe0 := time.Now()
	snap := ProbeNearFieldReadOnly(ctx, NearProbeOptions{
		EntityID:      targetEID,
		EntityRoot:    targetRoot,
		LedgerDir:     targetLedger,
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		Now:           now,
		Timeout:       10 * time.Second,
		ScanCache:     scanCache,
	})
	probeDur := time.Since(tProbe0)

	if store.WriteCount() != writesBefore {
		t.Fatalf("READ-PURITY VIOLATION: store.WriteCount increased by %d", store.WriteCount()-writesBefore)
	}

	gotQuotes := map[string]bool{}
	for _, s := range snap.Sessions {
		if strings.Contains(s.LastHumanQuote, "LAZY_REGISTRY_CONFLICT_MUST_NOT_LEAK") || s.SessionID == "agy-conv-02" {
			t.Fatalf("TENANT LEAK under LazyRegistry: conflicted conv-02 appeared in near-field: %+v", s)
		}
		gotQuotes[s.LastHumanQuote] = true
	}
	for _, want := range []string{
		"Valid live utterance from conv-01 full transcript",
		"Valid live utterance from flat CLI transcript",
		"Valid live utterance from claude-jsonl",
	} {
		if !gotQuotes[want] {
			t.Fatalf("MISSED LEGITIMATE TRANSCRIPT %q; got sessions=%+v", want, snap.Sessions)
		}
	}

	t.Logf("NOISY TREE STRESS (%d distractor files, 22 registered ledgers): discover=%v | scan_cache=%v | probe=%v | total=%v",
		noisyFiles, discDur, scanDur, probeDur, scanDur+probeDur)
}

func TestV13CaptureHealthAvoidsHugeSpoolRecordsAndLargeSpoolIndex(t *testing.T) {
	now := time.Date(2026, 12, 26, 15, 30, 0, 0, time.UTC)
	base := t.TempDir()
	fakeHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "config", "sula-bio")
	dataDir := filepath.Join(base, "data")
	for _, d := range []string{fakeHome, cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	sp, err := ResolveSpoolPaths(dataDir, fakeHome)
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.ensureDirs(); err != nil {
		t.Fatal(err)
	}

	// 1. Populate spool/records/ with thousands of projected records so any
	// accidental loadOrBuildSpoolIndex full rebuild would be visibly slow.
	numRecords := 4000
	if testing.Short() {
		numRecords = 500
	}
	recBody := []byte(`{"format":"sula-bio/spool-record@1","spool_ref":"r","status":"projected","turn":{"format":"sula-bio/turn@1","client":"claude","conversation_id":"c","turn_index":1,"role":"user","ts":"2026-12-26T15:00:00Z"}}` + "\n")
	for i := 0; i < numRecords; i++ {
		name := fmt.Sprintf("rec-%06d.json", i)
		if err := os.WriteFile(filepath.Join(sp.Records, name), recBody, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 2. Write a large (>4 MiB) stale spool_index.json whose records_dir_mtime_nano
	// does NOT match sp.Records (forcing loadOrBuildSpoolIndex to rebuild if ever called).
	idxPath := spoolIndexPath(sp)
	var idxBuf strings.Builder
	idxBuf.WriteString(`{"format":"sula-bio/spool-index@2","records_dir_mtime_nano":1,"record_count":1,"entries":{`)
	pad := strings.Repeat("x", 1024)
	for i := 0; i < 4096; i++ {
		if i > 0 {
			idxBuf.WriteByte(',')
		}
		fmt.Fprintf(&idxBuf, `"k%05d":{"s":"projected","sa":"2026-12-26T15:00:00Z","dk":"%s"}`, i, pad)
	}
	idxBuf.WriteString("}}\n")
	idxRaw := []byte(idxBuf.String())
	if err := os.WriteFile(idxPath, idxRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	staleIdxMtime := now.Add(-10 * time.Minute)
	_ = os.Chtimes(idxPath, staleIdxMtime, staleIdxMtime)
	idxStatBefore, err := os.Stat(idxPath)
	if err != nil {
		t.Fatal(err)
	}

	// 3. Populate sp.Unattributed/ with 1 entity near-miss + 1 cross-tenant conflict.
	targetEID := "e2acme00000000000000000000000000000"
	nmRec := SpoolRecord{
		Format:            SpoolRecordFormat,
		SpoolRef:          "nm000000000000000000000000000001",
		SpooledAt:         now.Add(-5 * time.Minute).Format(time.RFC3339),
		Status:            SpoolStatusUnresolved,
		CandidateEntities: []string{targetEID},
		Turn:              TurnV1{Client: "claude", ConversationID: "nm-1", TurnIndex: 1},
	}
	conflictRec := SpoolRecord{
		Format:          SpoolRecordFormat,
		SpoolRef:        "cf000000000000000000000000000002",
		SpooledAt:       now.Add(-4 * time.Minute).Format(time.RFC3339),
		Status:          SpoolStatusUnattributedTenantConflict,
		ConflictCode:    bio.ErrTenantIsolation,
		ConflictTenants: []string{"acme", "globex"},
		Turn:            TurnV1{Client: "claude", ConversationID: "cf-1", TurnIndex: 1},
	}
	for _, r := range []SpoolRecord{nmRec, conflictRec} {
		raw, _ := json.Marshal(r)
		if err := os.WriteFile(filepath.Join(sp.Unattributed, r.SpoolRef+".json"), append(raw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Write health.json with ResidueUpdatedAt set, sp.Unattributed older than health.json,
	// AND sp.Records NEWER than health.json (simulating background harvest projecting normal turns).
	if err := SaveHealthState(sp, HealthStateFile{
		LastHarvestAt:        now.Add(-2 * time.Minute).Format(time.RFC3339),
		EntityNearMissCounts: map[string]int{targetEID: 1},
		HostResidue:          HostResidueCounts{Unresolved: 1, Conflict: 1},
		ResidueUpdatedAt:     now.Add(-2 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(sp.Unattributed, now.Add(-5*time.Minute), now.Add(-5*time.Minute))
	_ = os.Chtimes(sp.HealthFile, now.Add(-2*time.Minute), now.Add(-2*time.Minute))
	_ = os.Chtimes(sp.Records, now.Add(-1*time.Second), now.Add(-1*time.Second))

	if !healthResidueIsFresh(sp, LoadHealthState(sp)) {
		t.Fatal("expected healthResidueIsFresh=true when only sp.Records mtime advanced while sp.Unattributed stayed unchanged")
	}

	// Now make sp.Unattributed NEWER than health.json to exercise the read-only fallback path!
	_ = os.Chtimes(sp.Unattributed, now, now)
	if healthResidueIsFresh(sp, LoadHealthState(sp)) {
		t.Fatal("expected healthResidueIsFresh=false when sp.Unattributed is newer than health.json")
	}

	writesBefore := store.WriteCount()
	tEnt0 := time.Now()
	entRep := EvaluateCaptureHealthWithOptions(cfgDir, dataDir, fakeHome, now, HealthEvalOptions{
		EntityID:           targetEID,
		IsHost:             false,
		AllowLocalNearMiss: true,
	})
	entDur := time.Since(tEnt0)

	tHost0 := time.Now()
	hostRep := EvaluateCaptureHealthWithOptions(cfgDir, dataDir, fakeHome, now, HealthEvalOptions{
		IsHost: true,
	})
	hostDur := time.Since(tHost0)

	if store.WriteCount() != writesBefore {
		t.Fatalf("READ-PURITY VIOLATION: EvaluateCaptureHealthWithOptions wrote %d times", store.WriteCount()-writesBefore)
	}
	idxStatAfter, err := os.Stat(idxPath)
	if err != nil {
		t.Fatal(err)
	}
	if idxStatAfter.Size() != idxStatBefore.Size() || !idxStatAfter.ModTime().Equal(idxStatBefore.ModTime()) {
		t.Fatalf("READ-PURITY VIOLATION: spool_index.json was modified on read path")
	}
	if entRep.EntityNearMissCount != 1 || entRep.WarningCode != bio.WarnCaptureHealth {
		t.Fatalf("expected entity near-miss count=1 + W_CAPTURE_HEALTH, got %+v", entRep)
	}
	if hostRep.ConflictCount != 1 || hostRep.WarningCode != bio.WarnCaptureHealth {
		t.Fatalf("expected host conflict count=1 + W_CAPTURE_HEALTH, got %+v", hostRep)
	}
	t.Logf("HUGE SPOOL HEALTH (%d records, %.1f MiB stale spool_index.json): entity_eval=%v | host_eval=%v",
		numRecords, float64(len(idxRaw))/(1<<20), entDur, hostDur)
	if entDur > 250*time.Millisecond || hostDur > 250*time.Millisecond {
		t.Fatalf("capture health unexpectedly slow (likely scanned spool/records or spool_index.json): entity=%v host=%v", entDur, hostDur)
	}
}

func TestV13NearProbeLazyHostLinksPerformanceAndTenantIsolation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 15, 50, 0, 0, time.UTC)
	svc := &bio.Service{Clock: func() time.Time { return now }}

	base := t.TempDir()
	fakeHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "config", "sula-bio")
	dataDir := filepath.Join(base, "data")
	for _, d := range []string{fakeHome, cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Create 24 real ledgers (acme, globex, and 22 unrelated ledgers with diverse tenants).
	acmeRoot := filepath.Join(base, "ledgers", "acme")
	globexRoot := filepath.Join(base, "ledgers", "globex")
	acmeEID, acmeLedger := initTestEntity(t, svc, acmeRoot, "acme-linked", "acme", true)
	globexEID, globexLedger := initTestEntity(t, svc, globexRoot, "globex-linked", "globex", true)

	type peerSpec struct {
		eid    string
		ledger string
	}
	peers := make([]peerSpec, 0, 22)
	for i := 0; i < 22; i++ {
		name := fmt.Sprintf("peer-%02d", i)
		pRoot := filepath.Join(base, "ledgers", name)
		tenant := ""
		if i%2 == 0 {
			tenant = fmt.Sprintf("tenant-%02d", i)
		}
		pEID, pLedger := initTestEntity(t, svc, pRoot, name, tenant, true)
		peers = append(peers, peerSpec{eid: pEID, ledger: pLedger})
	}

	// Build 60 host links in links.json anchored at external workspaces (no embedded .sula-bio).
	mkAnchor := func(rel string) string {
		dir := filepath.Join(base, "anchors", rel)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		return store.CanonicalPath(dir)
	}
	var links []route.HostLink
	addLink := func(anchorDir, targetEID, ledgerPath string) {
		to := targetEID
		links = append(links, route.HostLink{
			At:        anchorDir,
			Hash:      store.PathMatchHashFromCanon(anchorDir),
			Scope:     route.LinkScopeTree,
			To:        &to,
			Home:      ledgerPath,
			UpdatedAt: now.Format(time.RFC3339),
		})
	}

	acmeAnchor1 := mkAnchor("acme-ws-1")
	acmeAnchor2 := mkAnchor("acme-ws-2")
	globexAnchor1 := mkAnchor("globex-ws-1")
	globexAnchor2 := mkAnchor("globex-ws-2")
	addLink(acmeAnchor1, acmeEID, acmeLedger)
	addLink(acmeAnchor2, acmeEID, acmeLedger)
	addLink(globexAnchor1, globexEID, globexLedger)
	addLink(globexAnchor2, globexEID, globexLedger)
	for i := 0; i < 56; i++ {
		p := peers[i%len(peers)]
		addLink(mkAnchor(fmt.Sprintf("peer-ws-%02d", i)), p.eid, p.ledger)
	}

	linksDoc := route.HostLinksStore{
		Format:         route.HostLinksFormat,
		DefaultsSeeded: true,
		Links:          links,
	}
	rawLinks, err := json.MarshalIndent(linksDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, route.HostLinksFile), append(rawLinks, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Verify DiscoverEntities with LazyRegistry=true does NOT eagerly hydrate the 23 unrelated links.json ledgers.
	tDisc0 := time.Now()
	cat := DiscoverEntities(DiscoverOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{acmeLedger},
		LazyRegistry:  true,
	})
	discDur := time.Since(tDisc0)
	if len(cat.ByID) != 1 {
		t.Fatalf("LazyRegistry eagerly hydrated unrelated links.json ledgers: want 1 in ByID, got %d", len(cat.ByID))
	}
	if len(cat.lazyRegistry) != len(links) {
		t.Fatalf("expected %d deferred links.json entries, got %d", len(links), len(cat.lazyRegistry))
	}

	// 2. Single-side turn hitting acmeAnchor1 (ONLY connected via links.json) must appear in near-field
	// without hydrating any of the 22 unrelated peer ledgers.
	cleanFile := filepath.Join(fakeHome, ".claude", "projects", "linked", "acme-clean.jsonl")
	writeClaudeTranscript(t, cleanFile, now.Add(-2*time.Minute), []map[string]any{
		{
			"type":      "user",
			"sessionId": "acme-linked-clean",
			"uuid":      "alc-1",
			"timestamp": now.Add(-2 * time.Minute).Format(time.RFC3339),
			"cwd":       acmeAnchor1,
			"title":     "Acme Linked Anchor Work",
			"message":   map[string]any{"role": "user", "content": "Acme linked-anchor sprint update"},
		},
	})

	writesBefore := store.WriteCount()
	tProbeClean0 := time.Now()
	cleanSnap := ProbeNearFieldReadOnly(ctx, NearProbeOptions{
		EntityID:      acmeEID,
		EntityRoot:    acmeRoot,
		LedgerDir:     acmeLedger,
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		Now:           now,
		Timeout:       10 * time.Second,
	})
	probeCleanDur := time.Since(tProbeClean0)
	if store.WriteCount() != writesBefore {
		t.Fatalf("READ-PURITY VIOLATION: ProbeNearFieldReadOnly wrote %d times", store.WriteCount()-writesBefore)
	}
	if len(cleanSnap.Sessions) != 1 || !strings.Contains(cleanSnap.Sessions[0].LastHumanQuote, "Acme linked-anchor sprint update") {
		t.Fatalf("expected clean links.json anchor session in near-field, got %+v", cleanSnap.Sessions)
	}

	// Confirm scoring the clean turn keeps unrelated peer ledgers unhydrated.
	cleanDec := cat.ScoreTurnWithContext(TurnV1{
		Client:         "claude",
		ConversationID: "acme-linked-clean",
		CWD:            acmeAnchor1,
		TS:             now.Add(-2 * time.Minute).Format(time.RFC3339),
	}, nil, now, now)
	if cleanDec.TenantConflict || cleanDec.Status != SpoolStatusProjected || len(cleanDec.Matched) != 1 || cleanDec.Matched[0].Entity.EntityID != acmeEID {
		t.Fatalf("unexpected clean links.json decision: %+v", cleanDec)
	}
	if len(cat.ByID) != 1 {
		t.Fatalf("scoring clean acme turn unexpectedly hydrated unrelated ledgers: len(ByID)=%d", len(cat.ByID))
	}

	// 3. Cross-tenant turns hitting BOTH acme and globex via links.json anchors (both workspaces & paths_touched)
	// MUST hydrate globex on demand, trigger TenantConflict, and leak NOTHING to either side!
	conflictWSFile := filepath.Join(fakeHome, ".claude", "projects", "linked", "cross-ws.jsonl")
	writeClaudeTranscript(t, conflictWSFile, now.Add(-1*time.Minute), []map[string]any{
		{
			"type":       "user",
			"sessionId":  "cross-links-ws",
			"uuid":       "clw-1",
			"timestamp":  now.Add(-1 * time.Minute).Format(time.RFC3339),
			"cwd":        acmeAnchor1,
			"workspaces": []string{acmeAnchor1, globexAnchor1},
			"title":      "Linked Cross-Tenant Secret",
			"message":    map[string]any{"role": "user", "content": "ACME_LINKED_SECRET vs GLOBEX_LINKED_SECRET"},
		},
	})
	conflictTouchFile := filepath.Join(fakeHome, ".claude", "projects", "linked", "cross-touch.jsonl")
	writeClaudeTranscript(t, conflictTouchFile, now.Add(-30*time.Second), []map[string]any{
		{
			"type":          "user",
			"sessionId":     "cross-links-touch",
			"uuid":          "clt-1",
			"timestamp":     now.Add(-30 * time.Second).Format(time.RFC3339),
			"cwd":           acmeAnchor2,
			"paths_touched": []string{filepath.Join(globexAnchor2, "pricing.md")},
			"title":         "Linked Cross-Tenant Path Touch",
			"message":       map[string]any{"role": "user", "content": "Reading GLOBEX_TOUCH_SECRET from acme anchor"},
		},
	})

	tProbeConflict0 := time.Now()
	acmeSnap := ProbeNearFieldReadOnly(ctx, NearProbeOptions{
		EntityID:      acmeEID,
		EntityRoot:    acmeRoot,
		LedgerDir:     acmeLedger,
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		Now:           now,
		Timeout:       10 * time.Second,
	})
	probeConflictDur := time.Since(tProbeConflict0)
	if len(acmeSnap.Sessions) != 1 || acmeSnap.Sessions[0].SessionID != "claude-acme-linked-clean" {
		t.Fatalf("TENANT LEAK via lazy links.json to acme: expected only acme-linked-clean, got %+v (watermarks=%+v)", acmeSnap.Sessions, acmeSnap.Watermarks)
	}

	globexSnap := ProbeNearFieldReadOnly(ctx, NearProbeOptions{
		EntityID:      globexEID,
		EntityRoot:    globexRoot,
		LedgerDir:     globexLedger,
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		Now:           now,
		Timeout:       10 * time.Second,
	})
	if len(globexSnap.Sessions) != 0 {
		t.Fatalf("TENANT LEAK via lazy links.json to globex: expected 0 sessions, got %+v", globexSnap.Sessions)
	}

	// Confirm lazy catalog materialized ONLY acme + globex (2 ledgers total, NOT the 22 unrelated peers!).
	conflictDec := cat.ScoreTurnWithContext(TurnV1{
		Client:         "claude",
		ConversationID: "cross-links-ws",
		CWD:            acmeAnchor1,
		WorkspaceURIs:  []string{acmeAnchor1, globexAnchor1},
		TS:             now.Add(-1 * time.Minute).Format(time.RFC3339),
	}, nil, now, now)
	if !conflictDec.TenantConflict || conflictDec.Status != SpoolStatusUnattributedTenantConflict {
		t.Fatalf("expected TenantConflict on cross-tenant links.json anchors, got %+v", conflictDec)
	}
	if len(cat.ByID) != 2 {
		t.Fatalf("expected exactly 2 materialized ledgers (acme + globex, 22 peers untouched), got %d", len(cat.ByID))
	}
	if len(cat.lazyGitByRoot) != 0 {
		t.Fatalf("expected 0 git worktree walks for non-Git turn, got %d", len(cat.lazyGitByRoot))
	}
	if len(cat.lazyCanonByRoot) > len(peers)+2 {
		t.Fatalf("expected deduplicated lazy canon cache (<= %d unique roots), got %d", len(peers)+2, len(cat.lazyCanonByRoot))
	}

	t.Logf("LAZY LINKS.JSON (60 links -> 24 ledgers): discover=%v | probe_clean=%v | probe_with_conflicts=%v | materialized=%d/24 | canon_cached=%d | git_walks=%d",
		discDur, probeCleanDur, probeConflictDur, len(cat.ByID), len(cat.lazyCanonByRoot), len(cat.lazyGitByRoot))
}
