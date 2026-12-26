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
