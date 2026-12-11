package capture

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
)

// TestHP3IngestHookArbitraryFileReadDefense verifies S1-07: IngestHook rejects
// arbitrary host paths (outside adapter paths / ExtraHarvestDirs) and symlink
// escapes BEFORE calling ExtractFileWithAdapter.
func TestHP3IngestHookArbitraryFileReadDefense(t *testing.T) {
	ctx := context.Background()
	svc := &bio.Service{}
	base := t.TempDir()
	fakeHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	projDir := filepath.Join(base, "proj")
	for _, d := range []string{fakeHome, cfgDir, dataDir, projDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_, ledgerDir := initTestEntity(t, svc, projDir, "hook-sec-proj", "", true)
	now := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)

	// Create a sensitive file outside adapter paths (simulated ~/.ssh/id_ed25519).
	sshDir := filepath.Join(fakeHome, ".ssh")
	os.MkdirAll(sshDir, 0o700)
	secretFile := filepath.Join(sshDir, "id_ed25519")
	os.WriteFile(secretFile, []byte(`{"type":"user","cwd":"`+projDir+`","message":{"role":"user","content":"SSH PRIVATE KEY LEAK"}}`+"\n"), 0o600)

	// 1. Direct path outside adapter paths -> MUST be rejected with E_FS_UNSAFE.
	payloadOutside := fmt.Sprintf(`{"transcript_path":%q,"cwd":%q}`, secretFile, projDir)
	_, err := IngestHook(ctx, svc, "claude-jsonl", strings.NewReader(payloadOutside), HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{ledgerDir},
		Now:           func() time.Time { return now },
	})
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrFSUnsafe {
		t.Fatalf("S1-07 EXPLOITED: IngestHook read ~/.ssh file outside adapter root! err=%v", err)
	}

	// 2. Symlink inside ~/.claude/projects pointing to ~/.ssh/id_ed25519 -> MUST be rejected with E_FS_UNSAFE.
	if runtime.GOOS != "windows" {
		claudeProj := filepath.Join(fakeHome, ".claude", "projects", "p1")
		os.MkdirAll(claudeProj, 0o700)
		symFile := filepath.Join(claudeProj, "evil.jsonl")
		if err := os.Symlink(secretFile, symFile); err != nil {
			t.Fatal(err)
		}
		payloadSym := fmt.Sprintf(`{"transcript_path":%q,"cwd":%q}`, symFile, projDir)
		_, err = IngestHook(ctx, svc, "claude-jsonl", strings.NewReader(payloadSym), HarvestOptions{
			UserHome:      fakeHome,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			ExtraLedgers:  []string{ledgerDir},
			Now:           func() time.Time { return now },
		})
		if err == nil || bio.ErrorPayload(err).Code != bio.ErrFSUnsafe {
			t.Fatalf("S1-07 EXPLOITED: IngestHook followed symlink to ~/.ssh! err=%v", err)
		}

		// Symlinked directory inside ~/.claude/projects pointing to ~/.ssh.
		symDir := filepath.Join(fakeHome, ".claude", "projects", "link-ssh")
		if err := os.Symlink(sshDir, symDir); err != nil {
			t.Fatal(err)
		}
		payloadSymDir := fmt.Sprintf(`{"transcript_path":%q,"cwd":%q}`, filepath.Join(symDir, "id_ed25519"), projDir)
		_, err = IngestHook(ctx, svc, "claude-jsonl", strings.NewReader(payloadSymDir), HarvestOptions{
			UserHome:      fakeHome,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
			ExtraLedgers:  []string{ledgerDir},
			Now:           func() time.Time { return now },
		})
		if err == nil || bio.ErrorPayload(err).Code != bio.ErrFSUnsafe {
			t.Fatalf("S1-07 EXPLOITED: IngestHook traversed symlinked directory to ~/.ssh! err=%v", err)
		}
	}

	// 3. Regular file legitimately inside ~/.claude/projects/ -> MUST succeed!
	legitFile := filepath.Join(fakeHome, ".claude", "projects", "p1", "ok.jsonl")
	os.MkdirAll(filepath.Dir(legitFile), 0o700)
	os.WriteFile(legitFile, []byte(fmt.Sprintf(`{"type":"user","sessionId":"ok-1","timestamp":"2026-12-10T16:00:00Z","cwd":%q,"message":{"role":"user","content":"Legit hook turn"}}`+"\n", projDir)), 0o600)
	payloadLegit := fmt.Sprintf(`{"transcript_path":%q,"cwd":%q}`, legitFile, projDir)
	rep, err := IngestHook(ctx, svc, "claude-jsonl", strings.NewReader(payloadLegit), HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{ledgerDir},
		Now:           func() time.Time { return now },
	})
	if err != nil || rep.TurnsAppended != 1 {
		t.Fatalf("legit IngestHook inside adapter root failed: rep=%+v err=%v", rep, err)
	}
}

// TestHP3DescriptorValidationAndBoundedReads verifies S1-07:
//   - adapter name regex rejects traversal / invalid names;
//   - metadata_sidecar relative_paths rejects absolute paths and >2-level escapes;
//   - JSONL line reader enforces 16 MiB per-line cap safely without OOM.
func TestHP3DescriptorValidationAndBoundedReads(t *testing.T) {
	badNames := []string{"../evil", "a/b", "UPPER", "has space", "..", "-leading", "a..b"}
	for _, n := range badNames {
		raw := []byte(fmt.Sprintf(`{"format":"sula-bio/adapter@1","name":%q,"file_format":"jsonl","paths":[],"fields":{"role":["/r"],"content":["/c"]}}`, n))
		if _, err := ParseAdapterDescriptor(raw); err == nil {
			t.Fatalf("expected ParseAdapterDescriptor to reject bad adapter name %q", n)
		}
	}

	badSidecars := []string{"/etc/passwd", "../../../etc/passwd", `C:\Windows\win.ini`, "sub/../../..", ""}
	for _, rel := range badSidecars {
		raw := []byte(fmt.Sprintf(`{"format":"sula-bio/adapter@1","name":"ok-adapter","file_format":"jsonl","paths":[],"metadata_sidecar":{"relative_paths":[%q]},"fields":{"role":["/r"],"content":["/c"]}}`, rel))
		if _, err := ParseAdapterDescriptor(raw); err == nil {
			t.Fatalf("expected ParseAdapterDescriptor to reject unsafe sidecar path %q", rel)
		}
	}

	// Built-in grandparent sidecar path MUST still pass validation.
	goodRaw := []byte(`{"format":"sula-bio/adapter@1","name":"ok-adapter.v1","file_format":"jsonl","paths":[],"metadata_sidecar":{"relative_paths":["metadata.json","../metadata.json","../../metadata.json"]},"fields":{"role":["/role"],"content":["/content"]}}`)
	desc, err := ParseAdapterDescriptor(goodRaw)
	if err != nil {
		t.Fatalf("expected valid descriptor to parse: %v", err)
	}

	base := t.TempDir()
	now := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)

	// Complete newline-terminated >16 MiB line followed by a normal valid line -> skips oversized line without OOM and extracts the valid line!
	mixedFile := filepath.Join(base, "mixed-oversized.jsonl")
	var buf bytes.Buffer
	buf.WriteString(`{"role":"user","content":"`)
	buf.Write(bytes.Repeat([]byte("A"), maxJSONLLineBytes+1024))
	buf.WriteString("\"}\n")
	buf.WriteString(`{"role":"user","content":"small valid line after huge line"}` + "\n")
	if err := os.WriteFile(mixedFile, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	turns, nextCur, err := ExtractFileWithAdapter(desc, mixedFile, AdapterFileCursor{}, ExtractContext{}, now)
	if err != nil {
		t.Fatalf("expected oversized newline-terminated line to be skipped cleanly, got err=%v", err)
	}
	if len(turns) != 1 || turns[0].PlainText() != "small valid line after huge line" {
		t.Fatalf("expected 1 valid turn after skipping oversized line, got %+v", turns)
	}
	if nextCur.Offset != int64(buf.Len()) {
		t.Fatalf("cursor offset = %d, want %d", nextCur.Offset, buf.Len())
	}

	// Unterminated >16 MiB blob (no newlines) -> fails closed with E_BUDGET without OOM!
	untermFile := filepath.Join(base, "unterminated-huge.jsonl")
	if err := os.WriteFile(untermFile, bytes.Repeat([]byte("B"), maxJSONLLineBytes+4096), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ExtractFileWithAdapter(desc, untermFile, AdapterFileCursor{}, ExtractContext{}, now); err == nil || bio.ErrorPayload(err).Code != bio.ErrBudget {
		t.Fatalf("expected E_BUDGET for unterminated >16 MiB JSONL line, got %v", err)
	}
}

// TestHP3HostUnattributedInbox90dRetention verifies S2-01: stale >90d
// <spool_ref>.json copies in @host's PrivateRoot/unattributed_inbox/ are pruned.
func TestHP3HostUnattributedInbox90dRetention(t *testing.T) {
	base := t.TempDir()
	hostPriv := filepath.Join(base, "host-private")
	inboxDir := filepath.Join(hostPriv, "unattributed_inbox")
	if err := os.MkdirAll(inboxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)

	oldFile := filepath.Join(inboxDir, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json")
	freshFile := filepath.Join(inboxDir, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.json")
	os.WriteFile(oldFile, []byte(fmt.Sprintf(`{"format":"sula-bio/spool-record@1","spool_ref":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","spooled_at":%q,"status":"unattributed"}`, now.Add(-95*24*time.Hour).Format(time.RFC3339))), 0o600)
	os.WriteFile(freshFile, []byte(fmt.Sprintf(`{"format":"sula-bio/spool-record@1","spool_ref":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","spooled_at":%q,"status":"unattributed"}`, now.Add(-40*24*time.Hour).Format(time.RFC3339))), 0o600)

	pruned, err := PruneHostUnattributedInbox(hostPriv, now, false)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneHostUnattributedInbox: pruned=%d err=%v (want 1, nil)", pruned, err)
	}
	if _, err := os.Stat(oldFile); !os.IsNotExist(err) {
		t.Fatalf("expected >90d host unattributed_inbox file to be deleted, stat err=%v", err)
	}
	if _, err := os.Stat(freshFile); err != nil {
		t.Fatalf("expected 40d host unattributed_inbox file to remain, stat err=%v", err)
	}
}

// TestHP3CaptureHealthWallClockAndErrorHonestLastCapture verifies S2-02:
//  1. Harvest at t=0h, new transcript arrives at t=1h, unrelated hook runs at t=2h,
//     timer dies until now = t+100h -> EvaluateCaptureHealth MUST report W_CAPTURE_HEALTH!
//  2. Harvest where every file fails extraction (exErr != nil) MUST NOT advance LastCaptureAt!
func TestHP3CaptureHealthWallClockAndErrorHonestLastCapture(t *testing.T) {
	ctx := context.Background()
	svc := &bio.Service{}
	base := t.TempDir()
	fakeHome := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	projDir := filepath.Join(base, "proj")
	for _, d := range []string{fakeHome, cfgDir, dataDir, projDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_, ledgerDir := initTestEntity(t, svc, projDir, "health-proj", "", true)

	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	claudeDir := filepath.Join(fakeHome, ".claude", "projects", "p1")
	os.MkdirAll(claudeDir, 0o700)

	// t=0h: Initial transcript captured cleanly by Harvest.
	f0 := filepath.Join(claudeDir, "sess0.jsonl")
	os.WriteFile(f0, []byte(fmt.Sprintf(`{"type":"user","sessionId":"s0","timestamp":%q,"cwd":%q,"message":{"role":"user","content":"t0 turn"}}`+"\n", t0.Format(time.RFC3339), projDir)), 0o600)
	os.Chtimes(f0, t0, t0)
	if _, err := Harvest(ctx, svc, HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		Source:        "claude-jsonl",
		ExtraLedgers:  []string{ledgerDir},
		Now:           func() time.Time { return t0 },
	}); err != nil {
		t.Fatalf("t0 harvest: %v", err)
	}

	// t=1h: New uncaptured transcript arrives.
	t1 := t0.Add(1 * time.Hour)
	f1 := filepath.Join(claudeDir, "sess1.jsonl")
	os.WriteFile(f1, []byte(fmt.Sprintf(`{"type":"user","sessionId":"s1","timestamp":%q,"cwd":%q,"message":{"role":"user","content":"t1 uncaptured turn"}}`+"\n", t1.Format(time.RFC3339), projDir)), 0o600)
	os.Chtimes(f1, t1, t1)

	// t=2h: Unrelated hook runs on another file (sess2.jsonl), updating adapter LastCaptureAt = t+2h!
	t2 := t0.Add(2 * time.Hour)
	f2 := filepath.Join(claudeDir, "sess2.jsonl")
	os.WriteFile(f2, []byte(fmt.Sprintf(`{"type":"user","sessionId":"s2","timestamp":%q,"cwd":%q,"message":{"role":"user","content":"t2 hook turn"}}`+"\n", t2.Format(time.RFC3339), projDir)), 0o600)
	os.Chtimes(f2, t2, t2)
	hookIn := fmt.Sprintf(`{"transcript_path":%q,"cwd":%q}`, f2, projDir)
	if _, err := IngestHook(ctx, svc, "claude-jsonl", strings.NewReader(hookIn), HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		ExtraLedgers:  []string{ledgerDir},
		Now:           func() time.Time { return t2 },
	}); err != nil {
		t.Fatalf("t2 unrelated hook: %v", err)
	}

	// t=3h: Fresh (only 2h lag) -> still healthy.
	hFresh := EvaluateCaptureHealth(cfgDir, dataDir, fakeHome, t0.Add(3*time.Hour))
	if !hFresh.Healthy {
		t.Fatalf("expected healthy at t=3h, got %+v", hFresh)
	}

	// t=100h: Timer died; f1 has been sitting uncaptured for 99h despite t2 unrelated hook!
	hStale := EvaluateCaptureHealth(cfgDir, dataDir, fakeHome, t0.Add(100*time.Hour))
	if hStale.Healthy || hStale.WarningCode != bio.WarnCaptureHealth {
		t.Fatalf("S2-02 FAILED: expected W_CAPTURE_HEALTH at t=100h for uncaptured t=1h file despite t=2h unrelated hook, got %+v", hStale)
	}

	// Part 2: Error-honest LastCaptureAt — when every discovered file fails extraction,
	// Harvest MUST NOT stamp LastCaptureAt = now!
	geminiDir := filepath.Join(fakeHome, ".gemini", "tmp", "proj1", "chats")
	os.MkdirAll(geminiDir, 0o700)
	badJSON := filepath.Join(geminiDir, "session-corrupt.json")
	os.WriteFile(badJSON, []byte(`{not valid json at all`), 0o600)
	if _, err := Harvest(ctx, svc, HarvestOptions{
		UserHome:      fakeHome,
		HostConfigDir: cfgDir,
		HostDataDir:   dataDir,
		Source:        "gemini-json",
		ExtraLedgers:  []string{ledgerDir},
		Now:           func() time.Time { return t0.Add(10 * time.Hour) },
	}); err != nil {
		t.Fatalf("gemini harvest: %v", err)
	}
	sp, _ := ResolveSpoolPaths(dataDir, fakeHome)
	hs := LoadHealthState(sp)
	if got := hs.Adapters["gemini-json"].LastCaptureAt; got != "" {
		t.Fatalf("S2-02 FAILED: Harvest stamped LastCaptureAt=%q even though every file extraction failed!", got)
	}
}
