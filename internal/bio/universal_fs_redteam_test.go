package bio

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestUniversalFS_ParasiteAndSyncConflictBombing injects binary AppleDouble,
// Finder/Windows/NFS parasites, and Syncthing/Dropbox/iCloud sync conflicts across
// every truth directory and verifies all read paths succeed cleanly.
func TestUniversalFS_ParasiteAndSyncConflictBombing(t *testing.T) {
	h, cfg, svc := freshLedger(t, "parasites")
	ctx := context.Background()

	rec, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		Title:          "Universal filesystem parity",
		Body:           "Support FAT32, ExFAT, SMB, NFS, btrfs, overlayfs without whitelist blocks.",
		SourceType:     "told:agent",
		IdempotencyKey: "par-redteam-0001",
		Channel:        "cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	prop, err := svc.SubmitProposal(ctx, h, cfg.EntityID, ProposalInput{
		Namespace:    "guard-tell",
		Key:          "prop-redteam-0001",
		Kind:         "tell-candidate",
		Topic:        "architecture",
		Title:        "Verify truth hashes",
		Body:         "Always verify hash integrity on truth files.",
		Actor:        "agent",
		ProposedKind: "fact",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "sess-par-01",
		Role:           "user",
		Content:        "Checking universal filesystem resilience.",
		IdempotencyKey: "st-redteam-0001",
		Channel:        "cli",
	}); err != nil {
		t.Fatal(err)
	}

	// Inject binary AppleDouble (00 05 16 07) + OS parasites + sync conflicts everywhere.
	adMagic := append([]byte{0x00, 0x05, 0x16, 0x07, 0x00, 0x02, 0x00, 0x00}, bytes.Repeat([]byte{0xff}, 48)...)
	entryShard := rec.ID[2:4]
	month := time.Now().UTC().Format("2006-01")
	injections := map[string][]byte{
		filepath.Join(h.Path(), ".DS_Store"):                                                                    adMagic,
		filepath.Join(h.Path(), "Thumbs.db"):                                                                    []byte("thumbs"),
		filepath.Join(h.Path(), "._bio.json"):                                                                   adMagic,
		filepath.Join(h.Path(), "entries", ".DS_Store"):                                                         adMagic,
		filepath.Join(h.Path(), "entries", entryShard, "._"+rec.ID+".md"):                                       adMagic,
		filepath.Join(h.Path(), "entries", entryShard, rec.ID+".sync-conflict-20261208-01.md"):                  []byte("conflict copy"),
		filepath.Join(h.Path(), "entries", entryShard, ".nfs0000000012345678"):                                  []byte("sillyrename"),
		filepath.Join(h.Path(), "proposals", "items", prop.ID[2:4], "._"+prop.ID+".md"):                         adMagic,
		filepath.Join(h.Path(), "proposals", "items", prop.ID[2:4], prop.ID+" (conflicted copy 2026-12-08).md"): []byte("dropbox conflict"),
		filepath.Join(h.PrivatePath(), "sessions", ".DS_Store"):                                                 adMagic,
		filepath.Join(h.PrivatePath(), "sessions", month, "._sess-par-01.jsonl"):                                adMagic,
		filepath.Join(h.PrivatePath(), "sessions", month, "sess-par-01.sync-conflict-20261208-01.jsonl"):        []byte("{broken"),
	}
	for p, data := range injections {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	entries, err := EnumerateEntries(h.Root(), cfg)
	if err != nil || len(entries) != 1 {
		t.Fatalf("EnumerateEntries with parasites: len=%d err=%v", len(entries), err)
	}
	props, err := ListProposals(h.Root(), cfg, "", 100)
	if err != nil || len(props) != 1 {
		t.Fatalf("ListProposals with parasites: len=%d err=%v", len(props), err)
	}
	_, sessions := ListSessions(h.SessionsRoot(), cfg, entries, redact.Policy{}, 100)
	if len(sessions) != 1 {
		t.Fatalf("ListSessions with parasites: len=%d", len(sessions))
	}
	world, err := svc.World(h, cfg, WorldOptions{}, true)
	if err != nil || len(world.Topics) == 0 {
		t.Fatalf("World with parasites: err=%v", err)
	}
	recalled, err := svc.RecallV3(h, cfg, RecallOptions{Query: "Universal filesystem", IncludeSessions: true})
	if err != nil || len(recalled.Entries) == 0 {
		t.Fatalf("RecallV3 with parasites: len=%d err=%v", len(recalled.Entries), err)
	}
}

// TestUniversalFS_CRLFCryptoVerifiedReadAndTamperRejection converts all truth files
// to CRLF (\r\n), verifies every read path passes via LF-normalized hash verification,
// and confirms that tampering 1 byte in a CRLF file STILL fails integrity checks.
func TestUniversalFS_CRLFCryptoVerifiedReadAndTamperRejection(t *testing.T) {
	h, cfg, svc := freshLedger(t, "crlf")
	ctx := context.Background()

	rec, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "fact",
		Topic:          "architecture",
		Title:          "CRLF tolerance check",
		Body:           "Line one.\nLine two.\n",
		SourceType:     "told:agent",
		IdempotencyKey: "crlf-redteam-0001",
		Channel:        "cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	prop, err := svc.SubmitProposal(ctx, h, cfg.EntityID, ProposalInput{
		Namespace:    "guard-tell",
		Key:          "crlf-prop-redteam-0001",
		Kind:         "tell-candidate",
		Topic:        "architecture",
		Title:        "Canonical truth uses LF",
		Body:         "Deterministic hashing.",
		Actor:        "agent",
		ProposedKind: "fact",
	})
	if err != nil {
		t.Fatal(err)
	}
	ll, err := ReadLawLedger(h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	lawRec, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action: "add",
		OpID:   "crlf-law-1",
		Scope:  "core",
		Text:   "Keep truth hash-verified.",
		Why:    "Integrity first.",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = ll
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "sess-crlf-01",
		Role:           "assistant",
		Content:        "Multi-line\nCRLF check.",
		IdempotencyKey: "crlf-sess-0001",
		Channel:        "cli",
	}); err != nil {
		t.Fatal(err)
	}

	toCRLF := func(rel string) {
		t.Helper()
		full := filepath.Join(h.Path(), filepath.FromSlash(rel))
		raw, err := os.ReadFile(full)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		crlf := bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
		if err := os.WriteFile(full, crlf, 0o600); err != nil {
			t.Fatalf("write crlf %s: %v", rel, err)
		}
	}

	entryRec, err := ReadEntry(h.Root(), cfg, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	entryRel := entryRec.RelPath
	propRel := filepath.ToSlash(ProposalPath(prop.ID))
	llAfter, err := ReadLawLedger(h, cfg)
	if err != nil || len(llAfter.Events) == 0 {
		t.Fatalf("ReadLawLedger: %v", err)
	}
	lawRel := llAfter.Events[0].RelPath
	_ = lawRec
	month := time.Now().UTC().Format("2006-01")
	sessRel := "sessions/" + month + "/sess-crlf-01.jsonl"

	for _, rel := range []string{entryRel, propRel, lawRel} {
		toCRLF(rel)
	}
	sessFull := filepath.Join(h.PrivatePath(), filepath.FromSlash(sessRel))
	if sraw, err := os.ReadFile(sessFull); err != nil {
		t.Fatalf("read %s: %v", sessRel, err)
	} else {
		scrlf := bytes.ReplaceAll(sraw, []byte("\n"), []byte("\r\n"))
		if err := os.WriteFile(sessFull, scrlf, 0o600); err != nil {
			t.Fatalf("write crlf %s: %v", sessRel, err)
		}
	}

	// ScanCRLFTruthFiles must detect all converted shared-plane truth files.
	hits := ScanCRLFTruthFiles(h.Root(), cfg)
	if len(hits) < 3 {
		t.Fatalf("expected >=3 CRLF hits, got %d (%+v)", len(hits), hits)
	}

	// All reads must succeed via crypto-verified LF normalization in memory.
	if _, err := ReadEntry(h.Root(), cfg, rec.ID); err != nil {
		t.Fatalf("ReadEntry on valid CRLF file failed: %v", err)
	}
	if _, err := ReadProposal(h.Root(), prop.ID, cfg.EntityID); err != nil {
		t.Fatalf("ReadProposal on valid CRLF file failed: %v", err)
	}
	if laws, err := ReadLawLedger(h, cfg); err != nil || len(laws.Rules) != 1 {
		t.Fatalf("ReadLawLedger on valid CRLF files failed: len=%d err=%v", len(laws.Rules), err)
	}
	if ps, err := ReadSession(h.SessionsRoot(), cfg, "sess-crlf-01"); err != nil || len(ps.Turns) != 1 {
		t.Fatalf("ReadSession on valid CRLF file failed: len=%d err=%v", len(ps.Turns), err)
	}

	// Now tamper 1 byte inside the CRLF entry body: SHA-256 verification MUST reject it!
	fullEntry := filepath.Join(h.Path(), filepath.FromSlash(entryRel))
	raw, _ := os.ReadFile(fullEntry)
	tampered := bytes.Replace(raw, []byte("Line one."), []byte("Line ONE."), 1)
	if bytes.Equal(raw, tampered) {
		t.Fatal("failed to tamper test entry")
	}
	if err := os.WriteFile(fullEntry, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadEntry(h.Root(), cfg, rec.ID); err == nil {
		t.Fatalf("expected tampered CRLF entry to FAIL hash verification, but it succeeded!")
	}
}

// TestUniversalFS_BinaryCachePowerLossAndMaliciousPostingBounds tests zero-byte,
// truncated, zero-filled, bit-flipped, and OOM-crafted local/* caches.
func TestUniversalFS_BinaryCachePowerLossAndMaliciousPostingBounds(t *testing.T) {
	h, cfg, svc := freshLedger(t, "bincache")
	ctx := context.Background()

	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "fact",
		Topic:          "operations",
		Title:          "Binary cache checksum test",
		Body:           "Verify world_index.bin and session_postings.bin survive power-loss corruption.",
		SourceType:     "told:agent",
		IdempotencyKey: "bincache-0001",
		Channel:        "cli",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "sess-bc-01",
		Role:           "user",
		Content:        "Power-loss checksum resilience verification.",
		IdempotencyKey: "bincache-s0001",
		Channel:        "cli",
	}); err != nil {
		t.Fatal(err)
	}

	// Build caches first.
	if _, err := svc.RebuildWorldIndex(h, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.World(h, cfg, WorldOptions{}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionSearchCached(h, cfg, SessionSearchOptions{Query: "checksum"}, true); err != nil {
		t.Fatal(err)
	}

	wiBin := filepath.Join(h.CachePath(), worldIndexBinFileName)
	spBin := filepath.Join(h.CachePath(), sessionPostingsBinFileName)
	origWI, err := os.ReadFile(wiBin)
	if err != nil {
		t.Fatalf("expected %s to exist: %v", wiBin, err)
	}
	origSP, err := os.ReadFile(spBin)
	if err != nil {
		t.Fatalf("expected %s to exist: %v", spBin, err)
	}

	// 1. Corrupt both binary caches with 0-byte, truncated, all-zeros, and 1-bit flip.
	corruptions := []struct {
		name string
		make func([]byte) []byte
	}{
		{"zero-bytes", func([]byte) []byte { return nil }},
		{"truncated", func(b []byte) []byte { return b[:min(len(b)/2, 16)] }},
		{"all-nul", func(b []byte) []byte { return make([]byte, len(b)) }},
		{"single-bit-flip", func(b []byte) []byte {
			cp := append([]byte(nil), b...)
			cp[len(cp)/2] ^= 0x01
			return cp
		}},
	}
	for _, tc := range corruptions {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.WriteFile(wiBin, tc.make(origWI), 0o600)
			_ = os.WriteFile(spBin, tc.make(origSP), 0o600)
			_ = os.WriteFile(filepath.Join(h.CachePath(), worldIndexFileName), []byte("null"), 0o600)

			// Direct binary decoders must reject corrupted payloads cleanly.
			if _, err := decodeWorldIndexBin(tc.make(origWI), 0, 0, false); err == nil {
				t.Fatalf("expected decodeWorldIndexBin to reject %s", tc.name)
			}
			if _, err := openBinaryPostingsView(tc.make(origSP)); err == nil {
				t.Fatalf("expected openBinaryPostingsView to reject %s", tc.name)
			}

			// High-level queries must self-heal / rebuild transparently without error.
			if w, err := svc.World(h, cfg, WorldOptions{}, true); err != nil || len(w.Topics) == 0 {
				t.Fatalf("World failed to self-heal after %s: %v", tc.name, err)
			}
			if sr, err := svc.SessionSearchCached(h, cfg, SessionSearchOptions{Query: "checksum"}, true); err != nil || len(sr.Hits) == 0 {
				t.Fatalf("SessionSearch failed to self-heal after %s: %v", tc.name, err)
			}
		})
	}

	// 2. Malicious decodePosting OOM craft (cnt = 0x7fffffff in table): must NOT panic or allocate huge slice!
	tbl := make([]byte, 16)
	binary.LittleEndian.PutUint32(tbl[8:], 0)
	binary.LittleEndian.PutUint32(tbl[12:], 0x7fffffff)
	fakeIdx := &binaryPostingsView{
		numTokens: 1,
		table:     tbl,
		postPool:  []byte{0x01, 0x02},
	}
	got := fakeIdx.decodePosting(0, 100)
	if len(got) != 0 {
		t.Fatalf("expected OOM-crafted posting to be rejected safely, got %d items", len(got))
	}
}

// TestUniversalFS_SessionIDSafetyAndOverflowSharding validates Windows reserved names,
// trailing dots, case-insensitive session collisions, and automatic 2-hex overflow sharding.
func TestUniversalFS_SessionIDSafetyAndOverflowSharding(t *testing.T) {
	// 1. Validate IsSessionID rules.
	for _, bad := range []string{"CON", "PRN", "AUX", "NUL", "COM1", "com9", "LPT1", "lpt9", "NUL.txt", "sess-trail.", ".leading", "a..b"} {
		if IsSessionID(bad) {
			t.Fatalf("expected IsSessionID(%q) == false", bad)
		}
	}
	for _, good := range []string{"sess-01", "COM10", "normal_id.v1", "console-01"} {
		if !IsSessionID(good) {
			t.Fatalf("expected IsSessionID(%q) == true", good)
		}
	}

	h, cfg, svc := freshLedger(t, "sess-shard")
	ctx := context.Background()

	// 2. Case-insensitive collision detection (must reject even on case-sensitive FS).
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "MySession-01",
		Role:           "user",
		Content:        "first case",
		IdempotencyKey: "ci-1",
		Channel:        "cli",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "mysession-01",
		Role:           "user",
		Content:        "colliding case",
		IdempotencyKey: "ci-2",
		Channel:        "cli",
	}); err == nil {
		t.Fatalf("expected case-insensitive session ID collision to be rejected")
	}

	// 3. Automatic 2-hex overflow sub-sharding when month count >= threshold.
	oldThresh := sessionMonthShardThreshold
	sessionMonthShardThreshold = 2
	t.Cleanup(func() { sessionMonthShardThreshold = oldThresh })

	for i := 0; i < 4; i++ {
		sid := "shard-test-0" + string(rune('1'+i))
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
			SessionID:      sid,
			Role:           "assistant",
			Content:        "overflow shard payload for " + sid,
			IdempotencyKey: "sh-" + sid,
			Channel:        "cli",
		}); err != nil {
			t.Fatalf("append %s: %v", sid, err)
		}
	}

	// Confirm at least one 2-hex shard subdirectory was created under sessions/<YYYY-MM>/.
	month := time.Now().UTC().Format("2006-01")
	monthDir := filepath.Join(h.PrivatePath(), "sessions", month)
	entries, err := os.ReadDir(monthDir)
	if err != nil {
		t.Fatal(err)
	}
	foundSubShard := false
	for _, de := range entries {
		if de.IsDir() && len(de.Name()) == 2 {
			foundSubShard = true
		}
	}
	if !foundSubShard {
		t.Fatalf("expected automatic 2-hex overflow sub-shard directory in %s", monthDir)
	}

	// Verify ListSessions, LoadOrBuildSessionCatalog, and SessionSearch see all 5 sessions seamlessly!
	_, all := ListSessions(h.SessionsRoot(), cfg, nil, redact.Policy{}, 100)
	if len(all) != 5 {
		t.Fatalf("ListSessions with overflow shards: got %d", len(all))
	}
	if _, err := svc.LoadOrBuildSessionCatalog(h, cfg, true); err != nil {
		t.Fatalf("LoadOrBuildSessionCatalog with overflow shards: %v", err)
	}
	sr, err := svc.SessionSearchCached(h, cfg, SessionSearchOptions{Query: "shard-test-04"}, true)
	if err != nil || len(sr.Hits) == 0 {
		t.Fatalf("SessionSearch failed to find sub-sharded session: %+v err=%v", sr, err)
	}
}

// TestUniversalFS_FutureClockAntiPoisoning ensures a far-future timestamp (> +24h)
// does not poison local/clock.json into falsely flagging future legitimate writes.
func TestUniversalFS_FutureClockAntiPoisoning(t *testing.T) {
	h, cfg, svc := freshLedger(t, "clockguard")
	ctx := context.Background()

	// Seed a far-future timestamp directly via noteRecordedClock (+365 days) under an active fenced tx.
	farFuture := time.Now().UTC().Add(365 * 24 * time.Hour).Format(time.RFC3339)
	if err := h.Update(ctx, func(tx *store.Tx) error {
		noteRecordedClock(h, tx, farFuture)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Verify clock.json did NOT store the +1y poisoned timestamp.
	if raw, err := os.ReadFile(filepath.Join(h.CachePath(), "clock.json")); err == nil {
		var cs struct {
			MaxRecordedAt string `json:"max_recorded_at"`
		}
		if json.Unmarshal(raw, &cs) == nil && cs.MaxRecordedAt != "" {
			if parsed, pErr := time.Parse(time.RFC3339, cs.MaxRecordedAt); pErr == nil {
				if parsed.Sub(time.Now().UTC()) > 48*time.Hour {
					t.Fatalf("clock.json was poisoned with far-future timestamp: %s", cs.MaxRecordedAt)
				}
			}
		}
	}

	// Recording a normal entry right now must NOT create clock_regress.
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "fact",
		Topic:          "operations",
		Title:          "Normal write after future guard",
		Body:           "Clock remains healthy.",
		SourceType:     "told:agent",
		IdempotencyKey: "clk-ok-1",
		Channel:        "cli",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h.CachePath(), "clock_regress")); err == nil {
		t.Fatalf("clock_regress should not be triggered by guarded far-future timestamp")
	}
}

// TestUniversalFS_PureReadOnlyContainerEndToEnd deletes local/, chmods the entire
// ledger & TMPDIR to read-only, unsets HOME, and verifies every read path works.
func TestUniversalFS_PureReadOnlyContainerEndToEnd(t *testing.T) {
	h, cfg, svc := freshLedger(t, "ro-container")
	ctx := context.Background()

	rec, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		Title:          "Immutable container read path",
		Body:           "Read-only container with no HOME and no writable TMPDIR.",
		SourceType:     "told:agent",
		IdempotencyKey: "ro-e2e-1",
		Channel:        "cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
		SessionID:      "sess-ro-01",
		Role:           "user",
		Content:        "Immutable container query test.",
		IdempotencyKey: "ro-s1",
		Channel:        "cli",
	}); err != nil {
		t.Fatal(err)
	}
	ledgerPath := h.Path()
	h.Close()

	// Delete local/ completely and lock down ledger + TMPDIR to read-only.
	_ = os.RemoveAll(filepath.Join(ledgerPath, "local"))
	roTmp := filepath.Join(t.TempDir(), "ro-tmp")
	if err := os.MkdirAll(roTmp, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(ledgerPath, func(p string, d os.DirEntry, err error) error {
			if err == nil {
				if d.IsDir() {
					_ = os.Chmod(p, 0o700)
				} else {
					_ = os.Chmod(p, 0o600)
				}
			}
			return nil
		})
		_ = os.Chmod(roTmp, 0o700)
	})
	_ = filepath.WalkDir(ledgerPath, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			_ = os.Chmod(p, 0o444)
		}
		return nil
	})
	var dirs []string
	_ = filepath.WalkDir(ledgerPath, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			dirs = append(dirs, p)
		}
		return nil
	})
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.Chmod(dirs[i], 0o555)
	}

	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	t.Setenv("APPDATA", "")
	t.Setenv("LOCALAPPDATA", "")
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("TMPDIR", roTmp)
	t.Setenv("TEMP", roTmp)
	t.Setenv("TMP", roTmp)

	roHome, err := store.OpenHome(ledgerPath, false, "")
	if err != nil {
		t.Fatalf("OpenHome read-only in container failed: %v", err)
	}
	defer roHome.Close()
	roCfg, err := LoadConfigV3(roHome.Root())
	if err != nil {
		t.Fatalf("LoadConfigV3: %v", err)
	}

	if w, err := svc.World(roHome, roCfg, WorldOptions{}, false); err != nil || len(w.Topics) == 0 {
		t.Fatalf("World in read-only container failed: %v", err)
	}
	if _, err := ReadLawLedger(roHome, roCfg); err != nil {
		t.Fatalf("ReadLawLedger in read-only container failed: %v", err)
	}
	if a, err := svc.Associate(ctx, roHome, roCfg, AssociateOptions{Cues: []string{"Immutable container"}}, false); err != nil || !strings.Contains(a.EntityID, roCfg.EntityID) {
		t.Fatalf("Associate in read-only container failed: %v", err)
	}
	if r, err := svc.RecallV3Cached(roHome, roCfg, RecallOptions{Query: "Immutable container", IncludeSessions: true}, false); err != nil || len(r.Entries) == 0 {
		t.Fatalf("RecallV3Cached in read-only container failed: %v", err)
	}
	if sr, err := svc.SessionSearchCached(roHome, roCfg, SessionSearchOptions{Query: "Immutable"}, false); err != nil || len(sr.Hits) == 0 {
		t.Fatalf("SessionSearchCached in read-only container failed: %v", err)
	}
	if tr, err := svc.TraceCached(roHome, roCfg, TraceOptions{Target: rec.ID}, false); err != nil || tr.Direction != "entry" {
		t.Fatalf("TraceCached in read-only container failed: %+v err=%v", tr, err)
	}
}
