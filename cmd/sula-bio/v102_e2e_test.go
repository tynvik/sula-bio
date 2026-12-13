package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/doctor"
)

// TestV102CLIRecallFreshnessGuidanceAndIndexRebuild verifies CLI end-to-end:
//  1. tell prints non-blocking hint: guidance when writing state without subject_key
//     and keeps status --json index fresh (stale=false, delta_segments=0).
//  2. recall & associate agree on current-state ("最新版本", "现在用的是哪个版本？"),
//     exact version boundary ("v0.1" != "v0.1.0"), and negative quiet gate ("月球表面风速").
//  3. status --json distinguishes unsorted_entries vs active_unsorted_entries vs superseded_unsorted_entries.
//  4. index rebuild rejects backup_readonly ledgers (writable binding enforced).
func TestV102CLIRecallFreshnessGuidanceAndIndexRebuild(t *testing.T) {
	base := isolate(t)
	proj := filepath.Join(base, "proj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(proj)
	if out, errOut, code := cliRun(t, "", "--here", "--json", "init", "--name", "cli-v102", "--no-git"); code != 0 {
		t.Fatalf("init failed: code=%d out=%s err=%s", code, out, errOut)
	}
	ledger := filepath.Join(proj, ".sula-bio")

	// 1. Human-mode tell without subject_key prints hint: guidance and keeps index fresh.
	out, errOut, code := cliRunNonTTY(t, "",
		"--home", ledger, "tell",
		"--kind", "decision", "--topic", "release",
		"--title", "Prototype v0.1 tagged", "--text", "Initial v0.1 prototype.",
		"--idempotency-key", "cli-v01",
	)
	if code != 0 {
		t.Fatalf("tell v0.1 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, "hint:") || !strings.Contains(out, "subject_key") {
		t.Fatalf("expected human-mode tell to print subject_key hint, got:\n%s", out)
	}

	// Add v0.1.0 (older event_time), v1.0.1 (topic mismatch architecture, event_time=unknown), surface distractor, and an unsorted entry later superseded.
	for _, args := range [][]string{
		{"--home", ledger, "--json", "tell", "--kind", "decision", "--topic", "release", "--event-time", "2026-08-01T00:00:00Z", "--title", "Milestone v0.1.0 released", "--text", "Released v0.1.0.", "--idempotency-key", "cli-v010"},
		{"--home", ledger, "--json", "tell", "--kind", "decision", "--topic", "architecture", "--title", "Standard Edition v1.0.1 released", "--text", "Active production release v1.0.1.", "--idempotency-key", "cli-v101"},
		{"--home", ledger, "--json", "tell", "--kind", "fact", "--topic", "architecture", "--title", "减少接口表面积原则", "--text", "保持最小表面积。", "--idempotency-key", "cli-surface"},
	} {
		if o, e, c := cliRunNonTTY(t, "", args...); c != 0 {
			t.Fatalf("tell %v failed: code=%d out=%s err=%s", args, c, o, e)
		}
	}

	// Write an unsorted entry, then supersede it into topic=config -> unsorted_entries=1, active_unsorted_entries=0, superseded_unsorted_entries=1!
	unsOut, unsErr, unsCode := cliRunNonTTY(t, "",
		"--home", ledger, "--json", "tell",
		"--kind", "fact", "--title", "Temp unsorted note", "--text", "Will be corrected.",
		"--idempotency-key", "cli-unsorted-1",
	)
	if unsCode != 0 {
		t.Fatalf("tell unsorted failed: %s %s", unsOut, unsErr)
	}
	var unsRec bio.Receipt
	if err := json.Unmarshal([]byte(unsOut), &unsRec); err != nil {
		t.Fatal(err)
	}
	if o, e, c := cliRunNonTTY(t, "",
		"--home", ledger, "--json", "correct",
		"--supersedes", unsRec.ID, "--topic", "config", "--subject-key", "cli.mode",
		"--title", "Categorized config entry", "--text", "Moved out of unsorted.",
		"--idempotency-key", "cli-unsorted-fix",
	); c != 0 {
		t.Fatalf("correct failed: code=%d out=%s err=%s", c, o, e)
	}

	// 2. Check status --json: fresh index + active_unsorted_entries=0, superseded_unsorted_entries=1, unsorted_entries=1!
	stOut, stErr, stCode := cliRunNonTTY(t, "", "--home", ledger, "--json", "status")
	if stCode != 0 {
		t.Fatalf("status failed: code=%d out=%s err=%s", stCode, stOut, stErr)
	}
	var st doctor.Status
	if err := json.Unmarshal([]byte(stOut), &st); err != nil {
		t.Fatal(err)
	}
	if st.Maintenance.UnsortedEntries != 1 || st.Maintenance.ActiveUnsortedEntries != 0 || st.Maintenance.SupersededUnsortedEntries != 1 {
		t.Fatalf("unsorted breakdown mismatch: total=%d active=%d superseded=%d",
			st.Maintenance.UnsortedEntries, st.Maintenance.ActiveUnsortedEntries, st.Maintenance.SupersededUnsortedEntries)
	}
	if st.Maintenance.Index == nil || !st.Maintenance.Index.Present || st.Maintenance.Index.Stale || st.Maintenance.Index.BaseStale || st.Maintenance.Index.DeltaSegments != 0 {
		t.Fatalf("expected fresh small-ledger index in CLI status, got %+v", st.Maintenance.Index)
	}

	// 3. CLI recall & associate parity: 最新版本 -> v1.0.1; v0.1 != v0.1.0; 月球表面风速 -> 0 hits / quiet=true.
	decodeRecall := func(raw string) bio.RecallPage {
		t.Helper()
		var wrapped struct {
			Page bio.RecallPage `json:"page"`
		}
		if err := json.Unmarshal([]byte(raw), &wrapped); err == nil && (len(wrapped.Page.Entries) > 0 || wrapped.Page.LedgerHead != "") {
			return wrapped.Page
		}
		var pg bio.RecallPage
		if err := json.Unmarshal([]byte(raw), &pg); err != nil {
			t.Fatalf("unmarshal recall: %v (%s)", err, raw)
		}
		return pg
	}
	for _, q := range []string{"最新版本", "现在用的是哪个版本？"} {
		rOut, rErr, rCode := cliRunNonTTY(t, "", "--home", ledger, "--json", "recall", "--query", q, "--limit", "5")
		if rCode != 0 {
			t.Fatalf("recall %q failed: %s %s", q, rOut, rErr)
		}
		pg := decodeRecall(rOut)
		if len(pg.Entries) == 0 || !strings.Contains(pg.Entries[0].Title, "v1.0.1") {
			t.Fatalf("CLI recall(%q) Top-1=%+v, want v1.0.1", q, pg.Entries)
		}
	}

	v01Out, _, v01Code := cliRunNonTTY(t, "", "--home", ledger, "--json", "recall", "--query", "v0.1", "--limit", "5")
	if v01Code != 0 {
		t.Fatalf("recall v0.1 failed: %s", v01Out)
	}
	v01Pg := decodeRecall(v01Out)
	if len(v01Pg.Entries) != 1 || !strings.Contains(v01Pg.Entries[0].Title, "Prototype v0.1 tagged") {
		t.Fatalf("CLI recall(v0.1) expected only v0.1 (no v0.1.0 leak), got %+v", v01Pg.Entries)
	}

	for _, neg := range []string{"月球表面风速", "月球表面风速的最新配置"} {
		nOut, _, nCode := cliRunNonTTY(t, "", "--home", ledger, "--json", "recall", "--query", neg, "--limit", "5")
		if nCode != 0 {
			t.Fatalf("recall %q failed: %s", neg, nOut)
		}
		npg := decodeRecall(nOut)
		if len(npg.Entries) != 0 {
			t.Fatalf("CLI recall(%q) false positive: %+v", neg, npg.Entries)
		}
		aOut, _, aCode := cliRunNonTTY(t, "", "--home", ledger, "--json", "associate", neg)
		if aCode != 0 {
			t.Fatalf("associate %q failed: %s", neg, aOut)
		}
		var aRes bio.AssociateResult
		if err := json.Unmarshal([]byte(aOut), &aRes); err != nil {
			t.Fatal(err)
		}
		if !aRes.Quiet || len(aRes.Items) != 0 {
			t.Fatalf("CLI associate(%q) false positive: quiet=%v items=%d", neg, aRes.Quiet, len(aRes.Items))
		}
	}

	// 4. index rebuild MUST reject read-only format downgrade (writable binding check).
	if err := os.WriteFile(filepath.Join(ledger, "FORMAT"), []byte("sula-bio/format read=1 write=2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	idxOut, idxErr, idxCode := cliRunNonTTY(t, "", "--home", ledger, "--json", "index", "rebuild")
	if idxCode == 0 || (!strings.Contains(idxOut, "E_FORMAT_READONLY_DOWNGRADE") && !strings.Contains(idxErr, "E_FORMAT_READONLY_DOWNGRADE")) {
		t.Fatalf("index rebuild on read-only downgraded ledger MUST fail closed, got code=%d out=%s err=%s", idxCode, idxOut, idxErr)
	}
}

func TestV102ExpectLedgerHeadAndIdempotencyReplay(t *testing.T) {
	base := isolate(t)
	proj := filepath.Join(base, "proj-cas")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(proj)
	if out, errOut, code := cliRun(t, "", "--here", "--json", "init", "--name", "cas-test", "--no-git"); code != 0 {
		t.Fatalf("init failed: %s %s", out, errOut)
	}
	ledger := filepath.Join(proj, ".sula-bio")
	getHead := func() string {
		t.Helper()
		out, errOut, code := cliRunNonTTY(t, "", "--home", ledger, "--json", "status")
		if code != 0 {
			t.Fatalf("status failed: %s %s", out, errOut)
		}
		var st struct {
			Persistence struct {
				LedgerHead string `json:"ledger_head"`
			} `json:"persistence"`
		}
		if err := json.Unmarshal([]byte(out), &st); err != nil {
			t.Fatalf("status json: %v (%s)", err, out)
		}
		return st.Persistence.LedgerHead
	}

	// Base entry.
	baseOut, baseErr, baseCode := cliRunNonTTY(t, "", "--home", ledger, "--json", "tell",
		"--kind", "fact", "--topic", "release", "--source", "agent",
		"--title", "v1.0.0 base", "--text", "Initial release.",
		"--idempotency-key", "cas-base-1")
	if baseCode != 0 {
		t.Fatalf("base tell failed: %s %s", baseOut, baseErr)
	}
	var baseRec bio.Receipt
	if err := json.Unmarshal([]byte(baseOut), &baseRec); err != nil {
		t.Fatal(err)
	}
	h0 := getHead()

	// 1. Fresh write with matching --expect-ledger-head MUST succeed.
	cOut, cErr, cCode := cliRunNonTTY(t, "", "--home", ledger, "--json", "correct",
		"--source", "agent", "--supersedes", baseRec.ID,
		"--topic", "release", "--subject-key", "release.standard.stable",
		"--scope", "project:cas", "--event-time", "2026-12-11T00:00:00Z",
		"--title", "v1.0.1 active", "--text", "Canonical body.",
		"--expect-ledger-head", h0, "--idempotency-key", "cas-corr-1")
	if cCode != 0 {
		t.Fatalf("correct with matching --expect-ledger-head failed: %s %s", cOut, cErr)
	}
	var cRec bio.Receipt
	if err := json.Unmarshal([]byte(cOut), &cRec); err != nil {
		t.Fatal(err)
	}
	if cRec.Replayed || cRec.Seal == "" {
		t.Fatalf("expected fresh receipt with seal, got %+v", cRec)
	}
	h1 := getHead()
	if h1 == h0 {
		t.Fatalf("expected ledger_head to advance after correct")
	}

	// 2. Concurrent-drift guard: a brand-new key with stale --expect-ledger-head MUST fail closed with E_EXPECT_REV.
	stOut, stErr, stCode := cliRunNonTTY(t, "", "--home", ledger, "--json", "tell",
		"--kind", "fact", "--topic", "ops", "--source", "agent",
		"--title", "Concurrent write attempt", "--text", "Should be rejected.",
		"--expect-ledger-head", h0, "--idempotency-key", "cas-new-stale-1")
	if stCode == 0 || (!strings.Contains(stOut, "E_EXPECT_REV") && !strings.Contains(stErr, "E_EXPECT_REV")) {
		t.Fatalf("stale --expect-ledger-head MUST fail with E_EXPECT_REV, got code=%d out=%s err=%s", stCode, stOut, stErr)
	}
	if got := getHead(); got != h1 {
		t.Fatalf("failed --expect-ledger-head mutated ledger_head: got %s want %s", got, h1)
	}

	// 3. Exact idempotent replay with original --expect-ledger-head MUST succeed (replayed=true, matching seal).
	rpOut, rpErr, rpCode := cliRunNonTTY(t, "", "--home", ledger, "--json", "correct",
		"--source", "agent", "--supersedes", baseRec.ID,
		"--topic", "release", "--subject-key", "release.standard.stable",
		"--scope", "project:cas", "--event-time", "2026-12-11T00:00:00Z",
		"--title", "v1.0.1 active", "--text", "Canonical body.",
		"--expect-ledger-head", h0, "--idempotency-key", "cas-corr-1")
	if rpCode != 0 {
		t.Fatalf("exact idempotent replay failed: %s %s", rpOut, rpErr)
	}
	var rpRec bio.Receipt
	if err := json.Unmarshal([]byte(rpOut), &rpRec); err != nil {
		t.Fatal(err)
	}
	if !rpRec.Replayed || rpRec.ID != cRec.ID || rpRec.Seal != cRec.Seal {
		t.Fatalf("expected replayed=true with matching ID/Seal, got %+v vs %+v", rpRec, cRec)
	}

	// 4. Same key with DIFFERENT body, event_time, or scope MUST fail closed with E_IDEMPOTENCY_CONFLICT.
	badVariants := []struct {
		name      string
		body      string
		eventTime string
		scope     string
	}{
		{"diff-body", "Tampered body.", "2026-12-11T00:00:00Z", "project:cas"},
		{"diff-event-time", "Canonical body.", "2026-12-12T00:00:00Z", "project:cas"},
		{"diff-scope", "Canonical body.", "2026-12-11T00:00:00Z", "project:other"},
	}
	for _, v := range badVariants {
		bOut, bErr, bCode := cliRunNonTTY(t, "", "--home", ledger, "--json", "correct",
			"--source", "agent", "--supersedes", baseRec.ID,
			"--topic", "release", "--subject-key", "release.standard.stable",
			"--scope", v.scope, "--event-time", v.eventTime,
			"--title", "v1.0.1 active", "--text", v.body,
			"--expect-ledger-head", h0, "--idempotency-key", "cas-corr-1")
		if bCode == 0 || (!strings.Contains(bOut, "E_IDEMPOTENCY_CONFLICT") && !strings.Contains(bErr, "E_IDEMPOTENCY_CONFLICT")) {
			t.Fatalf("variant %s MUST fail with E_IDEMPOTENCY_CONFLICT, got code=%d out=%s err=%s", v.name, bCode, bOut, bErr)
		}
	}

	// 5. S1-4: Atomic --expect-gov-digest, --require-active-entries (id@seal), and laws edit --require-active-sources.
	getGovDigest := func() string {
		t.Helper()
		out, errOut, code := cliRunNonTTY(t, "", "--home", ledger, "--json", "status")
		if code != 0 {
			t.Fatalf("status failed: %s %s", out, errOut)
		}
		var st struct {
			Persistence struct {
				GovDigest string `json:"gov_digest"`
			} `json:"persistence"`
		}
		if err := json.Unmarshal([]byte(out), &st); err != nil {
			t.Fatalf("status json: %v", err)
		}
		if st.Persistence.GovDigest == "" {
			t.Fatalf("expected non-empty persistence.gov_digest in status --json: %s", out)
		}
		return st.Persistence.GovDigest
	}
	srcOut, srcErr, srcCode := cliRunNonTTY(t, "", "--home", ledger, "--json", "tell",
		"--kind", "fact", "--topic", "architecture", "--source", "agent",
		"--title", "Cited active source", "--text", "Source body.",
		"--idempotency-key", "cas-src-1")
	if srcCode != 0 {
		t.Fatalf("src tell failed: %s %s", srcOut, srcErr)
	}
	var srcRec bio.Receipt
	if err := json.Unmarshal([]byte(srcOut), &srcRec); err != nil {
		t.Fatal(err)
	}
	lawOut, lawErr, lawCode := cliRunNonTTY(t, "", "--home", ledger, "--json", "laws", "add",
		"--scope", "core", "--text", "Keep zero dependencies.", "--why", "initial", "--op-id", "cas-law-add-1")
	if lawCode != 0 {
		t.Fatalf("laws add failed: %s %s", lawOut, lawErr)
	}
	var lawRec bio.Receipt
	if err := json.Unmarshal([]byte(lawOut), &lawRec); err != nil {
		t.Fatal(err)
	}
	g0 := getGovDigest()
	// Wrong gov_digest MUST fail closed with E_EXPECT_REV.
	if o, e, c := cliRunNonTTY(t, "", "--home", ledger, "--json", "laws", "edit",
		"--law-id", lawRec.ID, "--expect-rev", lawRec.ExpectRev,
		"--expect-gov-digest", "sha256:0000", "--require-active-sources",
		"--scope", "core", "--text", "Keep zero dependencies.", "--source", "entry:"+srcRec.ID,
		"--why", "bind", "--op-id", "cas-law-bad-gov"); c == 0 || (!strings.Contains(o, "E_EXPECT_REV") && !strings.Contains(e, "E_EXPECT_REV")) {
		t.Fatalf("wrong --expect-gov-digest must fail with E_EXPECT_REV, got code=%d out=%s err=%s", c, o, e)
	}
	// Supersede srcRec -> laws edit --require-active-sources MUST fail closed with E_EXPECT_REV inside lock!
	if o, e, c := cliRunNonTTY(t, "", "--home", ledger, "--json", "correct",
		"--source", "agent", "--supersedes", srcRec.ID,
		"--topic", "architecture", "--title", "Newer source", "--text", "Replaces old.",
		"--idempotency-key", "cas-src-sup"); c != 0 {
		t.Fatalf("supersede src failed: %s %s", o, e)
	}
	if o, e, c := cliRunNonTTY(t, "", "--home", ledger, "--json", "laws", "edit",
		"--law-id", lawRec.ID, "--expect-rev", lawRec.ExpectRev,
		"--expect-gov-digest", g0, "--require-active-sources",
		"--require-active-entries", srcRec.ID+"@"+srcRec.Seal,
		"--scope", "core", "--text", "Keep zero dependencies.", "--source", "entry:"+srcRec.ID,
		"--why", "bind", "--op-id", "cas-law-sup-src"); c == 0 || (!strings.Contains(o, "E_EXPECT_REV") && !strings.Contains(e, "E_EXPECT_REV")) {
		t.Fatalf("superseded source with --require-active-sources MUST fail with E_EXPECT_REV, got code=%d out=%s err=%s", c, o, e)
	}
}
