package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

func TestV116InitNoGitKindLinkHostGuardSinglePurgeAndBudgetValidation(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	os.MkdirAll(home, 0o700)
	os.MkdirAll(cfgDir, 0o700)
	os.MkdirAll(dataDir, 0o700)

	t.Setenv("HOME", home)
	t.Setenv("SULA_BIO_CONFIG", cfgDir)
	t.Setenv("SULA_BIO_DATA", dataDir)
	t.Setenv("SULA_BIO_SYSTEM_ROOT", filepath.Join(base, "no-sys"))
	t.Setenv("SULA_BIO_HOME", "")

	runCLI := func(cwd string, args ...string) (int, string, string) {
		oldWD, _ := os.Getwd()
		if cwd != "" {
			_ = os.Chdir(cwd)
			t.Cleanup(func() { _ = os.Chdir(oldWD) })
		}
		var out, errBuf bytes.Buffer
		code := run(args, strings.NewReader(""), &out, &errBuf)
		if cwd != "" {
			_ = os.Chdir(oldWD)
		}
		return code, out.String(), errBuf.String()
	}

	// 1. init --no-git on a non-host directory MUST default entity_kind to "directory" (NOT "machine"!).
	plainDir := filepath.Join(base, "plain-vault")
	os.MkdirAll(plainDir, 0o700)
	plainLedger := filepath.Join(plainDir, ".sula-bio")
	code, out, errOut := runCLI(plainDir, "--home", plainLedger, "init", "--no-git", "--no-archaeology")
	if code != 0 {
		t.Fatalf("init --no-git failed (%d): out=%s err=%s", code, out, errOut)
	}
	hPlain, err := store.OpenHome(plainLedger, false, home)
	if err != nil {
		t.Fatal(err)
	}
	cfgPlain, err := bio.OpenConfig(hPlain)
	hPlain.Close()
	if err != nil {
		t.Fatal(err)
	}
	if cfgPlain.EntityKind != "directory" {
		t.Fatalf("init --no-git defaulted to %q, want \"directory\"", cfgPlain.EntityKind)
	}

	// 2. Even if a non-host ledger has explicit --kind machine, `sula-bio link <dir> <path>`
	//    MUST write its real EntityID, NEVER rewriting it to "@host"!
	otherMachineDir := filepath.Join(base, "other-machine")
	os.MkdirAll(otherMachineDir, 0o700)
	otherLedger := filepath.Join(otherMachineDir, ".sula-bio")
	code, out, errOut = runCLI(otherMachineDir, "--home", otherLedger, "init", "--kind", "machine", "--no-git", "--no-archaeology")
	if code != 0 {
		t.Fatalf("init --kind machine failed (%d): out=%s err=%s", code, out, errOut)
	}
	hOther, err := store.OpenHome(otherLedger, false, home)
	if err != nil {
		t.Fatal(err)
	}
	cfgOther, _ := bio.OpenConfig(hOther)
	hOther.Close()

	workDir := filepath.Join(base, "linked-work")
	os.MkdirAll(workDir, 0o700)
	code, out, errOut = runCLI(workDir, "link", workDir, otherLedger, "--host", "--yes")
	if code != 0 {
		t.Fatalf("link failed (%d): out=%s err=%s", code, out, errOut)
	}
	links, _, err := route.ReadHostLinks(cfgDir, home)
	if err != nil {
		t.Fatal(err)
	}
	foundExactEID := false
	for _, lnk := range links.Links {
		if lnk.To != nil && store.SamePath(lnk.At, workDir) {
			if *lnk.To == "@host" {
				t.Fatalf("sula-bio link falsely normalized non-host machine ledger to \"@host\"! link=%+v", lnk)
			}
			if *lnk.To == cfgOther.EntityID {
				foundExactEID = true
			}
		}
	}
	if !foundExactEID {
		t.Fatalf("expected link target %s, got %+v", cfgOther.EntityID, links.Links)
	}

	// 3. P1-10: Single-entry `sula-bio purge --entry <id>` MUST NOT wipe links.json routes!
	code, out, errOut = runCLI(otherMachineDir, "--home", otherLedger, "--json", "tell",
		"--kind", "fact", "--topic", "ops", "--title", "Temp entry", "--text", "Temp body", "--idempotency-key", "temp-purge-1")
	if code != 0 {
		t.Fatalf("tell failed (%d): out=%s err=%s", code, out, errOut)
	}
	var rec bio.Receipt
	if err := json.Unmarshal([]byte(out), &rec); err != nil || rec.ID == "" {
		t.Fatalf("parse receipt: %v out=%s", err, out)
	}
	code, out, errOut = runCLI(otherMachineDir, "--home", otherLedger, "purge", "--entry", rec.ID, "--reason", "policy")
	if code != 0 {
		t.Fatalf("purge failed (%d): out=%s err=%s", code, out, errOut)
	}
	linksAfter, _, err := route.ReadHostLinks(cfgDir, home)
	if err != nil {
		t.Fatal(err)
	}
	stillLinked := false
	for _, lnk := range linksAfter.Links {
		if lnk.To != nil && *lnk.To == cfgOther.EntityID {
			stillLinked = true
		}
	}
	if !stillLinked {
		t.Fatalf("P1-10: single-entry purge wiped links.json route for entity %s!", cfgOther.EntityID)
	}

	// 4. P3-04: `sula-bio world --budget 0` MUST return usage error (exit 2).
	code, _, errOut = runCLI(plainDir, "--home", plainLedger, "world", "--budget", "0")
	if code != 2 {
		t.Fatalf("P3-04: expected exit 2 for --budget 0, got code=%d err=%s", code, errOut)
	}

	// 5. CLI Scoped Peer roundtrip (`peer link --scope state-only --allow-subject-prefix ops.cert`).
	code, out, errOut = runCLI(plainDir, "peer", "link", "--from", plainLedger, "--as", "other", "--to", otherLedger,
		"--scope", "state-only", "--allow-subject-prefix", "ops.cert", "--allow-topic", "ops", "--json")
	if code != 0 {
		t.Fatalf("peer link scoped failed (%d): out=%s err=%s", code, out, errOut)
	}
	var linkRes bio.PeerLinkResult
	if err := json.Unmarshal([]byte(out), &linkRes); err != nil || linkRes.EffectiveScope == nil || !linkRes.EffectiveScope.StateOnly() || linkRes.EffectiveScope.SessionsAllowed() {
		t.Fatalf("unexpected CLI scoped peer link result: err=%v res=%+v", err, linkRes)
	}
}
