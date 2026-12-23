package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

func dirTreeDigest(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		// Use authoritative os.Lstat rather than cached WalkDir d.Info() (WIN32_FIND_DATA)
		// and omit directory mtimes so Windows NTFS lazily-flushed directory index timestamps
		// never cause false diffs while still asserting exact tree membership and file contents.
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		normRel := filepath.ToSlash(rel)
		if info.IsDir() {
			lines = append(lines, fmt.Sprintf("D|%s|%s", normRel, info.Mode().String()))
			return nil
		}
		if info.Mode().IsRegular() {
			raw, rErr := os.ReadFile(p)
			if rErr != nil {
				return rErr
			}
			sum := sha256.Sum256(raw)
			lines = append(lines, fmt.Sprintf("F|%s|%s|%d|%s", normRel, info.Mode().String(), info.Size(), hex.EncodeToString(sum[:])))
			return nil
		}
		lines = append(lines, fmt.Sprintf("O|%s|%s|%d", normRel, info.Mode().String(), info.Size()))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

func TestCLIMigrateKeysSuggestReadOnlyAndRejectsPeers(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	config := filepath.Join(base, "config")
	repo := filepath.Join(base, "repo")
	ledgerDir := filepath.Join(repo, ".sula-bio")
	_ = os.MkdirAll(home, 0o700)
	_ = os.MkdirAll(config, 0o700)
	_ = os.MkdirAll(repo, 0o700)

	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent-blocklist")}
	cfg, err := svc.InitializeV3WithOptions(context.Background(), ledgerDir, bio.Config{
		EntityKind:  "project",
		DisplayName: "mig-cli-test",
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(ledgerDir, true, home)
	if err != nil {
		t.Fatal(err)
	}
	// Seed a historical key_by="canon" entry directly via BuildEntryV4 so we test exact L1 migration advisory.
	e, raw, err := bio.BuildEntryV4(bio.BuildEntryV4Input{
		EntityID:       cfg.EntityID,
		Kind:           "decision",
		TemporalLaw:    "state",
		Topic:          "infra",
		SubjectKey:     "database.password",
		KeyBy:          "canon",
		KeyGiven:       "db.pw",
		Title:          "db.pw = rotated",
		Body:           "Historical canon write.",
		EventTime:      bio.EventTime{Time: "2026-01-01T00:00:00Z", Basis: "exact"},
		RecordedAt:     "2026-01-01T00:00:00Z",
		SourceType:     "told",
		Provenance:     "told:human",
		Confidence:     "reported",
		Namespace:      "test",
		IdempotencyKey: "mig-hist-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Update(context.Background(), func(tx *store.Tx) error {
		if err := tx.EnsureShardDir("entries", e.HK[:2]); err != nil {
			return err
		}
		return tx.PublishNew(e.RelPath, raw, "mig-hist-1")
	}); err != nil {
		t.Fatal(err)
	}
	_ = h.Close()

	before := dirTreeDigest(t, ledgerDir)
	code, out, errOut := runCLIInDir(t, repo, home, config, "--json", "migrate", "keys", "--suggest")
	if code != 0 {
		t.Fatalf("migrate keys --suggest failed: code=%d out=%q err=%q", code, out, errOut)
	}
	after := dirTreeDigest(t, ledgerDir)
	if before != after {
		t.Fatal("migrate keys --suggest modified ledger directory tree (must be strictly read-only)")
	}
	var rep bio.KeyMigrationReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("decode migrate JSON: %v\n%s", err, out)
	}
	if rep.FoldRev != bio.FoldRev || len(rep.SplitPairs) != 1 || rep.SplitPairs[0].RawKey != "db.pw" {
		t.Fatalf("unexpected migrate report: %+v", rep)
	}

	// Peer selectors MUST be rejected.
	for _, sel := range []string{"@peers", "*", "peer:other"} {
		pCode, _, pErr := runCLIInDir(t, repo, home, config, "--entity", sel, "migrate", "keys", "--suggest")
		if pCode == 0 {
			t.Fatalf("expected migrate keys --suggest to reject selector %q, got code=0", sel)
		}
		if !strings.Contains(pErr, bio.ErrPeerReadOnly) {
			t.Fatalf("expected %s for selector %q, got %q", bio.ErrPeerReadOnly, sel, pErr)
		}
	}
}
