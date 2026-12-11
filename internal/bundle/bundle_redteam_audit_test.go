package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestRedTeamS13BundleFailOpenAndDirBomb proves:
//  1. When trust.EvaluateControllers returns an error (e.g., unapproved/corrupted controller
//     event on target ledger), bundle.Import MUST fail CLOSED instead of silently disabling
//     signature enforcement (fail-open).
//  2. A gzipped tar bomb consisting of > MaxBundleMembers*2 TypeDir headers MUST be rejected
//     with E_BUDGET instead of spinning indefinitely.
func TestRedTeamS13BundleFailOpenAndDirBomb(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}

	srcProj := filepath.Join(base, "src")
	dstProj := filepath.Join(base, "dst")
	os.MkdirAll(srcProj, 0o700)
	os.MkdirAll(dstProj, 0o700)

	cfgSrc, err := svc.InitializeV3(ctx, filepath.Join(srcProj, ".sula-bio"), bio.ConfigV3{
		DisplayName: "bundle-rt-src", EntityKind: "project",
		LocalAttachment: true, AttachedTo: bio.Attachment{Type: "path", Path: srcProj},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	hSrc, err := store.OpenHome(filepath.Join(srcProj, ".sula-bio"), true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer hSrc.Close()
	if _, err := svc.Record(ctx, hSrc, cfgSrc.EntityID, bio.RecordInput{
		SourceType: "told:human", Title: "Unsigned payload", Body: "Should not bypass broken controller state", IdempotencyKey: "rt-b-1",
	}); err != nil {
		t.Fatal(err)
	}

	// Export an UNSIGNED bundle.
	unsignedPath := filepath.Join(base, "unsigned.tar")
	if _, err := Export(ctx, hSrc, cfgSrc, ExportOptions{OutPath: unsignedPath}); err != nil {
		t.Fatal(err)
	}

	// Prepare dst replica with same FORMAT + bio.json AND a corrupted/unapproved controller event
	// so trust.EvaluateControllers returns an error!
	dstLedger := filepath.Join(dstProj, ".sula-bio")
	os.MkdirAll(filepath.Join(dstLedger, "controllers", "events", "aa"), 0o700)
	for _, fn := range []string{"FORMAT", "bio.json"} {
		b, _ := os.ReadFile(filepath.Join(srcProj, ".sula-bio", fn))
		os.WriteFile(filepath.Join(dstLedger, fn), b, 0o600)
	}
	// Drop a corrupt controller event so EvaluateControllers errors.
	os.WriteFile(filepath.Join(dstLedger, "controllers", "events", "aa", "corrupt.json"), []byte(`{"event":{"format":"bad"},"event_hash":"sha256:00"}`), 0o600)

	hDst, err := store.OpenHome(dstLedger, true, base)
	if err != nil {
		t.Fatal(err)
	}
	defer hDst.Close()
	cfgDst, err := bio.OpenConfig(hDst)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Import(ctx, hDst, cfgDst, ImportOptions{InPath: unsignedPath}); err == nil {
		t.Fatalf("S1-3 EXPLOITED: bundle.Import failed OPEN and accepted an unsigned bundle when EvaluateControllers returned an error!")
	}

	// Attack 2: Gzipped tar archive packed with excessive TypeDir entries (dir-header bomb).
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	tw := tar.NewWriter(gw)
	for i := 0; i < MaxBundleMembers+5; i++ {
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeDir,
			Name:     "entries/",
			Mode:     0o755,
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gw.Close()
	bombPath := filepath.Join(base, "dirbomb.tar.gz")
	if err := os.WriteFile(bombPath, gzBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	// Clean dst controller event first so we test the tar reader directly.
	_ = os.Remove(filepath.Join(dstLedger, "controllers", "events", "aa", "corrupt.json"))
	_, err = Import(ctx, hDst, cfgDst, ImportOptions{InPath: bombPath})
	if err == nil || bio.ErrorPayload(err).Code != bio.ErrBudget {
		t.Fatalf("S1-3 EXPLOITED: tar TypeDir bomb was not rejected with E_BUDGET, got: %v", err)
	}
}
