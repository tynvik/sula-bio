package route

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestHP3WorkspaceLinkHydratesTenant verifies S1-03: ResolveWorkspaceLedger
// calls bio.HydrateConfig on .sula-bio-link targets so mutable entity.tenant
// (and entity.* attributes stored as state entries) are populated identically
// to direct embedded .sula-bio workspaces.
func TestHP3WorkspaceLinkHydratesTenant(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	fakeHome := filepath.Join(base, "home")
	ledgerDir := filepath.Join(base, "external-entity", ".sula-bio")
	linkedWS := filepath.Join(base, "linked-workspace")
	for _, d := range []string{fakeHome, filepath.Dir(ledgerDir), linkedWS} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	// Initialize WITHOUT static tenant in bio.json.
	cfg, err := svc.InitializeV3(ctx, ledgerDir, bio.ConfigV3{
		DisplayName: "linked-ent",
		EntityKind:  "project",
		AttachedTo:  bio.Attachment{Type: "proxy"},
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	// Set entity.tenant via an entity.tenant state entry (hydrated dynamically).
	h, err := store.OpenHome(ledgerDir, true, fakeHome)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind:           "fact",
		Topic:          "identity",
		SubjectKey:     "entity.tenant",
		Title:          "tenant-linked-acme",
		Body:           "tenant-linked-acme",
		SourceType:     "told:human",
		Channel:        "cli",
		IdempotencyKey: "set-tenant-linked-1",
	}); err != nil {
		h.Close()
		t.Fatalf("record entity.tenant: %v", err)
	}
	h.Close()

	if _, _, err := WriteWorkspaceLink(linkedWS, ledgerDir, fakeHome); err != nil {
		t.Fatalf("WriteWorkspaceLink: %v", err)
	}

	gotPath, gotCfg, ok := ResolveWorkspaceLedger(linkedWS, fakeHome)
	if !ok {
		t.Fatalf("ResolveWorkspaceLedger failed for .sula-bio-link workspace %s", linkedWS)
	}
	if !store.SamePath(gotPath, ledgerDir) {
		t.Fatalf("resolved path = %q, want %q", gotPath, ledgerDir)
	}
	if gotCfg.Tenant != "tenant-linked-acme" {
		t.Fatalf("S1-03: .sula-bio-link ResolveWorkspaceLedger failed to hydrate Tenant: got %q, want %q", gotCfg.Tenant, "tenant-linked-acme")
	}
}
