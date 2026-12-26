package bio

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

func TestV13AssociateNearCrossRespectsPeerScopeLaws(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	projDir := filepath.Join(base, "proj")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerDir := filepath.Join(projDir, ".sula-bio")
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc := &Service{BlocklistPath: filepath.Join(base, "absent"), Clock: func() time.Time { return now }}

	cfg, err := svc.InitializeV3(ctx, ledgerDir, ConfigV3{
		DisplayName: "scoped-nc",
		EntityKind:  "project",
		AttachedTo:  Attachment{Type: "path", Path: ".."},
		Policy:      DefaultPolicy(),
	}, true)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	h, err := store.OpenHome(ledgerDir, true, base)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer h.Close()

	// Seed an allowed ops entry plus background entries so IDF distinguishes rare symbols.
	if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "ops",
		Title:          "OPS_RUNNER.deploy canary checklist",
		Body:           "OPS_RUNNER.deploy runs canary checks before rollout.",
		SourceType:     "told:human",
		Actor:          "tester",
		IdempotencyKey: "nc-ops-1",
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		if _, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
			Kind:           "fact",
			Topic:          "ops",
			Title:          fmt.Sprintf("Background ops note %d", i),
			Body:           fmt.Sprintf("Unrelated ops maintenance record %d", i),
			SourceType:     "told:human",
			Actor:          "tester",
			IdempotencyKey: fmt.Sprintf("nc-bg-%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Add a standing law in a FORBIDDEN topic scope ("finance") with distinct high-IDF anchors
	// so half-overlap (2 shared + 1 unmentioned) triggers near-cross unless laws are PeerScope-filtered.
	laws, err := ReadLawsTolerant(h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action:     "add",
		ExpectHead: laws.Head,
		OpID:       "nc-fin-law-1",
		Scope:      "finance",
		Text:       "FinanceLedgerX TreasuryGateY requires SecretEscrowToken",
		Why:        "treasury control",
		Actor:      "tester",
	}); err != nil {
		t.Fatalf("apply law: %v", err)
	}

	// Scoped peer restricted strictly to topic "ops" (MUST NOT see "finance" laws!).
	// Note: in unscoped Associate the finance law is in selected[] (so selectedRefSet suppresses it
	// from near-cross), whereas in scoped Associate line 1483 removes it from selected[] — exposing
	// the unfiltered `laws` backdoor in ComputeNearCrossCollisions!
	scoped := &PeerScope{
		ScopeMode:     PeerScopeFull,
		AllowTopics:   []string{"ops"},
		AllowSessions: false,
		Restricted:    true,
	}

	res, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:      []string{"OPS_RUNNER.deploy", "FinanceLedgerX", "TreasuryGateY"},
		PeerScope: scoped,
	}, false)
	if err != nil {
		t.Fatalf("Associate failed: %v", err)
	}
	t.Logf("scoped Associate: quiet=%v items=%d nearCross=%+v", res.Quiet, len(res.Items), res.NearCrossLines)
	for _, line := range res.NearCrossLines {
		if strings.Contains(line, "SecretEscrowToken") || strings.Contains(line, "FinanceLedgerX") {
			t.Fatalf("PEERSCOPE LEAK in bio_associate near-cross: leaked forbidden finance law:\n%s", line)
		}
	}
	if strings.Contains(res.Text, "SecretEscrowToken") {
		t.Fatalf("PEERSCOPE LEAK in bio_associate text:\n%s", res.Text)
	}
}
