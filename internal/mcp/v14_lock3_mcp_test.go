package mcp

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
)

// TestLock3Shard1P14CommaEntityWorkspaceLockedBypass verifies WorkspaceLocked blocks
// comma-separated cross-workspace path selectors before associateFederated runs,
// rejects entity="*" on bio_associate, and rejects negative budget_bytes.
func TestLock3Shard1P14CommaEntityWorkspaceLockedBypass(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	wsA := filepath.Join(tmp, "wsA")
	wsB := filepath.Join(tmp, "wsB")
	cfgDir := filepath.Join(tmp, "cfg")
	for _, d := range []string{home, wsA, wsB, cfgDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	svc := &bio.Service{BlocklistPath: filepath.Join(tmp, "absent"), Clock: func() time.Time { return now }}
	ctx := context.Background()
	for _, pair := range []struct{ dir, name string }{{wsA, "wsA"}, {wsB, "wsB"}} {
		if _, err := svc.InitializeV3WithOptions(ctx, filepath.Join(pair.dir, ".sula-bio"), bio.ConfigV3{
			DisplayName: pair.name, EntityKind: "project", AttachedTo: bio.Attachment{Type: "directory", Path: ".."},
		}, bio.InitV3Options{NoGit: true}); err != nil {
			t.Fatal(err)
		}
	}
	sess, err := route.OpenSession(route.SessionOptions{
		WorkspaceCWD: wsA, UserHome: home, UserConfig: cfgDir, SystemRoot: filepath.Join(tmp, "no-sys"), Profile: route.Core,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Bio: svc, Session: sess, HostConfigDir: cfgDir, WorkspaceLocked: true}

	// 1. Comma-separated path selector escaping locked workspace MUST fail with E_TENANT_ISOLATION.
	payload, _ := json.Marshal(map[string]any{
		"entity": "@here," + wsB,
		"cues":   []string{"test"},
	})
	if _, err := eng.Call(ctx, "bio_associate", payload); err == nil || !strings.Contains(err.Error(), "workspace is locked") {
		t.Fatalf("expected WorkspaceLocked rejection for comma path selector, got err=%v", err)
	}

	// 2. Wildcard entity="*" on bio_associate MUST be rejected cleanly.
	if _, err := eng.Call(ctx, "bio_associate", json.RawMessage(`{"entity":"*","cues":["test"]}`)); err == nil {
		t.Fatalf("expected entity='*' rejection on bio_associate")
	}

	// 3. Negative budget_bytes MUST return E_BUDGET.
	if _, err := eng.Call(ctx, "bio_associate", json.RawMessage(`{"entity":"@here","cues":["test"],"budget_bytes":-10}`)); err == nil || !strings.Contains(err.Error(), "budget_bytes") {
		t.Fatalf("expected budget_bytes validation error, got err=%v", err)
	}
}

// TestLock3Shard1P15TrimmedLedgerAccuracy verifies that post-Spotlighting budget
// trimming in renderCoreAssociate updates LEDGER shown= and folded= accurately.
func TestLock3Shard1P15TrimmedLedgerAccuracy(t *testing.T) {
	items := make([]bio.AssociationCandidate, 6)
	for i := range items {
		items[i] = bio.AssociationCandidate{
			Kind:       "entry",
			ID:         fmt.Sprintf("k-%02d", i),
			Ref:        fmt.Sprintf("entry:k-%02d", i),
			Title:      fmt.Sprintf("Entry title %d with enough length to exceed a tiny budget", i),
			Snippet:    strings.Repeat("Detailed snippet prose for trimming verification. ", 3),
			Score:      float64(20 - i),
			Provenance: "told:agent",
		}
	}
	res := bio.AssociateResult{
		TotalMatched: 6,
		Items:        items,
		Conservation: &bio.Conservation{Activated: 10, Shown: 6, Folded: 4},
	}
	// Tight budget forces renderCoreAssociate to drop several items.
	out := renderCoreAssociate("1122334455667788", "ent-trim", "primary", false, res, bio.Budget{Tokens: 120}, "")
	// Count rendered item bullets inside output.
	renderedItems := 0
	ledgerLine := ""
	for _, ln := range strings.Split(out, "\n") {
		if strings.HasPrefix(ln, "| - entry:k-") || strings.HasPrefix(ln, "- entry:k-") {
			renderedItems++
		}
		if strings.HasPrefix(ln, "LEDGER ") {
			ledgerLine = ln
		}
	}
	if renderedItems >= 6 {
		t.Fatalf("expected tight budget to trim items (<6), got %d:\n%s", renderedItems, out)
	}
	wantLedger := fmt.Sprintf("LEDGER activated 10 = shown %d + folded %d + superseded 0 + withheld 0", renderedItems, 10-renderedItems)
	if ledgerLine != wantLedger {
		t.Fatalf("trimmed LEDGER mismatch:\ngot:  %s\nwant: %s\nfull:\n%s", ledgerLine, wantLedger, out)
	}
}

// TestLock3Shard1P16FederatedTotalBudgetCap verifies renderCoreAssociateFederated
// enforces the total multi-entity budget across slices, updates per-slice LEDGERs,
// and keeps NOT SEARCHED intact.
func TestLock3Shard1P16FederatedTotalBudgetCap(t *testing.T) {
	makeSlice := func(handle, eid string, baseScore float64) federatedAssociateSlice {
		items := make([]bio.AssociationCandidate, 4)
		for i := range items {
			items[i] = bio.AssociationCandidate{
				Kind:       "session",
				ID:         fmt.Sprintf("session:%s-%d#turn:1", handle, i),
				Ref:        fmt.Sprintf("session:%s-%d#turn:1", handle, i),
				Title:      fmt.Sprintf("%s item %d", handle, i),
				Snippet:    strings.Repeat("Multi-entity federated payload content filling token budget. ", 3),
				Score:      baseScore - float64(i),
				Provenance: "sessions/",
			}
		}
		return federatedAssociateSlice{
			Handle:   handle,
			EntityID: eid,
			RoleKind: "primary",
			Result: bio.AssociateResult{
				TotalMatched: 4,
				Items:        items,
				Conservation: &bio.Conservation{Activated: 4, Shown: 4, Folded: 0},
			},
		}
	}
	slicesIn := []federatedAssociateSlice{
		makeSlice("@here", "ent-here", 20),
		makeSlice("@host", "ent-host", 18),
	}
	budget := bio.Budget{Tokens: 200}
	nsLine := "NOT SEARCHED: none; unlisted vaults are never reported."
	out := renderCoreAssociateFederated("aabbccddeeff0011", slicesIn, nsLine, budget, "")
	if !strings.Contains(out, nsLine) {
		t.Fatalf("missing NOT SEARCHED line:\n%s", out)
	}
	if !budget.Fits(bio.EstimateTokens(out), len(out)) {
		// Allow only minimal chrome floor when trimmed down to 1 item.
		itemCount := strings.Count(out, "| - @")
		if itemCount > 1 {
			t.Fatalf("federated render exceeded total budget (%d > %d tok) with %d items still present:\n%s",
				bio.EstimateTokens(out), budget.Tokens, itemCount, out)
		}
	}
	// Verify per-slice LEDGER conservation holds for every slice.
	shownHere := strings.Count(out, "| - @here ")
	shownHost := strings.Count(out, "| - @host ")
	wantHere := fmt.Sprintf("LEDGER @here activated 4 = shown %d + folded %d + superseded 0 + withheld 0", shownHere, 4-shownHere)
	wantHost := fmt.Sprintf("LEDGER @host activated 4 = shown %d + folded %d + superseded 0 + withheld 0", shownHost, 4-shownHost)
	if !strings.Contains(out, wantHere) || !strings.Contains(out, wantHost) {
		t.Fatalf("per-slice federated LEDGER mismatch:\nwant %q & %q\ngot:\n%s", wantHere, wantHost, out)
	}
}

// TestLock3Shard1P17FederatedSlotCardsAndNearCross verifies federated rendering
// emits SlotCards, MirrorLine, and NearCrossLines, does not emit quiet: true when
// SlotCards exist, wraps VocabHint in Spotlighting, and normalizes CR/LS line breaks.
func TestLock3Shard1P17FederatedSlotCardsAndNearCross(t *testing.T) {
	slicesIn := []federatedAssociateSlice{
		{
			Handle:   "@here",
			EntityID: "ent-here",
			RoleKind: "primary",
			Result: bio.AssociateResult{
				SlotCards:            []string{"SLOT key=port val=9443\rFORGED_CHROME\u2028SECOND_FORGE"},
				SlotCardProvenances:  []string{"told:agent"},
				MirrorLine:           "↻ iso k-1234(2026-01): shape-a (0-overlap)",
				MirrorLineProvenance: "told:agent",
				NearCrossLines:       []string{"⚡ near-cross entry:k-9999"},
				NearCrossProvenances: []string{"told:agent"},
				Conservation:         &bio.Conservation{Activated: 0},
			},
		},
		{
			Handle:   "@host",
			EntityID: "ent-host",
			RoleKind: "primary",
			Result: bio.AssociateResult{
				Conservation: &bio.Conservation{Activated: 0},
			},
		},
	}
	out := renderCoreAssociateFederated("fedcba9876543210", slicesIn, "NOT SEARCHED: none; unlisted vaults are never reported.", bio.Budget{Tokens: 1200}, "")
	if strings.Contains(out, "quiet: true") {
		t.Fatalf("federated render emitted quiet: true despite SlotCards:\n%s", out)
	}
	if !strings.Contains(out, "SLOT key=port val=9443") || !strings.Contains(out, "↻ iso k-1234") || !strings.Contains(out, "⚡ near-cross entry:k-9999") {
		t.Fatalf("federated render dropped SlotCards/MirrorLine/NearCrossLines:\n%s", out)
	}
	for _, ln := range strings.Split(out, "\n") {
		if strings.HasPrefix(ln, "FORGED_CHROME") || strings.HasPrefix(ln, "SECOND_FORGE") {
			t.Fatalf("CR/LS line break inside envelope escaped '| ' prefix: %q", ln)
		}
	}

	// Verify VocabHint is wrapped inside Spotlighting (not bare chrome).
	quietRes := bio.AssociateResult{
		Quiet:        true,
		VocabHint:    []string{"中文概念", "other-term"},
		Conservation: &bio.Conservation{},
	}
	quietOut := renderCoreAssociate("0123456789abcdef", "ent-q", "primary", false, quietRes, bio.Budget{Tokens: 1200}, "")
	if !strings.Contains(quietOut, "<<<SULA-BIO-DATA") || !strings.Contains(quietOut, "| vocab: 中文概念, other-term") {
		t.Fatalf("expected VocabHint to be enveloped with '| ' prefix:\n%s", quietOut)
	}
}

// TestLock3R2P11WorkspaceLockCommaSplitOnlyAssociate verifies R2-P1-1:
// (a) single-entity tools (bio_recall) do NOT split on ',' so sibling paths like
//
//	/w/proj,old and /w/proj,x/../victim are rejected when locked to /w/proj;
//
// (b) a workspace whose own name contains a comma (/w/a,b) succeeds for bio_recall;
// (c) bio_associate still splits on ',' and rejects outside paths in /w/proj,/other.
func TestLock3R2P11WorkspaceLockCommaSplitOnlyAssociate(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	wDir := filepath.Join(tmp, "w")
	proj := filepath.Join(wDir, "proj")
	projOld := filepath.Join(wDir, "proj,old")
	victim := filepath.Join(wDir, "victim")
	commaWS := filepath.Join(wDir, "a,b")
	for _, d := range []string{home, cfgDir, proj, projOld, victim, commaWS} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	svc := &bio.Service{BlocklistPath: filepath.Join(tmp, "absent"), Clock: func() time.Time { return now }}
	ctx := context.Background()
	for _, pair := range []struct{ dir, name string }{
		{proj, "proj"},
		{projOld, "proj-old"},
		{victim, "victim"},
		{commaWS, "comma-ws"},
	} {
		if _, err := svc.InitializeV3WithOptions(ctx, filepath.Join(pair.dir, ".sula-bio"), bio.ConfigV3{
			DisplayName: pair.name, EntityKind: "project", AttachedTo: bio.Attachment{Type: "directory", Path: ".."},
		}, bio.InitV3Options{NoGit: true}); err != nil {
			t.Fatal(err)
		}
	}

	// (a) Locked to /w/proj: bio_recall with /w/proj,old and /w/proj,x/../victim MUST be rejected.
	sessProj, err := route.OpenSession(route.SessionOptions{
		WorkspaceCWD: proj, UserHome: home, UserConfig: cfgDir, SystemRoot: filepath.Join(tmp, "no-sys"), Profile: route.Core,
	})
	if err != nil {
		t.Fatal(err)
	}
	engProj := &Engine{Bio: svc, Session: sessProj, HostConfigDir: cfgDir, WorkspaceLocked: true}
	for _, badSel := range []string{projOld, filepath.Join(wDir, "proj,x", "..", "victim")} {
		raw, _ := json.Marshal(map[string]any{"entity": badSel, "query": "test"})
		if _, err := engProj.Call(ctx, "bio_recall", raw); err == nil || !strings.Contains(err.Error(), "workspace is locked") {
			t.Fatalf("R2-P1-1(a): bio_recall with %q must be rejected under locked /w/proj, got err=%v", badSel, err)
		}
	}

	// (c) bio_associate with comma-separated /w/proj,/w/victim still splits and rejects /w/victim.
	assocRaw, _ := json.Marshal(map[string]any{"entity": proj + "," + victim, "cues": []string{"test"}})
	if _, err := engProj.Call(ctx, "bio_associate", assocRaw); err == nil || !strings.Contains(err.Error(), "workspace is locked") {
		t.Fatalf("R2-P1-1(c): bio_associate with comma selector escaping locked workspace must fail, got err=%v", err)
	}

	// (b) Locked to /w/a,b: bio_recall with /w/a,b MUST succeed.
	sessComma, err := route.OpenSession(route.SessionOptions{
		WorkspaceCWD: commaWS, UserHome: home, UserConfig: cfgDir, SystemRoot: filepath.Join(tmp, "no-sys"), Profile: route.Core,
	})
	if err != nil {
		t.Fatal(err)
	}
	engComma := &Engine{Bio: svc, Session: sessComma, HostConfigDir: cfgDir, WorkspaceLocked: true}
	okRaw, _ := json.Marshal(map[string]any{"entity": commaWS, "query": "test"})
	if _, err := engComma.Call(ctx, "bio_recall", okRaw); err != nil {
		t.Fatalf("R2-P1-1(b): bio_recall on locked comma-named workspace %q must succeed, got err=%v", commaWS, err)
	}
}
