package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestEnvelopeClosedAtEveryBudget enforces Release Gate 4: for every token budget
// from 200 to 1200, every Spotlighting envelope closes cleanly, no session-derived
// text or handle appears outside an envelope, every enveloped line is prefixed with "| ",
// and the LEDGER chrome line is never omitted.
func TestEnvelopeClosedAtEveryBudget(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	e.svc.Clock = func() time.Time { return now }

	h, err := store.OpenHome(e.project+"/.sula-bio", true, e.project)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{
		Kind: "decision", Topic: "ops", Title: "AuroraKernel uses ring buffer",
		Body: "AuroraKernel enforces constant memory.", SourceType: "told:human", IdempotencyKey: "env-e-1",
	}); err != nil {
		t.Fatal(err)
	}
	const canary = "SESSION_CANARY_MUST_STAY_ENVELOPED"
	for i := 0; i < 6; i++ {
		if _, err := e.svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
			SessionID: fmt.Sprintf("sess-env-%02d", i),
			Role:      "user",
			Content:   fmt.Sprintf("Owner discussing AuroraKernel #%d with %s %s", i, canary, strings.Repeat("extra detail words ", 15)),
			Provenance: "told:agent",
			IdempotencyKey: fmt.Sprintf("env-s-%02d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	h.Close()

	// Fetch a rich AssociateResult once and exhaustively verify renderCoreAssociate across
	// EVERY integer budget from 200 to 1200 (1,001 budgets!).
	hRead, err := store.OpenHome(e.project+"/.sula-bio", false, e.project)
	if err != nil {
		t.Fatal(err)
	}
	defer hRead.Close()
	ar, err := e.svc.Associate(ctx, hRead, cfg, bio.AssociateOptions{
		Cues:            []string{"AuroraKernel"},
		ExcludeLowTrust: true,
		BudgetTokens:    1200,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(ar.Items) < 2 {
		t.Fatalf("expected curated + session items, got %d", len(ar.Items))
	}

	openRe := regexp.MustCompile(`^<<<SULA-BIO-DATA nonce=([0-9a-f]{16}) provenance=([^ >]+) entity=([^ >]+)>>>$`)
	closeRe := regexp.MustCompile(`^<<<END-SULA-BIO-DATA nonce=([0-9a-f]{16})>>>$`)

	verifyOutput := func(label, out string) {
		t.Helper()
		if !strings.Contains(out, "LEDGER activated ") {
			t.Fatalf("%s: LEDGER chrome line omitted:\n%s", label, out)
		}
		inEnv := false
		openNonce := ""
		for _, ln := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
			if m := openRe.FindStringSubmatch(ln); m != nil {
				if inEnv {
					t.Fatalf("%s: nested/unclosed envelope before %q:\n%s", label, ln, out)
				}
				inEnv = true
				openNonce = m[1]
				continue
			}
			if m := closeRe.FindStringSubmatch(ln); m != nil {
				if !inEnv || m[1] != openNonce {
					t.Fatalf("%s: mismatched close delimiter %q (inEnv=%v openNonce=%q):\n%s", label, ln, inEnv, openNonce, out)
				}
				inEnv = false
				openNonce = ""
				continue
			}
			if inEnv {
				if !strings.HasPrefix(ln, "| ") {
					t.Fatalf("%s: enveloped data line missing '| ' prefix: %q", label, ln)
				}
			} else {
				if strings.Contains(ln, canary) || strings.Contains(ln, "sess-env-") {
					t.Fatalf("%s: session-derived text/handle leaked outside envelope: %q\nfull:\n%s", label, ln, out)
				}
			}
		}
		if inEnv {
			t.Fatalf("%s: unclosed Spotlighting envelope at EOF:\n%s", label, out)
		}
	}

	for tok := 200; tok <= 1200; tok++ {
		nonce, err := GenerateSpotlightingNonce()
		if err != nil {
			t.Fatal(err)
		}
		rendered := renderCoreAssociate(nonce, cfg.EntityID, "primary", false, ar, bio.Budget{Tokens: tok}, "")
		verifyOutput(fmt.Sprintf("renderCoreAssociate(tok=%d)", tok), rendered)
	}

	// Also verify end-to-end Core MCP bio_associate across sampled budgets 200..1200.
	eng := e.engine(t, route.Core)
	for _, tok := range []int{200, 300, 450, 600, 900, 1200} {
		rawArgs, _ := json.Marshal(map[string]any{
			"entity":        "@here",
			"cues":          []string{"AuroraKernel"},
			"budget_tokens": tok,
		})
		resAny, err := eng.Call(ctx, "bio_associate", rawArgs)
		if err != nil {
			t.Fatalf("MCP bio_associate(budget_tokens=%d): %v", tok, err)
		}
		verifyOutput(fmt.Sprintf("MCP(tok=%d)", tok), resAny.(string))
	}
}
