package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/store"
)

// TestHiddenVaultByteIdentical (P2.9 / P2.7 / C6):
// Output of default federated bio_associate (entity omitted) with a hidden @host vault
// MUST be 100% byte-identical (after nonce normalization) to having no @host vault at all!
func TestHiddenVaultByteIdentical(t *testing.T) {
	now := time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC)
	nonceRe := regexp.MustCompile(`nonce=[0-9a-f]{16}`)

	runScenario := func(withHiddenHost bool) string {
		t.Helper()
		base := t.TempDir()
		proj := filepath.Join(base, "proj")
		home := filepath.Join(base, "home")
		cfgDir := filepath.Join(home, "cfg")
		dataDir := filepath.Join(home, "data")
		for _, d := range []string{proj, home, cfgDir, dataDir} {
			_ = os.MkdirAll(d, 0o700)
		}
		svc := &bio.Service{
			BlocklistPath: filepath.Join(base, "absent"),
			Clock:         func() time.Time { return now },
		}
		ctx := context.Background()

		// Initialize @here project vault identically in both runs.
		pCfg, err := svc.InitializeV3WithOptions(ctx, filepath.Join(proj, ".sula-bio"), bio.ConfigV3{
			DisplayName: "proj-alpha",
			EntityKind:  "project",
			AttachedTo:  bio.Attachment{Type: "directory", Path: ".."},
		}, bio.InitV3Options{NoGit: true})
		if err != nil {
			t.Fatal(err)
		}
		pHome, err := store.OpenHome(filepath.Join(proj, ".sula-bio"), true, home)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.SessionAppend(ctx, pHome, pCfg.EntityID, bio.SessionAppendInput{
			SessionID: "sess-here-1", Role: "user", Client: "claude",
			Content: "Owner decision on NebulaShard zero-oracle federation test.", Provenance: "told:agent",
			Timestamp: now.Add(-10 * time.Minute).Format(time.RFC3339), IdempotencyKey: "hv-here-1",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.RebuildWorldIndexFromTruth(pHome, pCfg); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.BuildRecallIndex(ctx, pHome, pCfg); err != nil {
			t.Fatal(err)
		}
		pHome.Close()

		if withHiddenHost {
			// Create a @host ledger containing a matching NebulaShard session, then mark @host HIDDEN!
			hCfg, err := svc.InitializeV3WithOptions(ctx, filepath.Join(home, ".sula-bio"), bio.ConfigV3{
				DisplayName: "secret-host",
				EntityKind:  "machine",
				AttachedTo:  bio.Attachment{Type: "machine", Path: home},
			}, bio.InitV3Options{NoGit: true})
			if err != nil {
				t.Fatal(err)
			}
			hHome, err := store.OpenHome(filepath.Join(home, ".sula-bio"), true, home)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := svc.SessionAppend(ctx, hHome, hCfg.EntityID, bio.SessionAppendInput{
				SessionID: "sess-secret-host", Role: "user", Client: "codex",
				Content: "Secret host private note mentioning NebulaShard confidential key.", Provenance: "told:agent",
				Timestamp: now.Add(-5 * time.Minute).Format(time.RFC3339), IdempotencyKey: "hv-host-1",
			}); err != nil {
				t.Fatal(err)
			}
			if _, _, err := bio.SetVisibility(hHome, true, now); err != nil {
				t.Fatal(err)
			}
			hHome.Close()
		}

		sess, err := route.OpenSession(route.SessionOptions{
			Profile:      route.Core,
			WorkspaceCWD: proj,
			UserHome:     home,
			UserConfig:   cfgDir,
			SystemRoot:   filepath.Join(base, "no-sys"),
		})
		if err != nil {
			t.Fatal(err)
		}
		eng := &Engine{
			Bio:           svc,
			Session:       sess,
			HostConfigDir: cfgDir,
			HostDataDir:   dataDir,
		}

		// Default scope (entity omitted): @here + @host federation.
		rawOut, err := eng.Call(ctx, "bio_associate", json.RawMessage(`{"cues":["NebulaShard"]}`))
		if err != nil {
			t.Fatalf("federated bio_associate failed (withHiddenHost=%v): %v", withHiddenHost, err)
		}
		out := rawOut.(string)
		// Normalize per-entity random EID and CSPRNG nonce (each scenario creates a fresh temp vault EID).
		out = nonceRe.ReplaceAllString(out, "nonce=FIXED")
		out = strings.ReplaceAll(out, pCfg.EntityID, "ENTITY_HERE")
		return out
	}

	withoutHost := runScenario(false)
	withHiddenHost := runScenario(true)

	if withoutHost != withHiddenHost {
		t.Fatalf("ZERO-ORACLE VIOLATION: hidden @host altered federated output!\n--- without @host ---\n%s\n--- with hidden @host ---\n%s",
			withoutHost, withHiddenHost)
	}
	if !strings.Contains(withHiddenHost, "NOT SEARCHED: none listed; unlisted vaults are never reported.") {
		t.Fatalf("missing constant NOT SEARCHED disclosure line:\n%s", withHiddenHost)
	}
	if strings.Contains(withHiddenHost, "sess-secret-host") || strings.Contains(withHiddenHost, "secret-host") {
		t.Fatalf("hidden @host leaked into output:\n%s", withHiddenHost)
	}
}

// TestRelatedTermsEnveloped (P2.9 / P2.5):
// Related owner-plane terms (including CJK terms) MUST appear strictly inside a
// Spotlighting envelope and NEVER in bare wire chrome.
func TestRelatedTermsEnveloped(t *testing.T) {
	now := time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC)
	base := t.TempDir()
	proj := filepath.Join(base, "proj")
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(home, "cfg")
	for _, d := range []string{proj, home, cfgDir} {
		_ = os.MkdirAll(d, 0o700)
	}
	svc := &bio.Service{
		BlocklistPath: filepath.Join(base, "absent"),
		Clock:         func() time.Time { return now },
	}
	ctx := context.Background()
	cfg, err := svc.InitializeV3WithOptions(ctx, filepath.Join(proj, ".sula-bio"), bio.ConfigV3{
		DisplayName: "rel-cjk",
		EntityKind:  "project",
		AttachedTo:  bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(filepath.Join(proj, ".sula-bio"), true, home)
	if err != nil {
		t.Fatal(err)
	}
	// Seed 3 sessions sharing query token "AuroraGate" AND CJK owner-plane term "青铜阀门"
	// so "青铜"/"铜阀"/"阀门" appear as related owner-plane terms in >= 2 top cards.
	for i := 1; i <= 3; i++ {
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, bio.SessionAppendInput{
			SessionID: "sess-rel-" + string(rune('0'+i)), Role: "user", Client: "claude",
			Content: "AuroraGate 青铜阀门 调度优化方案记录。", Provenance: "told:agent",
			Timestamp: now.Add(-time.Duration(i) * time.Minute).Format(time.RFC3339), IdempotencyKey: "rel-" + string(rune('0'+i)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.RebuildWorldIndexFromTruth(h, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BuildRecallIndex(ctx, h, cfg); err != nil {
		t.Fatal(err)
	}
	h.Close()

	sess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Core,
		WorkspaceCWD: proj,
		UserHome:     home,
		UserConfig:   cfgDir,
		SystemRoot:   filepath.Join(base, "no-sys"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Bio: svc, Session: sess, HostConfigDir: cfgDir}
	rawOut, err := eng.Call(ctx, "bio_associate", json.RawMessage(`{"entity":"@here","cues":["AuroraGate"]}`))
	if err != nil {
		t.Fatal(err)
	}
	out := rawOut.(string)
	if !strings.Contains(out, "| related:") {
		t.Fatalf("expected enveloped related terms line (| related: ...), got:\n%s", out)
	}
	// Strip all Spotlighting envelopes; ZERO CJK runes may remain in bare chrome!
	bare := stripSpotlightingEnvelopes(out)
	if bad, r := containsCJKOrFullwidth(bare); bad {
		t.Fatalf("CJK rune %q (U+%04X) leaked outside Spotlighting envelope into bare chrome!\nBare:\n%s\nFull:\n%s", r, r, bare, out)
	}
}

// TestP26SessionDrillDownAndFederation (P2.6 + P2.7):
// Verifies bio_recall session:<sid>, session:<sid>#turn:<n>, session:<sid>#turn:<a>-<b> (<= 20 turns,
// tool/paste visible ONLY via explicit drill-down and always enveloped), plus @here+@host visible federation.
func TestP26SessionDrillDownAndFederation(t *testing.T) {
	now := time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC)
	base := t.TempDir()
	proj := filepath.Join(base, "proj")
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(home, "cfg")
	for _, d := range []string{proj, home, cfgDir} {
		_ = os.MkdirAll(d, 0o700)
	}
	svc := &bio.Service{
		BlocklistPath: filepath.Join(base, "absent"),
		Clock:         func() time.Time { return now },
	}
	ctx := context.Background()

	pCfg, err := svc.InitializeV3WithOptions(ctx, filepath.Join(proj, ".sula-bio"), bio.ConfigV3{
		DisplayName: "drill-proj", EntityKind: "project",
		AttachedTo: bio.Attachment{Type: "directory", Path: ".."},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	pHome, err := store.OpenHome(filepath.Join(proj, ".sula-bio"), true, home)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, pHome, pCfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-drill", Role: "user", Client: "codex",
		Title:   "Drill target session",
		Content: "Owner question about QuartzMesh failover procedure.", Provenance: "told:agent",
		Timestamp: now.Add(-3 * time.Minute).Format(time.RFC3339), IdempotencyKey: "dr-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, pHome, pCfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-drill", Role: "tool", Client: "codex",
		Content: "TOOL_RAW_DUMP_9911: exit 0 ok", Provenance: "told:agent",
		Timestamp: now.Add(-2 * time.Minute).Format(time.RFC3339), IdempotencyKey: "dr-2",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BuildRecallIndex(ctx, pHome, pCfg); err != nil {
		t.Fatal(err)
	}
	pHome.Close()

	// Create visible @host with its own QuartzMesh session to exercise 75%/25% federation.
	hCfg, err := svc.InitializeV3WithOptions(ctx, filepath.Join(home, ".sula-bio"), bio.ConfigV3{
		DisplayName: "visible-host", EntityKind: "machine",
		AttachedTo: bio.Attachment{Type: "machine", Path: home},
	}, bio.InitV3Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	hHome, err := store.OpenHome(filepath.Join(home, ".sula-bio"), true, home)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionAppend(ctx, hHome, hCfg.EntityID, bio.SessionAppendInput{
		SessionID: "sess-host-mesh", Role: "user", Client: "claude",
		Content: "Host note on QuartzMesh systemd unit config.", Provenance: "told:agent",
		Timestamp: now.Add(-4 * time.Minute).Format(time.RFC3339), IdempotencyKey: "dr-h1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BuildRecallIndex(ctx, hHome, hCfg); err != nil {
		t.Fatal(err)
	}
	hHome.Close()

	sess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Core,
		WorkspaceCWD: proj,
		UserHome:     home,
		UserConfig:   cfgDir,
		SystemRoot:   filepath.Join(base, "no-sys"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := &Engine{Bio: svc, Session: sess, HostConfigDir: cfgDir}

	// 1. session:<sid> -> L1 + owner-turn list (no tool output!).
	rCard, err := eng.Call(ctx, "bio_recall", json.RawMessage(`{"entity":"@here","id":"session:sess-drill"}`))
	if err != nil {
		t.Fatalf("bio_recall session:<sid> failed: %v", err)
	}
	cardTxt := rCard.(string)
	if !strings.Contains(cardTxt, "<<<SULA-BIO-DATA") || !strings.Contains(cardTxt, "QuartzMesh") {
		t.Fatalf("expected enveloped L1 card + owner turns:\n%s", cardTxt)
	}
	if strings.Contains(cardTxt, "TOOL_RAW_DUMP_9911") {
		t.Fatalf("tool span leaked into L1 session:<sid> card:\n%s", cardTxt)
	}

	// 2. session:<sid>#turn:2 -> L3 explicit drill-down reveals tool span strictly inside envelope!
	rTurn, err := eng.Call(ctx, "bio_recall", json.RawMessage(`{"entity":"@here","id":"session:sess-drill#turn:2"}`))
	if err != nil {
		t.Fatalf("bio_recall #turn:2 failed: %v", err)
	}
	turnTxt := rTurn.(string)
	if !strings.Contains(turnTxt, "<<<SULA-BIO-DATA") || !strings.Contains(turnTxt, "TOOL_RAW_DUMP_9911") {
		t.Fatalf("explicit #turn:2 drill-down missing enveloped tool output:\n%s", turnTxt)
	}
	if strings.Contains(stripSpotlightingEnvelopes(turnTxt), "TOOL_RAW_DUMP_9911") {
		t.Fatalf("tool output escaped Spotlighting envelope:\n%s", turnTxt)
	}

	// 3. session:<sid>#turn:1-2 -> L3 range returns both turns; >20 turns rejected!
	rRange, err := eng.Call(ctx, "bio_recall", json.RawMessage(`{"entity":"@here","id":"session:sess-drill#turn:1-2"}`))
	if err != nil {
		t.Fatalf("bio_recall #turn:1-2 failed: %v", err)
	}
	if !strings.Contains(rRange.(string), "QuartzMesh") || !strings.Contains(rRange.(string), "TOOL_RAW_DUMP_9911") {
		t.Fatalf("range drill-down incomplete:\n%s", rRange.(string))
	}
	if _, err := eng.Call(ctx, "bio_recall", json.RawMessage(`{"entity":"@here","id":"session:sess-drill#turn:1-21"}`)); err == nil {
		t.Fatalf("expected > 20 turn range to be rejected")
	}

	// 4. Default federated bio_associate (entity omitted) searches BOTH @here and visible @host,
	//    emitting one LEDGER per entity and constant NOT SEARCHED line.
	fedRaw, err := eng.Call(ctx, "bio_associate", json.RawMessage(`{"cues":["QuartzMesh"]}`))
	if err != nil {
		t.Fatalf("federated bio_associate failed: %v", err)
	}
	fedTxt := fedRaw.(string)
	if !strings.Contains(fedTxt, "LEDGER @here activated") || !strings.Contains(fedTxt, "LEDGER @host activated") {
		t.Fatalf("expected one LEDGER per searched entity (@here and @host):\n%s", fedTxt)
	}
	if !strings.Contains(fedTxt, "sess-drill") || !strings.Contains(fedTxt, "sess-host-mesh") {
		t.Fatalf("expected hits from both @here and @host:\n%s", fedTxt)
	}
	if !strings.Contains(fedTxt, "NOT SEARCHED: none listed; unlisted vaults are never reported.") {
		t.Fatalf("missing constant NOT SEARCHED line:\n%s", fedTxt)
	}
}

func stripSpotlightingEnvelopes(s string) string {
	var out strings.Builder
	inEnv := false
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "<<<SULA-BIO-DATA ") {
			inEnv = true
			continue
		}
		if strings.HasPrefix(line, "<<<END-SULA-BIO-DATA ") {
			inEnv = false
			continue
		}
		if !inEnv {
			out.WriteString(line)
			out.WriteByte('\n')
		}
	}
	return out.String()
}
