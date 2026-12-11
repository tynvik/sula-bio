package bio

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSplatMultiHopImplicitPull(t *testing.T) {
	svc, h, cfg := setupWorldTestLedger(t)
	ctx := context.Background()

	// Chain:
	//   Entry A: 相机 SD 卡采用 `msdos`/FAT32
	//   Entry B: FAT32 因无原子目录同步归为 `TierB` 并报 `E_FS_UNSAFE`
	//   Law L:   `TierB` 严禁直写，须用 `local_proxy` (contains NO "SD", "卡", "相机", or "msdos")
	entryA, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "fact",
		Topic:          "hardware",
		Title:          "相机 SD 卡文件系统",
		Body:           "相机 SD 卡采用 `msdos`/FAT32 格式挂载。",
		SourceType:     "told:human",
		IdempotencyKey: "splat-chain-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	entryB, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "boundary",
		Topic:          "storage",
		Title:          "FAT32 归类为 TierB",
		Body:           "FAT32 因无原子目录同步归为 `TierB` 并报 `E_FS_UNSAFE`。",
		SourceType:     "told:human",
		IdempotencyKey: "splat-chain-b",
	})
	if err != nil {
		t.Fatal(err)
	}
	lawL, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action:     "add",
		ExpectHead: EmptyLawsHead,
		OpID:       "splat-law-tierb",
		Scope:      "core",
		Text:       "`TierB` 严禁直写，须用 `local_proxy`。",
		Why:        "protect non-POSIX removable media",
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:  []string{"相机 SD 卡"},
		Limit: 10,
	}, true)
	if err != nil {
		t.Fatalf("Associate failed: %v", err)
	}
	if res.Quiet {
		t.Fatalf("expected multi-hop hit, got quiet")
	}
	if res.IndexVersion != WorldIndexVersion {
		t.Fatalf("expected index version %s, got %s", WorldIndexVersion, res.IndexVersion)
	}

	var gotA, gotB, gotL *AssociationCandidate
	for i := range res.Items {
		it := &res.Items[i]
		switch {
		case it.Kind == "entry" && it.ID == entryA.ID:
			gotA = it
		case it.Kind == "entry" && it.ID == entryB.ID:
			gotB = it
		case it.Kind == "law" && it.ID == lawL.ID:
			gotL = it
		}
	}
	if gotA == nil || gotA.Hop != 1 {
		t.Fatalf("expected Entry A at hop=1, got %+v\nfull text:\n%s", gotA, res.Text)
	}
	if gotB == nil || gotB.Hop != 2 {
		t.Fatalf("expected Entry B at hop=2, got %+v\nfull text:\n%s", gotB, res.Text)
	}
	if gotL == nil || gotL.Hop < 2 {
		t.Fatalf("expected Law L pulled implicitly at hop>=2, got %+v\nfull text:\n%s", gotL, res.Text)
	}
	if len(gotL.ViaPaths) == 0 || !strings.Contains(gotL.ViaPaths[0], "FAT32") || !strings.Contains(gotL.ViaPaths[0], "TierB") {
		t.Fatalf("expected transparent via_paths tracing FAT32 -> TierB -> law, got %v", gotL.ViaPaths)
	}
	if !strings.Contains(res.Text, "hop=3") || !strings.Contains(res.Text, "channels=") || !strings.Contains(res.Text, "via: ") {
		t.Fatalf("human-mode output missing hop/channels/via:\n%s", res.Text)
	}
	t.Logf("3-hop implicit pull output:\n%s", res.Text)
}

func TestSplatWavefrontSuperposition(t *testing.T) {
	svc, h, cfg := setupWorldTestLedger(t)
	ctx := context.Background()

	// Target T is connected via TWO independent paths:
	//   Cue 1 ("AlphaSignal") -> P1 -> BridgeOne -> TargetT
	//   Cue 2 ("BetaSignal")  -> P2 -> BridgeTwo -> TargetT
	// Decoy D is connected via only ONE single path:
	//   Cue 1 ("AlphaSignal") -> P1 -> DecoyBridge -> DecoyD
	_, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "networking",
		Title:          "Path one ingress",
		Body:           "AlphaSignal triggers `BridgeOne` and also references `DecoyBridge`.",
		SourceType:     "told:human",
		IdempotencyKey: "splat-sup-path1",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "storage",
		Title:          "Path two ingress",
		Body:           "BetaSignal triggers `BridgeTwo`.",
		SourceType:     "told:human",
		IdempotencyKey: "splat-sup-path2",
	})
	if err != nil {
		t.Fatal(err)
	}
	targetT, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "fact",
		Topic:          "runtime",
		Title:          "Convergent target node",
		Body:           "Requires both `BridgeOne` and `BridgeTwo` invariants.",
		SourceType:     "told:human",
		IdempotencyKey: "splat-sup-target",
	})
	if err != nil {
		t.Fatal(err)
	}
	decoyD, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "fact",
		Topic:          "misc",
		Title:          "Single-path decoy node",
		Body:           "Only references `DecoyBridge`.",
		SourceType:     "told:human",
		IdempotencyKey: "splat-sup-decoy",
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:        []string{"AlphaSignal", "BetaSignal"},
		Limit:       10,
		BudgetBytes: 4096,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	var gotT, gotD *AssociationCandidate
	for i := range res.Items {
		it := &res.Items[i]
		if it.ID == targetT.ID {
			gotT = it
		}
		if it.ID == decoyD.ID {
			gotD = it
		}
	}
	if gotT == nil {
		t.Fatalf("convergent target missing from results:\n%s", res.Text)
	}
	if gotT.Channels != 2 {
		t.Fatalf("expected target channels == 2, got %d (%+v)", gotT.Channels, gotT)
	}
	if gotD == nil || gotD.Channels != 1 {
		t.Fatalf("expected single-channel decoy in results for direct comparison, got %+v\nfull:\n%s", gotD, res.Text)
	}
	if gotT.Score <= gotD.Score*2.0 {
		t.Fatalf("expected convergent multi-channel target (%.2f) to significantly outrank single-channel decoy (%.2f)", gotT.Score, gotD.Score)
	}
	if len(gotT.ViaPaths) < 2 {
		t.Fatalf("expected >= 2 independent via_paths for convergent node, got %v", gotT.ViaPaths)
	}
	t.Logf("superposition target score=%.2f channels=%d vs decoy score=%.2f channels=%d", gotT.Score, gotT.Channels, gotD.Score, gotD.Channels)
}

func TestSplatHubAntiBlackHole(t *testing.T) {
	svc, h, cfg := setupWorldTestLedger(t)
	ctx := context.Background()

	// Create 50 unrelated records all attached to a giant topic hub + README.md.
	for i := 0; i < 50; i++ {
		_, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
			Kind:           "fact",
			Topic:          "general-hub",
			Title:          fmt.Sprintf("Unrelated hub record #%02d", i),
			Body:           fmt.Sprintf("Routine note #%02d documented in README.md with token NoiseToken%02d.", i, i),
			SourceType:     "told:agent",
			IdempotencyKey: fmt.Sprintf("hub-noise-%02d", i),
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	// Create a focused pair also sharing topic:general-hub and README.md,
	// linked to each other by rare symbol CalibMatrix.
	focused, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "general-hub",
		Title:          "Photonic calibrator setup",
		Body:           "Uses `CalibMatrix` and notes summary in README.md.",
		SourceType:     "told:human",
		IdempotencyKey: "hub-focused-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	linked, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "boundary",
		Topic:          "general-hub",
		Title:          "CalibMatrix lock requirement",
		Body:           "`CalibMatrix` must never be mutated while sensor capture is active.",
		SourceType:     "told:human",
		IdempotencyKey: "hub-focused-2",
	})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	res, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:  []string{"Photonic calibrator"},
		Limit: 20,
	}, true)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if res.Quiet {
		t.Fatalf("expected focused hit, got quiet")
	}
	if res.TotalMatched > 3 {
		t.Fatalf("hub black-hole leak! expected <=3 matches, got %d:\n%s", res.TotalMatched, res.Text)
	}
	foundFocused, foundLinked := false, false
	for _, it := range res.Items {
		if it.ID == focused.ID {
			foundFocused = true
		}
		if it.ID == linked.ID {
			foundLinked = true
		}
		if strings.HasPrefix(it.Title, "Unrelated hub record") {
			t.Fatalf("unrelated 50-node hub record leaked into results: %+v", it)
		}
	}
	if !foundFocused || !foundLinked {
		t.Fatalf("expected both focused (%v) and CalibMatrix-linked (%v) items:\n%s", foundFocused, foundLinked, res.Text)
	}

	// Directly querying the 50-entry generic topic hub must NOT dump 50 unrelated records.
	hubRes, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:  []string{"topic:general-hub"},
		Limit: 20,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !hubRes.Quiet || len(hubRes.Items) != 0 {
		t.Fatalf("direct 50-entry topic hub should be suppressed (quiet), got quiet=%v count=%d", hubRes.Quiet, len(hubRes.Items))
	}

	// Verify monotonic hub penalty math.
	if HubPenalty(50) >= HubPenalty(2)/10.0 {
		t.Fatalf("expected HubPenalty(50) < HubPenalty(2)/10, got p(50)=%f p(2)=%f", HubPenalty(50), HubPenalty(2))
	}
	startWarm := time.Now()
	_, err = svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:  []string{"Photonic calibrator"},
		Limit: 20,
	}, true)
	warmElapsed := time.Since(startWarm)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("60+ node hub anti-black-hole query: cold=%v warm=%v (matched=%d)", elapsed, warmElapsed, res.TotalMatched)
}

func TestSplatObservationNoRelayAndQuietGate(t *testing.T) {
	svc, h, cfg := setupWorldTestLedger(t)
	ctx := context.Background()

	entryX, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "fact",
		Topic:          "operations",
		Title:          "Module X",
		Body:           "Touches `ObsBridgeAlpha`.",
		SourceType:     "told:human",
		IdempotencyKey: "splat-obs-entry-x",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Daily observation snapshot mentions both anchors; MUST NOT relay energy between X and Y.
	_, _, err = svc.RecordObservation(ctx, h, cfg.EntityID, "tree@1", "", RecordInput{
		Kind:  "observation",
		Topic: "observations",
		Title: "Daily scan snapshot",
		Body:  "Saw `ObsBridgeAlpha` and `ObsBridgeBeta` in workspace scan.",
	}, false, func() (string, error) { return "", nil })
	if err != nil {
		t.Fatal(err)
	}
	entryY, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "fact",
		Topic:          "operations",
		Title:          "Module Y",
		Body:           "Only touches `ObsBridgeBeta`.",
		SourceType:     "told:human",
		IdempotencyKey: "splat-obs-entry-y",
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := svc.Associate(ctx, h, cfg, AssociateOptions{
		Cues:  []string{"ObsBridgeAlpha"},
		Limit: 10,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.Quiet {
		t.Fatalf("expected hit for ObsBridgeAlpha")
	}
	foundX := false
	for _, it := range res.Items {
		if it.ID == entryX.ID {
			foundX = true
		}
		if it.ID == entryY.ID {
			t.Fatalf("observation acted as relay springboard and leaked unrelated Module Y: %+v", it)
		}
	}
	if !foundX {
		t.Fatalf("expected Module X in results: %+v", res.Items)
	}

	// Unrelated queries strictly return quiet: true.
	for _, q := range [][]string{{"完全无关随机词999"}, {"E_NONEXISTENT_ERR"}, {"the", "and"}} {
		qRes, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: q}, true)
		if err != nil {
			t.Fatal(err)
		}
		if !qRes.Quiet || len(qRes.Items) != 0 {
			t.Fatalf("quiet gate breached for %v: %+v", q, qRes)
		}
	}
}

func TestSplatAutoUpgradeV1ToV2AndReadonlyZeroWrite(t *testing.T) {
	svc, h, cfg := setupWorldTestLedger(t)
	ctx := context.Background()

	_, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind:           "decision",
		Topic:          "architecture",
		Title:          "V2 index upgrade check",
		Body:           "Check `UpgradeProbeSym` in internal/bio/splat.go.",
		SourceType:     "told:human",
		IdempotencyKey: "idx-v1-v2-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Plant a legacy v1 world_index.json on disk.
	if err := os.MkdirAll(h.CachePath(), 0o700); err != nil {
		t.Fatal(err)
	}
	idxPath := filepath.Join(h.CachePath(), worldIndexFileName)
	legacyV1 := fmt.Sprintf(`{"index_version":"sula-bio/world-index@1","entity_id":%q,"anchors":{}}`, cfg.EntityID)
	if err := os.WriteFile(idxPath, []byte(legacyV1), 0o600); err != nil {
		t.Fatal(err)
	}

	// Calling Associate with allowWriteCache=true silently upgrades to world-index@3.
	res, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: []string{"UpgradeProbeSym"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.Quiet || res.IndexVersion != WorldIndexVersion {
		t.Fatalf("expected upgraded %s hit, got quiet=%v ver=%s", WorldIndexVersion, res.Quiet, res.IndexVersion)
	}
	raw, err := os.ReadFile(idxPath)
	if err != nil {
		t.Fatal(err)
	}
	var diskIdx WorldIndex
	if err := json.Unmarshal(raw, &diskIdx); err != nil || diskIdx.IndexVersion != WorldIndexVersion {
		t.Fatalf("expected persisted %s, got %s", WorldIndexVersion, string(raw))
	}
	if len(diskIdx.Nodes) == 0 || len(diskIdx.Anchors) == 0 || len(diskIdx.AnchorNodes) == 0 || len(diskIdx.NodeAnchors) == 0 {
		t.Fatalf("world-index@3 missing interned graph arrays: %+v", diskIdx)
	}

	// Remove local/ completely and verify readonly Associate (allowWriteCache=false) writes ZERO bytes.
	if err := os.RemoveAll(h.CachePath()); err != nil {
		t.Fatal(err)
	}
	roRes, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: []string{"UpgradeProbeSym"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if roRes.Quiet || len(roRes.Items) != len(res.Items) {
		t.Fatalf("readonly associate mismatch: %+v", roRes)
	}
	if _, err := os.Stat(h.CachePath()); !os.IsNotExist(err) {
		t.Fatalf("readonly associate created local cache directory")
	}
}
