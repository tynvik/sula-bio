package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
)

func (c *cli) cmdAmend(args []string) (any, error) {
	fs := c.flags("amend")
	target := fs.String("target", "", "target entry/law/tension ID")
	key := fs.String("key", "", "canonical subject_key binding or rename")
	var aliases repeatFlag
	var shapes repeatFlag
	fs.Var(&aliases, "alias", "equivalent key alias (repeatable)")
	fs.Var(&shapes, "shape", "Shape@1 primitive slug (repeatable, prefix '!' for Avoid)")
	fold := fs.String("fold", "", "explicit fold verdict: yes:<id> | no:<id>")
	verdict := fs.String("verdict", "", "tension verdict: real | stale-law | false")
	idemKey := fs.String("idempotency-key", "", "client idempotency key")
	role := fs.String("role", "", "actor role (owner|coordinator|executor|reviewer|...)")
	model := fs.String("model", "", "model identifier")
	harness := fs.String("harness", "", "client harness")
	source := fs.String("source", "", "human|agent")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	spec := bio.AmendSpec{
		Target:  strings.TrimSpace(*target),
		Key:     strings.TrimSpace(*key),
		Alias:   []string(aliases),
		Shape:   []string(shapes),
		Fold:    strings.TrimSpace(*fold),
		Verdict: strings.TrimSpace(*verdict),
	}
	if err := bio.ValidateAmendSpec(spec); err != nil {
		return nil, err
	}
	h, _, err := c.bindWrite()
	if err != nil {
		return nil, err
	}
	defer h.Close()
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return nil, err
	}
	meta := bio.RecordInput{
		IdempotencyKey: strings.TrimSpace(*idemKey),
		ActorRole:      strings.TrimSpace(*role),
		Model:          strings.TrimSpace(*model),
		Harness:        strings.TrimSpace(*harness),
		Channel:        c.cliChannel(),
	}
	switch *source {
	case "human":
		meta.SourceType = "told:human"
	case "agent":
		meta.SourceType = "told:agent"
	}
	ctx, cancel := c.timeoutCtx()
	defer cancel()
	rec, err := c.svc.RecordAmend(ctx, h, cfg.EntityID, spec, meta)
	if err != nil {
		return nil, err
	}
	text := fmt.Sprintf("amended %s -> %s\n", spec.EffectiveTarget(), rec.ID)
	if rec.Echo != "" {
		text = rec.Echo + "\n"
	}
	return humanText{text, rec}, nil
}

func (c *cli) cmdDistill(args []string) (any, error) {
	fs := c.flags("distill")
	ore := fs.String("ore", "top", "top | traps | hygiene | <ore-id> | <label>")
	cursor := fs.String("cursor", "", "deterministic pagination cursor (ore1:...)")
	packetOnly := fs.Bool("packet", false, "emit raw <=600-token distillation packet for piping")
	dismissID := fs.String("dismiss", "", "dismiss ore candidate ID (T-..., D-..., V-..., od-..., ore-...) in local/ore.json")
	routeVal := fs.String("route", "ephemeral", "epistemic triage route for --dismiss: guard | carrier | ephemeral")
	undismissID := fs.String("undismiss", "", "restore a dismissed ore candidate ID in local/ore.json")
	ackHygiene := fs.Bool("ack-hygiene", false, "acknowledge current ledger/carrier HygieneWatermark in local/ore.json")
	var carriers repeatFlag
	fs.Var(&carriers, "carrier", "entity-root-relative file to check for stale ledger citations (repeatable; with --ore hygiene or --ack-hygiene)")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}

	dID := strings.TrimSpace(*dismissID)
	uID := strings.TrimSpace(*undismissID)
	mutations := 0
	if dID != "" {
		mutations++
	}
	if uID != "" {
		mutations++
	}
	if *ackHygiene {
		mutations++
	}
	if mutations > 1 {
		return nil, usage("--dismiss, --undismiss, and --ack-hygiene are mutually exclusive")
	}
	if _, err := bio.ValidateOreDismissRoute(*routeVal); err != nil {
		return nil, err
	}
	if len(carriers) > 0 && (dID != "" || uID != "") {
		return nil, usage("--carrier cannot be combined with --dismiss or --undismiss")
	}

	if dID != "" {
		if err := bio.ValidateOreCandidateID(dID); err != nil {
			return nil, err
		}
		h, bound, err := c.bindWrite()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		if bound.RoleKind == "peer" || bound.PeerScope != nil || bound.CrossEntity {
			return nil, &bio.Error{Code: bio.ErrPeerScopeDenied, Message: "local ore dismissal is restricted to the local entity"}
		}
		cfg, err := bio.OpenConfig(h)
		if err != nil {
			return nil, err
		}
		res, err := c.svc.DismissOreCandidate(h, cfg, dID, *routeVal)
		if err != nil {
			return nil, err
		}
		msg := fmt.Sprintf("dismissed %s (route=%s)\n", res.ID, res.Route)
		if !res.Changed {
			msg = fmt.Sprintf("already dismissed %s (route=%s)\n", res.ID, res.Route)
		}
		return humanText{msg, res}, nil
	}

	if uID != "" {
		if err := bio.ValidateOreCandidateID(uID); err != nil {
			return nil, err
		}
		h, bound, err := c.bindWrite()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		if bound.RoleKind == "peer" || bound.PeerScope != nil || bound.CrossEntity {
			return nil, &bio.Error{Code: bio.ErrPeerScopeDenied, Message: "local ore undismissal is restricted to the local entity"}
		}
		cfg, err := bio.OpenConfig(h)
		if err != nil {
			return nil, err
		}
		res, err := c.svc.UndismissOreCandidate(h, cfg, uID)
		if err != nil {
			return nil, err
		}
		msg := fmt.Sprintf("undismissed %s\n", res.ID)
		if !res.Changed {
			msg = fmt.Sprintf("not dismissed: %s\n", res.ID)
		}
		return humanText{msg, res}, nil
	}

	if *ackHygiene {
		h, bound, err := c.bindWrite()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		if bound.RoleKind == "peer" || bound.PeerScope != nil || bound.CrossEntity {
			return nil, &bio.Error{Code: bio.ErrPeerScopeDenied, Message: "hygiene watermark acknowledgement is restricted to the local entity"}
		}
		cfg, err := bio.OpenConfig(h)
		if err != nil {
			return nil, err
		}
		res, err := c.svc.AckHygieneWatermark(h, cfg, []string(carriers))
		if err != nil {
			return nil, err
		}
		msg := fmt.Sprintf("hygiene watermark updated (actionable=%d, carriers=%d, rev=%d)\n",
			res.Actionable, len(res.CarrierHashes), res.LedgerRev)
		return humanText{msg, res}, nil
	}

	if len(carriers) > 0 && !strings.EqualFold(strings.TrimSpace(*ore), "hygiene") {
		return nil, usage("--carrier requires --ore hygiene or --ack-hygiene")
	}

	h, bound, _, err := c.bindRead()
	if err != nil {
		return nil, err
	}
	defer h.Close()
	if bound.PeerScope != nil && (!bound.PeerScope.SessionsAllowed() || bound.PeerScope.IsRestricted()) {
		return nil, &bio.Error{Code: bio.ErrPeerScopeDenied, Message: "peer scope forbids ore session distillation"}
	}
	if len(carriers) > 0 && (bound.RoleKind == "peer" || bound.CrossEntity || bound.PeerScope != nil) {
		return nil, &bio.Error{Code: bio.ErrPeerScopeDenied, Message: "cross-entity --carrier citation checks are forbidden"}
	}
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		return nil, err
	}
	allowCache := bound.Writable && bound.RoleKind != "peer" && !bound.CrossEntity && os.Getenv("SULA_BIO_READONLY_CACHE") != "1"
	pkt, err := c.svc.BuildDistillPacketWithOptions(h, cfg, bio.DistillOptions{
		Ore:             *ore,
		Cursor:          strings.TrimSpace(*cursor),
		Carriers:        []string(carriers),
		AllowWriteCache: allowCache,
	})
	if err != nil {
		return nil, err
	}
	if *packetOnly {
		return humanText{pkt.Text, pkt}, nil
	}
	return humanText{pkt.Text, pkt}, nil
}

func (c *cli) cmdBench(args []string) (any, error) {
	fs := c.flags("bench")
	emit := fs.Bool("emit", false, "emit Sula-Bench-HD JSONL tasks")
	score := fs.Bool("score", false, "run Sula-Bench-HD dual-track evaluator (or score --in JSONL answers)")
	slots := fs.Int("slots", 100, "number of CT slots (default 100; 500 for full stress)")
	inPath := fs.String("in", "", "optional JSONL answers file for --score")
	outPath := fs.String("out", "", "optional output file for --emit")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	if !*emit && !*score {
		*score = true
	}
	if *emit {
		tasks := bio.EmitBenchHDTasks(*slots)
		var b strings.Builder
		for _, t := range tasks {
			raw, _ := json.Marshal(t)
			b.Write(raw)
			b.WriteByte('\n')
		}
		if strings.TrimSpace(*outPath) != "" {
			if err := os.WriteFile(strings.TrimSpace(*outPath), []byte(b.String()), 0o600); err != nil {
				return nil, err
			}
			return humanText{fmt.Sprintf("emitted %d Sula-Bench-HD tasks to %s\n", len(tasks), *outPath), map[string]any{"count": len(tasks), "out": *outPath}}, nil
		}
		return humanText{b.String(), tasks}, nil
	}
	if strings.TrimSpace(*inPath) != "" {
		f, err := os.Open(strings.TrimSpace(*inPath))
		if err != nil {
			return nil, err
		}
		defer f.Close()
		var ans []bio.BenchAnswer
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var a bio.BenchAnswer
			if err := json.Unmarshal([]byte(line), &a); err != nil {
				return nil, err
			}
			ans = append(ans, a)
		}
		tasks := bio.EmitBenchHDTasks(*slots)
		res := bio.ScoreBenchAnswers(tasks, ans)
		return humanText{fmt.Sprintf("scored %v/%v (%.1f%%)\n", res["hits"], res["total"], res["rate"].(float64)*100), res}, nil
	}
	rep, err := bio.RunBenchHD(*slots)
	if err != nil {
		return nil, err
	}
	return humanText{bio.FormatBenchHDReport(rep), rep}, nil
}

// Keep unused route import guard clean.
var _ = route.Core
