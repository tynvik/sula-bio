package mcp

import (
	"fmt"
	"strings"

	"github.com/tynvik/sula-bio/internal/bio"
)

// DefaultMCPCoreRecallBudgetBytes keeps core-profile Markdown recall compact
// while preserving full semantic fidelity and pagination cursors.
const DefaultMCPCoreRecallBudgetBytes = 8 * 1024

// DefaultMCPCoreDescribeBudgetBytes keeps compact entry portraits lean so
// rule snippet + single bio_describe entry stay strictly < 800 tokens.
const DefaultMCPCoreDescribeBudgetBytes = 2048

// spotlightBlockRun accumulates consecutive untrusted lines sharing the same
// (provenance, entityID) into one outer CSPRNG-nonce Spotlighting envelope,
// while emitting trusted lines bare outside any envelope.
type spotlightMarkdownWriter struct {
	nonce    string
	b        strings.Builder
	inRun    bool
	runProv  string
	runEID   string
	runLines []string
}

func newSpotlightMarkdownWriter(nonce string) *spotlightMarkdownWriter {
	return &spotlightMarkdownWriter{nonce: nonce}
}

func (w *spotlightMarkdownWriter) flush() {
	if !w.inRun || len(w.runLines) == 0 {
		w.inRun = false
		w.runLines = w.runLines[:0]
		return
	}
	w.b.WriteString(WrapSpotlighting(w.nonce, w.runProv, w.runEID, strings.Join(w.runLines, "\n")))
	w.b.WriteByte('\n')
	w.inRun = false
	w.runProv = ""
	w.runEID = ""
	w.runLines = w.runLines[:0]
}

func (w *spotlightMarkdownWriter) writeTrusted(line string) {
	w.flush()
	w.b.WriteString(line)
	if !strings.HasSuffix(line, "\n") {
		w.b.WriteByte('\n')
	}
}

func (w *spotlightMarkdownWriter) writeUntrusted(prov, eid, line string) {
	prov = sanitizeSpotlightingAttr(prov)
	if prov == "" {
		prov = "told:agent"
	}
	eid = sanitizeSpotlightingAttr(eid)
	if w.inRun && (w.runProv != prov || w.runEID != eid) {
		w.flush()
	}
	w.inRun = true
	w.runProv = prov
	w.runEID = eid
	w.runLines = append(w.runLines, strings.TrimRight(line, "\n"))
}

func (w *spotlightMarkdownWriter) String() string {
	w.flush()
	return w.b.String()
}

// renderPortraitV2Spotlighted renders a PortraitV2 with per-item CSPRNG Spotlighting
// (consecutive untrusted lines merged into one outer envelope, trusted human/law lines bare).
func renderPortraitV2Spotlighted(nonce, entityID, roleKind string, pv bio.PortraitV2, hitchhike string) string {
	w := newSpotlightMarkdownWriter(nonce)
	w.writeTrusted(pv.Header)
	curSec := ""
	for _, ln := range pv.Lines {
		if ln.Section != "" && ln.Section != "☰" && ln.Section != "→ Trend" && ln.Section != "? Open" && ln.Section != curSec {
			w.writeTrusted(ln.Section)
			curSec = ln.Section
		}
		if ln.Trusted && roleKind != "peer" {
			w.writeTrusted(ln.Text)
		} else {
			prov := ln.Provenance
			if prov == "" {
				prov = "told:agent"
			}
			if roleKind == "peer" && !strings.HasPrefix(prov, "peer:") {
				prov = "peer:" + prov
			}
			w.writeUntrusted(prov, entityID, ln.Text)
		}
	}
	if pv.HostSection != "" {
		w.writeTrusted(pv.HostSection)
	}
	if hitchhike != "" {
		w.writeTrusted(hitchhike)
	}
	return w.String()
}

// renderCoreAssociate renders a single lean Markdown association payload with
// merged consecutive same-provenance Spotlighting envelopes (zero JSON+text duplication).
func renderCoreAssociate(nonce, entityID, roleKind string, hasCtrl bool, res bio.AssociateResult, hitchhike string) string {
	if res.Quiet || len(res.Items) == 0 {
		if len(res.SlotCards) == 0 && len(res.PremiseMirrors) == 0 {
			if len(res.VocabHint) > 0 {
				return "quiet: true\nvocab: " + strings.Join(res.VocabHint, ", ") + "\n"
			}
			return "quiet: true\n"
		}
	}
	w := newSpotlightMarkdownWriter(nonce)
	emitCard := func(text, cardProv string) {
		prov := cardProv
		if prov == "" {
			prov = "told:agent"
		}
		if roleKind == "peer" || IsUntrustedProvenanceWithGovernance(prov, prov, roleKind, hasCtrl) {
			if roleKind == "peer" && !strings.HasPrefix(prov, "peer:") {
				prov = "peer:" + prov
			}
			w.writeUntrusted(prov, entityID, text)
		} else {
			w.writeTrusted(text)
		}
	}
	for i, card := range res.SlotCards {
		prov := ""
		if i < len(res.SlotCardProvenances) {
			prov = res.SlotCardProvenances[i]
		}
		emitCard(card, prov)
	}
	if len(res.SlotCards) == 0 {
		for i, pm := range res.PremiseMirrors {
			prov := ""
			if i < len(res.PremiseMirrorProvenances) {
				prov = res.PremiseMirrorProvenances[i]
			}
			emitCard(pm, prov)
		}
	}
	if len(res.Items) > 0 {
		w.writeTrusted(fmt.Sprintf("# Associations (%d/%d)", len(res.Items), res.TotalMatched))
	}
	for _, it := range res.Items {
		prov := it.Provenance
		if it.Kind == "session" {
			prov = "sessions/"
		}
		untrusted := roleKind == "peer" || it.Kind == "session" || IsUntrustedProvenanceWithGovernance(prov, it.SourceType, roleKind, hasCtrl)
		if untrusted {
			if prov == "" {
				prov = "told:agent"
			}
			if roleKind == "peer" && !strings.HasPrefix(prov, "peer:") {
				prov = "peer:" + prov
			}
		}
		var item strings.Builder
		meta := it.Kind
		if it.Topic != "" {
			meta += "/" + it.Topic
		}
		if it.Scope != "" {
			meta += " " + it.Scope
		}
		title := strings.TrimSpace(it.Title)
		if title == "" {
			title = strings.TrimSpace(it.Snippet)
		}
		fmt.Fprintf(&item, "- %s [%s %.1f] %s", it.Ref, meta, it.Score, title)
		if it.Superseded {
			item.WriteString(" [superseded]")
		}
		if it.Contested {
			item.WriteString(" [contested]")
		}
		if snip := strings.TrimSpace(it.Snippet); snip != "" && snip != title {
			item.WriteString("\n  ")
			item.WriteString(bio.LimitUTF8(strings.ReplaceAll(snip, "\n", " "), 240))
		}
		if untrusted {
			w.writeUntrusted(prov, entityID, item.String())
		} else {
			w.writeTrusted(item.String())
		}
	}
	if res.MirrorLine != "" {
		emitCard(res.MirrorLine, res.MirrorLineProvenance)
	}
	for i, ncl := range res.NearCrossLines {
		prov := "told:agent"
		if i < len(res.NearCrossProvenances) && res.NearCrossProvenances[i] != "" {
			prov = res.NearCrossProvenances[i]
		}
		emitCard(ncl, prov)
	}
	if hitchhike != "" {
		w.writeTrusted(hitchhike)
	}
	return w.String()
}

// renderCoreRecall renders a single lean Markdown recall payload with merged
// consecutive same-provenance Spotlighting envelopes and post-Spotlighting budget control.
func renderCoreRecall(nonce, defaultEntityID, roleKind string, hasCtrl bool, page bio.RecallPage, filter bio.RecallOptions, origSeals []string, budget int, hitchhike string) string {
	if page.Distill != nil {
		return WrapSpotlighting(nonce, "sessions/", defaultEntityID, page.Distill.Text) + "\n"
	}
	if budget <= 0 {
		budget = DefaultMCPCoreRecallBudgetBytes
	}
	renderSlice := func(entries []bio.RecallHit, hints []bio.SessionHint, hits []bio.SessionSearchHit, cursor string) string {
		w := newSpotlightMarkdownWriter(nonce)
		emitCard := func(text, cardProv string) {
			prov := cardProv
			if prov == "" {
				prov = "told:agent"
			}
			if roleKind == "peer" || IsUntrustedProvenanceWithGovernance(prov, prov, roleKind, hasCtrl) {
				if roleKind == "peer" && !strings.HasPrefix(prov, "peer:") {
					prov = "peer:" + prov
				}
				w.writeUntrusted(prov, defaultEntityID, text)
			} else {
				w.writeTrusted(text)
			}
		}
		for i, card := range page.SlotCards {
			prov := ""
			if i < len(page.SlotCardProvenances) {
				prov = page.SlotCardProvenances[i]
			}
			emitCard(card, prov)
		}
		if len(page.SlotCards) == 0 {
			for i, pm := range page.PremiseMirrors {
				prov := ""
				if i < len(page.PremiseMirrorProvenances) {
					prov = page.PremiseMirrorProvenances[i]
				}
				emitCard(pm, prov)
			}
		}
		var hdr strings.Builder
		fmt.Fprintf(&hdr, "# Recall (%d)", len(entries))
		if page.LedgerHead != "" {
			hdr.WriteString(" · ledger ")
			hdr.WriteString(page.LedgerHead[:min(len(page.LedgerHead), 12)])
		}
		if page.LawsHead != "" {
			hdr.WriteString(" · laws ")
			hdr.WriteString(page.LawsHead[:min(len(page.LawsHead), 17)])
		}
		if cursor != "" {
			hdr.WriteString(" · cursor ")
			hdr.WriteString(cursor)
		}
		w.writeTrusted(hdr.String())

		for _, e := range entries {
			eid := e.EntityID
			if eid == "" {
				eid = defaultEntityID
			}
			effRole := roleKind
			if e.EntityRoleKind != "" {
				effRole = e.EntityRoleKind
			} else if e.EntityHandle != "" && strings.HasPrefix(e.EntityHandle, "path:") {
				effRole = "peer"
			}
			entHasCtrl := hasCtrl || e.EntityHasCtrl
			untrusted := IsUntrustedProvenanceWithGovernance(e.Provenance, e.SourceType, effRole, entHasCtrl)
			prov := effectiveEntryProvenance(e.EntryV3, effRole)
			var block strings.Builder
			when := e.EventTime.Time
			if len(when) > 10 {
				when = when[:10]
			}
			if when == "" && len(e.RecordedAt) >= 10 {
				when = e.RecordedAt[:10]
			}
			prefix := e.ID
			if e.EntityHandle != "" && e.EntityHandle != "@here" {
				prefix = e.EntityHandle + " " + prefix
			}
			fmt.Fprintf(&block, "- %s [%s/%s", prefix, e.Kind, e.Topic)
			if when != "" {
				block.WriteString(" " + when)
			}
			if e.Provenance != "" {
				block.WriteString(" " + e.Provenance)
			}
			if e.Superseded {
				block.WriteString(" superseded")
			}
			if e.Contested {
				block.WriteString(" contested")
			}
			block.WriteString("] ")
			block.WriteString(e.Title)
			if e.SubjectKey != "" {
				block.WriteString(" (subject:")
				block.WriteString(e.SubjectKey)
				block.WriteByte(')')
			}
			if body := strings.TrimSpace(e.Body); body != "" {
				bodyLine := strings.ReplaceAll(body, "\n", " ")
				if filter.ID == "" && len(bodyLine) > 360 {
					bodyLine = bio.LimitUTF8(bodyLine, 357) + "…"
				}
				block.WriteString("\n  ")
				block.WriteString(bodyLine)
			}
			if len(e.Tags) > 0 {
				block.WriteString("\n  tags: ")
				block.WriteString(strings.Join(e.Tags, ", "))
			}
			if len(e.EvidenceRefs) > 0 {
				block.WriteString("\n  refs: ")
				block.WriteString(strings.Join(e.EvidenceRefs, ", "))
			}
			if untrusted {
				w.writeUntrusted(prov, eid, block.String())
			} else {
				w.writeTrusted(block.String())
			}
		}

		if len(hits) > 0 {
			w.writeTrusted(fmt.Sprintf("## Sessions (%d)", len(hits)))
			for _, sh := range hits {
				eid := defaultEntityID
				if eid == "" {
					eid = sh.EntityHandle
				}
				hitRole := roleKind
				if sh.EntityRoleKind != "" {
					hitRole = sh.EntityRoleKind
				}
				var line strings.Builder
				ref := sh.Ref
				if sh.EntityHandle != "" && sh.EntityHandle != "@here" {
					ref = sh.EntityHandle + " " + ref
				}
				fmt.Fprintf(&line, "- %s [%s %s] %s", ref, sh.Timestamp[:min(len(sh.Timestamp), 10)], sh.Role, strings.ReplaceAll(sh.Snippet, "\n", " "))
				w.writeUntrusted(sessionProvenance(hitRole), eid, line.String())
			}
		} else if len(hints) > 0 {
			w.writeTrusted(fmt.Sprintf("## Session hints (%d total)", page.SessionHitsCount))
			for _, sh := range hints {
				eid := defaultEntityID
				if eid == "" {
					eid = sh.EntityHandle
				}
				hitRole := roleKind
				if sh.EntityRoleKind != "" {
					hitRole = sh.EntityRoleKind
				}
				ref := sh.Ref
				if sh.EntityHandle != "" && sh.EntityHandle != "@here" {
					ref = sh.EntityHandle + " " + ref
				}
				w.writeUntrusted(sessionProvenance(hitRole), eid, fmt.Sprintf("- %s %s", ref, strings.ReplaceAll(sh.Snippet, "\n", " ")))
			}
		}
		if hitchhike != "" {
			w.writeTrusted(hitchhike)
		}
		return w.String()
	}

	out := renderSlice(page.Entries, page.SessionHints, page.SessionHits, page.Cursor)
	if len(out) <= budget {
		return out
	}
	// Pack entries to stay strictly inside budget while recomputing snapshot cursor.
	sealAt := func(idx int) string {
		if idx >= 0 && idx < len(origSeals) && origSeals[idx] != "" {
			return origSeals[idx]
		}
		if idx >= 0 && idx < len(page.Entries) {
			return page.Entries[idx].Seal
		}
		return ""
	}
	entries := page.Entries
	hits := page.SessionHits
	hints := page.SessionHints
	cursor := page.Cursor
	if len(entries) > 1 {
		bestN := 1
		bestCursor := cursor
		if defaultEntityID != "" {
			bestCursor = bio.EncodeRecallCursorWithPosition(defaultEntityID, filter, page.LedgerHead, page.LawsHead, page.AsOf, page.WallNow, entries[0].ID, sealAt(0))
		}
		for k := 2; k <= len(entries); k++ {
			candCursor := cursor
			if k < len(entries) && defaultEntityID != "" {
				candCursor = bio.EncodeRecallCursorWithPosition(defaultEntityID, filter, page.LedgerHead, page.LawsHead, page.AsOf, page.WallNow, entries[k-1].ID, sealAt(k-1))
			}
			if len(renderSlice(entries[:k], hints, hits, candCursor)) > budget {
				break
			}
			bestN = k
			bestCursor = candCursor
		}
		entries = entries[:bestN]
		cursor = bestCursor
	}
	for len(hits) > 1 && len(renderSlice(entries, hints, hits, cursor)) > budget {
		hits = hits[:len(hits)-1]
	}
	return renderSlice(entries, hints, hits, cursor)
}

// renderCoreTrace renders a single lean Markdown provenance trace with merged
// consecutive Spotlighting envelopes.
func renderCoreTrace(nonce, entityID, roleKind string, cfg bio.ConfigV3, entries []bio.EntryV3, laws bio.LawLedger, res bio.TraceResult) string {
	w := newSpotlightMarkdownWriter(nonce)
	sessProv := sessionProvenance(roleKind)
	hasCtrl := len(cfg.ActiveControllers()) > 0
	untrustedByID := buildEntryProvMap(entries, roleKind)
	if hasCtrl {
		for _, e := range entries {
			if IsUntrustedProvenanceWithGovernance(e.Provenance, e.SourceType, roleKind, true) {
				untrustedByID[e.ID] = effectiveEntryProvenance(e, roleKind)
			}
		}
	}

	writeSummary := func(heading string, list []bio.TraceEntrySummary) {
		if len(list) == 0 {
			return
		}
		w.writeTrusted("## " + heading)
		for _, s := range list {
			line := fmt.Sprintf("- %s [%s/%s] %s (%s)", s.ID, s.Kind, s.Topic, s.Title, s.RecordedAt[:min(len(s.RecordedAt), 10)])
			if s.Superseded {
				line += " [superseded]"
			}
			if prov, ok := untrustedByID[s.ID]; ok {
				w.writeUntrusted(prov, entityID, line)
			} else if IsUntrustedProvenance("", s.SourceType, roleKind) {
				p := s.SourceType
				if roleKind == "peer" {
					p = "peer:" + p
				}
				w.writeUntrusted(p, entityID, line)
			} else {
				w.writeTrusted(line)
			}
		}
	}

	writeLaws := func(list []bio.StandingLaw) {
		if len(list) == 0 {
			return
		}
		w.writeTrusted("## Related laws")
		for _, r := range list {
			line := fmt.Sprintf("- [%s] %s [law:%s]", r.Scope, r.Text, r.ID)
			if bad, prov := isUntrustedLaw(r, laws, cfg, roleKind); bad {
				w.writeUntrusted(prov, entityID, line)
			} else {
				w.writeTrusted(line)
			}
		}
	}

	writeSessionEv := func() {
		if len(res.SessionEvidence) > 0 {
			w.writeTrusted("## Session evidence")
			for _, ev := range res.SessionEvidence {
				if ev.Missing {
					w.writeTrusted(fmt.Sprintf("- %s (unavailable: %s)", ev.Ref, ev.Error))
					continue
				}
				var block strings.Builder
				fmt.Fprintf(&block, "### %s", ev.Ref)
				if ev.Title != "" {
					fmt.Fprintf(&block, " %q", ev.Title)
				}
				for _, t := range ev.Turns {
					mark := " "
					if t.IsTarget {
						mark = ">"
					}
					fmt.Fprintf(&block, "\n%s #%d [%s] %s: %s", mark, t.TurnSeq, t.Timestamp[:min(len(t.Timestamp), 19)], t.Role, strings.ReplaceAll(t.Content, "\n", " "))
				}
				w.writeUntrusted(sessProv, entityID, block.String())
			}
		}
		if len(res.SuggestedSessions) > 0 {
			w.writeTrusted("## Suggested sessions")
			for _, ss := range res.SuggestedSessions {
				w.writeUntrusted(sessProv, entityID, fmt.Sprintf("- %s %s", ss.Ref, strings.ReplaceAll(ss.Snippet, "\n", " ")))
			}
		}
	}

	switch res.Direction {
	case "entry":
		if res.Entry != nil {
			e := res.Entry
			w.writeTrusted(fmt.Sprintf("# Trace entry: %s", e.ID))
			var block strings.Builder
			fmt.Fprintf(&block, "[%s/%s · %s] %s", e.Kind, e.Topic, e.Provenance, e.Title)
			if e.Body != "" {
				block.WriteString("\n")
				block.WriteString(e.Body)
			}
			if IsUntrustedProvenanceWithGovernance(e.Provenance, e.SourceType, roleKind, hasCtrl) {
				w.writeUntrusted(effectiveEntryProvenance(e.EntryV3, roleKind), entityID, block.String())
			} else {
				w.writeTrusted(block.String())
			}
		}
		writeSummary("Predecessors", res.Predecessors)
		writeSummary("Successors", res.Successors)
		writeSummary("Conflicts", res.ConflictsWith)
		writeSummary("Resolves", res.Resolves)
		writeSummary("Evidence entries", res.EvidenceEntries)
		writeSummary("Referenced by", res.ReferencedBy)
		writeLaws(res.RelatedLaws)
		writeSessionEv()
	case "law":
		if res.Law != nil {
			w.writeTrusted(fmt.Sprintf("# Trace law: %s (%s, scope=%s, enforced=%t)", res.Law.LawID, res.Law.Status, res.Law.Scope, res.Law.Enforced))
			untrusted := roleKind == "peer" || !res.Law.Enforced || res.Law.Status == "contested" || len(res.Law.Heads) == 0
			prov := "told:agent"
			if roleKind == "peer" {
				prov = "peer:law"
			} else if !res.Law.Enforced {
				prov = "proposal"
			} else if res.Law.Status == "contested" {
				prov = "proposal:contested-law"
			} else {
				for _, head := range res.Law.Heads {
					if bad, p := isUntrustedLawEvent(head, true, false, laws, cfg, roleKind); bad {
						untrusted, prov = true, p
						break
					}
				}
			}
			for _, txt := range res.Law.Texts {
				if untrusted {
					w.writeUntrusted(prov, entityID, "- "+txt)
				} else {
					w.writeTrusted("- " + txt)
				}
			}
		}
		if len(res.LawEvents) > 0 {
			w.writeTrusted("## History")
			for _, ev := range res.LawEvents {
				isContestedHead := res.Law != nil && res.Law.Status == "contested" && slicesContains(res.Law.Heads, ev.EventHash)
				line := fmt.Sprintf("- [%s] %s (%s): %s | why: %s", ev.Op, ev.At[:min(len(ev.At), 19)], ev.By, ev.Text, ev.Why)
				if bad, prov := isUntrustedLawEvent(ev.EventHash, ev.Enforced, isContestedHead, laws, cfg, roleKind); bad {
					w.writeUntrusted(prov, entityID, line)
				} else {
					w.writeTrusted(line)
				}
			}
		}
		writeSummary("Related entries", res.RelatedEntries)
		writeSessionEv()
	default:
		w.writeTrusted("# Trace session: " + res.Target)
		for _, t := range res.SessionTurns {
			mark := " "
			if t.IsTarget {
				mark = ">"
			}
			w.writeUntrusted(sessProv, entityID, fmt.Sprintf("%s #%d [%s] %s: %s", mark, t.TurnSeq, t.Timestamp[:min(len(t.Timestamp), 19)], t.Role, t.Content))
		}
		writeSummary("Derived entries", res.DerivedEntries)
		writeLaws(res.RelatedLaws)
	}
	return w.String()
}

func slicesContains(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
