package mcp

import (
	"fmt"
	"strconv"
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

// normalizeLineBreaks collapses CRLF, bare CR, NEL (U+0085), LS (U+2028), and
// PS (U+2029) into LF so untrusted content cannot smuggle an unprefixed visual line.
func normalizeLineBreaks(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.ReplaceAll(s, "\u0085", "\n")
	s = strings.ReplaceAll(s, "\u2028", "\n")
	s = strings.ReplaceAll(s, "\u2029", "\n")
	return s
}

func normalizeInlineText(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(normalizeLineBreaks(s), "\n", " "))
}

// safeChromeHandle sanitizes a handle placed on a trusted LEDGER chrome line so
// arbitrary path selectors cannot inject newlines, non-ASCII, or spoofed chrome keys.
func safeChromeHandle(h string) string {
	if h == "" {
		return "@here"
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c <= 0x20 || c >= 0x7f || c == '"' {
			return strconv.QuoteToASCII(h)
		}
	}
	return h
}

// prefixEnvelopeLines prefixes every line inside a Spotlighting envelope with "| "
// so untrusted data cannot forge top-level chrome tags (P0.5).
func prefixEnvelopeLines(s string) string {
	if s == "" {
		return ""
	}
	norm := normalizeLineBreaks(s)
	lines := strings.Split(strings.TrimRight(norm, "\n"), "\n")
	for i, ln := range lines {
		lines[i] = "| " + ln
	}
	return strings.Join(lines, "\n")
}

func formatAssociateChromeLines(res bio.AssociateResult) []string {
	var chrome []string
	if res.ModeChrome != "" {
		chrome = append(chrome, res.ModeChrome)
	}
	if res.Conservation != nil {
		chrome = append(chrome, res.Conservation.FormatLedgerLine())
	}
	if fc := bio.FormatFacetsChrome(res.FacetCounts); fc != "" {
		chrome = append(chrome, fc)
	}
	for _, p := range res.SurveyPeriods {
		chrome = append(chrome, p.FormatChrome())
	}
	if res.SurveyInventory != nil {
		chrome = append(chrome, res.SurveyInventory.FormatChrome())
	}
	for _, w := range res.Warnings {
		chrome = append(chrome, w.FormatLine())
	}
	if res.DeltaStats != nil && res.DeltaStats.BadLines > 0 {
		chrome = append(chrome, fmt.Sprintf("WARNING bad-lines=%d", res.DeltaStats.BadLines))
	}
	if pl := bio.FormatPasteLine(res.PasteSpans); pl != "" {
		chrome = append(chrome, pl)
	}
	if res.DeltaStats != nil {
		if ns := res.DeltaStats.FormatNotSearchedDelta(); ns != "" {
			chrome = append(chrome, ns)
		}
	}
	if ns := bio.FormatNotSearchedLine(res.NotSearchedSessions, res.NotSearchedReason); ns != "" {
		chrome = append(chrome, ns)
	}
	if res.HarvestAgeSec != nil {
		chrome = append(chrome, fmt.Sprintf("harvest_age=%ds", max(0, *res.HarvestAgeSec)))
	}
	return chrome
}

// renderCoreAssociate renders a single lean Markdown association payload with
// merged consecutive same-provenance Spotlighting envelopes (zero JSON+text duplication),
// enforcing P0.4 post-Spotlighting token/byte budget (charging envelope markers to the
// first item in each envelope), 25% item cap, "| " envelope line prefixes, and mandatory
// LEDGER / WARNING / PASTE / NOT SEARCHED / harvest_age chrome lines (P0.5/C1).
func renderCoreAssociate(nonce, entityID, roleKind string, hasCtrl bool, res bio.AssociateResult, budget bio.Budget, hitchhike string) string {
	return renderCoreAssociateWithTrailer(nonce, entityID, roleKind, hasCtrl, res, budget, hitchhike, "")
}

func renderCoreAssociateWithTrailer(nonce, entityID, roleKind string, hasCtrl bool, res bio.AssociateResult, budget bio.Budget, hitchhike, trailingChrome string) string {
	chromeFor := func(dropped int) []string {
		rc := res
		if dropped > 0 && res.Conservation != nil {
			cp := *res.Conservation
			dec := min(dropped, cp.Shown)
			cp.Shown -= dec
			cp.Folded += dec
			rc.Conservation = &cp
		}
		lines := formatAssociateChromeLines(rc)
		if trailingChrome != "" {
			lines = append(lines, trailingChrome)
		}
		return lines
	}
	appendChrome := func(w *spotlightMarkdownWriter, dropped int) {
		for _, cl := range chromeFor(dropped) {
			w.writeTrusted(cl)
		}
	}

	if res.Quiet || len(res.Items) == 0 {
		if len(res.SlotCards) == 0 && len(res.PremiseMirrors) == 0 {
			w := newSpotlightMarkdownWriter(nonce)
			w.writeTrusted("quiet: true")
			if len(res.VocabHint) > 0 {
				w.writeUntrusted(sessionProvenance(roleKind), entityID, prefixEnvelopeLines("vocab: "+strings.Join(res.VocabHint, ", ")))
			}
			appendChrome(w, 0)
			return w.String()
		}
	}

	itemCap := budget.ItemCap()

	renderSubset := func(items []bio.AssociationCandidate, includeExtras bool) string {
		dropped := max(0, len(res.Items)-len(items))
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
				w.writeUntrusted(prov, entityID, prefixEnvelopeLines(text))
			} else {
				w.writeTrusted(text)
			}
		}
		if includeExtras {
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
		}
		if len(items) > 0 {
			w.writeTrusted(fmt.Sprintf("# Associations (%d/%d)", len(items), res.TotalMatched))
		}
		for _, it := range items {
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
			if it.SpanTag != "" {
				meta += " " + it.SpanTag
			}
			for _, v := range it.Via {
				if strings.HasPrefix(v, "alias:") {
					meta += " via=" + v
					break
				}
			}
			title := normalizeInlineText(it.Title)
			snip := normalizeInlineText(it.Snippet)
			if title == "" {
				title = snip
			}
			fmt.Fprintf(&item, "- %s [%s %.1f] %s", it.Ref, meta, it.Score, title)
			if it.Superseded {
				item.WriteString(" [superseded]")
			}
			if it.Contested {
				item.WriteString(" [contested]")
			}
			if snip != "" && snip != title {
				item.WriteString(" — ")
				item.WriteString(snip)
			}
			line := item.String()
			if !itemCap.IsZero() && !itemCap.Fits(bio.EstimateTokens(line), len(line)) {
				line, _, _ = bio.ClipToBudget(line, itemCap, it.Ref)
			}
			if untrusted {
				w.writeUntrusted(prov, entityID, prefixEnvelopeLines(line))
			} else {
				w.writeTrusted(line)
			}
		}
		if includeExtras {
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
			// P2.5: Related owner-plane terms go strictly INSIDE a Spotlighting envelope
			// (never in bare chrome, so CJK terms never appear outside envelopes).
			if len(res.RelatedTerms) > 0 {
				w.writeUntrusted(sessionProvenance(roleKind), entityID, prefixEnvelopeLines("related: "+strings.Join(res.RelatedTerms, ", ")))
			}
			if hitchhike != "" {
				w.writeTrusted(hitchhike)
			}
		}
		appendChrome(w, dropped)
		return w.String()
	}

	// Enforce post-Spotlighting total budget (charging envelope delimiters to the first item
	// in each envelope) while guaranteeing all envelopes close and LEDGER chrome stays accurate.
	out := renderSubset(res.Items, true)
	if budget.IsZero() || budget.Fits(bio.EstimateTokens(out), len(out)) {
		return out
	}
	// First drop optional extras (mirror/near-cross/hitchhike) if needed to keep items + LEDGER.
	out = renderSubset(res.Items, false)
	if budget.Fits(bio.EstimateTokens(out), len(out)) {
		return out
	}
	// Shrink item slice cleanly so every emitted envelope is 100% closed and LEDGER stays accurate.
	items := res.Items
	for len(items) > 1 {
		items = items[:len(items)-1]
		cand := renderSubset(items, false)
		if budget.Fits(bio.EstimateTokens(cand), len(cand)) {
			return cand
		}
	}
	return renderSubset(items, false)
}

// renderCoreRecall renders a single lean Markdown recall payload with merged
// consecutive same-provenance Spotlighting envelopes and post-Spotlighting budget control.
func renderCoreRecall(nonce, defaultEntityID, roleKind string, hasCtrl bool, page bio.RecallPage, filter bio.RecallOptions, origSeals []string, budget int, hitchhike string) string {
	if page.SessionDrill != nil {
		return WrapSpotlighting(nonce, sessionProvenance(roleKind), defaultEntityID, prefixEnvelopeLines(page.SessionDrill.Text)) + "\n"
	}
	if page.Distill != nil {
		return WrapSpotlighting(nonce, sessionProvenance(roleKind), defaultEntityID, prefixEnvelopeLines(page.Distill.Text)) + "\n"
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
	case "alias":
		w.writeTrusted("# Trace alias: " + res.Target)
		if res.AliasEdge != nil {
			w.writeUntrusted(sessProv, entityID, prefixEnvelopeLines(bio.FormatAliasEdgeAudit(*res.AliasEdge)))
		}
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

type federatedAssociateSlice struct {
	Handle   string
	EntityID string
	RoleKind string
	HasCtrl  bool
	Result   bio.AssociateResult
}

// renderCoreAssociateFederated renders a federated bio_associate response (P2.4/P2.7/C6):
//   - Emits one Spotlighting envelope per (entity, provenance) pair, ordered by best rank.
//   - Emits one LEDGER line per searched entity.
//   - Always appends the constant NOT SEARCHED disclosure line.
//   - Keeps related owner-plane terms strictly inside envelopes (never bare chrome).
func renderCoreAssociateFederated(
	nonce string,
	slicesIn []federatedAssociateSlice,
	notSearchedLine string,
	budget bio.Budget,
	hitchhike string,
) string {
	// Single-entity federated case (e.g. @here alone when @host is absent or hidden):
	// reuse single-entity rendering with trailing NOT SEARCHED accounted inside budget
	// so hidden @host yields output byte-identical to absent @host.
	if len(slicesIn) == 1 {
		s0 := slicesIn[0]
		return renderCoreAssociateWithTrailer(nonce, s0.EntityID, s0.RoleKind, s0.HasCtrl, s0.Result, budget, hitchhike, notSearchedLine)
	}

	itemCap := budget.ItemCap()

	type envItem struct {
		sliceIdx  int
		itemIdx   int
		handle    string
		entityID  string
		prov      string
		untrusted bool
		score     float64
		line      string
	}
	var allItems []envItem
	totalMatched := 0
	hasSlotOrPremise := false
	for si, sl := range slicesIn {
		totalMatched += sl.Result.TotalMatched
		if len(sl.Result.SlotCards) > 0 || len(sl.Result.PremiseMirrors) > 0 {
			hasSlotOrPremise = true
		}
		for ii, it := range sl.Result.Items {
			prov := it.Provenance
			if it.Kind == "session" {
				prov = "sessions/"
			}
			untrusted := sl.RoleKind == "peer" || it.Kind == "session" || IsUntrustedProvenanceWithGovernance(prov, it.SourceType, sl.RoleKind, sl.HasCtrl)
			if untrusted {
				if prov == "" {
					prov = "told:agent"
				}
				if sl.RoleKind == "peer" && !strings.HasPrefix(prov, "peer:") {
					prov = "peer:" + prov
				}
			}
			var b strings.Builder
			meta := it.Kind
			if it.Topic != "" {
				meta += "/" + it.Topic
			}
			if it.Scope != "" {
				meta += " " + it.Scope
			}
			if it.SpanTag != "" {
				meta += " " + it.SpanTag
			}
			for _, v := range it.Via {
				if strings.HasPrefix(v, "alias:") {
					meta += " via=" + v
					break
				}
			}
			title := normalizeInlineText(it.Title)
			snip := normalizeInlineText(it.Snippet)
			if title == "" {
				title = snip
			}
			fmt.Fprintf(&b, "- %s %s [%s %.1f] %s", sl.Handle, it.Ref, meta, it.Score, title)
			if it.Superseded {
				b.WriteString(" [superseded]")
			}
			if it.Contested {
				b.WriteString(" [contested]")
			}
			if snip != "" && snip != title {
				b.WriteString(" — ")
				b.WriteString(snip)
			}
			line := b.String()
			if !itemCap.IsZero() && !itemCap.Fits(bio.EstimateTokens(line), len(line)) {
				line, _, _ = bio.ClipToBudget(line, itemCap, it.Ref)
			}
			allItems = append(allItems, envItem{
				sliceIdx:  si,
				itemIdx:   ii,
				handle:    sl.Handle,
				entityID:  sl.EntityID,
				prov:      prov,
				untrusted: untrusted,
				score:     it.Score,
				line:      line,
			})
		}
	}

	renderSubset := func(active []envItem, includeExtras bool, droppedBySlice []int) string {
		// Group into one envelope per (entityID, prov) pair ordered by best rank (P2.4).
		type envGroupKey struct {
			entityID  string
			prov      string
			untrusted bool
		}
		type envGroup struct {
			key       envGroupKey
			bestScore float64
			lines     []string
		}
		groupIdx := map[envGroupKey]int{}
		var groups []envGroup
		for _, it := range active {
			k := envGroupKey{entityID: it.entityID, prov: it.prov, untrusted: it.untrusted}
			if !it.untrusted {
				k.prov = ""
			}
			if idx, ok := groupIdx[k]; ok {
				if it.score > groups[idx].bestScore {
					groups[idx].bestScore = it.score
				}
				groups[idx].lines = append(groups[idx].lines, it.line)
			} else {
				groupIdx[k] = len(groups)
				groups = append(groups, envGroup{
					key:       k,
					bestScore: it.score,
					lines:     []string{it.line},
				})
			}
		}
		// Deterministic best-rank sort across groups.
		for i := 0; i < len(groups); i++ {
			for j := i + 1; j < len(groups); j++ {
				if groups[j].bestScore > groups[i].bestScore ||
					(groups[j].bestScore == groups[i].bestScore && (groups[j].key.entityID < groups[i].key.entityID ||
						(groups[j].key.entityID == groups[i].key.entityID && groups[j].key.prov < groups[i].key.prov))) {
					groups[i], groups[j] = groups[j], groups[i]
				}
			}
		}

		w := newSpotlightMarkdownWriter(nonce)
		emitSliceCard := func(sl federatedAssociateSlice, text, cardProv string) {
			prov := cardProv
			if prov == "" {
				prov = "told:agent"
			}
			if sl.RoleKind == "peer" || IsUntrustedProvenanceWithGovernance(prov, prov, sl.RoleKind, sl.HasCtrl) {
				if sl.RoleKind == "peer" && !strings.HasPrefix(prov, "peer:") {
					prov = "peer:" + prov
				}
				w.writeUntrusted(prov, sl.EntityID, prefixEnvelopeLines(text))
			} else {
				w.writeTrusted(text)
			}
		}
		if includeExtras {
			for _, sl := range slicesIn {
				for i, card := range sl.Result.SlotCards {
					prov := ""
					if i < len(sl.Result.SlotCardProvenances) {
						prov = sl.Result.SlotCardProvenances[i]
					}
					emitSliceCard(sl, card, prov)
				}
				if len(sl.Result.SlotCards) == 0 {
					for i, pm := range sl.Result.PremiseMirrors {
						prov := ""
						if i < len(sl.Result.PremiseMirrorProvenances) {
							prov = sl.Result.PremiseMirrorProvenances[i]
						}
						emitSliceCard(sl, pm, prov)
					}
				}
			}
		}
		if len(active) == 0 && !(includeExtras && hasSlotOrPremise) {
			w.writeTrusted("quiet: true")
			for _, sl := range slicesIn {
				if len(sl.Result.VocabHint) > 0 {
					w.writeUntrusted(sessionProvenance(sl.RoleKind), sl.EntityID, prefixEnvelopeLines("vocab: "+strings.Join(sl.Result.VocabHint, ", ")))
				}
			}
		} else if len(active) > 0 {
			w.writeTrusted(fmt.Sprintf("# Associations (%d/%d)", len(active), totalMatched))
			for _, g := range groups {
				if g.key.untrusted {
					for _, ln := range g.lines {
						w.writeUntrusted(g.key.prov, g.key.entityID, prefixEnvelopeLines(ln))
					}
					w.flush()
				} else {
					for _, ln := range g.lines {
						w.writeTrusted(ln)
					}
				}
			}
		}
		if includeExtras {
			for _, sl := range slicesIn {
				if sl.Result.MirrorLine != "" {
					emitSliceCard(sl, sl.Result.MirrorLine, sl.Result.MirrorLineProvenance)
				}
				for i, ncl := range sl.Result.NearCrossLines {
					prov := "told:agent"
					if i < len(sl.Result.NearCrossProvenances) && sl.Result.NearCrossProvenances[i] != "" {
						prov = sl.Result.NearCrossProvenances[i]
					}
					emitSliceCard(sl, ncl, prov)
				}
			}
			// Related terms per entity strictly inside envelopes.
			for _, sl := range slicesIn {
				if len(sl.Result.RelatedTerms) > 0 {
					w.writeUntrusted(sessionProvenance(sl.RoleKind), sl.EntityID, prefixEnvelopeLines("related: "+strings.Join(sl.Result.RelatedTerms, ", ")))
				}
			}
			if hitchhike != "" {
				w.writeTrusted(hitchhike)
			}
		}
		// One LEDGER line per searched entity (P2.7) + MODE/PERIOD/OPEN/warnings/facets/delta/harvest_age.
		for si, sl := range slicesIn {
			if sl.Result.ModeChrome != "" {
				w.writeTrusted(sl.Result.ModeChrome)
			}
			if sl.Result.Conservation != nil {
				cp := *sl.Result.Conservation
				if si < len(droppedBySlice) && droppedBySlice[si] > 0 {
					dec := min(droppedBySlice[si], cp.Shown)
					cp.Shown -= dec
					cp.Folded += dec
				}
				lLine := cp.FormatLedgerLine()
				w.writeTrusted("LEDGER " + safeChromeHandle(sl.Handle) + strings.TrimPrefix(lLine, "LEDGER"))
			}
			if fc := bio.FormatFacetsChrome(sl.Result.FacetCounts); fc != "" {
				w.writeTrusted(fc)
			}
			for _, p := range sl.Result.SurveyPeriods {
				w.writeTrusted(p.FormatChrome())
			}
			if sl.Result.SurveyInventory != nil {
				w.writeTrusted(sl.Result.SurveyInventory.FormatChrome())
			}
			for _, warn := range sl.Result.Warnings {
				w.writeTrusted(warn.FormatLine())
			}
			if sl.Result.DeltaStats != nil && sl.Result.DeltaStats.BadLines > 0 {
				w.writeTrusted(fmt.Sprintf("WARNING bad-lines=%d", sl.Result.DeltaStats.BadLines))
			}
			if pl := bio.FormatPasteLine(sl.Result.PasteSpans); pl != "" {
				w.writeTrusted(pl)
			}
			if sl.Result.DeltaStats != nil {
				if ns := sl.Result.DeltaStats.FormatNotSearchedDelta(); ns != "" {
					w.writeTrusted(ns)
				}
			}
			if ns := bio.FormatNotSearchedLine(sl.Result.NotSearchedSessions, sl.Result.NotSearchedReason); ns != "" {
				w.writeTrusted(ns)
			}
			if sl.Result.HarvestAgeSec != nil {
				w.writeTrusted(fmt.Sprintf("harvest_age=%ds", max(0, *sl.Result.HarvestAgeSec)))
			}
		}
		if notSearchedLine != "" {
			w.writeTrusted(notSearchedLine)
		}
		return w.String()
	}

	droppedBySlice := make([]int, len(slicesIn))
	out := renderSubset(allItems, true, droppedBySlice)
	if budget.IsZero() || budget.Fits(bio.EstimateTokens(out), len(out)) {
		return out
	}
	out = renderSubset(allItems, false, droppedBySlice)
	if budget.Fits(bio.EstimateTokens(out), len(out)) {
		return out
	}
	// P1-6: Enforce total federated budget by dropping the lowest-ranked item until
	// the combined rendered payload + LEDGER + NOT SEARCHED fits within budget.
	active := append([]envItem(nil), allItems...)
	for len(active) > 1 {
		worst := 0
		for i := 1; i < len(active); i++ {
			if active[i].score < active[worst].score ||
				(active[i].score == active[worst].score && (active[i].sliceIdx > active[worst].sliceIdx ||
					(active[i].sliceIdx == active[worst].sliceIdx && active[i].itemIdx > active[worst].itemIdx))) {
				worst = i
			}
		}
		droppedBySlice[active[worst].sliceIdx]++
		active = append(active[:worst], active[worst+1:]...)
		cand := renderSubset(active, false, droppedBySlice)
		if budget.Fits(bio.EstimateTokens(cand), len(cand)) {
			return cand
		}
	}
	return renderSubset(active, false, droppedBySlice)
}
