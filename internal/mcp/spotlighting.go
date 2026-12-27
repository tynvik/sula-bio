package mcp

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/observe"
)

// GenerateSpotlightingNonce generates a fresh per-response 64-bit CSPRNG nonce
// encoded as 16 lowercase hexadecimal characters (SPEC-1.0 §9.4).
// Fails closed with E_CRYPTO_RNG if the OS CSPRNG is unavailable.
func GenerateSpotlightingNonce() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", &bio.Error{Code: bio.ErrCryptoRNG, Message: "CSPRNG failed generating spotlighting nonce: " + err.Error()}
	}
	return hex.EncodeToString(b[:]), nil
}

// IsUntrustedProvenance reports whether provenance (or a peer entity role)
// represents untrusted or low-trust historical text requiring a Spotlighting
// envelope under SPEC-1.0 §9.4.
func IsUntrustedProvenance(provenance, sourceType, roleKind string) bool {
	if roleKind == "peer" {
		return true
	}
	p := strings.TrimSpace(provenance)
	s := strings.TrimSpace(sourceType)
	if p == "" {
		p = s
	}
	switch {
	case strings.HasPrefix(p, "told:agent"),
		strings.HasPrefix(p, "inferred"),
		strings.HasPrefix(p, "signal"),
		strings.HasPrefix(p, "observed"),
		strings.HasPrefix(p, "imported"),
		strings.HasPrefix(p, "sessions"),
		strings.HasPrefix(p, "session"),
		strings.HasPrefix(p, "proposals"),
		strings.HasPrefix(p, "proposal"),
		strings.HasPrefix(p, "peer"):
		return true
	case strings.HasPrefix(s, "told:agent") || s == "inferred" || s == "signal" || s == "observed" || s == "imported":
		return true
	default:
		return false
	}
}

// IsUntrustedProvenanceWithGovernance extends IsUntrustedProvenance with
// controller-signature awareness: when active controllers are configured,
// unsigned "told:human" entries are downgraded to untrusted and wrapped in
// Spotlighting envelopes (only "told:human✓" remains bare).
func IsUntrustedProvenanceWithGovernance(provenance, sourceType, roleKind string, hasActiveControllers bool) bool {
	if IsUntrustedProvenance(provenance, sourceType, roleKind) {
		return true
	}
	if hasActiveControllers {
		p := strings.TrimSpace(provenance)
		if p == "" {
			p = strings.TrimSpace(sourceType)
		}
		if p == "told:human" {
			return true
		}
	}
	return false
}

func sanitizeSpotlightingAttr(v string) string {
	var b strings.Builder
	b.Grow(len(v))
	for _, r := range v {
		if r <= 0x20 || r == 0x7f || r == '<' || r == '>' {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// escapeSpotlightingBody neutralizes any embedded spotlighting delimiter
// sequences (<<< / >>>, including <<<SULA-BIO-DATA and <<<END-SULA-BIO-DATA)
// so an untrusted payload can never prematurely close or spoof a nonce envelope.
func escapeSpotlightingBody(s string) string {
	if !strings.Contains(s, "<<<") && !strings.Contains(s, ">>>") {
		return s
	}
	s = strings.ReplaceAll(s, "<<<", `\u003c\u003c\u003c`)
	s = strings.ReplaceAll(s, ">>>", `\u003e\u003e\u003e`)
	return s
}

// WrapSpotlighting encloses untrusted historical text inside the normative
// SPEC-1.0 §9.4 per-response CSPRNG-nonce spotlighting delimiter after escaping
// invisible Unicode code points and embedded spotlighting delimiters.
func WrapSpotlighting(nonce, provenance, entityID, text string) string {
	if text == "" {
		return ""
	}
	prov := sanitizeSpotlightingAttr(provenance)
	if prov == "" {
		prov = "told:agent"
	}
	eid := sanitizeSpotlightingAttr(entityID)
	clean, _ := bio.NormalizeInvisibleUnicode(text)
	// Strip any trailing newline inside envelope body so delimiter framing is canonical.
	clean = strings.TrimRight(clean, "\n")
	clean = escapeSpotlightingBody(clean)
	return fmt.Sprintf("<<<SULA-BIO-DATA nonce=%s provenance=%s entity=%s>>>\n%s\n<<<END-SULA-BIO-DATA nonce=%s>>>",
		nonce, prov, eid, clean, nonce)
}

func wrapStringSlice(nonce, prov, entityID string, items []string) []string {
	if len(items) == 0 {
		return items
	}
	out := make([]string, len(items))
	for i, s := range items {
		if s != "" {
			out[i] = WrapSpotlighting(nonce, prov, entityID, s)
		}
	}
	return out
}

func effectiveEntryProvenance(e bio.EntryV3, roleKind string) string {
	if roleKind == "peer" {
		if e.Provenance != "" {
			return "peer:" + e.Provenance
		}
		return "peer:told:agent"
	}
	if e.Provenance != "" {
		return e.Provenance
	}
	if e.SourceType != "" {
		return e.SourceType
	}
	return "told:agent"
}

func sessionProvenance(roleKind string) string {
	if roleKind == "peer" {
		return "peer:sessions/"
	}
	return "sessions/"
}

func isUntrustedLaw(r bio.StandingLaw, ledger bio.LawLedger, cfg bio.ConfigV3, roleKind string) (bool, string) {
	return isUntrustedLawEvent(r.EventHash, true, r.Contested, ledger, cfg, roleKind)
}

func isUntrustedLawEvent(evHash string, enforced, contested bool, ledger bio.LawLedger, cfg bio.ConfigV3, roleKind string) (bool, string) {
	if roleKind == "peer" {
		return true, "peer:law"
	}
	if !enforced {
		return true, "proposal"
	}
	if contested {
		return true, "proposal:contested-law"
	}
	ctrls := cfg.ActiveControllers()
	if len(ctrls) == 0 {
		return true, "told:agent"
	}
	if _, endorsed := cfg.ControllerEndorsements()[evHash]; endorsed && evHash != "" {
		return false, ""
	}
	var matched *bio.LawEventWrapper
	for i := range ledger.Events {
		if ledger.Events[i].EventHash == evHash && evHash != "" {
			matched = &ledger.Events[i]
			break
		}
	}
	if matched == nil || strings.TrimSpace(matched.Sig) == "" {
		return true, "told:agent"
	}
	by, _ := matched.Event["by"].(string)
	if ctrls[by] {
		return false, ""
	}
	if rev, isRev := cfg.ControllerRevoked()[by]; isRev && rev.HonoredSet[evHash] {
		return false, ""
	}
	return true, "proposal"
}

func spotlightLawLedger(nonce, entityID, roleKind string, cfg bio.ConfigV3, ledger bio.LawLedger, redactFn func(string) string) bio.LawLedger {
	out := ledger
	if len(ledger.Rules) == 0 {
		return out
	}
	out.Rules = make([]bio.StandingLaw, len(ledger.Rules))
	for i, r := range ledger.Rules {
		txt := r.Text
		if redactFn != nil {
			txt = redactFn(txt)
		}
		if untrusted, prov := isUntrustedLaw(r, ledger, cfg, roleKind); untrusted {
			r.Text = WrapSpotlighting(nonce, prov, entityID, txt)
		} else {
			r.Text = txt
		}
		out.Rules[i] = r
	}
	return out
}

// ensureClosedEnvelopes guarantees that budget-truncated Markdown text never
// leaves a half-emitted <<<SULA-BIO-DATA nonce=...>>> envelope without its
// matching closing delimiter.
func ensureClosedEnvelopes(text, nonce string) string {
	openTok := "<<<SULA-BIO-DATA nonce=" + nonce + " "
	closeTok := "<<<END-SULA-BIO-DATA nonce=" + nonce + ">>>"
	lastOpen := strings.LastIndex(text, openTok)
	if lastOpen < 0 {
		return text
	}
	if strings.Contains(text[lastOpen:], closeTok) {
		return text
	}
	// Trim back to the newline immediately preceding the truncated item.
	cut := strings.LastIndexByte(text[:lastOpen], '\n')
	if cut < 0 {
		return ""
	}
	return text[:cut+1]
}

// spotlightSessionsSectionInText wraps consecutive session bullet lines inside
// the "## Sessions" section in a single shared CSPRNG-nonce Spotlighting envelope
// so session metadata stays strictly isolated without repeating 135-byte
// delimiters on every bullet line.
func spotlightSessionsSectionInText(text, nonce, entityID, roleKind string) string {
	const heading = "## Sessions\n"
	idx := strings.Index(text, heading)
	if idx < 0 {
		return text
	}
	prov := sessionProvenance(roleKind)
	bodyStart := idx + len(heading)
	rest := text[bodyStart:]
	// Find next section heading starting with "## " or "\n## "
	endOffset := len(rest)
	if strings.HasPrefix(rest, "## ") {
		endOffset = 0
	} else if nextSec := strings.Index(rest, "\n## "); nextSec >= 0 {
		endOffset = nextSec + 1
	}
	secBody := rest[:endOffset]
	lines := strings.Split(secBody, "\n")
	var b strings.Builder
	var run []string
	flushRun := func() {
		if len(run) == 0 {
			return
		}
		b.WriteString(WrapSpotlighting(nonce, prov, entityID, strings.Join(run, "\n")))
		b.WriteByte('\n')
		run = run[:0]
	}
	for i, line := range lines {
		if strings.HasPrefix(line, "- ") {
			run = append(run, line)
			continue
		}
		flushRun()
		b.WriteString(line)
		if i < len(lines)-1 {
			b.WriteByte('\n')
		}
	}
	flushRun()
	return text[:bodyStart] + b.String() + rest[endOffset:]
}

// mergeAdjacentSpotlightingBlocks merges consecutive untrusted bullet items
// that share the exact same (provenance, entity) into a single outer CSPRNG-nonce
// Spotlighting envelope. Trusted items (lines without envelopes) and section
// headings are NEVER placed inside any envelope, and distinct provenances are
// NEVER mixed.
func mergeAdjacentSpotlightingBlocks(text, nonce string) string {
	if text == "" || nonce == "" {
		return text
	}
	openPrefix := "<<<SULA-BIO-DATA nonce=" + nonce + " "
	closeTok := "<<<END-SULA-BIO-DATA nonce=" + nonce + ">>>"
	if strings.Count(text, openPrefix) <= 1 {
		return text
	}

	type segment struct {
		wrapped bool
		prov    string
		eid     string
		text    string // unwrapped logical line (already escaped if wrapped)
	}

	var segs []segment
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		openIdx := strings.Index(line, openPrefix)
		if openIdx < 0 {
			segs = append(segs, segment{wrapped: false, text: line})
			continue
		}
		// Only merge inline-embedded envelopes on bullet lines (e.g. "- [told] <<<...>>>\nbody\n<<<END...>>> (ts)")
		// or standalone block envelopes. Find header end ">>>".
		hdrStart := openIdx + len(openPrefix)
		hdrEndRel := strings.Index(line[hdrStart:], ">>>")
		if hdrEndRel < 0 {
			segs = append(segs, segment{wrapped: false, text: line})
			continue
		}
		hdrAttrs := line[hdrStart : hdrStart+hdrEndRel]
		prov, eid := parseSpotlightingHeaderAttrs(hdrAttrs)
		if prov == "" || eid == "" {
			segs = append(segs, segment{wrapped: false, text: line})
			continue
		}
		prefix := line[:openIdx]
		// Collect body lines until closeTok.
		var bodyLines []string
		afterOpen := line[hdrStart+hdrEndRel+3:]
		if afterOpen != "" {
			bodyLines = append(bodyLines, afterOpen)
		}
		closed := false
		suffix := ""
		j := i + 1
		for ; j < len(lines); j++ {
			if cIdx := strings.Index(lines[j], closeTok); cIdx >= 0 {
				if cIdx > 0 {
					bodyLines = append(bodyLines, lines[j][:cIdx])
				}
				suffix = lines[j][cIdx+len(closeTok):]
				closed = true
				break
			}
			bodyLines = append(bodyLines, lines[j])
		}
		if !closed {
			// Leave unclosed block untouched for ensureClosedEnvelopes.
			segs = append(segs, segment{wrapped: false, text: strings.Join(lines[i:], "\n")})
			break
		}
		// Only merge if there are no additional nested delimiters in prefix/suffix.
		if strings.Contains(prefix, openPrefix) || strings.Contains(suffix, openPrefix) {
			segs = append(segs, segment{wrapped: false, text: strings.Join(lines[i:j+1], "\n")})
			i = j
			continue
		}
		// Reconstruct single logical item text cleanly; prefix/suffix are escaped defensively.
		combined := escapeSpotlightingBody(prefix) + strings.Join(bodyLines, "\n") + escapeSpotlightingBody(suffix)
		segs = append(segs, segment{wrapped: true, prov: prov, eid: eid, text: combined})
		i = j
	}

	var out []string
	for i := 0; i < len(segs); {
		if !segs[i].wrapped {
			out = append(out, segs[i].text)
			i++
			continue
		}
		j := i + 1
		for j < len(segs) && segs[j].wrapped && segs[j].prov == segs[i].prov && segs[j].eid == segs[i].eid {
			j++
		}
		var group []string
		for k := i; k < j; k++ {
			group = append(group, segs[k].text)
		}
		// Body inside group is already invisible-Unicode normalized & delimiter-escaped,
		// pass through WrapSpotlighting-equivalent framing (re-normalizing is idempotent
		// on already-escaped ASCII except avoid double-escaping \u003c).
		body := strings.TrimRight(strings.Join(group, "\n"), "\n")
		out = append(out, fmt.Sprintf("<<<SULA-BIO-DATA nonce=%s provenance=%s entity=%s>>>\n%s\n<<<END-SULA-BIO-DATA nonce=%s>>>",
			nonce, segs[i].prov, segs[i].eid, body, nonce))
		i = j
	}
	return strings.Join(out, "\n")
}

func parseSpotlightingHeaderAttrs(attrs string) (prov, eid string) {
	for _, field := range strings.Fields(attrs) {
		if v, ok := strings.CutPrefix(field, "provenance="); ok {
			prov = sanitizeSpotlightingAttr(v)
		} else if v, ok := strings.CutPrefix(field, "entity="); ok {
			eid = sanitizeSpotlightingAttr(v)
		}
	}
	return prov, eid
}

// spotlightDescribeEntries clones entries and redacts+wraps untrusted entry
// titles individually so Describe/Brief never merge trusted told:human✓ lines
// and untrusted told:agent lines into one shared envelope.
func spotlightDescribeEntries(nonce, entityID, roleKind string, hasCtrl bool, entries []bio.EntryV3, redactFn func(string) string) []bio.EntryV3 {
	out := make([]bio.EntryV3, len(entries))
	copy(out, entries)

	// When a ledger has many entries, Describe/DescribeFull only renders titles
	// from recent entries (top 20 by event time), due reviews (ReviewAt != "",
	// top 8 earliest), ethos (top 6 by event time), and grain (top 6 by event
	// time). Restricting regex redaction + Spotlighting wrapping to a strict
	// bounded superset avoids O(N) regex work across 30k+ state/grain titles.
	var need map[int]bool
	if len(entries) > 64 {
		need = make(map[int]bool, 128)
		type recIdx struct {
			i  int
			ts string
		}
		rankKey := func(e bio.EntryV3) string {
			if e.EventTime.Precision != "unknown" && e.EventTime.Time != "" {
				return e.EventTime.Time
			}
			return e.RecordedAt
		}
		ranked := make([]recIdx, 0, len(entries))
		var ethosRanked []recIdx
		var grainRanked []recIdx
		var dueRanked []recIdx
		for i, e := range entries {
			if e.Erased || e.Kind == "observation" {
				continue
			}
			rk := rankKey(e)
			ranked = append(ranked, recIdx{i: i, ts: rk})
			if e.ReviewAt != "" {
				dueRanked = append(dueRanked, recIdx{i: i, ts: e.ReviewAt})
			}
			if e.EffectiveTemporalLaw() == "grain" {
				if e.Kind == "ethos" {
					ethosRanked = append(ethosRanked, recIdx{i: i, ts: rk})
				} else {
					grainRanked = append(grainRanked, recIdx{i: i, ts: rk})
				}
			}
		}
		markTopDesc := func(list []recIdx, capN int) {
			if len(list) > capN {
				slices.SortFunc(list, func(a, b recIdx) int {
					if n := strings.Compare(b.ts, a.ts); n != 0 {
						return n
					}
					return strings.Compare(entries[a.i].ID, entries[b.i].ID)
				})
				list = list[:capN]
			}
			for _, item := range list {
				need[item.i] = true
			}
		}
		markTopDesc(ranked, 64)
		markTopDesc(ethosRanked, 32)
		markTopDesc(grainRanked, 32)
		if len(dueRanked) > 64 {
			slices.SortFunc(dueRanked, func(a, b recIdx) int {
				if n := strings.Compare(a.ts, b.ts); n != 0 {
					return n
				}
				return strings.Compare(entries[a.i].ID, entries[b.i].ID)
			})
			dueRanked = dueRanked[:64]
		}
		for _, item := range dueRanked {
			need[item.i] = true
		}
	}

	for i := range out {
		if need != nil && !need[i] {
			continue
		}
		e := out[i]
		title := e.Title
		if redactFn != nil {
			title = redactFn(title)
		}
		if IsUntrustedProvenanceWithGovernance(e.Provenance, e.SourceType, roleKind, hasCtrl) {
			prov := effectiveEntryProvenance(e, roleKind)
			e.Title = WrapSpotlighting(nonce, prov, entityID, title)
		} else {
			e.Title = title
		}
		out[i] = e
	}
	return out
}

func spotlightLiveSample(nonce, entityID, roleKind string, sample observe.Sample) observe.Sample {
	prov := "observed"
	if roleKind == "peer" {
		prov = "peer:observed"
	}
	out := sample
	if len(sample.Groups) > 0 {
		out.Groups = make(map[string]observe.Group, len(sample.Groups))
		for gName, g := range sample.Groups {
			ng := g
			if len(g.Values) > 0 {
				ng.Values = make(map[string]string, len(g.Values))
				for k, v := range g.Values {
					if v != "" {
						ng.Values[k] = WrapSpotlighting(nonce, prov, entityID, v)
					} else {
						ng.Values[k] = v
					}
				}
			}
			out.Groups[gName] = ng
		}
	}
	if len(sample.Transient) > 0 {
		out.Transient = make(map[string]string, len(sample.Transient))
		for k, v := range sample.Transient {
			if v != "" {
				out.Transient[k] = WrapSpotlighting(nonce, prov, entityID, v)
			} else {
				out.Transient[k] = v
			}
		}
	}
	return out
}

func spotlightCardText(nonce, entityID, roleKind string, hasCtrl bool, text, cardProv string) string {
	if text == "" {
		return ""
	}
	prov := cardProv
	if prov == "" {
		prov = "told:agent"
	}
	if roleKind == "peer" || IsUntrustedProvenanceWithGovernance(prov, prov, roleKind, hasCtrl) {
		if roleKind == "peer" && !strings.HasPrefix(prov, "peer:") {
			prov = "peer:" + prov
		}
		return WrapSpotlighting(nonce, prov, entityID, text)
	}
	clean, _ := bio.NormalizeInvisibleUnicode(text)
	return clean
}

func spotlightRecallPage(nonce, entityID, roleKind string, hasCtrl bool, page *bio.RecallPage) {
	if page == nil {
		return
	}
	sessProv := sessionProvenance(roleKind)
	for i := range page.SlotCards {
		prov := ""
		if i < len(page.SlotCardProvenances) {
			prov = page.SlotCardProvenances[i]
		}
		page.SlotCards[i] = spotlightCardText(nonce, entityID, roleKind, hasCtrl, page.SlotCards[i], prov)
	}
	for i := range page.PremiseMirrors {
		prov := ""
		if i < len(page.PremiseMirrorProvenances) {
			prov = page.PremiseMirrorProvenances[i]
		}
		page.PremiseMirrors[i] = spotlightCardText(nonce, entityID, roleKind, hasCtrl, page.PremiseMirrors[i], prov)
	}
	for i := range page.Entries {
		e := &page.Entries[i]
		prov := effectiveEntryProvenance(e.EntryV3, roleKind)
		if IsUntrustedProvenanceWithGovernance(e.Provenance, e.SourceType, roleKind, hasCtrl) {
			e.Title = WrapSpotlighting(nonce, prov, entityID, e.Title)
			if e.Body != "" {
				e.Body = WrapSpotlighting(nonce, prov, entityID, e.Body)
			}
			if e.SubjectKey != "" {
				e.SubjectKey = WrapSpotlighting(nonce, prov, entityID, e.SubjectKey)
			}
			e.Quotes = wrapStringSlice(nonce, prov, entityID, e.Quotes)
			e.Tags = wrapStringSlice(nonce, prov, entityID, e.Tags)
			e.Concepts = wrapStringSlice(nonce, prov, entityID, e.Concepts)
			e.Anchors = wrapStringSlice(nonce, prov, entityID, e.Anchors)
		}
	}
	for i := range page.SessionHints {
		sh := &page.SessionHints[i]
		if sh.Snippet != "" {
			sh.Snippet = WrapSpotlighting(nonce, sessProv, entityID, sh.Snippet)
		}
		if sh.Title != "" {
			sh.Title = WrapSpotlighting(nonce, sessProv, entityID, sh.Title)
		}
	}
	for i := range page.SessionHits {
		sh := &page.SessionHits[i]
		if sh.Snippet != "" {
			sh.Snippet = WrapSpotlighting(nonce, sessProv, entityID, sh.Snippet)
		}
		if sh.Title != "" {
			sh.Title = WrapSpotlighting(nonce, sessProv, entityID, sh.Title)
		}
		for j := range sh.Context {
			if sh.Context[j].Content != "" {
				sh.Context[j].Content = WrapSpotlighting(nonce, sessProv, entityID, sh.Context[j].Content)
			}
		}
	}
}

func spotlightSessionShow(nonce, entityID, roleKind string, res *bio.SessionShowResult) {
	if res == nil {
		return
	}
	sessProv := sessionProvenance(roleKind)
	if res.Session != nil && res.Session.Title != "" {
		res.Session.Title = WrapSpotlighting(nonce, sessProv, entityID, res.Session.Title)
	}
	for i := range res.Sessions {
		if res.Sessions[i].Title != "" {
			res.Sessions[i].Title = WrapSpotlighting(nonce, sessProv, entityID, res.Sessions[i].Title)
		}
	}
	for i := range res.Turns {
		if res.Turns[i].Title != "" {
			res.Turns[i].Title = WrapSpotlighting(nonce, sessProv, entityID, res.Turns[i].Title)
		}
		if res.Turns[i].Content != "" {
			res.Turns[i].Content = WrapSpotlighting(nonce, sessProv, entityID, res.Turns[i].Content)
		}
		if res.Turns[i].Summary != "" {
			res.Turns[i].Summary = WrapSpotlighting(nonce, sessProv, entityID, res.Turns[i].Summary)
		}
		res.Turns[i].Tags = wrapStringSlice(nonce, sessProv, entityID, res.Turns[i].Tags)
	}
}

func spotlightSessionSearch(nonce, defaultEntityID, roleKind string, page *bio.SessionSearchPage) {
	if page == nil {
		return
	}
	sessProv := sessionProvenance(roleKind)
	for i := range page.Hits {
		eid := defaultEntityID
		if eid == "" {
			eid = page.Hits[i].EntityHandle
		}
		if page.Hits[i].Title != "" {
			page.Hits[i].Title = WrapSpotlighting(nonce, sessProv, eid, page.Hits[i].Title)
		}
		if page.Hits[i].Snippet != "" {
			page.Hits[i].Snippet = WrapSpotlighting(nonce, sessProv, eid, page.Hits[i].Snippet)
		}
		for j := range page.Hits[i].Context {
			if page.Hits[i].Context[j].Content != "" {
				page.Hits[i].Context[j].Content = WrapSpotlighting(nonce, sessProv, eid, page.Hits[i].Context[j].Content)
			}
		}
	}
}

func buildEntryProvMap(entries []bio.EntryV3, roleKind string) (untrusted map[string]string) {
	return buildEntryProvMapWithGovernance(entries, roleKind, false)
}

func buildEntryProvMapWithGovernance(entries []bio.EntryV3, roleKind string, hasCtrl bool) (untrusted map[string]string) {
	untrusted = make(map[string]string, len(entries))
	for _, e := range entries {
		if IsUntrustedProvenanceWithGovernance(e.Provenance, e.SourceType, roleKind, hasCtrl) {
			untrusted[e.ID] = effectiveEntryProvenance(e, roleKind)
		}
	}
	return untrusted
}

func spotlightTraceResult(nonce, entityID, roleKind string, cfg bio.ConfigV3, entries []bio.EntryV3, laws bio.LawLedger, res *bio.TraceResult) {
	if res == nil {
		return
	}
	hasCtrl := len(cfg.ActiveControllers()) > 0
	sessProv := sessionProvenance(roleKind)
	untrustedByID := buildEntryProvMapWithGovernance(entries, roleKind, hasCtrl)

	if res.Entry != nil && IsUntrustedProvenanceWithGovernance(res.Entry.Provenance, res.Entry.SourceType, roleKind, hasCtrl) {
		prov := effectiveEntryProvenance(res.Entry.EntryV3, roleKind)
		res.Entry.Title = WrapSpotlighting(nonce, prov, entityID, res.Entry.Title)
		if res.Entry.Body != "" {
			res.Entry.Body = WrapSpotlighting(nonce, prov, entityID, res.Entry.Body)
		}
		if res.Entry.SubjectKey != "" {
			res.Entry.SubjectKey = WrapSpotlighting(nonce, prov, entityID, res.Entry.SubjectKey)
		}
		res.Entry.Quotes = wrapStringSlice(nonce, prov, entityID, res.Entry.Quotes)
		res.Entry.Tags = wrapStringSlice(nonce, prov, entityID, res.Entry.Tags)
		res.Entry.Concepts = wrapStringSlice(nonce, prov, entityID, res.Entry.Concepts)
		res.Entry.Anchors = wrapStringSlice(nonce, prov, entityID, res.Entry.Anchors)
	}

	wrapSummary := func(s *bio.TraceEntrySummary) {
		if s == nil || s.Title == "" {
			return
		}
		if prov, ok := untrustedByID[s.ID]; ok {
			s.Title = WrapSpotlighting(nonce, prov, entityID, s.Title)
			return
		}
		if IsUntrustedProvenanceWithGovernance("", s.SourceType, roleKind, hasCtrl) {
			prov := s.SourceType
			if prov == "" {
				prov = "told:agent"
			}
			if roleKind == "peer" && !strings.HasPrefix(prov, "peer:") {
				prov = "peer:" + prov
			}
			s.Title = WrapSpotlighting(nonce, prov, entityID, s.Title)
		}
	}
	for i := range res.Predecessors {
		wrapSummary(&res.Predecessors[i])
	}
	for i := range res.Successors {
		wrapSummary(&res.Successors[i])
	}
	for i := range res.AdditionalParents {
		wrapSummary(&res.AdditionalParents[i])
	}
	for i := range res.ConflictsWith {
		wrapSummary(&res.ConflictsWith[i])
	}
	for i := range res.Resolves {
		wrapSummary(&res.Resolves[i])
	}
	for i := range res.ResolvedBy {
		wrapSummary(&res.ResolvedBy[i])
	}
	for i := range res.Annotations {
		wrapSummary(&res.Annotations[i])
	}
	wrapSummary(res.Annotates)
	for i := range res.EvidenceEntries {
		wrapSummary(&res.EvidenceEntries[i])
	}
	for i := range res.ReferencedBy {
		wrapSummary(&res.ReferencedBy[i])
	}
	for i := range res.DerivedEntries {
		wrapSummary(&res.DerivedEntries[i])
	}
	for i := range res.SourceEntries {
		wrapSummary(&res.SourceEntries[i])
	}
	for i := range res.MentionedBy {
		wrapSummary(&res.MentionedBy[i])
	}
	for i := range res.RelatedEntries {
		wrapSummary(&res.RelatedEntries[i])
	}
	if res.Law != nil && len(res.Law.Texts) > 0 {
		untrusted := false
		prov := ""
		switch {
		case roleKind == "peer":
			untrusted, prov = true, "peer:law"
		case !res.Law.Enforced:
			untrusted, prov = true, "proposal"
		case res.Law.Status == "contested":
			untrusted, prov = true, "proposal:contested-law"
		case len(res.Law.Heads) == 0:
			untrusted, prov = true, "told:agent"
		default:
			for _, head := range res.Law.Heads {
				if bad, p := isUntrustedLawEvent(head, true, false, laws, cfg, roleKind); bad {
					untrusted, prov = true, p
					break
				}
			}
		}
		if untrusted {
			res.Law.Texts = wrapStringSlice(nonce, prov, entityID, res.Law.Texts)
		}
	}
	for i := range res.LawEvents {
		ev := &res.LawEvents[i]
		isContestedHead := res.Law != nil && res.Law.Status == "contested" && slices.Contains(res.Law.Heads, ev.EventHash)
		if untrusted, prov := isUntrustedLawEvent(ev.EventHash, ev.Enforced, isContestedHead, laws, cfg, roleKind); untrusted {
			if ev.Text != "" {
				ev.Text = WrapSpotlighting(nonce, prov, entityID, ev.Text)
			}
			if ev.Why != "" {
				ev.Why = WrapSpotlighting(nonce, prov, entityID, ev.Why)
			}
		}
	}
	for i := range res.RelatedLaws {
		if untrusted, prov := isUntrustedLaw(res.RelatedLaws[i], laws, cfg, roleKind); untrusted && res.RelatedLaws[i].Text != "" {
			res.RelatedLaws[i].Text = WrapSpotlighting(nonce, prov, entityID, res.RelatedLaws[i].Text)
		}
	}
	if res.Session != nil && res.Session.Title != "" {
		res.Session.Title = WrapSpotlighting(nonce, sessProv, entityID, res.Session.Title)
	}
	wrapSessEv := func(ev *bio.TraceSessionEvidence) {
		if ev.Title != "" {
			ev.Title = WrapSpotlighting(nonce, sessProv, entityID, ev.Title)
		}
		if len(ev.Turns) > 0 {
			// Clone turns slice before wrapping so aliased slices are never double-wrapped (SPEC-1.0 §9.4).
			cloned := slices.Clone(ev.Turns)
			for j := range cloned {
				if cloned[j].Content != "" {
					cloned[j].Content = WrapSpotlighting(nonce, sessProv, entityID, cloned[j].Content)
				}
			}
			ev.Turns = cloned
		}
	}
	wrappedByRef := make(map[string]bio.TraceSessionEvidence, len(res.SessionEvidence))
	for i := range res.SessionEvidence {
		wrapSessEv(&res.SessionEvidence[i])
		if res.SessionEvidence[i].Ref != "" {
			wrappedByRef[res.SessionEvidence[i].Ref] = res.SessionEvidence[i]
		}
	}
	for i := range res.DirectSessionEvidence {
		if w, ok := wrappedByRef[res.DirectSessionEvidence[i].Ref]; ok {
			res.DirectSessionEvidence[i] = w
		} else {
			wrapSessEv(&res.DirectSessionEvidence[i])
		}
	}
	for i := range res.ViaEntrySessionEvidence {
		if w, ok := wrappedByRef[res.ViaEntrySessionEvidence[i].Ref]; ok {
			res.ViaEntrySessionEvidence[i] = w
		} else {
			wrapSessEv(&res.ViaEntrySessionEvidence[i])
		}
	}
	for i := range res.SessionTurns {
		if res.SessionTurns[i].Content != "" {
			res.SessionTurns[i].Content = WrapSpotlighting(nonce, sessProv, entityID, res.SessionTurns[i].Content)
		}
	}
	for i := range res.SuggestedSessions {
		if res.SuggestedSessions[i].Title != "" {
			res.SuggestedSessions[i].Title = WrapSpotlighting(nonce, sessProv, entityID, res.SuggestedSessions[i].Title)
		}
		if res.SuggestedSessions[i].Snippet != "" {
			res.SuggestedSessions[i].Snippet = WrapSpotlighting(nonce, sessProv, entityID, res.SuggestedSessions[i].Snippet)
		}
		for j := range res.SuggestedSessions[i].Context {
			if res.SuggestedSessions[i].Context[j].Content != "" {
				res.SuggestedSessions[i].Context[j].Content = WrapSpotlighting(nonce, sessProv, entityID, res.SuggestedSessions[i].Context[j].Content)
			}
		}
	}
}

func spotlightAssociateResult(nonce, entityID, roleKind string, hasCtrl bool, res *bio.AssociateResult) {
	if res == nil || res.Quiet {
		return
	}
	anyWrapped := false
	for i := range res.SlotCards {
		prov := ""
		if i < len(res.SlotCardProvenances) {
			prov = res.SlotCardProvenances[i]
		}
		wrapped := spotlightCardText(nonce, entityID, roleKind, hasCtrl, res.SlotCards[i], prov)
		if wrapped != res.SlotCards[i] {
			anyWrapped = true
		}
		res.SlotCards[i] = wrapped
	}
	for i := range res.PremiseMirrors {
		prov := ""
		if i < len(res.PremiseMirrorProvenances) {
			prov = res.PremiseMirrorProvenances[i]
		}
		wrapped := spotlightCardText(nonce, entityID, roleKind, hasCtrl, res.PremiseMirrors[i], prov)
		if wrapped != res.PremiseMirrors[i] {
			anyWrapped = true
		}
		res.PremiseMirrors[i] = wrapped
	}
	if res.MirrorLine != "" {
		wrapped := spotlightCardText(nonce, entityID, roleKind, hasCtrl, res.MirrorLine, res.MirrorLineProvenance)
		if wrapped != res.MirrorLine {
			anyWrapped = true
		}
		res.MirrorLine = wrapped
	}
	for i := range res.NearCrossLines {
		prov := "told:agent"
		if i < len(res.NearCrossProvenances) && res.NearCrossProvenances[i] != "" {
			prov = res.NearCrossProvenances[i]
		}
		wrapped := spotlightCardText(nonce, entityID, roleKind, hasCtrl, res.NearCrossLines[i], prov)
		if wrapped != res.NearCrossLines[i] {
			anyWrapped = true
		}
		res.NearCrossLines[i] = wrapped
	}
	for i := range res.Items {
		it := &res.Items[i]
		prov := it.Provenance
		if it.Kind == "session" {
			prov = "sessions/"
		}
		if roleKind == "peer" || it.Kind == "session" || IsUntrustedProvenanceWithGovernance(prov, it.SourceType, roleKind, hasCtrl) {
			if prov == "" {
				prov = "told:agent"
			}
			if roleKind == "peer" && !strings.HasPrefix(prov, "peer:") {
				prov = "peer:" + prov
			}
			if it.Title != "" {
				it.Title = WrapSpotlighting(nonce, prov, entityID, it.Title)
			}
			if it.Snippet != "" {
				it.Snippet = WrapSpotlighting(nonce, prov, entityID, it.Snippet)
			}
			anyWrapped = true
		}
	}
	if !anyWrapped {
		return
	}
	if roleKind == "peer" {
		if res.Text != "" {
			res.Text = WrapSpotlighting(nonce, "peer:told:agent", entityID, res.Text)
		}
		return
	}
	// Rebuild res.Text per-item so trusted and untrusted associations are never
	// merged into a single shared block where an untrusted item can spoof a trusted one.
	var b strings.Builder
	for _, card := range res.SlotCards {
		b.WriteString(card)
		b.WriteByte('\n')
	}
	if len(res.SlotCards) == 0 {
		for _, pm := range res.PremiseMirrors {
			b.WriteString(pm)
			b.WriteByte('\n')
		}
	}
	fmt.Fprintf(&b, "## Associations (%d)\n", len(res.Items))
	for _, it := range res.Items {
		label := it.Title
		if label == "" {
			label = it.Snippet
		}
		if label != "" {
			fmt.Fprintf(&b, "- [%s] %s %s\n", it.Kind, it.Ref, label)
		} else {
			fmt.Fprintf(&b, "- [%s] %s\n", it.Kind, it.Ref)
		}
		if it.Snippet != "" && it.Snippet != label {
			fmt.Fprintf(&b, "  %s\n", it.Snippet)
		}
	}
	if res.MirrorLine != "" {
		b.WriteString(res.MirrorLine)
		b.WriteByte('\n')
	}
	for _, ncl := range res.NearCrossLines {
		b.WriteString(ncl)
		b.WriteByte('\n')
	}
	res.Text = b.String()
}

type provVerdict uint8

const (
	provUnknown provVerdict = iota // zero value MUST remain unknown (fail closed)
	provTrusted
	provUntrusted
)

// worldSpotlightIDs collects every entry ID referenced anywhere in snap so
// provenance lookup never misses 3rd+ conflict members, FoldedInto targets,
// or Topics/Grain claims.
func worldSpotlightIDs(snap bio.WorldSnapshot) map[string]struct{} {
	need := make(map[string]struct{}, len(snap.Contested)*3+len(snap.DueReviews)*2+len(snap.Grain))
	add := func(id string) {
		if id != "" {
			need[id] = struct{}{}
		}
	}
	for _, cf := range snap.Contested {
		add(cf.EntryA)
		add(cf.EntryB)
		for _, eid := range cf.Entries {
			add(eid)
		}
	}
	for _, dr := range snap.DueReviews {
		add(dr.ID)
		add(dr.FoldedInto)
	}
	for _, ts := range snap.Topics {
		for _, c := range ts.Claims {
			add(c.ID)
		}
	}
	for _, c := range snap.Grain {
		add(c.ID)
	}
	// Focus references: include any entry-shaped anchor refs (e.g. "entry:k-...")
	// in case future focus fields surface entry references directly.
	for _, ha := range snap.Focus.HotAnchors {
		if id, ok := strings.CutPrefix(ha.Anchor, "entry:"); ok {
			add(id)
		}
	}
	return need
}

func needsSpotlight(v map[string]provVerdict, id string) bool {
	return v[id] != provTrusted
}

func buildWorldProvVerdicts(entries []bio.EntryV3, snap bio.WorldSnapshot, roleKind string, hasCtrl bool) (map[string]provVerdict, map[string]string) {
	need := worldSpotlightIDs(snap)
	verdicts := make(map[string]provVerdict, len(need))
	untrustedProv := make(map[string]string)

	recordVerdict := func(id, prov, src string) {
		if id == "" {
			return
		}
		if _, wanted := need[id]; !wanted {
			return
		}
		if IsUntrustedProvenanceWithGovernance(prov, src, roleKind, hasCtrl) {
			// provUntrusted always takes precedence over provTrusted on duplicate IDs.
			verdicts[id] = provUntrusted
			p := prov
			if p == "" {
				p = src
			}
			if p == "" {
				p = "told:agent"
			}
			if roleKind == "peer" && !strings.HasPrefix(p, "peer:") {
				p = "peer:" + p
			}
			if _, exists := untrustedProv[id]; !exists {
				untrustedProv[id] = p
			}
		} else if verdicts[id] == provUnknown {
			verdicts[id] = provTrusted
		}
	}

	for _, e := range entries {
		if _, wanted := need[e.ID]; !wanted {
			continue
		}
		if IsUntrustedProvenanceWithGovernance(e.Provenance, e.SourceType, roleKind, hasCtrl) {
			verdicts[e.ID] = provUntrusted
			if _, exists := untrustedProv[e.ID]; !exists {
				untrustedProv[e.ID] = effectiveEntryProvenance(e, roleKind)
			}
		} else if verdicts[e.ID] == provUnknown {
			verdicts[e.ID] = provTrusted
		}
	}
	// Also inspect claims already materialized on snap in case entries wasn't supplied.
	for _, ts := range snap.Topics {
		for _, c := range ts.Claims {
			recordVerdict(c.ID, c.Provenance, c.SourceType)
		}
	}
	for _, c := range snap.Grain {
		recordVerdict(c.ID, c.Provenance, c.SourceType)
	}
	return verdicts, untrustedProv
}

func spotlightWorldSnapshot(nonce, entityID, roleKind string, cfg bio.ConfigV3, entries []bio.EntryV3, laws bio.LawLedger, budget int, cursorTok string, snap *bio.WorldSnapshot) {
	if snap == nil {
		return
	}
	hasCtrl := len(cfg.ActiveControllers()) > 0
	sessProv := sessionProvenance(roleKind)
	verdicts, untrustedProv := buildWorldProvVerdicts(entries, *snap, roleKind, hasCtrl)

	entryProvIfUntrusted := func(id string) (string, bool) {
		if roleKind == "peer" {
			if id != "" {
				if prov, ok := untrustedProv[id]; ok {
					return prov, true
				}
			}
			return "peer:told:agent", true
		}
		// Fail closed: empty, unknown (provUnknown), and untrusted IDs all require Spotlighting.
		if id == "" {
			return "told:agent", true
		}
		if needsSpotlight(verdicts, id) {
			if prov, ok := untrustedProv[id]; ok {
				return prov, true
			}
			return "told:agent", true
		}
		return "", false
	}

	// Capture unwrapped session titles before wrapping struct fields so text
	// rendering can clip raw text before wrapping (never clipping delimiters).
	rawSessLabels := make([]string, len(snap.Focus.RecentSessions))
	for i, ss := range snap.Focus.RecentSessions {
		lbl := ss.Title
		if lbl == "" {
			lbl = ss.Topic
		}
		if lbl == "" {
			lbl = "(untitled)"
		}
		rawSessLabels[i] = bio.LimitUTF8(lbl, 64)
	}

	// Track anchors/concepts/subjects originating from untrusted entries ONLY for
	// anchors actually present in Focus.HotAnchors (<= 10 items) so own-ledger
	// Focus.HotAnchors never repeats untrusted data unwrapped (P1-12) without
	// allocating an O(N) anchor map across 30k entries.
	untrustedAnchorProv := map[string]string{}
	hotNeed := make(map[string]bool, len(snap.Focus.HotAnchors))
	for _, ha := range snap.Focus.HotAnchors {
		hotNeed[ha.Anchor] = true
	}
	if len(hotNeed) > 0 {
		for _, e := range entries {
			if !IsUntrustedProvenanceWithGovernance(e.Provenance, e.SourceType, roleKind, hasCtrl) {
				continue
			}
			prov := effectiveEntryProvenance(e, roleKind)
			for _, c := range e.Concepts {
				if c != "" {
					k := "concept:" + c
					if hotNeed[k] {
						untrustedAnchorProv[k] = prov
					}
				}
			}
			for _, a := range e.Anchors {
				if a != "" && hotNeed[a] {
					untrustedAnchorProv[a] = prov
				}
			}
			if e.SubjectKey != "" {
				k := "subject:" + e.SubjectKey
				if hotNeed[k] {
					untrustedAnchorProv[k] = prov
				}
			}
			if e.KeyGiven != "" {
				k := "subject:" + e.KeyGiven
				if hotNeed[k] {
					untrustedAnchorProv[k] = prov
				}
			}
			if len(untrustedAnchorProv) == len(hotNeed) {
				break
			}
		}
	}

	wrapClaim := func(c *bio.WorldClaim) {
		prov, bad := entryProvIfUntrusted(c.ID)
		if !bad {
			p := c.Provenance
			if p == "" {
				p = c.SourceType
			}
			if IsUntrustedProvenanceWithGovernance(p, c.SourceType, roleKind, hasCtrl) {
				if p == "" {
					p = "told:agent"
				}
				if roleKind == "peer" && !strings.HasPrefix(p, "peer:") {
					p = "peer:" + p
				}
				prov, bad = p, true
			}
		}
		if bad {
			if c.Title != "" {
				c.Title = WrapSpotlighting(nonce, prov, entityID, c.Title)
			}
			if c.Summary != "" {
				c.Summary = WrapSpotlighting(nonce, prov, entityID, c.Summary)
			}
			if c.SubjectKey != "" {
				c.SubjectKey = WrapSpotlighting(nonce, prov, entityID, c.SubjectKey)
			}
			c.Concepts = wrapStringSlice(nonce, prov, entityID, c.Concepts)
			c.Anchors = wrapStringSlice(nonce, prov, entityID, c.Anchors)
			// P1-12: Wrap EvidenceRefs, Model, Harness, and ActorRole on untrusted/peer claims.
			c.EvidenceRefs = wrapStringSlice(nonce, prov, entityID, c.EvidenceRefs)
			if c.Model != "" {
				c.Model = WrapSpotlighting(nonce, prov, entityID, c.Model)
			}
			if c.Harness != "" {
				c.Harness = WrapSpotlighting(nonce, prov, entityID, c.Harness)
			}
			if c.ActorRole != "" {
				c.ActorRole = WrapSpotlighting(nonce, prov, entityID, c.ActorRole)
			}
		}
	}
	for i := range snap.Topics {
		for j := range snap.Topics[i].Claims {
			wrapClaim(&snap.Topics[i].Claims[j])
		}
	}
	for i := range snap.Grain {
		wrapClaim(&snap.Grain[i])
	}
	for i := range snap.Contested {
		cf := &snap.Contested[i]
		if prov, bad := entryProvIfUntrusted(cf.EntryA); bad && cf.TitleA != "" {
			cf.TitleA = WrapSpotlighting(nonce, prov, entityID, cf.TitleA)
		}
		if cf.TitleB != "" {
			if prov, bad := entryProvIfUntrusted(cf.EntryB); bad {
				cf.TitleB = WrapSpotlighting(nonce, prov, entityID, cf.TitleB)
			}
		}
		// Check ALL conflict group members (EntryA, EntryB, and 3rd+ Entries[*])
		// so a 3-way+ conflict with an untrusted third member never leaks unwrapped subject/key.
		var conflictBadProv string
		conflictBad := false
		if prov, bad := entryProvIfUntrusted(cf.EntryA); bad {
			conflictBadProv, conflictBad = prov, true
		} else if cf.EntryB != "" {
			if prov, bad := entryProvIfUntrusted(cf.EntryB); bad {
				conflictBadProv, conflictBad = prov, true
			}
		}
		if !conflictBad {
			for _, eid := range cf.Entries {
				if prov, bad := entryProvIfUntrusted(eid); bad {
					conflictBadProv, conflictBad = prov, true
					break
				}
			}
		}
		if conflictBad {
			if cf.Subject != "" {
				cf.Subject = WrapSpotlighting(nonce, conflictBadProv, entityID, cf.Subject)
			}
			if cf.Key != "" {
				cf.Key = WrapSpotlighting(nonce, conflictBadProv, entityID, cf.Key)
			}
		}
	}
	for i := range snap.ContestedLaws {
		prov := "proposal:contested-law"
		if roleKind == "peer" {
			prov = "peer:contested-law"
		}
		snap.ContestedLaws[i].Texts = wrapStringSlice(nonce, prov, entityID, snap.ContestedLaws[i].Texts)
	}
	for sc, rules := range snap.LawsByScope {
		cloned := make([]bio.StandingLaw, len(rules))
		for i, r := range rules {
			if untrusted, prov := isUntrustedLaw(r, laws, cfg, roleKind); untrusted && r.Text != "" {
				r.Text = WrapSpotlighting(nonce, prov, entityID, r.Text)
			}
			cloned[i] = r
		}
		snap.LawsByScope[sc] = cloned
	}
	for i := range snap.DueReviews {
		if prov, bad := entryProvIfUntrusted(snap.DueReviews[i].ID); bad {
			if snap.DueReviews[i].Title != "" {
				snap.DueReviews[i].Title = WrapSpotlighting(nonce, prov, entityID, snap.DueReviews[i].Title)
			}
			if snap.DueReviews[i].SubjectKey != "" {
				snap.DueReviews[i].SubjectKey = WrapSpotlighting(nonce, prov, entityID, snap.DueReviews[i].SubjectKey)
			}
		}
	}
	for i := range snap.Focus.RecentSessions {
		if snap.Focus.RecentSessions[i].Title != "" {
			snap.Focus.RecentSessions[i].Title = WrapSpotlighting(nonce, sessProv, entityID, snap.Focus.RecentSessions[i].Title)
		}
	}
	if roleKind == "peer" {
		for i := range snap.Focus.HotAnchors {
			if snap.Focus.HotAnchors[i].Anchor != "" {
				snap.Focus.HotAnchors[i].Anchor = WrapSpotlighting(nonce, "peer:anchor", entityID, snap.Focus.HotAnchors[i].Anchor)
			}
		}
		if snap.DisplayName != "" {
			snap.DisplayName = WrapSpotlighting(nonce, "peer:meta", entityID, snap.DisplayName)
		}
		if snap.GitBanner != "" {
			snap.GitBanner = WrapSpotlighting(nonce, "peer:meta", entityID, snap.GitBanner)
		}
		if snap.IdentityBanner != "" {
			snap.IdentityBanner = WrapSpotlighting(nonce, "peer:meta", entityID, snap.IdentityBanner)
		}
		snap.Warnings = wrapStringSlice(nonce, "peer:meta", entityID, snap.Warnings)
	} else {
		// Normalize own-ledger metadata & anchors for invisible Unicode controls.
		snap.DisplayName, _ = bio.NormalizeInvisibleUnicode(snap.DisplayName)
		for i := range snap.Focus.HotAnchors {
			snap.Focus.HotAnchors[i].Anchor, _ = bio.NormalizeInvisibleUnicode(snap.Focus.HotAnchors[i].Anchor)
		}
	}

	// Render snap.Text with per-item Spotlighting (never merging trusted
	// told:human✓ lines and untrusted lines into a shared outer envelope).
	if roleKind == "peer" {
		if snap.Text != "" {
			snap.Text = WrapSpotlighting(nonce, "peer:told:agent", entityID, snap.Text)
		}
		return
	}
	snap.Text = renderSpotlightedWorldText(nonce, entityID, sessProv, snap, rawSessLabels, budget, cursorTok)
}

func renderSpotlightedWorldText(nonce, entityID, sessProv string, w *bio.WorldSnapshot, rawSessLabels []string, budget int, cursorTok string) string {
	if budget <= 0 {
		budget = 4096
	}
	cur, hasCur := bio.DecodeWorldCursor(cursorTok)
	var out strings.Builder
	if w.GitBanner != "" {
		out.WriteString(w.GitBanner + "\n")
	}
	if w.IdentityBanner != "" {
		out.WriteString(w.IdentityBanner + "\n")
	}
	fmt.Fprintf(&out, "# World: %s (%s)\n", w.DisplayName, w.EntityKind)
	fmt.Fprintf(&out, "active: %d · folded: %d · contested: %d · index: %s\n",
		w.TotalActive, w.TotalFolded, len(w.Contested)+len(w.ContestedLaws), w.IndexVersion)

	type section struct {
		name  string
		title string
		lines []string
	}

	var contestedLines []string
	for _, cl := range w.ContestedLaws {
		contestedLines = append(contestedLines, fmt.Sprintf("- ⚠ %s %d variants — all enforced (rev:%s)\n", cl.LawID, cl.Variants, cl.ExpectRev))
	}
	for _, cf := range w.Contested {
		idA := cf.EntryA[:min(len(cf.EntryA), 14)]
		if cf.EntryB != "" {
			idB := cf.EntryB[:min(len(cf.EntryB), 14)]
			contestedLines = append(contestedLines, fmt.Sprintf("- [%s] %s (%s) <> %s (%s)\n", cf.Reason, idA, cf.TitleA, idB, cf.TitleB))
		} else {
			contestedLines = append(contestedLines, fmt.Sprintf("- [%s] %s (%s)\n", cf.Reason, idA, cf.TitleA))
		}
	}

	var lawLines []string
	if len(w.LawsByScope) > 0 {
		scopes := make([]string, 0, len(w.LawsByScope))
		for sc := range w.LawsByScope {
			scopes = append(scopes, sc)
		}
		slices.SortFunc(scopes, func(a, b string) int {
			if a == "core" && b != "core" {
				return -1
			}
			if b == "core" && a != "core" {
				return 1
			}
			return strings.Compare(a, b)
		})
		for _, sc := range scopes {
			for _, r := range w.LawsByScope[sc] {
				if r.Contested {
					lawLines = append(lawLines, fmt.Sprintf("- ⚠ [%s] %s [law:%s]\n", sc, r.Text, r.ID))
				} else {
					lawLines = append(lawLines, fmt.Sprintf("- [%s] %s [law:%s]\n", sc, r.Text, r.ID))
				}
			}
		}
	}

	var dueLines []string
	for _, dr := range w.DueReviews {
		state := fmt.Sprintf("in %dd", dr.DaysUntil)
		if dr.Overdue {
			state = fmt.Sprintf("OVERDUE %dd", -dr.DaysUntil)
		}
		subjTag := ""
		if dr.SubjectKey != "" {
			subjTag = " [" + dr.SubjectKey + "]"
		}
		foldTag := ""
		if dr.FoldedInto != "" {
			foldTag = fmt.Sprintf(" (folded_into: %s)", dr.FoldedInto[:min(len(dr.FoldedInto), 14)])
		}
		dueLines = append(dueLines, fmt.Sprintf("- %s [%s/%s %s]%s %s (review_at: %s)%s\n",
			dr.ID[:min(len(dr.ID), 14)], dr.Kind, dr.Topic, state, subjTag, dr.Title, dr.ReviewAt, foldTag))
	}

	var focusLines []string
	if len(w.Focus.HotAnchors) > 0 {
		parts := make([]string, 0, len(w.Focus.HotAnchors))
		for _, ha := range w.Focus.HotAnchors {
			parts = append(parts, fmt.Sprintf("%s(%d)", ha.Anchor, ha.Count))
		}
		focusLines = append(focusLines, fmt.Sprintf("anchors: %s\n", strings.Join(parts, ", ")))
	}
	for i, ss := range w.Focus.RecentSessions {
		lbl := "(untitled)"
		if i < len(rawSessLabels) && rawSessLabels[i] != "" {
			lbl = rawSessLabels[i]
		}
		wrappedLbl := WrapSpotlighting(nonce, sessProv, entityID, lbl)
		focusLines = append(focusLines, fmt.Sprintf("- session:%s (%d turns) %s\n", ss.SessionID, ss.TurnCount, wrappedLbl))
	}

	var stateLines []string
	for _, ts := range w.Topics {
		for _, c := range ts.Claims {
			idShort := c.ID[:min(len(c.ID), 14)]
			subjTag := ""
			if c.SubjectKey != "" {
				subjTag = " [" + c.SubjectKey + "]"
			}
			revTag := ""
			if c.Revisions > 1 {
				revTag = fmt.Sprintf(" (rev:%d)", c.Revisions)
			}
			confTag := ""
			if c.Contested {
				confTag = " [CONTESTED]"
			}
			stateLines = append(stateLines, fmt.Sprintf("- [%s/%s] %s%s %s%s%s\n", ts.Topic, c.Kind, idShort, subjTag, c.Title, revTag, confTag))
		}
	}

	var grainLines []string
	for _, c := range w.Grain {
		idShort := c.ID[:min(len(c.ID), 14)]
		when := c.EventTime
		if len(when) >= 10 {
			when = when[:10]
		} else if len(c.RecordedAt) >= 10 {
			when = c.RecordedAt[:10]
		}
		grainLines = append(grainLines, fmt.Sprintf("- %s [%s/%s %s] %s\n", idShort, c.Kind, c.Topic, when, c.Title))
	}

	sections := []section{
		{name: "contested", title: "\n## Contested\n", lines: contestedLines},
		{name: "laws", title: "\n## Standing Laws\n", lines: lawLines},
		{name: "due_reviews", title: "\n## Due Reviews\n", lines: dueLines},
		{name: "focus", title: "\n## Active Focus\n", lines: focusLines},
		{name: "state", title: "\n## Active State\n", lines: stateLines},
		{name: "grain", title: "\n## Grain\n", lines: grainLines},
	}

	cursors := map[string]string{}
	truncated := map[string]int{}
	// Count total envelope overhead so we never silently drop items solely due
	// to nonce delimiter framing, while still honoring cursor pagination.
	envelopeBudget := budget + 2048
	for _, sec := range sections {
		if len(sec.lines) == 0 {
			continue
		}
		if hasCur && cur.Section != sec.name {
			continue
		}
		baseOffset := 0
		totalLines := len(sec.lines)
		if sec.name == "grain" {
			baseOffset = w.GrainOffset
			if w.TotalGrain > baseOffset+len(sec.lines) {
				totalLines = w.TotalGrain
			} else {
				totalLines = baseOffset + len(sec.lines)
			}
		}
		start := 0
		if hasCur && cur.Section == sec.name {
			if sec.name == "grain" {
				start = max(0, cur.Offset-baseOffset)
			} else {
				start = cur.Offset
			}
			if start >= len(sec.lines) {
				continue
			}
		}
		lines := sec.lines[start:]
		absStart := baseOffset + start
		totalRemFromStart := totalLines - absStart
		if out.Len()+len(sec.title) > envelopeBudget {
			nextCur := bio.EncodeWorldCursor(sec.name, absStart, w.LedgerHead)
			cursors[sec.name] = nextCur
			truncated[sec.name] = totalRemFromStart
			continue
		}
		out.WriteString(sec.title)
		written := 0
		for i, line := range lines {
			remAfter := totalLines - (absStart + i + 1)
			var trailer string
			if remAfter > 0 {
				nextCur := bio.EncodeWorldCursor(sec.name, absStart+i+1, w.LedgerHead)
				trailer = fmt.Sprintf("+%d more (cursor: %s)\n", remAfter, nextCur)
			}
			if i > 0 && out.Len()+len(line)+len(trailer) > envelopeBudget {
				rem := totalLines - (absStart + i)
				nextCur := bio.EncodeWorldCursor(sec.name, absStart+i, w.LedgerHead)
				fmt.Fprintf(&out, "+%d more (cursor: %s)\n", rem, nextCur)
				cursors[sec.name] = nextCur
				truncated[sec.name] = rem
				break
			}
			out.WriteString(line)
			written++
		}
		if written == len(lines) && absStart+written < totalLines {
			rem := totalLines - (absStart + written)
			nextCur := bio.EncodeWorldCursor(sec.name, absStart+written, w.LedgerHead)
			fmt.Fprintf(&out, "+%d more (cursor: %s)\n", rem, nextCur)
			cursors[sec.name] = nextCur
			truncated[sec.name] = rem
		}
	}
	if len(cursors) > 0 {
		if w.Cursors == nil {
			w.Cursors = map[string]string{}
		}
		for k, v := range cursors {
			w.Cursors[k] = v
		}
	}
	if len(truncated) > 0 {
		if w.Truncated == nil {
			w.Truncated = map[string]int{}
		}
		for k, v := range truncated {
			if v > w.Truncated[k] {
				w.Truncated[k] = v
			}
		}
	}
	return ensureClosedEnvelopes(out.String(), nonce)
}

// spotlightWorldMultiViewEntity applies fail-closed Spotlighting (provUnknown -> wrap)
// across every field of every WorldViewResult inside ev, sharing one response nonce.
func spotlightWorldMultiViewEntity(nonce, entityID, roleKind string, cfg bio.ConfigV3, entries []bio.EntryV4, laws bio.LawLedger, ev *bio.WorldEntityViews) {
	if ev == nil {
		return
	}
	hasCtrl := len(cfg.ActiveControllers()) > 0
	sessProv := sessionProvenance(roleKind)

	verdicts := make(map[string]provVerdict, len(entries))
	untrustedProv := make(map[string]string)
	recordVerdict := func(id, prov, src string) {
		if id == "" {
			return
		}
		if IsUntrustedProvenanceWithGovernance(prov, src, roleKind, hasCtrl) {
			verdicts[id] = provUntrusted
			eff := prov
			if eff == "" {
				eff = src
			}
			if eff == "" {
				eff = "told:agent"
			}
			if roleKind == "peer" && !strings.HasPrefix(eff, "peer:") {
				eff = "peer:" + eff
			}
			untrustedProv[id] = eff
			return
		}
		if verdicts[id] != provUntrusted {
			verdicts[id] = provTrusted
		}
	}
	for _, e := range entries {
		recordVerdict(e.ID, e.Provenance, e.SourceType)
	}
	for _, vw := range ev.Views {
		for _, ts := range vw.Topics {
			for _, c := range ts.Claims {
				recordVerdict(c.ID, c.Provenance, c.SourceType)
			}
		}
		for _, c := range vw.Grain {
			recordVerdict(c.ID, c.Provenance, c.SourceType)
		}
	}

	entryProvIfUntrusted := func(id string) (string, bool) {
		if roleKind == "peer" {
			if id != "" {
				if prov, ok := untrustedProv[id]; ok {
					return prov, true
				}
			}
			return "peer:told:agent", true
		}
		if id == "" {
			return "told:agent", true
		}
		if needsSpotlight(verdicts, id) {
			if prov, ok := untrustedProv[id]; ok {
				return prov, true
			}
			return "told:agent", true
		}
		return "", false
	}

	// Track anchors/concepts/subjects originating from untrusted entries ONLY for
	// anchors actually present in Focus.HotAnchors across ev.Views so own-ledger
	// Focus.HotAnchors never repeats untrusted data unwrapped (P1-12) without
	// allocating an O(N) anchor map across 30k entries.
	untrustedAnchorProv := map[string]string{}
	hotNeed := map[string]bool{}
	for _, vw := range ev.Views {
		if vw.Focus != nil {
			for _, ha := range vw.Focus.HotAnchors {
				hotNeed[ha.Anchor] = true
			}
		}
	}
	if len(hotNeed) > 0 {
		for _, e := range entries {
			if !IsUntrustedProvenanceWithGovernance(e.Provenance, e.SourceType, roleKind, hasCtrl) {
				continue
			}
			prov := effectiveEntryProvenance(e, roleKind)
			for _, c := range e.Concepts {
				if c != "" {
					k := "concept:" + c
					if hotNeed[k] {
						untrustedAnchorProv[k] = prov
					}
				}
			}
			for _, a := range e.Anchors {
				if a != "" && hotNeed[a] {
					untrustedAnchorProv[a] = prov
				}
			}
			if e.SubjectKey != "" {
				k := "subject:" + e.SubjectKey
				if hotNeed[k] {
					untrustedAnchorProv[k] = prov
				}
			}
			if e.KeyGiven != "" {
				k := "subject:" + e.KeyGiven
				if hotNeed[k] {
					untrustedAnchorProv[k] = prov
				}
			}
			if len(untrustedAnchorProv) == len(hotNeed) {
				break
			}
		}
	}

	wrapClaim := func(c *bio.WorldClaim) {
		prov, bad := entryProvIfUntrusted(c.ID)
		if !bad {
			p := c.Provenance
			if p == "" {
				p = c.SourceType
			}
			if IsUntrustedProvenanceWithGovernance(p, c.SourceType, roleKind, hasCtrl) {
				if p == "" {
					p = "told:agent"
				}
				if roleKind == "peer" && !strings.HasPrefix(p, "peer:") {
					p = "peer:" + p
				}
				prov, bad = p, true
			}
		}
		if bad {
			if c.Title != "" {
				c.Title = WrapSpotlighting(nonce, prov, entityID, c.Title)
			}
			if c.Summary != "" {
				c.Summary = WrapSpotlighting(nonce, prov, entityID, c.Summary)
			}
			if c.SubjectKey != "" {
				c.SubjectKey = WrapSpotlighting(nonce, prov, entityID, c.SubjectKey)
			}
			c.Concepts = wrapStringSlice(nonce, prov, entityID, c.Concepts)
			c.Anchors = wrapStringSlice(nonce, prov, entityID, c.Anchors)
			// P1-12: Wrap EvidenceRefs, Model, Harness, and ActorRole on untrusted/peer claims.
			c.EvidenceRefs = wrapStringSlice(nonce, prov, entityID, c.EvidenceRefs)
			if c.Model != "" {
				c.Model = WrapSpotlighting(nonce, prov, entityID, c.Model)
			}
			if c.Harness != "" {
				c.Harness = WrapSpotlighting(nonce, prov, entityID, c.Harness)
			}
			if c.ActorRole != "" {
				c.ActorRole = WrapSpotlighting(nonce, prov, entityID, c.ActorRole)
			}
		}
	}

	for vi := range ev.Views {
		vw := &ev.Views[vi]
		for ti := range vw.Topics {
			for ci := range vw.Topics[ti].Claims {
				wrapClaim(&vw.Topics[ti].Claims[ci])
			}
		}
		for gi := range vw.Grain {
			wrapClaim(&vw.Grain[gi])
		}
		for ci := range vw.Contested {
			cf := &vw.Contested[ci]
			if prov, bad := entryProvIfUntrusted(cf.EntryA); bad && cf.TitleA != "" {
				cf.TitleA = WrapSpotlighting(nonce, prov, entityID, cf.TitleA)
			}
			if cf.TitleB != "" {
				if prov, bad := entryProvIfUntrusted(cf.EntryB); bad {
					cf.TitleB = WrapSpotlighting(nonce, prov, entityID, cf.TitleB)
				}
			}
			conflictBad := false
			conflictBadProv := ""
			if prov, bad := entryProvIfUntrusted(cf.EntryA); bad {
				conflictBad, conflictBadProv = true, prov
			} else if cf.EntryB != "" {
				if prov, bad := entryProvIfUntrusted(cf.EntryB); bad {
					conflictBad, conflictBadProv = true, prov
				}
			}
			if !conflictBad {
				for _, eid := range cf.Entries {
					if prov, bad := entryProvIfUntrusted(eid); bad {
						conflictBad, conflictBadProv = true, prov
						break
					}
				}
			}
			if conflictBad {
				if cf.Subject != "" {
					cf.Subject = WrapSpotlighting(nonce, conflictBadProv, entityID, cf.Subject)
				}
				if cf.Key != "" {
					cf.Key = WrapSpotlighting(nonce, conflictBadProv, entityID, cf.Key)
				}
			}
		}
		for li := range vw.ContestedLaws {
			prov := "proposal:contested-law"
			if roleKind == "peer" {
				prov = "peer:contested-law"
			}
			vw.ContestedLaws[li].Texts = wrapStringSlice(nonce, prov, entityID, vw.ContestedLaws[li].Texts)
		}
		for sc, rules := range vw.LawsByScope {
			cloned := make([]bio.StandingLaw, len(rules))
			for i, r := range rules {
				if untrusted, prov := isUntrustedLaw(r, laws, cfg, roleKind); untrusted && r.Text != "" {
					r.Text = WrapSpotlighting(nonce, prov, entityID, r.Text)
				}
				cloned[i] = r
			}
			vw.LawsByScope[sc] = cloned
		}
		for di := range vw.DueReviews {
			if prov, bad := entryProvIfUntrusted(vw.DueReviews[di].ID); bad {
				if vw.DueReviews[di].Title != "" {
					vw.DueReviews[di].Title = WrapSpotlighting(nonce, prov, entityID, vw.DueReviews[di].Title)
				}
				if vw.DueReviews[di].SubjectKey != "" {
					vw.DueReviews[di].SubjectKey = WrapSpotlighting(nonce, prov, entityID, vw.DueReviews[di].SubjectKey)
				}
			}
		}
		if vw.Focus != nil {
			for si := range vw.Focus.RecentSessions {
				if vw.Focus.RecentSessions[si].Title != "" {
					vw.Focus.RecentSessions[si].Title = WrapSpotlighting(nonce, sessProv, entityID, vw.Focus.RecentSessions[si].Title)
				}
			}
			if roleKind == "peer" {
				for ai := range vw.Focus.HotAnchors {
					if vw.Focus.HotAnchors[ai].Anchor != "" {
						vw.Focus.HotAnchors[ai].Anchor = WrapSpotlighting(nonce, "peer:anchor", entityID, vw.Focus.HotAnchors[ai].Anchor)
					}
				}
			} else {
				for ai := range vw.Focus.HotAnchors {
					rawAnchor := vw.Focus.HotAnchors[ai].Anchor
					if prov, untrusted := untrustedAnchorProv[rawAnchor]; untrusted && rawAnchor != "" {
						vw.Focus.HotAnchors[ai].Anchor = WrapSpotlighting(nonce, prov, entityID, rawAnchor)
					} else {
						vw.Focus.HotAnchors[ai].Anchor, _ = bio.NormalizeInvisibleUnicode(rawAnchor)
					}
				}
			}
		}
	}
	if roleKind == "peer" {
		ev.Warnings = wrapStringSlice(nonce, "peer:meta", entityID, ev.Warnings)
	}
}

func spotlightWorldEntityFaults(nonce string, faults []bio.WorldEntityFault) []bio.WorldEntityFault {
	if len(faults) == 0 {
		return faults
	}
	out := make([]bio.WorldEntityFault, len(faults))
	for i, f := range faults {
		nf := f
		eid := f.EntityID
		if eid == "" {
			eid = f.Handle
		}
		if nf.Message != "" {
			nf.Message = WrapSpotlighting(nonce, "peer:error", eid, nf.Message)
		}
		out[i] = nf
	}
	return out
}
