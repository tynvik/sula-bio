// Package guard exposes the small-model surface: one-shot work items with
// numbered choices whose answers can only become proposals.
package guard

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	MaxWorkItemBytes = 900
	MaxBriefBytes    = 1024
	MaxRecallBytes   = 1024
	MaxAnswerBytes   = 200
	MaxTellText      = 1000
	MaxOutstanding   = 16
	WorkItemTTL      = time.Hour
	recallWindow     = 10 * time.Minute
	recallCalls      = 8
)

var (
	wiPattern  = regexp.MustCompile(`^wi-[0-9a-f]{32}$`)
	keyPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{8,128}$`)
	guardKinds = []string{"fact", "event", "decision", "boundary"}
)

func gerr(code, msg string) error { return &bio.Error{Code: code, Message: msg} }

// WorkItem is the issued task; it is cached locally and expires after an hour.
type WorkItem struct {
	ID           string    `json:"wi"`
	EntityID     string    `json:"entity_id"`
	Task         string    `json:"task"`
	TargetID     string    `json:"target_id"`
	TargetSHA    string    `json:"target_sha256"`
	OtherID      string    `json:"other_id,omitempty"`
	IssuedAt     time.Time `json:"issued_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Topics       []string  `json:"topics,omitempty"`
	Spans        []string  `json:"spans,omitempty"`
	Scopes       []string  `json:"scopes,omitempty"`
	Answered     bool      `json:"answered,omitempty"`
	AnswerDigest string    `json:"answer_digest,omitempty"`
}

// Engine holds per-connection guard state (the recall rate window).
type Engine struct {
	Bio *bio.Service
	Now func() time.Time

	mu      sync.Mutex
	recalls map[string][]time.Time
}

func (g *Engine) now() time.Time {
	if g.Now != nil {
		return g.Now().UTC()
	}
	return time.Now().UTC()
}

// Answer is the decoded guard_answer argument object.
type Answer struct {
	Entity string
	WI     string
	T      *int
	K      *int
	Span   *int
	Rel    *int
	Scope  *int
}

// DecodeAnswer accepts only a single flat object of known keys, each once,
// with small non-negative integers, and nothing after it.
func DecodeAnswer(raw []byte) (Answer, error) {
	var a Answer
	bad := gerr("E_GUARD_SCHEMA", "answer must be one flat object with known keys")
	if len(raw) > MaxAnswerBytes || !utf8.Valid(raw) {
		return a, gerr("E_BUDGET", "answer exceeds 200 bytes")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return a, bad
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok || seen[key] {
			return a, bad
		}
		seen[key] = true
		val, err := dec.Token()
		if err != nil {
			return a, bad
		}
		switch key {
		case "entity", "wi":
			s, ok := val.(string)
			if !ok || s == "" || len(s) > 80 {
				return a, bad
			}
			if key == "entity" {
				a.Entity = s
			} else {
				a.WI = s
			}
		case "t", "k", "span", "rel", "scope":
			n, ok := val.(json.Number)
			if !ok {
				return a, bad
			}
			text := n.String()
			if len(text) != 1 || text[0] < '0' || text[0] > '8' {
				return a, gerr("E_GUARD_CHOICE", "choices are single digits 0..8")
			}
			v := int(text[0] - '0')
			switch key {
			case "t":
				a.T = &v
			case "k":
				a.K = &v
			case "span":
				a.Span = &v
			case "rel":
				a.Rel = &v
			case "scope":
				a.Scope = &v
			}
		default:
			return a, bad
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return a, bad
	}
	if _, err := dec.Token(); err != io.EOF {
		return a, bad
	}
	if a.Entity == "" || !wiPattern.MatchString(a.WI) {
		return a, bad
	}
	return a, nil
}

// decodeStrict decodes a flat object into dst, rejecting duplicate keys,
// unknown keys, and trailing bytes.
func decodeStrict(raw []byte, allowed []string, dst any) error {
	bad := gerr("E_GUARD_SCHEMA", "arguments must be one flat object with known keys")
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return bad
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok || seen[key] || !slices.Contains(allowed, key) {
			return bad
		}
		seen[key] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return bad
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return bad
	}
	if _, err := dec.Token(); err != io.EOF {
		return bad
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	if strict.Decode(dst) != nil {
		return bad
	}
	return nil
}

// Fit serializes v and asks shrink to reduce it until the result fits.
func Fit(limit int, v any, shrink func(step int) bool) ([]byte, error) {
	for step := 0; step < 4096; step++ {
		raw, err := marshal(v)
		if err != nil {
			return nil, err
		}
		if len(raw) <= limit {
			return raw, nil
		}
		if !shrink(step) {
			break
		}
	}
	return nil, gerr("E_BUDGET", "response cannot fit the guard byte budget")
}

func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return ""
	}
	return bio.LimitUTF8(s, n-1) + "…"
}

// Sentences splits text into numbered candidate spans; the model only ever
// returns an index, and the server copies the original span.
func Sentences(text string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		s := strings.TrimSpace(cur.String())
		cur.Reset()
		if s != "" && !strings.HasPrefix(s, "[inferred") && len(out) < 8 {
			out = append(out, bio.LimitUTF8(s, 400))
		}
	}
	runes := []rune(text)
	for i, r := range runes {
		if r == '\n' {
			flush()
			continue
		}
		cur.WriteRune(r)
		if strings.ContainsRune("。！？；", r) || strings.ContainsRune(".!?;", r) && (i+1 == len(runes) || runes[i+1] == ' ' || runes[i+1] == '\n') {
			flush()
		}
	}
	flush()
	return out
}

func wiDir(h *store.Home) (string, error) {
	if h.CachePath() == "" {
		return "", gerr("E_FS_READONLY", "guard work items require writable cache storage")
	}
	return filepath.Join(h.CachePath(), "guard_wi"), nil
}

func loadWorkItems(h *store.Home) (map[string]WorkItem, error) {
	dir, err := wiDir(h)
	if err != nil {
		return nil, err
	}
	out := map[string]WorkItem{}
	root, err := store.OpenDirPinned(dir)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	fd, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	names, err := fd.ReadDir(-1)
	fd.Close()
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		id, ok := strings.CutSuffix(n.Name(), ".json")
		if !ok || !wiPattern.MatchString(id) {
			continue
		}
		raw, err := store.ReadRegularBounded(root, n.Name(), 64<<10)
		if err != nil {
			continue
		}
		var wi WorkItem
		if json.Unmarshal(raw, &wi) == nil && wi.ID == id {
			out[id] = wi
		}
	}
	return out, nil
}

func saveWorkItem(h *store.Home, wi WorkItem) error {
	if h.CachePath() == "" {
		return gerr("E_FS_READONLY", "guard work items require writable cache storage")
	}
	raw, err := json.Marshal(wi)
	if err != nil {
		return err
	}
	return h.WriteCacheFile(path.Join("guard_wi", wi.ID+".json"), raw)
}

func removeWorkItem(h *store.Home, id string) {
	if dir, err := wiDir(h); err == nil {
		_ = os.Remove(filepath.Join(dir, id+".json"))
	}
}

type ledger struct {
	cfg        bio.ConfigV3
	entries    []bio.EntryV3
	superseded map[string]bool
	proposals  []bio.ProposalStatus
	laws       bio.LawLedger
}

func load(h *store.Home) (ledger, error) {
	var l ledger
	var err error
	if l.cfg, err = bio.LoadConfigV3(h.Root()); err != nil {
		return l, err
	}
	if l.entries, err = bio.EnumerateEntries(h.Root(), l.cfg); err != nil {
		return l, err
	}
	l.superseded = bio.SupersededEntries(l.entries)
	if l.proposals, err = bio.EnumerateProposals(h.Root(), l.cfg); err != nil {
		return l, err
	}
	l.laws, err = bio.ReadLawLedger(h, l.cfg)
	return l, err
}

// formal reports the reviewed, non-inferred entries the guard may see.
func (l ledger) formal() []bio.EntryV3 {
	var out []bio.EntryV3
	for _, e := range l.entries {
		if l.superseded[e.ID] || e.Kind == "observation" || e.SourceType == "inferred" || e.Kind == "annotation" {
			continue
		}
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b bio.EntryV3) int { return bio.CompareEntries(a, b, "recorded") })
	return out
}

func (l ledger) pending() int {
	n := 0
	for _, p := range l.proposals {
		if p.Status == "pending" {
			n++
		}
	}
	return n
}

// Brief returns the guard identity card (<= 1,024 bytes, no paths).
func (g *Engine) Brief(h *store.Home) ([]byte, error) {
	l, err := load(h)
	if err != nil {
		return nil, err
	}
	policy, err := g.Bio.PolicyFor(h)
	if err != nil {
		return nil, err
	}
	nonce, err := guardSpotlightingNonce()
	if err != nil {
		return nil, err
	}
	type brief struct {
		Entity          string   `json:"entity"`
		Live            []string `json:"live"`
		Rules           []string `json:"rules"`
		RulesIncomplete bool     `json:"rules_incomplete"`
		Topics          []string `json:"topics"`
		Pending         int      `json:"pending_proposals"`
	}
	entityRaw := clip(policy.Redact(l.cfg.DisplayName+" · "+l.cfg.EntityKind).Text, 160)
	entityText := entityRaw
	if l.cfg.RoleKind == "peer" {
		entityText = guardWrapSpotlighting(nonce, "peer:entity", l.cfg.EntityID, entityRaw)
	}
	rawLive := liveLines(l)
	for i := range rawLive {
		rawLive[i] = policy.Redact(rawLive[i]).Text
	}
	liveProv := "observed"
	if l.cfg.RoleKind == "peer" {
		liveProv = "peer:observed"
	}
	type rawRule struct {
		text      string
		untrusted bool
		prov      string
	}
	var rawRules []rawRule
	rulesIncomplete := false
	for _, r := range l.laws.Rules {
		if r.Scope != "core" {
			continue
		}
		if len(rawRules) == 5 {
			rulesIncomplete = true
			break
		}
		untrusted, prov := guardIsUntrustedLaw(r, l.laws, l.cfg)
		rawRules = append(rawRules, rawRule{
			text:      clip(policy.Redact(r.Text).Text, 200),
			untrusted: untrusted,
			prov:      prov,
		})
	}
	buildBrief := func(width int) brief {
		liveOut := make([]string, len(rawLive))
		for i, lv := range rawLive {
			liveOut[i] = guardWrapSpotlighting(nonce, liveProv, l.cfg.EntityID, clip(lv, width))
		}
		rulesOut := make([]string, len(rawRules))
		for i, rr := range rawRules {
			clipped := clip(rr.text, width)
			if rr.untrusted {
				rulesOut[i] = guardWrapSpotlighting(nonce, rr.prov, l.cfg.EntityID, clipped)
			} else {
				rulesOut[i] = clipped
			}
		}
		ent := entityText
		if l.cfg.RoleKind == "peer" {
			ent = guardWrapSpotlighting(nonce, "peer:entity", l.cfg.EntityID, clip(entityRaw, width))
		}
		return brief{
			Entity:          ent,
			Live:            liveOut,
			Rules:           rulesOut,
			RulesIncomplete: rulesIncomplete,
			Topics:          slices.Clone(l.cfg.Topics),
			Pending:         l.pending(),
		}
	}
	width := 200
	b := buildBrief(width)
	topics := slices.Clone(l.cfg.Topics)
	return Fit(MaxBriefBytes, &b, func(int) bool {
		if width > 24 {
			width -= 20
			if width < 24 {
				width = 24
			}
			b = buildBrief(width)
			b.Topics = topics
			return true
		}
		if len(rawRules) > 0 {
			rawRules = rawRules[:len(rawRules)-1]
			rulesIncomplete = true
			b = buildBrief(width)
			b.Topics = topics
			return true
		}
		if len(rawLive) > 0 {
			rawLive = rawLive[:len(rawLive)-1]
			b = buildBrief(width)
			b.Topics = topics
			return true
		}
		if len(topics) > 1 {
			topics = topics[:len(topics)-1]
			b.Topics = topics
			return true
		}
		return false
	})
}

func liveLines(l ledger) []string {
	out := []string{}
	var latest *bio.EntryV3
	for i := range l.entries {
		e := &l.entries[i]
		if e.SourceType == "observed" && e.Kind == "observation" && (latest == nil || bio.CompareEntries(*e, *latest, "recorded") < 0) {
			latest = e
		}
	}
	if latest == nil {
		return out
	}
	var snap struct {
		Groups map[string]struct {
			Values map[string]string `json:"values"`
		} `json:"groups"`
	}
	if json.Unmarshal([]byte(latest.Body), &snap) != nil {
		return out
	}
	var keys []string
	values := map[string]string{}
	for _, g := range snap.Groups {
		for k, v := range g.Values {
			keys = append(keys, k)
			values[k] = v
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		if len(out) == 3 {
			break
		}
		out = append(out, clip(k+"="+values[k], 120))
	}
	return out
}

// Recall returns at most five reviewed entry summaries (<= 1,024 bytes).
func (g *Engine) Recall(h *store.Home, connection, topic, query string) ([]byte, error) {
	if !g.allowRecall(connection) {
		return nil, gerr("E_GUARD_QUOTA", "guard_recall is limited to 8 calls per 10 minutes")
	}
	if topic != "" && !bio.IsTopic(topic) || len(query) > 200 {
		return nil, gerr("E_GUARD_SCHEMA", "invalid topic or query")
	}
	l, err := load(h)
	if err != nil {
		return nil, err
	}
	policy, err := g.Bio.PolicyFor(h)
	if err != nil {
		return nil, err
	}
	nonce, err := guardSpotlightingNonce()
	if err != nil {
		return nil, err
	}
	type item struct {
		Topic  string `json:"topic"`
		Title  string `json:"title"`
		Source string `json:"src"`
		Time   string `json:"time,omitempty"`
	}
	type rawItem struct {
		topic     string
		rawTitle  string
		source    string
		timeStr   string
		untrusted bool
		prov      string
	}
	var rawItems []rawItem
	terms := strings.Fields(strings.ToLower(query))
	events := l.formal()
	slices.SortFunc(events, func(a, b bio.EntryV3) int { return bio.CompareEntries(a, b, "event") })
	for _, e := range events {
		if len(rawItems) == 5 {
			break
		}
		if topic != "" && e.Topic != topic {
			continue
		}
		text := strings.ToLower(e.Title + " " + e.Topic + " " + e.Body)
		match := true
		for _, t := range terms {
			if !strings.Contains(text, t) {
				match = false
			}
		}
		if !match {
			continue
		}
		untrusted := guardIsUntrustedProvenance(e.Provenance, e.SourceType, l.cfg.RoleKind)
		rawItems = append(rawItems, rawItem{
			topic:     e.Topic,
			rawTitle:  policy.Redact(e.Title).Text,
			source:    bio.SourcePrefix(e),
			timeStr:   e.EventTime.Time,
			untrusted: untrusted,
			prov:      guardEffectiveEntryProvenance(e, l.cfg.RoleKind),
		})
	}
	type recallOut struct {
		Entries []item `json:"entries"`
	}
	buildRecall := func(width int) recallOut {
		entries := make([]item, len(rawItems))
		for i, ri := range rawItems {
			title := clip(ri.rawTitle, width)
			if ri.untrusted {
				title = guardWrapSpotlighting(nonce, ri.prov, l.cfg.EntityID, title)
			}
			entries[i] = item{Topic: ri.topic, Title: title, Source: ri.source, Time: ri.timeStr}
		}
		return recallOut{Entries: entries}
	}
	width := 160
	out := buildRecall(width)
	return Fit(MaxRecallBytes, &out, func(int) bool {
		if width > 20 {
			width -= 20
			if width < 20 {
				width = 20
			}
			out = buildRecall(width)
			return true
		}
		if len(rawItems) > 0 {
			rawItems = rawItems[:len(rawItems)-1]
			out = buildRecall(width)
			return true
		}
		return false
	})
}

func (g *Engine) allowRecall(connection string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.recalls == nil {
		g.recalls = map[string][]time.Time{}
	}
	now := g.now()
	kept := g.recalls[connection][:0]
	for _, t := range g.recalls[connection] {
		if now.Sub(t) < recallWindow {
			kept = append(kept, t)
		}
	}
	if len(kept) >= recallCalls {
		g.recalls[connection] = kept
		return false
	}
	g.recalls[connection] = append(kept, now)
	return true
}

func newWI() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "wi-" + hex.EncodeToString(b[:])
}

var taskKinds = map[string]string{"classify": "classify", "extract": "extract", "flag": "conflict-flag", "law-hint": "law-hint"}

// Next issues (or reuses) a one-shot work item (<= 900 bytes).
func (g *Engine) Next(h *store.Home, task string) ([]byte, error) {
	if task == "" {
		task = "classify"
	}
	kind, ok := taskKinds[task]
	if !ok {
		return nil, gerr("E_GUARD_SCHEMA", "task must be classify|extract|flag|law-hint")
	}
	l, err := load(h)
	if err != nil {
		return nil, err
	}
	if !l.cfg.Policy.GuardEnabled {
		return nil, gerr("E_GUARD_FORBIDDEN", "guard disabled for this entity")
	}
	items, err := loadWorkItems(h)
	if err != nil {
		return nil, err
	}
	now := g.now()
	open := 0
	for id, wi := range items {
		if now.After(wi.ExpiresAt) {
			removeWorkItem(h, id)
			delete(items, id)
			continue
		}
		if !wi.Answered {
			open++
		}
	}
	done := map[string]bool{}
	for _, p := range l.proposals {
		done[p.TargetEntryID+"\x00"+p.ProposalKind] = true
	}
	formal := l.formal()
	for _, target := range formal {
		if done[target.ID+"\x00"+kind] {
			continue
		}
		for _, wi := range items {
			if wi.Task == task && wi.TargetID == target.ID && wi.TargetSHA == target.Seal && !wi.Answered {
				return g.render(h, l, wi)
			}
		}
		wi := WorkItem{ID: newWI(), EntityID: l.cfg.EntityID, Task: task, TargetID: target.ID, TargetSHA: target.Seal, IssuedAt: now, ExpiresAt: now.Add(WorkItemTTL)}
		topics := l.cfg.Topics[:min(8, len(l.cfg.Topics))]
		switch task {
		case "classify":
			wi.Topics = slices.Clone(topics)
		case "extract":
			wi.Spans, wi.Topics = Sentences(target.Body), slices.Clone(topics)
			if len(wi.Spans) == 0 {
				continue
			}
		case "flag":
			for _, other := range formal {
				if other.ID != target.ID && (other.SubjectKey != "" && other.SubjectKey == target.SubjectKey || other.Topic == target.Topic) {
					wi.OtherID = other.ID
					break
				}
			}
			if wi.OtherID == "" {
				continue
			}
		case "law-hint":
			if !slices.Contains([]string{"decision", "boundary", "incident"}, target.Kind) {
				continue
			}
			wi.Spans = Sentences(target.Body)
			wi.Scopes = append([]string{"core"}, slices.DeleteFunc(slices.Clone(topics), func(s string) bool { return s == "core" })...)
			wi.Scopes = wi.Scopes[:min(8, len(wi.Scopes))]
			if len(wi.Spans) == 0 {
				continue
			}
		}
		if open >= MaxOutstanding {
			return nil, gerr("E_GUARD_QUOTA", "16 work items are already open for this entity")
		}
		if err := saveWorkItem(h, wi); err != nil {
			return nil, err
		}
		return g.render(h, l, wi)
	}
	return marshal(map[string]any{"task": task, "wi": "", "none": true})
}

func (g *Engine) render(h *store.Home, l ledger, wi WorkItem) ([]byte, error) {
	policy, err := g.Bio.PolicyFor(h)
	if err != nil {
		return nil, err
	}
	nonce, err := guardSpotlightingNonce()
	if err != nil {
		return nil, err
	}
	var targetEntry, otherEntry *bio.EntryV3
	title := ""
	for i := range l.entries {
		if l.entries[i].ID == wi.TargetID {
			targetEntry = &l.entries[i]
			title = policy.Redact(l.entries[i].Title).Text
		}
		if wi.OtherID != "" && l.entries[i].ID == wi.OtherID {
			otherEntry = &l.entries[i]
		}
	}
	targetUntrusted := targetEntry != nil && guardIsUntrustedProvenance(targetEntry.Provenance, targetEntry.SourceType, l.cfg.RoleKind)
	targetProv := "told:agent"
	if targetEntry != nil {
		targetProv = guardEffectiveEntryProvenance(*targetEntry, l.cfg.RoleKind)
	}
	otherUntrusted := otherEntry != nil && guardIsUntrustedProvenance(otherEntry.Provenance, otherEntry.SourceType, l.cfg.RoleKind)
	otherProv := "told:agent"
	otherTitle := ""
	if otherEntry != nil {
		otherTitle = policy.Redact(otherEntry.Title).Text
		otherProv = guardEffectiveEntryProvenance(*otherEntry, l.cfg.RoleKind)
	}

	rawSpans := make([]string, len(wi.Spans))
	for i, sp := range wi.Spans {
		rawSpans[i] = policy.Redact(sp).Text
	}
	numberedPlain := func(zero string, list []string, width int) []string {
		out := []string{"0 " + zero}
		for i, v := range list {
			out = append(out, clip(strconv.Itoa(i+1)+" "+policy.Redact(v).Text, width))
		}
		return out
	}
	numberedSpans := func(zero string, spans []string, width int) []string {
		out := []string{"0 " + zero}
		for i, v := range spans {
			clipped := clip(v, width)
			if targetUntrusted {
				clipped = guardWrapSpotlighting(nonce, targetProv, l.cfg.EntityID, clipped)
			}
			out = append(out, strconv.Itoa(i+1)+" "+clipped)
		}
		return out
	}
	formatTitle := func(raw string, untrusted bool, prov string, width int) string {
		clipped := clip(raw, width)
		if untrusted {
			return guardWrapSpotlighting(nonce, prov, l.cfg.EntityID, clipped)
		}
		return clipped
	}

	maxSpans := len(rawSpans)
	buildView := func(width int) map[string]any {
		view := map[string]any{
			"wi":    wi.ID,
			"task":  wi.Task,
			"entry": formatTitle(title, targetUntrusted, targetProv, min(width, 160)),
		}
		switch wi.Task {
		case "classify":
			view["ask"] = "Choose topic t and kind k for the entry. 0 means skip or unsure."
			view["t"] = numberedPlain("skip", wi.Topics, width)
			view["k"] = numberedPlain("unsure", guardKinds, width)
		case "extract":
			view["ask"] = "Choose the one sentence span that states a durable fact, and topic t. 0 means skip."
			view["span"] = numberedSpans("skip", rawSpans[:maxSpans], width)
			view["t"] = numberedPlain("unsure", wi.Topics, width)
		case "flag":
			view["other"] = formatTitle(otherTitle, otherUntrusted, otherProv, min(width, 160))
			view["ask"] = "How does entry relate to other? 0 means skip."
			view["rel"] = []string{"0 skip", "1 contradicts", "2 consistent", "3 unrelated"}
		case "law-hint":
			view["ask"] = "Choose the span that should become a standing law and its scope. 0 means skip."
			view["span"] = numberedSpans("skip", rawSpans[:maxSpans], width)
			view["scope"] = numberedPlain("skip", wi.Scopes, width)
		}
		return view
	}

	width := 200
	view := buildView(width)
	return Fit(MaxWorkItemBytes, &view, func(int) bool {
		if width > 12 {
			width -= 12
			if width < 12 {
				width = 12
			}
			view = buildView(width)
			return true
		}
		if maxSpans > 1 {
			maxSpans--
			view = buildView(width)
			return true
		}
		return false
	})
}

// Answer validates the choice against its work item and writes a proposal.
func (g *Engine) Answer(ctx context.Context, h *store.Home, expected string, a Answer) ([]byte, error) {
	items, err := loadWorkItems(h)
	if err != nil {
		return nil, err
	}
	wi, ok := items[a.WI]
	now := g.now()
	if !ok || wi.EntityID != expected || now.After(wi.ExpiresAt) {
		return nil, gerr("E_GUARD_STALE", "work item is unknown, expired, or bound to another entity")
	}
	l, err := load(h)
	if err != nil {
		return nil, err
	}
	var target *bio.EntryV3
	for i := range l.entries {
		if l.entries[i].ID == wi.TargetID {
			target = &l.entries[i]
		}
	}
	if target == nil || target.Seal != wi.TargetSHA || l.superseded[target.ID] {
		removeWorkItem(h, wi.ID)
		return nil, gerr("E_GUARD_STALE", "target entry changed or was superseded")
	}
	pick := func(p *int, n int, name string) (int, error) {
		if p == nil {
			return 0, gerr("E_GUARD_SCHEMA", "missing choice "+name)
		}
		if *p > n {
			return 0, gerr("E_GUARD_CHOICE", "choice "+name+" is out of range")
		}
		return *p, nil
	}
	only := func(fields ...*int) error {
		all := []*int{a.T, a.K, a.Span, a.Rel, a.Scope}
		for _, f := range all {
			if f != nil && !slices.Contains(fields, f) {
				return gerr("E_GUARD_SCHEMA", "unexpected choice for this task")
			}
		}
		return nil
	}
	in := bio.ProposalInput{Namespace: "workitem", Key: wi.ID, TargetEntryID: wi.TargetID, WorkItemID: wi.ID, Actor: "guard"}
	skip := false
	switch wi.Task {
	case "classify":
		if err := only(a.T, a.K); err != nil {
			return nil, err
		}
		t, err := pick(a.T, len(wi.Topics), "t")
		if err != nil {
			return nil, err
		}
		k, err := pick(a.K, len(guardKinds), "k")
		if err != nil {
			return nil, err
		}
		skip = t == 0
		if !skip {
			in.Kind, in.Topic, in.Title = "classify", wi.Topics[t-1], "Classify as "+wi.Topics[t-1]
			if k > 0 {
				in.ProposedKind = guardKinds[k-1]
			}
			in.Body = "Entry " + wi.TargetID + " belongs to topic " + in.Topic
		}
	case "extract", "law-hint":
		var second *int
		var secondName string
		var options []string
		if wi.Task == "extract" {
			second, secondName, options = a.T, "t", wi.Topics
		} else {
			second, secondName, options = a.Scope, "scope", wi.Scopes
		}
		if err := only(a.Span, second); err != nil {
			return nil, err
		}
		span, err := pick(a.Span, len(wi.Spans), "span")
		if err != nil {
			return nil, err
		}
		choice, err := pick(second, len(options), secondName)
		if err != nil {
			return nil, err
		}
		skip = span == 0 || wi.Task == "law-hint" && choice == 0
		if !skip {
			// Copy the span from the current source text, never from the model.
			spans := Sentences(target.Body)
			if span > len(spans) || spans[span-1] != wi.Spans[span-1] {
				return nil, gerr("E_GUARD_STALE", "source sentences changed")
			}
			in.Body, in.Title = spans[span-1], bio.LimitUTF8(spans[span-1], 160)
			if wi.Task == "extract" {
				in.Kind, in.ProposedKind = "extract", "fact"
				if choice > 0 {
					in.Topic = options[choice-1]
				} else {
					in.Topic = target.Topic
				}
			} else {
				in.Kind, in.Scope = "law-hint", options[choice-1]
			}
		}
	case "flag":
		if err := only(a.Rel); err != nil {
			return nil, err
		}
		rel, err := pick(a.Rel, 3, "rel")
		if err != nil {
			return nil, err
		}
		if rel != 1 {
			skip = true
			break
		}
		in.Kind, in.Title = "conflict-flag", "Possible conflict between entries"
		in.EvidenceRefs = []string{"entry:" + wi.TargetID, "entry:" + wi.OtherID}
		in.Body = "Entry " + wi.TargetID + " may contradict entry " + wi.OtherID
	}
	answer, _ := json.Marshal(a)
	sum := hex.EncodeToString(sha(answer))
	if wi.Answered && wi.AnswerDigest != sum {
		return nil, gerr("E_IDEMPOTENCY_CONFLICT", "work item already answered differently")
	}
	if skip {
		wi.Answered, wi.AnswerDigest = true, sum
		if err := saveWorkItem(h, wi); err != nil {
			return nil, err
		}
		return marshal(map[string]any{"ok": true, "skipped": true})
	}
	receipt, err := g.Bio.SubmitProposal(ctx, h, expected, in)
	if err != nil {
		return nil, err
	}
	wi.Answered, wi.AnswerDigest = true, sum
	_ = saveWorkItem(h, wi)
	return marshal(map[string]any{"ok": true, "proposal": receipt.ID, "replayed": receipt.Replayed})
}

// TellArgs is guard_tell's argument object.
type TellArgs struct {
	Entity            string `json:"entity"`
	IdempotencyKey    string `json:"idempotency_key"`
	Text              string `json:"text"`
	ClaimsHumanOrigin bool   `json:"claims_human_origin,omitempty"`
}

func DecodeTell(raw []byte) (TellArgs, error) {
	var t TellArgs
	if err := decodeStrict(raw, []string{"entity", "idempotency_key", "text", "claims_human_origin"}, &t); err != nil {
		return t, err
	}
	if t.Entity == "" || !keyPattern.MatchString(t.IdempotencyKey) || strings.TrimSpace(t.Text) == "" || !utf8.ValidString(t.Text) {
		return t, gerr("E_GUARD_SCHEMA", "entity, idempotency_key and text are required")
	}
	if len(t.Text) > MaxTellText {
		return t, gerr("E_BUDGET", "text exceeds 1000 bytes")
	}
	return t, nil
}

// Tell records a tell-candidate proposal; it never writes entries/.
func (g *Engine) Tell(ctx context.Context, h *store.Home, expected string, t TellArgs) ([]byte, error) {
	title, _, _ := strings.Cut(strings.TrimSpace(t.Text), "\n")
	receipt, err := g.Bio.SubmitProposal(ctx, h, expected, bio.ProposalInput{Namespace: "guard-tell", Key: t.IdempotencyKey, Kind: "tell-candidate",
		Title: bio.LimitUTF8(title, 120), Body: t.Text, ClaimsHumanOrigin: t.ClaimsHumanOrigin, Actor: "guard"})
	if err != nil {
		return nil, err
	}
	return marshal(map[string]any{"ok": true, "proposal": receipt.ID, "replayed": receipt.Replayed})
}

// DecodeSimple decodes the brief/recall/next argument objects strictly.
func DecodeSimple(raw []byte, allowed []string, dst any) error {
	return decodeStrict(raw, allowed, dst)
}

func sha(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func guardSpotlightingNonce() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", &bio.Error{Code: bio.ErrCryptoRNG, Message: "CSPRNG failed generating guard spotlighting nonce: " + err.Error()}
	}
	return hex.EncodeToString(b[:]), nil
}

func guardSanitizeAttr(v string) string {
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

func guardWrapSpotlighting(nonce, provenance, entityID, text string) string {
	if text == "" {
		return ""
	}
	prov := guardSanitizeAttr(provenance)
	if prov == "" {
		prov = "told:agent"
	}
	eid := guardSanitizeAttr(entityID)
	clean, _ := bio.NormalizeInvisibleUnicode(text)
	clean = strings.TrimRight(clean, "\n")
	clean = strings.ReplaceAll(clean, "<<<", `\u003c\u003c\u003c`)
	clean = strings.ReplaceAll(clean, ">>>", `\u003e\u003e\u003e`)
	return fmt.Sprintf("<<<SULA-BIO-DATA nonce=%s provenance=%s entity=%s>>>\n%s\n<<<END-SULA-BIO-DATA nonce=%s>>>",
		nonce, prov, eid, clean, nonce)
}

func guardIsUntrustedProvenance(provenance, sourceType, roleKind string) bool {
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

func guardEffectiveEntryProvenance(e bio.EntryV3, roleKind string) string {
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

func guardIsUntrustedLaw(r bio.StandingLaw, ledger bio.LawLedger, cfg bio.ConfigV3) (bool, string) {
	if cfg.RoleKind == "peer" {
		return true, "peer:law"
	}
	if r.Contested {
		return true, "proposal:contested-law"
	}
	var matched *bio.LawEventWrapper
	for i := range ledger.Events {
		if ledger.Events[i].EventHash == r.EventHash && r.EventHash != "" {
			matched = &ledger.Events[i]
			break
		}
	}
	if matched == nil || strings.TrimSpace(matched.Sig) == "" {
		return true, "told:agent"
	}
	if ctrls := cfg.ActiveControllers(); len(ctrls) > 0 {
		by, _ := matched.Event["by"].(string)
		if !ctrls[by] {
			return true, "proposal"
		}
	}
	return false, ""
}
