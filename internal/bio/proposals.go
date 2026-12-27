package bio

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	ProposalFormat = "sula-bio/proposal@3"
	DecisionFormat = "sula-bio/proposal-decision@3"
	quotaFile      = "locks/guard_quota.json"
	maxProposal    = 64 << 10
)

// CanonProposalV3 lists the proposal frontmatter fields in wire order.
type CanonProposalV3 struct {
	Format            string   `json:"format"`
	ID                string   `json:"id"`
	EntityID          string   `json:"entity_id"`
	ProposalKind      string   `json:"proposal_kind"`
	TargetEntryID     string   `json:"target_entry_id,omitempty"`
	ProposedTopic     string   `json:"proposed_topic,omitempty"`
	ProposedKind      string   `json:"proposed_kind,omitempty"`
	ProposedTitle     string   `json:"proposed_title"`
	ProposedScope     string   `json:"proposed_scope,omitempty"`
	EvidenceRefs      []string `json:"evidence_refs,omitempty"`
	ClaimsHumanOrigin bool     `json:"claims_human_origin,omitempty"`
	WorkItemID        string   `json:"workitem_id,omitempty"`
	RecordedAt        string   `json:"recorded_at"`
	Actor             string   `json:"actor"`
	CanonVersion      int      `json:"canon_version"`
	RedactionPolicyID string   `json:"redaction_policy_id"`
	OperationDigest   string   `json:"operation_digest"`
	SHA256            string   `json:"sha256"`
}

type ProposalV3 struct {
	CanonProposalV3
	RecordSHA256 string `json:"record_sha256"`
	Body         string `json:"-"`
}

// CanonDecisionV3 lists the decision frontmatter fields in wire order.
type CanonDecisionV3 struct {
	Format            string `json:"format"`
	ID                string `json:"id"`
	EntityID          string `json:"entity_id"`
	ProposalID        string `json:"proposal_id"`
	Action            string `json:"action"`
	DecidedAt         string `json:"decided_at"`
	Reviewer          string `json:"reviewer"`
	Why               string `json:"why"`
	ResultEntryID     string `json:"result_entry_id,omitempty"`
	CanonVersion      int    `json:"canon_version"`
	RedactionPolicyID string `json:"redaction_policy_id"`
	SHA256            string `json:"sha256"`
}

type DecisionV3 struct {
	CanonDecisionV3
	RecordSHA256 string `json:"record_sha256"`
	Body         string `json:"-"`
}

type ProposalInput struct {
	Namespace         string   `json:"-"`
	Key               string   `json:"-"`
	Kind              string   `json:"proposal_kind"`
	TargetEntryID     string   `json:"target_entry_id,omitempty"`
	Topic             string   `json:"proposed_topic,omitempty"`
	ProposedKind      string   `json:"proposed_kind,omitempty"`
	Title             string   `json:"proposed_title"`
	Scope             string   `json:"proposed_scope,omitempty"`
	EvidenceRefs      []string `json:"evidence_refs,omitempty"`
	ClaimsHumanOrigin bool     `json:"claims_human_origin,omitempty"`
	WorkItemID        string   `json:"workitem_id,omitempty"`
	Body              string   `json:"-"`
	Actor             string   `json:"-"`
}

type AdjudicateInput struct {
	ID       string `json:"id"`
	Action   string `json:"action"`
	Why      string `json:"why"`
	Reviewer string `json:"reviewer,omitempty"`
}

type LawDraft struct {
	ExpectHead string   `json:"expect_head"`
	Scope      string   `json:"scope"`
	Text       string   `json:"text"`
	SourceRefs []string `json:"source_refs"`
}

type AdjudicateResult struct {
	Receipt
	DecisionID    string    `json:"decision_id"`
	ResultEntryID string    `json:"result_entry_id,omitempty"`
	LawDraft      *LawDraft `json:"law_draft,omitempty"`
}

type ProposalStatus struct {
	ProposalV3
	Status   string      `json:"status"`
	Decision *DecisionV3 `json:"decision,omitempty"`
}

type quotaLedger struct {
	EntityID string   `json:"entity_id"`
	Recent   []string `json:"recent"`
	Pending  []string `json:"pending"`
}

func ProposalID(entity, ns, key string) string {
	return "p-" + digest(FrameTupleV3("sula-bio/proposal-key@3", entity, ns, key))
}

func ProposalPath(id string) string { return path.Join("proposals", "items", id[2:4], id+".md") }
func DecisionPath(pid string) string {
	return path.Join("proposals", "decisions", pid[2:4], "d-"+pid[2:]+".md")
}

func (p ProposalV3) digestOperation() string {
	payload := struct {
		CanonVersion int    `json:"canon_version"`
		EntityID     string `json:"entity_id"`
		ID           string `json:"id"`
		ProposalInput
		BodySHA256 string `json:"body_sha256"`
	}{3, p.EntityID, p.ID, ProposalInput{Kind: p.ProposalKind, TargetEntryID: p.TargetEntryID, Topic: p.ProposedTopic, ProposedKind: p.ProposedKind,
		Title: p.ProposedTitle, Scope: p.ProposedScope, EvidenceRefs: p.EvidenceRefs, ClaimsHumanOrigin: p.ClaimsHumanOrigin, WorkItemID: p.WorkItemID}, p.SHA256}
	raw, _ := canonicalJSON(payload)
	return digest(append([]byte("sula-bio/proposal-digest@3\n"), raw...))
}

func (p ProposalV3) checksum() string {
	raw, _ := canonicalJSON(p.CanonProposalV3)
	return digest(append([]byte("sula-bio/proposal-record@3\n"), raw...))
}

func (d DecisionV3) checksum() string {
	raw, _ := canonicalJSON(d.CanonDecisionV3)
	return digest(append([]byte("sula-bio/proposal-decision-record@3\n"), raw...))
}

func (p ProposalV3) validate() error {
	bad := errors.New("invalid proposal")
	if p.Format != ProposalFormat || !proposalIDPattern.MatchString(p.ID) || !IsEntityID(p.EntityID) || p.CanonVersion != 3 ||
		!policyPattern.MatchString(p.RedactionPolicyID) || !hex64.MatchString(p.OperationDigest) || !singleLine(p.ProposedTitle, 160) ||
		!singleLine(p.Actor, 64) || !oneOf(p.ProposalKind, "classify", "extract", "conflict-flag", "law-hint", "tell-candidate") {
		return bad
	}
	if _, err := parseZonedTime(p.RecordedAt); err != nil {
		return bad
	}
	if p.TargetEntryID != "" && !IsEntryID(p.TargetEntryID) || p.ProposalKind != "tell-candidate" && p.TargetEntryID == "" {
		return bad
	}
	if p.ProposedTopic != "" && !IsTopic(p.ProposedTopic) || p.ProposedScope != "" && !IsTopic(p.ProposedScope) ||
		(p.ProposalKind == "law-hint") != (p.ProposedScope != "") || p.ClaimsHumanOrigin && p.ProposalKind != "tell-candidate" {
		return bad
	}
	if p.ProposedKind != "" && !oneOf(p.ProposedKind, "fact", "event", "decision", "boundary", "incident") {
		return bad
	}
	if len(p.EvidenceRefs) > 16 || !sortedUnique(p.EvidenceRefs) {
		return bad
	}
	for _, ref := range p.EvidenceRefs {
		if !validEvidence(ref) {
			return bad
		}
	}
	if !utf8.ValidString(p.Body) || len(p.Body) > maxProposal || p.Body != normalizeBody(p.Body) || p.SHA256 != digest([]byte(p.Body)) ||
		p.OperationDigest != p.digestOperation() {
		return bad
	}
	return nil
}

func (d DecisionV3) validate() error {
	if d.Format != DecisionFormat || !proposalIDPattern.MatchString(d.ProposalID) || d.ID != "d-"+d.ProposalID[2:] || !IsEntityID(d.EntityID) ||
		!oneOf(d.Action, "accept", "reject") || !singleLine(d.Reviewer, 64) || !singleLine(d.Why, 4096) || d.CanonVersion != 3 ||
		!policyPattern.MatchString(d.RedactionPolicyID) || d.ResultEntryID != "" && !IsEntryID(d.ResultEntryID) {
		return errors.New("invalid proposal decision")
	}
	if _, err := parseZonedTime(d.DecidedAt); err != nil {
		return errors.New("invalid decision time")
	}
	if d.Body != normalizeBody(d.Body) || d.SHA256 != digest([]byte(d.Body)) {
		return errors.New("invalid decision body")
	}
	return nil
}

func encodeFrontmatter(meta any, body string) ([]byte, error) {
	raw, err := canonicalJSON(meta)
	if err != nil {
		return nil, err
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteString("---\n")
	for _, k := range keys {
		b.WriteString(k)
		b.WriteString(": ")
		b.Write(obj[k])
		b.WriteByte('\n')
	}
	b.WriteString("---\n\n")
	b.WriteString(normalizeBody(body))
	return []byte(b.String()), nil
}

func decodeFrontmatter(data []byte, dst any) (string, error) {
	if !utf8.Valid(data) {
		return "", errors.New("invalid UTF-8")
	}
	s := string(data)
	if !strings.HasPrefix(s, "---\n") {
		return "", errors.New("missing frontmatter start")
	}
	hdr, body, ok := strings.Cut(s[4:], "\n---\n\n")
	if !ok {
		return "", errors.New("missing frontmatter end")
	}
	var jb strings.Builder
	jb.WriteByte('{')
	first := true
	for line := range strings.SplitSeq(hdr, "\n") {
		k, v, ok := strings.Cut(line, ": ")
		if !ok || k == "" {
			return "", errors.New("invalid frontmatter line")
		}
		if !first {
			jb.WriteByte(',')
		}
		first = false
		kb, _ := json.Marshal(k)
		jb.Write(kb)
		jb.WriteByte(':')
		jb.WriteString(v)
	}
	jb.WriteByte('}')
	if err := json.Unmarshal([]byte(jb.String()), dst); err != nil {
		return "", err
	}
	return normalizeBody(body), nil
}

func MarshalProposal(p ProposalV3) ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	p.RecordSHA256 = p.checksum()
	return encodeFrontmatter(p, p.Body)
}

func ParseProposal(data []byte) (ProposalV3, error) {
	p, err := parseProposalStrict(data)
	if err == nil {
		return p, nil
	}
	if HasCRLF(data) {
		if lfP, lfErr := parseProposalStrict(NormalizeCRLF(data)); lfErr == nil {
			return lfP, nil
		}
	}
	return ProposalV3{}, err
}

func parseProposalStrict(data []byte) (ProposalV3, error) {
	var p ProposalV3
	var err error
	if p.Body, err = decodeFrontmatter(data, &p); err != nil {
		return ProposalV3{}, err
	}
	if err := p.validate(); err != nil {
		return ProposalV3{}, err
	}
	if p.RecordSHA256 != p.checksum() {
		return ProposalV3{}, errors.New("proposal checksum mismatch")
	}
	return p, nil
}

func MarshalDecision(d DecisionV3) ([]byte, error) {
	if err := d.validate(); err != nil {
		return nil, err
	}
	d.RecordSHA256 = d.checksum()
	return encodeFrontmatter(d, d.Body)
}

func ParseDecision(data []byte) (DecisionV3, error) {
	d, err := parseDecisionStrict(data)
	if err == nil {
		return d, nil
	}
	if HasCRLF(data) {
		if lfD, lfErr := parseDecisionStrict(NormalizeCRLF(data)); lfErr == nil {
			return lfD, nil
		}
	}
	return DecisionV3{}, err
}

func parseDecisionStrict(data []byte) (DecisionV3, error) {
	var d DecisionV3
	var err error
	if d.Body, err = decodeFrontmatter(data, &d); err != nil {
		return DecisionV3{}, err
	}
	if err := d.validate(); err != nil {
		return DecisionV3{}, err
	}
	if d.RecordSHA256 != d.checksum() {
		return DecisionV3{}, errors.New("decision checksum mismatch")
	}
	return d, nil
}

func ReadProposal(root *os.Root, id, entity string) (ProposalV3, error) {
	if !proposalIDPattern.MatchString(id) {
		return ProposalV3{}, errors.New("invalid proposal ID")
	}
	data, err := store.ReadRegularBounded(root, ProposalPath(id), maxProposal+8192)
	if err != nil {
		return ProposalV3{}, err
	}
	p, err := ParseProposal(data)
	if err == nil && (p.ID != id || p.EntityID != entity) {
		err = errors.New("foreign-proposal")
	}
	return p, err
}

func ReadDecision(root *os.Root, pid, entity string) (DecisionV3, error) {
	if !proposalIDPattern.MatchString(pid) {
		return DecisionV3{}, errors.New("invalid proposal ID")
	}
	data, err := store.ReadRegularBounded(root, DecisionPath(pid), maxProposal+8192)
	if err != nil {
		return DecisionV3{}, err
	}
	d, err := ParseDecision(data)
	if err == nil && (d.ProposalID != pid || d.EntityID != entity) {
		err = errors.New("foreign-decision")
	}
	return d, err
}

// EnumerateProposals returns all proposals with their decisions; missing
// directories are an empty set so pre-proposal ledgers stay readable.
func EnumerateProposals(root *os.Root, cfg ConfigV3) ([]ProposalStatus, error) {
	return enumerateProposalsCore(root, nil, cfg, nil, false)
}

// EnumerateProposalsWithEntries reuses already-loaded entries (avoiding a full
// disk scan of entries/) when proposals exist and target healthy entries, while
// falling back to EnumerateEntriesReport whenever a proposal target is not in
// preloaded entries so damaged entry IDs are never misclassified as stale.
func EnumerateProposalsWithEntries(root *os.Root, cfg ConfigV3, entries []EntryV4) ([]ProposalStatus, error) {
	return enumerateProposalsCore(root, nil, cfg, entries, true)
}

// EnumerateProposalsWithHome reuses already-loaded entries and recorded entry
// damage for h, falling back to EnumerateEntriesReport if an undecided proposal
// references an entry ID absent from both.
func EnumerateProposalsWithHome(h *store.Home, cfg ConfigV3, entries []EntryV4) ([]ProposalStatus, error) {
	if h == nil {
		return nil, nil
	}
	return enumerateProposalsCore(h.Root(), h, cfg, entries, true)
}

func enumerateProposalsCore(root *os.Root, h *store.Home, cfg ConfigV3, preloaded []EntryV4, hasPreloaded bool) ([]ProposalStatus, error) {
	ids, err := listShardFiles(root, "proposals/items", "p-")
	if err != nil {
		return nil, err
	}
	decisions, err := listShardFiles(root, "proposals/decisions", "d-")
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 && len(decisions) == 0 {
		return nil, nil
	}

	known := make(map[string]bool, len(ids))
	for _, id := range ids {
		known["d-"+id[2:]] = true
	}
	for _, id := range decisions {
		if !known[id] {
			return nil, detail("E_CORRUPT_ENTRY", "decision without proposal", "id", id)
		}
	}

	var (
		present      map[string]bool
		superseded   map[string]bool
		loaded       bool
		fullVerified bool
	)
	loadFull := func() error {
		if fullVerified {
			return nil
		}
		// Only IDs are needed here; damage is reported by the entry readers.
		entries, damage, eErr := EnumerateEntriesReport(root, entryVerifyOptions(root, cfg))
		if eErr != nil {
			return eErr
		}
		present = make(map[string]bool, len(entries)+len(damage))
		for _, d := range damage {
			if d.ID != "" {
				present[d.ID] = true
			}
		}
		for _, e := range entries {
			present[e.ID] = true
		}
		superseded = SupersededEntries(entries)
		loaded = true
		fullVerified = true
		return nil
	}
	ensureEntries := func() error {
		if loaded {
			return nil
		}
		if !hasPreloaded {
			return loadFull()
		}
		loaded = true
		dmg := currentDamage(h, "entries")
		present = make(map[string]bool, len(preloaded)+len(dmg))
		for _, d := range dmg {
			if d.ID != "" {
				present[d.ID] = true
			}
		}
		for _, e := range preloaded {
			present[e.ID] = true
		}
		superseded = SupersededEntries(preloaded)
		return nil
	}

	var out []ProposalStatus
	for _, id := range ids {
		p, err := ReadProposal(root, id, cfg.EntityID)
		if err != nil {
			return nil, detail("E_CORRUPT_ENTRY", "proposal failed validation", "id", id)
		}
		status := ProposalStatus{ProposalV3: p, Status: "pending"}
		d, err := ReadDecision(root, id, cfg.EntityID)
		switch {
		case err == nil:
			status.Decision = &d
			status.Status = map[string]string{"accept": "accepted", "reject": "rejected"}[d.Action]
		case !errors.Is(err, os.ErrNotExist):
			return nil, detail("E_CORRUPT_ENTRY", "decision failed validation", "id", id)
		case p.TargetEntryID != "":
			if err := ensureEntries(); err != nil {
				return nil, err
			}
			// If a target ID is absent from preloaded healthy entries (and recorded
			// damage), fall back to EnumerateEntriesReport once so any damaged file on
			// disk is still recognized as present rather than misclassified as stale.
			if !present[p.TargetEntryID] && !fullVerified {
				if err := loadFull(); err != nil {
					return nil, err
				}
			}
			if !present[p.TargetEntryID] || superseded[p.TargetEntryID] {
				status.Status = "stale"
			}
		}
		out = append(out, status)
	}
	slices.SortFunc(out, func(a, b ProposalStatus) int {
		if n := strings.Compare(b.RecordedAt, a.RecordedAt); n != 0 {
			return n
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

func listShardFiles(root *os.Root, dir, prefix string) ([]string, error) {
	st, err := root.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !st.IsDir() {
		return nil, errors.New(dir + " is not a directory")
	}
	shards, err := readShard(root, dir)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, shard := range shards {
		if store.ClassifyEntryName(shard.Name()) != store.EntryNormal {
			continue
		}
		if !shardName.MatchString(shard.Name()) || !shard.IsDir() {
			return nil, errors.New("invalid shard under " + dir)
		}
		files, err := readShard(root, dir+"/"+shard.Name())
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			if store.ClassifyEntryName(f.Name()) != store.EntryNormal {
				continue
			}
			id, ok := strings.CutSuffix(f.Name(), ".md")
			if !ok {
				return nil, errors.New("unexpected file under " + dir)
			}
			if !strings.HasPrefix(id, prefix) || !hex64.MatchString(id[2:]) || id[2:4] != shard.Name() {
				return nil, errors.New("invalid proposal path " + f.Name())
			}
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids, nil
}

func pendingCount(list []ProposalStatus) int {
	n := 0
	for _, p := range list {
		if p.Status == "pending" {
			n++
		}
	}
	return n
}

func (s *Service) prepareProposal(entity string, in ProposalInput, now time.Time, policy redact.Policy) (ProposalV3, Receipt, error) {
	counts := Receipt{EntityID: entity}
	clean := func(v string) string {
		r := policy.Redact(v)
		counts.RedactionCount += r.Count
		counts.Redactions = append(counts.Redactions, r.Hits...)
		return r.Text
	}
	if !oneOf(in.Namespace, "workitem", "guard-tell") || !singleLine(in.Key, 128) || policy.Redact(in.Key).Count != 0 {
		return ProposalV3{}, counts, fail("E_GUARD_SCHEMA", "invalid proposal key")
	}
	if !utf8.ValidString(in.Body) || len(in.Body) > maxProposal {
		return ProposalV3{}, counts, fail("E_BUDGET", "proposal body too large")
	}
	if in.Actor == "" {
		in.Actor = "guard"
	}
	refs := make([]string, 0, len(in.EvidenceRefs))
	for _, ref := range in.EvidenceRefs {
		refs = append(refs, clean(ref))
	}
	p := ProposalV3{CanonProposalV3: CanonProposalV3{
		Format: ProposalFormat, ID: ProposalID(entity, in.Namespace, in.Key), EntityID: entity, ProposalKind: in.Kind,
		TargetEntryID: in.TargetEntryID, ProposedTopic: in.Topic, ProposedKind: in.ProposedKind, ProposedTitle: LimitUTF8(clean(in.Title), 160),
		ProposedScope: in.Scope, EvidenceRefs: unique(refs), ClaimsHumanOrigin: in.ClaimsHumanOrigin, WorkItemID: in.WorkItemID,
		RecordedAt: now.UTC().Format(time.RFC3339Nano), Actor: LimitUTF8(clean(in.Actor), 64), CanonVersion: 3, RedactionPolicyID: policy.ID(),
	}, Body: normalizeBody(clean(in.Body))}
	if len(p.EvidenceRefs) == 0 {
		p.EvidenceRefs = nil
	}
	p.SHA256 = digest([]byte(p.Body))
	p.OperationDigest = p.digestOperation()
	if err := p.validate(); err != nil {
		return ProposalV3{}, counts, fail("E_GUARD_SCHEMA", err.Error())
	}
	counts.ID = p.ID
	counts.Redactions = collapseHits(counts.Redactions)
	return p, counts, nil
}

func readQuota(sharedRoot, privateRoot *os.Root, cfg ConfigV3, now time.Time) (quotaLedger, error) {
	var raw []byte
	var err error
	if privateRoot != nil {
		raw, err = store.ReadRegularBounded(privateRoot, quotaFile, 1<<20)
	}
	if privateRoot == nil || err != nil {
		raw, err = store.ReadRegularBounded(sharedRoot, quotaFile, 1<<20)
	}
	var q quotaLedger
	if err == nil && json.Unmarshal(raw, &q) == nil && q.EntityID == cfg.EntityID && q.Recent != nil && q.Pending != nil {
		return pruneQuota(q, now), nil
	}
	// The quota ledger is rebuildable: recover it from proposals on disk.
	list, err := EnumerateProposals(sharedRoot, cfg)
	if err != nil {
		return q, err
	}
	q = quotaLedger{EntityID: cfg.EntityID, Recent: []string{}, Pending: []string{}}
	for _, p := range list {
		q.Recent = append(q.Recent, p.RecordedAt)
		if p.Status == "pending" || p.Status == "stale" {
			q.Pending = append(q.Pending, p.ID)
		}
	}
	return pruneQuota(q, now), nil
}

func pruneQuota(q quotaLedger, now time.Time) quotaLedger {
	recent := []string{}
	for _, at := range q.Recent {
		t, err := time.Parse(time.RFC3339Nano, at)
		if err == nil && now.Sub(t) < time.Hour && !t.After(now.Add(time.Minute)) {
			recent = append(recent, at)
		}
	}
	slices.Sort(recent)
	q.Recent = recent
	slices.Sort(q.Pending)
	q.Pending = slices.Compact(q.Pending)
	return q
}

func writeQuota(tx *store.Tx, q quotaLedger) error {
	raw, err := json.Marshal(q)
	if err != nil {
		return err
	}
	return tx.Replace(quotaFile, raw, "guard-quota")
}

// QuotaState reports the rolling count and pending count without writing.
func QuotaState(root *os.Root, cfg ConfigV3, now time.Time) (recent, pending int, err error) {
	q, err := readQuota(root, nil, cfg, now)
	return len(q.Recent), len(q.Pending), err
}

// SubmitProposal records an L2 candidate in proposals/items only. It never
// touches entries/ or the law history.
func (s *Service) SubmitProposal(ctx context.Context, h *store.Home, expected string, in ProposalInput) (Receipt, error) {
	cfg, err := CheckWriteIdentity(h, expected)
	if err != nil {
		return Receipt{}, err
	}
	if !cfg.Policy.GuardEnabled {
		return Receipt{}, fail("E_GUARD_FORBIDDEN", "guard proposals are disabled for this entity")
	}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return Receipt{}, err
	}
	now := s.now()
	p, receipt, err := s.prepareProposal(cfg.EntityID, in, now, policy)
	if err != nil {
		return Receipt{}, err
	}
	err = h.Update(ctx, func(tx *store.Tx) error {
		cfg, err := CheckWriteIdentity(h, expected)
		if err != nil {
			return err
		}
		existing, err := ReadProposal(h.Root(), p.ID, cfg.EntityID)
		if err == nil {
			if existing.OperationDigest != p.OperationDigest {
				return detail("E_IDEMPOTENCY_CONFLICT", "proposal key was used for a different answer", "id", existing.ID)
			}
			receipt.Replayed = true
			return tx.SyncExisting(ProposalPath(p.ID))
		}
		if !errors.Is(err, os.ErrNotExist) {
			var bioErr *Error
			if errors.As(err, &bioErr) {
				return err
			}
			var storeErr *store.Error
			if errors.As(err, &storeErr) {
				return err
			}
			return detail("E_CORRUPT_ENTRY", fmt.Sprintf("existing proposal failed validation: %v", err), "id", p.ID)
		}
		if p.TargetEntryID != "" {
			if _, err := ReadEntry(h.Root(), cfg, p.TargetEntryID); err != nil {
				return fail("E_GUARD_STALE", "proposal target no longer exists")
			}
		}
		q, err := readQuota(h.Root(), h.PrivateRoot(), cfg, now)
		if err != nil {
			return err
		}
		if len(q.Recent) >= cfg.Policy.GuardRate {
			return detail("E_GUARD_QUOTA", "hourly proposal quota exhausted", "limit", cfg.Policy.GuardRate)
		}
		if len(q.Pending) >= cfg.Policy.GuardCap {
			return detail("E_GUARD_QUOTA", "pending proposal cap reached", "limit", cfg.Policy.GuardCap)
		}
		data, err := MarshalProposal(p)
		if err != nil {
			return err
		}
		for _, dir := range []string{"proposals", "proposals/items"} {
			if err := tx.EnsureDir(dir); err != nil {
				return err
			}
		}
		if err := tx.EnsureShardDir("proposals/items", p.ID[2:4]); err != nil {
			return err
		}
		if err := tx.PublishNew(ProposalPath(p.ID), data, p.ID); err != nil {
			return err
		}
		q.Recent = append(q.Recent, p.RecordedAt)
		q.Pending = append(q.Pending, p.ID)
		return writeQuota(tx, pruneQuota(q, now))
	})
	return receipt, err
}

// AdjudicateProposal accepts or rejects one proposal. Accepted candidates are
// promoted with a key derived from the proposal, so retries never duplicate.
func (s *Service) AdjudicateProposal(ctx context.Context, h *store.Home, expected string, in AdjudicateInput) (AdjudicateResult, error) {
	cfg, err := CheckWriteIdentity(h, expected)
	if err != nil {
		return AdjudicateResult{}, err
	}
	if !proposalIDPattern.MatchString(in.ID) || !oneOf(in.Action, "accept", "reject") {
		return AdjudicateResult{}, errors.New("proposal id and action accept|reject are required")
	}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return AdjudicateResult{}, err
	}
	if in.Reviewer == "" {
		in.Reviewer = defaultActor()
	}
	result := AdjudicateResult{Receipt: Receipt{EntityID: cfg.EntityID, ID: in.ID}, DecisionID: "d-" + in.ID[2:]}
	why := policy.Redact(in.Why)
	reviewer := policy.Redact(in.Reviewer)
	result.RedactionCount = why.Count + reviewer.Count
	if !singleLine(why.Text, 4096) || !singleLine(reviewer.Text, 64) {
		return result, errors.New("adjudication requires a single-line why")
	}
	now := s.now()
	err = h.Update(ctx, func(tx *store.Tx) error {
		cfg, err := CheckWriteIdentity(h, expected)
		if err != nil {
			return err
		}
		p, err := ReadProposal(h.Root(), in.ID, cfg.EntityID)
		if errors.Is(err, os.ErrNotExist) {
			return fail("E_ENTITY_NOT_FOUND", "proposal not found")
		}
		if err != nil {
			return detail("E_CORRUPT_ENTRY", "proposal failed validation", "id", in.ID)
		}
		if old, err := ReadDecision(h.Root(), in.ID, cfg.EntityID); err == nil {
			if old.Action != in.Action || old.Why != why.Text {
				return detail("E_PROPOSAL_ALREADY_DECIDED", "proposal already has a decision", "action", old.Action)
			}
			result.Replayed, result.ResultEntryID = true, old.ResultEntryID
			if p.ProposalKind == "law-hint" && old.Action == "accept" {
				result.LawDraft, err = lawDraft(h, cfg, p)
			}
			return err
		} else if !errors.Is(err, os.ErrNotExist) {
			return detail("E_CORRUPT_ENTRY", "decision failed validation", "id", in.ID)
		}
		if in.Action == "accept" && p.ProposalKind != "law-hint" {
			req, route := promotion(p)
			receipt, err := s.writeEntryV4(h, tx, cfg, req, route, now, policy)
			if err != nil {
				return err
			}
			result.ResultEntryID = receipt.ID
		}
		if in.Action == "accept" && p.ProposalKind == "law-hint" {
			if result.LawDraft, err = lawDraft(h, cfg, p); err != nil {
				return err
			}
		}
		d := DecisionV3{CanonDecisionV3: CanonDecisionV3{
			Format: DecisionFormat, ID: result.DecisionID, EntityID: cfg.EntityID, ProposalID: p.ID, Action: in.Action,
			DecidedAt: now.Format(time.RFC3339Nano), Reviewer: reviewer.Text, Why: why.Text, ResultEntryID: result.ResultEntryID,
			CanonVersion: 3, RedactionPolicyID: policy.ID(),
		}, Body: normalizeBody(why.Text)}
		d.SHA256 = digest([]byte(d.Body))
		data, err := MarshalDecision(d)
		if err != nil {
			return err
		}
		for _, dir := range []string{"proposals", "proposals/decisions"} {
			if err := tx.EnsureDir(dir); err != nil {
				return err
			}
		}
		if err := tx.EnsureShardDir("proposals/decisions", p.ID[2:4]); err != nil {
			return err
		}
		if err := tx.PublishNew(DecisionPath(p.ID), data, d.ID); err != nil {
			return err
		}
		q, err := readQuota(h.Root(), h.PrivateRoot(), cfg, now)
		if err != nil {
			return err
		}
		q.Pending = slices.DeleteFunc(q.Pending, func(id string) bool { return id == p.ID })
		return writeQuota(tx, q)
	})
	return result, err
}

func lawDraft(h *store.Home, cfg Config, p ProposalV3) (*LawDraft, error) {
	ledger, err := ReadLawsForWrite(h, cfg)
	if err != nil {
		return nil, err
	}
	return &LawDraft{ExpectHead: ledger.Head, Scope: p.ProposedScope, Text: strings.TrimSpace(p.Body),
		SourceRefs: []string{"entry:" + p.TargetEntryID}}, nil
}

func promotion(p ProposalV3) (RecordInput, recordRoute) {
	route := recordRoute{namespace: "promote", channel: "proposal-accept", tier: "l1", promotedFrom: p.ID}
	req := RecordInput{Topic: p.ProposedTopic, Title: p.ProposedTitle, Body: p.Body, Actor: "guard-review",
		IdempotencyKey: "proposal:" + p.ID, SourceType: "inferred", Confidence: "likely"}
	target := "entry:" + p.TargetEntryID
	switch p.ProposalKind {
	case "classify":
		req.Kind, req.Annotates = "annotation", p.TargetEntryID
		req.EvidenceRefs = []string{target, "proposal:" + p.ID}
	case "extract":
		req.Kind = p.ProposedKind
		req.EvidenceRefs = []string{target, "proposal:" + p.ID}
	case "conflict-flag":
		req.Kind, req.Annotates = "annotation", p.TargetEntryID
		req.EvidenceRefs = append(slices.Clone(p.EvidenceRefs), "proposal:"+p.ID)
		for _, ref := range p.EvidenceRefs {
			if id, ok := strings.CutPrefix(ref, "entry:"); ok && id != p.TargetEntryID {
				req.ConflictsWith = append(req.ConflictsWith, id)
			}
		}
	case "tell-candidate":
		req.Kind, req.SourceType, req.Confidence = "fact", "told:agent", "reported"
		req.EvidenceRefs = []string{"proposal:" + p.ID}
		if p.ClaimsHumanOrigin {
			req.Body = "[unverified human-origin claim relayed via guard]\n" + p.Body
		}
	}
	if req.Kind == "" {
		req.Kind = "fact"
	}
	if req.Topic == "" {
		req.Topic = "unsorted"
	}
	return req, route
}

// ListProposals filters proposals by status (pending|accepted|rejected|stale).
func ListProposals(root *os.Root, cfg ConfigV3, status string, limit int) ([]ProposalStatus, error) {
	if status != "" && !oneOf(status, "pending", "accepted", "rejected", "stale") {
		return nil, errors.New("status must be pending|accepted|rejected|stale")
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	all, err := EnumerateProposals(root, cfg)
	if err != nil {
		return nil, err
	}
	out := []ProposalStatus{}
	for _, p := range all {
		if (status == "" || p.Status == status) && len(out) < limit {
			out = append(out, p)
		}
	}
	return out, nil
}

// ShowProposal returns one proposal with its body and decision.
func ShowProposal(root *os.Root, cfg ConfigV3, id string) (map[string]any, error) {
	all, err := EnumerateProposals(root, cfg)
	if err != nil {
		return nil, err
	}
	for _, p := range all {
		if p.ID == id {
			return map[string]any{"proposal": p, "body": p.Body}, nil
		}
	}
	return nil, fail("E_ENTITY_NOT_FOUND", "proposal not found")
}
