package bio

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

type Receipt struct {
	EntityID          string       `json:"entity_id"`
	ID                string       `json:"id"`
	Seal              string       `json:"seal,omitempty"`
	Head              string       `json:"head,omitempty"`
	ExpectRev         string       `json:"expect_rev,omitempty"`
	Replayed          bool         `json:"replayed"`
	PolicyUpgraded    bool         `json:"policy_upgraded,omitempty"`
	ProjectionPending bool         `json:"projection_pending,omitempty"`
	RedactionCount    int          `json:"redaction_count"`
	Redactions        []redact.Hit `json:"redactions,omitempty"`
	Guidance          []string     `json:"guidance,omitempty"`
	Echo              string       `json:"echo,omitempty"`
	HumanGrounded     *bool        `json:"human_grounded,omitempty"`
	Warnings          []string     `json:"warnings,omitempty"`
}

type Service struct {
	Clock          func() time.Time
	BlocklistPath  string
	Reranker       Reranker
	policyOverride *redact.Policy
}

func (s *Service) now() time.Time {
	if s.Clock != nil {
		return s.Clock().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) PolicyFor(h *store.Home) (redact.Policy, error) {
	return s.PolicyForPath(h.Path())
}

func (s *Service) PolicyForPath(p string) (redact.Policy, error) {
	if s.policyOverride != nil {
		return *s.policyOverride, nil
	}
	return redact.LoadPolicy(s.BlocklistPath, p)
}

type RecordInput struct {
	Kind     string   `json:"kind"`
	Topic    string   `json:"topic"`
	Title    string   `json:"title"`
	Body     string   `json:"body"`
	Tags     []string `json:"tags,omitempty"`
	Concepts []string `json:"concepts,omitempty"`
	Anchors  []string `json:"anchors,omitempty"`
	Quotes   []string `json:"quotes,omitempty"`
	EventTime
	Now                  bool                              `json:"-"`
	SourceType           string                            `json:"source_type"`
	Provenance           string                            `json:"provenance,omitempty"`
	Actor                string                            `json:"actor,omitempty"`
	RelayedBy            string                            `json:"relayed_by,omitempty"`
	Confidence           string                            `json:"confidence,omitempty"`
	EvidenceRefs         []string                          `json:"evidence_refs,omitempty"`
	SubjectKey           string                            `json:"subject_key,omitempty"`
	KeyBy                string                            `json:"key_by,omitempty"`
	KeyGiven             string                            `json:"key_given,omitempty"`
	ValidFrom            string                            `json:"valid_from,omitempty"`
	Shape                []string                          `json:"shape,omitempty"`
	Quote                string                            `json:"quote,omitempty"`
	AmendTarget          string                            `json:"target,omitempty"`
	AmendKey             string                            `json:"key,omitempty"`
	AmendAlias           []string                          `json:"alias,omitempty"`
	AmendFold            string                            `json:"fold,omitempty"`
	AmendVerdict         string                            `json:"verdict,omitempty"`
	AmendAt              string                            `json:"at,omitempty"`
	Amend                []AmendSpec                       `json:"amend,omitempty"`
	IdempotencyKey       string                            `json:"idempotency_key,omitempty"`
	ExpectLedgerHead     string                            `json:"expect_ledger_head,omitempty"`
	ExpectGovDigest      string                            `json:"expect_gov_digest,omitempty"`
	RequireActiveEntries []string                          `json:"require_active_entries,omitempty"`
	Supersedes           string                            `json:"supersedes,omitempty"`
	AdditionalParents    []string                          `json:"additional_parents,omitempty"`
	ConflictsWith        []string                          `json:"conflicts_with,omitempty"`
	Annotates            string                            `json:"annotates,omitempty"`
	Resolves             []string                          `json:"resolves,omitempty"`
	ImportedFrom         string                            `json:"imported_from,omitempty"`
	TemporalLaw          string                            `json:"temporal_law,omitempty"`
	ReviewAt             string                            `json:"review_at,omitempty"`
	ActorRole            string                            `json:"actor_role,omitempty"`
	Model                string                            `json:"model,omitempty"`
	Harness              string                            `json:"harness,omitempty"`
	Machine              string                            `json:"machine,omitempty"`
	Voice                string                            `json:"voice,omitempty"`
	Scope                string                            `json:"scope,omitempty"`
	Signer               string                            `json:"signer,omitempty"`
	SignerPubKey         string                            `json:"-"`
	Sig                  string                            `json:"sig,omitempty"`
	SignFunc             func(seal string) (string, error) `json:"-"`
	ExtraEnvelope        map[string]any                    `json:"-"`
	ExtraContentMeta     map[string]any                    `json:"-"`
	Channel              string                            `json:"-"`
}

type recordRoute struct {
	namespace, channel, tier, adapter, mode, promotedFrom string
}

// ValidateChannelProvenance enforces SPEC-1.0 §8.5 channel-stamped provenance ceilings.
// Callers attempting to self-assert a provenance tier exceeding channel authority fail
// closed with E_PROVENANCE.
func ValidateChannelProvenance(channel, sourceType, provenance string, hasValidHumanSig, hasValidAgentSig bool) (string, string, error) {
	ch := strings.TrimSpace(channel)
	if ch == "" {
		ch = "cli"
	}
	prov := strings.TrimSpace(provenance)
	if strings.HasSuffix(prov, "✓") {
		if prov == "told:human✓" && !hasValidHumanSig {
			return "", "", fail(ErrProvenance, "told:human✓ requires a valid human controller SSHSIG")
		}
		if prov == "told:agent✓" && !hasValidAgentSig {
			return "", "", fail(ErrProvenance, "told:agent✓ requires a valid agent SSHSIG")
		}
		if prov != "told:human✓" && prov != "told:agent✓" {
			return "", "", fail(ErrProvenance, fmt.Sprintf("invalid signed provenance %q", prov))
		}
	}
	switch ch {
	case "mcp":
		if sourceType == "told:human" || strings.HasPrefix(prov, "told:human") {
			return "", "", fail(ErrProvenance, "MCP channel cannot self-assert told:human provenance (max unsigned: told:agent)")
		}
		if strings.HasPrefix(prov, "observed:") || strings.HasPrefix(prov, "signal:") || strings.HasPrefix(prov, "imported:") {
			return "", "", fail(ErrProvenance, fmt.Sprintf("provenance %q is forbidden via MCP record channel", prov))
		}
		if sourceType == "" || sourceType == "unspecified" {
			return "", "", fail(ErrProvenance, "source_type is required over MCP (must be \"told:agent\" or \"inferred\")")
		}
		if sourceType == "told" || sourceType == "told:agent" {
			if hasValidAgentSig {
				return "told", "told:agent✓", nil
			}
			return "told", "told:agent", nil
		}
		if sourceType == "inferred" {
			return "inferred", "inferred:agent", nil
		}
		return "", "", fail(ErrProvenance, fmt.Sprintf("source_type %q over channel \"mcp\" is reserved for internal ingestion adapters", sourceType))

	case "cli-noninteractive", "pipe", "hook":
		if strings.HasPrefix(prov, "observed:") || strings.HasPrefix(prov, "signal:") || strings.HasPrefix(prov, "imported:") {
			return "", "", fail(ErrProvenance, fmt.Sprintf("provenance %q is forbidden via channel %q", prov, ch))
		}
		if sourceType == "told:human" || strings.HasPrefix(prov, "told:human") {
			if !hasValidHumanSig {
				return "", "", fail(ErrProvenance, "non-interactive CLI/pipe/hook cannot assert told:human without a valid human controller SSHSIG")
			}
			return "told", "told:human✓", nil
		}
		if strings.HasPrefix(prov, "inferred:") || sourceType == "inferred" {
			return "inferred", "inferred:agent", nil
		}
		if sourceType == "" || sourceType == "unspecified" || sourceType == "told" || sourceType == "told:agent" {
			if hasValidHumanSig && !strings.HasPrefix(prov, "told:agent") {
				return "told", "told:human✓", nil
			}
			if hasValidAgentSig {
				return "told", "told:agent✓", nil
			}
			return "told", "told:agent", nil
		}
		return "", "", fail(ErrProvenance, fmt.Sprintf("source_type %q over channel %q is not permitted", sourceType, ch))

	case "cli":
		if strings.HasPrefix(prov, "observed:") || strings.HasPrefix(prov, "signal:") || strings.HasPrefix(prov, "imported:") {
			return "", "", fail(ErrProvenance, fmt.Sprintf("provenance %q is reserved for internal ingestion adapters", prov))
		}
		if strings.HasPrefix(prov, "inferred:") {
			return "inferred", "inferred:agent", nil
		}
		if strings.HasPrefix(prov, "told:agent") {
			if hasValidAgentSig {
				return "told", "told:agent✓", nil
			}
			return "told", "told:agent", nil
		}
		switch sourceType {
		case "", "unspecified", "told", "told:human":
			if hasValidHumanSig {
				return "told", "told:human✓", nil
			}
			return "told", "told:human", nil
		case "told:agent":
			if hasValidAgentSig {
				return "told", "told:agent✓", nil
			}
			return "told", "told:agent", nil
		case "inferred":
			return "inferred", "inferred:agent", nil
		default:
			return "", "", fail(ErrProvenance, fmt.Sprintf("source_type %q over channel %q is reserved for internal ingestion adapters", sourceType, ch))
		}
	default:
		return "", "", fail(ErrProvenance, fmt.Sprintf("channel %q is reserved for internal ingestion adapters", ch))
	}
}

func (s *Service) Record(ctx context.Context, h *store.Home, expected string, req RecordInput) (Receipt, error) {
	if req.Channel == "" {
		req.Channel = "cli"
	}
	if !oneOf(req.Channel, "cli", "cli-noninteractive", "pipe", "hook", "mcp") {
		return Receipt{}, fail(ErrProvenance, fmt.Sprintf("channel %q is reserved for internal ingestion adapters", req.Channel))
	}
	if req.Kind == "observation" {
		return Receipt{}, fail(ErrProvenance, fmt.Sprintf("kind \"observation\" over channel %q is reserved for internal observers", req.Channel))
	}
	if req.Basis == "clock" {
		return Receipt{}, fail(ErrProvenance, fmt.Sprintf("event_time.basis \"clock\" over channel %q is reserved for internal clock stamping", req.Channel))
	}
	if (req.Sig != "" || req.SignFunc != nil) && strings.TrimSpace(req.Signer) == "" {
		return Receipt{}, fail(ErrBadSignature, "sig requires signer fingerprint")
	}
	// Tentative signed-provenance flags; cryptographic SSHSIG verification over the
	// resulting entry seal is enforced fail-closed inside writeEntryV4 BEFORE publish!
	hasSig := (req.Sig != "" || req.SignFunc != nil) && strings.TrimSpace(req.Signer) != ""
	hasHumanSig := hasSig && req.Channel != "mcp"
	hasAgentSig := hasSig && req.Channel == "mcp"
	normSrc, normProv, err := ValidateChannelProvenance(req.Channel, req.SourceType, req.Provenance, hasHumanSig, hasAgentSig)
	if err != nil {
		return Receipt{}, err
	}
	if req.SourceType == "inferred" && (!oneOf(req.Confidence, "high", "medium", "low", "likely", "speculative") || len(req.EvidenceRefs) == 0) {
		return Receipt{}, fail(ErrProvenance, "source_type \"inferred\" requires \"confidence\" and at least one valid \"evidence_refs\"")
	}
	req.SourceType = normSrc
	req.Provenance = normProv
	ns := "client"
	if req.IdempotencyKey == "" {
		if req.Channel == "mcp" {
			return Receipt{}, fail(ErrInvalidRequest, "idempotency_key is required over MCP")
		}
		ns = "auto"
	} else if !clientKeyPattern.MatchString(req.IdempotencyKey) {
		return Receipt{}, fail(ErrInvalidRequest, "invalid idempotency_key")
	}
	return s.record(ctx, h, expected, req, recordRoute{namespace: ns, channel: req.Channel, tier: "l1"})
}

func (s *Service) RecordTrace(ctx context.Context, h *store.Home, expected, adapter string, req RecordInput) (Receipt, error) {
	req.SourceType, req.Confidence = "observed", "high"
	req.Provenance = "observed:carrier"
	return s.record(ctx, h, expected, req, recordRoute{namespace: "trace", channel: "archaeology", tier: "l0", adapter: adapter, mode: "trace"})
}

func (s *Service) RecordTraceBatch(ctx context.Context, h *store.Home, expected, adapter string, batch []RecordInput) ([]Receipt, error) {
	if len(batch) == 0 {
		return nil, nil
	}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return nil, err
	}
	if _, err := CheckWriteIdentity(h, expected); err != nil {
		return nil, err
	}
	now := s.now()
	route := recordRoute{namespace: "trace", channel: "archaeology", tier: "l0", adapter: adapter, mode: "trace"}
	receipts := make([]Receipt, 0, len(batch))
	err = h.Update(ctx, func(tx *store.Tx) error {
		cfg, err := CheckWriteIdentity(h, expected)
		if err != nil {
			return err
		}
		preLedgerHead, preHeadUnknown := currentLedgerHeadBeforeWrite(h, cfg)
		var added []DeltaEntryRef
		for _, req := range batch {
			if err := ctx.Err(); err != nil {
				return err
			}
			req.SourceType, req.Confidence = "observed", "high"
			req.Provenance = "observed:carrier"
			r, err := s.writeEntryV4(h, tx, cfg, req, route, now, policy)
			if err != nil {
				return err
			}
			receipts = append(receipts, r)
			if !r.Replayed {
				added = append(added, DeltaEntryRef{ID: r.ID, Seal: r.Seal})
			}
		}
		if len(added) > 0 {
			if rErr := s.RefreshIndexAfterWrite(ctx, h, tx, cfg, IndexChangeSet{PreLedgerHead: preLedgerHead, PreHeadUnknown: preHeadUnknown, Entries: added}); rErr != nil && len(receipts) > 0 {
				receipts[len(receipts)-1].Guidance = append(receipts[len(receipts)-1].Guidance, "derived index refresh warning (truth committed): "+rErr.Error())
			}
		}
		return nil
	})
	return receipts, err
}

func (s *Service) RecordImport(ctx context.Context, h *store.Home, expected string, req RecordInput) (Receipt, error) {
	req.SourceType, req.Confidence = "imported", "medium"
	if req.ImportedFrom == "" && IsReverseDNSKey(req.IdempotencyKey) {
		req.ImportedFrom = req.IdempotencyKey
	}
	if req.Provenance == "" {
		if ns, _, ok := strings.Cut(req.ImportedFrom, ":"); ok && IsReverseDNS(ns) {
			req.Provenance = "imported:" + ns
		} else {
			req.Provenance = "imported:ext.local"
		}
	}
	return s.record(ctx, h, expected, req, recordRoute{namespace: "import", channel: "import", tier: "l0"})
}

func (s *Service) RecordImportBatch(ctx context.Context, h *store.Home, expected string, batch []RecordInput) ([]Receipt, error) {
	if len(batch) == 0 {
		return nil, nil
	}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return nil, err
	}
	if _, err := CheckWriteIdentity(h, expected); err != nil {
		return nil, err
	}
	now := s.now()
	route := recordRoute{namespace: "import", channel: "import", tier: "l0"}
	receipts := make([]Receipt, len(batch))
	err = h.Update(ctx, func(tx *store.Tx) error {
		cfg, err := CheckWriteIdentity(h, expected)
		if err != nil {
			return err
		}
		preLedgerHead, preHeadUnknown := currentLedgerHeadBeforeWrite(h, cfg)
		var added []DeltaEntryRef
		for i, req := range batch {
			if err := ctx.Err(); err != nil {
				return err
			}
			req.SourceType, req.Confidence = "imported", "medium"
			if req.ImportedFrom == "" && IsReverseDNSKey(req.IdempotencyKey) {
				req.ImportedFrom = req.IdempotencyKey
			}
			if req.Provenance == "" {
				if ns, _, ok := strings.Cut(req.ImportedFrom, ":"); ok && IsReverseDNS(ns) {
					req.Provenance = "imported:" + ns
				} else {
					req.Provenance = "imported:ext.local"
				}
			}
			r, err := s.writeEntryV4(h, tx, cfg, req, route, now, policy)
			if err != nil {
				return err
			}
			receipts[i] = r
			if !r.Replayed {
				added = append(added, DeltaEntryRef{ID: r.ID, Seal: r.Seal})
			}
		}
		if len(added) > 0 {
			if rErr := s.RefreshIndexAfterWrite(ctx, h, tx, cfg, IndexChangeSet{PreLedgerHead: preLedgerHead, PreHeadUnknown: preHeadUnknown, Entries: added}); rErr != nil && len(receipts) > 0 {
				receipts[len(receipts)-1].Guidance = append(receipts[len(receipts)-1].Guidance, "derived index refresh warning (truth committed): "+rErr.Error())
			}
		}
		return nil
	})
	return receipts, err
}

// RecordAuditInTx writes a structured CLI audit event inside an already locked transaction.
func (s *Service) RecordAuditInTx(h *store.Home, tx *store.Tx, cfg Config, req RecordInput) (Receipt, error) {
	policy, err := s.PolicyFor(h)
	if err != nil {
		return Receipt{}, err
	}
	if req.Kind == "" {
		req.Kind = "event"
	}
	if req.Topic == "" {
		req.Topic = "operations"
	}
	if req.SourceType == "" {
		req.SourceType = "told:agent"
	}
	req.Now = true
	req.Channel = "cli"
	route := recordRoute{namespace: "auto", channel: "cli", tier: "l1"}
	preLedgerHead, preHeadUnknown := currentLedgerHeadBeforeWrite(h, cfg)
	r, err := s.writeEntryV4(h, tx, cfg, req, route, s.now(), policy)
	if err == nil && !r.Replayed {
		if rErr := s.RefreshIndexAfterWrite(context.Background(), h, tx, cfg, IndexChangeSet{
			PreLedgerHead:  preLedgerHead,
			PreHeadUnknown: preHeadUnknown,
			Entries:        []DeltaEntryRef{{ID: r.ID, Seal: r.Seal}},
		}); rErr != nil {
			r.Guidance = append(r.Guidance, "derived index refresh warning (truth committed): "+rErr.Error())
		}
	}
	return r, err
}

func currentLedgerHeadBeforeWrite(h *store.Home, cfg Config) (string, bool) {
	// Only compute pre-write LedgerHead when maintaining an existing large-ledger
	// index delta chain; small ledgers always compact and unindexed huge ledgers
	// (e.g. 100k entries) stay strictly O(1) on keyed Record.
	if isSmallLedgerFast(h) {
		return "", false
	}
	hasBase, bErr := hasPersistedIndexBase(h)
	if bErr != nil {
		return "", true
	}
	if !hasBase {
		return "", false
	}
	entries, err := LoadEntriesCataloged(h, cfg, false)
	if err != nil {
		// I1: Signal unknown pre-head explicitly so appendDeltaSegmentWithTx compacts
		// instead of skipping pre-head verification and bridging over a missing A delta!
		return "", true
	}
	return LedgerHead(entries), false
}

// GovDigestStrict returns the strict governance/erasure digest for status and
// conditional write callers (S1-4).
func GovDigestStrict(h *store.Home, cfg ConfigV3) (string, error) {
	return indexGovDigestStrict(h, cfg)
}

// verifyWritePreconditionsInTx enforces optional atomic CAS, governance/erasure
// generation, and active-entry uniqueness/seal preconditions inside an active
// h.Update write lock (B3 / S1-4).
func verifyWritePreconditionsInTx(h *store.Home, cfg Config, expectLedgerHead, expectGovDigest string, requireActiveSpecs []string) error {
	wantHead := strings.TrimSpace(expectLedgerHead)
	wantGov := strings.TrimSpace(expectGovDigest)
	var specs []string
	for _, s := range requireActiveSpecs {
		if ts := strings.TrimSpace(s); ts != "" {
			specs = append(specs, ts)
		}
	}
	if wantHead == "" && wantGov == "" && len(specs) == 0 {
		return nil
	}
	if hasPurgeInProgressMarker(h) {
		return fail(ErrPurgeIncomplete, "unfinished purge in progress; refusing conditional write")
	}
	if wantGov != "" {
		gotGov, gErr := indexGovDigestStrict(h, cfg)
		if gErr != nil {
			return gErr
		}
		if gotGov != wantGov {
			return fail(ErrExpectRev, fmt.Sprintf("gov_digest mismatch: got %s want %s", gotGov, wantGov))
		}
	}
	curEntries, eErr := EnumerateEntries(h.Root(), cfg)
	if eErr != nil {
		return eErr
	}
	if wantHead != "" {
		if gotHead := LedgerHead(curEntries); gotHead != wantHead {
			return fail(ErrExpectRev, fmt.Sprintf("ledger_head mismatch: got %s want %s", gotHead, wantHead))
		}
	}
	if len(specs) > 0 {
		fold := FoldEntriesV4(curEntries)
		physByID := make(map[string][]EntryV4, len(curEntries))
		for _, e := range curEntries {
			physByID[e.ID] = append(physByID[e.ID], e)
		}
		activeByID := make(map[string]EntryV4, len(fold.Canonical))
		for _, e := range fold.Canonical {
			if !e.Erased && !fold.SupersededSet[e.ID] {
				activeByID[e.ID] = e
			}
		}
		for _, rawSpec := range specs {
			spec := strings.TrimPrefix(rawSpec, "entry:")
			id, wantSeal, hasSeal := strings.Cut(spec, "@")
			id = strings.TrimSpace(id)
			wantSeal = strings.TrimSpace(wantSeal)
			if id == "" {
				return fail(ErrInvalidRequest, fmt.Sprintf("invalid require-active entry spec %q", rawSpec))
			}
			phys := physByID[id]
			if len(phys) == 0 {
				return fail(ErrExpectRev, fmt.Sprintf("required active entry %s missing on disk", id))
			}
			if len(phys) != 1 {
				return fail(ErrExpectRev, fmt.Sprintf("required active entry %s has %d physical variants on disk (expected 1)", id, len(phys)))
			}
			if phys[0].Erased {
				return fail(ErrExpectRev, fmt.Sprintf("required active entry %s is erased", id))
			}
			if fold.SupersededSet[id] {
				return fail(ErrExpectRev, fmt.Sprintf("required active entry %s is superseded", id))
			}
			if fold.ContestedSet[id] {
				return fail(ErrExpectRev, fmt.Sprintf("required active entry %s is contested", id))
			}
			if _, ok := activeByID[id]; !ok {
				return fail(ErrExpectRev, fmt.Sprintf("required active entry %s is not active", id))
			}
			if hasSeal && wantSeal != "" && phys[0].Seal != wantSeal {
				return fail(ErrExpectRev, fmt.Sprintf("required active entry %s seal mismatch: got %s want %s", id, phys[0].Seal, wantSeal))
			}
		}
	}
	return nil
}

func (s *Service) record(ctx context.Context, h *store.Home, expected string, req RecordInput, route recordRoute) (Receipt, error) {
	policy, err := s.PolicyFor(h)
	if err != nil {
		return Receipt{}, err
	}
	if _, err := CheckWriteIdentity(h, expected); err != nil {
		return Receipt{}, err
	}
	now := s.now()
	var receipt Receipt
	err = h.Update(ctx, func(tx *store.Tx) error {
		cfg, err := CheckWriteIdentity(h, expected)
		if err != nil {
			return err
		}
		preLedgerHead, preHeadUnknown := currentLedgerHeadBeforeWrite(h, cfg)
		receipt, err = s.writeEntryV4(h, tx, cfg, req, route, now, policy)
		if err != nil {
			return err
		}
		if !receipt.Replayed {
			if rErr := s.RefreshIndexAfterWrite(ctx, h, tx, cfg, IndexChangeSet{
				PreLedgerHead:  preLedgerHead,
				PreHeadUnknown: preHeadUnknown,
				Entries:        []DeltaEntryRef{{ID: receipt.ID, Seal: receipt.Seal}},
			}); rErr != nil {
				receipt.Guidance = append(receipt.Guidance, "derived index refresh warning (truth committed): "+rErr.Error())
			}
		}
		return nil
	})
	return receipt, err
}

func (s *Service) writeEntryV4(h *store.Home, tx *store.Tx, cfg Config, req RecordInput, route recordRoute, now time.Time, policy redact.Policy) (Receipt, error) {
	if cfg.GovernanceErr != nil && !cfg.GovernanceUnapprovedBoot {
		return Receipt{}, cfg.GovernanceErr
	}
	// v1.1 Module B: validate Shape@1 slugs early.
	if len(req.Shape) > 0 {
		canonShape, _, sErr := ParseShapeSlugs(req.Shape)
		if sErr != nil {
			return Receipt{}, sErr
		}
		req.Shape = canonShape
	}
	// v1.1 Module C2: deterministic verbatim quote verification against cited session turn.
	if strings.TrimSpace(req.Quote) != "" {
		if qErr := VerifyQuoteAgainstTurn(h, cfg, req.Quote, req.EvidenceRefs); qErr != nil {
			return Receipt{}, qErr
		}
	}
	// v1.1 Module A1/A3: write-time slot key canonicalization & completion on interactive CLI/MCP writes.
	// Preserves strict O(1) write latency on huge uncached ledgers (e.g. 100k entries):
	// (1) skip immediately if unkeyed write has no declarative assignment;
	// (2) only read existing entries when entry_catalog.bin exists or ledger has <= 16 entry shards.
	var keyComp KeyCompletionResult
	if (route.channel == "cli" || route.channel == "mcp" || route.channel == "cli-noninteractive") && req.Kind != "amend" {
		tLaw := req.TemporalLaw
		if tLaw == "" {
			if IsGrainKind(req.Kind) {
				tLaw = "grain"
			} else {
				tLaw = "state"
			}
		}
		if tLaw == "state" && req.Kind != "observation" && req.Kind != "event" {
			givenKey := strings.TrimSpace(req.SubjectKey)
			needSlotComp := givenKey != ""
			if !needSlotComp {
				tpl := ExtractDeclarativeTemplate(req.Title, req.Body)
				needSlotComp = tpl.HasAssign && tpl.PrimaryVal != "" && len(tpl.Tokens) > 0
			}
			if needSlotComp {
				canScanFast := false
				if cp := entryCatalogPath(h); cp != "" {
					if _, sErr := os.Stat(cp); sErr == nil {
						canScanFast = true
					}
				}
				if !canScanFast && h != nil && h.Root() != nil {
					if d, oErr := h.Root().Open("entries"); oErr == nil {
						items, _ := d.ReadDir(20)
						_ = d.Close()
						if len(items) <= 16 {
							canScanFast = true
						}
					}
				}
				var existing []EntryV4
				if canScanFast {
					if loaded, lErr := LoadEntriesCataloged(h, cfg, false); lErr == nil {
						existing = loaded
					}
				}
				if len(existing) > 0 {
					fold := FoldEntriesV4(existing)
					amend := ApplyAmendmentsForConfig(cfg, fold.Canonical)
					keyComp = CompleteSlotKeyOnWrite(req, fold.Canonical, amend)
				} else {
					keyComp = CompleteSlotKeyOnWrite(req, nil, AmendOverlay{})
				}
				if keyComp.Key != "" {
					req.SubjectKey = keyComp.Key
					req.KeyBy = keyComp.KeyBy
					req.KeyGiven = keyComp.KeyGiven
				}
			}
		}
		if req.ValidFrom == "" {
			if vf := ExtractValidFromText(req.Title + " " + req.Body); vf != "" {
				req.ValidFrom = vf
			}
		}
	}
	buildIn, counts, err := prepareEntryV4Input(req, route, cfg.EntityID, now, policy)
	if err != nil {
		return Receipt{}, err
	}
	// Reserved entity.* governance subject_keys MUST ONLY be written with human
	// provenance (told:human or verified told:human✓) to prevent MCP/agent/signal
	// self-escalation (e.g. entity.tenant / entity.anchors / entity.lifecycle).
	if isReservedEntitySubjectKey(buildIn.SubjectKey) && !isHumanEntityGovernanceProvenance(buildIn.Provenance) {
		return Receipt{}, fail(ErrProvenance, fmt.Sprintf("reserved subject_key %q requires told:human or told:human✓ provenance (got %q)", buildIn.SubjectKey, buildIn.Provenance))
	}
	// Construct candidate entry (computes hk, E_op, C, and default fresh salt16).
	entry, raw, err := BuildEntryV4(buildIn)
	if err != nil {
		return Receipt{}, err
	}
	// Fail-closed cryptographic verification whenever a signature or ✓ provenance is claimed.
	if entry.Sig != "" || strings.HasSuffix(entry.Provenance, "✓") {
		if entry.Sig == "" || entry.Signer == "" {
			return Receipt{}, fail(ErrBadSignature, "signed provenance requires both signer and SSHSIG sig")
		}
		pk := strings.TrimSpace(req.SignerPubKey)
		if pk == "" {
			pks := mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(h.Root()))
			if pks != nil {
				pk = pks[entry.Signer]
			}
		}
		if pk == "" {
			return Receipt{}, fail(ErrBadSignature, fmt.Sprintf("cannot verify SSHSIG for signer %q: public key unavailable", entry.Signer))
		}
		derivedFP, _, _, fpErr := SSHKeyFingerprint(pk)
		if fpErr != nil || derivedFP != entry.Signer {
			return Receipt{}, fail(ErrBadSignature, "signer public key fingerprint mismatch")
		}
		if err := VerifySSHSIG(entry.Sig, []byte(entry.Seal), SSHSIGNamespaceEntry, pk); err != nil {
			return Receipt{}, err
		}
	}
	counts.ID = entry.ID
	counts.Seal = entry.Seal

	// 4-state idempotent replay check (SPEC-1.0 §5.3) when keyed (ns != "auto").
	if buildIn.Namespace != "auto" {
		onDisk, err := readEntriesByHK(h.Root(), entry.HK, cfg.EntityID)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return Receipt{}, err
		}
		if len(onDisk) > 0 {
			cObj := make(map[string]any, len(entry.ContentMeta)+1)
			for k, v := range entry.ContentMeta {
				cObj[k] = v
			}
			cObj["body"] = entry.Body
			eOp := extractEOp(entry.Envelope)
			dec, rErr := EvaluateReplayV4(cfg.EntityID, buildIn.Namespace, buildIn.IdempotencyKey, cObj, eOp, onDisk)
			if rErr != nil {
				return Receipt{}, rErr
			}
			if dec.State == ReplayHit && dec.Matched != nil {
				if dec.Matched.RelPath != "" {
					if sErr := tx.SyncExisting(dec.Matched.RelPath); sErr != nil {
						return Receipt{}, &store.CommitUnknownError{
							EntityID: cfg.EntityID,
							OpKey:    req.IdempotencyKey,
							Path:     dec.Matched.RelPath,
							Cause:    sErr,
						}
					}
				}
				counts.Replayed = true
				counts.ID = dec.Matched.ID
				counts.Seal = dec.Matched.Seal
				return counts, nil
			}
		}
	}

	// B3/S1-4: Atomic CAS & source-activity preconditions inside the active write lock.
	// Evaluated AFTER 4-state idempotent replay so exact replays succeed while any
	// concurrent head drift, erasure-generation drift, or source purge/supersession/contest
	// aborts a brand-new first write before touching disk.
	if err := verifyWritePreconditionsInTx(h, cfg, req.ExpectLedgerHead, req.ExpectGovDigest, req.RequireActiveEntries); err != nil {
		return Receipt{}, err
	}

	if err := checkNewReferencesV4(h.Root(), h.SessionsRoot(), cfg, entry); err != nil {
		return Receipt{}, err
	}
	if err := tx.EnsureShardDir("entries", entry.HK[:2]); err != nil {
		return Receipt{}, err
	}
	if len(raw) > maxEntryBytes {
		return Receipt{}, fail(ErrBudget, "entry too large")
	}
	if err := tx.PublishNew(entry.RelPath, raw, buildIn.IdempotencyKey); err != nil {
		return Receipt{}, err
	}
	noteRecordedClock(h, tx, entry.RecordedAt)
	// Non-blocking write guidance & v1.1 Echo-Amend line (never mutates user input, idempotency key, or signature).
	if route.channel == "cli" || route.channel == "mcp" || route.channel == "cli-noninteractive" {
		counts.Guidance = buildWriteGuidance(h, cfg, req, entry)
		var weakShapes []string
		if len(entry.Shape) == 0 && IsShapeResonanceKind(entry.Kind) {
			weakShapes = SuggestShapesFromText(entry.Title+"\n"+entry.Body, 2)
		}
		counts.Echo = FormatRecordEcho(entry, keyComp.FoldedTitle, keyComp.FoldedPrev, keyComp.Confidence, keyComp.AltKeys, weakShapes)
	}
	return counts, nil
}

func prepareEntryV4Input(req RecordInput, route recordRoute, entity string, now time.Time, policy redact.Policy) (BuildEntryV4Input, Receipt, error) {
	if !utf8.ValidString(req.Body) || len(req.Body) > maxEntryBytes {
		return BuildEntryV4Input{}, Receipt{}, fail(ErrInvalidRequest, "invalid body encoding or size")
	}
	counts := Receipt{EntityID: entity}
	clean := func(value string) string {
		r := policy.Redact(value)
		counts.RedactionCount += r.Count
		counts.Redactions = append(counts.Redactions, r.Hits...)
		return r.Text
	}
	cleanList := func(values []string) []string {
		if len(values) == 0 {
			return nil
		}
		result := make([]string, 0, len(values))
		for _, value := range values {
			if c := strings.TrimSpace(clean(value)); c != "" {
				result = append(result, c)
			}
		}
		return unique(result)
	}

	for _, field := range []string{req.Title, req.Actor, req.RelayedBy, req.IdempotencyKey, req.SubjectKey, req.TemporalLaw, req.ReviewAt, req.ActorRole, req.Model, req.Harness, req.Scope} {
		if !utf8.ValidString(field) {
			return BuildEntryV4Input{}, Receipt{}, fail(ErrInvalidRequest, "invalid UTF-8 in entry field")
		}
	}
	if policy.Redact(req.IdempotencyKey).Count != 0 || policy.Redact(req.SubjectKey).Count != 0 || policy.Redact(req.Scope).Count != 0 {
		return BuildEntryV4Input{}, Receipt{}, fail(ErrInvalidRequest, "secret detected in entry key")
	}
	if req.Kind == "" {
		req.Kind = "fact"
	}
	if req.Topic == "" {
		req.Topic = "unsorted"
	}
	if !IsTopic(req.Topic) {
		return BuildEntryV4Input{}, Receipt{}, fail(ErrInvalidRequest, fmt.Sprintf("invalid topic %q (must be kebab-case <= 40 chars)", req.Topic))
	}
	if req.SubjectKey != "" && !subjectPattern.MatchString(req.SubjectKey) {
		return BuildEntryV4Input{}, Receipt{}, fail(ErrInvalidRequest, fmt.Sprintf("invalid subject_key %q", req.SubjectKey))
	}
	if req.Scope != "" && !IsScope(req.Scope) {
		return BuildEntryV4Input{}, Receipt{}, fail(ErrInvalidRequest, fmt.Sprintf("invalid scope %q", req.Scope))
	}
	if req.Kind == "correction" && req.Supersedes == "" {
		return BuildEntryV4Input{}, Receipt{}, fail(ErrInvalidRequest, "correction requires supersedes target")
	}
	if req.Kind == "annotation" && req.Annotates == "" {
		return BuildEntryV4Input{}, Receipt{}, fail(ErrInvalidRequest, "annotation requires annotates target")
	}
	if req.Kind == "resolution" && len(req.Resolves) < 2 {
		return BuildEntryV4Input{}, Receipt{}, fail(ErrInvalidRequest, "resolution requires at least 2 entry IDs in resolves")
	}
	if req.Kind != "resolution" && len(req.Resolves) > 0 {
		return BuildEntryV4Input{}, Receipt{}, fail(ErrInvalidRequest, "resolves is only valid for kind=resolution")
	}

	// Map canonical source_type & provenance (SPEC-1.0 §5.2).
	sourceType, provenance := normalizeSourceAndProvenance(req.SourceType, req.Provenance, route.channel)
	confidence := normalizeConfidence(req.Confidence, sourceType)

	recorded := now.UTC().Format(time.RFC3339Nano)
	et := req.EventTime
	if req.Now {
		if et.Time != "" || et.Precision != "" || et.Basis != "" || et.End != "" {
			return BuildEntryV4Input{}, Receipt{}, fail(ErrInvalidTime, "--now cannot be combined with explicit event time")
		}
		et = EventTime{Time: recorded, Precision: "exact", Basis: "exact"}
	} else {
		if et.Time != "" {
			if err := validateEventTime(et); err != nil {
				return BuildEntryV4Input{}, Receipt{}, err
			}
			if et.Basis == "" {
				et.Basis = "exact"
			}
		} else if et.Basis == "" {
			et.Basis = "unknown"
			if et.Precision == "" {
				et.Precision = "unknown"
			}
		}
	}

	body := clean(req.Body)
	if sourceType == "inferred" && !strings.HasPrefix(body, "[inferred") {
		body = "[inferred · " + confidence + "]\n" + body
	}

	ns := route.namespace
	if ns == "" {
		ns = "auto"
	}
	key := req.IdempotencyKey
	if ns == "auto" && key == "" {
		var err error
		key, err = cryptoRandHex(16)
		if err != nil {
			return BuildEntryV4Input{}, Receipt{}, err
		}
	}

	var lin *LineageV4
	if req.ActorRole != "" || req.Model != "" || req.Harness != "" {
		lin = &LineageV4{
			Role:    strings.TrimSpace(req.ActorRole),
			Model:   strings.TrimSpace(clean(req.Model)),
			Harness: strings.TrimSpace(clean(req.Harness)),
		}
	}

	evRefs := cleanList(req.EvidenceRefs)
	for _, ref := range evRefs {
		if !validEvidence(ref) {
			return BuildEntryV4Input{}, Receipt{}, fail(ErrProvenance, fmt.Sprintf("invalid evidence_ref %q", ref))
		}
	}

	counts.Redactions = collapseHits(counts.Redactions)
	return BuildEntryV4Input{
		EntityID:          entity,
		Namespace:         ns,
		IdempotencyKey:    key,
		Kind:              req.Kind,
		TemporalLaw:       strings.TrimSpace(req.TemporalLaw),
		Topic:             req.Topic,
		Title:             clean(req.Title),
		Body:              body,
		Tags:              cleanList(req.Tags),
		Concepts:          cleanList(req.Concepts),
		Anchors:           cleanList(req.Anchors),
		Quotes:            cleanList(req.Quotes),
		EventTime:         et,
		RecordedAt:        recorded,
		SourceType:        sourceType,
		Provenance:        provenance,
		Confidence:        confidence,
		SubjectKey:        strings.TrimSpace(req.SubjectKey),
		KeyBy:             strings.TrimSpace(req.KeyBy),
		KeyGiven:          strings.TrimSpace(req.KeyGiven),
		ValidFrom:         strings.TrimSpace(req.ValidFrom),
		Shape:             req.Shape,
		Quote:             clean(strings.TrimSpace(req.Quote)),
		AmendTarget:       strings.TrimSpace(req.AmendTarget),
		AmendKey:          strings.TrimSpace(req.AmendKey),
		AmendAlias:        cleanList(req.AmendAlias),
		AmendFold:         strings.TrimSpace(req.AmendFold),
		AmendVerdict:      strings.TrimSpace(req.AmendVerdict),
		AmendAt:           strings.TrimSpace(req.AmendAt),
		Supersedes:        strings.TrimSpace(req.Supersedes),
		AdditionalParents: unique(slices.Clone(req.AdditionalParents)),
		ConflictsWith:     unique(slices.Clone(req.ConflictsWith)),
		Annotates:         strings.TrimSpace(req.Annotates),
		Resolves:          unique(slices.Clone(req.Resolves)),
		EvidenceRefs:      evRefs,
		PromotedFrom:      route.promotedFrom,
		ImportedFrom:      strings.TrimSpace(req.ImportedFrom),
		ReviewAt:          strings.TrimSpace(req.ReviewAt),
		Scope:             strings.TrimSpace(req.Scope),
		Lineage:           lin,
		Signer:            strings.TrimSpace(req.Signer),
		Sig:               req.Sig,
		SignFunc:          req.SignFunc,
		SignerPubKey:      strings.TrimSpace(req.SignerPubKey),
		ExtraEnvelope:     req.ExtraEnvelope,
		ExtraContentMeta:  req.ExtraContentMeta,
	}, counts, nil
}

func validateEventTime(et EventTime) error {
	t, err := parseZonedTime(et.Time)
	if err != nil {
		return err
	}
	switch et.Precision {
	case "", "exact", "second", "minute", "hour":
	case "day":
		if t.Hour() != 0 || t.Minute() != 0 || t.Second() != 0 || t.Nanosecond() != 0 {
			return fail(ErrInvalidTime, "day precision event_time must be midnight (00:00:00)")
		}
	case "month":
		if t.Day() != 1 || t.Hour() != 0 || t.Minute() != 0 || t.Second() != 0 || t.Nanosecond() != 0 {
			return fail(ErrInvalidTime, "month precision event_time must be first day of month at 00:00:00")
		}
	case "year":
		if t.Month() != 1 || t.Day() != 1 || t.Hour() != 0 || t.Minute() != 0 || t.Second() != 0 || t.Nanosecond() != 0 {
			return fail(ErrInvalidTime, "year precision event_time must be Jan 1 at 00:00:00")
		}
	case "range":
		if et.End == "" {
			return fail(ErrInvalidTime, "range precision requires event_time.end")
		}
		endT, err := parseZonedTime(et.End)
		if err != nil {
			return err
		}
		if endT.Before(t) {
			return fail(ErrInvalidTime, "event_time.end must not precede event_time.value")
		}
	case "unknown":
	default:
		return fail(ErrInvalidTime, fmt.Sprintf("invalid event_time precision %q", et.Precision))
	}
	return nil
}

func normalizeSourceAndProvenance(src, prov, channel string) (string, string) {
	switch src {
	case "told:human":
		if prov == "" {
			if channel == "mcp" {
				prov = "told:agent"
			} else {
				prov = "told:human"
			}
		}
		return "told", prov
	case "told:agent":
		if prov == "" {
			prov = "told:agent"
		}
		return "told", prov
	case "told":
		if prov == "" {
			if channel == "mcp" {
				prov = "told:agent"
			} else {
				prov = "told:human"
			}
		}
		return "told", prov
	case "observed":
		if prov == "" {
			prov = "observed:carrier"
		}
		return "observed", prov
	case "inferred":
		if prov == "" {
			prov = "inferred:agent"
		}
		return "inferred", prov
	case "signal":
		if prov == "" {
			prov = "signal:transition"
		}
		return "signal", prov
	case "imported":
		if prov == "" {
			prov = "imported:ext.local"
		}
		return "imported", prov
	default:
		if prov == "" {
			if channel == "cli" {
				prov = "told:human"
			} else {
				prov = "told:agent"
			}
		}
		return "told", prov
	}
}

func normalizeConfidence(conf, sourceType string) string {
	switch conf {
	case "high", "medium", "low", "measured", "reported", "likely", "speculative", "artifact":
		return conf
	default:
		if sourceType == "observed" {
			return "high"
		}
		if sourceType == "inferred" {
			return "low"
		}
		return "medium"
	}
}

func noteRecordedClock(h *store.Home, tx *store.Tx, recordedAt string) {
	cache := h.CachePath()
	if cache == "" || tx == nil {
		return
	}
	cur, err := time.Parse(time.RFC3339Nano, recordedAt)
	if err != nil {
		return
	}
	nowWall := time.Now().UTC()
	futureBound := nowWall.Add(24 * time.Hour)
	maxPath := filepath.Join(cache, "max_recorded_at")
	if raw, err := os.ReadFile(maxPath); err == nil {
		if prev, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(raw))); err == nil && !prev.After(futureBound) {
			if cur.Before(prev) {
				_ = tx.WriteCacheFile("clock_regress", []byte(recordedAt+"\n"))
				return
			}
		}
	}
	if cur.After(futureBound) {
		return
	}
	_ = tx.WriteCacheFile("max_recorded_at", []byte(recordedAt+"\n"))
}

func unique(values []string) []string {
	slices.Sort(values)
	return slices.Compact(values)
}

// buildWriteGuidance computes concise, actionable, non-blocking suggestions after
// a CLI/MCP write without ever mutating user input, idempotency keys, or signatures.
func buildWriteGuidance(h *store.Home, cfg Config, req RecordInput, entry EntryV4) []string {
	var hints []string
	if entry.EffectiveTemporalLaw() == "state" && entry.Kind != "event" && entry.Kind != "observation" {
		if entry.SubjectKey == "" {
			hints = append(hints, "state entry written without subject_key; pass --subject-key <object.attr> for mutable current-state slots")
		} else if entry.KeyBy == "infer@1" {
			hints = append(hints, fmt.Sprintf("state entry written without explicit subject_key; inferred subject_key %q (amend or pass --subject-key if needed)", entry.SubjectKey))
		}
	}
	if entry.Kind == "correction" && entry.Supersedes != "" {
		if parent, err := ReadEntry(h.Root(), cfg, entry.Supersedes); err == nil {
			if strings.TrimSpace(req.Topic) == "" && parent.Topic != "" && parent.Topic != "unsorted" {
				hints = append(hints, fmt.Sprintf("correction defaulted to topic=unsorted; parent %s has topic=%s", parent.ID, parent.Topic))
			}
			if strings.TrimSpace(req.SubjectKey) == "" && parent.SubjectKey != "" {
				hints = append(hints, fmt.Sprintf("correction omitted subject_key; parent %s has subject_key=%s", parent.ID, parent.SubjectKey))
			}
		}
	}
	if entry.EffectiveTemporalLaw() == "state" && entry.SubjectKey != "" && entry.Supersedes == "" {
		if entries, err := LoadEntriesCataloged(h, cfg, false); err == nil {
			fold := FoldEntriesV4(entries)
			var activePeers []string
			for _, other := range fold.ActiveEntries {
				if other.ID != entry.ID && other.EffectiveTemporalLaw() == "state" && other.SubjectKey == entry.SubjectKey {
					activePeers = append(activePeers, other.ID)
				}
			}
			if len(activePeers) >= 1 {
				allHeads := append(slices.Clone(activePeers), entry.ID)
				slices.Sort(allHeads)
				hints = append(hints, fmt.Sprintf("subject_key %q now has %d active heads (%s); resolve ALL active heads explicitly with kind=resolution (resolves=%s)", entry.SubjectKey, len(allHeads), strings.Join(allHeads, ","), strings.Join(allHeads, ",")))
			}
		}
	}
	return hints
}

var shardName = regexp.MustCompile(`^[0-9a-f]{2}$`)
var entryV4FileRe = regexp.MustCompile(`^k-([0-9a-f]{64})\.([0-9a-f]{12})\.md$`)

// IsCanonicalEntryFilename is the single shared entry filename matcher used by
// EnumerateEntries, entry_catalog, and ComputeStateRoot (R13) so OS parasites
// (._*, .DS_Store), sync-conflict copies, and temp files never disturb
// state_root or shift LedgerListing file indices.
// Zero-allocation exact equivalent of ^k-([0-9a-f]{64})\.([0-9a-f]{12})\.md$.
func IsCanonicalEntryFilename(shard, name string) bool {
	if len(name) != 82 || name[0] != 'k' || name[1] != '-' || name[66] != '.' || name[79] != '.' || name[80] != 'm' || name[81] != 'd' {
		return false
	}
	if shard != "" && (len(shard) != 2 || name[2] != shard[0] || name[3] != shard[1]) {
		return false
	}
	for i := 2; i < 66; i++ {
		c := name[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	for i := 67; i < 79; i++ {
		c := name[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func readShard(root *os.Root, rel string) ([]os.DirEntry, error) {
	before, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() {
		return nil, errors.New("invalid shard")
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, errors.New("shard changed")
	}
	return f.ReadDir(-1)
}

func parseEntryV4TolerantCRLF(raw []byte, opts VerifyEntryV4Options) (EntryV4, error) {
	e, err := ParseEntryV4(raw, opts)
	if err == nil {
		return e, nil
	}
	if HasCRLF(raw) {
		if lfE, lfErr := ParseEntryV4(NormalizeCRLF(raw), opts); lfErr == nil {
			return lfE, nil
		}
	}
	return EntryV4{}, err
}

func readEntriesByHK(root *os.Root, hk, entityID string) ([]EntryV4, error) {
	return readEntriesByHKWithOptions(root, hk, VerifyEntryV4Options{ExpectedEID: entityID})
}

func readEntriesByHKWithOptions(root *os.Root, hk string, opts VerifyEntryV4Options) ([]EntryV4, error) {
	if !hex64.MatchString(hk) {
		return nil, fail(ErrInvalidRequest, "invalid entry hk")
	}
	shardRel := path.Join("entries", hk[:2])
	files, err := readShard(root, shardRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	prefix := "k-" + hk + "."
	var out []EntryV4
	for _, f := range files {
		if f.IsDir() || !strings.HasPrefix(f.Name(), prefix) || !strings.HasSuffix(f.Name(), ".md") {
			continue
		}
		rel := path.Join(shardRel, f.Name())
		raw, err := store.ReadRegularBounded(root, rel, maxEntryBytes)
		if err != nil {
			return nil, err
		}
		e, err := parseEntryV4TolerantCRLF(raw, opts)
		if err != nil {
			return nil, err
		}
		e.RelPath = rel
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, os.ErrNotExist
	}
	slices.SortFunc(out, func(a, b EntryV4) int {
		return strings.Compare(a.ContentHex, b.ContentHex)
	})
	return out, nil
}

// ReadEntry reads the canonical representative for logical ID k-<hk>.
func ReadEntry(root *os.Root, cfg Config, id string) (EntryV4, error) {
	if cfg.GovernanceErr != nil && !cfg.GovernanceUnapprovedBoot {
		return EntryV4{}, cfg.GovernanceErr
	}
	hk, ok := strings.CutPrefix(id, "k-")
	if !ok || !hex64.MatchString(hk) {
		return EntryV4{}, fail(ErrInvalidRequest, fmt.Sprintf("invalid entry@4 id %q (expected k-<64hex>)", id))
	}
	pubkeys := mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(root))
	recs, err := readEntriesByHKWithOptions(root, hk, VerifyEntryV4Options{
		ExpectedEID:  cfg.EntityID,
		Controllers:  cfg.ActiveControllers(),
		PubKeys:      pubkeys,
		Revoked:      cfg.ControllerRevoked(),
		Endorsements: cfg.ControllerEndorsements(),
	})
	if err != nil {
		return EntryV4{}, err
	}
	// Prefer unerased canonical representative with smallest c.
	for _, r := range recs {
		if !r.Erased {
			return r, nil
		}
	}
	return recs[0], nil
}

// EnumerateEntriesRaw reads and verifies all entry@4 files under entries/<2hex>/k-<hk>.<c[:12]>.md.
func EnumerateEntriesRaw(root *os.Root, entityID string, tombstones []ErasureV1, controllers map[string]bool, pubkeys map[string]string) ([]EntryV4, error) {
	return EnumerateEntriesWithOptions(root, VerifyEntryV4Options{
		ExpectedEID: entityID,
		Tombstones:  tombstones,
		Controllers: controllers,
		PubKeys:     pubkeys,
	})
}

// EnumerateEntriesWithOptions reads and verifies all entry@4 files under entries/<2hex>/k-<hk>.<c[:12]>.md
// using full VerifyEntryV4Options (including Revoked honored sets and Endorsements).
//
// It fails on the first file that does not verify. Readers that must keep
// working around damage use EnumerateEntriesReport.
func EnumerateEntriesWithOptions(root *os.Root, opts VerifyEntryV4Options) ([]EntryV4, error) {
	entries, _, err := enumerateEntries(root, opts, false)
	return entries, err
}

// EnumerateEntriesReport reads every healthy entry@4 file from disk and lists
// each file it had to leave out.
func EnumerateEntriesReport(root *os.Root, opts VerifyEntryV4Options) ([]EntryV4, []DamagedRecord, error) {
	return enumerateEntries(root, opts, true)
}

func enumerateEntries(root *os.Root, opts VerifyEntryV4Options, isolate bool) ([]EntryV4, []DamagedRecord, error) {
	before, err := root.Lstat("entries")
	if errors.Is(err, os.ErrNotExist) {
		return []EntryV4{}, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if !before.IsDir() {
		return nil, nil, fail(ErrCorruptEntry, "entries is not a directory")
	}
	dir, err := root.Open("entries")
	if err != nil {
		return nil, nil, err
	}
	defer dir.Close()
	after, err := dir.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, nil, fail(ErrCorruptEntry, "entries directory changed")
	}
	items, err := dir.ReadDir(-1)
	if err != nil {
		return nil, nil, err
	}
	type entryJob struct {
		rel  string
		hk   string
		c12  string
		name string
	}
	var jobs []entryJob
	var damage []DamagedRecord
	for _, item := range items {
		name := item.Name()
		if store.ClassifyEntryName(name) != store.EntryNormal {
			continue
		}
		if !shardName.MatchString(name) || !item.IsDir() {
			if strings.HasSuffix(name, ".md") {
				if isolate {
					damage = append(damage, strayEntryFile(path.Join("entries", name), nil))
					continue
				}
				return nil, nil, fail(ErrCorruptEntry, fmt.Sprintf("unsharded entry file %q forbidden in Standard 1.0", name))
			}
			continue
		}
		files, err := readShard(root, path.Join("entries", name))
		if err != nil {
			return nil, nil, err
		}
		canonicalIDs := canonicalShardIDs(name, files)
		for _, f := range files {
			if store.ClassifyEntryName(f.Name()) != store.EntryNormal || !strings.HasSuffix(f.Name(), ".md") {
				continue
			}
			if !IsCanonicalEntryFilename(name, f.Name()) {
				if isolate {
					damage = append(damage, strayEntryFile(path.Join("entries", name, f.Name()), canonicalIDs))
					continue
				}
				return nil, nil, fail(ErrCorruptEntry, fmt.Sprintf("invalid entry@4 filename %s/%s", name, f.Name()))
			}
			jobs = append(jobs, entryJob{
				rel:  path.Join("entries", name, f.Name()),
				hk:   f.Name()[2:66],
				c12:  f.Name()[67:79],
				name: f.Name(),
			})
		}
	}
	if len(jobs) == 0 {
		return []EntryV4{}, damage, nil
	}
	slices.SortFunc(jobs, func(a, b entryJob) int { return strings.Compare(a.rel, b.rel) })

	parseOne := func(j entryJob) (EntryV4, *DamagedRecord, error) {
		raw, err := store.ReadRegularBounded(root, j.rel, maxEntryBytes)
		if err == nil {
			var e EntryV4
			if e, err = parseEntryV4TolerantCRLF(raw, opts); err == nil {
				if e.HK == j.hk && strings.HasPrefix(e.ContentHex, j.c12) {
					e.RelPath = j.rel
					return e, nil, nil
				}
				err = fail(ErrCorruptEntry, "filename does not match id/content commitment")
			}
		}
		if isolate && isolatableErr(err) {
			d := damagedEntry(j.rel, raw, err)
			return EntryV4{}, &d, nil
		}
		return EntryV4{}, nil, withRecordPath(err, j.rel)
	}

	entries := make([]EntryV4, len(jobs))
	bad := make([]*DamagedRecord, len(jobs))
	errs := make([]error, len(jobs))
	workers := 1
	if len(jobs) >= 32 {
		workers = min(max(runtime.GOMAXPROCS(0), 2), 8)
	}
	ch := make(chan int, len(jobs))
	for i := range jobs {
		ch <- i
	}
	close(ch)
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for i := range ch {
				entries[i], bad[i], errs[i] = parseOne(jobs[i])
			}
		}()
	}
	wg.Wait()
	healthy := entries[:0]
	for i := range jobs {
		if errs[i] != nil {
			return nil, nil, errs[i]
		}
		if bad[i] != nil {
			damage = append(damage, *bad[i])
			continue
		}
		healthy = append(healthy, entries[i])
	}
	return healthy, damage, nil
}

func canonicalShardIDs(shard string, files []os.DirEntry) map[string]bool {
	ids := make(map[string]bool, len(files))
	for _, f := range files {
		if IsCanonicalEntryFilename(shard, f.Name()) {
			ids[f.Name()[:66]] = true
		}
	}
	return ids
}

// EnumerateEntries reads all verified entry@4 files from root using full controller governance.
func EnumerateEntries(root *os.Root, cfg Config) ([]EntryV4, error) {
	if cfg.GovernanceErr != nil && !cfg.GovernanceUnapprovedBoot {
		return nil, cfg.GovernanceErr
	}
	return EnumerateEntriesWithOptions(root, entryVerifyOptions(root, cfg))
}

// EnumerateHealthyEntries reads entry files from disk like EnumerateEntries but
// leaves out damaged ones and records them for SeriousDamage.
func EnumerateHealthyEntries(h *store.Home, cfg Config) ([]EntryV4, error) {
	if cfg.GovernanceErr != nil && !cfg.GovernanceUnapprovedBoot {
		return nil, cfg.GovernanceErr
	}
	entries, damage, err := EnumerateEntriesReport(h.Root(), entryVerifyOptions(h.Root(), cfg))
	if err == nil {
		noteDamage(h, "entries", damage)
	}
	return entries, err
}

func entryVerifyOptions(root *os.Root, cfg Config) VerifyEntryV4Options {
	return VerifyEntryV4Options{
		ExpectedEID:  cfg.EntityID,
		Controllers:  cfg.ActiveControllers(),
		PubKeys:      mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(root)),
		Revoked:      cfg.ControllerRevoked(),
		Endorsements: cfg.ControllerEndorsements(),
	}
}

// LedgerHead computes a deterministic content digest across all entry seals.
func LedgerHead(entries []EntryV4) string {
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b EntryV4) int {
		if n := strings.Compare(a.ID, b.ID); n != 0 {
			return n
		}
		return strings.Compare(a.Seal, b.Seal)
	})
	var parts [][]byte
	for _, e := range sorted {
		parts = append(parts, []byte(e.ID), []byte(e.Seal))
	}
	return DomainSHA256Hex("sula-bio/ledger-head@4", parts...)
}

func checkNewReferencesV4(root, sessRoot *os.Root, cfg Config, entry EntryV4) error {
	if sessRoot == nil {
		sessRoot = root
	}
	for _, id := range slices.Concat(entry.Parents(), entry.ConflictsWith, []string{entry.Annotates}) {
		if id == "" {
			continue
		}
		if id == entry.ID {
			return fail(ErrInvalidRequest, "entry cannot reference itself")
		}
		if _, err := ReadEntry(root, cfg, id); err != nil {
			return fail(ErrProvenance, fmt.Sprintf("entry reference %s does not exist or is invalid", id))
		}
	}
	for _, ref := range entry.EvidenceRefs {
		if id, ok := strings.CutPrefix(ref, "entry:"); ok {
			if _, err := ReadEntry(root, cfg, id); err != nil {
				return fail(ErrProvenance, fmt.Sprintf("entry evidence %s does not exist or is invalid", id))
			}
		}
		if id, ok := strings.CutPrefix(ref, "proposal:"); ok {
			if _, err := store.ReadRegularBounded(root, path.Join("proposals/items", id[2:4], id+".md"), maxEntryBytes); err != nil {
				return fail(ErrProvenance, "proposal evidence does not exist or is invalid")
			}
		}
		if sr, ok := ParseSessionRef(ref); ok {
			ps, err := ReadSession(sessRoot, cfg, sr.SessionID)
			if err != nil {
				return fail(ErrProvenance, "session evidence does not exist or is invalid")
			}
			if sr.StartTurn > 0 && sr.EndTurn > len(ps.Turns) {
				return fail(ErrProvenance, "session turn evidence out of range")
			}
		}
	}
	return nil
}

// ValidateEntryDAG verifies the entry parent graph is acyclic. Dangling
// references emit W_DANGLING_REF (via FoldEntriesV4) rather than failing reads.
func ValidateEntryDAG(entries []EntryV4) error {
	index := make(map[string]EntryV4, len(entries))
	for _, e := range entries {
		index[e.ID] = e
	}
	states := map[string]uint8{}
	type frame struct {
		id      string
		parents []string
		next    int
	}
	for _, e := range entries {
		if states[e.ID] != 0 {
			continue
		}
		states[e.ID] = 1
		stack := []frame{{id: e.ID, parents: e.Parents()}}
		for len(stack) > 0 {
			if len(stack) > 4096 {
				return fail(ErrBudget, "entry DAG exceeds depth limit")
			}
			top := &stack[len(stack)-1]
			if top.next == len(top.parents) {
				states[top.id] = 2
				stack = stack[:len(stack)-1]
				continue
			}
			id := top.parents[top.next]
			top.next++
			parent, ok := index[id]
			if !ok {
				// Dangling references are non-fatal W_DANGLING_REF in Standard 1.0 (§5.4).
				continue
			}
			switch states[id] {
			case 0:
				states[id] = 1
				stack = append(stack, frame{id: id, parents: parent.Parents()})
			case 1:
				return fail(ErrCorruptEntry, "entry DAG cycle detected")
			}
		}
	}
	return nil
}

// RecordObservation appends a live sample only if its read-side base still
// matches the latest committed observation while the write lock is held.
func (s *Service) RecordObservation(ctx context.Context, h *store.Home, expected, adapter, base string, req RecordInput, attempt bool, latest func() (string, error)) (Receipt, bool, error) {
	req.SourceType, req.Confidence = "observed", "high"
	req.Provenance = "observed:carrier"
	req.IdempotencyKey = base + ":" + digest([]byte(req.Body))
	route := recordRoute{namespace: "obs", channel: "refresh", tier: "l0", adapter: adapter, mode: "live"}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return Receipt{}, false, err
	}
	var receipt Receipt
	callback := func(tx *store.Tx) error {
		cfg, err := CheckWriteIdentity(h, expected)
		if err != nil {
			return err
		}
		current, err := latest()
		if err != nil {
			return err
		}
		if current != base {
			return fail(ErrExpectRev, "observation base changed during sampling")
		}
		preLedgerHead, preHeadUnknown := currentLedgerHeadBeforeWrite(h, cfg)
		receipt, err = s.writeEntryV4(h, tx, cfg, req, route, s.now(), policy)
		if err != nil {
			return err
		}
		if !receipt.Replayed {
			if rErr := s.RefreshIndexAfterWrite(ctx, h, tx, cfg, IndexChangeSet{
				PreLedgerHead:  preLedgerHead,
				PreHeadUnknown: preHeadUnknown,
				Entries:        []DeltaEntryRef{{ID: receipt.ID, Seal: receipt.Seal}},
			}); rErr != nil {
				receipt.Guidance = append(receipt.Guidance, "derived index refresh warning (truth committed): "+rErr.Error())
			}
		}
		return nil
	}
	if attempt {
		acquired, err := h.TryUpdate(ctx, callback)
		return receipt, acquired, err
	}
	err = h.Update(ctx, callback)
	return receipt, err == nil, err
}
