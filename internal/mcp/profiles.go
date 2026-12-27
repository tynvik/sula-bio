package mcp

import (
	"encoding/json"
	"slices"

	"github.com/tynvik/sula-bio/internal/route"
)

type toolSpec struct {
	Name        string
	Write       bool
	Required    []string
	Fields      []string
	Description string
}

// coreTools is the default lean 6-tool MCP profile (--profile core) designed
// to keep tools/list schema overhead <= 4.2 KiB (4,304 B) while exposing
// all v1.1 capabilities (Portrait v2, Slot Gravity, Shape@1, Ore Distill, Amend).
var coreTools = []toolSpec{
	{"bio_describe", false, nil, []string{"entity", "cwd", "mode"}, "Entity Portrait v2 (laws, hot slots, traps, tensions)."},
	{"bio_associate", false, nil, []string{"entity", "cwd", "cues", "facets", "mode", "shape", "layer", "scope", "limit", "budget_tokens", "include_low_trust"}, "Associate cues."},
	{"bio_recall", false, nil, []string{"entity", "cwd", "id", "query", "ore", "topic", "layer", "scope", "include_superseded", "include_sessions", "limit", "cursor"}, "Search entries/sessions or ore distill packet; entity=\"*\" merges tenant."},
	{"bio_trace", false, []string{"target"}, []string{"entity", "cwd", "target", "context_turns"}, "Trace id/turn/alias."},
	{"bio_record", true, []string{"entity", "idempotency_key"}, []string{"entity", "cwd", "kind", "source_type", "topic", "title", "body", "subject_key", "supersedes", "evidence_refs", "temporal_law", "review_at", "tags", "scope", "shape", "valid_from", "quote", "amend", "idempotency_key"}, "Record entry or amend target."},
	{"bio_laws", false, nil, []string{"entity", "cwd", "scopes"}, "Standing laws."},
}

// fullTools is the single capability registry for full and readonly.
var fullTools = []toolSpec{
	{"bio_context", false, nil, []string{"cwd", "workspace"}, "List authorized entities, handles, roots, tiers and writability."},
	{"bio_describe", false, nil, []string{"entity", "cwd", "workspace", "mode", "budget_bytes"}, "Compact entity portrait (identity, live state, recent events, core laws)."},
	{"bio_live", false, nil, []string{"entity", "cwd", "workspace"}, "Live observer sample including transient fields; never writes."},
	{"bio_laws", false, nil, []string{"entity", "cwd", "workspace", "scopes", "budget_bytes"}, "Standing laws (core always included) and the exact laws_head."},
	{"bio_world", false, nil, []string{"entity", "cwd", "workspace", "format", "limit", "topic", "subject", "subject_prefix", "layer", "scope", "model", "role", "due_within", "due_before", "due_only", "views", "as_of", "deadline_ms", "budget_bytes", "cursor"}, "Folded current world state of an entity or group (@peers or *; supports multi-view projections via views/as_of/deadline_ms; default format=text; format=json enforces limit<=200)."},
	{"bio_associate", false, nil, []string{"entity", "cwd", "workspace", "cues", "facets", "mode", "expand", "shape", "layer", "scope", "model", "role", "limit", "budget_bytes", "budget_tokens", "include_low_trust"}, "Anchor-triggered precision association for file paths, symbols, error codes, topics, or Shape@1 slugs (quiet when no strong signal)."},
	{"bio_recall", false, nil, []string{"entity", "cwd", "workspace", "id", "query", "ore", "topic", "kinds", "source_types", "layer", "scope", "model", "role", "since", "until", "axis", "via_laws", "include_superseded", "include_observations", "include_sessions", "session_limit", "limit", "cursor", "budget_bytes"}, "Search the ledger with snapshot cursors, session hints, or ore distillation packets; entity \"*\" merges same-tenant entities."},
	{"bio_session_show", false, nil, []string{"entity", "cwd", "workspace", "session_id", "from_turn", "to_turn", "limit"}, "List sessions or read turns from a session log."},
	{"bio_session_search", false, []string{"query"}, []string{"entity", "cwd", "workspace", "query", "session_id", "role", "actor_role", "model", "scope", "topic", "since", "until", "limit", "context_turns"}, "Search session transcripts with bilingual precision ranking and bounded context windows; entity \"*\" searches same-tenant entities."},
	{"bio_trace", false, []string{"target"}, []string{"entity", "cwd", "workspace", "target", "context_turns", "suggest_sessions"}, "Trace provenance bidirectionally between entries, session turns, and standing laws."},
	{"bio_status", false, nil, []string{"entity", "cwd", "workspace"}, "Structure, maintenance and persistence report."},
	{"bio_doctor", false, nil, []string{"entity", "cwd", "workspace"}, "Read-only structure checks."},
	{"bio_proposals", false, []string{"op"}, []string{"entity", "cwd", "workspace", "op", "id", "status", "why", "limit"}, "List, show, accept or reject guard proposals."},
	{"bio_observe", true, []string{"entity"}, []string{"entity", "cwd", "workspace", "apply", "flush_volatile", "idempotency_key"}, "Preview or commit observed changes."},
	{"bio_archaeology", true, []string{"entity"}, []string{"entity", "cwd", "workspace", "apply", "max"}, "Preview or commit bounded history traces."},
	{"bio_record", true, []string{"entity", "idempotency_key"}, []string{"entity", "cwd", "workspace", "kind", "source_type", "topic", "title", "body", "tags", "concepts", "event_time", "event_time_precision", "event_time_end", "event_time_basis", "subject_key", "supersedes", "additional_parents", "evidence_refs", "conflicts_with", "annotates", "resolves", "actor", "relayed_by", "confidence", "temporal_law", "review_at", "actor_role", "model", "harness", "machine", "voice", "scope", "shape", "valid_from", "quote", "amend", "signer", "sig", "idempotency_key"}, "Record told:agent or inferred knowledge (or append-only amend) with channel-stamped provenance and Shape@1/Slot Gravity."},
	{"bio_session_append", true, []string{"entity", "session_id", "role", "content", "idempotency_key"}, []string{"entity", "cwd", "workspace", "session_id", "role", "content", "idempotency_key", "timestamp", "actor", "agent", "actor_role", "model", "harness", "machine", "voice", "scope", "title", "topic", "tags", "summary", "evidence_refs"}, "Append one redacted, hash-chained turn to an entity session log with an idempotency key."},
	{"bio_checkpoint", true, []string{"entity", "session_id", "summary", "idempotency_key"}, []string{"entity", "cwd", "workspace", "session_id", "summary", "content", "role", "idempotency_key", "timestamp", "topic", "tags", "evidence_refs", "completeness", "actor_role", "model", "harness", "scope"}, "Write an explicit structured checkpoint summary/turn into an entity session log (Tier D capture)."},
	{"bio_signal_ingest", true, []string{"entity", "signals"}, []string{"entity", "cwd", "workspace", "signals"}, "Ingest 1..100 typed external signals idempotently by (source, seq)."},
	{"bio_law_update", true, []string{"entity", "action", "why"}, []string{"entity", "cwd", "workspace", "action", "expect_rev", "expect_head", "op_id", "scope", "law_id", "match", "text", "why", "outcome", "parents", "source_refs", "actor", "signer", "sig"}, "Add, edit, retract, or resolve a standing law in the content-addressed DAG."},
	{"bio_law_propose", true, []string{"entity", "text", "why"}, []string{"entity", "cwd", "workspace", "expect_rev", "expect_head", "op_id", "scope", "text", "why", "source_refs", "actor"}, "Deprecated alias of bio_law_update action=add."},
}

var guardTools = []toolSpec{
	{"guard_brief", false, []string{"entity"}, []string{"entity"}, "Identity, up to five core laws, topics and pending proposal count (<= 1024 bytes)."},
	{"guard_recall", false, []string{"entity"}, []string{"entity", "topic", "query"}, "Up to five reviewed entries (<= 1024 bytes)."},
	{"guard_next", true, []string{"entity"}, []string{"entity", "task"}, "Issue one work item with numbered choices; 0 always means skip (<= 900 bytes)."},
	{"guard_answer", true, []string{"entity", "wi"}, []string{"entity", "wi", "t", "k", "span", "rel", "scope"}, "Answer a work item with choice numbers only (<= 200 bytes). Answers become proposals."},
	{"guard_tell", true, []string{"entity", "idempotency_key", "text"}, []string{"entity", "idempotency_key", "text", "claims_human_origin"}, "Submit a tell candidate for human review (text <= 1000 bytes)."},
}

func profileTool(profile route.Profile, name string) (toolSpec, bool) {
	if profile == route.Guard {
		for _, t := range guardTools {
			if t.Name == name {
				return t, true
			}
		}
		return toolSpec{}, false
	}
	if profile == route.Core {
		for _, t := range coreTools {
			if t.Name == name {
				return t, true
			}
		}
		return toolSpec{}, false
	}
	if name == "bio_probe" {
		name = "bio_live"
	}
	for _, t := range fullTools {
		if t.Name == name && (profile != route.Readonly || !t.Write) {
			if profile == route.Readonly && t.Name == "bio_proposals" {
				t.Fields = []string{"entity", "cwd", "workspace", "op", "id", "status", "limit"}
				t.Description = "List or show guard proposals (read-only)."
			}
			return t, true
		}
	}
	return toolSpec{}, false
}

var (
	enumLayer        = []string{"all", "state", "grain"}
	enumTemporalLaw  = []string{"state", "grain"}
	enumActorRole    = []string{"owner", "coordinator", "executor", "reviewer", "observer", "guard", "imported"}
	enumSessionRole  = []string{"user", "assistant", "tool", "system", "note"}
	enumVoice        = []string{"owner-direct", "likely-owner", "written", "voice-confirmed", "dispatched"}
	enumAxis         = []string{"event", "recorded"}
	enumDescribeMode  = []string{"compact", "full"}
	enumAssociateMode = []string{"auto", "locate", "survey"}
	enumProposalStat = []string{"pending", "accepted", "rejected", "stale"}
	enumLawAction    = []string{"add", "edit", "retract", "resolve", "remove", "verify"}
	enumRecordSource = []string{"told:agent", "inferred"}
	enumWorldFormat  = []string{"text", "json"}
	enumAllSources   = []string{"observed", "signal", "imported", "told:human", "told:agent", "inferred", "unspecified"}
	enumConfidence   = []string{"high", "medium", "low"}
	enumAllKinds     = []string{"fact", "observation", "event", "decision", "boundary", "incident", "correction", "annotation", "resolution", "ethos", "impression", "reflection", "question", "amend"}
	enumRecordKinds  = []string{"fact", "event", "decision", "boundary", "incident", "correction", "annotation", "resolution", "ethos", "impression", "reflection", "question", "amend"}
	enumPrecision    = []string{"exact", "second", "minute", "hour", "day", "month", "year", "range", "unknown"}
	enumEventBasis   = []string{"exact", "date", "approximate", "told", "unknown", "git-committer-date", "git-tagger-date", "file-mtime", "file-birthtime", "signal-observed-at"}
)

const (
	descEntity         = "@here, @host, @root:<n>, @id:<eid>, alias, or dir path"
	descEntityWildcard = "@here, @host, @peers, @root:<n>, @id:<eid>, alias, dir path, or *"
	descShapeCompact   = "Shape@1 (!x=avoid): single-point,shared-mutable,hidden-coupling,boundary-erosion,indirection-tax,copy-divergence,ordering-race,feedback-lag,slow-accumulation,staleness,irreversible-step,scale-threshold,hidden-assumption,silent-default,proxy-metric,unobserved-state,name-reality-gap,false-confirmation,ownership-gap,misaligned-incentive,asymmetric-goodwill,premise-manipulation,sunk-cost-lock,overcommitment,partial-migration,version-skew,fix-displaces,environment-drift,workaround-ossified,deferred-cost,cascade,oscillation,lock-in,runaway-loop,slack-removal,echo-amplification"
	descEntityCore     = "@here,@host,or dir(ro)"
	descEntityCoreWild = "@here,@host,@peers,dir,or *"
	descRFC3339        = "RFC 3339 UTC timestamp (e.g. 2026-12-09T00:00:00Z); bare YYYY-MM-DD rejected"
	descScope          = "self | ops | project:<slug>"
	descLawScope       = "core or topic slug (default core)"
	descClientKey      = "Unique key, 8..128 chars [A-Za-z0-9._:-]"
	descSessionKey     = "Unique key, 4..256 chars [A-Za-z0-9._:/-]"
	descEvidenceRefs   = "entry:<id>, law:<id>, session:<id>#turn:<n>, git-commit:<oid>, ext:<v>"
)

func toolSchema(spec toolSpec, profile route.Profile) map[string]any {
	properties := map[string]any{}
	isGuard := profile == route.Guard
	for _, field := range spec.Fields {
		kind := "string"
		switch field {
		case "budget_bytes", "budget_tokens", "limit", "max", "from_turn", "to_turn", "context_turns", "session_limit", "due_within", "deadline_ms", "t", "k", "span", "rel":
			kind = "integer"
		case "scope":
			if spec.Name == "guard_answer" {
				kind = "integer"
			}
		case "tags", "concepts", "expand", "parents", "evidence_refs", "scopes", "kinds", "source_types", "signals", "views", "additional_parents", "conflicts_with", "resolves", "source_refs", "cues", "facets", "shape":
			kind = "array"
		case "via_laws", "include_superseded", "include_observations", "include_sessions", "include_low_trust", "suggest_sessions", "due_only", "apply", "flush_volatile", "claims_human_origin":
			kind = "boolean"
		}
		shape := map[string]any{"type": kind}
		if kind == "array" {
			shape["items"] = map[string]any{"type": "string"}
		}
		if field == "facets" {
			shape["items"] = map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
		}
		if field == "signals" || field == "views" {
			shape["items"] = map[string]any{"type": "object"}
		}
		if field == "amend" {
			delete(shape, "type")
			shape["oneOf"] = []any{
				map[string]any{"type": "object"},
				map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
			}
		}
		if kind == "integer" && len(field) <= 5 && spec.Name == "guard_answer" {
			shape["minimum"], shape["maximum"] = 0, 8
		}
		if !isGuard {
			if profile == route.Core {
				applyCoreFieldSchema(spec.Name, field, shape)
			} else {
				applyBioFieldSchema(spec.Name, field, profile, shape)
			}
		}
		properties[field] = shape
	}
	required := spec.Required
	if required == nil {
		required = []string{}
	}
	out := map[string]any{"name": spec.Name, "description": spec.Description,
		"inputSchema": map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}}
	if !spec.Write && (spec.Name != "bio_proposals" || profile == route.Readonly) {
		out["annotations"] = map[string]any{"readOnlyHint": true}
	} else if spec.Name == "guard_next" {
		out["annotations"] = map[string]any{"readOnlyHint": false}
	}
	return out
}

func applyBioFieldSchema(toolName, field string, profile route.Profile, shape map[string]any) {
	switch field {
	case "entity":
		if toolName == "bio_recall" || toolName == "bio_session_search" || toolName == "bio_world" {
			shape["description"] = descEntityWildcard
		} else {
			shape["description"] = descEntity
		}
	case "mode":
		if toolName == "bio_describe" {
			shape["enum"] = enumDescribeMode
		} else if toolName == "bio_associate" {
			shape["enum"] = enumAssociateMode
		}
	case "layer":
		shape["enum"] = enumLayer
	case "temporal_law":
		shape["enum"] = enumTemporalLaw
	case "voice":
		shape["enum"] = enumVoice
	case "axis":
		shape["enum"] = enumAxis
	case "actor_role":
		shape["enum"] = enumActorRole
	case "role":
		if toolName == "bio_session_search" || toolName == "bio_session_append" || toolName == "bio_checkpoint" {
			shape["enum"] = enumSessionRole
		} else {
			shape["enum"] = enumActorRole
		}
	case "scope":
		if toolName == "bio_law_update" || toolName == "bio_law_propose" {
			shape["description"] = descLawScope
		} else {
			shape["description"] = descScope
		}
	case "since", "until", "event_time", "event_time_end", "timestamp":
		shape["description"] = descRFC3339
	case "review_at":
		shape["description"] = "YYYY-MM-DD or RFC 3339"
	case "subject_prefix":
		shape["description"] = "Strict subject_key prefix filter (applies to state, contested, and due_reviews)"
	case "due_within":
		shape["description"] = "Include due reviews within N days (0 = overdue or due today; default 7)"
	case "due_before":
		shape["description"] = "Include due reviews on or before YYYY-MM-DD or RFC 3339"
	case "due_only":
		shape["description"] = "Focus output on due reviews and contested items only"
	case "views":
		shape["description"] = "Optional array of up to 8 named multi-view projections (each with name, partitions, and optional filters)"
	case "as_of":
		shape["description"] = "Fixed reference timestamp (YYYY-MM-DD or RFC 3339 with offset) for deterministic due calibration and wmc2: pagination"
	case "deadline_ms":
		shape["description"] = "Optional wall-clock deadline in milliseconds (0..300000) for federated multi-view world queries"
	case "idempotency_key":
		if toolName == "bio_session_append" || toolName == "bio_checkpoint" {
			shape["description"] = descSessionKey
		} else {
			shape["description"] = descClientKey
		}
	case "completeness":
		shape["enum"] = []string{"complete", "partial"}
	case "cwd", "workspace":
		// Self-explanatory per-call disambiguation parameter (omit verbose description to keep tools/list compact).
	case "format":
		if toolName == "bio_world" {
			shape["enum"] = enumWorldFormat
			shape["description"] = "text (default) or json (limit <= 200)"
		}
	case "limit":
		if toolName == "bio_world" {
			shape["maximum"] = 200
		}
	case "source_type":
		shape["enum"] = enumRecordSource
		shape["description"] = "MCP ceiling: told:agent or inferred (told:human rejected E_PROVENANCE)"
	case "relayed_by":
		shape["description"] = "Optional relaying agent/model id (audit metadata; MCP source_type remains capped at told:agent)"
	case "confidence":
		shape["enum"] = enumConfidence
		shape["description"] = "high|medium|low (SPEC-1.0 §5.2; required for inferred, legacy likely|speculative accepted)"
	case "kind":
		if toolName == "bio_record" {
			shape["enum"] = enumRecordKinds
		}
	case "kinds":
		shape["items"] = map[string]any{"type": "string", "enum": enumAllKinds}
	case "source_types":
		shape["items"] = map[string]any{"type": "string", "enum": enumAllSources}
	case "event_time_precision":
		shape["enum"] = enumPrecision
	case "event_time_basis":
		shape["enum"] = enumEventBasis
	case "evidence_refs":
		shape["description"] = descEvidenceRefs
	case "target":
		if toolName == "bio_trace" {
			shape["description"] = "entry:<id>, law:<id>, or session:<id>#turn:<n>"
		}
	case "op":
		if toolName == "bio_proposals" {
			if profile == route.Readonly {
				shape["enum"] = []string{"list", "show"}
			} else {
				shape["enum"] = []string{"list", "show", "accept", "reject"}
			}
		}
	case "status":
		if toolName == "bio_proposals" {
			shape["enum"] = enumProposalStat
		}
	case "action":
		if toolName == "bio_law_update" {
			shape["enum"] = enumLawAction
		}
	case "expect_head":
		shape["description"] = "Current head from bio_laws"
	case "op_id":
		shape["description"] = "Unique CAS op key, 8..128 chars [A-Za-z0-9._:-]"
	case "signals":
		shape["description"] = "1..100 items: {source, key, value, observed_at (RFC 3339), seq, unit?, is_measured?}"
	}
}

func applyCoreFieldSchema(toolName, field string, shape map[string]any) {
	switch field {
	case "entity":
		if toolName == "bio_recall" {
			shape["description"] = descEntityCoreWild
		} else {
			shape["description"] = descEntityCore
		}
	case "mode":
		if toolName == "bio_describe" {
			shape["enum"] = enumDescribeMode
		} else if toolName == "bio_associate" {
			shape["enum"] = enumAssociateMode
		}
	case "layer":
		shape["enum"] = enumLayer
	case "temporal_law":
		shape["enum"] = enumTemporalLaw
	case "source_type":
		shape["enum"] = enumRecordSource
	case "target":
		if toolName == "bio_trace" {
			shape["description"] = "entry:<id>, law:<id>, or session:<id>#turn:<n>"
		}
	case "shape":
		if toolName == "bio_record" {
			shape["description"] = descShapeCompact
		} else {
			shape["description"] = "Shape@1 slugs"
		}
	case "amend":
		shape["description"] = "{target,key?,alias?,shape?,fold?,verdict?}"
	case "ore":
		shape["description"] = "top|<id> distill packet"
	case "quote":
		shape["description"] = "Verbatim turn substring"
	case "review_at":
		shape["description"] = "YYYY-MM-DD or RFC3339"
	}
}

func registryDefinitions(profile route.Profile) []map[string]any {
	defs := []map[string]any{}
	list := fullTools
	switch profile {
	case route.Guard:
		list = guardTools
	case route.Core:
		list = coreTools
	}
	for _, spec := range list {
		if adapted, ok := profileTool(profile, spec.Name); ok {
			defs = append(defs, toolSchema(adapted, profile))
		}
	}
	return defs
}

func checkFields(toolName string, raw json.RawMessage, fields []string) bool {
	var provided map[string]json.RawMessage
	if json.Unmarshal(raw, &provided) != nil || provided == nil {
		return false
	}
	for key := range provided {
		if slices.Contains(fields, key) {
			continue
		}
		// P0.6 step 1: keep decoding budget_bytes on core tools even when omitted from tools/list.
		if key == "budget_bytes" && (toolName == "bio_describe" || toolName == "bio_associate" || toolName == "bio_recall") {
			continue
		}
		return false
	}
	return true
}
