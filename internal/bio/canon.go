package bio

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"regexp"
	"strings"
)

// FrameTupleV3 is kept only for internal derived digest helpers (e.g. session index).
// All Standard 1.0 normative cryptographic hashes use FrameTuple (u64be) in frame_tuple.go.
func FrameTupleV3(parts ...string) []byte {
	var data []byte
	for _, part := range parts {
		data = binary.BigEndian.AppendUint32(data, uint32(len(part)))
		data = append(data, part...)
	}
	return data
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// EntryKeyID computes the Standard 1.0 logical entry ID "k-" || hk for (entityID, namespace, key).
func EntryKeyID(entityID, namespace, key string) string {
	return EntryIDV4(entityID, namespace, key)
}

var (
	hex32             = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hex64             = regexp.MustCompile(`^[0-9a-f]{64}$`)
	entryIDPattern    = regexp.MustCompile(`^k-[0-9a-f]{64}$`)
	subjectPattern    = regexp.MustCompile(`^[a-z0-9._:/-]{1,96}$`)
	zonedTime         = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-](?:0\d|1\d|2[0-3]):[0-5]\d)$`)
	kebabPattern      = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	scopePattern      = regexp.MustCompile(`^[a-z0-9]+([:-][a-z0-9._-]+)*$`)
	dateOnlyPattern   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	clientKeyPattern  = regexp.MustCompile(`^[A-Za-z0-9._:/-]{4,256}$`)
	proposalIDPattern = regexp.MustCompile(`^p-[0-9a-f]{64}$`)
	policyPattern     = regexp.MustCompile(`^r[23](?:\+bl:[0-9a-f]{16})?$`)
)

// IsEntityID reports whether id is a valid Standard 1.0 self-certifying eid2.
func IsEntityID(id string) bool { return IsEID2(id) }

// IsEntryID reports whether id is a valid Standard 1.0 logical entry ID (k-<64hex>).
func IsEntryID(id string) bool { return entryIDPattern.MatchString(id) }

func IsTopic(topic string) bool { return len(topic) <= 40 && kebabPattern.MatchString(topic) }
func IsScope(scope string) bool { return len(scope) <= 64 && scopePattern.MatchString(scope) }

// IsGrainKind reports whether kind belongs to the coexisting grain temporal stream.
func IsGrainKind(kind string) bool {
	return oneOf(kind, "ethos", "impression", "reflection", "question", "amend")
}

// IsEntryKind reports whether kind is one of the standard entry kinds.
func IsEntryKind(kind string) bool {
	return oneOf(kind,
		"fact", "observation", "event", "decision", "boundary", "incident", "correction", "annotation", "resolution",
		"ethos", "impression", "reflection", "question", "amend",
	)
}

func IsTemporalLaw(v string) bool { return oneOf(v, "state", "grain") }

func IsActorRole(v string) bool {
	return oneOf(v, "owner", "coordinator", "executor", "reviewer", "observer", "guard", "imported")
}

func IsVoice(v string) bool {
	return oneOf(v, "owner-direct", "likely-owner", "written", "voice-confirmed", "dispatched")
}

// DefaultMachineName returns the normalized short local hostname (max 64 bytes).
func DefaultMachineName() string {
	host, err := os.Hostname()
	if err != nil {
		return ""
	}
	return NormalizeMachineName(host)
}

// NormalizeMachineName normalizes a raw hostname into a concise lowercase identifier.
func NormalizeMachineName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.IndexByte(s, '.'); idx > 0 {
		s = s[:idx]
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), "-_")
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

// FormatLineage formats a concise, deterministic lineage tag such as
// "[coordinator:model-id @ harness]" without leaking hostnames or OS usernames.
func FormatLineage(actorRole, model, harness, machine string) string {
	left := ""
	switch {
	case actorRole != "" && model != "":
		left = actorRole + ":" + model
	case actorRole != "":
		left = actorRole
	case model != "":
		left = model
	}
	right := ""
	switch {
	case harness != "" && machine != "":
		right = harness + "/" + machine
	case harness != "":
		right = harness
	case machine != "":
		right = machine
	}
	switch {
	case left != "" && right != "":
		return "[" + left + " @ " + right + "]"
	case left != "":
		return "[" + left + "]"
	case right != "":
		return "[@ " + right + "]"
	default:
		return ""
	}
}

func normalizeBody(body string) string {
	body = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(body)
	return strings.TrimRight(body, "\n") + "\n"
}
