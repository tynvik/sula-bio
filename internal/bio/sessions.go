package bio

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// SessionTurnV2Format is the Standard 1.0 session-cabin turn format (SPEC-1.0 §7.1).
	SessionTurnV2Format = "sula-bio/session-turn@2"
	SessionTurnFormat   = SessionTurnV2Format
	MaxSessionLineBytes = 1 << 20
	MaxSessionFileBytes = 32 << 20
)

var (
	sessionIDPattern     = regexp.MustCompile(`^[A-Za-z0-9._-]{4,96}$`)
	sessionMonthPattern  = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}$`)
	sessionKeyPattern    = regexp.MustCompile(`^[A-Za-z0-9._:/-]{4,256}$`)
	sessionTurnIDPattern = regexp.MustCompile(`^sk-[0-9a-f]{64}$`)
)

// sessionMonthShardThreshold triggers automatic 2-hex sub-sharding inside
// PrivateRoot/sessions/<YYYY-MM>/<2hex>/ to stay below FAT32 single-directory limits.
var sessionMonthShardThreshold = 4096

// IsSessionID reports whether id is a valid cross-filesystem-safe session identifier.
func IsSessionID(id string) bool {
	n := len(id)
	if n < 4 || n > 96 {
		return false
	}
	if id[0] == '.' || id[n-1] == '.' {
		return false
	}
	prevDot := false
	for i := 0; i < n; i++ {
		c := id[i]
		if c == '.' {
			if prevDot {
				return false
			}
			prevDot = true
			continue
		}
		prevDot = false
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return !isWindowsReservedName(id)
}

func isWindowsReservedName(id string) bool {
	stem := id
	if dot := strings.IndexByte(id, '.'); dot >= 0 {
		stem = id[:dot]
	}
	if len(stem) != 3 && len(stem) != 4 {
		return false
	}
	switch strings.ToUpper(stem) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	}
	return false
}

func sessionSubShard(sessionID string) string {
	return digest([]byte("sula-bio/session-shard@1\n" + strings.ToLower(sessionID)))[:2]
}

// SessionRef identifies a session, a single turn, or an inclusive turn range.
type SessionRef struct {
	Raw       string `json:"raw"`
	SessionID string `json:"session_id"`
	StartTurn int    `json:"start_turn,omitempty"`
	EndTurn   int    `json:"end_turn,omitempty"`
}

func ValidSessionRef(value string) bool {
	_, ok := parseSessionRefValue(value)
	return ok
}

func ParseSessionRef(raw string) (SessionRef, bool) {
	val, ok := strings.CutPrefix(raw, "session:")
	if !ok {
		return SessionRef{}, false
	}
	ref, ok := parseSessionRefValue(val)
	if !ok {
		return SessionRef{}, false
	}
	ref.Raw = raw
	return ref, true
}

func parseSessionRefValue(value string) (SessionRef, bool) {
	if value == "" || len(value) > 160 {
		return SessionRef{}, false
	}
	id, frag, hasFrag := strings.Cut(value, "#")
	if !IsSessionID(id) {
		return SessionRef{}, false
	}
	ref := SessionRef{Raw: "session:" + value, SessionID: id}
	if !hasFrag {
		return ref, true
	}
	span, ok := strings.CutPrefix(frag, "turn:")
	if !ok || span == "" {
		return SessionRef{}, false
	}
	if startStr, endStr, isRange := strings.Cut(span, "-"); isRange {
		start, err1 := parsePositiveInt(startStr)
		end, err2 := parsePositiveInt(endStr)
		if err1 != nil || err2 != nil || start > end {
			return SessionRef{}, false
		}
		ref.StartTurn, ref.EndTurn = start, end
		return ref, true
	}
	seq, err := parsePositiveInt(span)
	if err != nil {
		return SessionRef{}, false
	}
	ref.StartTurn, ref.EndTurn = seq, seq
	return ref, true
}

func parsePositiveInt(s string) (int, error) {
	if s == "" || len(s) > 9 {
		return 0, errors.New("invalid turn number")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("invalid turn number")
		}
	}
	if s[0] == '0' {
		return 0, errors.New("leading zero")
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 {
		return 0, errors.New("turn number must be >= 1")
	}
	return v, nil
}

func (r SessionRef) Overlaps(other SessionRef) bool {
	if r.SessionID != other.SessionID {
		return false
	}
	if r.StartTurn == 0 || other.StartTurn == 0 {
		return true
	}
	return r.StartTurn <= other.EndTurn && other.StartTurn <= r.EndTurn
}

// SessionGenesisHashV2 computes Equation (5a):
//
//	h_0 = hex(SHA-256(F("sula-bio/session-genesis@2", UTF8(eid), UTF8(sid))))
func SessionGenesisHashV2(eid, sid string) string {
	return DomainSHA256Hex(DomainSessionGenesis, []byte(eid), []byte(sid))
}

// TurnKeyV2 computes Equation (1):
//
//	tk = hex(SHA-256(F("sula-bio/turn-key@2", UTF8(eid), UTF8(client), UTF8(conv_id), UTF8(dec(turn_index)))))
func TurnKeyV2(eid, client, convID string, turnIndex int) string {
	return DomainSHA256Hex(DomainTurnKey, []byte(eid), []byte(client), []byte(convID), []byte(strconv.Itoa(turnIndex)))
}

// TurnIDV2 returns "sk-" || TurnKeyV2(...).
func TurnIDV2(eid, client, convID string, turnIndex int) string {
	return "sk-" + TurnKeyV2(eid, client, convID, turnIndex)
}

// TurnContentDigestV2 computes Equation (3):
//
//	c_i = hex(SHA-256(F("sula-bio/turn-content@2", salt16, JCS(content_obj_i))))
func TurnContentDigestV2(salt16 []byte, contentObj map[string]any) (string, error) {
	if len(salt16) != 16 {
		return "", fail(ErrSessionCorrupt, "session-turn@2 salt must be 16 bytes")
	}
	cJCS, err := MarshalJCS(contentObj, false)
	if err != nil {
		return "", err
	}
	return "sha256:" + DomainSHA256Hex(DomainTurnContent, salt16, cJCS), nil
}

// SessionTurnChainHashV2 computes Equation (5b):
//
//	h_i = hex(SHA-256(F("sula-bio/session-turn@2", UTF8("sha256:" || prevHex), JCS(env_i))))
func SessionTurnChainHashV2(prevHashHex string, env map[string]any) (string, error) {
	prevHashHex = strings.TrimPrefix(prevHashHex, "sha256:")
	envJCS, err := MarshalJCS(env, true)
	if err != nil {
		return "", err
	}
	return DomainSHA256Hex(DomainSessionTurn, []byte("sha256:"+prevHashHex), envJCS), nil
}

// SessionTurn represents one verified Standard 1.0 session-turn@2 record.
type SessionTurn struct {
	Format          string         `json:"format"`
	EntityID        string         `json:"entity_id"`
	SessionID       string         `json:"session_id"`
	ConversationID  string         `json:"conversation_id"`
	Client          string         `json:"client"`
	TurnSeq         int            `json:"turn_seq"`
	Damaged         bool           `json:"damaged,omitempty"`
	TurnIndex       int            `json:"turn_index"`
	TurnID          string         `json:"turn_id"`
	IdempotencyHash string         `json:"op_key_hash,omitempty"`
	Timestamp       string         `json:"timestamp,omitempty"`
	RecordedAt      string         `json:"recorded_at"`
	Role            string         `json:"role"`
	Completeness    string         `json:"completeness,omitempty"`
	Provenance      string         `json:"provenance,omitempty"`
	SpoolRef        string         `json:"spool_ref,omitempty"`
	Actor           string         `json:"actor,omitempty"`
	Agent           string         `json:"agent,omitempty"`
	Title           string         `json:"title,omitempty"`
	Topic           string         `json:"topic,omitempty"`
	Tags            []string       `json:"tags,omitempty"`
	Summary         string         `json:"summary,omitempty"`
	Content         string         `json:"content"`
	ContentDigest   string         `json:"content_digest"`
	EvidenceRefs    []string       `json:"evidence_refs,omitempty"`
	ActorRole       string         `json:"actor_role,omitempty"`
	Model           string         `json:"model,omitempty"`
	Harness         string         `json:"harness,omitempty"`
	Machine         string         `json:"machine,omitempty"`
	Voice           string         `json:"voice,omitempty"`
	Scope           string         `json:"scope,omitempty"`
	Signer          string         `json:"signer,omitempty"`
	ChainHash       string         `json:"chain_hash"`
	SHA256          string         `json:"sha256"` // alias for ChainHash hex for callers
	Salt            string         `json:"salt,omitempty"`
	SaltBytes       []byte         `json:"-"`
	Sig             string         `json:"sig,omitempty"`
	Erased          bool           `json:"erased,omitempty"`
	Crit            []string       `json:"crit"`
	Env             map[string]any `json:"-"`
	ContentObj      map[string]any `json:"-"`
}

func (t SessionTurn) Ref() string {
	return fmt.Sprintf("session:%s#turn:%d", t.SessionID, t.TurnSeq)
}

func (t SessionTurn) LineageTag() string {
	harness := t.Harness
	if harness == "" {
		harness = t.Client
	}
	if harness == "" {
		harness = t.Agent
	}
	return FormatLineage(t.ActorRole, t.Model, harness, "")
}

// VerifySessionV2Options configures session-turn@2 verification.
type VerifySessionV2Options struct {
	Tombstones  []ErasureV1 // non-nil enforces tombstone presence for erased turns
	Controllers map[string]bool
	PubKeys     map[string]string
}

// ParsedSession holds the validated prefix of a session-turn@2 JSONL file.
type ParsedSession struct {
	SessionID       string        `json:"session_id"`
	Month           string        `json:"month,omitempty"`
	RelPath         string        `json:"rel_path,omitempty"`
	Turns           []SessionTurn `json:"turns"`
	Head            string        `json:"head"`        // "sha256:<64hex>"
	HeadSHA         string        `json:"head_sha256"` // 64-hex (without prefix)
	ValidPrefix     int           `json:"valid_prefix"`
	RecoverableTail bool          `json:"recoverable_tail"`
}

// VerifySessionLinesV2 verifies an ordered slice of session-turn@2 JSON lines
// against SPEC-1.0 §7.1 equations (1)-(6).
func VerifySessionLinesV2(lines [][]byte, entityID, sid string, opts VerifySessionV2Options) (ParsedSession, error) {
	hHex := SessionGenesisHashV2(entityID, sid)
	ps := ParsedSession{
		SessionID: sid,
		Turns:     make([]SessionTurn, 0, len(lines)),
		Head:      "sha256:" + hHex,
		HeadSHA:   hHex,
	}
	for i, rawLine := range lines {
		idx := i + 1
		turn, nextHex, err := verifyOneSessionLineV2(rawLine, entityID, sid, idx, hHex, opts)
		if err != nil {
			return ps, err
		}
		ps.Turns = append(ps.Turns, turn)
		hHex = nextHex
		ps.Head = "sha256:" + hHex
		ps.HeadSHA = hHex
	}
	return ps, nil
}

// unanchoredChain stands in for a previous chain hash lost to damage. The line's
// own content and identity are still verified; its link to earlier turns is not.
const unanchoredChain = ""

// DamagedTurn describes one session line that failed verification.
type DamagedTurn struct {
	TurnSeq int    `json:"turn_seq"`
	Code    string `json:"code"`
	Reason  string `json:"reason"`
}

// ParseSessionFileTolerant reads past damaged lines so one bad turn never hides
// the turns after it. A damaged turn stays in place, marked Damaged, with no
// content. The file is trustworthy as a whole only when no damage is returned.
func ParseSessionFileTolerant(data []byte, entityID, sessionID string, opts VerifySessionV2Options) (ParsedSession, []DamagedTurn, error) {
	ps, err := ParseSessionFileWithOptions(data, entityID, sessionID, opts)
	if err == nil {
		return ps, nil, nil
	}
	if !isolatableErr(err) || len(data) > MaxSessionFileBytes {
		return ps, nil, err
	}
	if HasCRLF(data) {
		data = NormalizeCRLF(data)
	}
	hHex := SessionGenesisHashV2(entityID, sessionID)
	ps = ParsedSession{SessionID: sessionID, Turns: []SessionTurn{}, Head: "sha256:" + hHex, HeadSHA: hHex}
	var damage []DamagedTurn
	for line := range bytes.SplitSeq(bytes.TrimSuffix(data, []byte{'\n'}), []byte{'\n'}) {
		seq := len(ps.Turns) + 1
		turn, next, err := verifyOneSessionLineV2(line, entityID, sessionID, seq, hHex, opts)
		if err != nil {
			if !isolatableErr(err) {
				return ps, damage, err
			}
			p := ErrorPayload(err)
			damage = append(damage, DamagedTurn{TurnSeq: seq, Code: p.Code, Reason: p.Message})
			turn, next = recoverTurnHeader(line, entityID, sessionID, seq, hHex)
		}
		ps.Turns = append(ps.Turns, turn)
		hHex = next
	}
	return ps, damage, nil
}

// recoverTurnHeader keeps a damaged turn's verified envelope (who, when, role)
// when only its content is broken, and otherwise returns a bare placeholder.
func recoverTurnHeader(line []byte, entityID, sid string, seq int, prevHex string) (SessionTurn, string) {
	const body = "[DAMAGED: this turn failed verification]"
	if val, err := ParseStrictJCS(line, false); err == nil {
		if rec, ok := val.(map[string]any); ok {
			delete(rec, "content_obj")
			delete(rec, "salt")
			rec["erased"] = true
			if hdr, err := MarshalJCS(rec, false); err == nil {
				if turn, next, err := verifyOneSessionLineV2(hdr, entityID, sid, seq, prevHex, VerifySessionV2Options{}); err == nil {
					turn.Erased, turn.Damaged, turn.Content = false, true, body
					return turn, next
				}
			}
		}
	}
	return SessionTurn{EntityID: entityID, SessionID: sid, TurnSeq: seq, Damaged: true, Content: body}, unanchoredChain
}

func verifyOneSessionLineV2(line []byte, entityID, sid string, expectedSeq int, prevHashHex string, opts VerifySessionV2Options) (SessionTurn, string, error) {
	if len(line) > MaxSessionLineBytes {
		return SessionTurn{}, "", fail(ErrBudget, "session line exceeds 1 MiB")
	}
	val, err := ParseStrictJCS(line, false)
	if err != nil {
		return SessionTurn{}, "", fail(ErrSessionCorrupt, "invalid session JSON line: "+err.Error())
	}
	rec, ok := val.(map[string]any)
	if !ok {
		return SessionTurn{}, "", fail(ErrSessionCorrupt, "session line must be a JSON object")
	}
	env, ok := rec["env"].(map[string]any)
	if !ok {
		return SessionTurn{}, "", fail(ErrSessionCorrupt, "session line missing env object")
	}
	if stringField(env, "format") != SessionTurnV2Format {
		return SessionTurn{}, "", fail(ErrSessionCorrupt, "expected sula-bio/session-turn@2")
	}
	if seqVal, ok := env["turn_seq"].(int64); !ok || int(seqVal) != expectedSeq {
		return SessionTurn{}, "", fail(ErrSessionCorrupt, fmt.Sprintf("turn_seq mismatch (want %d)", expectedSeq))
	}
	if stringField(env, "entity_id") != entityID {
		return SessionTurn{}, "", fail(ErrSessionCorrupt, "session turn entity_id mismatch")
	}
	var crit []string
	if rawCrit, hasCrit := env["crit"]; hasCrit {
		arr, ok := rawCrit.([]any)
		if !ok {
			return SessionTurn{}, "", fail(ErrSessionCorrupt, "session crit must be an array")
		}
		for _, item := range arr {
			if s, ok := item.(string); ok {
				crit = append(crit, s)
			}
		}
		if len(crit) > 0 {
			return SessionTurn{}, "", detail(ErrUnsupportedCrit, "unsupported critical extension in session-turn@2", "crit", crit)
		}
	} else {
		crit = []string{}
	}

	client := stringField(env, "client")
	convID := stringField(env, "conversation_id")
	if client == "" || convID == "" {
		return SessionTurn{}, "", fail(ErrSessionCorrupt, "session turn missing client or conversation_id")
	}
	turnIndex := expectedSeq
	if ti, ok := env["turn_index"].(int64); ok {
		turnIndex = int(ti)
	}
	wantTurnID := TurnIDV2(entityID, client, convID, turnIndex)
	turnID := stringField(env, "turn_id")
	if turnID != wantTurnID {
		return SessionTurn{}, "", fail(ErrSessionCorrupt, "session turn_id mismatch")
	}

	erased, _ := rec["erased"].(bool)
	var saltHex string
	var saltBytes []byte
	var contentObj map[string]any
	var contentText string

	if erased {
		if _, hasSalt := rec["salt"]; hasSalt {
			return SessionTurn{}, "", fail(ErrSessionCorrupt, "erased session turn must not retain salt")
		}
		if _, hasCO := rec["content_obj"]; hasCO {
			return SessionTurn{}, "", fail(ErrSessionCorrupt, "erased session turn must not retain content_obj")
		}
		if opts.Tombstones != nil {
			if err := VerifyIDHasValidTombstoneForEntity(turnID, entityID, opts.Tombstones, opts.Controllers); err != nil {
				return SessionTurn{}, "", err
			}
		}
		contentText = "[ERASED]"
	} else {
		saltHex, ok = rec["salt"].(string)
		if !ok || !hex32.MatchString(saltHex) {
			return SessionTurn{}, "", fail(ErrSessionCorrupt, "session turn requires 32-hex salt")
		}
		saltBytes, err = hex.DecodeString(saltHex)
		if err != nil || len(saltBytes) != 16 {
			return SessionTurn{}, "", fail(ErrSessionCorrupt, "invalid session turn salt")
		}
		contentObj, ok = rec["content_obj"].(map[string]any)
		if !ok {
			return SessionTurn{}, "", fail(ErrSessionCorrupt, "session turn requires content_obj")
		}
		if _, hasParts := contentObj["content_parts"]; !hasParts {
			return SessionTurn{}, "", fail(ErrSessionCorrupt, "session content_obj requires content_parts")
		}
		if _, hasAttrib := contentObj["attrib_evidence"]; !hasAttrib {
			return SessionTurn{}, "", fail(ErrSessionCorrupt, "session content_obj requires attrib_evidence")
		}
		wantC, err := TurnContentDigestV2(saltBytes, contentObj)
		if err != nil {
			return SessionTurn{}, "", err
		}
		if stringField(env, "content") != wantC {
			return SessionTurn{}, "", fail(ErrSessionCorrupt, "session turn salted content commitment mismatch")
		}
		contentText = extractContentPartsText(contentObj)
	}

	nextHex, err := SessionTurnChainHashV2(prevHashHex, env)
	if err != nil {
		return SessionTurn{}, "", err
	}
	wantChain := "sha256:" + nextHex
	gotChain := stringField(rec, "chain_hash")
	if prevHashHex == unanchoredChain && IsSHA256Digest(gotChain) {
		wantChain, nextHex = gotChain, strings.TrimPrefix(gotChain, "sha256:")
	}
	if gotChain != wantChain {
		return SessionTurn{}, "", fail(ErrSessionCorrupt, "session chain_hash mismatch")
	}

	sigStr := stringField(rec, "sig")
	signerStr := stringField(env, "signer")
	if sigStr != "" && len(opts.PubKeys) > 0 {
		if err := VerifySSHSIG(sigStr, []byte(gotChain), SSHSIGNamespaceSession, opts.PubKeys[signerStr]); err != nil {
			return SessionTurn{}, "", err
		}
	}

	ts := stringField(env, "recorded_at")
	if contentObj != nil {
		if cts := stringField(contentObj, "timestamp"); cts != "" {
			ts = cts
		}
	}
	t := SessionTurn{
		Format:          SessionTurnV2Format,
		EntityID:        entityID,
		SessionID:       sid,
		ConversationID:  convID,
		Client:          client,
		TurnSeq:         expectedSeq,
		TurnIndex:       turnIndex,
		TurnID:          turnID,
		IdempotencyHash: stringField(env, "op_key_hash"),
		Timestamp:       ts,
		RecordedAt:      stringField(env, "recorded_at"),
		Role:            stringField(env, "role"),
		Completeness:    stringField(env, "completeness"),
		Provenance:      stringField(env, "provenance"),
		SpoolRef:        stringField(env, "spool_ref"),
		Content:         contentText,
		ContentDigest:   stringField(env, "content"),
		EvidenceRefs:    stringSliceField(env, "evidence_refs"),
		ActorRole:       stringField(env, "actor_role"),
		Model:           stringField(env, "model"),
		Harness:         stringField(env, "harness"),
		Voice:           stringField(env, "voice"),
		Scope:           stringField(env, "scope"),
		Topic:           stringField(env, "topic"),
		Tags:            stringSliceField(env, "tags"),
		Signer:          signerStr,
		ChainHash:       gotChain,
		SHA256:          nextHex,
		Salt:            saltHex,
		SaltBytes:       saltBytes,
		Sig:             sigStr,
		Erased:          erased,
		Crit:            crit,
		Env:             env,
		ContentObj:      contentObj,
	}
	if t.Harness == "" {
		t.Harness = client
	}
	if contentObj != nil {
		t.Title = stringField(contentObj, "title")
		t.Summary = stringField(contentObj, "summary")
		t.Actor = stringField(contentObj, "actor")
		t.Agent = stringField(contentObj, "agent")
		if len(t.Tags) == 0 {
			t.Tags = stringSliceField(contentObj, "tags")
		}
	}
	if t.Actor == "" {
		t.Actor = t.Role
	}
	return t, nextHex, nil
}

func extractContentPartsText(contentObj map[string]any) string {
	parts, ok := contentObj["content_parts"].([]any)
	if !ok {
		return ""
	}
	var b strings.Builder
	for _, p := range parts {
		m, ok := p.(map[string]any)
		if !ok {
			continue
		}
		if txt, ok := m["text"].(string); ok && txt != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(txt)
		}
	}
	return b.String()
}

// ParseSessionFile strictly validates every session-turn@2 JSONL line, turn_seq
// monotonicity, entity/session binding, and salted chain_hash.
func ParseSessionFile(data []byte, entityID, expectedSessionID string) (ParsedSession, error) {
	return ParseSessionFileWithOptions(data, entityID, expectedSessionID, VerifySessionV2Options{})
}

// ParseSessionFileWithOptions validates a session-turn@2 JSONL file with optional
// tombstone & SSHSIG verification.
func ParseSessionFileWithOptions(data []byte, entityID, expectedSessionID string, opts VerifySessionV2Options) (ParsedSession, error) {
	ps, err := parseSessionFileStrict(data, entityID, expectedSessionID, opts)
	if err == nil {
		return ps, nil
	}
	if HasCRLF(data) {
		if lfPS, lfErr := parseSessionFileStrict(NormalizeCRLF(data), entityID, expectedSessionID, opts); lfErr == nil {
			return lfPS, nil
		}
	}
	return ps, err
}

func parseSessionFileStrict(data []byte, entityID, expectedSessionID string, opts VerifySessionV2Options) (ParsedSession, error) {
	hHex := SessionGenesisHashV2(entityID, expectedSessionID)
	ps := ParsedSession{
		SessionID: expectedSessionID,
		Turns:     []SessionTurn{},
		Head:      "sha256:" + hHex,
		HeadSHA:   hHex,
	}
	if len(data) > MaxSessionFileBytes {
		return ps, fail(ErrBudget, "session file exceeds 32 MiB")
	}
	offset := 0
	for offset < len(data) {
		endLine := bytes.IndexByte(data[offset:], '\n')
		remaining := data[offset:]
		if endLine < 0 {
			ps.RecoverableTail = ps.ValidPrefix == offset
			return ps, detail(ErrSessionCorrupt, "unterminated session JSONL line", "offset", offset)
		}
		line := remaining[:endLine]
		lastLine := endLine+1 == len(remaining)
		if len(line) > MaxSessionLineBytes {
			return ps, detail(ErrBudget, "session line exceeds 1 MiB", "offset", offset)
		}
		turn, nextHex, err := verifyOneSessionLineV2(line, entityID, expectedSessionID, len(ps.Turns)+1, hHex, opts)
		if err != nil {
			ps.RecoverableTail = lastLine && ps.ValidPrefix == offset
			return ps, err
		}
		ps.Turns = append(ps.Turns, turn)
		hHex = nextHex
		ps.Head = "sha256:" + hHex
		ps.HeadSHA = hHex
		offset += endLine + 1
		ps.ValidPrefix = offset
	}
	return ps, nil
}

// SessionAppendInput supplies one turn to append to a session-turn@2 log.
type SessionAppendInput struct {
	SessionID      string         `json:"session_id"`
	Role           string         `json:"role"`
	Content        string         `json:"content"`
	ContentParts   []any          `json:"content_parts,omitempty"`
	IdempotencyKey string         `json:"idempotency_key,omitempty"`
	Timestamp      string         `json:"timestamp,omitempty"`
	Client         string         `json:"client,omitempty"`
	TurnIndex      int            `json:"turn_index,omitempty"`
	Completeness   string         `json:"completeness,omitempty"`
	Provenance     string         `json:"provenance,omitempty"`
	SpoolRef       string         `json:"spool_ref,omitempty"`
	AttribEvidence map[string]any `json:"attrib_evidence,omitempty"`
	ToolCalls      []any          `json:"tool_calls,omitempty"`
	Actor          string         `json:"actor,omitempty"`
	Agent          string         `json:"agent,omitempty"`
	Title          string         `json:"title,omitempty"`
	Topic          string         `json:"topic,omitempty"`
	Tags           []string       `json:"tags,omitempty"`
	Summary        string         `json:"summary,omitempty"`
	EvidenceRefs   []string       `json:"evidence_refs,omitempty"`
	ActorRole      string         `json:"actor_role,omitempty"`
	Model          string         `json:"model,omitempty"`
	Harness        string         `json:"harness,omitempty"`
	Machine        string         `json:"machine,omitempty"`
	Voice          string         `json:"voice,omitempty"`
	Scope          string         `json:"scope,omitempty"`
	Signer         string         `json:"signer,omitempty"`
	Sig            string         `json:"sig,omitempty"`
	Channel        string         `json:"-"`
}

// SessionAppendReceipt reports the outcome of appending a session-turn@2 record.
type SessionAppendReceipt struct {
	EntityID       string       `json:"entity_id"`
	SessionID      string       `json:"session_id"`
	TurnSeq        int          `json:"turn_seq"`
	TurnID         string       `json:"turn_id"`
	Ref            string       `json:"ref"`
	ChainHash      string       `json:"chain_hash"`
	SHA256         string       `json:"sha256"`
	Replayed       bool         `json:"replayed"`
	PolicyUpgraded bool         `json:"policy_upgraded,omitempty"`
	RedactionCount int          `json:"redaction_count"`
	Redactions     []redact.Hit `json:"redactions,omitempty"`
	Warnings       []string     `json:"warnings,omitempty"`
}

func sessionIdemHash(eid, sid, key string) string {
	return DomainSHA256Hex(DomainIdemKey, []byte(eid), []byte("session:"+sid), []byte(key))
}

func buildSessionTurnV2(req SessionAppendInput, entity string, turnSeq int, prevHashHex string, now time.Time, policy redact.Policy, saltOverride []byte) (SessionTurn, []byte, SessionAppendReceipt, error) {
	if !IsSessionID(req.SessionID) {
		return SessionTurn{}, nil, SessionAppendReceipt{}, fail(ErrInvalidRequest, "invalid session_id")
	}
	if !oneOf(req.Role, "user", "assistant", "tool", "system", "note") {
		return SessionTurn{}, nil, SessionAppendReceipt{}, fail(ErrInvalidRequest, "role must be user|assistant|tool|system|note")
	}
	if !utf8.ValidString(req.Content) || strings.TrimSpace(req.Content) == "" || len(req.Content) > MaxSessionLineBytes {
		return SessionTurn{}, nil, SessionAppendReceipt{}, fail(ErrInvalidRequest, "content must be non-empty UTF-8 within 1 MiB")
	}
	if req.IdempotencyKey != "" {
		if !sessionKeyPattern.MatchString(req.IdempotencyKey) {
			return SessionTurn{}, nil, SessionAppendReceipt{}, fail(ErrInvalidRequest, "invalid idempotency_key")
		}
		if policy.Redact(req.IdempotencyKey).Count != 0 {
			return SessionTurn{}, nil, SessionAppendReceipt{}, fail(ErrInvalidRequest, "secret in idempotency_key")
		}
	}
	if policy.Redact(req.SessionID).Count != 0 {
		return SessionTurn{}, nil, SessionAppendReceipt{}, fail(ErrInvalidRequest, "secret in session_id")
	}
	if req.Topic != "" && !IsTopic(req.Topic) {
		return SessionTurn{}, nil, SessionAppendReceipt{}, fail(ErrInvalidRequest, "invalid session topic")
	}
	if req.Scope != "" && !IsScope(req.Scope) {
		return SessionTurn{}, nil, SessionAppendReceipt{}, fail(ErrInvalidRequest, "invalid session scope")
	}

	receipt := SessionAppendReceipt{EntityID: entity, SessionID: req.SessionID}
	clean := func(v string) string {
		r := policy.Redact(v)
		receipt.RedactionCount += r.Count
		receipt.Redactions = append(receipt.Redactions, r.Hits...)
		c, _ := NormalizeInvisibleUnicode(r.Text)
		return c
	}
	cleanList := func(vals []string) []string {
		if len(vals) == 0 {
			return nil
		}
		out := make([]string, 0, len(vals))
		for _, v := range vals {
			if s := strings.TrimSpace(clean(v)); s != "" {
				out = append(out, s)
			}
		}
		return unique(out)
	}

	recorded := now.UTC().Format(time.RFC3339)
	ts := strings.TrimSpace(req.Timestamp)
	if ts == "" {
		ts = recorded
	} else if tParsed, err := parseZonedTime(ts); err != nil {
		return SessionTurn{}, nil, SessionAppendReceipt{}, err
	} else {
		ts = tParsed.UTC().Format(time.RFC3339)
	}

	content := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(clean(req.Content))
	content = strings.TrimRight(content, "\n")
	if strings.TrimSpace(content) == "" {
		return SessionTurn{}, nil, SessionAppendReceipt{}, fail(ErrInvalidRequest, "content cannot be empty")
	}

	client := strings.TrimSpace(clean(req.Client))
	if client == "" {
		client = strings.TrimSpace(clean(req.Harness))
	}
	if client == "" {
		client = strings.TrimSpace(clean(req.Agent))
	}
	if client == "" {
		client = "cli"
	}
	turnIndex := req.TurnIndex
	if turnIndex <= 0 {
		turnIndex = turnSeq
	}
	completeness := strings.TrimSpace(req.Completeness)
	if completeness == "" {
		completeness = "complete"
	}
	if completeness != "complete" && completeness != "partial" {
		return SessionTurn{}, nil, SessionAppendReceipt{}, fail(ErrInvalidRequest, "completeness must be complete or partial")
	}
	prov := strings.TrimSpace(req.Provenance)
	if prov == "" {
		if req.Channel == "mcp" || req.Channel == "harvest" {
			prov = "told:agent"
		} else {
			prov = "told:human"
		}
	}

	// CSPRNG 128-bit spool_ref (never a content hash, SPEC-1.0 §7.1).
	// Preserve caller's CSPRNG spool_ref when projecting from host spool so purge cascades cleanly.
	spoolRef := strings.TrimSpace(req.SpoolRef)
	var err error
	if !hex32.MatchString(spoolRef) {
		spoolRef, err = cryptoRandHex(16)
		if err != nil {
			return SessionTurn{}, nil, SessionAppendReceipt{}, err
		}
	}
	// CSPRNG 128-bit salt_i (reused on replay).
	var salt16 []byte
	if len(saltOverride) == 16 {
		salt16 = slices.Clone(saltOverride)
	} else {
		salt16, err = cryptoRandBytes(16)
		if err != nil {
			return SessionTurn{}, nil, SessionAppendReceipt{}, err
		}
	}
	saltHex := hex.EncodeToString(salt16)

	attrib := req.AttribEvidence
	if attrib == nil {
		attrib = map[string]any{"rule": "attrib@1"}
	}
	partsAny := []any{
		map[string]any{
			"text": content,
			"type": "text",
		},
	}
	if len(req.ContentParts) > 0 {
		cleanedParts := make([]any, 0, len(req.ContentParts))
		for _, item := range req.ContentParts {
			if pm, ok := item.(map[string]any); ok {
				cp := make(map[string]any, len(pm))
				for k, v := range pm {
					if s, isStr := v.(string); isStr {
						cp[k] = clean(s)
					} else {
						cp[k] = v
					}
				}
				cleanedParts = append(cleanedParts, cp)
			}
		}
		if len(cleanedParts) > 0 {
			partsAny = cleanedParts
		}
	}
	contentObj := map[string]any{
		"attrib_evidence": attrib,
		"content_parts":   partsAny,
		"timestamp":       ts,
	}
	if len(req.ToolCalls) > 0 {
		contentObj["tool_calls"] = req.ToolCalls
	}
	if title := strings.TrimSpace(clean(req.Title)); title != "" {
		contentObj["title"] = title
	}
	if summary := strings.TrimSpace(clean(req.Summary)); summary != "" {
		contentObj["summary"] = summary
	}
	if actor := strings.TrimSpace(clean(req.Actor)); actor != "" {
		contentObj["actor"] = actor
	}
	if agent := strings.TrimSpace(clean(req.Agent)); agent != "" {
		contentObj["agent"] = agent
	}

	cDigest, err := TurnContentDigestV2(salt16, contentObj)
	if err != nil {
		return SessionTurn{}, nil, SessionAppendReceipt{}, err
	}
	turnID := TurnIDV2(entity, client, req.SessionID, turnIndex)

	env := map[string]any{
		"client":          client,
		"completeness":    completeness,
		"content":         cDigest,
		"conversation_id": req.SessionID,
		"crit":            []any{},
		"entity_id":       entity,
		"format":          SessionTurnV2Format,
		"provenance":      prov,
		"recorded_at":     recorded,
		"role":            req.Role,
		"spool_ref":       spoolRef,
		"turn_id":         turnID,
		"turn_index":      int64(turnIndex),
		"turn_seq":        int64(turnSeq),
	}
	if req.IdempotencyKey != "" {
		env["op_key_hash"] = sessionIdemHash(entity, req.SessionID, req.IdempotencyKey)
	}
	if req.Topic != "" {
		env["topic"] = strings.TrimSpace(req.Topic)
	}
	if tags := cleanList(req.Tags); len(tags) > 0 {
		env["tags"] = toAnySlice(tags)
	}
	if evRefs := cleanList(req.EvidenceRefs); len(evRefs) > 0 {
		for _, ref := range evRefs {
			if !validEvidence(ref) {
				return SessionTurn{}, nil, SessionAppendReceipt{}, fail(ErrProvenance, "invalid session evidence reference")
			}
		}
		env["evidence_refs"] = toAnySlice(evRefs)
	}
	if req.ActorRole != "" {
		env["actor_role"] = strings.TrimSpace(req.ActorRole)
	}
	if m := strings.TrimSpace(clean(req.Model)); m != "" {
		env["model"] = m
	}
	if h := strings.TrimSpace(clean(req.Harness)); h != "" {
		env["harness"] = h
	}
	if req.Scope != "" {
		env["scope"] = strings.TrimSpace(req.Scope)
	}
	if req.Signer != "" {
		env["signer"] = strings.TrimSpace(req.Signer)
	}

	if prevHashHex == "" {
		prevHashHex = SessionGenesisHashV2(entity, req.SessionID)
	}
	chainHex, err := SessionTurnChainHashV2(prevHashHex, env)
	if err != nil {
		return SessionTurn{}, nil, SessionAppendReceipt{}, err
	}
	chainHash := "sha256:" + chainHex

	wire := map[string]any{
		"chain_hash":  chainHash,
		"content_obj": contentObj,
		"env":         env,
		"salt":        saltHex,
	}
	if req.Sig != "" {
		wire["sig"] = req.Sig
	}
	lineBytes, err := MarshalJCS(wire, false)
	if err != nil {
		return SessionTurn{}, nil, SessionAppendReceipt{}, err
	}
	if len(lineBytes) > MaxSessionLineBytes {
		return SessionTurn{}, nil, SessionAppendReceipt{}, fail(ErrBudget, "session turn exceeds 1 MiB")
	}

	parsedTurn, _, err := verifyOneSessionLineV2(lineBytes, entity, req.SessionID, turnSeq, prevHashHex, VerifySessionV2Options{})
	if err != nil {
		return SessionTurn{}, nil, SessionAppendReceipt{}, err
	}

	receipt.TurnSeq = parsedTurn.TurnSeq
	receipt.TurnID = parsedTurn.TurnID
	receipt.Ref = parsedTurn.Ref()
	receipt.ChainHash = parsedTurn.ChainHash
	receipt.SHA256 = parsedTurn.SHA256
	receipt.Redactions = collapseHits(receipt.Redactions)
	return parsedTurn, lineBytes, receipt, nil
}

func checkSessionReplayV2(old SessionTurn, req SessionAppendInput, entity string, policy redact.Policy) error {
	// Zero-oracle short-circuit: erased turn ALWAYS returns E_ERASED without inspecting content.
	if old.Erased {
		return fail(ErrErased, "session turn was cryptographically erased")
	}
	// Recompute salted commitment using on-disk salt_i.
	cand, _, _, err := buildSessionTurnV2(req, entity, old.TurnSeq, "", time.Now().UTC(), policy, old.SaltBytes)
	if err != nil {
		return detail(ErrIdempotencyConflict, "idempotency_key was used for a different session turn", "turn_id", old.TurnID)
	}
	if old.Role != cand.Role || old.Content != cand.Content {
		return detail(ErrIdempotencyConflict, "idempotency_key was used for a different session turn", "turn_id", old.TurnID)
	}
	if req.Channel != "harvest" && old.Title != cand.Title {
		return detail(ErrIdempotencyConflict, "idempotency_key was used for a different session turn title", "turn_id", old.TurnID)
	}
	return nil
}

// SessionAppend appends one salted, hash-chained session-turn@2 record to
// PrivateRoot(eid)/sessions/<YYYY-MM>/[<2hex>/]<sid>.jsonl under Hybrid Lock v2.
func (s *Service) SessionAppend(ctx context.Context, h *store.Home, expected string, req SessionAppendInput) (SessionAppendReceipt, error) {
	if req.Channel == "" {
		req.Channel = "cli"
	}
	if !oneOf(req.Channel, "cli", "mcp", "import", "harvest") {
		return SessionAppendReceipt{}, fail(ErrInvalidRequest, "invalid session channel")
	}
	if req.Channel == "mcp" && req.IdempotencyKey == "" {
		return SessionAppendReceipt{}, fail(ErrInvalidRequest, "idempotency_key is required for MCP session appends")
	}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return SessionAppendReceipt{}, err
	}
	if _, err := CheckWriteIdentity(h, expected); err != nil {
		return SessionAppendReceipt{}, err
	}
	now := s.now()
	if _, _, _, err := buildSessionTurnV2(req, expected, 1, "", now, policy, nil); err != nil {
		return SessionAppendReceipt{}, err
	}

	var receipt SessionAppendReceipt
	err = h.Update(ctx, func(tx *store.Tx) error {
		cfg, err := CheckWriteIdentity(h, expected)
		if err != nil {
			return err
		}
		pr, err := h.EnsurePrivateRoot()
		if err != nil {
			return err
		}
		month, relPath, existingRaw, found, err := findSessionFile(pr, req.SessionID)
		if err != nil {
			return err
		}
		var parsed ParsedSession
		if found {
			parsed, err = ParseSessionFile(existingRaw, cfg.EntityID, req.SessionID)
			if err != nil {
				return err
			}
			if HasCRLF(existingRaw) {
				existingRaw = NormalizeCRLF(existingRaw)
			}
			if req.IdempotencyKey != "" {
				wantHash := sessionIdemHash(cfg.EntityID, req.SessionID, req.IdempotencyKey)
				for _, old := range parsed.Turns {
					if old.IdempotencyHash != wantHash {
						continue
					}
					if err := checkSessionReplayV2(old, req, cfg.EntityID, policy); err != nil {
						return err
					}
					if sErr := tx.SyncExisting(relPath); sErr != nil {
						return &store.CommitUnknownError{
							EntityID: cfg.EntityID,
							OpKey:    req.IdempotencyKey,
							Path:     relPath,
							Cause:    sErr,
						}
					}
					receipt = SessionAppendReceipt{
						EntityID:  cfg.EntityID,
						SessionID: req.SessionID,
						TurnSeq:   old.TurnSeq,
						TurnID:    old.TurnID,
						Ref:       old.Ref(),
						ChainHash: old.ChainHash,
						SHA256:    old.SHA256,
						Replayed:  true,
					}
					return nil
				}
			}
		}

		nextSeq := len(parsed.Turns) + 1
		prevHex := parsed.HeadSHA
		if prevHex == "" {
			prevHex = SessionGenesisHashV2(cfg.EntityID, req.SessionID)
		}
		turn, line, builtReceipt, err := buildSessionTurnV2(req, cfg.EntityID, nextSeq, prevHex, now, policy, nil)
		if err != nil {
			return err
		}
		line = append(line, '\n')
		if len(existingRaw)+len(line) > MaxSessionFileBytes {
			return fail(ErrBudget, "session file exceeds 32 MiB")
		}
		if !found {
			if conflict, hasConflict := findSessionCaseConflict(pr, req.SessionID); hasConflict {
				return fail(ErrInvalidRequest, fmt.Sprintf("session_id %q collides case-insensitively with existing session %q", req.SessionID, conflict))
			}
			ts, _ := parseZonedTime(turn.Timestamp)
			month = ts.UTC().Format("2006-01")
			relPath = chooseNewSessionRelPath(pr, month, req.SessionID)
		}
		if err := tx.EnsureDir("sessions"); err != nil {
			return err
		}
		if err := tx.EnsureDir(path.Join("sessions", month)); err != nil {
			return err
		}
		if dir := path.Dir(relPath); dir != path.Join("sessions", month) {
			if err := tx.EnsureDir(dir); err != nil {
				return err
			}
		}
		opKey := req.IdempotencyKey
		if opKey == "" {
			opKey = turn.TurnID
		}
		if !found {
			if err := tx.PublishNew(relPath, line, opKey); err != nil {
				if isNoSpaceErr(err) && path.Dir(relPath) == path.Join("sessions", month) {
					sub := sessionSubShard(req.SessionID)
					if sErr := tx.EnsureShardDir(path.Join("sessions", month), sub); sErr == nil {
						relPath = path.Join("sessions", month, sub, req.SessionID+".jsonl")
						err = tx.PublishNew(relPath, line, opKey)
					}
				}
				if err != nil {
					return err
				}
			}
		} else {
			combined := make([]byte, 0, len(existingRaw)+len(line))
			combined = append(combined, existingRaw...)
			combined = append(combined, line...)
			if err := tx.Replace(relPath, combined, opKey); err != nil {
				return err
			}
		}
		receipt = builtReceipt
		parsed.SessionID = req.SessionID
		parsed.Turns = append(parsed.Turns, turn)
		parsed.Head = turn.ChainHash
		parsed.HeadSHA = turn.SHA256
		if !isDeferredIndexRefresh(ctx) {
			if rErr := s.RefreshIndexAfterWrite(ctx, h, tx, cfg, IndexChangeSet{
				Sessions: []DeltaSessionRef{buildDeltaSessionRef(h, cfg, relPath, month, parsed)},
			}); rErr != nil {
				receipt.Warnings = append(receipt.Warnings, "derived index refresh warning (truth committed): "+rErr.Error())
			}
		}
		return nil
	})
	return receipt, err
}

// SessionAppendBatch appends multiple session-turn@2 turns atomically under one lock.
func (s *Service) SessionAppendBatch(ctx context.Context, h *store.Home, expected string, batch []SessionAppendInput, tryLock bool) ([]SessionAppendReceipt, bool, error) {
	if len(batch) == 0 {
		return nil, true, nil
	}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return nil, false, err
	}
	if _, err := CheckWriteIdentity(h, expected); err != nil {
		return nil, false, err
	}
	now := s.now()
	prepared := make([]SessionAppendInput, len(batch))
	for i, req := range batch {
		if req.Channel == "" {
			req.Channel = "cli"
		}
		if !oneOf(req.Channel, "cli", "mcp", "import", "harvest") {
			return nil, false, fail(ErrInvalidRequest, "invalid session channel")
		}
		if (req.Channel == "mcp" || req.Channel == "harvest") && req.IdempotencyKey == "" {
			return nil, false, fail(ErrInvalidRequest, "idempotency_key is required for session batch appends")
		}
		if _, _, _, err := buildSessionTurnV2(req, expected, 1, "", now, policy, nil); err != nil {
			return nil, false, err
		}
		prepared[i] = req
	}
	receipts := make([]SessionAppendReceipt, len(prepared))
	fn := func(tx *store.Tx) error {
		cfg, err := CheckWriteIdentity(h, expected)
		if err != nil {
			return err
		}
		pr, err := h.EnsurePrivateRoot()
		if err != nil {
			return err
		}
		type sessionBuf struct {
			month   string
			relPath string
			raw     []byte
			found   bool
			dirty   bool
			parsed  ParsedSession
			byKey   map[string]SessionTurn
			lastKey string
		}
		cache := map[string]*sessionBuf{}
		var order []string
		loadSession := func(sessionID string) (*sessionBuf, error) {
			if sb, ok := cache[sessionID]; ok {
				return sb, nil
			}
			month, relPath, existingRaw, found, err := findSessionFile(pr, sessionID)
			if err != nil {
				return nil, err
			}
			sb := &sessionBuf{
				month:   month,
				relPath: relPath,
				raw:     existingRaw,
				found:   found,
				byKey:   map[string]SessionTurn{},
			}
			if found {
				sb.parsed, err = ParseSessionFile(existingRaw, cfg.EntityID, sessionID)
				if err != nil {
					return nil, err
				}
				if HasCRLF(existingRaw) {
					sb.raw = NormalizeCRLF(existingRaw)
				}
				for _, t := range sb.parsed.Turns {
					if t.IdempotencyHash != "" {
						sb.byKey[t.IdempotencyHash] = t
					}
				}
			} else {
				h0 := SessionGenesisHashV2(cfg.EntityID, sessionID)
				sb.parsed = ParsedSession{SessionID: sessionID, Head: "sha256:" + h0, HeadSHA: h0}
			}
			cache[sessionID] = sb
			order = append(order, sessionID)
			return sb, nil
		}

		for i, req := range prepared {
			if err := ctx.Err(); err != nil {
				return err
			}
			sb, err := loadSession(req.SessionID)
			if err != nil {
				return err
			}
			if req.IdempotencyKey != "" {
				wantHash := sessionIdemHash(cfg.EntityID, req.SessionID, req.IdempotencyKey)
				if old, exists := sb.byKey[wantHash]; exists {
					if err := checkSessionReplayV2(old, req, cfg.EntityID, policy); err != nil {
						return err
					}
					receipts[i] = SessionAppendReceipt{
						EntityID:  cfg.EntityID,
						SessionID: req.SessionID,
						TurnSeq:   old.TurnSeq,
						TurnID:    old.TurnID,
						Ref:       old.Ref(),
						ChainHash: old.ChainHash,
						SHA256:    old.SHA256,
						Replayed:  true,
					}
					continue
				}
			}
			nextSeq := len(sb.parsed.Turns) + 1
			prevHex := sb.parsed.HeadSHA
			turn, line, builtReceipt, err := buildSessionTurnV2(req, cfg.EntityID, nextSeq, prevHex, now, policy, nil)
			if err != nil {
				return err
			}
			line = append(line, '\n')
			if len(sb.raw)+len(line) > MaxSessionFileBytes {
				return fail(ErrBudget, "session file exceeds 32 MiB")
			}
			if !sb.found && sb.relPath == "" {
				if conflict, hasConflict := findSessionCaseConflict(pr, req.SessionID); hasConflict {
					return fail(ErrInvalidRequest, fmt.Sprintf("session_id %q collides case-insensitively with existing session %q", req.SessionID, conflict))
				}
				for prevSID := range cache {
					if prevSID != req.SessionID && strings.EqualFold(prevSID, req.SessionID) {
						return fail(ErrInvalidRequest, fmt.Sprintf("session_id %q collides case-insensitively with batch session %q", req.SessionID, prevSID))
					}
				}
				ts, _ := parseZonedTime(turn.Timestamp)
				sb.month = ts.UTC().Format("2006-01")
				sb.relPath = chooseNewSessionRelPath(pr, sb.month, req.SessionID)
			}
			sb.raw = append(sb.raw, line...)
			sb.parsed.Turns = append(sb.parsed.Turns, turn)
			sb.parsed.Head = turn.ChainHash
			sb.parsed.HeadSHA = turn.SHA256
			if turn.IdempotencyHash != "" {
				sb.byKey[turn.IdempotencyHash] = turn
			}
			sb.dirty = true
			if req.IdempotencyKey != "" {
				sb.lastKey = req.IdempotencyKey
			} else {
				sb.lastKey = turn.TurnID
			}
			receipts[i] = builtReceipt
		}

		var sessDeltas []DeltaSessionRef
		for _, sid := range order {
			sb := cache[sid]
			if !sb.dirty {
				continue
			}
			if err := tx.EnsureDir("sessions"); err != nil {
				return err
			}
			if err := tx.EnsureDir(path.Join("sessions", sb.month)); err != nil {
				return err
			}
			if dir := path.Dir(sb.relPath); dir != path.Join("sessions", sb.month) {
				if err := tx.EnsureDir(dir); err != nil {
					return err
				}
			}
			if !sb.found {
				if err := tx.PublishNew(sb.relPath, sb.raw, sb.lastKey); err != nil {
					if isNoSpaceErr(err) && path.Dir(sb.relPath) == path.Join("sessions", sb.month) {
						sub := sessionSubShard(sid)
						if sErr := tx.EnsureShardDir(path.Join("sessions", sb.month), sub); sErr == nil {
							sb.relPath = path.Join("sessions", sb.month, sub, sid+".jsonl")
							err = tx.PublishNew(sb.relPath, sb.raw, sb.lastKey)
						}
					}
					if err != nil {
						return err
					}
				}
			} else {
				if err := tx.Replace(sb.relPath, sb.raw, sb.lastKey); err != nil {
					return err
				}
			}
			sessDeltas = append(sessDeltas, buildDeltaSessionRef(h, cfg, sb.relPath, sb.month, sb.parsed))
		}
		if len(sessDeltas) > 0 {
			_ = s.RefreshIndexAfterWrite(ctx, h, tx, cfg, IndexChangeSet{Sessions: sessDeltas})
		}
		return nil
	}
	if tryLock {
		acquired, err := h.TryUpdate(ctx, fn)
		return receipts, acquired, err
	}
	if err := h.Update(ctx, fn); err != nil {
		return nil, false, err
	}
	return receipts, true, nil
}

func chooseNewSessionRelPath(root *os.Root, month, sessionID string) string {
	monthDir := path.Join("sessions", month)
	if files, err := readShard(root, monthDir); err == nil && len(files) >= sessionMonthShardThreshold {
		return path.Join(monthDir, sessionSubShard(sessionID), sessionID+".jsonl")
	}
	return path.Join(monthDir, sessionID+".jsonl")
}

func findSessionCaseConflict(root *os.Root, sessionID string) (string, bool) {
	files, err := scanSessionFilesMeta(root)
	if err != nil {
		return "", false
	}
	for _, sf := range files {
		if sf.SessionID != sessionID && strings.EqualFold(sf.SessionID, sessionID) {
			return sf.SessionID, true
		}
	}
	return "", false
}

func findSessionFile(root *os.Root, sessionID string) (month, relPath string, raw []byte, found bool, err error) {
	if root == nil {
		return "", "", nil, false, nil
	}
	before, err := root.Lstat("sessions")
	if errors.Is(err, os.ErrNotExist) {
		return "", "", nil, false, nil
	}
	if err != nil {
		return "", "", nil, false, err
	}
	if !before.IsDir() {
		return "", "", nil, false, fail(ErrSessionCorrupt, "sessions is not a directory")
	}
	dir, err := root.Open("sessions")
	if err != nil {
		return "", "", nil, false, err
	}
	months, err := dir.ReadDir(-1)
	dir.Close()
	if err != nil {
		return "", "", nil, false, err
	}
	slices.SortFunc(months, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	fileName := sessionID + ".jsonl"
	sub := sessionSubShard(sessionID)
	for _, m := range months {
		if store.ClassifyEntryName(m.Name()) != store.EntryNormal {
			continue
		}
		if !m.IsDir() || !sessionMonthPattern.MatchString(m.Name()) {
			continue
		}
		candidates := []string{
			path.Join("sessions", m.Name(), fileName),
			path.Join("sessions", m.Name(), sub, fileName),
		}
		for _, candidate := range candidates {
			data, rErr := store.ReadRegularBounded(root, candidate, MaxSessionFileBytes+1)
			if errors.Is(rErr, os.ErrNotExist) {
				continue
			}
			if rErr != nil {
				return "", "", nil, false, rErr
			}
			if found {
				return "", "", nil, false, detail(ErrSessionCorrupt, "duplicate session_id across month directories", "session_id", sessionID)
			}
			month, relPath, raw, found = m.Name(), candidate, data, true
		}
	}
	return month, relPath, raw, found, nil
}

// SessionFileRecord holds one discovered session file and its parse outcome.
type SessionFileRecord struct {
	SessionID string
	Month     string
	RelPath   string
	Raw       []byte
	Parsed    ParsedSession
	Err       error
}

// EnumerateSessionFiles scans sessions/<YYYY-MM>/[<2hex>/]<session_id>.jsonl.
func EnumerateSessionFiles(root *os.Root, cfg Config) ([]SessionFileRecord, error) {
	return EnumerateSessionFilesWithOptions(root, cfg, VerifySessionV2Options{})
}

// EnumerateSessionFilesWithOptions scans and validates all session files with
// optional tombstone/controller verification.
func EnumerateSessionFilesWithOptions(root *os.Root, cfg Config, opts VerifySessionV2Options) ([]SessionFileRecord, error) {
	if root == nil {
		return nil, nil
	}
	before, err := root.Lstat("sessions")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !before.IsDir() {
		return nil, fail(ErrSessionCorrupt, "sessions is not a directory")
	}
	dir, err := root.Open("sessions")
	if err != nil {
		return nil, err
	}
	months, err := dir.ReadDir(-1)
	dir.Close()
	if err != nil {
		return nil, err
	}
	slices.SortFunc(months, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	var out []SessionFileRecord
	seen := map[string]string{}
	for _, m := range months {
		name := m.Name()
		if store.ClassifyEntryName(name) != store.EntryNormal {
			continue
		}
		if !m.IsDir() || !sessionMonthPattern.MatchString(name) {
			return out, fail(ErrSessionCorrupt, fmt.Sprintf("invalid sessions subdirectory %q", name))
		}
		subFiles, err := readShard(root, path.Join("sessions", name))
		if err != nil {
			return out, err
		}
		slices.SortFunc(subFiles, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
		processFile := func(dirRel string, f os.DirEntry) error {
			fname := f.Name()
			if store.ClassifyEntryName(fname) != store.EntryNormal {
				return nil
			}
			sessionID, ok := strings.CutSuffix(fname, ".jsonl")
			if !ok || !IsSessionID(sessionID) {
				return fail(ErrSessionCorrupt, fmt.Sprintf("invalid session file %q", path.Join(dirRel, fname)))
			}
			rel := path.Join(dirRel, fname)
			if prev, dup := seen[sessionID]; dup {
				return detail(ErrSessionCorrupt, fmt.Sprintf("duplicate session_id %s in %s and %s", sessionID, prev, rel), "session_id", sessionID)
			}
			seen[sessionID] = rel
			raw, rErr := store.ReadRegularBounded(root, rel, MaxSessionFileBytes+1)
			rec := SessionFileRecord{SessionID: sessionID, Month: name, RelPath: rel, Raw: raw}
			if rErr != nil {
				rec.Err = rErr
			} else {
				parsed, pErr := ParseSessionFileWithOptions(raw, cfg.EntityID, sessionID, opts)
				parsed.Month, parsed.RelPath = name, rel
				rec.Parsed, rec.Err = parsed, pErr
			}
			out = append(out, rec)
			return nil
		}
		monthRel := path.Join("sessions", name)
		for _, f := range subFiles {
			fname := f.Name()
			if store.ClassifyEntryName(fname) != store.EntryNormal {
				continue
			}
			if f.IsDir() && shardName.MatchString(fname) {
				shardRel := path.Join(monthRel, fname)
				nested, err := readShard(root, shardRel)
				if err != nil {
					return out, err
				}
				slices.SortFunc(nested, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
				for _, nf := range nested {
					if err := processFile(shardRel, nf); err != nil {
						return out, err
					}
				}
				continue
			}
			if err := processFile(monthRel, f); err != nil {
				return out, err
			}
		}
	}
	return out, nil
}

// ReadSession loads and validates a single session by session_id.
func ReadSession(root *os.Root, cfg Config, sessionID string) (ParsedSession, error) {
	if !IsSessionID(sessionID) {
		return ParsedSession{}, fail(ErrInvalidRequest, "invalid session_id")
	}
	month, relPath, raw, found, err := findSessionFile(root, sessionID)
	if err != nil {
		return ParsedSession{}, err
	}
	if !found {
		return ParsedSession{}, os.ErrNotExist
	}
	parsed, err := ParseSessionFile(raw, cfg.EntityID, sessionID)
	parsed.Month, parsed.RelPath = month, relPath
	return parsed, err
}

type SessionSummary struct {
	SessionID     string   `json:"session_id"`
	Title         string   `json:"title,omitempty"`
	Topic         string   `json:"topic,omitempty"`
	Month         string   `json:"month,omitempty"`
	TurnCount     int      `json:"turn_count"`
	StartedAt     string   `json:"started_at,omitempty"`
	LastAt        string   `json:"last_at,omitempty"`
	LinkedEntries int      `json:"linked_entries"`
	Harness       string   `json:"harness,omitempty"`
	Machine       string   `json:"machine,omitempty"`
	Scope         string   `json:"scope,omitempty"`
	Models        []string `json:"models,omitempty"`
}

type SessionOverview struct {
	TotalSessions int              `json:"total_sessions"`
	TotalTurns    int              `json:"total_turns"`
	Recent        []SessionSummary `json:"recent"`
}

func summarizeSession(ps ParsedSession, linked map[string]int, policy redact.Policy) SessionSummary {
	s := SessionSummary{
		SessionID:     ps.SessionID,
		Month:         ps.Month,
		TurnCount:     len(ps.Turns),
		LinkedEntries: linked[ps.SessionID],
	}
	modelSet := map[string]bool{}
	for _, t := range ps.Turns {
		if s.StartedAt == "" {
			s.StartedAt = t.Timestamp
		}
		s.LastAt = t.Timestamp
		if !t.Erased && t.Title != "" {
			s.Title = policy.Redact(t.Title).Text
		}
		if t.Topic != "" {
			s.Topic = t.Topic
		}
		if t.Harness != "" && s.Harness == "" {
			s.Harness = t.Harness
		} else if t.Client != "" && s.Harness == "" {
			s.Harness = t.Client
		}
		if t.Scope != "" && s.Scope == "" {
			s.Scope = t.Scope
		}
		if t.Model != "" {
			modelSet[t.Model] = true
		}
	}
	if len(modelSet) > 0 {
		s.Models = sortedSetKeys(modelSet)
	}
	return s
}

func linkedEntryCountsBySession(entries []EntryV4) map[string]int {
	counts := map[string]int{}
	for _, e := range entries {
		if e.Erased {
			continue
		}
		seen := map[string]bool{}
		for _, ref := range e.EvidenceRefs {
			if sr, ok := ParseSessionRef(ref); ok && !seen[sr.SessionID] {
				seen[sr.SessionID] = true
				counts[sr.SessionID]++
			}
		}
	}
	return counts
}

func ListSessions(root *os.Root, cfg Config, entries []EntryV4, policy redact.Policy, recentLimit int) (SessionOverview, []SessionSummary) {
	overview := SessionOverview{Recent: []SessionSummary{}}
	records, err := EnumerateSessionFiles(root, cfg)
	if err != nil && len(records) == 0 {
		return overview, nil
	}
	linked := linkedEntryCountsBySession(entries)
	var list []SessionSummary
	for _, rec := range records {
		if len(rec.Parsed.Turns) == 0 {
			continue
		}
		overview.TotalSessions++
		overview.TotalTurns += len(rec.Parsed.Turns)
		list = append(list, summarizeSession(rec.Parsed, linked, policy))
	}
	slices.SortFunc(list, func(a, b SessionSummary) int {
		at, _ := time.Parse(time.RFC3339Nano, a.LastAt)
		bt, _ := time.Parse(time.RFC3339Nano, b.LastAt)
		if n := bt.Compare(at); n != 0 {
			return n
		}
		return strings.Compare(a.SessionID, b.SessionID)
	})
	if recentLimit <= 0 {
		recentLimit = 3
	}
	if len(list) > recentLimit {
		overview.Recent = slices.Clone(list[:recentLimit])
	} else {
		overview.Recent = slices.Clone(list)
	}
	return overview, list
}

type SessionShowOptions struct {
	SessionID string `json:"session_id,omitempty"`
	FromTurn  int    `json:"from_turn,omitempty"`
	ToTurn    int    `json:"to_turn,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

type SessionShowResult struct {
	EntityID   string           `json:"entity_id"`
	Session    *SessionSummary  `json:"session,omitempty"`
	Turns      []SessionTurn    `json:"turns,omitempty"`
	TotalTurns int              `json:"total_turns,omitempty"`
	Sessions   []SessionSummary `json:"sessions,omitempty"`
	TotalCount int              `json:"total_sessions,omitempty"`
	Damage     []DamagedTurn    `json:"damage,omitempty"`
}

func (s *Service) SessionShow(h *store.Home, cfg Config, opts SessionShowOptions) (SessionShowResult, error) {
	return s.SessionShowCached(h, cfg, opts, false)
}

func (s *Service) SessionShowCached(h *store.Home, cfg Config, opts SessionShowOptions, allowWriteCache bool) (SessionShowResult, error) {
	policy, err := s.PolicyFor(h)
	if err != nil {
		return SessionShowResult{}, err
	}
	entries, _ := LoadEntriesCataloged(h, cfg, allowWriteCache)
	if opts.SessionID == "" {
		limit := opts.Limit
		if limit <= 0 {
			limit = 20
		}
		if limit > 100 {
			limit = 100
		}
		overview, list := ListSessionsCached(h, cfg, entries, policy, limit, allowWriteCache)
		if len(list) > limit {
			list = list[:limit]
		}
		return SessionShowResult{
			EntityID:   cfg.EntityID,
			Sessions:   list,
			TotalCount: overview.TotalSessions,
			TotalTurns: overview.TotalTurns,
		}, nil
	}
	if !IsSessionID(opts.SessionID) {
		return SessionShowResult{}, fail(ErrInvalidRequest, "invalid session_id")
	}
	month, relPath, raw, found, err := findSessionFile(h.SessionsRoot(), opts.SessionID)
	if err != nil {
		return SessionShowResult{}, err
	}
	if !found {
		return SessionShowResult{}, fail(ErrEntityNotFound, "session not found")
	}
	ps, damage, err := ParseSessionFileTolerant(raw, cfg.EntityID, opts.SessionID, VerifySessionV2Options{})
	if err != nil {
		return SessionShowResult{}, err
	}
	ps.Month, ps.RelPath = month, relPath
	var findings []DamagedRecord
	for _, d := range damage {
		findings = append(findings, DamagedRecord{Plane: "sessions", RelPath: relPath, ID: fmt.Sprintf("turn:%d", d.TurnSeq), Code: d.Code, Reason: fmt.Sprintf("turn %d: %s", d.TurnSeq, d.Reason)})
	}
	noteDamage(h, "sessions", findings)
	linked := linkedEntryCountsBySession(entries)
	sum := summarizeSession(ps, linked, policy)
	start := opts.FromTurn
	if start < 1 {
		start = 1
	}
	end := opts.ToTurn
	if end <= 0 || end > len(ps.Turns) {
		end = len(ps.Turns)
	}
	if start > end && len(ps.Turns) > 0 {
		return SessionShowResult{}, fail(ErrInvalidRequest, "from_turn exceeds available turns")
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	var out []SessionTurn
	for _, t := range ps.Turns {
		if t.TurnSeq < start || t.TurnSeq > end {
			continue
		}
		out = append(out, redactTurnForRead(t, policy))
		if len(out) >= limit {
			break
		}
	}
	return SessionShowResult{
		EntityID:   cfg.EntityID,
		Session:    &sum,
		Turns:      out,
		TotalTurns: len(ps.Turns),
		Damage:     damage,
	}, nil
}

func redactTurnForRead(t SessionTurn, policy redact.Policy) SessionTurn {
	if t.Erased {
		t.Content = "[ERASED]"
		return t
	}
	t.Actor = policy.Redact(t.Actor).Text
	t.Agent = policy.Redact(t.Agent).Text
	t.Model = policy.Redact(t.Model).Text
	t.Harness = policy.Redact(t.Harness).Text
	t.Title = policy.Redact(t.Title).Text
	t.Summary = policy.Redact(t.Summary).Text
	t.Content = policy.Redact(t.Content).Text
	return t
}

type SessionBulkGroup struct {
	SessionID string
	Turns     []SessionAppendInput
}

type SessionBulkReport struct {
	FilesImported int
	TurnsImported int
	Duplicates    int
	Redactions    int
}

func (s *Service) SessionImportBulk(ctx context.Context, h *store.Home, expected string, groups []SessionBulkGroup) (SessionBulkReport, error) {
	var rep SessionBulkReport
	if len(groups) == 0 {
		return rep, nil
	}
	policy, err := s.PolicyFor(h)
	if err != nil {
		return rep, err
	}
	if _, err := CheckWriteIdentity(h, expected); err != nil {
		return rep, err
	}
	now := s.now()

	err = h.Update(ctx, func(tx *store.Tx) error {
		cfg, err := CheckWriteIdentity(h, expected)
		if err != nil {
			return err
		}
		pr, err := h.EnsurePrivateRoot()
		if err != nil {
			return err
		}
		existingMeta := map[string]diskSessionFile{}
		if diskFiles, err := scanSessionFilesMeta(pr); err == nil {
			for _, df := range diskFiles {
				existingMeta[df.SessionID] = df
			}
		}

		type groupOutcome struct {
			month      string
			relPath    string
			data       []byte
			isNew      bool
			dirty      bool
			lastKey    string
			turnsAdded int
			dups       int
			redactions int
			err        error
		}
		outcomes := make([]groupOutcome, len(groups))

		processGroup := func(idx int) {
			g := groups[idx]
			if len(g.Turns) == 0 {
				return
			}
			var out groupOutcome
			df, exists := existingMeta[g.SessionID]
			var parsed ParsedSession
			var raw []byte
			byKey := map[string]SessionTurn{}
			if exists {
				data, rErr := store.ReadRegularBounded(pr, df.RelPath, MaxSessionFileBytes+1)
				if rErr != nil {
					out.err = rErr
					outcomes[idx] = out
					return
				}
				ps, pErr := ParseSessionFile(data, cfg.EntityID, g.SessionID)
				if pErr != nil {
					out.err = pErr
					outcomes[idx] = out
					return
				}
				raw = data
				parsed = ps
				out.month = df.Month
				out.relPath = df.RelPath
				for _, t := range ps.Turns {
					if t.IdempotencyHash != "" {
						byKey[t.IdempotencyHash] = t
					}
				}
			} else {
				out.isNew = true
				h0 := SessionGenesisHashV2(cfg.EntityID, g.SessionID)
				parsed = ParsedSession{SessionID: g.SessionID, Head: "sha256:" + h0, HeadSHA: h0}
			}

			var buf bytes.Buffer
			if len(raw) > 0 {
				buf.Write(raw)
			}
			nextSeq := len(parsed.Turns) + 1
			prevHex := parsed.HeadSHA

			for _, req := range g.Turns {
				if req.Channel == "" {
					req.Channel = "import"
				}
				if req.SessionID == "" {
					req.SessionID = g.SessionID
				}
				if req.IdempotencyKey != "" {
					wantHash := sessionIdemHash(cfg.EntityID, g.SessionID, req.IdempotencyKey)
					if _, dup := byKey[wantHash]; dup {
						out.dups++
						continue
					}
				}
				turn, line, rc, pErr := buildSessionTurnV2(req, cfg.EntityID, nextSeq, prevHex, now, policy, nil)
				if pErr != nil {
					out.err = pErr
					outcomes[idx] = out
					return
				}
				if buf.Len()+len(line)+1 > MaxSessionFileBytes {
					out.err = fail(ErrBudget, "session file exceeds 32 MiB")
					outcomes[idx] = out
					return
				}
				if out.relPath == "" {
					ts, _ := parseZonedTime(turn.Timestamp)
					out.month = ts.UTC().Format("2006-01")
					out.relPath = path.Join("sessions", out.month, g.SessionID+".jsonl")
				}
				buf.Write(line)
				buf.WriteByte('\n')
				nextSeq++
				prevHex = turn.SHA256
				if turn.IdempotencyHash != "" {
					byKey[turn.IdempotencyHash] = turn
					out.lastKey = req.IdempotencyKey
				} else {
					out.lastKey = turn.TurnID
				}
				out.turnsAdded++
				out.redactions += rc.RedactionCount
				out.dirty = true
			}
			if out.dirty {
				out.data = buf.Bytes()
			}
			outcomes[idx] = out
		}

		workers := min(max(runtime.GOMAXPROCS(0), 2), 8)
		if len(groups) < 8 {
			for i := range groups {
				if err := ctx.Err(); err != nil {
					return err
				}
				processGroup(i)
			}
		} else {
			ch := make(chan int, len(groups))
			for i := range groups {
				ch <- i
			}
			close(ch)
			var wg sync.WaitGroup
			wg.Add(workers)
			for w := 0; w < workers; w++ {
				go func() {
					defer wg.Done()
					for idx := range ch {
						if ctx.Err() != nil {
							return
						}
						processGroup(idx)
					}
				}()
			}
			wg.Wait()
			if err := ctx.Err(); err != nil {
				return err
			}
		}

		monthsEnsured := map[string]bool{}
		sessionsDirEnsured := false
		var bulk []store.BulkFile
		for _, out := range outcomes {
			if out.err != nil {
				return out.err
			}
			rep.Duplicates += out.dups
			rep.Redactions += out.redactions
			rep.TurnsImported += out.turnsAdded
			if !out.dirty {
				continue
			}
			rep.FilesImported++
			if !sessionsDirEnsured {
				if err := tx.EnsureDir("sessions"); err != nil {
					return err
				}
				sessionsDirEnsured = true
			}
			if !monthsEnsured[out.month] {
				if err := tx.EnsureDir(path.Join("sessions", out.month)); err != nil {
					return err
				}
				monthsEnsured[out.month] = true
			}
			bulk = append(bulk, store.BulkFile{
				Rel:     out.relPath,
				Data:    out.data,
				NewOnly: out.isNew,
				OpKey:   out.lastKey,
			})
		}
		if len(bulk) > 0 {
			if err := tx.PublishBulk(bulk); err != nil {
				return err
			}
			_, _ = s.compactIndexWithTx(h, tx, cfg, false)
		}
		return nil
	})
	return rep, err
}

// LoadAllSessions reads and verifies all session-turn@2 logs in h's PrivateRoot/sessions/
// strictly read-only (zero ledger writes).
func LoadAllSessions(h *store.Home, cfg ConfigV3) ([]ParsedSession, error) {
	sessRoot := h.SessionsRoot()
	if sessRoot == nil {
		return nil, nil
	}
	files, err := scanSessionFilesMeta(sessRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var tombstones []ErasureV1
	if pr := h.PrivateRoot(); pr != nil {
		if ts, tErr := LoadErasures(nil, pr, nil, nil); tErr == nil {
			tombstones = ts
		}
	}
	opts := VerifySessionV2Options{Tombstones: tombstones}
	out := make([]ParsedSession, 0, len(files))
	for _, sf := range files {
		raw, err := store.ReadRegularBounded(sessRoot, sf.RelPath, MaxSessionFileBytes+1)
		if err != nil {
			return nil, err
		}
		ps, err := ParseSessionFileWithOptions(raw, cfg.EntityID, sf.SessionID, opts)
		if err != nil {
			return nil, err
		}
		ps.Month = sf.Month
		ps.RelPath = sf.RelPath
		out = append(out, ps)
	}
	return out, nil
}
