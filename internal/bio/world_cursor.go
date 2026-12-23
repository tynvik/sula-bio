package bio

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	WorldCursorV2Prefix   = "wmc2:"
	MaxWorldCursorV2Bytes = 512
)

// WorldCursorV2 is the multi-view pagination cursor (wmc2: + base64url(JSON), <= 512 bytes).
// It binds the query digest (selector, canonical views, as_of, fold_rev) and preserves the
// original as_of label (D) so pagination spanning midnight never drifts (R7).
// Cursors carry no authorization; every continuation page re-executes BindVerified.
type WorldCursorV2 struct {
	Q string `json:"q"` // SHA-256(selector|canonical views|as_of|fold_rev) first 16 hex
	D string `json:"d"` // as_of label; preserved on continuation pages (R7)
	T bool   `json:"t"` // isHere (sort key segment 1)
	N string `json:"n"` // handle (sort key segment 2)
	E string `json:"e"` // entity_id (sort key segment 3)
	H string `json:"h"` // current entity ledger_head first 16 hex
	V string `json:"v"` // view name (optional when paging by entity)
	P string `json:"p"` // partition (optional)
	O int    `json:"o"` // offset >= 0
}

// MultiViewQueryDigest computes the canonical 16-hex query fingerprint binding
// selector, normalized views (order-preserved by view name), as_of label, and fold_rev.
func MultiViewQueryDigest(selector string, views []WorldViewSpec, asOfLabel string, foldRev int) string {
	norm := make([]WorldViewSpec, len(views))
	for i, v := range views {
		norm[i] = v.normalized()
	}
	slices.SortFunc(norm, func(a, b WorldViewSpec) int {
		return strings.Compare(a.Name, b.Name)
	})
	rawViews, _ := json.Marshal(norm)
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "wmc2\x00%s\x00%s\x00%s\x00%d", selector, string(rawViews), asOfLabel, foldRev)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// ShortHead16 returns the first 16 lowercase hex chars of a ledger head (or full string if shorter).
func ShortHead16(head string) string {
	h := strings.TrimSpace(head)
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

// CanonicalCursorHandle returns handle unchanged when <= 128 bytes, or a
// deterministic 25-byte "pathhash:<16hex>" token when longer (e.g. long path:
// selectors) so wmc2: cursors never fail validation or exceed 512 bytes.
func CanonicalCursorHandle(handle string) string {
	if len(handle) <= 128 {
		return handle
	}
	sum := sha256.Sum256([]byte(handle))
	return "pathhash:" + hex.EncodeToString(sum[:8])
}

func isLowerHexLen(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// EncodeWorldCursorV2 validates and encodes a WorldCursorV2 into a <= 512-byte wmc2: token.
func EncodeWorldCursorV2(c WorldCursorV2) (string, error) {
	if err := validateWorldCursorV2Fields(c); err != nil {
		return "", err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return "", fail(ErrInternal, "encode wmc2 cursor: "+err.Error())
	}
	tok := WorldCursorV2Prefix + base64.RawURLEncoding.EncodeToString(raw)
	if len(tok) > MaxWorldCursorV2Bytes {
		return "", fail(ErrBudget, fmt.Sprintf("wmc2 cursor exceeds %d bytes (%d)", MaxWorldCursorV2Bytes, len(tok)))
	}
	return tok, nil
}

// DecodeWorldCursorV2 strictly validates and decodes a wmc2: cursor token.
func DecodeWorldCursorV2(tok string) (WorldCursorV2, error) {
	s := strings.TrimSpace(tok)
	if len(s) == 0 || len(s) > MaxWorldCursorV2Bytes {
		return WorldCursorV2{}, fail(ErrCursorMismatch, "invalid multi-view cursor length")
	}
	b64, ok := strings.CutPrefix(s, WorldCursorV2Prefix)
	if !ok || b64 == "" {
		return WorldCursorV2{}, fail(ErrCursorMismatch, "invalid multi-view cursor prefix (expected wmc2:)")
	}
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil || len(raw) == 0 || len(raw) > MaxWorldCursorV2Bytes {
		return WorldCursorV2{}, fail(ErrCursorMismatch, "corrupt multi-view cursor encoding")
	}
	var c WorldCursorV2
	if err := json.Unmarshal(raw, &c); err != nil {
		return WorldCursorV2{}, fail(ErrCursorMismatch, "corrupt multi-view cursor JSON")
	}
	if err := validateWorldCursorV2Fields(c); err != nil {
		return WorldCursorV2{}, err
	}
	return c, nil
}

func validateWorldCursorV2Fields(c WorldCursorV2) error {
	if !isLowerHexLen(c.Q, 16, 16) {
		return fail(ErrCursorMismatch, "invalid wmc2 cursor query digest")
	}
	if c.D == "" || len(c.D) > 40 {
		return fail(ErrCursorMismatch, "invalid wmc2 cursor as_of label")
	}
	if _, err := ParseWorldAsOf(c.D, time.Now(), time.UTC); err != nil {
		return fail(ErrCursorMismatch, "invalid wmc2 cursor as_of timestamp")
	}
	if c.E == "" || len(c.E) > 96 || !singleLine(c.E, 96) {
		return fail(ErrCursorMismatch, "invalid wmc2 cursor entity_id")
	}
	if len(c.N) > 128 || (c.N != "" && !singleLine(c.N, 128)) {
		return fail(ErrCursorMismatch, "invalid wmc2 cursor handle")
	}
	if c.H != "" && !isLowerHexLen(c.H, 12, 16) {
		return fail(ErrCursorMismatch, "invalid wmc2 cursor ledger_head")
	}
	if c.V != "" && !worldViewNameRe.MatchString(c.V) {
		return fail(ErrCursorMismatch, "invalid wmc2 cursor view name")
	}
	if c.P != "" && !ValidWorldPartition(WorldPartition(c.P)) {
		return fail(ErrCursorMismatch, "invalid wmc2 cursor partition")
	}
	if c.O < 0 || c.O > 1_000_000 {
		return fail(ErrCursorMismatch, "invalid wmc2 cursor offset")
	}
	return nil
}
