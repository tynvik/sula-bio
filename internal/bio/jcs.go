package bio

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// MinSafeInt is -(2^53 - 1), the lowest IEEE-754 exact safe integer allowed in Restricted JCS.
	MinSafeInt int64 = -9007199254740991
	// MaxSafeInt is (2^53 - 1), the highest IEEE-754 exact safe integer allowed in Restricted JCS.
	MaxSafeInt int64 = 9007199254740991

	maxJCSDepth = 64
)

// ParseStrictJCS parses JSON enforcing Sula Bio Standard 1.0 Restricted JCS rules:
//   - Valid UTF-8 with no BOM and no unpaired surrogates
//   - No duplicate keys at any depth (E_CANON_DUPLICATE_KEY)
//   - No floats, exponents, -0, or integers outside [-(2^53-1), 2^53-1] (E_CANON_FLOAT_FORBIDDEN)
//   - When envelope is true, all object keys MUST be printable ASCII 0x20..0x7E
//   - Preserves all unknown keys verbatim in returned map[string]any values.
func ParseStrictJCS(raw []byte, envelope bool) (any, error) {
	if len(raw) >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
		return nil, fail(ErrCanonNonCanonical, "UTF-8 BOM is forbidden in Restricted JCS")
	}
	if !utf8.Valid(raw) {
		return nil, fail(ErrCanonNonCanonical, "invalid UTF-8 in Restricted JCS input")
	}
	p := &jcsParser{data: raw, envelope: envelope}
	p.skipWS()
	val, err := p.parseValue(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return nil, fail(ErrCanonNonCanonical, "unexpected trailing bytes after JSON value")
	}
	return val, nil
}

// VerifyCanonicalJCS strictly parses raw and verifies that raw is byte-identical
// to its Restricted JCS canonical serialization.
func VerifyCanonicalJCS(raw []byte, envelope bool) (any, error) {
	val, err := ParseStrictJCS(raw, envelope)
	if err != nil {
		return nil, err
	}
	canon, err := MarshalJCS(val, envelope)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(raw, canon) {
		return nil, fail(ErrCanonNonCanonical, "input bytes do not match Restricted JCS canonical encoding")
	}
	return val, nil
}

// MarshalJCS encodes v into Restricted JCS canonical JSON bytes (SPEC-1.0 §2.4):
//   - Zero insignificant whitespace
//   - Floats and out-of-range integers rejected (E_CANON_FLOAT_FORBIDDEN)
//   - Envelope mode rejects non-printable-ASCII object keys
//   - Object keys sorted by UTF-16 code unit order (RFC 8785 §3.2.3)
//   - Minimal RFC 8785 §3.2.2.2 string escaping (no HTML escaping, raw UTF-8 non-ASCII).
func MarshalJCS(v any, envelope bool) ([]byte, error) {
	var buf bytes.Buffer
	if err := encodeJCS(&buf, v, envelope, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

// compareUTF16 compares a and b by UTF-16 code unit order per RFC 8785 §3.2.3.
// For printable ASCII strings this is identical to UTF-8 byte order.
func compareUTF16(a, b string) int {
	if a == b {
		return 0
	}
	ia, ib := 0, 0
	var qa, qb rune
	nextUnit := func(s string, idx *int, pending *rune) (uint16, bool) {
		if *pending != 0 {
			u := uint16(*pending)
			*pending = 0
			return u, true
		}
		if *idx >= len(s) {
			return 0, false
		}
		r, sz := utf8.DecodeRuneInString(s[*idx:])
		*idx += sz
		if r <= 0xFFFF {
			return uint16(r), true
		}
		r1, r2 := utf16.EncodeRune(r)
		*pending = r2
		return uint16(r1), true
	}
	for {
		ua, oka := nextUnit(a, &ia, &qa)
		ub, okb := nextUnit(b, &ib, &qb)
		if !oka || !okb {
			if !oka && !okb {
				return 0
			}
			if !oka {
				return -1
			}
			return 1
		}
		if ua < ub {
			return -1
		}
		if ua > ub {
			return 1
		}
	}
}

func encodeJCS(buf *bytes.Buffer, v any, envelope bool, depth int) error {
	if depth > maxJCSDepth {
		return fail(ErrCanonNonCanonical, "Restricted JCS maximum nesting depth exceeded")
	}
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case int:
		return encodeSafeInt64(buf, int64(x))
	case int8:
		return encodeSafeInt64(buf, int64(x))
	case int16:
		return encodeSafeInt64(buf, int64(x))
	case int32:
		return encodeSafeInt64(buf, int64(x))
	case int64:
		return encodeSafeInt64(buf, x)
	case uint:
		if uint64(x) > uint64(MaxSafeInt) {
			return fail(ErrCanonFloatForbidden, "integer exceeds safe IEEE-754 integer range")
		}
		return encodeSafeInt64(buf, int64(x))
	case uint8:
		return encodeSafeInt64(buf, int64(x))
	case uint16:
		return encodeSafeInt64(buf, int64(x))
	case uint32:
		return encodeSafeInt64(buf, int64(x))
	case uint64:
		if x > uint64(MaxSafeInt) {
			return fail(ErrCanonFloatForbidden, "integer exceeds safe IEEE-754 integer range")
		}
		return encodeSafeInt64(buf, int64(x))
	case float32, float64:
		return fail(ErrCanonFloatForbidden, "floating-point values are forbidden in Restricted JCS")
	case json.Number:
		n, err := parseStrictSafeInt(string(x))
		if err != nil {
			return err
		}
		return encodeSafeInt64(buf, n)
	case string:
		return encodeJCSString(buf, x)
	case []string:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeJCSString(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case []any:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeJCS(buf, item, envelope, depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]string:
		keys := make([]string, 0, len(x))
		for k := range x {
			if envelope && !isPrintableASCII(k) {
				return fail(ErrCanonNonCanonical, fmt.Sprintf("non-ASCII object key %q forbidden in canonical envelope", k))
			}
			keys = append(keys, k)
		}
		slices.SortFunc(keys, compareUTF16)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeJCSString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := encodeJCSString(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			if envelope && !isPrintableASCII(k) {
				return fail(ErrCanonNonCanonical, fmt.Sprintf("non-ASCII object key %q forbidden in canonical envelope", k))
			}
			keys = append(keys, k)
		}
		slices.SortFunc(keys, compareUTF16)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeJCSString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := encodeJCS(buf, x[k], envelope, depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return fail(ErrInvalidRequest, fmt.Sprintf("unsupported Restricted JCS value type %T", v))
	}
}

func encodeSafeInt64(buf *bytes.Buffer, n int64) error {
	if n < MinSafeInt || n > MaxSafeInt {
		return fail(ErrCanonFloatForbidden, fmt.Sprintf("integer %d outside exact IEEE-754 safe integer range", n))
	}
	buf.WriteString(strconv.FormatInt(n, 10))
	return nil
}

func encodeJCSString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return fail(ErrCanonNonCanonical, "invalid UTF-8 in string")
	}
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\f':
			buf.WriteString(`\f`)
		case '\r':
			buf.WriteString(`\r`)
		default:
			if r >= 0 && r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

func parseStrictSafeInt(raw string) (int64, error) {
	if raw == "" {
		return 0, fail(ErrCanonNonCanonical, "empty number literal")
	}
	if raw == "-0" {
		return 0, fail(ErrCanonFloatForbidden, "-0 is forbidden in Restricted JCS")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] == '.' || raw[i] == 'e' || raw[i] == 'E' {
			return 0, fail(ErrCanonFloatForbidden, fmt.Sprintf("floating-point number %q forbidden in Restricted JCS", raw))
		}
	}
	digits := raw
	if digits[0] == '-' {
		digits = digits[1:]
		if digits == "" {
			return 0, fail(ErrCanonNonCanonical, "invalid negative number")
		}
	}
	if len(digits) > 1 && digits[0] == '0' {
		return 0, fail(ErrCanonNonCanonical, fmt.Sprintf("leading zero in number %q", raw))
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, fail(ErrCanonNonCanonical, fmt.Sprintf("invalid number literal %q", raw))
		}
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < MinSafeInt || n > MaxSafeInt {
		return 0, fail(ErrCanonFloatForbidden, fmt.Sprintf("integer %q outside safe IEEE-754 integer range", raw))
	}
	return n, nil
}

type jcsParser struct {
	data     []byte
	pos      int
	envelope bool
}

func (p *jcsParser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *jcsParser) parseValue(depth int) (any, error) {
	if depth > maxJCSDepth {
		return nil, fail(ErrCanonNonCanonical, "JSON nesting depth exceeded")
	}
	if p.pos >= len(p.data) {
		return nil, fail(ErrCanonNonCanonical, "unexpected end of JSON input")
	}
	switch p.data[p.pos] {
	case '{':
		return p.parseObject(depth + 1)
	case '[':
		return p.parseArray(depth + 1)
	case '"':
		return p.parseString()
	case 't':
		if bytes.HasPrefix(p.data[p.pos:], []byte("true")) {
			p.pos += 4
			return true, nil
		}
		return nil, fail(ErrCanonNonCanonical, "invalid literal")
	case 'f':
		if bytes.HasPrefix(p.data[p.pos:], []byte("false")) {
			p.pos += 5
			return false, nil
		}
		return nil, fail(ErrCanonNonCanonical, "invalid literal")
	case 'n':
		if bytes.HasPrefix(p.data[p.pos:], []byte("null")) {
			p.pos += 4
			return nil, nil
		}
		return nil, fail(ErrCanonNonCanonical, "invalid literal")
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return p.parseNumber()
	default:
		return nil, fail(ErrCanonNonCanonical, fmt.Sprintf("unexpected character %q", p.data[p.pos]))
	}
}

func (p *jcsParser) parseObject(depth int) (map[string]any, error) {
	p.pos++ // skip '{'
	p.skipWS()
	out := make(map[string]any)
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return out, nil
	}
	for {
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, fail(ErrCanonNonCanonical, "expected string object key")
		}
		key, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if p.envelope && !isPrintableASCII(key) {
			return nil, fail(ErrCanonNonCanonical, fmt.Sprintf("non-ASCII object key %q forbidden in canonical envelope", key))
		}
		if _, dup := out[key]; dup {
			return nil, fail(ErrCanonDuplicateKey, fmt.Sprintf("duplicate object key %q", key))
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, fail(ErrCanonNonCanonical, "expected ':' after object key")
		}
		p.pos++
		p.skipWS()
		val, err := p.parseValue(depth)
		if err != nil {
			return nil, err
		}
		out[key] = val
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, fail(ErrCanonNonCanonical, "unterminated JSON object")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return out, nil
		default:
			return nil, fail(ErrCanonNonCanonical, "expected ',' or '}' in object")
		}
	}
}

func (p *jcsParser) parseArray(depth int) ([]any, error) {
	p.pos++ // skip '['
	p.skipWS()
	out := []any{}
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return out, nil
	}
	for {
		p.skipWS()
		val, err := p.parseValue(depth)
		if err != nil {
			return nil, err
		}
		out = append(out, val)
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, fail(ErrCanonNonCanonical, "unterminated JSON array")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return out, nil
		default:
			return nil, fail(ErrCanonNonCanonical, "expected ',' or ']' in array")
		}
	}
}

func (p *jcsParser) parseString() (string, error) {
	p.pos++ // skip opening '"'
	var buf bytes.Buffer
	for p.pos < len(p.data) {
		b := p.data[p.pos]
		if b == '"' {
			p.pos++
			return buf.String(), nil
		}
		if b < 0x20 {
			return "", fail(ErrCanonNonCanonical, "unescaped control character in JSON string")
		}
		if b != '\\' {
			r, sz := utf8.DecodeRune(p.data[p.pos:])
			if r == utf8.RuneError && sz == 1 {
				return "", fail(ErrCanonNonCanonical, "invalid UTF-8 in JSON string")
			}
			buf.Write(p.data[p.pos : p.pos+sz])
			p.pos += sz
			continue
		}
		p.pos++ // skip '\'
		if p.pos >= len(p.data) {
			return "", fail(ErrCanonNonCanonical, "unterminated escape sequence")
		}
		esc := p.data[p.pos]
		p.pos++
		switch esc {
		case '"', '\\', '/':
			buf.WriteByte(esc)
		case 'b':
			buf.WriteByte('\b')
		case 'f':
			buf.WriteByte('\f')
		case 'n':
			buf.WriteByte('\n')
		case 'r':
			buf.WriteByte('\r')
		case 't':
			buf.WriteByte('\t')
		case 'u':
			u1, err := p.parseHex4()
			if err != nil {
				return "", err
			}
			if utf16.IsSurrogate(u1) {
				if u1 >= 0xDC00 {
					return "", fail(ErrCanonNonCanonical, "unpaired low UTF-16 surrogate")
				}
				if p.pos+2 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
					return "", fail(ErrCanonNonCanonical, "unpaired high UTF-16 surrogate")
				}
				p.pos += 2
				u2, err := p.parseHex4()
				if err != nil {
					return "", err
				}
				if u2 < 0xDC00 || u2 > 0xDFFF {
					return "", fail(ErrCanonNonCanonical, "invalid UTF-16 surrogate pair")
				}
				buf.WriteRune(utf16.DecodeRune(u1, u2))
			} else {
				buf.WriteRune(u1)
			}
		default:
			return "", fail(ErrCanonNonCanonical, fmt.Sprintf("invalid escape sequence \\%c", esc))
		}
	}
	return "", fail(ErrCanonNonCanonical, "unterminated JSON string")
}

func (p *jcsParser) parseHex4() (rune, error) {
	if p.pos+4 > len(p.data) {
		return 0, fail(ErrCanonNonCanonical, "truncated \\uXXXX escape")
	}
	v, err := strconv.ParseUint(string(p.data[p.pos:p.pos+4]), 16, 32)
	if err != nil {
		return 0, fail(ErrCanonNonCanonical, "invalid hex digits in \\uXXXX escape")
	}
	p.pos += 4
	return rune(v), nil
}

func (p *jcsParser) parseNumber() (int64, error) {
	start := p.pos
	if p.pos < len(p.data) && p.data[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
		return 0, fail(ErrCanonNonCanonical, "invalid JSON number")
	}
	if p.data[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			return 0, fail(ErrCanonNonCanonical, "leading zero in JSON number")
		}
	} else {
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	// Consume fractional / exponent parts so we accurately report E_CANON_FLOAT_FORBIDDEN.
	isFloat := false
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		isFloat = true
		p.pos++
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return 0, fail(ErrCanonNonCanonical, "malformed fractional number")
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		isFloat = true
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return 0, fail(ErrCanonNonCanonical, "malformed exponent in number")
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	raw := string(p.data[start:p.pos])
	if isFloat || raw == "-0" {
		return 0, fail(ErrCanonFloatForbidden, fmt.Sprintf("floating-point number %q is forbidden in Restricted JCS", raw))
	}
	return parseStrictSafeInt(raw)
}
