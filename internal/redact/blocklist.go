package redact

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxBlocklistBytes = 1 << 20

var blockHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
var blockSalt = regexp.MustCompile(`^v1 salt:([0-9a-f]{32})$`)
var ErrUnsafeBlocklist = errors.New("E_REDACT_BLOCKLIST_UNSAFE: expected a private 0600 blocklist outside the ledger and Git")

type Policy struct {
	id, salt string
	hashes   map[string]struct{}
}

func (p Policy) ID() string {
	if p.id == "" {
		return "r3"
	}
	return p.id
}

func (p Policy) Historical(id string) (Policy, bool) {
	if id == "r2" || id == "r3" {
		return Policy{id: id}, true
	}
	if p.ID() == id {
		return p, true
	}
	return Policy{}, false
}

func (p Policy) Redact(input string) Result {
	if p.id == "r2" {
		return RedactR2(input)
	}
	result := Redact(input)
	if len(p.hashes) == 0 {
		return result
	}
	text := result.Text
	var output strings.Builder
	cursor := 0
	count := 0

	emitRedacted := func(start, end int) {
		output.WriteString(text[cursor:start])
		output.WriteString("[REDACTED:blocklist]")
		cursor = end
		count++
	}

	// Scan non-whitespace spans so tokens containing punctuation (e.g. "p@ss-w0rd!")
	// match verbatim, while also checking boundary-trimmed values (e.g. key="secret",)
	// and classic punctuation-delimited sub-tokens.
	scanSpan := func(spanStart, spanEnd int) {
		if spanEnd <= spanStart {
			return
		}
		span := text[spanStart:spanEnd]
		if len(span) >= 6 && len(span) <= 4*128 && validBlockToken(span) {
			if _, ok := p.hashes[p.tokenHash(span)]; ok {
				emitRedacted(spanStart, spanEnd)
				return
			}
		}
		// Check trimmed wrapper punctuation (quotes, brackets, trailing commas/periods).
		trimL := spanStart
		for trimL < spanEnd {
			r, sz := utf8.DecodeRuneInString(text[trimL:spanEnd])
			if !isWrapperPunct(r) {
				break
			}
			trimL += sz
		}
		trimR := spanEnd
		for trimR > trimL {
			r, sz := utf8.DecodeLastRuneInString(text[trimL:trimR])
			if !isWrapperPunct(r) {
				break
			}
			trimR -= sz
		}
		if trimR > trimL && (trimL != spanStart || trimR != spanEnd) {
			trimmed := text[trimL:trimR]
			if len(trimmed) >= 6 && len(trimmed) <= 4*128 && validBlockToken(trimmed) {
				if _, ok := p.hashes[p.tokenHash(trimmed)]; ok {
					emitRedacted(trimL, trimR)
					return
				}
			}
		}
		// Check key=value or key:value suffixes (e.g. token=p@ss-w0rd! or "token":"p@ss!").
		if eqIdx := strings.IndexAny(span, "=:"); eqIdx >= 0 && eqIdx+1 < len(span) {
			valL := spanStart + eqIdx + 1
			valR := spanEnd
			for valL < valR {
				r, sz := utf8.DecodeRuneInString(text[valL:valR])
				if !isWrapperPunct(r) {
					break
				}
				valL += sz
			}
			for valR > valL {
				r, sz := utf8.DecodeLastRuneInString(text[valL:valR])
				if !isWrapperPunct(r) {
					break
				}
				valR -= sz
			}
			if valR > valL {
				val := text[valL:valR]
				if len(val) >= 6 && len(val) <= 4*128 && validBlockToken(val) {
					if _, ok := p.hashes[p.tokenHash(val)]; ok {
						emitRedacted(valL, valR)
						return
					}
				}
			}
		}
		// Fallback: classic punctuation-delimited sub-tokens.
		tokStart := -1
		flushSub := func(end int) {
			if tokStart < 0 {
				return
			}
			tok := text[tokStart:end]
			if len(tok) >= 6 && len(tok) <= 4*128 && validBlockToken(tok) {
				if _, ok := p.hashes[p.tokenHash(tok)]; ok {
					emitRedacted(tokStart, end)
				}
			}
			tokStart = -1
		}
		for i := spanStart; i < spanEnd; {
			r, sz := utf8.DecodeRuneInString(text[i:spanEnd])
			if delimiter(r) {
				flushSub(i)
			} else if tokStart < 0 {
				tokStart = i
			}
			i += sz
		}
		flushSub(spanEnd)
	}

	spanStart := -1
	skip := 0
	for i, r := range text {
		if i < skip {
			continue
		}
		if r == '[' {
			if end := strings.IndexByte(text[i:], ']'); end >= 0 && marker.MatchString(text[i:i+end+1]) {
				if spanStart >= 0 {
					scanSpan(spanStart, i)
					spanStart = -1
				}
				skip = i + end + 1
				continue
			}
		}
		if unicode.IsSpace(r) {
			if spanStart >= 0 {
				scanSpan(spanStart, i)
				spanStart = -1
			}
		} else if spanStart < 0 {
			spanStart = i
		}
	}
	if spanStart >= 0 {
		scanSpan(spanStart, len(text))
	}
	if count > 0 {
		output.WriteString(text[cursor:])
		result.Text = output.String()
		result.Count += count
		result.Hits = append(result.Hits, Hit{Type: "blocklist", Count: count})
	}
	return result
}

func isWrapperPunct(r rune) bool {
	switch r {
	case '"', '\'', '`', '(', ')', '[', ']', '{', '}', '<', '>', ',', ';', '.':
		return true
	}
	return false
}

func delimiter(r rune) bool {
	return unicode.IsSpace(r) || unicode.IsPunct(r) || (r <= 127 && unicode.IsSymbol(r))
}

// validBlockToken accepts any single non-whitespace printable token of 6..128
// runes (including punctuation/symbols used in real-world secrets and keys).
func validBlockToken(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	n := utf8.RuneCountInString(s)
	if n < 6 || n > 128 {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func (p Policy) tokenHash(token string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(p.salt+":"+strings.ToLower(token))))
}

func DefaultBlocklistPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "sula-bio", "redact-blocklist"), nil
}

func LoadPolicy(path string, protected ...string) (Policy, error) {
	if path == "" {
		var err error
		path, err = DefaultBlocklistPath()
		if err != nil {
			return Policy{}, nil
		}
	}
	abs, err := blocklistLocation(path, protected)
	if err != nil {
		return Policy{}, err
	}
	raw, err := privateRead(abs)
	if errors.Is(err, os.ErrNotExist) {
		return Policy{}, nil
	}
	if err != nil {
		return Policy{}, err
	}
	return parseBlocklist(raw)
}

func blocklistLocation(path string, protected []string) (string, error) {
	if path == "" {
		var err error
		path, err = DefaultBlocklistPath()
		if err != nil {
			return "", err
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	for _, root := range protected {
		root, err := filepath.Abs(root)
		if err != nil {
			return "", err
		}
		if isSameOrDescendantBlocklistPath(root, abs) {
			return "", ErrUnsafeBlocklist
		}
	}
	for parent := filepath.Dir(abs); ; parent = filepath.Dir(parent) {
		_, err := os.Lstat(filepath.Join(parent, ".git"))
		if !errors.Is(err, os.ErrNotExist) {
			return "", ErrUnsafeBlocklist
		}
		if parent == filepath.Dir(parent) {
			break
		}
	}
	return abs, nil
}

func isSameOrDescendantBlocklistPath(ancestor, target string) bool {
	ca := filepath.Clean(ancestor)
	ct := filepath.Clean(target)
	if rel, err := filepath.Rel(ca, ct); err == nil && (rel == "." || filepath.IsLocal(rel)) {
		return true
	}
	if stAnc, err := os.Stat(ca); err == nil {
		cur := ct
		for depth := 0; depth < 64; depth++ {
			if stCur, sErr := os.Stat(cur); sErr == nil && os.SameFile(stAnc, stCur) {
				return true
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
		return false
	}
	aParent, aBase := filepath.Dir(ca), filepath.Base(ca)
	if stAP, err := os.Stat(aParent); err == nil {
		cur := ct
		for depth := 0; depth < 64; depth++ {
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			if strings.EqualFold(filepath.Base(cur), aBase) {
				if stP, sErr := os.Stat(parent); sErr == nil && os.SameFile(stAP, stP) {
					return true
				}
			}
			cur = parent
		}
	}
	return false
}

func parseBlocklist(data []byte) (Policy, error) {
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return Policy{}, ErrUnsafeBlocklist
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	match := blockSalt.FindStringSubmatch(lines[0])
	if match == nil {
		return Policy{}, ErrUnsafeBlocklist
	}
	sum := sha256.Sum256(data)
	p := Policy{id: "r3+bl:" + hex.EncodeToString(sum[:8]), salt: match[1], hashes: make(map[string]struct{})}
	for _, line := range lines[1:] {
		if !blockHash.MatchString(line) {
			return Policy{}, ErrUnsafeBlocklist
		}
		p.hashes[line] = struct{}{}
	}
	return p, nil
}

// AddBlockedToken persists only a salted hash of a single token.
func AddBlockedToken(path, token string, protected ...string) error {
	if !validBlockToken(token) {
		return errors.New("blocklist requires one non-whitespace token of 6 to 128 characters")
	}
	abs, err := blocklistLocation(path, protected)
	if err != nil {
		return err
	}
	dir := filepath.Dir(abs)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := verifyBlocklistDir(dir); err != nil {
		return err
	}
	unlock, err := lockBlocklist(abs + ".lock")
	if err != nil {
		return err
	}
	defer unlock()

	data, err := privateRead(abs)
	if errors.Is(err, os.ErrNotExist) {
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return err
		}
		data = []byte("v1 salt:" + hex.EncodeToString(salt) + "\n")
	} else if err != nil {
		return err
	}
	p, err := parseBlocklist(data)
	if err != nil {
		return err
	}
	hash := p.tokenHash(token)
	if _, exists := p.hashes[hash]; exists {
		return nil
	}
	data = append(data, hash+"\n"...)
	if len(data) > MaxBlocklistBytes {
		return ErrUnsafeBlocklist
	}
	tmp, err := os.CreateTemp(dir, ".redact-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := chmodPrivateFile(tmp); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), abs); err != nil {
		return err
	}
	return syncBlocklistDir(dir)
}

// InitBlocklist creates an empty salted blocklist (0600) if none exists.
func InitBlocklist(path string, protected ...string) error {
	abs, err := blocklistLocation(path, protected)
	if err != nil {
		return err
	}
	if _, err := privateRead(abs); err == nil || !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0700); err != nil {
		return err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	f, err := createExclusivePrivateFile(abs)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := f.WriteString("v1 salt:" + hex.EncodeToString(salt) + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
