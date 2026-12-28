package redact

import (
	"encoding/base64"
	"math"
	"regexp"
	"slices"
	"strings"
)

// Hit describes one kind of secret that was redacted.
type Hit struct {
	Type  string `json:"type"`
	Count int    `json:"count"`
}

// Result holds the redacted text and summary counts.
type Result struct {
	Text  string `json:"text"`
	Count int    `json:"count"`
	Hits  []Hit  `json:"hits,omitempty"`
}

type charFlags struct {
	hasColon    bool
	hasEq       bool
	hasAt       bool
	hasDot      bool
	hasDash     bool
	hasUnder    bool
	hasSlash    bool
	hasDigit    bool
	hasUpper    bool
	hasNonASCII bool
}

func scanCharFlags(s string) charFlags {
	var f charFlags
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
			f.hasDigit = true
		case c >= 'A' && c <= 'Z':
			f.hasUpper = true
		case c >= 0x80:
			f.hasNonASCII = true
		case c == ':':
			f.hasColon = true
		case c == '=':
			f.hasEq = true
		case c == '@':
			f.hasAt = true
		case c == '.':
			f.hasDot = true
		case c == '-':
			f.hasDash = true
		case c == '_':
			f.hasUnder = true
		case c == '/':
			f.hasSlash = true
		}
	}
	return f
}

// containsFoldASCII reports whether s contains needle (which MUST be lowercase ASCII)
// with exact parity to Go regexp (?i) SimpleFold (including U+017F 'ſ' -> 's' and
// U+212A 'K' -> 'k' when non-ASCII bytes are present).
func containsFoldASCII(s, needle string) bool {
	m := len(needle)
	if m == 0 {
		return true
	}
	if strings.Contains(s, "\u017f") || strings.Contains(s, "\u212a") {
		s = strings.NewReplacer("\u017f", "s", "\u212a", "k").Replace(s)
	}
	if len(s) < m {
		return false
	}
	first := needle[0]
	firstUp := first
	if first >= 'a' && first <= 'z' {
		firstUp = first - ('a' - 'A')
	}
	limit := len(s) - m
	for i := 0; i <= limit; i++ {
		c := s[i]
		if c != first && c != firstUp {
			continue
		}
		match := true
		for j := 1; j < m; j++ {
			sc := s[i+j]
			if sc >= 'A' && sc <= 'Z' {
				sc += 'a' - 'A'
			}
			if sc != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func hasAnyCredKeyword(s string) bool {
	return containsFoldASCII(s, "key") ||
		containsFoldASCII(s, "token") ||
		containsFoldASCII(s, "secret") ||
		containsFoldASCII(s, "pass") ||
		containsFoldASCII(s, "pwd")
}

func hasAnyExtCredKeyword(s string) bool {
	return containsFoldASCII(s, "accountkey") ||
		containsFoldASCII(s, "private_key_id") ||
		containsFoldASCII(s, "passphrase") ||
		containsFoldASCII(s, "secret_key") ||
		containsFoldASCII(s, "client_secret")
}

func hasAnyCJKCredKeyword(s string) bool {
	return strings.Contains(s, "密码") ||
		strings.Contains(s, "口令") ||
		strings.Contains(s, "密钥") ||
		strings.Contains(s, "令牌") ||
		strings.Contains(s, "凭据")
}

type tokenPattern struct {
	kind string
	re   *regexp.Regexp
	pre  func(s string, f charFlags) bool
}

type valuePattern struct {
	kind string
	re   *regexp.Regexp
	pre  func(s string, f charFlags) bool
}

var tokenPatterns = []tokenPattern{
	{
		kind: "private_key",
		re:   regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)`),
		pre:  func(s string, f charFlags) bool { return f.hasDash && f.hasUpper && strings.Contains(s, "-----BEGIN ") },
	},
	{
		kind: "github_token",
		re:   regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
		pre:  func(s string, f charFlags) bool { return f.hasUnder && strings.Contains(s, "gh") },
	},
	{
		kind: "gitlab_token",
		re:   regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`),
		pre:  func(s string, f charFlags) bool { return f.hasDash && strings.Contains(s, "glpat-") },
	},
	{
		kind: "aws_key",
		re:   regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		pre: func(s string, f charFlags) bool {
			return f.hasUpper && (strings.Contains(s, "AKIA") || strings.Contains(s, "ASIA"))
		},
	},
	{
		kind: "slack_token",
		re:   regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`),
		pre:  func(s string, f charFlags) bool { return f.hasDash && strings.Contains(s, "xox") },
	},
	{
		kind: "google_api_key",
		re:   regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		pre:  func(s string, f charFlags) bool { return f.hasUpper && strings.Contains(s, "AIza") },
	},
	{
		kind: "api_key",
		re:   regexp.MustCompile(`\bsk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{20,}`),
		pre:  func(s string, f charFlags) bool { return f.hasDash && strings.Contains(s, "sk-") },
	},
	{
		kind: "token",
		re:   regexp.MustCompile(`\b(?:npm_[A-Za-z0-9]{36}|hf_[A-Za-z0-9]{30,})\b`),
		pre: func(s string, f charFlags) bool {
			return f.hasUnder && (strings.Contains(s, "npm_") || strings.Contains(s, "hf_"))
		},
	},
	{
		kind: "jwt",
		re:   regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
		pre:  func(s string, f charFlags) bool { return f.hasDot && f.hasUpper && strings.Contains(s, "eyJ") },
	},
}

var valuePatterns = []valuePattern{
	{
		kind: "credential",
		re:   regexp.MustCompile(`(?i)(\b[\w.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w.-]*["']?\s*[:=]\s*")((?:\\.|[^"\\])*)(")`),
		pre:  func(s string, f charFlags) bool { return (f.hasColon || f.hasEq) && hasAnyCredKeyword(s) },
	},
	{
		kind: "credential",
		re:   regexp.MustCompile(`(?i)(\b[\w.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w.-]*["']?\s*[:=]\s*')([^']*)(')`),
		pre:  func(s string, f charFlags) bool { return (f.hasColon || f.hasEq) && hasAnyCredKeyword(s) },
	},
	{
		kind: "url_password",
		re:   regexp.MustCompile(`(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(@)`),
		pre:  func(s string, f charFlags) bool { return f.hasColon && f.hasSlash && f.hasAt && strings.Contains(s, "://") },
	},
	{
		kind: "bearer_token",
		re:   regexp.MustCompile(`(?i)(\bauthorization\s*[:=]\s*["']?(?:bearer|basic|token)\s+)([^\s"']+)()`),
		pre:  func(s string, f charFlags) bool { return (f.hasColon || f.hasEq) && containsFoldASCII(s, "authorization") },
	},
	{
		kind: "bearer_token",
		re:   regexp.MustCompile(`(?i)(\bbearer\s+)([A-Za-z0-9._~+/-]{16,}=*)()`),
		pre:  func(s string, f charFlags) bool { return len(s) >= 23 && containsFoldASCII(s, "bearer") },
	},
	{
		kind: "credential",
		re: regexp.MustCompile(
			`(?i)(\b[a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key)[a-z0-9_.-]*["']?\s*[:=]\s*["']?)` +
				`([^\s"'` + "`" + `,;)]{6,})()`,
		),
		pre: func(s string, f charFlags) bool { return (f.hasColon || f.hasEq) && hasAnyCredKeyword(s) },
	},
	{
		kind: "credential",
		re: regexp.MustCompile(
			`(?i)(\b(?:[a-z0-9]+_)*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)["']?\s*[:=]\s*["']?)` +
				`([^\s"'` + "`" + `,;)]+)()`,
		),
		pre: func(s string, f charFlags) bool { return (f.hasColon || f.hasEq) && hasAnyCredKeyword(s) },
	},
	{
		kind: "credential",
		re: regexp.MustCompile(
			`((?:密码|口令|密钥|令牌|凭据)\s*(?:是|为|[:=：])\s*["']?)` +
				`([^\s"'` + "`" + `，。,；;]+)(?:)()`,
		),
		pre: func(s string, f charFlags) bool { return f.hasNonASCII && hasAnyCJKCredKeyword(s) },
	},
}

// Redact replaces secrets and credentials deterministically with [REDACTED:<type>].
func Redact(input string) Result {
	return redact(input, r3Tokens, r3Values, true)
}

func RedactR2(input string) Result {
	return redact(input, tokenPatterns, valuePatterns, false)
}

func redact(input string, tokens []tokenPattern, values []valuePattern, highEntropy bool) Result {
	if input == "" {
		return Result{}
	}

	// Preserve public SSHSIG armor blocks and public SSH keys intact during redaction.
	out, savedBlocks := maskPreservedPublicBlocks(input)

	var counts map[string]int
	var order []string
	flags := scanCharFlags(out)
	record := func(kind string, n int) {
		if n <= 0 {
			return
		}
		if counts == nil {
			counts = make(map[string]int, 4)
		}
		if _, ok := counts[kind]; !ok {
			order = append(order, kind)
		}
		counts[kind] += n
	}

	for _, tp := range tokens {
		if tp.pre != nil && !tp.pre(out, flags) {
			continue
		}
		n := 0
		out = tp.re.ReplaceAllStringFunc(out, func(match string) string {
			if isWhitelistedSulaBioID(match) {
				return match
			}
			n++
			return "[REDACTED:" + tp.kind + "]"
		})
		if n > 0 {
			record(tp.kind, n)
			flags = scanCharFlags(out)
		}
	}

	for _, vp := range values {
		if vp.pre != nil && !vp.pre(out, flags) {
			continue
		}
		n := 0
		out = vp.re.ReplaceAllStringFunc(out, func(match string) string {
			sub := vp.re.FindStringSubmatchIndex(match)
			if len(sub) < 8 {
				return match
			}
			prefix := match[sub[2]:sub[3]]
			val := match[sub[4]:sub[5]]
			suffix := ""
			if sub[6] >= 0 && sub[7] >= 0 {
				suffix = match[sub[6]:sub[7]]
			}

			if shouldSkipValue(prefix, val) {
				return match
			}

			n++
			return prefix + "[REDACTED:" + vp.kind + "]" + suffix
		})
		if n > 0 {
			record(vp.kind, n)
			flags = scanCharFlags(out)
		}
	}

	if highEntropy && flags.hasDigit {
		var n int
		out, n = redactHighEntropyTokens(out)
		record("high_entropy_secret", n)
	}

	if len(savedBlocks) > 0 {
		out = restorePreservedPublicBlocks(out, savedBlocks)
	}

	if len(order) == 0 {
		return Result{Text: out}
	}

	total := 0
	hits := make([]Hit, 0, len(order))
	for _, k := range order {
		c := counts[k]
		total += c
		hits = append(hits, Hit{Type: k, Count: c})
	}

	return Result{
		Text:  out,
		Count: total,
		Hits:  hits,
	}
}

var r3Tokens = append(slices.Clone(tokenPatterns),
	tokenPattern{
		kind: "stripe",
		re:   regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}\b`),
		pre: func(s string, f charFlags) bool {
			return f.hasUnder && (strings.Contains(s, "_live_") || strings.Contains(s, "_test_"))
		},
	},
	tokenPattern{
		kind: "twilio_key",
		re:   regexp.MustCompile(`\bSK[0-9a-fA-F]{32}\b`),
		pre:  func(s string, f charFlags) bool { return f.hasUpper && strings.Contains(s, "SK") },
	},
	tokenPattern{
		kind: "sendgrid_key",
		re:   regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}\b`),
		pre:  func(s string, f charFlags) bool { return f.hasUpper && f.hasDot && strings.Contains(s, "SG.") },
	},
	tokenPattern{
		kind: "discord_token",
		re:   regexp.MustCompile(`\b[MN][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b`),
		pre:  func(s string, f charFlags) bool { return len(s) >= 58 && f.hasDot && f.hasUpper },
	},
	tokenPattern{
		kind: "slack_webhook",
		re:   regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}`),
		pre:  func(s string, f charFlags) bool { return f.hasSlash && strings.Contains(s, "hooks.slack.com") },
	},
	tokenPattern{
		kind: "azure_conn",
		re:   regexp.MustCompile(`(?i)DefaultEndpointsProtocol=https?;AccountName=[^;\s"']+;AccountKey=[A-Za-z0-9+/=]{20,}(?:;[^\s"']*)?`),
		pre:  func(s string, f charFlags) bool { return f.hasEq && len(s) >= 40 && containsFoldASCII(s, "accountkey=") },
	},
	tokenPattern{
		kind: "telegram",
		re:   regexp.MustCompile(`\b[0-9]{6,14}:[A-Za-z0-9_-]{25,}\b`),
		pre:  func(s string, f charFlags) bool { return len(s) >= 32 && f.hasColon && f.hasDigit },
	},
)

var r3Values = append(slices.Clone(valuePatterns),
	valuePattern{
		kind: "azure_sas",
		re:   regexp.MustCompile(`(?i)(\bSharedAccessSignature\s*=\s*["']?)([^\s"';]+)` + `()`),
		pre:  func(s string, f charFlags) bool { return f.hasEq && containsFoldASCII(s, "sharedaccesssignature") },
	},
	valuePattern{
		kind: "azure_sas",
		re:   regexp.MustCompile(`(?i)([?&]sig=)([A-Za-z0-9%/+=]{28,})()`),
		pre:  func(s string, f charFlags) bool { return f.hasEq && containsFoldASCII(s, "sig=") },
	},
	valuePattern{
		kind: "credential",
		re:   regexp.MustCompile(`(?i)(\bpin\s*[:=]\s*)([0-9]+)` + `()`),
		pre:  func(s string, f charFlags) bool { return (f.hasColon || f.hasEq) && f.hasDigit && containsFoldASCII(s, "pin") },
	},
	valuePattern{
		kind: "credential",
		re:   regexp.MustCompile(`(?i)(\b(?:accountkey|private_key_id|passphrase|pin|secret_key|client_secret)["']?\s*[:=]\s*")((?:\\.|[^"\\])*)(")`),
		pre: func(s string, f charFlags) bool {
			return (f.hasColon || f.hasEq) && (hasAnyExtCredKeyword(s) || containsFoldASCII(s, "pin"))
		},
	},
	valuePattern{
		kind: "credential",
		re:   regexp.MustCompile(`(?i)(\b(?:accountkey|private_key_id|passphrase|secret_key|client_secret)["']?(?:\s*[:=]\s*|\s+)["']?)([^\s"';,]+)` + `()`),
		pre:  func(s string, f charFlags) bool { return len(s) >= 10 && hasAnyExtCredKeyword(s) },
	},
	valuePattern{
		kind: "credential",
		re:   regexp.MustCompile(`((?:私钥|助记词)\s*(?:是|为|[:=：]|\s)\s*["']?)([^\n\r"']+)` + `()`),
		pre:  func(s string, f charFlags) bool { return f.hasNonASCII && (strings.Contains(s, "私钥") || strings.Contains(s, "助记词")) },
	},
	valuePattern{
		kind: "webhook",
		re:   regexp.MustCompile(`(?i)(https://(?:open\.feishu\.cn/open-apis/bot/v2/hook/|qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=|oapi\.dingtalk\.com/robot/send\?access_token=))([a-z0-9_-]{12,})()`),
		pre:  func(s string, f charFlags) bool { return f.hasColon && f.hasSlash && containsFoldASCII(s, "https://") },
	},
)

var (
	marker      = regexp.MustCompile(`^\[REDACTED:[a-z_]+\]$`)
	placeholder = regexp.MustCompile(`^(?:<[A-Za-z_]+>|\$\{[A-Z_]+\}|\$[A-Z_]+|\*+)$`)

	// Explicit Sula Bio identifier whitelist (SPEC-1.0 WP5).
	reSulaDigest   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	reBareHex64    = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	reBareHex32    = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	reSulaEntryID  = regexp.MustCompile(`^k-[0-9a-f]{64}$`)
	reSulaTurnID   = regexp.MustCompile(`^sk-[0-9a-f]{64}$`)
	reSulaPropID   = regexp.MustCompile(`^p-[0-9a-f]{64}$`)
	reSulaEID2     = regexp.MustCompile(`^e2[a-z2-7]{32}$`)
	reSulaLawID    = regexp.MustCompile(`^L-[a-z2-7]{10}$`)
	reSulaLawRev   = regexp.MustCompile(`^lr4:[0-9a-f]{16}$`)
	reSSHFingerpr  = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}=?$`)
	reUUID         = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reRFC3339      = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$`)
	reSSHSigBlock  = regexp.MustCompile(`(?m)-----BEGIN SSH SIGNATURE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END SSH SIGNATURE-----`)
	reSSHPubKey    = regexp.MustCompile(`\b(?:ssh-ed25519|sk-ssh-ed25519@openssh\.com)\s+[A-Za-z0-9+/=]{32,}`)
	reHighEntCand  = regexp.MustCompile(`[A-Za-z0-9_+/=-]{28,256}`)
)

// IsWhitelistedSulaBioID reports whether tok is a canonical Sula Bio identifier
// or cryptographic digest that must never be corrupted by secret redaction.
func IsWhitelistedSulaBioID(tok string) bool {
	return isWhitelistedSulaBioID(tok)
}

func isWhitelistedSulaBioID(tok string) bool {
	t := strings.TrimSpace(tok)
	if t == "" {
		return false
	}
	return reSulaDigest.MatchString(t) ||
		reBareHex64.MatchString(t) ||
		reBareHex32.MatchString(t) ||
		reSulaEntryID.MatchString(t) ||
		reSulaTurnID.MatchString(t) ||
		reSulaPropID.MatchString(t) ||
		reSulaEID2.MatchString(t) ||
		reSulaLawID.MatchString(t) ||
		reSulaLawRev.MatchString(t) ||
		reSSHFingerpr.MatchString(t) ||
		reUUID.MatchString(t) ||
		reRFC3339.MatchString(t)
}

type preservedBlock struct {
	placeholder string
	original    string
}

func isValidSSHSigArmor(block string) bool {
	norm := strings.ReplaceAll(block, "\r\n", "\n")
	lines := strings.Split(strings.TrimSpace(norm), "\n")
	if len(lines) < 3 || lines[0] != "-----BEGIN SSH SIGNATURE-----" || lines[len(lines)-1] != "-----END SSH SIGNATURE-----" {
		return false
	}
	body := strings.Join(lines[1:len(lines)-1], "")
	raw, err := base64.StdEncoding.DecodeString(body)
	return err == nil && len(raw) >= 10 && string(raw[:6]) == "SSHSIG"
}

func maskPreservedPublicBlocks(s string) (string, []preservedBlock) {
	hasSig := strings.Contains(s, "-----BEGIN SSH SIGNATURE-----")
	hasPub := strings.Contains(s, "ssh-ed25519")
	if !hasSig && !hasPub {
		return s, nil
	}
	var blocks []preservedBlock
	if hasSig {
		s = reSSHSigBlock.ReplaceAllStringFunc(s, func(m string) string {
			if !isValidSSHSigArmor(m) {
				return m
			}
			ph := "\x00SBPRESERVE" + itoaSmall(len(blocks)) + "\x00"
			blocks = append(blocks, preservedBlock{placeholder: ph, original: m})
			return ph
		})
	}
	if hasPub {
		s = reSSHPubKey.ReplaceAllStringFunc(s, func(m string) string {
			ph := "\x00SBPRESERVE" + itoaSmall(len(blocks)) + "\x00"
			blocks = append(blocks, preservedBlock{placeholder: ph, original: m})
			return ph
		})
	}
	return s, blocks
}

func restorePreservedPublicBlocks(s string, blocks []preservedBlock) string {
	for i := len(blocks) - 1; i >= 0; i-- {
		s = strings.ReplaceAll(s, blocks[i].placeholder, blocks[i].original)
	}
	return s
}

func itoaSmall(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func redactHighEntropyTokens(s string) (string, int) {
	// Fast scan over whitespace/delimiter-separated tokens while preserving
	// surrounding context (such as "key=" prefixes or "sha256:" prefixes).
	// Lazily allocates strings.Builder only when a high-entropy secret is actually found.
	var b strings.Builder
	cursor := 0
	count := 0
	i := 0
	for i < len(s) {
		if !isTokenChar(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isTokenChar(s[j]) {
			j++
		}
		if j-i < 28 {
			i = j
			continue
		}
		tok := s[i:j]
		// If token is a "key=value" assignment (where '=' is not just trailing base64 padding),
		// preserve "key=" and evaluate only "value".
		prefix := ""
		candidate := tok
		if eq := strings.IndexByte(tok, '='); eq > 0 && eq < len(tok)-1 && strings.TrimRight(tok[eq:], "=") != "" {
			prefix = tok[:eq+1]
			candidate = tok[eq+1:]
		}
		if len(candidate) >= 28 {
			if shouldRedactHighEntropy(candidate) {
				if count == 0 {
					b.Grow(len(s) + 32)
				}
				b.WriteString(s[cursor:i])
				b.WriteString(prefix)
				b.WriteString("[REDACTED:high_entropy_secret]")
				cursor = j
				count++
			} else if redPath, pn := redactPathSegmentsHighEntropy(candidate); pn > 0 {
				if count == 0 {
					b.Grow(len(s) + 32)
				}
				b.WriteString(s[cursor:i])
				b.WriteString(prefix)
				b.WriteString(redPath)
				cursor = j
				count += pn
			}
		}
		i = j
	}
	if count == 0 {
		return s, 0
	}
	b.WriteString(s[cursor:])
	return b.String(), count
}

func isTokenChar(c byte) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '_' || c == '-' || c == '+' || c == '/' || c == '=' || c == ':' || c == '.'
}

func shouldRedactHighEntropy(tok string) bool {
	// Skip tokens containing markers, URLs, paths, or Sula Bio identifiers.
	if len(tok) < 28 || len(tok) > 256 {
		return false
	}
	if strings.Contains(tok, "://") || strings.Contains(tok, "REDACTED") || strings.Contains(tok, "SBPRESERVE") {
		return false
	}
	if isWhitelistedSulaBioID(tok) {
		return false
	}
	// If token has a colon prefix (e.g. "sha256:...", "SHA256:...", "entry:k-...", "session:...", "k=v"),
	// check the full token and suffix against whitelist.
	if strings.ContainsRune(tok, ':') {
		if _, after, ok := strings.Cut(tok, ":"); ok && isWhitelistedSulaBioID(after) {
			return false
		}
		// Never treat colon-separated structured refs (like "entry:...", "law:...", "urn:...") as raw high-entropy tokens.
		return false
	}
	// Skip filesystem-like paths or dotted package/domain names.
	if strings.Count(tok, "/") >= 2 || strings.Count(tok, ".") >= 2 {
		return false
	}
	// Trim trailing '=' padding for class inspection, require strict candidate charset.
	if !reHighEntCand.MatchString(tok) {
		return false
	}
	// Never flag pure hex strings or pure base32-lowercase strings.
	if isAllHex(tok) || isAllLowerBase32(tok) {
		return false
	}
	var hasLower, hasUpper, hasDigit, hasSym bool
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= '0' && c <= '9':
			hasDigit = true
		default:
			hasSym = true
		}
	}
	classes := 0
	if hasLower {
		classes++
	}
	if hasUpper {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasSym {
		classes++
	}
	// Require mixed upper+lower+digit (at least 3 classes including digits) so
	// ordinary long camelCase/snake_case identifiers are never flagged.
	if classes < 3 || !hasDigit || (!hasLower && !hasUpper) {
		return false
	}
	// Require Shannon entropy >= 4.5 bits/char (typical for 28+ char random base64/alnum secrets).
	ent := shannonEntropy(tok)
	if len(tok) >= 40 {
		return ent >= 4.4
	}
	return ent >= 4.55
}

func redactPathSegmentsHighEntropy(tok string) (string, int) {
	if isWhitelistedSulaBioID(tok) || strings.Contains(tok, "REDACTED") || strings.Contains(tok, "SBPRESERVE") {
		return tok, 0
	}
	// Only split tokens that actually look like paths (2+ slashes) or URIs (://),
	// never single-slash base64/fingerprint strings.
	if strings.Count(tok, "/") < 2 && !strings.Contains(tok, "://") {
		return tok, 0
	}
	// Preserve scheme://host prefix for URIs, inspecting path segments after it.
	lead := ""
	rest := tok
	if idx := strings.Index(tok, "://"); idx >= 0 {
		after := tok[idx+3:]
		if slash := strings.IndexByte(after, '/'); slash >= 0 {
			lead = tok[:idx+3+slash]
			rest = after[slash:]
		} else {
			return tok, 0
		}
	}
	parts := strings.Split(rest, "/")
	if len(parts) < 2 {
		return tok, 0
	}
	n := 0
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		if shouldRedactHighEntropy(seg) {
			parts[i] = "[REDACTED:high_entropy_secret]"
			n++
		}
	}
	if n == 0 {
		return tok, 0
	}
	return lead + strings.Join(parts, "/"), n
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func isAllHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

func isAllLowerBase32(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')) {
			return false
		}
	}
	return len(s) > 0
}

func shouldSkipValue(prefix, val string) bool {
	if marker.MatchString(val) {
		return true
	}
	if isWhitelistedSulaBioID(val) {
		return true
	}
	// Do not match placeholders like <token>, ${TOKEN}, $TOKEN, ***
	if placeholder.MatchString(val) {
		return true
	}
	// Do not mistake numeric limits like max_tokens=1024 for a credential.
	lowerPrefix := strings.ToLower(prefix)
	if strings.Contains(lowerPrefix, "max_token") || strings.Contains(lowerPrefix, "token_limit") || strings.Contains(lowerPrefix, "token_count") {
		if isDigits(val) {
			return true
		}
	}
	return false
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
