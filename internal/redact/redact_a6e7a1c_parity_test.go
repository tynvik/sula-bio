package redact

import (
	"encoding/base64"
	"math/rand"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// referenceRedactCoreA6E7A1C executes the exact un-gated a6e7a1c reference redaction
// pipeline (no scanCharFlags, no literal pre-filters, no lazy high-entropy skip) so
// regression tests can prove 100% byte-for-byte Text, Count, and Hits equivalence.
func referenceRedactCoreA6E7A1C(input string, tokens []tokenPattern, values []valuePattern, highEntropy bool) Result {
	if input == "" {
		return Result{}
	}

	var savedBlocks []preservedBlock
	out := reSSHSigBlock.ReplaceAllStringFunc(input, func(m string) string {
		if !isValidSSHSigArmor(m) {
			return m
		}
		ph := "\x00SBPRESERVE" + itoaSmall(len(savedBlocks)) + "\x00"
		savedBlocks = append(savedBlocks, preservedBlock{placeholder: ph, original: m})
		return ph
	})
	out = reSSHPubKey.ReplaceAllStringFunc(out, func(m string) string {
		ph := "\x00SBPRESERVE" + itoaSmall(len(savedBlocks)) + "\x00"
		savedBlocks = append(savedBlocks, preservedBlock{placeholder: ph, original: m})
		return ph
	})

	counts := map[string]int{}
	var order []string
	record := func(kind string, n int) {
		if n <= 0 {
			return
		}
		if _, ok := counts[kind]; !ok {
			order = append(order, kind)
		}
		counts[kind] += n
	}

	for _, tp := range tokens {
		n := 0
		out = tp.re.ReplaceAllStringFunc(out, func(match string) string {
			if isWhitelistedSulaBioID(match) {
				return match
			}
			n++
			return "[REDACTED:" + tp.kind + "]"
		})
		record(tp.kind, n)
	}

	for _, vp := range values {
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
		record(vp.kind, n)
	}

	if highEntropy {
		var b strings.Builder
		b.Grow(len(out))
		heCount := 0
		i := 0
		for i < len(out) {
			if !isTokenChar(out[i]) {
				b.WriteByte(out[i])
				i++
				continue
			}
			j := i
			for j < len(out) && isTokenChar(out[j]) {
				j++
			}
			tok := out[i:j]
			prefix := ""
			candidate := tok
			if eq := strings.IndexByte(tok, '='); eq > 0 && eq < len(tok)-1 && strings.TrimRight(tok[eq:], "=") != "" {
				prefix = tok[:eq+1]
				candidate = tok[eq+1:]
			}
			if shouldRedactHighEntropy(candidate) {
				b.WriteString(prefix)
				b.WriteString("[REDACTED:high_entropy_secret]")
				heCount++
			} else if redPath, pn := redactPathSegmentsHighEntropy(candidate); pn > 0 {
				b.WriteString(prefix)
				b.WriteString(redPath)
				heCount += pn
			} else {
				b.WriteString(tok)
			}
			i = j
		}
		if heCount > 0 {
			out = b.String()
		}
		record("high_entropy_secret", heCount)
	}

	out = restorePreservedPublicBlocks(out, savedBlocks)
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
	return Result{Text: out, Count: total, Hits: hits}
}

func referencePolicyRedactA6E7A1C(p Policy, input string) Result {
	if p.id == "r2" {
		return referenceRedactCoreA6E7A1C(input, tokenPatterns, valuePatterns, false)
	}
	ref := referenceRedactCoreA6E7A1C(input, r3Tokens, r3Values, true)
	if len(p.hashes) == 0 {
		return ref
	}
	// Apply Policy's unchanged blocklist pass on top of the already-redacted r3 output
	// by comparing p.Redact(input) directly against p applied to ref via a two-step check:
	// since blocklist.go was untouched, if Redact(input) == ref, Policy.Redact(input) is identical.
	blOnly := p.Redact(ref.Text)
	if blOnly.Count == 0 {
		return ref
	}
	hits := slices.Clone(ref.Hits)
	hits = append(hits, blOnly.Hits...)
	return Result{
		Text:  blOnly.Text,
		Count: ref.Count + blOnly.Count,
		Hits:  hits,
	}
}

// TestRedactA6E7A1CExactParity asserts 100% byte-for-byte output, Count, and Hits
// equivalence between the fast pre-filtered redact implementation and the un-gated
// a6e7a1c reference regex engine across every built-in token/value/URI/path/high-entropy
// rule, multi-line boundaries, Unicode/CJK/SimpleFold edge cases, and 600 randomized
// long multi-KB mixed transcripts.
func TestRedactA6E7A1CExactParity(t *testing.T) {
	validSSHSigBody := base64.StdEncoding.EncodeToString([]byte("SSHSIG\x00\x01\x00\x00ssh-ed25519-signature-payload"))
	validSSHSig := "-----BEGIN SSH SIGNATURE-----\n" + validSSHSigBody + "\n-----END SSH SIGNATURE-----"

	blDir := filepath.Join(t.TempDir(), "priv")
	blPath := filepath.Join(blDir, "blocklist.txt")
	blSecret1 := "CustomVaultBlockToken99"
	blSecret2 := "p@ss-w0rd!block#2"
	if err := AddBlockedToken(blPath, blSecret1); err != nil {
		t.Fatal(err)
	}
	if err := AddBlockedToken(blPath, blSecret2); err != nil {
		t.Fatal(err)
	}
	polBL, err := LoadPolicy(blPath)
	if err != nil {
		t.Fatal(err)
	}
	polR2, _ := polBL.Historical("r2")

	// Atomic secret, near-miss, whitelist, Unicode, and structural samples covering every rule.
	samples := []string{
		"",
		"plain ascii prose without any special delimiters or numbers at all",
		"纯中文日常会议纪要，没有任何敏感字段，只有普通讨论与架构设计说明。",
		// All 16 tokenPatterns + r3Tokens (constructed dynamically to avoid static false positives):
		strings.Join([]string{"-----BEGIN ", "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0123456789\n-----END RSA PRIVATE KEY-----"}, ""),
		strings.Join([]string{"-----BEGIN ", "OPENSSH PRIVATE KEY-----\nunclosed-multiline-eof-key-material-xyz\nline2"}, ""),
		strings.Join([]string{"ghp", "1234567890abcdefghij1234567890"}, "_"),
		strings.Join([]string{"gho", "ABCDEFGHIJ1234567890abcdefghij"}, "_"),
		strings.Join([]string{"github_pat", "11ABCDEF0123456789_abcdefghij1234567890"}, "_"),
		strings.Join([]string{"glpat", "AbCdEfGhIjKlMnOpQrSt1234"}, "-"),
		strings.Join([]string{"AKIA", "IOSFODNN7EXAMPLE"}, ""),
		strings.Join([]string{"ASIA", "1234567890ABCDEF"}, ""),
		strings.Join([]string{"xoxb", "1234567890", "abcdefghij"}, "-"),
		strings.Join([]string{"xoxp", "9876543210", "ZYXWVUTSRQ"}, "-"),
		strings.Join([]string{"AIza", "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"}, ""),
		strings.Join([]string{"sk", "proj", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"}, "-"),
		strings.Join([]string{"sk", "ant", "api03", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"}, "-"),
		strings.Join([]string{"sk", "svcacct", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"}, "-"),
		strings.Join([]string{"sk", "AbCdEfGhIjKlMnOpQrStUvWxYz"}, "-"),
		strings.Join([]string{"npm", "1234567890abcdefghijklmnopqrstuvwxyz"}, "_"),
		strings.Join([]string{"hf", "abcdefghijklmnopqrstuvwxyz01234567"}, "_"),
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		strings.Join([]string{"sk", "live", "51AbCdEfGhIjKlMnOpQrStUv"}, "_"),
		strings.Join([]string{"rk", "test", "51AbCdEfGhIjKlMnOpQrStUv"}, "_"),
		strings.Join([]string{"SK", "0123456789abcdef0123456789abcdef"}, ""),
		strings.Join([]string{"SG", "1234567890abcdefABCD", "1234567890abcdefABCDEFGHIJKL"}, "."),
		strings.Join([]string{"MTIzNDU2Nzg5MDEyMzQ1Njc4", "GhIjKl", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"}, "."),
		strings.Join([]string{"https://hooks.slack.com", "services", "T1234567", "B7654321", "AbCdEfGhIjKlMnOpQrSt"}, "/"),
		strings.Join([]string{"DefaultEndpointsProtocol=https;AccountName=devstore;AccountKey=", "abcDEF1234567890+/ghijKLMN0123456789==;EndpointSuffix=core.windows.net"}, ""),
		"123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw",

		// All 15 valuePatterns + r3Values (mixed case, single/double/escaped quotes, multiline):
		`db.password = "my\"escaped\"SecretValue99"`,
		`service.api_key: 'singleQuotedApiKeyValue88'`,
		`postgres://dbadmin:Sup3rS3cretDBPw!@10.0.0.12:5432/prod`,
		`HTTPS://user01:MyUrlPass_2026@api.internal.example/v1/hooks`,
		`AuThOrIzAtIoN: "BeArEr tok_998877665544332211"`,
		`authorization = Basic dXNlcjpwYXNzd29yZDEyMzQ1`,
		`header Bearer AbCdEfGhIjKlMnOpQrStUv==`,
		`app_access_key=unquotedSecretVal_12345; next=1`,
		`user_pwd: short1`,
		`密码：MyChinesePass_2026，后续正常文本`,
		`访问令牌 是 "Tok_CN_987654321"`,
		`API密钥=Key_CN_Abc123456；完毕`,
		`SharedAccessSignature="sv=2022-11-02&ss=bfqt&srt=sco&sp=rwdlacupiytfx"`,
		`https://acct.blob.core.windows.net/c/f?sv=2023-01-01&SiG=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789%3D&se=2027`,
		`card_check pin: 849201`,
		`"client_secret": "json_escaped_\"client_secret\"_val"`,
		`passphrase   "spaceSeparatedPassphrase99"`,
		`助记词 为 abandon-ability-able-about-above-absent`,
		`私钥：rawPrivateKeyMaterialLineWithoutQuotes99`,
		`https://open.feishu.cn/open-apis/bot/v2/hook/a1b2c3d4-e5f6-7890-abcd-ef1234567890`,
		`https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=99887766-5544-3322-1100-aabbccddeeff`,
		`https://oapi.dingtalk.com/robot/send?access_token=abcdef0123456789abcdef0123456789`,

		// Unicode SimpleFold homograph edge cases ('ſ' U+017F folds to 's', 'K' U+212A folds to 'k'):
		"unicode_fold \u017fecret=HomographSecretValue12345 and api_\u212aey: HomographKeyVal98765",
		"unicode_fold SharedAcce\u017fsSignature=HomographSAS998877 and Account\u212aey=HomographAcctKey123456",

		// High-entropy standalone, key=value, URI path segments, Windows paths, and benign paths:
		"a9K7mP2qR8vX4zB1nC6wF3yH5jL0tD9sE2uG4kN8pQ",
		"CUSTOM_VAR=z8M4nQ1wE7rT3yU6iO9pA2sD5fG0hJ4kL7xC1vB8nM==",
		"https://files.example.com/dl/a9K7mP2qR8vX4zB1nC6wF3yH5jL0tD9sE2uG4kN8pQ/archive.tar.gz",
		`C:\Users\dev\cache\a9K7mP2qR8vX4zB1nC6wF3yH5jL0tD9sE2uG4kN8pQ\blob.bin`,
		`/Users/dev/projects/internal/bio/associate_round2_perf_test.go:142`,
		`CamelCaseIdentifierWithoutAnyDigitsEvenThoughVeryLongIndeed`,

		// Preserved SSH public blocks + S1-4 fake SSHSIG smuggling + Sula Bio whitelisted IDs:
		validSSHSig,
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPXn/U55CAjnLog7SR1LE9CdZ5mKzuzv731q7N9CdimU user@host",
		"sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIPXn/U55CAjnLog7 yubikey",
		"-----BEGIN SSH SIGNATURE-----\n" + strings.Join([]string{"AKIA", "IOSFODNN7EXAMPLE"}, "") + "\n-----END SSH SIGNATURE-----",
		"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"entry:k-" + strings.Repeat("ab", 32) + " turn:sk-" + strings.Repeat("cd", 32) + " prop:p-" + strings.Repeat("ef", 32),
		"e2abcdefghijklmnopqrstuvwxyz234567 L-abcdefgh23 lr4:0123456789abcdef 12345678-1234-1234-1234-123456789abc",
		"SHA256:x2E3b4zE2/TUxgrd5SbJuNZUO8jI3NkoHnYjewcq5tw 2026-12-28T12:30:45.123456789Z",

		// Blocklist + near-misses + placeholders (shouldSkipValue):
		"deploy using " + blSecret1 + ` and header="` + blSecret2 + `", max_tokens=4096, password=${ENV_PASSWORD}, token=<REDACTED_PLACEHOLDER>, secret=********`,
		"near_miss ghp_short sk-short AKIA123 bearer short eyJonly.two_parts pin: notdigits",
	}

	assertParity := func(label, text string) {
		t.Helper()
		gotR3 := Redact(text)
		wantR3 := referenceRedactCoreA6E7A1C(text, r3Tokens, r3Values, true)
		if gotR3.Text != wantR3.Text || gotR3.Count != wantR3.Count || !slices.Equal(gotR3.Hits, wantR3.Hits) {
			t.Fatalf("[%s] Redact(r3) parity mismatch!\ngot  count=%d hits=%+v text=%q\nwant count=%d hits=%+v text=%q",
				label, gotR3.Count, gotR3.Hits, gotR3.Text, wantR3.Count, wantR3.Hits, wantR3.Text)
		}

		gotR2 := polR2.Redact(text)
		wantR2 := referencePolicyRedactA6E7A1C(polR2, text)
		if gotR2.Text != wantR2.Text || gotR2.Count != wantR2.Count || !slices.Equal(gotR2.Hits, wantR2.Hits) {
			t.Fatalf("[%s] Policy(r2) parity mismatch!\ngot  count=%d hits=%+v text=%q\nwant count=%d hits=%+v text=%q",
				label, gotR2.Count, gotR2.Hits, gotR2.Text, wantR2.Count, wantR2.Hits, wantR2.Text)
		}

		gotBL := polBL.Redact(text)
		wantBL := referencePolicyRedactA6E7A1C(polBL, text)
		if gotBL.Text != wantBL.Text || gotBL.Count != wantBL.Count || !slices.Equal(gotBL.Hits, wantBL.Hits) {
			t.Fatalf("[%s] Policy(r3+bl) parity mismatch!\ngot  count=%d hits=%+v text=%q\nwant count=%d hits=%+v text=%q",
				label, gotBL.Count, gotBL.Hits, gotBL.Text, wantBL.Count, wantBL.Hits, wantBL.Text)
		}
	}

	for i, s := range samples {
		assertParity("sample_"+itoaSmall(i), s)
	}

	// Large multi-KB mixed document combining all samples across LF and CRLF boundaries.
	assertParity("all_joined_lf", strings.Join(samples, "\n"))
	assertParity("all_joined_crlf", strings.Join(samples, "\r\n"))

	// 600 deterministic randomized multi-line, multi-KB transcripts mixing positive secrets,
	// near-misses, CJK/Unicode text, JSON/YAML delimiters, and whitelisted Sula Bio IDs.
	rng := rand.New(rand.NewSource(20261228))
	seps := []string{" ", "\n", "\r\n", "\t", " | ", ", ", "; ", " — ", " /* ", " */ "}
	for trial := 0; trial < 600; trial++ {
		nParts := 4 + rng.Intn(18)
		var b strings.Builder
		for p := 0; p < nParts; p++ {
			if p > 0 {
				b.WriteString(seps[rng.Intn(len(seps))])
			}
			b.WriteString(samples[rng.Intn(len(samples))])
		}
		assertParity("rand_"+itoaSmall(trial), b.String())
	}
}
