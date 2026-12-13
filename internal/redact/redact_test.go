package redact

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedactPrivateKeyAndTokens(t *testing.T) {
	input := strings.Join([]string{
		strings.Join([]string{"-----BEGIN ", "OPENSSH PRIVATE KEY-----"}, ""),
		"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ==",
		"-----END OPENSSH PRIVATE KEY-----",
		strings.Join([]string{"openai=sk", "proj", "1234567890abcdef1234567890abcdef"}, "-"),
		strings.Join([]string{"github=ghp", "1234567890abcdef1234567890abcdef1234"}, "_"),
		strings.Join([]string{"aws=AKIA", "IOSFODNN7EXAMPLE"}, ""),
		strings.Join([]string{"slack=xoxb", "123456789012", "abcdef"}, "-"),
		"auth: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"dsn=postgres://alice:superSecretPass99@db.internal:5432/app",
		"password=my-secret-pw",
		"max_tokens=4096",
	}, "\n")

	res := Redact(input)
	if res.Count < 8 {
		t.Fatalf("expected >=8 redactions, got %d (%+v)", res.Count, res.Hits)
	}
	mustContain := []string{
		"[REDACTED:private_key]",
		"[REDACTED:api_key]",
		"[REDACTED:github_token]",
		"[REDACTED:aws_key]",
		"[REDACTED:slack_token]",
		"[REDACTED:jwt]",
		"postgres://alice:[REDACTED:url_password]@db.internal:5432/app",
		"password=[REDACTED:credential]",
		"max_tokens=4096",
	}
	for _, want := range mustContain {
		if !strings.Contains(res.Text, want) {
			t.Errorf("redacted output missing %q\nOutput:\n%s", want, res.Text)
		}
	}

	mustNotContain := []string{
		"b3BlbnNzaC1rZXktdjE",
		"1234567890abcdef",
		strings.Join([]string{"AKIA", "IOSFODNN7EXAMPLE"}, ""),
		"superSecretPass99",
		"my-secret-pw",
	}
	for _, bad := range mustNotContain {
		if strings.Contains(res.Text, bad) {
			t.Errorf("redacted output still contains secret %q", bad)
		}
	}
}

func TestRedactIdempotentAndChineseLabels(t *testing.T) {
	in := "密码：hunter2secret 常规说明 max_tokens=1024"
	r1 := Redact(in)
	if r1.Count != 1 {
		t.Fatalf("expected 1 redaction, got %d: %s", r1.Count, r1.Text)
	}
	if strings.Contains(r1.Text, "hunter2secret") {
		t.Fatalf("secret not redacted: %s", r1.Text)
	}
	if !strings.Contains(r1.Text, "max_tokens=1024") {
		t.Fatalf("max_tokens should not be redacted: %s", r1.Text)
	}
	r2 := Redact(r1.Text)
	if r2.Count != 0 || r2.Text != r1.Text {
		t.Fatalf("expected idempotent second pass, got count=%d text=%q", r2.Count, r2.Text)
	}
}

func FuzzAssignedSecret(f *testing.F) {
	f.Add("two words")
	f.Add("$special-value")
	f.Fuzz(func(t *testing.T, s string) {
		if strings.ContainsAny(s, "\\\"\r\n") || strings.Contains(s, "[REDACTED") {
			return
		}
		r := Redact("SERVICE_PASSWORD=\"test-value " + s + "\"")
		if strings.Contains(r.Text, "test-value") {
			t.Fatal("credential remained")
		}
	})
}

func TestOpaqueIDs(t *testing.T) {
	v := strings.Repeat("a", 64) + " 12345678-1234-1234-1234-123456789abc"
	if Redact(v).Text != v {
		t.Fatal("opaque identifier changed")
	}
}

func TestBlocklistPunctuationSecrets(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cfg")
	bl := filepath.Join(dir, "blocklist")
	secretPunct := "my-secret!@#v2.key"
	secretPlain := "topsecretword"
	if err := AddBlockedToken(bl, secretPunct); err != nil {
		t.Fatalf("AddBlockedToken punctuation secret failed: %v", err)
	}
	if err := AddBlockedToken(bl, secretPlain); err != nil {
		t.Fatalf("AddBlockedToken plain secret failed: %v", err)
	}
	pol, err := LoadPolicy(bl)
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	res := pol.Redact(`use "` + secretPunct + `" and key=` + secretPlain + `, ok`)
	if strings.Contains(res.Text, secretPunct) || strings.Contains(res.Text, secretPlain) {
		t.Fatalf("secrets leaked after blocklist redaction: %q", res.Text)
	}
	if res.Count < 2 {
		t.Fatalf("expected >=2 blocklist hits, got %d (%q)", res.Count, res.Text)
	}
	_ = os.RemoveAll(dir)
}

func TestWP5GlobalRedactionAndSulaBioWhitelist(t *testing.T) {
	secrets := strings.Join([]string{
		strings.Join([]string{"-----BEGIN ", "PGP PRIVATE KEY BLOCK-----"}, ""),
		"lQOYBGX1234567890ABCDEF",
		"-----END PGP PRIVATE KEY BLOCK-----",
		strings.Join([]string{"stripe_live=sk", "live", "51AbCdEfGhIjKlMnOpQrStUv"}, "_"),
		strings.Join([]string{"stripe_test=sk", "test", "51AbCdEfGhIjKlMnOpQrStUv"}, "_"),
		strings.Join([]string{"stripe_rk=rk", "test", "51AbCdEfGhIjKlMnOpQrStUv"}, "_"),
		strings.Join([]string{"twilio=SK", "0123456789abcdef0123456789abcdef"}, ""),
		strings.Join([]string{"sendgrid=SG", "1234567890abcdefABCD", "1234567890abcdefABCDEFGHIJKL"}, "."),
		strings.Join([]string{"gcp=AIza", "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"}, ""),
		strings.Join([]string{`gcp_sa={"private_key":"-----BEGIN `, `PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG\n-----END PRIVATE KEY-----"}`}, ""),
		strings.Join([]string{"azure=DefaultEndpointsProtocol=https;AccountName=myacct;AccountKey=", "abcDEF1234567890+/ghijKLMN0123456789==;EndpointSuffix=core.windows.net"}, ""),
		"azure_sas=https://acct.blob.core.windows.net/c/b?sv=2023&sig=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789%3D",
		strings.Join([]string{"discord=MTIzNDU2Nzg5MDEyMzQ1Njc4", "GhIjKl", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"}, "."),
		strings.Join([]string{"slack_hook=https://hooks.slack.com", "services", "T00000001", "B00000002", "XXXXXXXXXXXXXXXXXXXXXXXX"}, "/"),
		"entropy_tok=a9K7mP2qR8vX4zB1nC6wF3yH5jL0tD9sE2uG4kN8pQ",
	}, "\n")

	res := Redact(secrets)
	leaked := []string{
		"lQOYBGX1234567890ABCDEF",
		"51AbCdEfGhIjKlMnOpQrStUv",
		strings.Join([]string{"SK", "0123456789abcdef0123456789abcdef"}, ""),
		strings.Join([]string{"SG", "1234567890abcdefABCD"}, "."),
		strings.Join([]string{"AIza", "SyDaGmWKa4JsXZ"}, ""),
		"MIIEvQIBADANBgkqhkiG",
		"abcDEF1234567890+/ghijKLMN0123456789==",
		"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789%3D",
		strings.Join([]string{"MTIzNDU2Nzg5MDEyMzQ1Njc4", "GhIjKl"}, "."),
		"XXXXXXXXXXXXXXXXXXXXXXXX",
		"a9K7mP2qR8vX4zB1nC6wF3yH5jL0tD9sE2uG4kN8pQ",
	}
	for _, s := range leaked {
		if strings.Contains(res.Text, s) {
			t.Errorf("secret leaked: %q\nredacted:\n%s", s, res.Text)
		}
	}

	// Verify Sula Bio canonical identifiers & SSH public keys/SSHSIG blocks are NEVER corrupted!
	safeText := strings.Join([]string{
		"digest=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"bare=" + strings.Repeat("9a", 32),
		"entry=k-" + strings.Repeat("ab", 32),
		"turn=sk-" + strings.Repeat("cd", 32),
		"eid=e2abcdefghijklmnopqrstuvwxyz234567",
		"law=L-abcdefgh23",
		"rev=lr4:0123456789abcdef",
		"fp=SHA256:x2E3b4zE2/TUxgrd5SbJuNZUO8jI3NkoHnYjewcq5tw",
		"pub=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPXn/U55CAjnLog7SR1LE9CdZ5mKzuzv731q7N9CdimU ctrl_a@example.invalid",
	}, "\n")
	safeRes := Redact(safeText)
	if safeRes.Count != 0 || safeRes.Text != safeText {
		t.Fatalf("whitelisted Sula Bio identifiers were corrupted!\ncount=%d hits=%+v\ngot:\n%s\nwant:\n%s", safeRes.Count, safeRes.Hits, safeRes.Text, safeText)
	}
}

func TestRedactNeverExemptsHighEntropyByPathAppearance(t *testing.T) {
	// Security invariant (S0-2): an unknown-prefix high-entropy secret MUST be redacted
	// regardless of whether it appears standalone, inside a raw Windows path, inside a
	// JSON-escaped Windows path, or inside free text (no global path-appearance bypass).
	sentinel := "a9K7mP2qR8vX4zB1nC6wF3yH5jL0tD9sE2uG4kN8pQ"
	samples := []struct {
		name string
		text string
	}{
		{"standalone", sentinel},
		{"raw_windows_path", `C:\Users\alice\proj\` + sentinel + `\notes.txt`},
		{"json_windows_path", `{"cwd":"C:\\Users\\alice\\` + sentinel + `\\repo"}`},
		{"json_newline_text", `{"note":"prefix\n` + sentinel + `\nsuffix"}`},
		{"known_prefix_in_path", strings.Join([]string{`C:\Users\alice\sk`, `proj`, `1234567890abcdef1234567890abcdef\file.txt`}, "-")},
	}
	for _, sc := range samples {
		res := Redact(sc.text)
		if res.Count == 0 || strings.Contains(res.Text, sentinel) || strings.Contains(res.Text, strings.Join([]string{"sk", "proj", "1234567890abcdef"}, "-")) {
			t.Fatalf("[%s] high-entropy/credential secret leaked in redacted output: %+v", sc.name, res)
		}
	}

	// Normal short Windows paths without high-entropy segments remain uncorrupted.
	normalWinPath := `C:\Users\runner\AppData\Local\Temp\sb-fd-001\home\.claude\projects\p1\ok.jsonl`
	if res := Redact(normalWinPath); res.Count != 0 || res.Text != normalWinPath {
		t.Fatalf("normal Windows path unexpectedly altered: %+v", res)
	}
}
