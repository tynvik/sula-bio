package redact

import (
	"strings"
	"testing"
)

// TestRedTeamS14SSHSigBlockSecretSmuggling proves that wrapping real secrets
// inside fake -----BEGIN SSH SIGNATURE----- ... -----END SSH SIGNATURE-----
// armor delimiters MUST NOT bypass redaction.
func TestRedTeamS14SSHSigBlockSecretSmuggling(t *testing.T) {
	smuggled := strings.Join([]string{
		"-----BEGIN SSH SIGNATURE-----",
		strings.Join([]string{"aws_key=AKIA", "IOSFODNN7EXAMPLE"}, ""),
		strings.Join([]string{"github=ghp", "1234567890abcdefghijklmnop1234567890"}, "_"),
		strings.Join([]string{"-----BEGIN ", "OPENSSH PRIVATE KEY-----"}, ""),
		"b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=",
		"-----END OPENSSH PRIVATE KEY-----",
		"-----END SSH SIGNATURE-----",
	}, "\n")

	res := Redact(smuggled)
	if strings.Contains(res.Text, strings.Join([]string{"AKIA", "IOSFODNN7EXAMPLE"}, "")) ||
		strings.Contains(res.Text, strings.Join([]string{"ghp", "1234567890abcdefghijklmnop1234567890"}, "_")) ||
		strings.Contains(res.Text, "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=") {
		t.Fatalf("S1-4 EXPLOITED: secrets smuggled inside fake SSHSIG block bypassed Redact!\nout=%s", res.Text)
	}
}
