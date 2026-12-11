// Package trust implements Sula Bio Standard 1.0 cryptographic trust primitives:
// unified OpenSSH SSHSIG verification/signing across all 7 namespaces,
// the Controllers Threshold DAG with KERI pre-rotation, clockless honored-set
// key revocation, and hash-locked PrivateRoot/trust.json workspace trust.
package trust

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/safeexec"
)

// All 7 normative SSHSIG namespaces (SPEC-1.0 §2.3 & §8.1).
const (
	NamespaceEntry      = bio.SSHSIGNamespaceEntry
	NamespaceErasure    = bio.SSHSIGNamespaceErasure
	NamespaceLawEvent   = bio.SSHSIGNamespaceLawEvent
	NamespaceSession    = bio.SSHSIGNamespaceSession
	NamespaceController = bio.SSHSIGNamespaceController
	NamespaceBundle     = bio.SSHSIGNamespaceBundle
	NamespaceRelease    = bio.SSHSIGNamespaceRelease
)

// AllNamespaces lists all 7 normative Standard 1.0 SSHSIG namespaces in order.
var AllNamespaces = []string{
	NamespaceEntry,
	NamespaceErasure,
	NamespaceLawEvent,
	NamespaceSession,
	NamespaceController,
	NamespaceBundle,
	NamespaceRelease,
}

// ValidNamespace reports whether ns is one of the 7 normative Standard 1.0 SSHSIG namespaces.
func ValidNamespace(ns string) bool {
	for _, allowed := range AllNamespaces {
		if ns == allowed {
			return true
		}
	}
	return false
}

// SSHKeyFingerprint computes the OpenSSH SHA-256 fingerprint ("SHA256:<raw-b64>"),
// key type, and wire blob from an authorized_keys public key line.
func SSHKeyFingerprint(pubkeyLine string) (fp, keyType string, blob []byte, err error) {
	return bio.SSHKeyFingerprint(pubkeyLine)
}

// IsFIDOSSHPubKey reports whether pubkeyLine is a FIDO hardware-backed Ed25519 key.
func IsFIDOSSHPubKey(pubkeyLine string) bool {
	return bio.IsFIDOSSHPubKey(pubkeyLine)
}

// CheckFIDOGate enforces require_fido_for_laws: if requireFIDO is true, only
// sk-ssh-ed25519@openssh.com public keys are permitted (E_BAD_SIGNATURE otherwise).
func CheckFIDOGate(requireFIDO bool, pubkeyLine string) error {
	if requireFIDO && !IsFIDOSSHPubKey(pubkeyLine) {
		return &bio.Error{
			Code:    bio.ErrBadSignature,
			Message: "FIDO hardware key (sk-ssh-ed25519@openssh.com) required",
		}
	}
	return nil
}

// VerifySSHSIG verifies an OpenSSH PROTOCOL.sshsig armored signature using pure
// Go standard library cryptography (Ed25519 + SHA-512/SHA-256 + SSH wire format),
// supporting ssh-ed25519 and sk-ssh-ed25519@openssh.com across all 7 namespaces.
func VerifySSHSIG(sigArmor string, payload []byte, namespace, pubkeyLine string) error {
	if !ValidNamespace(namespace) {
		return &bio.Error{
			Code:    bio.ErrBadSignature,
			Message: fmt.Sprintf("unknown SSHSIG namespace %q", namespace),
		}
	}
	return bio.VerifySSHSIG(sigArmor, payload, namespace, pubkeyLine)
}

// SignSSHSIGEd25519 produces a standard OpenSSH SSHSIG armored signature from an
// Ed25519 private key. Intended for deterministic tests and offline key tooling;
// interactive signing delegates to ssh-keygen via SignWithSSHKeygen so private keys
// never enter sula-bio process memory.
func SignSSHSIGEd25519(priv ed25519.PrivateKey, payload []byte, namespace string) (sigArmor, pubkeyLine, fingerprint string, err error) {
	if !ValidNamespace(namespace) {
		return "", "", "", &bio.Error{
			Code:    bio.ErrBadSignature,
			Message: fmt.Sprintf("unknown SSHSIG namespace %q", namespace),
		}
	}
	sig, pub, fp := bio.SignSSHSIGEd25519(priv, payload, namespace)
	return sig, pub, fp, nil
}

// FormatEd25519SSHPubKey formats a raw 32-byte Ed25519 public key into standard
// OpenSSH authorized_keys wire format ("ssh-ed25519 <base64>[ comment]") and its
// OpenSSH "SHA256:<raw-b64>" fingerprint.
func FormatEd25519SSHPubKey(pub ed25519.PublicKey, comment string) (pubkeyLine, fingerprint string, err error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", "", &bio.Error{Code: bio.ErrBadSignature, Message: "invalid Ed25519 public key length"}
	}
	var buf bytes.Buffer
	writeSSHString(&buf, []byte("ssh-ed25519"))
	writeSSHString(&buf, pub)
	blob := buf.Bytes()
	pubkeyLine = "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
	if c := strings.TrimSpace(comment); c != "" {
		pubkeyLine += " " + c
	}
	sum := sha256.Sum256(blob)
	fingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	return pubkeyLine, fingerprint, nil
}

func writeSSHString(buf *bytes.Buffer, b []byte) {
	_ = binary.Write(buf, binary.BigEndian, uint32(len(b)))
	buf.Write(b)
}

// SignWithSSHKeygen signs payload in the given normative namespace by invoking
// system `ssh-keygen -Y sign` strictly through internal/safeexec. Private keys
// NEVER enter sula-bio process memory (supports ssh-agent and FIDO resident keys).
func SignWithSSHKeygen(ctx context.Context, runner safeexec.Runner, keyPath string, payload []byte, namespace string) (string, error) {
	if !ValidNamespace(namespace) {
		return "", &bio.Error{Code: bio.ErrBadSignature, Message: fmt.Sprintf("invalid SSHSIG namespace %q", namespace)}
	}
	absKey, err := filepath.Abs(strings.TrimSpace(keyPath))
	if err != nil {
		return "", &bio.Error{Code: bio.ErrInvalidRequest, Message: "invalid signing key path: " + err.Error()}
	}
	if runner == nil {
		runner = safeexec.SystemRunner{}
	}
	out, err := runner.Run(ctx, safeexec.Request{
		Op:        safeexec.OpSSHKeygenSign,
		Args:      []string{absKey, namespace},
		Stdin:     payload,
		Timeout:   10 * time.Second,
		MaxStdout: 64 << 10,
		MaxStderr: 16 << 10,
	})
	if err != nil || out.ExitCode != 0 {
		return "", &bio.Error{
			Code:    bio.ErrBadSignature,
			Message: fmt.Sprintf("ssh-keygen -Y sign failed (exit=%d): %s", out.ExitCode, strings.TrimSpace(out.Stderr)),
		}
	}
	sig := string(out.Stdout)
	if !strings.Contains(sig, "-----BEGIN SSH SIGNATURE-----") {
		return "", &bio.Error{Code: bio.ErrBadSignature, Message: "ssh-keygen produced malformed signature output"}
	}
	return sig, nil
}

// VerifyWithSSHKeygen cross-verifies an SSHSIG signature using system
// `ssh-keygen -Y verify` via internal/safeexec (used for interop tests and audits).
func VerifyWithSSHKeygen(ctx context.Context, runner safeexec.Runner, sigArmor string, payload []byte, namespace, pubkeyLine string) error {
	if !ValidNamespace(namespace) {
		return &bio.Error{Code: bio.ErrBadSignature, Message: fmt.Sprintf("invalid SSHSIG namespace %q", namespace)}
	}
	if strings.TrimSpace(sigArmor) == "" || strings.TrimSpace(pubkeyLine) == "" {
		return &bio.Error{Code: bio.ErrBadSignature, Message: "missing signature or public key"}
	}
	td, err := os.MkdirTemp("", "sula-bio-sshsig-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(td)

	allowedPath := filepath.Join(td, "allowed_signers")
	sigPath := filepath.Join(td, "payload.sig")
	if err := os.WriteFile(allowedPath, []byte("signer "+strings.TrimSpace(pubkeyLine)+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(sigPath, []byte(sigArmor), 0o600); err != nil {
		return err
	}
	if runner == nil {
		runner = safeexec.SystemRunner{}
	}
	out, err := runner.Run(ctx, safeexec.Request{
		Op:        safeexec.OpSSHKeygenVerify,
		Args:      []string{allowedPath, "signer", namespace, sigPath},
		Stdin:     payload,
		Timeout:   10 * time.Second,
		MaxStdout: 16 << 10,
		MaxStderr: 16 << 10,
	})
	if err != nil || out.ExitCode != 0 {
		return &bio.Error{
			Code:    bio.ErrBadSignature,
			Message: fmt.Sprintf("ssh-keygen -Y verify failed: %s", strings.TrimSpace(out.Stderr)),
		}
	}
	return nil
}

// FingerprintSlug converts an OpenSSH SHA-256 fingerprint ("SHA256:<base64>")
// into a deterministic, cross-platform safe filename stem for honored/<fp_slug>.txt.
func FingerprintSlug(fp string) string {
	return bio.FingerprintSlug(fp)
}
