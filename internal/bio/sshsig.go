package bio

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"strings"
)

const (
	sshSigBegin         = "-----BEGIN SSH SIGNATURE-----"
	sshSigEnd           = "-----END SSH SIGNATURE-----"
	maxSSHSIGArmorBytes = 64 << 10
	maxSSHPubKeyBytes   = 16 << 10
)

// SSHKeyFingerprint computes the OpenSSH SHA256 fingerprint ("SHA256:<raw-b64>")
// from an authorized_keys public key line ("<keytype> <base64> [comment]").
func SSHKeyFingerprint(pubkeyLine string) (string, string, []byte, error) {
	if len(pubkeyLine) > maxSSHPubKeyBytes {
		return "", "", nil, fail(ErrBadSignature, "SSH public key line exceeds maximum length")
	}
	fields := strings.Fields(strings.TrimSpace(pubkeyLine))
	if len(fields) < 2 {
		return "", "", nil, fail(ErrBadSignature, "malformed SSH public key line")
	}
	keyType := fields[0]
	if keyType != "ssh-ed25519" && keyType != "sk-ssh-ed25519@openssh.com" {
		return "", "", nil, fail(ErrBadSignature, "unsupported SSH key type: "+keyType)
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return "", "", nil, fail(ErrBadSignature, "invalid base64 in SSH public key")
	}
	r := sshWireReader{b: blob}
	wireType, ok := r.readString()
	if !ok || string(wireType) != keyType {
		return "", "", nil, fail(ErrBadSignature, "SSH key blob type mismatch")
	}
	sum := sha256.Sum256(blob)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	return fp, keyType, blob, nil
}

// IsFIDOSSHPubKey reports whether pubkeyLine is a FIDO hardware-backed Ed25519 key.
func IsFIDOSSHPubKey(pubkeyLine string) bool {
	return strings.HasPrefix(strings.TrimSpace(pubkeyLine), "sk-ssh-ed25519@openssh.com ")
}

// VerifySSHSIG verifies an OpenSSH PROTOCOL.sshsig armored signature using pure
// Go standard library cryptography (Ed25519 + SHA-512/SHA-256 + SSH wire format),
// supporting both ssh-ed25519 and sk-ssh-ed25519@openssh.com.
func VerifySSHSIG(sigArmor string, payload []byte, expectedNamespace string, pubkeyLine string) error {
	if strings.TrimSpace(sigArmor) == "" || strings.TrimSpace(pubkeyLine) == "" || expectedNamespace == "" {
		return fail(ErrBadSignature, "missing signature, namespace, or public key")
	}
	_, keyType, expectedBlob, err := SSHKeyFingerprint(pubkeyLine)
	if err != nil {
		return err
	}

	rawBlob, err := decodeSSHSIGArmor(sigArmor)
	if err != nil {
		return err
	}
	r := sshWireReader{b: rawBlob}
	if len(r.b) < 6 || string(r.b[:6]) != "SSHSIG" {
		return fail(ErrBadSignature, "missing SSHSIG preamble")
	}
	r.b = r.b[6:]

	ver, ok := r.readUint32()
	if !ok || ver != 1 {
		return fail(ErrBadSignature, "unsupported SSHSIG version")
	}
	pubBlob, ok := r.readString()
	if !ok {
		return fail(ErrBadSignature, "truncated SSHSIG public key")
	}
	ns, ok := r.readString()
	if !ok {
		return fail(ErrBadSignature, "truncated SSHSIG namespace")
	}
	reserved, ok := r.readString()
	if !ok {
		return fail(ErrBadSignature, "truncated SSHSIG reserved")
	}
	hashAlg, ok := r.readString()
	if !ok {
		return fail(ErrBadSignature, "truncated SSHSIG hash algorithm")
	}
	sigBlob, ok := r.readString()
	if !ok || len(r.b) != 0 {
		return fail(ErrBadSignature, "truncated or trailing bytes in SSHSIG blob")
	}

	if string(ns) != expectedNamespace {
		return fail(ErrBadSignature, "SSHSIG namespace mismatch")
	}
	if !bytes.Equal(pubBlob, expectedBlob) {
		return fail(ErrBadSignature, "SSHSIG public key does not match authorized key")
	}

	var msgHash []byte
	switch string(hashAlg) {
	case "sha512":
		sum := sha512.Sum512(payload)
		msgHash = sum[:]
	case "sha256":
		sum := sha256.Sum256(payload)
		msgHash = sum[:]
	default:
		return fail(ErrBadSignature, "unsupported SSHSIG hash algorithm: "+string(hashAlg))
	}

	// Build signed data per OpenSSH PROTOCOL.sshsig:
	//   "SSHSIG" || string(namespace) || string(reserved) || string(hash_alg) || string(H(message))
	var signed bytes.Buffer
	signed.WriteString("SSHSIG")
	writeSSHString(&signed, ns)
	writeSSHString(&signed, reserved)
	writeSSHString(&signed, hashAlg)
	writeSSHString(&signed, msgHash)

	// Parse public key wire blob.
	pr := sshWireReader{b: pubBlob}
	pkType, ok := pr.readString()
	if !ok || string(pkType) != keyType {
		return fail(ErrBadSignature, "SSHSIG inner public key type mismatch")
	}
	pkBytes, ok := pr.readString()
	if !ok || len(pkBytes) != ed25519.PublicKeySize {
		return fail(ErrBadSignature, "invalid Ed25519 public key length")
	}
	var skApp []byte
	if keyType == "sk-ssh-ed25519@openssh.com" {
		skApp, ok = pr.readString()
		if !ok || len(skApp) == 0 {
			return fail(ErrBadSignature, "missing FIDO application string")
		}
	}
	if len(pr.b) != 0 {
		return fail(ErrBadSignature, "trailing bytes in SSH public key blob")
	}

	// Parse signature wire blob.
	sr := sshWireReader{b: sigBlob}
	sigType, ok := sr.readString()
	if !ok || string(sigType) != keyType {
		return fail(ErrBadSignature, "SSHSIG signature algorithm mismatch")
	}
	sigBytes, ok := sr.readString()
	if !ok || len(sigBytes) != ed25519.SignatureSize {
		return fail(ErrBadSignature, "invalid Ed25519 signature length")
	}

	verifyPayload := signed.Bytes()
	if keyType == "sk-ssh-ed25519@openssh.com" {
		flags, ok := sr.readByte()
		if !ok {
			return fail(ErrBadSignature, "truncated FIDO flags")
		}
		counter, ok := sr.readUint32()
		if !ok || len(sr.b) != 0 {
			return fail(ErrBadSignature, "truncated FIDO counter or trailing bytes")
		}
		// Per OpenSSH PROTOCOL.u2f, verify user presence flag (0x01) is set.
		if flags&0x01 == 0 {
			return fail(ErrBadSignature, "FIDO user-presence flag not set")
		}
		appHash := sha256.Sum256(skApp)
		dataHash := sha256.Sum256(verifyPayload)
		var fidoMsg bytes.Buffer
		fidoMsg.Write(appHash[:])
		fidoMsg.WriteByte(flags)
		_ = binary.Write(&fidoMsg, binary.BigEndian, counter)
		fidoMsg.Write(dataHash[:])
		verifyPayload = fidoMsg.Bytes()
	} else if len(sr.b) != 0 {
		return fail(ErrBadSignature, "trailing bytes in Ed25519 signature blob")
	}

	if !ed25519.Verify(ed25519.PublicKey(pkBytes), verifyPayload, sigBytes) {
		return fail(ErrBadSignature, "Ed25519 signature verification failed")
	}
	return nil
}

// SignSSHSIGEd25519 creates a standard OpenSSH SSHSIG armored signature for a
// given Ed25519 private key, payload, and namespace. Used in tests and offline tools.
func SignSSHSIGEd25519(priv ed25519.PrivateKey, payload []byte, namespace string) (sigArmor, pubkeyLine, fingerprint string) {
	pub := priv.Public().(ed25519.PublicKey)
	var pubBuf bytes.Buffer
	writeSSHString(&pubBuf, []byte("ssh-ed25519"))
	writeSSHString(&pubBuf, pub)
	pubBlob := pubBuf.Bytes()

	pubkeyLine = "ssh-ed25519 " + base64.StdEncoding.EncodeToString(pubBlob)
	fpSum := sha256.Sum256(pubBlob)
	fingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(fpSum[:])

	msgHash := sha512.Sum512(payload)
	var signed bytes.Buffer
	signed.WriteString("SSHSIG")
	writeSSHString(&signed, []byte(namespace))
	writeSSHString(&signed, nil)
	writeSSHString(&signed, []byte("sha512"))
	writeSSHString(&signed, msgHash[:])

	rawSig := ed25519.Sign(priv, signed.Bytes())
	var innerSig bytes.Buffer
	writeSSHString(&innerSig, []byte("ssh-ed25519"))
	writeSSHString(&innerSig, rawSig)

	var blob bytes.Buffer
	blob.WriteString("SSHSIG")
	_ = binary.Write(&blob, binary.BigEndian, uint32(1))
	writeSSHString(&blob, pubBlob)
	writeSSHString(&blob, []byte(namespace))
	writeSSHString(&blob, nil)
	writeSSHString(&blob, []byte("sha512"))
	writeSSHString(&blob, innerSig.Bytes())

	b64 := base64.StdEncoding.EncodeToString(blob.Bytes())
	var armor strings.Builder
	armor.WriteString(sshSigBegin)
	armor.WriteByte('\n')
	for i := 0; i < len(b64); i += 70 {
		end := min(i+70, len(b64))
		armor.WriteString(b64[i:end])
		armor.WriteByte('\n')
	}
	armor.WriteString(sshSigEnd)
	armor.WriteByte('\n')
	return armor.String(), pubkeyLine, fingerprint
}

func decodeSSHSIGArmor(armor string) ([]byte, error) {
	if len(armor) > maxSSHSIGArmorBytes {
		return nil, fail(ErrBadSignature, "SSHSIG armor exceeds maximum length")
	}
	norm := strings.ReplaceAll(armor, "\r\n", "\n")
	lines := strings.Split(strings.TrimSpace(norm), "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != sshSigBegin || strings.TrimSpace(lines[len(lines)-1]) != sshSigEnd {
		return nil, fail(ErrBadSignature, "malformed SSHSIG armor delimiters")
	}
	body := strings.Join(lines[1:len(lines)-1], "")
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, fail(ErrBadSignature, "invalid base64 in SSHSIG armor")
	}
	return raw, nil
}

type sshWireReader struct {
	b []byte
}

func (r *sshWireReader) readByte() (byte, bool) {
	if len(r.b) < 1 {
		return 0, false
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v, true
}

func (r *sshWireReader) readUint32() (uint32, bool) {
	if len(r.b) < 4 {
		return 0, false
	}
	v := binary.BigEndian.Uint32(r.b[:4])
	r.b = r.b[4:]
	return v, true
}

func (r *sshWireReader) readString() ([]byte, bool) {
	n, ok := r.readUint32()
	if !ok || uint64(n) > uint64(len(r.b)) {
		return nil, false
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out, true
}

func writeSSHString(buf *bytes.Buffer, b []byte) {
	_ = binary.Write(buf, binary.BigEndian, uint32(len(b)))
	buf.Write(b)
}
