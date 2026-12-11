package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// buildFIDOSeed constructs a syntactically valid sk-ssh-ed25519@openssh.com
// SSHSIG armor + pubkey line for fuzzing the FIDO verification code path.
func buildFIDOSeed(seedByte byte, payload []byte, ns string) (string, string) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	skApp := []byte("ssh:")

	var pubBuf bytes.Buffer
	writeSSHString(&pubBuf, []byte("sk-ssh-ed25519@openssh.com"))
	writeSSHString(&pubBuf, pub)
	writeSSHString(&pubBuf, skApp)
	pubBlob := pubBuf.Bytes()
	pubkeyLine := "sk-ssh-ed25519@openssh.com " + base64.StdEncoding.EncodeToString(pubBlob)

	msgHash := sha512.Sum512(payload)
	var signed bytes.Buffer
	signed.WriteString("SSHSIG")
	writeSSHString(&signed, []byte(ns))
	writeSSHString(&signed, nil)
	writeSSHString(&signed, []byte("sha512"))
	writeSSHString(&signed, msgHash[:])

	appHash := sha256.Sum256(skApp)
	dataHash := sha256.Sum256(signed.Bytes())
	var fidoMsg bytes.Buffer
	fidoMsg.Write(appHash[:])
	fidoMsg.WriteByte(0x01) // user presence
	_ = binary.Write(&fidoMsg, binary.BigEndian, uint32(7))
	fidoMsg.Write(dataHash[:])

	rawSig := ed25519.Sign(priv, fidoMsg.Bytes())
	var innerSig bytes.Buffer
	writeSSHString(&innerSig, []byte("sk-ssh-ed25519@openssh.com"))
	writeSSHString(&innerSig, rawSig)
	innerSig.WriteByte(0x01)
	_ = binary.Write(&innerSig, binary.BigEndian, uint32(7))

	var blob bytes.Buffer
	blob.WriteString("SSHSIG")
	_ = binary.Write(&blob, binary.BigEndian, uint32(1))
	writeSSHString(&blob, pubBlob)
	writeSSHString(&blob, []byte(ns))
	writeSSHString(&blob, nil)
	writeSSHString(&blob, []byte("sha512"))
	writeSSHString(&blob, innerSig.Bytes())

	armor := "-----BEGIN SSH SIGNATURE-----\n" + base64.StdEncoding.EncodeToString(blob.Bytes()) + "\n-----END SSH SIGNATURE-----\n"
	return armor, pubkeyLine
}

// FuzzVerifySSHSIG fuzzes the pure-stdlib OpenSSH SSHSIG wire-format parser
// and verifier across both ssh-ed25519 and sk-ssh-ed25519@openssh.com keys,
// ensuring arbitrary truncated or corrupted wire frames never panic or OOM.
func FuzzVerifySSHSIG(f *testing.F) {
	// Seed 1: valid standard ssh-ed25519 SSHSIG.
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize))
	payload := []byte("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if sig, pub, _, err := SignSSHSIGEd25519(priv, payload, NamespaceRelease); err == nil {
		f.Add(sig, payload, NamespaceRelease, pub)
	}

	// Seed 2: valid FIDO sk-ssh-ed25519@openssh.com SSHSIG.
	fidoSig, fidoPub := buildFIDOSeed(0x22, payload, NamespaceLawEvent)
	f.Add(fidoSig, payload, NamespaceLawEvent, fidoPub)

	// Seed 3: corrupted/truncated wire frames and malformed keys.
	f.Add("-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n", payload, NamespaceRelease, fidoPub)
	f.Add("-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAf////8=\n-----END SSH SIGNATURE-----\n", payload, NamespaceRelease, fidoPub)
	f.Add("not armor", []byte(""), "", "")
	f.Add("", payload, NamespaceEntry, "ssh-rsa AAAAB3NzaC1yc2E=")

	// Seed from spec/vectors/trust/vectors.json.
	vecPath := filepath.Join("..", "..", "spec", "vectors", "trust", "vectors.json")
	if raw, err := os.ReadFile(vecPath); err == nil {
		var vecs []struct {
			Input map[string]any `json:"input"`
		}
		if json.Unmarshal(raw, &vecs) == nil {
			for _, v := range vecs {
				sig, _ := v.Input["sig"].(string)
				ns, _ := v.Input["namespace"].(string)
				pub, _ := v.Input["pubkey"].(string)
				msg, _ := v.Input["payload"].(string)
				if sig != "" || pub != "" {
					f.Add(sig, []byte(msg), ns, pub)
				}
			}
		}
	}

	f.Fuzz(func(t *testing.T, sigArmor string, msg []byte, namespace string, pubkeyLine string) {
		if len(sigArmor) > 64<<10 || len(msg) > 64<<10 || len(pubkeyLine) > 16<<10 || len(namespace) > 1024 {
			return
		}
		_, _, _, _ = SSHKeyFingerprint(pubkeyLine)
		_ = IsFIDOSSHPubKey(pubkeyLine)
		_ = VerifySSHSIG(sigArmor, msg, namespace, pubkeyLine)
	})
}
