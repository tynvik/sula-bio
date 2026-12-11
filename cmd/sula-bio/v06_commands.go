package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
	"github.com/tynvik/sula-bio/internal/upgrade"
)

func (c *cli) cmdUpgrade(args []string) (any, error) {
	fs := c.flags("upgrade")
	checkOnly := fs.Bool("check", false, "check for updates without writing to disk")
	manifestURL := fs.String("url", "", "release manifest URL (default https://bio.sula.page/releases/latest.json or $SULA_BIO_UPGRADE_URL)")
	target := fs.String("target", "", "binary path to replace (default current executable)")
	pubkey := fs.String("pubkey", "", "OpenSSH/Ed25519 public key override (defaults to embedded official release root key)")
	insecureSkipSig := fs.Bool("insecure-skip-signature", false, "bypass cryptographic SSHSIG manifest verification (emits stderr warning)")
	force := fs.Bool("force", false, "reinstall even if current version is already up to date")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	timeout := c.g.timeout
	if !c.g.timeoutSet {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(c.ctx, timeout)
	defer cancel()

	curSeq, _ := strconv.ParseInt(strings.TrimSpace(releaseSeq), 10, 64)
	res, err := upgrade.Run(ctx, upgrade.Options{
		CurrentVersion:        version,
		CurrentReleaseSeq:     curSeq,
		ManifestURL:           *manifestURL,
		TargetPath:            *target,
		PublicKey:             *pubkey,
		InsecureSkipSignature: *insecureSkipSig,
		CheckOnly:             *checkOnly,
		Force:                 *force,
		Stderr:                c.stderr,
	})
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	switch res.Status {
	case "up_to_date":
		fmt.Fprintf(&b, "sula-bio %s is up to date (latest %s, platform %s)\n", res.CurrentVersion, res.LatestVersion, res.Platform)
	case "upgrade_available":
		fmt.Fprintf(&b, "upgrade available: %s -> %s (%s, %d bytes, sha256=%s)\n", res.CurrentVersion, res.LatestVersion, res.Platform, res.Size, res.SHA256)
	case "upgraded":
		sigNote := "sha256 + static buildinfo verified"
		if res.SignatureVerified {
			sigNote = fmt.Sprintf("sshsig (%s) + sha256 + static buildinfo verified", res.Signer)
		}
		fmt.Fprintf(&b, "upgraded %s: %s -> %s (%s, %s)\n", res.TargetPath, res.CurrentVersion, res.LatestVersion, res.Platform, sigNote)
	}
	return humanText{b.String(), res}, nil
}

func (c *cli) cmdReleaseManifest(args []string) (any, error) {
	fs := c.flags("release-manifest")
	distDir := fs.String("dist", "dist", "directory containing sula-bio-<os>-<arch> binaries")
	ver := fs.String("version", "", "release version (e.g. 0.6.0)")
	tag := fs.String("tag", "", "git release tag (default v<version>)")
	baseURL := fs.String("base-url", "https://bio.sula.page/releases/latest", "base download URL for binaries")
	channel := fs.String("channel", upgrade.DefaultChannel, "release channel")
	seq := fs.Int64("release-seq", 1, "monotonic release sequence number")
	nextDigest := fs.String("next-digest", "", "pre-rotation next_digest (sha256:<64hex>)")
	outPath := fs.String("out", "", "output manifest file path (default stdout)")
	signKey := fs.String("sign-key", "", "Ed25519 private key file to sign the manifest")
	keyID := fs.String("key-id", "", "optional key_id override when signing")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(*ver) == "" {
		return nil, usage("usage: sula-bio release-manifest --dist DIR --version V --base-url URL --out FILE [--sign-key KEYFILE]")
	}
	var priv ed25519.PrivateKey
	if strings.TrimSpace(*signKey) != "" {
		var err error
		priv, err = upgrade.ReadPrivateKeyFile(*signKey)
		if err != nil {
			return nil, err
		}
	}
	m, err := upgrade.BuildManifest(upgrade.BuildManifestOptions{
		DistDir:    *distDir,
		Version:    *ver,
		Tag:        *tag,
		BaseURL:    *baseURL,
		Channel:    *channel,
		ReleaseSeq: *seq,
		NextDigest: *nextDigest,
		PrivateKey: priv,
		KeyID:      *keyID,
	})
	if err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if strings.TrimSpace(*outPath) == "" || *outPath == "-" {
		return humanText{string(raw), m}, nil
	}
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		return nil, err
	}
	if err := store.WriteFileAtomic(*outPath, raw, 0o644); err != nil {
		return nil, err
	}
	sigState := "unsigned"
	if m.Sig != "" {
		sigState = "signed:" + m.Signer
	}
	text := fmt.Sprintf("wrote %s (%s %s, %d platforms, %s)\n", *outPath, m.Format, m.Tag, len(m.Platforms), sigState)
	return humanText{text, m}, nil
}

func (c *cli) cmdReleaseKeygen(args []string) (any, error) {
	fs := c.flags("release-keygen")
	outPriv := fs.String("out-private", "", "path to write Ed25519 private seed (mode 0600)")
	outPub := fs.String("out-public", "", "optional path to write Ed25519 public key hex (mode 0644)")
	force := fs.Bool("force", false, "overwrite existing key files")
	if err := c.parse(fs, args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(*outPriv) == "" {
		return nil, usage("usage: sula-bio release-keygen --out-private FILE [--out-public FILE] [--force]")
	}
	if !*force {
		if _, err := os.Stat(*outPriv); err == nil {
			return nil, usage("refusing to overwrite existing private key %s without --force", *outPriv)
		}
	}
	pub, priv, keyID, err := upgrade.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(*outPriv), 0o700); err != nil {
		return nil, err
	}
	seedHex := hex.EncodeToString(priv.Seed()) + "\n"
	if err := store.WriteFileAtomic(*outPriv, []byte(seedHex), 0o600); err != nil {
		return nil, err
	}
	pubHex := hex.EncodeToString(pub)
	if strings.TrimSpace(*outPub) != "" {
		if err := os.MkdirAll(filepath.Dir(*outPub), 0o755); err != nil {
			return nil, err
		}
		if err := store.WriteFileAtomic(*outPub, []byte(pubHex+"\n"), 0o644); err != nil {
			return nil, err
		}
	}
	payload := map[string]any{
		"ok":           true,
		"key_id":       keyID,
		"public_key":   pubHex,
		"private_path": *outPriv,
		"public_path":  *outPub,
	}
	text := fmt.Sprintf("generated Ed25519 release key %s\nprivate: %s (0600)\npublic:  %s\n", keyID, *outPriv, pubHex)
	return humanText{text, payload}, nil
}
