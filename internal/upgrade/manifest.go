// Package upgrade implements Standard 1.0 SSHSIG-signed release manifests
// (sula-bio/release@1), zero-execution static binary verification, and
// atomic cross-platform self-upgrade using only the Go standard library.
package upgrade

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/trust"
)

const (
	ManifestFormat      = "sula-bio/release@1"
	DefaultManifestURL  = "https://bio.sula.page/releases/latest.json"
	DefaultChannel      = "stable"
	DefaultModulePath   = "github.com/tynvik/sula-bio"
	MaxManifestBytes    = 1 << 20  // 1 MiB
	MaxBinaryBytes      = 64 << 20 // 64 MiB
	DefaultExpiryWindow = 90 * 24 * time.Hour

	// EmbeddedReleaseRootPubKey is the pinned official Sula Bio release root
	// OpenSSH Ed25519 public key (SPEC-1.0 §9.5). Never empty in production builds.
	EmbeddedReleaseRootPubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIKRTNZcso0vaUDi2pbycxXhSyMg+J4elcSdjGj/cf/w release-root@sula-bio.org"

	// EmbeddedReleaseNextDigest is the KERI pre-rotation commitment for the
	// next official release signing key set (SPEC-1.0 §9.5).
	EmbeddedReleaseNextDigest = "sha256:a4f0bf67963413fac204aa5eb3741abb795f021ad639d66562aee75acba33308"
)

// ReleasePlatforms lists the standard CGO_ENABLED=0 release targets.
var ReleasePlatforms = []string{
	"darwin/arm64",
	"darwin/amd64",
	"linux/amd64",
	"linux/arm64",
	"linux/riscv64",
	"windows/amd64",
	"windows/arm64",
	"freebsd/amd64",
	"openbsd/amd64",
	"netbsd/amd64",
}

// PlatformArtifact describes one platform binary inside a sula-bio/release@1 manifest.
type PlatformArtifact struct {
	Filename string `json:"filename"`
	URL      string `json:"url"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"` // "sha256:<64hex>"
}

// Manifest is the SSHSIG-signed Standard 1.0 release descriptor (SPEC-1.0 §9.5).
type Manifest struct {
	Format     string                      `json:"format"`
	Crit       []string                    `json:"crit,omitempty"`
	ReleaseSeq int64                       `json:"release_seq"`
	Expires    string                      `json:"expires"`
	Version    string                      `json:"version"`
	Tag        string                      `json:"tag"`
	ReleasedAt string                      `json:"released_at,omitempty"`
	Channel    string                      `json:"channel"`
	Platforms  map[string]PlatformArtifact `json:"platforms"`
	NextDigest string                      `json:"next_digest"`
	Signer     string                      `json:"signer,omitempty"` // "SHA256:<fp>"
	Sig        string                      `json:"sig,omitempty"`    // SSHSIG armor (sula-bio-release@1)

	// rawObj preserves the parsed Restricted JCS object (including unknown
	// non-critical fields per SPEC-1.0 §4.3) when decoded via ParseManifestBytes.
	rawObj map[string]any
}

// BuildManifestOptions configures generation of a sula-bio/release@1 manifest.
type BuildManifestOptions struct {
	DistDir    string
	Version    string
	Tag        string
	BaseURL    string
	Channel    string
	ReleaseSeq int64
	ReleasedAt time.Time
	Expires    time.Time
	NextDigest string
	PrivateKey ed25519.PrivateKey
	KeyID      string
}

func upgradeError(code, msg string) *bio.Error {
	return &bio.Error{Code: code, Message: msg}
}

// ValidateURL enforces HTTPS for all remote upgrade URLs and allows plain HTTP
// strictly for local loopback addresses (127.0.0.1, localhost, [::1]).
func ValidateURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return upgradeError(bio.ErrInsecureUpgradeURL, "upgrade URL is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return upgradeError(bio.ErrInsecureUpgradeURL, fmt.Sprintf("invalid upgrade URL %q", raw))
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		return nil
	case "http":
		host := strings.ToLower(u.Hostname())
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return upgradeError(bio.ErrInsecureUpgradeURL, fmt.Sprintf("plaintext http upgrade URL %q is forbidden (only https or loopback is allowed)", raw))
	default:
		return upgradeError(bio.ErrInsecureUpgradeURL, fmt.Sprintf("unsupported upgrade URL scheme %q", u.Scheme))
	}
}

func validateRawCrit(obj map[string]any) error {
	rawCrit, hasCrit := obj["crit"]
	if !hasCrit {
		return nil
	}
	arr, ok := rawCrit.([]any)
	if !ok {
		return upgradeError(bio.ErrUnsupportedCrit, "release manifest crit must be a JSON array")
	}
	if len(arr) > 0 {
		return upgradeError(bio.ErrUnsupportedCrit, fmt.Sprintf("unsupported critical extension in release manifest: %v", arr))
	}
	return nil
}

func isSafeArtifactFilename(name string) bool {
	if name == "" || strings.Contains(name, "..") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// ParseManifestBytes parses a raw sula-bio/release@1 JSON document under
// Restricted JCS rules, enforces crit (§4.3), and preserves unknown non-critical
// fields verbatim for ManifestDigest verification.
func ParseManifestBytes(raw []byte) (Manifest, error) {
	if len(raw) > MaxManifestBytes {
		return Manifest{}, upgradeError(bio.ErrInvalidManifest, "manifest exceeds 1 MiB limit")
	}
	val, err := bio.ParseStrictJCS(raw, true)
	if err != nil {
		return Manifest{}, upgradeError(bio.ErrInvalidManifest, fmt.Sprintf("manifest violates Restricted JCS: %v", err))
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return Manifest{}, upgradeError(bio.ErrInvalidManifest, "manifest must be a JSON object")
	}
	if err := validateRawCrit(obj); err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, upgradeError(bio.ErrInvalidManifest, fmt.Sprintf("decode manifest JSON: %v", err))
	}
	m.rawObj = obj
	return m, nil
}

// VerifyManifestBytes parses raw sula-bio/release@1 JSON bytes (enforcing
// Restricted JCS, crit, and unknown-field preservation) and verifies its
// SSHSIG signature against pubkeyLine.
func VerifyManifestBytes(raw []byte, pubkeyLine string) (Manifest, error) {
	m, err := ParseManifestBytes(raw)
	if err != nil {
		return Manifest{}, err
	}
	if err := VerifyManifestSSHSIG(m, pubkeyLine); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// ManifestDigest computes the normative SPEC-1.0 §2.3 & §9.5 release manifest digest:
//
//	"sha256:" || hex(SHA-256(F("sula-bio/release@1", JCS(release_manifest_env))))
//
// Both "signer" and "sig" are excluded from the signed envelope so the digest
// covers the manifest payload (preserving all unknown non-critical fields when
// decoded from raw JSON bytes via ParseManifestBytes).
func ManifestDigest(m Manifest) (string, error) {
	if m.rawObj != nil {
		env := make(map[string]any, len(m.rawObj))
		for k, v := range m.rawObj {
			if k == "sig" || k == "signer" {
				continue
			}
			env[k] = v
		}
		jcsBytes, err := bio.MarshalJCS(env, true)
		if err != nil {
			return "", err
		}
		return bio.DomainSHA256Digest(bio.DomainRelease, jcsBytes), nil
	}
	plats := make(map[string]any, len(m.Platforms))
	for k, art := range m.Platforms {
		plats[k] = map[string]any{
			"filename": art.Filename,
			"sha256":   art.SHA256,
			"size":     art.Size,
			"url":      art.URL,
		}
	}
	env := map[string]any{
		"channel":     m.Channel,
		"expires":     m.Expires,
		"format":      m.Format,
		"next_digest": m.NextDigest,
		"platforms":   plats,
		"release_seq": m.ReleaseSeq,
		"tag":         m.Tag,
		"version":     m.Version,
	}
	if len(m.Crit) > 0 {
		critAny := make([]any, len(m.Crit))
		for i, c := range m.Crit {
			critAny[i] = c
		}
		env["crit"] = critAny
	}
	if m.ReleasedAt != "" {
		env["released_at"] = m.ReleasedAt
	}
	jcsBytes, err := bio.MarshalJCS(env, true)
	if err != nil {
		return "", err
	}
	return bio.DomainSHA256Digest(bio.DomainRelease, jcsBytes), nil
}

// KeyIDFromPublicKey returns the OpenSSH SHA-256 fingerprint for an Ed25519 public key.
func KeyIDFromPublicKey(pub ed25519.PublicKey) string {
	_, fp, err := trust.FormatEd25519SSHPubKey(pub, "")
	if err != nil {
		sum := sha256.Sum256(pub)
		return "ed25519-" + hex.EncodeToString(sum[:8])
	}
	return fp
}

// GenerateKeyPair generates a fresh Ed25519 key pair for signing release manifests.
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	return pub, priv, KeyIDFromPublicKey(pub), nil
}

// ParseSSHPublicKey normalizes either an OpenSSH public key line ("ssh-ed25519 ..."
// or "sk-ssh-ed25519@openssh.com ...") OR a raw Ed25519 public key (hex/base64/PEM)
// into a canonical OpenSSH public key line for SSHSIG verification.
func ParseSSHPublicKey(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", upgradeError(bio.ErrBadSignature, "empty release public key")
	}
	if strings.HasPrefix(s, "ssh-ed25519 ") || strings.HasPrefix(s, "sk-ssh-ed25519@openssh.com ") {
		if _, _, _, err := trust.SSHKeyFingerprint(s); err != nil {
			return "", err
		}
		return s, nil
	}
	pub, err := ParsePublicKey(s)
	if err != nil {
		return "", err
	}
	line, _, err := trust.FormatEd25519SSHPubKey(pub, "")
	return line, err
}

// ParsePublicKey parses an Ed25519 public key encoded as 64-char hex, base64, or PEM.
func ParsePublicKey(raw string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, upgradeError(bio.ErrBadSignature, "empty Ed25519 public key")
	}
	if strings.Contains(s, "BEGIN PUBLIC KEY") {
		block, _ := pem.Decode([]byte(s))
		if block == nil {
			return nil, upgradeError(bio.ErrBadSignature, "invalid PEM public key")
		}
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, upgradeError(bio.ErrBadSignature, "parse PEM public key: "+err.Error())
		}
		pub, ok := k.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return nil, upgradeError(bio.ErrBadSignature, "PEM key is not an Ed25519 public key")
		}
		return pub, nil
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	return nil, upgradeError(bio.ErrBadSignature, "invalid Ed25519 public key encoding (expected OpenSSH pubkey, 64-char hex, base64, or PEM)")
}

// ReadPrivateKeyFile loads an Ed25519 private key from disk (hex seed, hex private key, base64, or PKCS8 PEM).
func ReadPrivateKeyFile(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := strings.TrimSpace(string(raw))
	if strings.Contains(s, "BEGIN PRIVATE KEY") {
		block, _ := pem.Decode([]byte(s))
		if block == nil {
			return nil, upgradeError(bio.ErrInvalidRequest, "invalid PEM private key")
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, upgradeError(bio.ErrInvalidRequest, "parse PKCS8 private key: "+err.Error())
		}
		priv, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, upgradeError(bio.ErrInvalidRequest, "PEM key is not an Ed25519 private key")
		}
		return priv, nil
	}
	if b, err := hex.DecodeString(s); err == nil {
		switch len(b) {
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(b), nil
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(b), nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			switch len(b) {
			case ed25519.SeedSize:
				return ed25519.NewKeyFromSeed(b), nil
			case ed25519.PrivateKeySize:
				return ed25519.PrivateKey(b), nil
			}
		}
	}
	return nil, upgradeError(bio.ErrInvalidRequest, "invalid Ed25519 private key file (expected hex seed/key, base64, or PKCS8 PEM)")
}

// SignManifest attaches Signer and an SSHSIG signature (namespace sula-bio-release@1)
// over ManifestDigest(*m).
func SignManifest(m *Manifest, priv ed25519.PrivateKey, _ string) error {
	if len(priv) != ed25519.PrivateKeySize {
		return upgradeError(bio.ErrInvalidRequest, "invalid Ed25519 private key length")
	}
	pub := priv.Public().(ed25519.PublicKey)
	_, fp, err := trust.FormatEd25519SSHPubKey(pub, "")
	if err != nil {
		return err
	}
	m.Signer = fp
	digest, err := ManifestDigest(*m)
	if err != nil {
		return err
	}
	sig, _, _, err := trust.SignSSHSIGEd25519(priv, []byte(digest), trust.NamespaceRelease)
	if err != nil {
		return err
	}
	m.Sig = sig
	return nil
}

// SignManifestWithSSHKeygen signs m using system `ssh-keygen -Y sign` via safeexec
// (private key never enters sula-bio process memory).
func SignManifestWithSSHKeygen(ctx context.Context, runner safeexec.Runner, m *Manifest, keyPath, pubkeyLine string) error {
	fp, _, _, err := trust.SSHKeyFingerprint(pubkeyLine)
	if err != nil {
		return err
	}
	m.Signer = fp
	digest, err := ManifestDigest(*m)
	if err != nil {
		return err
	}
	sig, err := trust.SignWithSSHKeygen(ctx, runner, keyPath, []byte(digest), trust.NamespaceRelease)
	if err != nil {
		return err
	}
	m.Sig = sig
	return nil
}

// VerifyManifestSSHSIG verifies m.Sig against pubkeyLine in namespace sula-bio-release@1.
func VerifyManifestSSHSIG(m Manifest, pubkeyLine string) error {
	if strings.TrimSpace(m.Sig) == "" {
		return upgradeError(bio.ErrBadSignature, "release manifest is unsigned (missing SSHSIG sig)")
	}
	normPub, err := ParseSSHPublicKey(pubkeyLine)
	if err != nil {
		return err
	}
	fp, _, _, err := trust.SSHKeyFingerprint(normPub)
	if err != nil {
		return err
	}
	if m.Signer != "" && m.Signer != fp {
		return upgradeError(bio.ErrBadSignature, fmt.Sprintf("manifest signer %s does not match trusted root key %s", m.Signer, fp))
	}
	digest, err := ManifestDigest(m)
	if err != nil {
		return upgradeError(bio.ErrBadSignature, err.Error())
	}
	return trust.VerifySSHSIG(m.Sig, []byte(digest), trust.NamespaceRelease, normPub)
}

// VerifyManifestSignature verifies m.Sig against a raw Ed25519 public key.
func VerifyManifestSignature(m Manifest, pub ed25519.PublicKey) error {
	line, _, err := trust.FormatEd25519SSHPubKey(pub, "")
	if err != nil {
		return err
	}
	return VerifyManifestSSHSIG(m, line)
}

// NormalizeVersion strips a leading "v" prefix and trims whitespace.
func NormalizeVersion(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

// BuildManifest scans distDir for platform binaries, computes sizes and
// "sha256:<64hex>" checksums, builds a sula-bio/release@1 manifest, and
// optionally signs it with SSHSIG.
func BuildManifest(opts BuildManifestOptions) (Manifest, error) {
	if strings.TrimSpace(opts.DistDir) == "" {
		return Manifest{}, upgradeError(bio.ErrInvalidRequest, "dist directory is required")
	}
	ver := NormalizeVersion(opts.Version)
	if ver == "" {
		return Manifest{}, upgradeError(bio.ErrInvalidRequest, "version is required")
	}
	tag := strings.TrimSpace(opts.Tag)
	if tag == "" {
		tag = "v" + ver
	}
	baseURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if baseURL == "" {
		return Manifest{}, upgradeError(bio.ErrInvalidRequest, "base URL is required")
	}
	if err := ValidateURL(baseURL); err != nil {
		return Manifest{}, err
	}
	channel := strings.TrimSpace(opts.Channel)
	if channel == "" {
		channel = DefaultChannel
	}
	ts := opts.ReleasedAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	exp := opts.Expires
	if exp.IsZero() {
		exp = ts.Add(DefaultExpiryWindow)
	}
	seq := opts.ReleaseSeq
	if seq < 0 {
		return Manifest{}, upgradeError(bio.ErrInvalidRequest, fmt.Sprintf("release_seq must be positive, got %d", seq))
	}
	if seq == 0 {
		seq = 1
	}
	nextDigest := strings.TrimSpace(opts.NextDigest)
	if nextDigest == "" {
		nextDigest = EmbeddedReleaseNextDigest
	}

	platforms := make(map[string]PlatformArtifact, len(ReleasePlatforms))
	for _, plat := range ReleasePlatforms {
		osName, archName, _ := strings.Cut(plat, "/")
		filename := fmt.Sprintf("sula-bio-%s-%s", osName, archName)
		if osName == "windows" {
			if _, err := os.Stat(filepath.Join(opts.DistDir, filename+".exe")); err == nil {
				filename += ".exe"
			}
		}
		fullPath := filepath.Join(opts.DistDir, filename)
		size, sum, err := hashRegularFile(fullPath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return Manifest{}, err
		}
		platforms[plat] = PlatformArtifact{
			Filename: filename,
			URL:      baseURL + "/" + filename,
			Size:     size,
			SHA256:   "sha256:" + sum,
		}
	}
	if len(platforms) == 0 {
		return Manifest{}, upgradeError(bio.ErrInvalidRequest, fmt.Sprintf("no release binaries found in %s", opts.DistDir))
	}

	m := Manifest{
		Format:     ManifestFormat,
		ReleaseSeq: seq,
		Expires:    exp.UTC().Format(time.RFC3339),
		Version:    ver,
		Tag:        tag,
		ReleasedAt: ts.UTC().Format(time.RFC3339),
		Channel:    channel,
		Platforms:  platforms,
		NextDigest: nextDigest,
	}
	if len(opts.PrivateKey) > 0 {
		if err := SignManifest(&m, opts.PrivateKey, opts.KeyID); err != nil {
			return Manifest{}, err
		}
	}
	return m, nil
}

func hashRegularFile(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, "", err
	}
	if !st.Mode().IsRegular() {
		return 0, "", fmt.Errorf("%s is not a regular file", path)
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// ValidateManifest checks schema invariants and expiry against current UTC time.
func ValidateManifest(m Manifest) error {
	return ValidateManifestAt(m, 0, time.Now().UTC())
}

// ValidateManifestAt checks schema invariants, crit extension safety (§4.3),
// rollback protection (release_seq < currentReleaseSeq rejected; equal
// release_seq is verified against current version in upgrade.Run), and expiry
// freeze protection (now < expires) per SPEC-1.0 §9.5.
func ValidateManifestAt(m Manifest, currentReleaseSeq int64, now time.Time) error {
	if m.rawObj != nil {
		if err := validateRawCrit(m.rawObj); err != nil {
			return err
		}
	}
	if len(m.Crit) > 0 {
		return upgradeError(bio.ErrUnsupportedCrit, fmt.Sprintf("unsupported critical extension in release manifest: %v", m.Crit))
	}
	if m.Format != ManifestFormat {
		return upgradeError(bio.ErrInvalidManifest, fmt.Sprintf("unexpected manifest format %q (want %q)", m.Format, ManifestFormat))
	}
	if NormalizeVersion(m.Version) == "" {
		return upgradeError(bio.ErrInvalidManifest, "manifest version is empty")
	}
	if m.ReleaseSeq <= 0 {
		return upgradeError(bio.ErrInvalidManifest, fmt.Sprintf("manifest release_seq must be positive (got %d)", m.ReleaseSeq))
	}
	if currentReleaseSeq > 0 && m.ReleaseSeq < currentReleaseSeq {
		return upgradeError(bio.ErrInvalidManifest, fmt.Sprintf("rollback rejected: manifest release_seq %d < current %d", m.ReleaseSeq, currentReleaseSeq))
	}
	if strings.TrimSpace(m.Expires) == "" || !strings.HasSuffix(m.Expires, "Z") {
		return upgradeError(bio.ErrInvalidManifest, "manifest expires must be RFC 3339 UTC timestamp")
	}
	expTime, err := time.Parse(time.RFC3339Nano, m.Expires)
	if err != nil {
		return upgradeError(bio.ErrInvalidManifest, "invalid manifest expires timestamp: "+err.Error())
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !now.Before(expTime) {
		return upgradeError(bio.ErrInvalidManifest, fmt.Sprintf("manifest expired at %s (freeze attack rejected)", m.Expires))
	}
	if !bio.IsSHA256Digest(m.NextDigest) {
		return upgradeError(bio.ErrInvalidManifest, "manifest missing valid sha256:<64hex> next_digest")
	}
	if len(m.Platforms) == 0 {
		return upgradeError(bio.ErrInvalidManifest, "manifest contains no platforms")
	}
	for plat, art := range m.Platforms {
		if !isSafeArtifactFilename(art.Filename) {
			return upgradeError(bio.ErrInvalidManifest, fmt.Sprintf("platform %s has invalid filename %q", plat, art.Filename))
		}
		if err := ValidateURL(art.URL); err != nil {
			return err
		}
		if art.Size <= 0 || art.Size > MaxBinaryBytes {
			return upgradeError(bio.ErrInvalidManifest, fmt.Sprintf("platform %s has invalid size %d", plat, art.Size))
		}
		if !bio.IsSHA256Digest(art.SHA256) {
			return upgradeError(bio.ErrInvalidManifest, fmt.Sprintf("platform %s sha256 must be sha256:<64hex>", plat))
		}
	}
	return nil
}

type semver struct {
	major, minor, patch int
	prerelease          string
	valid               bool
}

func parseSemver(raw string) semver {
	s := NormalizeVersion(raw)
	if s == "" {
		return semver{}
	}
	if base, _, ok := strings.Cut(s, "+"); ok {
		s = base
	}
	core, pre, _ := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return semver{}
	}
	maj, err1 := strconv.Atoi(parts[0])
	minV, err2 := strconv.Atoi(parts[1])
	pat := 0
	var err3 error
	if len(parts) == 3 {
		pat, err3 = strconv.Atoi(parts[2])
	}
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || minV < 0 || pat < 0 {
		return semver{}
	}
	return semver{major: maj, minor: minV, patch: pat, prerelease: pre, valid: true}
}

// CompareVersions returns -1 if a < b, 0 if a == b, and +1 if a > b.
func CompareVersions(a, b string) int {
	va, vb := parseSemver(a), parseSemver(b)
	if !va.valid || !vb.valid {
		return strings.Compare(NormalizeVersion(a), NormalizeVersion(b))
	}
	if va.major != vb.major {
		if va.major < vb.major {
			return -1
		}
		return 1
	}
	if va.minor != vb.minor {
		if va.minor < vb.minor {
			return -1
		}
		return 1
	}
	if va.patch != vb.patch {
		if va.patch < vb.patch {
			return -1
		}
		return 1
	}
	switch {
	case va.prerelease == "" && vb.prerelease == "":
		return 0
	case va.prerelease != "" && vb.prerelease == "":
		return -1
	case va.prerelease == "" && vb.prerelease != "":
		return 1
	default:
		return strings.Compare(va.prerelease, vb.prerelease)
	}
}
