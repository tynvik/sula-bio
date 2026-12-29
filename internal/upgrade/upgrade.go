package upgrade

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
)

const (
	// DefaultConnectTimeout caps TCP dial setup for fast failure on unreachable endpoints.
	DefaultConnectTimeout = 15 * time.Second
	// DefaultTLSHandshakeTimeout caps TLS negotiation.
	DefaultTLSHandshakeTimeout = 15 * time.Second
	// DefaultResponseHeaderTimeout caps time-to-first-header while allowing large body streams.
	DefaultResponseHeaderTimeout = 20 * time.Second
	// DefaultManifestTimeout keeps release manifest fetch + verification fast.
	DefaultManifestTimeout = 15 * time.Second
	// DefaultDownloadTimeout relaxes binary stream download to 180s for high-latency cross-border links.
	DefaultDownloadTimeout = 180 * time.Second

	officialBioSiteHost    = "bio.sula.page"
	officialGitHubHost     = "github.com"
	officialGitHubRepoPath = "/tynvik/sula-bio/releases/download/"
	officialBioSitePrefix  = "/releases/"
)

var (
	manifestTimeoutOverride time.Duration
	downloadTimeoutOverride time.Duration
	fallbackURLsOverride    func(primaryURL, manifestURL, tag, filename string) []string
)

func isSafeReleaseSegment(s string) bool {
	if s == "" || s == "." || strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func isOfficialManifestOrigin(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return true
	}
	if strings.Contains(trimmed, "..") || strings.Contains(trimmed, "%") || strings.Contains(trimmed, `\`) {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Port() != "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case officialBioSiteHost:
		return true
	case officialGitHubHost:
		return strings.HasPrefix(u.Path, "/tynvik/sula-bio/")
	default:
		return false
	}
}

// OfficialMirrorFallbackURLs derives a fail-closed official HTTPS mirror fallback URL
// strictly between the two official Sula Bio distribution origins:
//   - https://github.com/tynvik/sula-bio/releases/download/<tag>/<filename>
//   - https://bio.sula.page/releases/<tag>/<filename>
//
// For localhost/loopback/custom URLs, non-official manifest origins, non-HTTPS URLs,
// or unsafe path segments (/, \, .., %, query, fragment, port, userinfo), it returns nil
// so tests and private mirrors never leak requests to external hosts.
func OfficialMirrorFallbackURLs(primaryURL, manifestURL, tag, filename string) []string {
	raw := strings.TrimSpace(primaryURL)
	if raw == "" || strings.Contains(raw, "..") || strings.Contains(raw, "%") || strings.Contains(raw, `\`) {
		return nil
	}
	if !isOfficialManifestOrigin(manifestURL) {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" {
		return nil
	}

	tag = strings.TrimSpace(tag)
	filename = strings.TrimSpace(filename)
	if tag != "" && !isSafeReleaseSegment(tag) {
		return nil
	}
	if filename != "" && !isSafeReleaseSegment(filename) {
		return nil
	}

	var fallback string
	switch strings.ToLower(u.Hostname()) {
	case officialGitHubHost:
		if !strings.HasPrefix(u.Path, officialGitHubRepoPath) {
			return nil
		}
		rest := strings.TrimPrefix(u.Path, officialGitHubRepoPath)
		parts := strings.Split(rest, "/")
		if len(parts) != 2 {
			return nil
		}
		urlTag, urlFile := parts[0], parts[1]
		if !isSafeReleaseSegment(urlTag) || !isSafeReleaseSegment(urlFile) {
			return nil
		}
		if tag != "" && tag != urlTag {
			return nil
		}
		if filename != "" && filename != urlFile {
			return nil
		}
		fallback = "https://" + officialBioSiteHost + officialBioSitePrefix + urlTag + "/" + urlFile

	case officialBioSiteHost:
		if !strings.HasPrefix(u.Path, officialBioSitePrefix) {
			return nil
		}
		rest := strings.TrimPrefix(u.Path, officialBioSitePrefix)
		parts := strings.Split(rest, "/")
		if len(parts) == 0 {
			return nil
		}
		for _, seg := range parts {
			if !isSafeReleaseSegment(seg) {
				return nil
			}
		}
		urlFile := parts[len(parts)-1]
		if filename != "" && filename != urlFile {
			return nil
		}
		effTag := ""
		if len(parts) == 2 && parts[0] != "latest" {
			if tag != "" && tag != parts[0] {
				return nil
			}
			effTag = parts[0]
		} else if tag != "" {
			effTag = tag
		} else {
			return nil
		}
		fallback = "https://" + officialGitHubHost + officialGitHubRepoPath + effTag + "/" + urlFile

	default:
		return nil
	}

	if fallback == "" || fallback == raw || ValidateURL(fallback) != nil {
		return nil
	}
	return []string{fallback}
}

func resolveDownloadFallbackURLs(primaryURL, manifestURL, tag, filename string) []string {
	if fallbackURLsOverride != nil {
		return fallbackURLsOverride(primaryURL, manifestURL, tag, filename)
	}
	return OfficialMirrorFallbackURLs(primaryURL, manifestURL, tag, filename)
}

func effectiveManifestTimeout() time.Duration {
	if manifestTimeoutOverride > 0 {
		return manifestTimeoutOverride
	}
	return DefaultManifestTimeout
}

func effectiveDownloadTimeout() time.Duration {
	if downloadTimeoutOverride > 0 {
		return downloadTimeoutOverride
	}
	return DefaultDownloadTimeout
}

func newDefaultUpgradeHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   DefaultConnectTimeout,
		KeepAlive: 30 * time.Second,
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = dialer.DialContext
	tr.TLSHandshakeTimeout = DefaultTLSHandshakeTimeout
	tr.ResponseHeaderTimeout = DefaultResponseHeaderTimeout
	// Leave Client.Timeout == 0 so per-request contexts enforce fast manifest fetch (15s)
	// and relaxed streaming binary download (180s) independently.
	return &http.Client{Transport: tr}
}

// Options configures a Standard 1.0 SSHSIG-verified, zero-execution atomic self-upgrade.
type Options struct {
	CurrentVersion        string
	CurrentReleaseSeq     int64
	ManifestURL           string
	TargetPath            string
	PublicKey             string // optional override (e.g. for tests/key rotation); defaults to EmbeddedReleaseRootPubKey
	ExpectedModulePath    string // defaults to DefaultModulePath ("github.com/tynvik/sula-bio")
	InsecureSkipSignature bool   // explicit bypass emitting prominent stderr warning
	CheckOnly             bool
	Force                 bool
	Platform              string
	Now                   func() time.Time
	Stderr                io.Writer
	HTTPClient            *http.Client
}

// Result reports the outcome of a check or atomic upgrade operation.
type Result struct {
	OK                bool              `json:"ok"`
	Status            string            `json:"status"` // "up_to_date" | "upgrade_available" | "upgraded"
	CurrentVersion    string            `json:"current_version"`
	LatestVersion     string            `json:"latest_version"`
	ReleaseSeq        int64             `json:"release_seq"`
	Expires           string            `json:"expires"`
	Tag               string            `json:"tag"`
	Channel           string            `json:"channel"`
	Platform          string            `json:"platform"`
	TargetPath        string            `json:"target_path,omitempty"`
	ManifestURL       string            `json:"manifest_url"`
	ArtifactURL       string            `json:"artifact_url"`
	Size              int64             `json:"size"`
	SHA256            string            `json:"sha256"`
	SignatureVerified bool              `json:"signature_verified"`
	Signer            string            `json:"signer,omitempty"`
	StaticInfo        *StaticBinaryInfo `json:"static_info,omitempty"`
}

// Run executes the read-only update check (--check) or full zero-execution
// SSHSIG + rollback/freeze + SHA-256 + static ELF/Mach-O/PE + debug/buildinfo
// atomic self-upgrade loop (SPEC-1.0 §9.5).
func Run(ctx context.Context, opts Options) (Result, error) {
	manifestURL := strings.TrimSpace(opts.ManifestURL)
	if manifestURL == "" {
		if envURL := strings.TrimSpace(os.Getenv("SULA_BIO_UPGRADE_URL")); envURL != "" {
			manifestURL = envURL
		} else {
			manifestURL = DefaultManifestURL
		}
	}
	if err := ValidateURL(manifestURL); err != nil {
		return Result{}, err
	}

	platform := strings.TrimSpace(opts.Platform)
	if platform == "" {
		platform = runtime.GOOS + "/" + runtime.GOARCH
	}
	targetOS, targetArch, okPlat := strings.Cut(platform, "/")
	if !okPlat || targetOS == "" || targetArch == "" {
		return Result{}, upgradeError(bio.ErrUnsupportedPlatform, fmt.Sprintf("invalid platform %q", platform))
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()

	client := opts.HTTPClient
	if client == nil {
		client = newDefaultUpgradeHTTPClient()
	} else {
		cloned := *client
		client = &cloned
	}
	prevRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return upgradeError(bio.ErrUpgradeFetch, "stopped after 5 redirects")
		}
		if err := ValidateURL(req.URL.String()); err != nil {
			return err
		}
		if prevRedirect != nil {
			return prevRedirect(req, via)
		}
		return nil
	}

	// Step 1: Fetch manifest, verify SSHSIG fail-closed (against embedded root pubkey),
	// and enforce monotonic release_seq (rollback) + expires (freeze) protection.
	manifest, err := fetchManifestRaw(ctx, client, manifestURL)
	if err != nil {
		return Result{}, err
	}

	sigVerified := false
	if opts.InsecureSkipSignature {
		errOut := opts.Stderr
		if errOut == nil {
			errOut = os.Stderr
		}
		fmt.Fprintln(errOut, "WARNING: --insecure-skip-signature enabled; skipping cryptographic SSHSIG release manifest verification!")
	} else {
		pubRaw := strings.TrimSpace(opts.PublicKey)
		if pubRaw == "" {
			pubRaw = strings.TrimSpace(os.Getenv("SULA_BIO_UPGRADE_PUBKEY"))
		}
		if pubRaw == "" {
			pubRaw = EmbeddedReleaseRootPubKey
		}
		if err := VerifyManifestSSHSIG(manifest, pubRaw); err != nil {
			return Result{}, err
		}
		sigVerified = true
	}

	// Validate schema, crit, rollback protection (release_seq < currentReleaseSeq), and expiry freeze protection.
	if err := ValidateManifestAt(manifest, opts.CurrentReleaseSeq, now); err != nil {
		return Result{}, err
	}

	curVer := NormalizeVersion(opts.CurrentVersion)
	latestVer := NormalizeVersion(manifest.Version)
	if opts.CurrentReleaseSeq > 0 && manifest.ReleaseSeq == opts.CurrentReleaseSeq {
		if curVer != "" && latestVer != curVer {
			return Result{}, upgradeError(bio.ErrInvalidManifest, fmt.Sprintf("rollback/replay rejected: manifest release_seq %d matches current %d with conflicting version %q != %q", manifest.ReleaseSeq, opts.CurrentReleaseSeq, latestVer, curVer))
		}
	}

	art, ok := manifest.Platforms[platform]
	if !ok {
		return Result{}, upgradeError(bio.ErrUnsupportedPlatform, fmt.Sprintf("platform %s not published in release %s", platform, manifest.Version))
	}
	if err := ValidateURL(art.URL); err != nil {
		return Result{}, err
	}

	cmp := CompareVersions(curVer, latestVer)
	sameSeq := opts.CurrentReleaseSeq > 0 && manifest.ReleaseSeq == opts.CurrentReleaseSeq
	isUpToDate := sameSeq || (opts.CurrentReleaseSeq == 0 && cmp >= 0)

	res := Result{
		OK:                true,
		CurrentVersion:    curVer,
		LatestVersion:     latestVer,
		ReleaseSeq:        manifest.ReleaseSeq,
		Expires:           manifest.Expires,
		Tag:               manifest.Tag,
		Channel:           manifest.Channel,
		Platform:          platform,
		ManifestURL:       manifestURL,
		ArtifactURL:       art.URL,
		Size:              art.Size,
		SHA256:            strings.ToLower(art.SHA256),
		SignatureVerified: sigVerified,
		Signer:            manifest.Signer,
	}

	if opts.CheckOnly {
		if isUpToDate {
			res.Status = "up_to_date"
		} else {
			res.Status = "upgrade_available"
		}
		return res, nil
	}

	if isUpToDate && !opts.Force {
		res.Status = "up_to_date"
		return res, nil
	}

	targetPath, err := resolveTargetPath(opts.TargetPath)
	if err != nil {
		return Result{}, err
	}
	res.TargetPath = targetPath

	// Step 2: Bounded streaming download into same-directory temp file with exact size + SHA-256 verification.
	fallbackURLs := resolveDownloadFallbackURLs(art.URL, manifestURL, manifest.Tag, art.Filename)
	tmpPath, downloadedURL, err := downloadAndStageWithFallbacks(ctx, client, art, fallbackURLs, filepath.Dir(targetPath), opts.Stderr)
	if err != nil {
		return Result{}, err
	}
	res.ArtifactURL = downloadedURL
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	// Step 3: ZERO-EXECUTION Pre-Install Static Binary Verification
	// (debug/elf|macho|pe header + debug/buildinfo.ReadFile). Candidate is NEVER executed!
	expectedMod := opts.ExpectedModulePath
	if expectedMod == "" {
		expectedMod = DefaultModulePath
	}
	staticInfo, err := VerifyBinaryStaticWithVersion(tmpPath, targetOS, targetArch, expectedMod, manifest.Version)
	if err != nil {
		return Result{}, err
	}
	res.StaticInfo = &staticInfo

	// Step 4: Cross-platform atomic installation (Unix rename + fsync; Windows .exe -> .exe.old rename).
	if err := installBinaryAtomic(tmpPath, targetPath); err != nil {
		return Result{}, err
	}
	committed = true

	res.Status = "upgraded"
	return res, nil
}

func fetchManifestRaw(ctx context.Context, client *http.Client, manifestURL string) (Manifest, error) {
	reqCtx, cancel := context.WithTimeout(ctx, effectiveManifestTimeout())
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return Manifest{}, upgradeError(bio.ErrUpgradeFetch, err.Error())
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "sula-bio-upgrader")
	resp, err := client.Do(req)
	if err != nil {
		var be *bio.Error
		if errors.As(err, &be) {
			return Manifest{}, be
		}
		return Manifest{}, upgradeError(bio.ErrUpgradeFetch, fmt.Sprintf("fetch manifest %s: %v", manifestURL, err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Manifest{}, upgradeError(bio.ErrUpgradeFetch, fmt.Sprintf("manifest %s returned HTTP %d", manifestURL, resp.StatusCode))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxManifestBytes+1))
	if err != nil {
		return Manifest{}, upgradeError(bio.ErrUpgradeFetch, fmt.Sprintf("read manifest: %v", err))
	}
	if len(raw) > MaxManifestBytes {
		return Manifest{}, upgradeError(bio.ErrInvalidManifest, "manifest exceeds 1 MiB limit")
	}
	return ParseManifestBytes(raw)
}

func resolveTargetPath(explicit string) (string, error) {
	target := strings.TrimSpace(explicit)
	if target == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", upgradeError(bio.ErrUpgradeInstall, fmt.Sprintf("resolve executable path: %v", err))
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		target = exe
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		return "", upgradeError(bio.ErrUpgradeInstall, fmt.Sprintf("resolve target path: %v", err))
	}
	dir := filepath.Dir(abs)
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return "", upgradeError(bio.ErrUpgradeInstall, fmt.Sprintf("target directory %s does not exist", dir))
	}
	return abs, nil
}

func randomUpgradeTempName() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", &bio.Error{Code: bio.ErrCryptoRNG, Message: "CSPRNG failed: " + err.Error()}
	}
	return ".sula-bio.upgrade-" + hex.EncodeToString(b[:]) + ".tmp", nil
}

func downloadAndStage(ctx context.Context, client *http.Client, art PlatformArtifact, targetDir string) (string, error) {
	tmpPath, _, err := downloadAndStageWithFallbacks(ctx, client, art, nil, targetDir, nil)
	return tmpPath, err
}

func downloadAndStageWithFallbacks(ctx context.Context, client *http.Client, art PlatformArtifact, fallbackURLs []string, targetDir string, stderr io.Writer) (string, string, error) {
	candidates := make([]string, 0, 1+len(fallbackURLs))
	seen := make(map[string]struct{}, 1+len(fallbackURLs))
	addCandidate := func(raw string) {
		u := strings.TrimSpace(raw)
		if u == "" {
			return
		}
		if _, exists := seen[u]; exists {
			return
		}
		seen[u] = struct{}{}
		candidates = append(candidates, u)
	}
	addCandidate(art.URL)
	for _, fb := range fallbackURLs {
		addCandidate(fb)
	}
	if len(candidates) == 0 {
		return "", "", upgradeError(bio.ErrInsecureUpgradeURL, "upgrade URL is empty")
	}

	errOut := stderr
	if errOut == nil {
		errOut = os.Stderr
	}

	var firstIntegrityErr error
	var lastErr error
	for i, candURL := range candidates {
		if i > 0 && ctx.Err() != nil {
			break
		}
		if err := ValidateURL(candURL); err != nil {
			lastErr = err
			if i == 0 {
				return "", "", err
			}
			continue
		}
		candArt := art
		candArt.URL = candURL
		tmpPath, err := downloadSingleAndStage(ctx, client, candArt, targetDir)
		if err == nil {
			return tmpPath, candURL, nil
		}
		lastErr = err
		if firstIntegrityErr == nil && bio.ErrorPayload(err).Code == bio.ErrChecksumMismatch {
			firstIntegrityErr = err
		}
		if i+1 < len(candidates) && ctx.Err() == nil {
			fmt.Fprintf(errOut, "sula-bio upgrade: download from %s failed (%v); falling back to official mirror %s\n", candURL, err, candidates[i+1])
		}
	}
	if firstIntegrityErr != nil {
		return "", "", firstIntegrityErr
	}
	return "", "", lastErr
}

func downloadSingleAndStage(ctx context.Context, client *http.Client, art PlatformArtifact, targetDir string) (string, error) {
	dlCtx, cancel := context.WithTimeout(ctx, effectiveDownloadTimeout())
	defer cancel()
	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, art.URL, nil)
	if err != nil {
		return "", upgradeError(bio.ErrUpgradeFetch, err.Error())
	}
	req.Header.Set("User-Agent", "sula-bio-upgrader")
	resp, err := client.Do(req)
	if err != nil {
		var be *bio.Error
		if errors.As(err, &be) {
			return "", be
		}
		return "", upgradeError(bio.ErrUpgradeFetch, fmt.Sprintf("download binary %s: %v", art.URL, err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", upgradeError(bio.ErrUpgradeFetch, fmt.Sprintf("download %s returned HTTP %d", art.URL, resp.StatusCode))
	}

	tmpName, err := randomUpgradeTempName()
	if err != nil {
		return "", err
	}
	tmpPath := filepath.Join(targetDir, tmpName)
	f, err := openExclusiveExecutable(tmpPath)
	if err != nil {
		return "", upgradeError(bio.ErrUpgradeInstall, fmt.Sprintf("create staged temp file in %s: %v", targetDir, err))
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, MaxBinaryBytes+1)
	n, err := io.Copy(io.MultiWriter(f, hasher), limited)
	if err != nil {
		return "", upgradeError(bio.ErrUpgradeFetch, fmt.Sprintf("stream binary: %v", err))
	}
	if n > MaxBinaryBytes {
		return "", upgradeError(bio.ErrChecksumMismatch, "downloaded binary exceeds 64 MiB safety limit")
	}
	gotDigest := "sha256:" + hex.EncodeToString(hasher.Sum(nil))
	wantDigest := strings.ToLower(art.SHA256)
	if n != art.Size || gotDigest != wantDigest {
		return "", upgradeError(bio.ErrChecksumMismatch, fmt.Sprintf("binary integrity check failed (size got=%d want=%d, sha256 got=%s want=%s)", n, art.Size, gotDigest, wantDigest))
	}
	if err := f.Chmod(0o755); err != nil {
		return "", upgradeError(bio.ErrUpgradeInstall, fmt.Sprintf("chmod staged binary: %v", err))
	}
	if err := f.Sync(); err != nil {
		return "", upgradeError(bio.ErrUpgradeInstall, fmt.Sprintf("fsync staged binary: %v", err))
	}
	if err := f.Close(); err != nil {
		return "", upgradeError(bio.ErrUpgradeInstall, fmt.Sprintf("close staged binary: %v", err))
	}
	ok = true
	return tmpPath, nil
}

func syncDir(dir string) error {
	fd, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer fd.Close()
	if err := fd.Sync(); err != nil && !isIgnorableDirSyncErr(err) {
		return err
	}
	return nil
}
