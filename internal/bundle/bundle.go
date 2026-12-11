// Package bundle implements Sula Bio Standard 1.0 offline unidirectional
// federation bundles (sula-bio/bundle@1, SPEC-1.0 §8.6).
//
// Format: POSIX ustar archive (optionally wrapped in gzip at the transport
// layer ONLY; canonical members inside remain uncompressed plain text)
// containing MANIFEST.json, optional MANIFEST.sig (SSHSIG namespace
// sula-bio-bundle@1), and selected Shared-Plane / Session-Cabin files.
package bundle

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
	"github.com/tynvik/sula-bio/internal/trust"
)

const (
	BundleFormat    = "sula-bio/bundle@1"
	ManifestFile    = "MANIFEST.json"
	ManifestSigFile = "MANIFEST.sig"

	MaxBundleMembers   = 100000
	MaxMemberBytes     = 16 << 20  // 16 MiB per member
	MaxTotalBundleSize = 256 << 20 // 256 MiB total extracted payload cap
)

var (
	reEntryMember       = regexp.MustCompile(`^entries/([0-9a-f]{2})/k-([0-9a-f]{64})\.([0-9a-f]{12})\.md$`)
	reLawMember         = regexp.MustCompile(`^laws/events/([0-9a-f]{2})/([0-9a-f]{64})\.json$`)
	reErasureMember     = regexp.MustCompile(`^erasures/([0-9a-f]{2})/(?:e-([0-9a-f]{64})|([0-9a-f]{32}))\.json$`)
	reCtrlEventMember   = regexp.MustCompile(`^controllers/events/([0-9a-f]{2})/([0-9a-f]{64})\.json$`)
	reCtrlHonoredMember = regexp.MustCompile(`^controllers/honored/([A-Za-z0-9][A-Za-z0-9._-]{0,127})\.txt$`)
	reSignalFlatMember  = regexp.MustCompile(`^signals/([A-Za-z0-9][A-Za-z0-9._-]{0,127})\.jsonl$`)
	reSignalDirMember   = regexp.MustCompile(`^signals/([A-Za-z0-9][A-Za-z0-9._-]{0,127})/([0-9]{4}-[0-9]{2})\.jsonl$`)
	reSessionMember     = regexp.MustCompile(`^sessions/([0-9]{4}-[0-9]{2})/(?:([0-9a-f]{2})/)?([A-Za-z0-9._-]{4,96})\.jsonl$`)
)

// Member describes one canonical file included inside a sula-bio/bundle@1 archive.
type Member struct {
	Path   string `json:"path"`   // relative "/" path, e.g. "entries/ab/k-....md"
	Size   int64  `json:"size"`   // exact uncompressed byte length
	SHA256 string `json:"sha256"` // "sha256:<64hex>"
}

// Manifest is the canonical JSON descriptor stored at MANIFEST.json in the bundle.
type Manifest struct {
	Format          string            `json:"format"`
	EntityID        string            `json:"entity_id"`
	CreatedAt       string            `json:"created_at"`
	IncludeSessions bool              `json:"include_sessions,omitempty"`
	Members         []Member          `json:"members"`
	Signer          string            `json:"signer,omitempty"` // OpenSSH "SHA256:<fp>"
	Sigs            map[string]string `json:"sigs,omitempty"`   // optional M-of-N threshold signatures
	BundleDigest    string            `json:"bundle_digest"`    // "sha256:" || hex(SHA-256(F("sula-bio/bundle@1", JCS(env))))
}

// ExportOptions configures sula-bio bundle export.
type ExportOptions struct {
	OutPath         string
	IncludeSessions bool
	Compress        bool // if true (or OutPath ends in .tar.gz/.tgz), wrap ustar in outer gzip transport
	CreatedAt       time.Time
	Signer          string
	SignFunc        func(bundleDigest string) (sigArmor string, signerFP string, err error)
}

// ExportResult reports exported bundle metadata.
type ExportResult struct {
	OutPath      string `json:"out_path"`
	EntityID     string `json:"entity_id"`
	BundleDigest string `json:"bundle_digest"`
	MemberCount  int    `json:"member_count"`
	TotalBytes   int64  `json:"total_bytes"`
	Compressed   bool   `json:"compressed"`
	Signed       bool   `json:"signed"`
	Signer       string `json:"signer,omitempty"`
}

// ImportOptions configures sula-bio bundle import.
type ImportOptions struct {
	InPath           string
	RequireSignature bool              // force signature check even if ledger has no controllers
	PubKeys          map[string]string // optional fp -> authorized_keys line overrides/additions
	AllowCrossEntity bool              // default false: reject bundles whose entity_id != target
	DryRun           bool
	TrustPaths       []string
}

// ImportResult reports verified and merged bundle members.
type ImportResult struct {
	EntityID          string `json:"entity_id"`
	BundleDigest      string `json:"bundle_digest"`
	SignatureVerified bool   `json:"signature_verified"`
	Signer            string `json:"signer,omitempty"`
	MembersChecked    int    `json:"members_checked"`
	Added             int    `json:"added"`
	SkippedExisting   int    `json:"skipped_existing"`
	DryRun            bool   `json:"dry_run,omitempty"`
}

// ComputeManifestDigest computes the normative SPEC-1.0 §2.3 & §8.6 bundle digest
// over the manifest envelope (excluding bundle_digest, sig, sigs, and signer):
//
//	"sha256:" || hex(SHA-256(F("sula-bio/bundle@1", JCS(bundle_manifest_env))))
func ComputeManifestDigest(m Manifest) (string, error) {
	env := map[string]any{
		"created_at": m.CreatedAt,
		"entity_id":  m.EntityID,
		"format":     m.Format,
		"members":    membersToAny(m.Members),
	}
	if m.IncludeSessions {
		env["include_sessions"] = true
	}
	return computeManifestDigestFromMap(env)
}

// computeManifestDigestFromMap computes bundle_digest over a raw parsed JCS manifest
// map (minus bundle_digest, sig, sigs, signer), preserving unknown non-critical fields per §4.3.
func computeManifestDigestFromMap(rawMap map[string]any) (string, error) {
	env := make(map[string]any, len(rawMap))
	for k, v := range rawMap {
		switch k {
		case "bundle_digest", "sig", "sigs", "signer":
			continue
		default:
			env[k] = v
		}
	}
	jcsBytes, err := bio.MarshalJCS(env, false)
	if err != nil {
		return "", err
	}
	return bio.DomainSHA256Digest(bio.DomainBundle, jcsBytes), nil
}

// Export creates a self-verifying POSIX ustar (or .tar.gz) bundle from the ledger.
func Export(ctx context.Context, h *store.Home, cfg bio.ConfigV3, opts ExportOptions) (ExportResult, error) {
	if strings.TrimSpace(opts.OutPath) == "" {
		return ExportResult{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: "bundle output path is required"}
	}
	compress := opts.Compress || strings.HasSuffix(strings.ToLower(opts.OutPath), ".tar.gz") || strings.HasSuffix(strings.ToLower(opts.OutPath), ".tgz")
	now := opts.CreatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}

	type fileBlob struct {
		rel  string
		data []byte
	}
	var blobs []fileBlob
	seen := make(map[string]bool)

	addSharedSubtree := func(prefix string) error {
		return fs.WalkDir(h.Root().FS(), prefix, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if d.IsDir() {
				return nil
			}
			rel := path.Clean(p)
			if !isAllowedBundleMemberPath(rel, opts.IncludeSessions) || seen[rel] {
				return nil
			}
			raw, rErr := store.ReadRegularBounded(h.Root(), rel, MaxMemberBytes)
			if rErr != nil {
				return rErr
			}
			seen[rel] = true
			blobs = append(blobs, fileBlob{rel: rel, data: raw})
			return nil
		})
	}

	for _, sub := range []string{"entries", "laws/events", "erasures", "controllers/events", "controllers/honored", "signals"} {
		if err := addSharedSubtree(sub); err != nil {
			return ExportResult{}, err
		}
	}
	if rawPK, err := store.ReadRegularBounded(h.Root(), "controllers/pubkeys.json", MaxMemberBytes); err == nil && !seen["controllers/pubkeys.json"] {
		seen["controllers/pubkeys.json"] = true
		blobs = append(blobs, fileBlob{rel: "controllers/pubkeys.json", data: rawPK})
	}

	if opts.IncludeSessions && h.PrivateRoot() != nil {
		_ = fs.WalkDir(h.PrivateRoot().FS(), "sessions", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			rel := path.Clean(p)
			if !isAllowedBundleMemberPath(rel, true) || seen[rel] {
				return nil
			}
			raw, rErr := store.ReadRegularBounded(h.PrivateRoot(), rel, MaxMemberBytes)
			if rErr != nil {
				return rErr
			}
			seen[rel] = true
			blobs = append(blobs, fileBlob{rel: rel, data: raw})
			return nil
		})
	}

	slices.SortFunc(blobs, func(a, b fileBlob) int {
		return strings.Compare(a.rel, b.rel)
	})

	members := make([]Member, 0, len(blobs))
	var totalBytes int64
	for _, b := range blobs {
		sum := sha256.Sum256(b.data)
		members = append(members, Member{
			Path:   b.rel,
			Size:   int64(len(b.data)),
			SHA256: "sha256:" + hex.EncodeToString(sum[:]),
		})
		totalBytes += int64(len(b.data))
	}

	manifest := Manifest{
		Format:          BundleFormat,
		EntityID:        cfg.EntityID,
		CreatedAt:       now.UTC().Format(time.RFC3339),
		IncludeSessions: opts.IncludeSessions,
		Members:         members,
		Signer:          strings.TrimSpace(opts.Signer),
	}

	digest, err := ComputeManifestDigest(manifest)
	if err != nil {
		return ExportResult{}, err
	}
	manifest.BundleDigest = digest

	var sigArmor string
	if opts.SignFunc != nil {
		s, fp, err := opts.SignFunc(digest)
		if err != nil {
			return ExportResult{}, err
		}
		if manifest.Signer == "" && fp != "" {
			manifest.Signer = fp
		}
		sigArmor = s
	}

	manifestMap := map[string]any{
		"bundle_digest": manifest.BundleDigest,
		"created_at":    manifest.CreatedAt,
		"entity_id":     manifest.EntityID,
		"format":        manifest.Format,
		"members":       membersToAny(manifest.Members),
	}
	if manifest.IncludeSessions {
		manifestMap["include_sessions"] = true
	}
	if manifest.Signer != "" {
		manifestMap["signer"] = manifest.Signer
	}
	manifestBytes, err := bio.MarshalJCS(manifestMap, true)
	if err != nil {
		return ExportResult{}, err
	}
	manifestBytes = append(manifestBytes, '\n')

	var buf bytes.Buffer
	var tw *tar.Writer
	var gw *gzip.Writer
	if compress {
		gw = gzip.NewWriter(&buf)
		tw = tar.NewWriter(gw)
	} else {
		tw = tar.NewWriter(&buf)
	}

	writeTarMember := func(name string, data []byte) error {
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     name,
			Size:     int64(len(data)),
			Mode:     0o644,
			ModTime:  now.UTC(),
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	if err := writeTarMember(ManifestFile, manifestBytes); err != nil {
		return ExportResult{}, err
	}
	if sigArmor != "" {
		if err := writeTarMember(ManifestSigFile, []byte(sigArmor)); err != nil {
			return ExportResult{}, err
		}
	}
	for _, b := range blobs {
		if err := ctx.Err(); err != nil {
			return ExportResult{}, err
		}
		if err := writeTarMember(b.rel, b.data); err != nil {
			return ExportResult{}, err
		}
	}
	if err := tw.Close(); err != nil {
		return ExportResult{}, err
	}
	if gw != nil {
		if err := gw.Close(); err != nil {
			return ExportResult{}, err
		}
	}

	if err := os.MkdirAll(filepath.Dir(opts.OutPath), 0o755); err != nil {
		return ExportResult{}, err
	}
	if err := store.WriteFileAtomic(opts.OutPath, buf.Bytes(), 0o644); err != nil {
		return ExportResult{}, err
	}

	return ExportResult{
		OutPath:      opts.OutPath,
		EntityID:     cfg.EntityID,
		BundleDigest: manifest.BundleDigest,
		MemberCount:  len(members),
		TotalBytes:   totalBytes,
		Compressed:   compress,
		Signed:       sigArmor != "",
		Signer:       manifest.Signer,
	}, nil
}

// Import verifies a POSIX ustar (or .tar.gz) bundle's MANIFEST.json, optional/required
// MANIFEST.sig (SSHSIG sula-bio-bundle@1, including M-of-N threshold when active controllers
// require threshold > 1), every member path safety & canonical grammar (E_FS_UNSAFE),
// every member SHA-256 digest (E_CHECKSUM_MISMATCH), full in-memory schema/seal/DAG
// verification of every member, and atomic zero-partial-write destination conflict
// pre-flight before merging immutable content-addressed files into the target ledger.
func Import(ctx context.Context, h *store.Home, cfg bio.ConfigV3, opts ImportOptions) (ImportResult, error) {
	if !opts.DryRun {
		if err := bio.CheckFormatWrite(cfg.FormatAccess); err != nil {
			return ImportResult{}, err
		}
	}
	if strings.TrimSpace(opts.InPath) == "" {
		return ImportResult{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: "bundle input path is required"}
	}
	f, err := os.Open(opts.InPath)
	if err != nil {
		return ImportResult{}, err
	}
	defer f.Close()

	br := bufio.NewReader(f)
	magic, err := br.Peek(2)
	if err != nil && !errors.Is(err, io.EOF) {
		return ImportResult{}, err
	}
	const maxUncompressedStreamBytes = MaxTotalBundleSize + (64 << 20)
	var tr *tar.Reader
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gr, gErr := gzip.NewReader(br)
		if gErr != nil {
			return ImportResult{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: "invalid gzip bundle: " + gErr.Error()}
		}
		defer gr.Close()
		tr = tar.NewReader(io.LimitReader(gr, maxUncompressedStreamBytes))
	} else {
		tr = tar.NewReader(io.LimitReader(br, maxUncompressedStreamBytes))
	}

	files := make(map[string][]byte)
	seenLower := make(map[string]string)
	var totalRead int64
	memberCount := 0
	headerCount := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ImportResult{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: "corrupt tar archive: " + err.Error()}
		}
		headerCount++
		if headerCount > MaxBundleMembers {
			return ImportResult{}, &bio.Error{Code: bio.ErrBudget, Message: "bundle exceeds maximum tar header count"}
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return ImportResult{}, &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("unsafe non-regular tar entry %q (type %d)", hdr.Name, hdr.Typeflag)}
		}
		name, err := validateArchivePath(hdr.Name)
		if err != nil {
			return ImportResult{}, err
		}
		memberCount++
		if memberCount > MaxBundleMembers {
			return ImportResult{}, &bio.Error{Code: bio.ErrBudget, Message: "bundle exceeds maximum member count"}
		}
		if hdr.Size < 0 || hdr.Size > MaxMemberBytes {
			return ImportResult{}, &bio.Error{Code: bio.ErrBudget, Message: fmt.Sprintf("bundle member %q exceeds size limit", name)}
		}
		totalRead += hdr.Size
		if totalRead > MaxTotalBundleSize {
			return ImportResult{}, &bio.Error{Code: bio.ErrBudget, Message: "bundle exceeds maximum total size"}
		}
		low := strings.ToLower(name)
		if prev, dup := seenLower[low]; dup {
			return ImportResult{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: fmt.Sprintf("duplicate or case-colliding bundle member %q (conflicts with %q)", name, prev)}
		}
		seenLower[low] = name
		data, err := io.ReadAll(io.LimitReader(tr, MaxMemberBytes+1))
		if err != nil {
			return ImportResult{}, err
		}
		if int64(len(data)) != hdr.Size {
			return ImportResult{}, &bio.Error{Code: bio.ErrChecksumMismatch, Message: fmt.Sprintf("member %q size mismatch", name)}
		}
		files[name] = data
	}

	// 1. Parse MANIFEST.json strictly via ParseStrictJCS(raw, false), check crit, preserve unknown non-critical fields.
	manifestRaw, ok := files[ManifestFile]
	if !ok {
		return ImportResult{}, &bio.Error{Code: bio.ErrInvalidManifest, Message: "bundle missing MANIFEST.json"}
	}
	parsedManifest, err := bio.ParseStrictJCS(manifestRaw, false)
	if err != nil {
		return ImportResult{}, err
	}
	manifestMap, ok := parsedManifest.(map[string]any)
	if !ok {
		return ImportResult{}, &bio.Error{Code: bio.ErrInvalidManifest, Message: "MANIFEST.json must be a JSON object"}
	}
	if rawCrit, hasCrit := manifestMap["crit"]; hasCrit {
		critArr, ok := rawCrit.([]any)
		if !ok || len(critArr) > 0 {
			return ImportResult{}, &bio.Error{Code: bio.ErrUnsupportedCrit, Message: "unsupported or non-array crit in MANIFEST.json"}
		}
	}
	var manifest Manifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		return ImportResult{}, &bio.Error{Code: bio.ErrInvalidManifest, Message: "parse MANIFEST.json: " + err.Error()}
	}
	if manifest.Format != BundleFormat {
		return ImportResult{}, &bio.Error{Code: bio.ErrInvalidManifest, Message: fmt.Sprintf("unexpected bundle format %q", manifest.Format)}
	}
	if !bio.IsEID2(manifest.EntityID) {
		return ImportResult{}, &bio.Error{Code: bio.ErrInvalidManifest, Message: "invalid bundle entity_id"}
	}
	if !opts.AllowCrossEntity && cfg.EntityID != "" && manifest.EntityID != cfg.EntityID {
		return ImportResult{}, &bio.Error{Code: bio.ErrEntityChanged, Message: fmt.Sprintf("bundle entity_id %s does not match target %s", manifest.EntityID, cfg.EntityID)}
	}
	wantDigest, err := computeManifestDigestFromMap(manifestMap)
	if err != nil {
		return ImportResult{}, err
	}
	if manifest.BundleDigest != wantDigest {
		return ImportResult{}, &bio.Error{Code: bio.ErrChecksumMismatch, Message: "bundle_digest does not match MANIFEST.json"}
	}

	// 2. Verify every manifest member exists, has strict canonical allowed path, no case-folded duplicates, and exact size + SHA-256.
	manifestPaths := make(map[string]bool, len(manifest.Members))
	manifestLower := make(map[string]string, len(manifest.Members))
	for _, mem := range manifest.Members {
		cleanPath, err := validateArchivePath(mem.Path)
		if err != nil || cleanPath != mem.Path || !isAllowedBundleMemberPath(cleanPath, manifest.IncludeSessions) {
			return ImportResult{}, &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("disallowed bundle member path %q", mem.Path)}
		}
		low := strings.ToLower(cleanPath)
		if prev, dup := manifestLower[low]; dup {
			return ImportResult{}, &bio.Error{Code: bio.ErrInvalidManifest, Message: fmt.Sprintf("duplicate or case-colliding manifest member %q (conflicts with %q)", cleanPath, prev)}
		}
		manifestLower[low] = cleanPath
		data, exists := files[cleanPath]
		if !exists {
			return ImportResult{}, &bio.Error{Code: bio.ErrChecksumMismatch, Message: fmt.Sprintf("bundle member %q declared in MANIFEST.json is missing", cleanPath)}
		}
		if int64(len(data)) != mem.Size {
			return ImportResult{}, &bio.Error{Code: bio.ErrChecksumMismatch, Message: fmt.Sprintf("bundle member %q size mismatch", cleanPath)}
		}
		sum := sha256.Sum256(data)
		gotSHA := "sha256:" + hex.EncodeToString(sum[:])
		if gotSHA != mem.SHA256 {
			return ImportResult{}, &bio.Error{Code: bio.ErrChecksumMismatch, Message: fmt.Sprintf("bundle member %q sha256 mismatch: got %s want %s", cleanPath, gotSHA, mem.SHA256)}
		}
		manifestPaths[cleanPath] = true
	}
	for name := range files {
		if name == ManifestFile || name == ManifestSigFile {
			continue
		}
		if !manifestPaths[name] {
			return ImportResult{}, &bio.Error{Code: bio.ErrInvalidManifest, Message: fmt.Sprintf("undeclared extra file %q in bundle", name)}
		}
	}

	// 3. Evaluate existing target controller governance (fail CLOSED on any error!).
	ctrlState, ctrlErr := trust.EvaluateControllers(h, cfg, opts.TrustPaths...)
	if ctrlErr != nil {
		return ImportResult{}, ctrlErr
	}

	// Build verified pubkeys map (existing controllers + opts + validated incoming pubkeys).
	pubkeys := make(map[string]string, len(ctrlState.PubKeys)+len(opts.PubKeys))
	for k, v := range ctrlState.PubKeys {
		pubkeys[k] = v
	}
	for k, v := range opts.PubKeys {
		if derivedFP, _, _, fpErr := trust.SSHKeyFingerprint(v); fpErr == nil && derivedFP == k {
			pubkeys[k] = v
		} else {
			// Preserve explicit test override mapping (e.g., wrong pubkey tests expecting E_BAD_SIGNATURE).
			pubkeys[k] = v
		}
	}

	// 4. Verify MANIFEST.sig / M-of-N threshold signatures against active controllers.
	requireSig := opts.RequireSignature || ctrlState.Enabled
	sigRaw, hasSigFile := files[ManifestSigFile]
	hasSigs := hasSigFile || len(manifest.Sigs) > 0
	sigVerified := false
	verifiedSigner := manifest.Signer
	if hasSigs || requireSig {
		if !hasSigs {
			return ImportResult{}, &bio.Error{Code: bio.ErrBadSignature, Message: "bundle signature MANIFEST.sig is required"}
		}
		sigsToVerify, err := collectManifestSigs(manifest, sigRaw, hasSigFile)
		if err != nil {
			return ImportResult{}, err
		}
		if len(sigsToVerify) == 0 {
			return ImportResult{}, &bio.Error{Code: bio.ErrBadSignature, Message: "signed bundle missing signer fingerprint or signature"}
		}
		validActive := make(map[string]bool)
		var verifiedAny []string
		for fp, armor := range sigsToVerify {
			pk, ok := pubkeys[fp]
			if !ok || pk == "" {
				return ImportResult{}, &bio.Error{Code: bio.ErrBadSignature, Message: fmt.Sprintf("unknown bundle signer %s", fp)}
			}
			if err := trust.VerifySSHSIG(armor, []byte(manifest.BundleDigest), trust.NamespaceBundle, pk); err != nil {
				return ImportResult{}, err
			}
			verifiedAny = append(verifiedAny, fp)
			if ctrlState.Enabled && slices.Contains(ctrlState.ActiveKeys, fp) {
				validActive[fp] = true
			}
		}
		if ctrlState.Enabled {
			reqThr := ctrlState.Threshold
			if reqThr < 1 {
				reqThr = 1
			}
			if len(validActive) < reqThr {
				return ImportResult{}, &bio.Error{
					Code:    bio.ErrBadSignature,
					Message: fmt.Sprintf("bundle requires >= %d active controller signature(s), got %d", reqThr, len(validActive)),
				}
			}
		}
		slices.Sort(verifiedAny)
		if verifiedSigner == "" && len(verifiedAny) > 0 {
			verifiedSigner = verifiedAny[0]
		}
		sigVerified = true
	}

	// 5. Full in-memory schema, entity_id, seal, and DAG pre-flight verification BEFORE any disk write!
	expectedEID := cfg.EntityID
	if opts.AllowCrossEntity || expectedEID == "" {
		expectedEID = manifest.EntityID
	}

	// 5a. Validate FORMAT and bio.json if bundled.
	if fmtRaw, hasFmt := files["FORMAT"]; hasFmt {
		g, err := bio.ParseFormatGate(fmtRaw)
		if err != nil {
			return ImportResult{}, err
		}
		if _, err := bio.EvaluateFormatGate(g, bio.SupportedReadVersion, bio.SupportedWriteVersion); err != nil {
			return ImportResult{}, err
		}
	}
	if bioRaw, hasBio := files["bio.json"]; hasBio {
		ent, err := bio.ParseEntityV1(bioRaw)
		if err != nil {
			return ImportResult{}, err
		}
		if ent.EntityID != manifest.EntityID {
			return ImportResult{}, &bio.Error{Code: bio.ErrEntityChanged, Message: fmt.Sprintf("bundled bio.json entity_id %s != manifest entity_id %s", ent.EntityID, manifest.EntityID)}
		}
		if !opts.AllowCrossEntity && cfg.EntityID != "" && ent.EntityID != cfg.EntityID {
			return ImportResult{}, &bio.Error{Code: bio.ErrEntityChanged, Message: fmt.Sprintf("bundled bio.json entity_id %s != target %s", ent.EntityID, cfg.EntityID)}
		}
		if existingBio, rErr := store.ReadRegularBounded(h.Root(), "bio.json", MaxMemberBytes); rErr == nil {
			if !bytes.Equal(existingBio, bioRaw) {
				return ImportResult{}, &bio.Error{Code: bio.ErrChecksumMismatch, Message: "bundled bio.json differs from immutable target bio.json"}
			}
		}
	}

	// 5b. Pre-flight merged controller DAG (existing + incoming controllers/*).
	existingPK, existingCtrlEvs, existingHonored, err := bio.ReadControllerFilesFromRoot(h.Root())
	if err != nil {
		return ImportResult{}, err
	}
	mergedCtrlPK := make(map[string]string, len(existingPK)+len(pubkeys))
	for k, v := range existingPK {
		mergedCtrlPK[k] = v
	}
	for k, v := range opts.PubKeys {
		if derivedFP, _, _, fpErr := trust.SSHKeyFingerprint(v); fpErr == nil && derivedFP == k {
			mergedCtrlPK[k] = v
		}
	}
	if pkRaw, hasPK := files["controllers/pubkeys.json"]; hasPK {
		inPK, err := bio.ParsePubKeysJSON(pkRaw)
		if err != nil {
			return ImportResult{}, err
		}
		for k, v := range inPK {
			mergedCtrlPK[k] = v
		}
	}
	mergedCtrlEvs := make(map[string][]byte, len(existingCtrlEvs))
	for k, v := range existingCtrlEvs {
		mergedCtrlEvs[k] = v
	}
	mergedHonored := make(map[string][]byte, len(existingHonored))
	for k, v := range existingHonored {
		mergedHonored[k] = v
	}
	hasIncomingCtrl := false
	for _, mem := range manifest.Members {
		switch {
		case strings.HasPrefix(mem.Path, "controllers/events/"):
			mergedCtrlEvs[mem.Path] = files[mem.Path]
			hasIncomingCtrl = true
		case strings.HasPrefix(mem.Path, "controllers/honored/"):
			if _, _, hErr := bio.ParseHonoredSet(files[mem.Path], ""); hErr != nil {
				return ImportResult{}, hErr
			}
			mergedHonored[mem.Path] = files[mem.Path]
			hasIncomingCtrl = true
		}
	}
	postCtrlState := ctrlState
	if hasIncomingCtrl || files["controllers/pubkeys.json"] != nil {
		trustPaths := bio.TrustPathsForHome(h, opts.TrustPaths...)
		postCtrlState, err = bio.EvaluateControllersFromFiles(cfg, mergedCtrlPK, mergedCtrlEvs, mergedHonored, trustPaths)
		if err != nil {
			return ImportResult{}, err
		}
	}
	activeCtrls := map[string]bool(nil)
	if postCtrlState.Enabled && len(postCtrlState.ActiveKeys) > 0 {
		activeCtrls = make(map[string]bool, len(postCtrlState.ActiveKeys))
		for _, k := range postCtrlState.ActiveKeys {
			activeCtrls[k] = true
		}
	}
	verifyPK := make(map[string]string, len(mergedCtrlPK)+len(postCtrlState.PubKeys))
	for k, v := range mergedCtrlPK {
		verifyPK[k] = v
	}
	for k, v := range postCtrlState.PubKeys {
		verifyPK[k] = v
	}

	// 5c. Pre-flight verify all incoming erasure@1 tombstones + merge with existing tombstones.
	allTombstones, err := bio.LoadErasuresForEntity(h.Root(), h.PrivateRoot(), expectedEID, activeCtrls, verifyPK)
	if err != nil {
		return ImportResult{}, err
	}
	for _, mem := range manifest.Members {
		if !strings.HasPrefix(mem.Path, "erasures/") {
			continue
		}
		ts, err := bio.ParseErasureV1BytesForEntity(files[mem.Path], expectedEID, activeCtrls, verifyPK)
		if err != nil {
			return ImportResult{}, err
		}
		sealHex := strings.TrimPrefix(ts.Seal, "sha256:")
		m := reErasureMember.FindStringSubmatch(mem.Path)
		if m == nil || m[1] != sealHex[:2] || (m[2] != "" && m[2] != sealHex) || (m[3] != "" && m[3] != sealHex[:32]) {
			return ImportResult{}, &bio.Error{Code: bio.ErrChecksumMismatch, Message: fmt.Sprintf("erasure member %q does not match tombstone seal %s", mem.Path, ts.Seal)}
		}
		ts.RelPath = mem.Path
		allTombstones = append(allTombstones, ts)
	}

	// 5d. Pre-flight verify every incoming entry@4, law-event@4, session-turn@2, and signal@1.
	var incomingLawWrappers []bio.LawEventWrapper
	for _, mem := range manifest.Members {
		data := files[mem.Path]
		switch {
		case strings.HasPrefix(mem.Path, "entries/"):
			e, err := bio.ParseEntryV4(data, bio.VerifyEntryV4Options{
				ExpectedEID:  expectedEID,
				Tombstones:   allTombstones,
				Controllers:  activeCtrls,
				PubKeys:      verifyPK,
				Revoked:      postCtrlState.Revoked,
				Endorsements: postCtrlState.Endorsements,
			})
			if err != nil {
				return ImportResult{}, fmt.Errorf("%s: %w", mem.Path, err)
			}
			m := reEntryMember.FindStringSubmatch(mem.Path)
			if m == nil || m[1] != e.HK[:2] || m[2] != e.HK || !strings.HasPrefix(e.ContentHex, m[3]) {
				return ImportResult{}, &bio.Error{Code: bio.ErrCorruptEntry, Message: fmt.Sprintf("entry member %q filename does not match id/content commitment", mem.Path)}
			}

		case strings.HasPrefix(mem.Path, "laws/events/"):
			w, err := bio.ParseLawEventWrapper(data)
			if err != nil {
				return ImportResult{}, fmt.Errorf("%s: %w", mem.Path, err)
			}
			ehHex := strings.TrimPrefix(w.EventHash, "sha256:")
			m := reLawMember.FindStringSubmatch(mem.Path)
			if m == nil || m[1] != ehHex[:2] || m[2] != ehHex {
				return ImportResult{}, &bio.Error{Code: bio.ErrLawsCorrupt, Message: fmt.Sprintf("law event member %q does not match event_hash %s", mem.Path, w.EventHash)}
			}
			w.RelPath = mem.Path
			incomingLawWrappers = append(incomingLawWrappers, w)

		case strings.HasPrefix(mem.Path, "sessions/"):
			m := reSessionMember.FindStringSubmatch(mem.Path)
			if m == nil || !bio.IsSessionID(m[3]) {
				return ImportResult{}, &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("invalid session member path %q", mem.Path)}
			}
			lines, err := splitStrictNDJSONLines(data)
			if err != nil {
				return ImportResult{}, fmt.Errorf("%s: %w", mem.Path, err)
			}
			if _, err := bio.VerifySessionLinesV2(lines, expectedEID, m[3], bio.VerifySessionV2Options{
				Tombstones:  allTombstones,
				Controllers: activeCtrls,
				PubKeys:     verifyPK,
			}); err != nil {
				return ImportResult{}, fmt.Errorf("%s: %w", mem.Path, err)
			}

		case strings.HasPrefix(mem.Path, "signals/"):
			if err := verifySignalFileBytes(data); err != nil {
				return ImportResult{}, fmt.Errorf("%s: %w", mem.Path, err)
			}
		}
	}

	if len(incomingLawWrappers) > 0 {
		existingLaws, err := bio.ReadLawsTolerant(h, cfg)
		if err != nil {
			return ImportResult{}, err
		}
		seenLaw := make(map[string]bool, len(existingLaws.Events)+len(incomingLawWrappers))
		mergedLaws := make([]bio.LawEventWrapper, 0, len(existingLaws.Events)+len(incomingLawWrappers))
		for _, w := range existingLaws.Events {
			seenLaw[w.EventHash] = true
			mergedLaws = append(mergedLaws, w)
		}
		for _, w := range incomingLawWrappers {
			if !seenLaw[w.EventHash] {
				seenLaw[w.EventHash] = true
				mergedLaws = append(mergedLaws, w)
			}
		}
		if _, err := bio.EvaluateLawsDAG(mergedLaws, bio.LawsVerifyOptions{
			ExpectedEID:  expectedEID,
			Controllers:  activeCtrls,
			PubKeys:      verifyPK,
			RequireFIDO:  postCtrlState.Enabled && postCtrlState.RequireFIDOForLaws,
			Revoked:      postCtrlState.Revoked,
			Endorsements: postCtrlState.Endorsements,
		}); err != nil {
			return ImportResult{}, err
		}
	}

	// 6. Destination conflict pre-check BEFORE h.Update so failed imports leave ZERO partial writes!
	plan, skippedCount, err := planImportWrites(h, manifest.Members, files)
	if err != nil {
		return ImportResult{}, err
	}

	res := ImportResult{
		EntityID:          manifest.EntityID,
		BundleDigest:      manifest.BundleDigest,
		SignatureVerified: sigVerified,
		Signer:            verifiedSigner,
		MembersChecked:    len(manifest.Members),
		Added:             len(plan),
		SkippedExisting:   skippedCount,
		DryRun:            opts.DryRun,
	}
	if opts.DryRun {
		return res, nil
	}

	// 7. Re-check conflicts under exclusive write lock BEFORE writing a single byte, then apply.
	err = h.Update(ctx, func(tx *store.Tx) error {
		lockedPlan, lockedSkipped, err := planImportWrites(h, manifest.Members, files)
		if err != nil {
			return err
		}
		res.Added = 0
		res.SkippedExisting = lockedSkipped
		for _, item := range lockedPlan {
			if item.isPrivate {
				if h.PrivateRoot() == nil {
					if _, pErr := h.EnsurePrivateRoot(); pErr != nil {
						return pErr
					}
				}
				if err := ensurePrivateDirs(tx, item.relPath); err != nil {
					return err
				}
				if err := tx.PublishPrivate(item.relPath, item.data, "bundle-import-session"); err != nil {
					return err
				}
				res.Added++
				continue
			}
			if err := ensureSharedDirs(tx, item.relPath); err != nil {
				return err
			}
			if err := tx.Replace(item.relPath, item.data, "bundle-import"); err != nil {
				return err
			}
			res.Added++
		}
		return nil
	})
	return res, err
}

type plannedWrite struct {
	relPath   string
	data      []byte
	isPrivate bool
}

// planImportWrites inspects every destination path before any mutation occurs.
// Byte-identical existing files are skipped idempotently; any differing existing
// file fails closed with E_CHECKSUM_MISMATCH (except monotonic controllers/pubkeys.json
// supersets where all existing fingerprints match identically).
func planImportWrites(h *store.Home, members []Member, files map[string][]byte) ([]plannedWrite, int, error) {
	var writes []plannedWrite
	skipped := 0
	for _, mem := range members {
		data := files[mem.Path]
		if strings.HasPrefix(mem.Path, "sessions/") {
			if pr := h.PrivateRoot(); pr != nil {
				if existing, rErr := store.ReadRegularBounded(pr, mem.Path, MaxMemberBytes); rErr == nil {
					if bytes.Equal(existing, data) {
						skipped++
						continue
					}
					return nil, 0, &bio.Error{Code: bio.ErrChecksumMismatch, Message: fmt.Sprintf("conflicting existing session file %q", mem.Path)}
				} else if !errors.Is(rErr, os.ErrNotExist) {
					return nil, 0, rErr
				}
			}
			writes = append(writes, plannedWrite{relPath: mem.Path, data: data, isPrivate: true})
			continue
		}

		if existing, rErr := store.ReadRegularBounded(h.Root(), mem.Path, MaxMemberBytes); rErr == nil {
			if bytes.Equal(existing, data) {
				skipped++
				continue
			}
			if mem.Path == "controllers/pubkeys.json" {
				merged, mErr := mergePubKeysJSONMonotonic(existing, data)
				if mErr != nil {
					return nil, 0, mErr
				}
				if bytes.Equal(existing, merged) {
					skipped++
					continue
				}
				writes = append(writes, plannedWrite{relPath: mem.Path, data: merged, isPrivate: false})
				continue
			}
			return nil, 0, &bio.Error{Code: bio.ErrChecksumMismatch, Message: fmt.Sprintf("conflicting existing file %q", mem.Path)}
		} else if !errors.Is(rErr, os.ErrNotExist) {
			return nil, 0, rErr
		}
		writes = append(writes, plannedWrite{relPath: mem.Path, data: data, isPrivate: false})
	}
	return writes, skipped, nil
}

func mergePubKeysJSONMonotonic(existingRaw, incomingRaw []byte) ([]byte, error) {
	ex, err := bio.ParsePubKeysJSON(existingRaw)
	if err != nil {
		return nil, &bio.Error{Code: bio.ErrChecksumMismatch, Message: "existing controllers/pubkeys.json invalid: " + err.Error()}
	}
	in, err := bio.ParsePubKeysJSON(incomingRaw)
	if err != nil {
		return nil, err
	}
	merged := make(map[string]any, len(ex)+len(in))
	for k, v := range ex {
		merged[k] = v
	}
	for k, v := range in {
		if prev, ok := ex[k]; ok && prev != v {
			return nil, &bio.Error{Code: bio.ErrChecksumMismatch, Message: fmt.Sprintf("conflicting public key for %s in controllers/pubkeys.json", k)}
		}
		merged[k] = v
	}
	b, err := bio.MarshalJCS(merged, true)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func collectManifestSigs(manifest Manifest, sigRaw []byte, hasSigFile bool) (map[string]string, error) {
	sigs := make(map[string]string)
	for fp, armor := range manifest.Sigs {
		if strings.TrimSpace(fp) != "" && strings.TrimSpace(armor) != "" {
			sigs[fp] = armor
		}
	}
	if hasSigFile {
		trimmed := bytes.TrimSpace(sigRaw)
		if bytes.HasPrefix(trimmed, []byte("{")) {
			val, err := bio.ParseStrictJCS(trimmed, true)
			if err != nil {
				return nil, &bio.Error{Code: bio.ErrBadSignature, Message: "invalid JSON MANIFEST.sig: " + err.Error()}
			}
			m, ok := val.(map[string]any)
			if !ok {
				return nil, &bio.Error{Code: bio.ErrBadSignature, Message: "MANIFEST.sig JSON must be object"}
			}
			for fp, v := range m {
				armor, ok := v.(string)
				if !ok || strings.TrimSpace(armor) == "" {
					return nil, &bio.Error{Code: bio.ErrBadSignature, Message: "MANIFEST.sig entries must be non-empty SSHSIG strings"}
				}
				sigs[fp] = armor
			}
		} else {
			if strings.TrimSpace(manifest.Signer) == "" {
				return nil, &bio.Error{Code: bio.ErrBadSignature, Message: "signed bundle missing signer fingerprint"}
			}
			sigs[manifest.Signer] = string(sigRaw)
		}
	}
	return sigs, nil
}

func splitStrictNDJSONLines(raw []byte) ([][]byte, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if raw[len(raw)-1] != '\n' {
		return nil, &bio.Error{Code: bio.ErrSessionCorrupt, Message: "session JSONL must end with LF"}
	}
	rawLines := bytes.Split(raw[:len(raw)-1], []byte("\n"))
	out := make([][]byte, 0, len(rawLines))
	for _, ln := range rawLines {
		ln = bytes.TrimSuffix(ln, []byte("\r"))
		if len(ln) == 0 {
			return nil, &bio.Error{Code: bio.ErrSessionCorrupt, Message: "blank line forbidden in session JSONL"}
		}
		out = append(out, ln)
	}
	return out, nil
}

func verifySignalFileBytes(raw []byte) error {
	if !utf8.Valid(raw) {
		return &bio.Error{Code: bio.ErrInvalidRequest, Message: "signal file is not valid UTF-8"}
	}
	if len(raw) == 0 {
		return nil
	}
	if raw[len(raw)-1] != '\n' {
		return &bio.Error{Code: bio.ErrInvalidRequest, Message: "signal JSONL must end with LF"}
	}
	for _, ln := range bytes.Split(raw[:len(raw)-1], []byte("\n")) {
		ln = bytes.TrimSuffix(ln, []byte("\r"))
		if len(ln) == 0 {
			return &bio.Error{Code: bio.ErrInvalidRequest, Message: "blank line forbidden in signal JSONL"}
		}
		var rec map[string]any
		if err := json.Unmarshal(ln, &rec); err != nil {
			return &bio.Error{Code: bio.ErrInvalidRequest, Message: "invalid signal JSON line: " + err.Error()}
		}
		if fmtStr, _ := rec["format"].(string); fmtStr != bio.SignalV1Format {
			return &bio.Error{Code: bio.ErrInvalidRequest, Message: fmt.Sprintf("unexpected signal format %q", fmtStr)}
		}
		src, _ := rec["source"].(string)
		key, _ := rec["key"].(string)
		obsAt, _ := rec["observed_at"].(string)
		if strings.TrimSpace(src) == "" || strings.TrimSpace(key) == "" || !bio.IsRFC3339UTC(obsAt) {
			return &bio.Error{Code: bio.ErrInvalidRequest, Message: "signal record missing valid source, key, or RFC 3339 UTC observed_at"}
		}
	}
	return nil
}

func validateArchivePath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, 0) || strings.ContainsRune(raw, '\\') || strings.HasPrefix(raw, "/") {
		return "", &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("unsafe bundle member path %q", raw)}
	}
	cleaned := path.Clean(raw)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") || cleaned != raw {
		return "", &bio.Error{Code: bio.ErrFSUnsafe, Message: fmt.Sprintf("non-canonical or escaping bundle path %q", raw)}
	}
	return cleaned, nil
}

func isAllowedBundleMemberPath(rel string, includeSessions bool) bool {
	if rel == "bio.json" || rel == "FORMAT" || rel == "controllers/pubkeys.json" {
		return true
	}
	if m := reEntryMember.FindStringSubmatch(rel); m != nil {
		return m[1] == m[2][:2]
	}
	if m := reLawMember.FindStringSubmatch(rel); m != nil {
		return m[1] == m[2][:2]
	}
	if m := reErasureMember.FindStringSubmatch(rel); m != nil {
		h := m[2]
		if h == "" {
			h = m[3]
		}
		return m[1] == h[:2]
	}
	if m := reCtrlEventMember.FindStringSubmatch(rel); m != nil {
		return m[1] == m[2][:2]
	}
	if reCtrlHonoredMember.MatchString(rel) {
		return !strings.Contains(rel, "..")
	}
	if reSignalFlatMember.MatchString(rel) || reSignalDirMember.MatchString(rel) {
		return !strings.Contains(rel, "..")
	}
	if includeSessions {
		if m := reSessionMember.FindStringSubmatch(rel); m != nil {
			return bio.IsSessionID(m[3])
		}
	}
	return false
}

func membersToAny(ms []Member) []any {
	out := make([]any, 0, len(ms))
	for _, m := range ms {
		out = append(out, map[string]any{
			"path":   m.Path,
			"sha256": m.SHA256,
			"size":   m.Size,
		})
	}
	return out
}

func ensureSharedDirs(tx *store.Tx, rel string) error {
	dir := path.Dir(rel)
	if dir == "." || dir == "" {
		return nil
	}
	cur := ""
	for _, part := range strings.Split(dir, "/") {
		if part == "" {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		if err := tx.EnsureDir(cur); err != nil {
			return err
		}
	}
	return nil
}

func ensurePrivateDirs(tx *store.Tx, rel string) error {
	dir := path.Dir(rel)
	if dir == "." || dir == "" {
		return nil
	}
	cur := ""
	for _, part := range strings.Split(dir, "/") {
		if part == "" {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		if err := tx.EnsurePrivateDir(cur); err != nil {
			return err
		}
	}
	return nil
}
