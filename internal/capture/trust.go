package capture

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/adapters"
	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// TrustFormat is the workspace/host trust approval file format (SPEC-1.0 §8.4).
	TrustFormat = "sula-bio/trust@1"
)

// TrustItem records one hash-locked approved local capability-expanding artifact.
type TrustItem struct {
	Kind       string `json:"kind"`   // "adapter", "peer", "observer", "extra_dir", "bootstrap"
	Name       string `json:"name"`   // logical name or filename
	Digest     string `json:"digest"` // "sha256:" || hex(SHA-256(F("sula-bio/trust-item@1", UTF8(kind), raw_bytes)))
	ApprovedAt string `json:"approved_at,omitempty"`
}

// TrustFile is the schema of $SULA_BIO_CONFIG/trust.json or PrivateRoot/trust.json (sula-bio/trust@1).
type TrustFile struct {
	Format string      `json:"format"`
	Items  []TrustItem `json:"items"`
}

// TrustDiagnostic records an unapproved external artifact skipped by the trust gate.
type TrustDiagnostic struct {
	Code    string `json:"code"` // E_TRUST_UNAPPROVED
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Path    string `json:"path,omitempty"`
	Digest  string `json:"digest,omitempty"`
	Message string `json:"message"`
}

// ComputeTrustItemDigest computes the normative SPEC-1.0 §2.3 & §8.4 trust digest:
//
//	"sha256:" || hex(SHA-256(F("sula-bio/trust-item@1", UTF8(kind), raw_bytes)))
func ComputeTrustItemDigest(kind string, raw []byte) string {
	return "sha256:" + bio.DomainSHA256Hex(bio.DomainTrustItem, []byte(kind), raw)
}

// LoadTrustDigests loads approved digests for the given kind from all supplied
// trust.json paths (typically $SULA_BIO_CONFIG/trust.json and PrivateRoot/trust.json).
func LoadTrustDigests(kind string, trustPaths ...string) map[string]bool {
	approved := make(map[string]bool)
	for _, p := range trustPaths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		raw, err := store.ReadRegular(p)
		if err != nil {
			continue
		}
		var tf TrustFile
		if json.Unmarshal(raw, &tf) != nil {
			continue
		}
		if tf.Format != "" && tf.Format != TrustFormat {
			continue
		}
		for _, item := range tf.Items {
			if item.Kind == kind && bio.IsSHA256Digest(item.Digest) {
				approved[item.Digest] = true
			}
		}
	}
	return approved
}

// ApproveTrustItem adds or updates an approved artifact digest in trustPath
// ($SULA_BIO_CONFIG/trust.json or PrivateRoot/trust.json).
func ApproveTrustItem(trustPath, kind, name string, raw []byte, now time.Time) (TrustItem, error) {
	if strings.TrimSpace(trustPath) == "" {
		return TrustItem{}, &bio.Error{Code: bio.ErrInvalidRequest, Message: "trust.json path required"}
	}
	var tf TrustFile
	if existing, err := store.ReadRegular(trustPath); err == nil {
		_ = json.Unmarshal(existing, &tf)
	}
	tf.Format = TrustFormat
	digest := ComputeTrustItemDigest(kind, raw)
	if now.IsZero() {
		now = time.Now().UTC()
	}
	item := TrustItem{
		Kind:       kind,
		Name:       name,
		Digest:     digest,
		ApprovedAt: now.UTC().Format(time.RFC3339),
	}
	replaced := false
	for i := range tf.Items {
		if tf.Items[i].Kind == kind && tf.Items[i].Name == name {
			tf.Items[i] = item
			replaced = true
			break
		}
	}
	if !replaced {
		tf.Items = append(tf.Items, item)
	}
	if err := os.MkdirAll(filepath.Dir(trustPath), 0o700); err != nil {
		return TrustItem{}, err
	}
	out, err := json.MarshalIndent(tf, "", "  ")
	if err != nil {
		return TrustItem{}, err
	}
	if err := store.WriteFileAtomic(trustPath, append(out, '\n'), 0o600); err != nil {
		return TrustItem{}, err
	}
	return item, nil
}

// LoadedAdapters holds built-in + trust-approved external descriptors and any
// E_TRUST_UNAPPROVED diagnostics for skipped external files.
type LoadedAdapters struct {
	Descriptors []AdapterDescriptor
	Diagnostics []TrustDiagnostic
}

// LoadAdapters loads:
//  1. Embedded release-signed built-in adapters from adapters.BuiltinFS, and
//  2. Host-local $SULA_BIO_CONFIG/adapters/*.json ONLY when approved in trust.json.
//
// Security Rule (SPEC-1.0 §7.3 & §8.4): Descriptors are NEVER loaded from tracked
// workspaces or repositories.
func LoadAdapters(hostConfigDir string, extraTrustPaths ...string) (LoadedAdapters, error) {
	var res LoadedAdapters
	byName := make(map[string]int)

	// 1. Embedded built-in descriptors (always trusted; signed with release binary).
	entries, err := fs.ReadDir(adapters.BuiltinFS, ".")
	if err != nil {
		return res, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := fs.ReadFile(adapters.BuiltinFS, e.Name())
		if err != nil {
			return res, err
		}
		desc, err := ParseAdapterDescriptor(raw)
		if err != nil {
			return res, fmt.Errorf("builtin adapter %s: %w", e.Name(), err)
		}
		desc.Builtin = true
		desc.Digest = ComputeTrustItemDigest("adapter", raw)
		byName[desc.Name] = len(res.Descriptors)
		res.Descriptors = append(res.Descriptors, desc)
	}

	// 2. Host-local $SULA_BIO_CONFIG/adapters/*.json (hash-locked by trust.json).
	if strings.TrimSpace(hostConfigDir) != "" {
		trustPaths := append([]string{filepath.Join(hostConfigDir, "trust.json")}, extraTrustPaths...)
		approved := LoadTrustDigests("adapter", trustPaths...)

		extDir := filepath.Join(hostConfigDir, "adapters")
		extEntries, err := os.ReadDir(extDir)
		if err == nil {
			for _, e := range extEntries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || strings.HasPrefix(e.Name(), ".") {
					continue
				}
				fullPath := filepath.Join(extDir, e.Name())
				raw, rErr := store.ReadRegular(fullPath)
				if rErr != nil {
					res.Diagnostics = append(res.Diagnostics, TrustDiagnostic{
						Code:    bio.ErrTrustUnapproved,
						Kind:    "adapter",
						Name:    e.Name(),
						Path:    fullPath,
						Message: "external adapter rejected (unsafe or unreadable file): " + rErr.Error(),
					})
					continue
				}
				digest := ComputeTrustItemDigest("adapter", raw)
				if !approved[digest] {
					res.Diagnostics = append(res.Diagnostics, TrustDiagnostic{
						Code:    bio.ErrTrustUnapproved,
						Kind:    "adapter",
						Name:    e.Name(),
						Path:    fullPath,
						Digest:  digest,
						Message: fmt.Sprintf("unapproved external adapter %s (%s) skipped; approve in trust.json", e.Name(), digest),
					})
					continue
				}
				desc, pErr := ParseAdapterDescriptor(raw)
				if pErr != nil {
					res.Diagnostics = append(res.Diagnostics, TrustDiagnostic{
						Code:    bio.ErrInvalidRequest,
						Kind:    "adapter",
						Name:    e.Name(),
						Path:    fullPath,
						Digest:  digest,
						Message: "invalid approved adapter descriptor: " + pErr.Error(),
					})
					continue
				}
				desc.Builtin = false
				desc.SourcePath = fullPath
				desc.Digest = digest
				if idx, exists := byName[desc.Name]; exists {
					res.Descriptors[idx] = desc
				} else {
					byName[desc.Name] = len(res.Descriptors)
					res.Descriptors = append(res.Descriptors, desc)
				}
			}
		}
	}

	slices.SortFunc(res.Descriptors, func(a, b AdapterDescriptor) int {
		return strings.Compare(a.Name, b.Name)
	})
	return res, nil
}

// FindAdapter returns a named adapter from loaded descriptors, or an error
// (returning E_TRUST_UNAPPROVED if an unapproved external file matched the name).
// Exact adapter name matches take precedence over client-name matches; explicitly
// disabled host overrides are rejected by exact name and skipped during client lookup.
func (la LoadedAdapters) FindAdapter(name string) (AdapterDescriptor, error) {
	want := strings.TrimSpace(name)
	for _, d := range la.Descriptors {
		if d.Name == want {
			if d.Disabled {
				return AdapterDescriptor{}, &bio.Error{
					Code:    bio.ErrInvalidRequest,
					Message: fmt.Sprintf("capture adapter %q is disabled by host configuration", want),
				}
			}
			return d, nil
		}
	}
	for _, d := range la.Descriptors {
		if !d.Disabled && d.Client == want {
			return d, nil
		}
	}
	for _, diag := range la.Diagnostics {
		base := strings.TrimSuffix(diag.Name, ".json")
		if diag.Code == bio.ErrTrustUnapproved && (base == want || diag.Name == want) {
			return AdapterDescriptor{}, &bio.Error{
				Code:    bio.ErrTrustUnapproved,
				Message: diag.Message,
				Detail:  map[string]any{"adapter": want, "digest": diag.Digest, "path": diag.Path},
			}
		}
	}
	return AdapterDescriptor{}, &bio.Error{
		Code:    bio.ErrInvalidRequest,
		Message: fmt.Sprintf("unknown or unapproved capture adapter %q", want),
	}
}
