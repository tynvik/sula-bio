package trust

import (
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// TrustFormat is the normative schema identifier for PrivateRoot/trust.json (SPEC-1.0 §8.4).
	TrustFormat = bio.TrustFormat

	KindAdapter             = bio.TrustKindAdapter
	KindPeer                = bio.TrustKindPeer
	KindObserver            = bio.TrustKindObserver
	KindExtraDir            = bio.TrustKindExtraDir
	KindControllerBootstrap = bio.TrustKindControllerBootstrap
)

// TrustItem records one hash-locked local capability approval in trust.json.
type TrustItem = bio.TrustItem

// TrustFile is the on-disk representation of PrivateRoot/trust.json or $SULA_BIO_CONFIG/trust.json.
type TrustFile = bio.TrustFile

// ValidTrustKind reports whether kind is a valid sula-bio/trust@1 item category.
func ValidTrustKind(kind string) bool {
	return bio.ValidTrustKind(kind)
}

// ComputeTrustItemDigest computes the normative SPEC-1.0 §2.3 & §8.4 approval digest:
//
//	"sha256:" || hex(SHA-256(F("sula-bio/trust-item@1", UTF8(kind), raw_artifact_bytes)))
func ComputeTrustItemDigest(kind string, raw []byte) string {
	return bio.ComputeTrustItemDigest(kind, raw)
}

// VerifyTrustItem checks whether raw bytes of kind match approvedHash, returning
// the computed digest or E_TRUST_UNAPPROVED on mismatch.
func VerifyTrustItem(kind string, raw []byte, approvedHash string) (string, error) {
	return bio.VerifyTrustItem(kind, raw, approvedHash)
}

// LoadTrustFile reads and parses a single trust.json file. If missing, returns an empty TrustFile.
func LoadTrustFile(trustPath string) (TrustFile, error) {
	return bio.LoadTrustFile(trustPath)
}

// ListTrustItems merges all trust items across the supplied trust.json files (in order,
// deduplicated by (kind, digest)).
func ListTrustItems(trustPaths ...string) ([]TrustItem, error) {
	return bio.ListTrustItems(trustPaths...)
}

// IsApproved reports whether (kind, raw) is hash-locked in any supplied trust.json path.
func IsApproved(kind string, raw []byte, trustPaths ...string) bool {
	return bio.IsTrustApproved(kind, raw, trustPaths...)
}

// IsDigestApproved reports whether (kind, digest) is present in any supplied trust.json path.
func IsDigestApproved(kind, digest string, trustPaths ...string) bool {
	return bio.IsTrustDigestApproved(kind, digest, trustPaths...)
}

// ApproveTrustItem writes or updates a hash-locked approval entry in trustPath.
func ApproveTrustItem(trustPath, kind, name string, raw []byte, note string, now time.Time) (TrustItem, error) {
	return bio.ApproveTrustItem(trustPath, kind, name, raw, note, now)
}

// RevokeTrustItem removes matching approval entries (by kind + name or digest) from trustPath.
func RevokeTrustItem(trustPath, kind, nameOrDigest string) (int, error) {
	return bio.RevokeTrustItem(trustPath, kind, nameOrDigest)
}

// DefaultTrustPath returns the host-level $SULA_BIO_CONFIG/trust.json path.
func DefaultTrustPath(hostConfigDir string) string {
	return bio.DefaultTrustPath(hostConfigDir)
}

// LedgerTrustPath returns the canonical host-anchored trust.json path for an open ledger Home.
// For Mode (ii) Colocated ledgers, trust.json is stored under host-owned
// $SULA_BIO_DATA/trust/<eid>.json (never inside <ledger>/private/trust.json).
func LedgerTrustPath(h *store.Home) string {
	return bio.LedgerTrustPath(h)
}
