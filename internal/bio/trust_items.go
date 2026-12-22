package bio

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// TrustFormat is the normative schema identifier for trust.json (SPEC-1.0 §8.4).
	TrustFormat = "sula-bio/trust@1"

	TrustKindAdapter             = "adapter"
	TrustKindPeer                = "peer"
	TrustKindObserver            = "observer"
	TrustKindExtraDir            = "extra_dir"
	TrustKindControllerBootstrap = "controller_bootstrap"
)

// ValidTrustKind reports whether kind is a valid sula-bio/trust@1 item category.
func ValidTrustKind(kind string) bool {
	switch kind {
	case TrustKindAdapter, TrustKindPeer, TrustKindObserver, TrustKindExtraDir, TrustKindControllerBootstrap:
		return true
	default:
		return false
	}
}

// TrustItem records one hash-locked local capability approval in trust.json.
type TrustItem struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Digest     string `json:"digest"` // "sha256:" || hex(SHA-256(F("sula-bio/trust-item@1", UTF8(kind), raw)))
	ApprovedAt string `json:"approved_at,omitempty"`
	Note       string `json:"note,omitempty"`
}

// TrustFile is the on-disk representation of host or ledger trust.json.
type TrustFile struct {
	Format string      `json:"format"`
	Items  []TrustItem `json:"items"`
}

// ComputeTrustItemDigest computes the normative SPEC-1.0 §2.3 & §8.4 approval digest:
//
//	"sha256:" || hex(SHA-256(F("sula-bio/trust-item@1", UTF8(kind), raw_artifact_bytes)))
func ComputeTrustItemDigest(kind string, raw []byte) string {
	return DomainSHA256Digest(DomainTrustItem, []byte(kind), raw)
}

// VerifyTrustItem checks whether raw bytes of kind match approvedHash, returning
// the computed digest or E_TRUST_UNAPPROVED on mismatch.
func VerifyTrustItem(kind string, raw []byte, approvedHash string) (string, error) {
	got := ComputeTrustItemDigest(kind, raw)
	if !IsSHA256Digest(approvedHash) || got != approvedHash {
		return "", &Error{
			Code:    ErrTrustUnapproved,
			Message: fmt.Sprintf("trust item (%s) hash mismatch: got %s, approved %s", kind, got, approvedHash),
			Detail:  map[string]any{"kind": kind, "digest": got, "approved_hash": approvedHash},
		}
	}
	return got, nil
}

// LoadTrustFile reads and parses a single trust.json file. If missing, returns an empty TrustFile.
func LoadTrustFile(trustPath string) (TrustFile, error) {
	if strings.TrimSpace(trustPath) == "" {
		return TrustFile{Format: TrustFormat, Items: []TrustItem{}}, nil
	}
	raw, err := store.ReadRegular(trustPath)
	if err != nil {
		if os.IsNotExist(err) {
			return TrustFile{Format: TrustFormat, Items: []TrustItem{}}, nil
		}
		return TrustFile{}, err
	}
	var tf TrustFile
	if err := json.Unmarshal(raw, &tf); err != nil {
		return TrustFile{}, &Error{Code: ErrInvalidRequest, Message: "parse trust.json: " + err.Error()}
	}
	if tf.Format == "" {
		tf.Format = TrustFormat
	}
	if tf.Format != TrustFormat {
		return TrustFile{}, &Error{Code: ErrInvalidRequest, Message: fmt.Sprintf("unexpected trust.json format %q", tf.Format)}
	}
	if tf.Items == nil {
		tf.Items = []TrustItem{}
	}
	return tf, nil
}

// ListTrustItems merges all trust items across the supplied trust.json files (in order,
// deduplicated by (kind, digest)).
func ListTrustItems(trustPaths ...string) ([]TrustItem, error) {
	seen := make(map[string]bool)
	var out []TrustItem
	for _, p := range trustPaths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		tf, err := LoadTrustFile(p)
		if err != nil {
			return nil, err
		}
		for _, item := range tf.Items {
			key := item.Kind + "\x00" + item.Digest
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, item)
		}
	}
	slices.SortFunc(out, func(a, b TrustItem) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Digest, b.Digest)
	})
	return out, nil
}

// IsTrustApproved reports whether (kind, raw) is hash-locked in any supplied trust.json path.
func IsTrustApproved(kind string, raw []byte, trustPaths ...string) bool {
	want := ComputeTrustItemDigest(kind, raw)
	return IsTrustDigestApproved(kind, want, trustPaths...)
}

// IsTrustDigestApproved reports whether (kind, digest) is present in any supplied trust.json path.
func IsTrustDigestApproved(kind, digest string, trustPaths ...string) bool {
	if !IsSHA256Digest(digest) {
		return false
	}
	for _, p := range trustPaths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		tf, err := LoadTrustFile(p)
		if err != nil {
			continue
		}
		for _, item := range tf.Items {
			if item.Kind == kind && item.Digest == digest {
				return true
			}
		}
	}
	return false
}

// ApproveTrustItem writes or updates a hash-locked approval entry in trustPath.
func ApproveTrustItem(trustPath, kind, name string, raw []byte, note string, now time.Time) (TrustItem, error) {
	if strings.TrimSpace(trustPath) == "" {
		return TrustItem{}, &Error{Code: ErrInvalidRequest, Message: "trust.json path required"}
	}
	if !ValidTrustKind(kind) {
		return TrustItem{}, &Error{Code: ErrInvalidRequest, Message: fmt.Sprintf("unsupported trust kind %q (want adapter|peer|observer|extra_dir|controller_bootstrap)", kind)}
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return TrustItem{}, &Error{Code: ErrInvalidRequest, Message: "trust item name is required"}
	}
	tf, err := LoadTrustFile(trustPath)
	if err != nil {
		return TrustItem{}, err
	}
	tf.Format = TrustFormat
	if now.IsZero() {
		now = time.Now().UTC()
	}
	item := TrustItem{
		Kind:       kind,
		Name:       name,
		Digest:     ComputeTrustItemDigest(kind, raw),
		ApprovedAt: now.UTC().Format(time.RFC3339),
		Note:       strings.TrimSpace(note),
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
	if err := writeTrustFile(trustPath, tf); err != nil {
		return TrustItem{}, err
	}
	return item, nil
}

// RevokeTrustItem removes matching approval entries (by kind + name or digest) from trustPath.
func RevokeTrustItem(trustPath, kind, nameOrDigest string) (int, error) {
	if strings.TrimSpace(trustPath) == "" {
		return 0, &Error{Code: ErrInvalidRequest, Message: "trust.json path required"}
	}
	target := strings.TrimSpace(nameOrDigest)
	if target == "" {
		return 0, &Error{Code: ErrInvalidRequest, Message: "target name or digest is required"}
	}
	tf, err := LoadTrustFile(trustPath)
	if err != nil {
		return 0, err
	}
	kept := make([]TrustItem, 0, len(tf.Items))
	removed := 0
	for _, item := range tf.Items {
		kindMatch := kind == "" || item.Kind == kind
		if kindMatch && (item.Name == target || item.Digest == target) {
			removed++
			continue
		}
		kept = append(kept, item)
	}
	if removed == 0 {
		return 0, nil
	}
	tf.Items = kept
	if err := writeTrustFile(trustPath, tf); err != nil {
		return 0, err
	}
	return removed, nil
}

func writeTrustFile(trustPath string, tf TrustFile) error {
	if err := os.MkdirAll(filepath.Dir(trustPath), 0o700); err != nil {
		return err
	}
	out, err := json.MarshalIndent(tf, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteFileAtomic(trustPath, append(out, '\n'), 0o600)
}

// DefaultTrustPath returns the host-level $SULA_BIO_CONFIG/trust.json path.
func DefaultTrustPath(hostConfigDir string) string {
	dir := strings.TrimSpace(hostConfigDir)
	if dir == "" {
		dir = store.DefaultConfigDir("")
	}
	if dir == "" {
		return ""
	}
	return filepath.Join(filepath.Clean(dir), "trust.json")
}

// LedgerTrustPath returns the authoritative trust.json path for an open ledger Home.
//
// Security invariant (SPEC-1.0 §8.4, S1-07):
//   - Mode (i)  Git Common-Dir: <git-common-dir>/sula-bio/e/<eid>/trust.json
//   - Mode (iii) Host Sandbox:  <external_private_root>/trust.json
//   - Mode (ii) Colocated:      NEVER trusts <ledger>/private/trust.json inside a
//     plain directory that may come straight from an untrusted archive; instead anchors
//     trust storage to host-owned $SULA_BIO_DATA/trust/<eid>.json (falling back to
//     DefaultTrustPath("")).
func LedgerTrustPath(h *store.Home) string {
	if h == nil {
		return ""
	}
	if h.PrivateMode() == store.PrivateModeColocated {
		eid := strings.TrimSpace(h.EntityID())
		dataDir := store.DefaultDataDir("")
		if dataDir != "" && eid != "" && !strings.ContainsAny(eid, `/\`) && eid != "." && eid != ".." {
			return filepath.Join(filepath.Clean(dataDir), "trust", eid+".json")
		}
		return DefaultTrustPath("")
	}
	if h.PrivatePath() == "" {
		return ""
	}
	return filepath.Join(h.PrivatePath(), "trust.json")
}

// TrustPathsForHome returns the ordered, deduplicated trust.json paths applicable
// to h: ledger trust path, host default trust path, and any caller-supplied extras.
func TrustPathsForHome(h *store.Home, extra ...string) []string {
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		p = filepath.Clean(p)
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	if lp := LedgerTrustPath(h); lp != "" {
		add(lp)
	}
	if dp := DefaultTrustPath(""); dp != "" {
		add(dp)
	}
	for _, p := range extra {
		add(p)
	}
	return out
}

// PeerTrustPayload returns the canonical JCS bytes hash-locked under KindPeer
// for a single Peer grant. Optional scope restrictions are omitted when default
// so existing unscoped peer trust digests remain 100% byte-identical.
func PeerTrustPayload(p Peer) []byte {
	m := map[string]any{
		"entity_id":       p.EntityID,
		"inbound_grant":   p.InboundGrant,
		"outbound_access": p.OutboundAccess,
		"path":            p.Path,
	}
	if mode := strings.TrimSpace(p.ScopeMode); mode != "" && mode != PeerScopeFull {
		m["scope_mode"] = mode
	}
	if topics := normalizePeerStringList(p.AllowTopics); len(topics) > 0 {
		m["allow_topics"] = topics
	}
	if prefixes := normalizePeerStringList(p.AllowSubjectPrefixes); len(prefixes) > 0 {
		m["allow_subject_prefixes"] = prefixes
	}
	if p.AllowSessions != nil {
		m["allow_sessions"] = *p.AllowSessions
	}
	b, err := MarshalJCS(m, true)
	if err != nil {
		return []byte(p.EntityID + "\x00" + p.Path + "\x00" + p.OutboundAccess + "\x00" + p.InboundGrant)
	}
	return b
}

// ApprovePeerTrust records a hash-locked KindPeer approval for p in LedgerTrustPath(h).
func ApprovePeerTrust(h *store.Home, p Peer, note string, now time.Time) (TrustItem, error) {
	tp := LedgerTrustPath(h)
	if tp == "" {
		return TrustItem{}, fail(ErrInvalidRequest, "no writable trust.json path for ledger")
	}
	name := p.EntityID
	if p.Alias != "" {
		name = p.Alias + ":" + p.EntityID
	}
	return ApproveTrustItem(tp, TrustKindPeer, name, PeerTrustPayload(p), note, now)
}

// ApproveExtraDirTrust records a hash-locked KindExtraDir approval for dir in LedgerTrustPath(h).
func ApproveExtraDirTrust(h *store.Home, dir, note string, now time.Time) (TrustItem, error) {
	tp := LedgerTrustPath(h)
	if tp == "" {
		return TrustItem{}, fail(ErrInvalidRequest, "no writable trust.json path for ledger")
	}
	clean := filepath.Clean(strings.TrimSpace(dir))
	return ApproveTrustItem(tp, TrustKindExtraDir, clean, []byte(clean), note, now)
}

// ApproveObserverTrust records a hash-locked KindObserver approval for observer in LedgerTrustPath(h).
func ApproveObserverTrust(h *store.Home, observer, note string, now time.Time) (TrustItem, error) {
	tp := LedgerTrustPath(h)
	if tp == "" {
		return TrustItem{}, fail(ErrInvalidRequest, "no writable trust.json path for ledger")
	}
	obs := strings.TrimSpace(observer)
	return ApproveTrustItem(tp, TrustKindObserver, obs, []byte(obs), note, now)
}

func isPeerApproved(p Peer, rawPeersFile []byte, trustPaths []string) bool {
	if len(trustPaths) == 0 {
		return false
	}
	if len(rawPeersFile) > 0 && IsTrustApproved(TrustKindPeer, rawPeersFile, trustPaths...) {
		return true
	}
	if IsTrustApproved(TrustKindPeer, PeerTrustPayload(p), trustPaths...) {
		return true
	}
	// Strictly weaker access downgrades (readwrite -> readonly or none) on an
	// already-approved (entity_id, path) peer never expand capability.
	accessLevels := func(cur string) []string {
		switch cur {
		case PeerAccessNone:
			return []string{PeerAccessNone, PeerAccessReadOnly, PeerAccessReadWrite}
		case PeerAccessReadOnly:
			return []string{PeerAccessReadOnly, PeerAccessReadWrite}
		case PeerAccessReadWrite:
			return []string{PeerAccessReadWrite}
		default:
			return nil
		}
	}
	for _, outLvl := range accessLevels(p.OutboundAccess) {
		for _, inLvl := range accessLevels(p.InboundGrant) {
			if outLvl == p.OutboundAccess && inLvl == p.InboundGrant {
				continue
			}
			cand := p
			cand.OutboundAccess = outLvl
			cand.InboundGrant = inLvl
			if IsTrustApproved(TrustKindPeer, PeerTrustPayload(cand), trustPaths...) {
				return true
			}
		}
	}
	return false
}
